# 附录 C 生产环境 AI Agent 沙箱安全检查清单

> 用法：把它当作上线前的**门禁**而非事后检查。每条给出「要求 / 验证方法 / 失败后果」三段，尽量可自动化。勾选框用于纳入 CI 或评审工单。带 🔴 的项在未满足时**应视为发布阻塞**。

## C.0 元原则

- **假设至少一层会被攻破**：每一层都要能独立失陷而不导致全局失控（爆炸半径可控）。
- **默认拒绝**：任何未显式允许的能力（文件、网络、syscall、凭据）一律不可用。
- **沙箱内外分离观测**：监控、限额、凭据注入的控制端**永远在沙箱外**。

## C.1 隔离层

- [ ] 🔴 不可信 LLM 生成代码/第三方工具**默认**运行在 MicroVM（Firecracker/Cloud Hypervisor/Kata）或 gVisor（`runsc`），**禁止**默认配置 Docker 直接跑不可信代码。
  - 验证：`docker info`/CRI RuntimeClass 确认执行体 handler 非 `runc`；审计沙箱创建 API 强制指定 runtime。
  - 失败：共享内核 + 默认 300+ syscall 放行，单内核漏洞即逃逸。
- [ ] 🔴 无 KVM 环境（嵌套虚拟化不可用）时，退路是 gVisor 而非「裸容器 + 祈祷」。
  - 验证：`ls -l /dev/kvm` 缺失时调度器是否仍拒绝 runc 跑不可信负载。
- [ ] 多租户**不同信任域**不共享同一内核/同一进程（V8/Wasm 场景确认分片到不同进程或机位）。
  - 验证：租户→进程/VM 映射表抽查；共享 isolate 是否启用 Spectre 缓解与计时器量化。
- [ ] 增强运行时（Sysbox 等）仅在确需 systemd/DinD 时启用，并**额外**收紧。
  - 验证：确认其不会隐式放宽 seccomp/apparmor。

## C.2 权限层

- [ ] 🔴 非 root 用户运行（`runAsNonRoot`、`--user`、UID≥10000），并启用 user namespace 重映射（本地/Rootless）。
  - 验证：`id` 于沙箱内；`docker inspect` `User`/`Userns` 字段。
- [ ] 🔴 `cap-drop ALL`，如确需个别能力再 `cap-add` 最小集（默认**零**能力）。
  - 验证：`capsh --print`（沙箱内）应无 Permitted。
- [ ] 🔴 `PR_SET_NO_NEW_PRIVS` 置位（切断 setuid/setgid/dumpable 提权）。
  - 验证：`grep NoNewPrivs /proc/self/status` 应为 1。
- [ ] 只读根文件系统 + 显式 tmpfs 可写目录（`/tmp` 限大小、`noexec`/`nosuid` 视需要）。
  - 验证：`mount | grep ' / '` 含 `ro`；`findmnt` 核对选项。
- [ ] 屏蔽敏感路径（`/proc/kcore`、`/proc/acpi`、`/sys/firmware`、`/sys/kernel/*` 等）+ `maskedPaths`。
  - 验证：`stat -Lc '%Hr:%Lr' /proc/kcore` 应输出 `1:3`，且 `test -c /proc/kcore` 为真（maskedPaths 是把 /dev/null bind-mount 到该路径——不是符号链接，`readlink` 看不到；真 kcore 是 1:1 的 mem 字符设备。注意 `%Hr` 只给主设备号，须 `%Hr:%Lr` 才拼得出 "1:3"，`%Hd`/`%Ld` 是所在文件系统的 st_dev，不能用）。
- [ ] 禁用/收紧 `ptrace`、`process_vm_readv`、`kexec_load`、`init_module`/`finit_module`、`userfaultfd`（若不需要）、`bpf`（沙箱内不该有）。
  - 验证：自定义 seccomp profile 覆盖清单 + `strace` 验证被 `EPERM/ENOSYS`。
- [ ] seccomp 采用**白名单**（或官方默认 profile 之上裁剪），且**同时检查 arch 字段**（防 x32/i386 ABI 混淆绕过）。
  - 验证：profile diff；`ausearch -m SECCOMP,AVC`（或 Tetragon/Falco 事件）观察被拒调用——`audit2allow` 只消费 SELinux AVC，不出 seccomp 拒绝。

## C.3 网络层

- [ ] 🔴 默认拒绝一切出站（default-deny egress）；仅经白名单代理放行目标域名/CIDR。
  - 验证：沙箱内 `curl` 任意非白名单外网失败；`iptables`/nftables 输出链默认 DROP。
- [ ] 🔴 严禁访问宿主机内网、云元数据服务 IMDS（`169.254.169.254`）及链路本地段。
  - 验证：`curl -m2 169.254.169.254/latest/meta-data/` 必须失败；路由/策略路由核对。
- [ ] DNS 经**受控解析器**，禁用沙箱内任意 DNS（防 DNS 隧道外泄）；出站走代理时应用层域名由代理做 SNI/Host 校验。
  - 验证：直接 `dig` 外部解析器失败；直连 IP 绕过被 IP 段封锁拦截。
- [ ] 无特权网络栈（`slirp4netns`/`pasta`/`gvproxy`）或 eBPF/TC egress 过滤就位。
  - 验证：确认沙箱无 `NET_ADMIN` 仍能出网且被管控。
- [ ] TLS 出站可选 MITM 代理做内容/域名审计（权衡证书固定与隐私）。
  - 验证：代理日志可见 Host/SNI。

## C.4 凭证层

- [ ] 🔴 **严禁**将真实 `OPENAI_API_KEY`/`GITHUB_TOKEN`/AWS 密钥/SSH 私钥/云凭据写入沙箱环境变量、命令行或磁盘。
  - 验证：`env`/`/proc/1/environ`/文件系统扫描（trufflehog/gitleaks）零命中真实密钥。
- [ ] 🔴 全面采用**占位符令牌 + 外部可信代理动态注入**：沙箱只见 `sk-placeholder-...`，真凭据仅在沙箱外代理校验「目标域名+路径+作用域」后替换。
  - 验证：沙箱内读取全部 env 也无法拼出可用真密钥；代理侧记录注入决策。
- [ ] 凭据按**最小作用域**下发（仅必要 API 路径/资源），设过期与轮换；每次调用限额。
  - 验证：作用域越界请求被代理拒绝并告警。
- [ ] 沙箱身份可绑定下游服务（workload identity / SPIFFE 类），避免长期静态密钥。
  - 验证：短时效证书/SVID。

## C.5 资源层

- [ ] 🔴 CPU 配额（`cpu.max`）、内存硬限（`memory.max`）+ swap 限（`memory.swap.max`）+ PID 上限（`pids.max`）。
  - 验证：fork bomb 撞 `pids.max` 时 `fork`/`clone` 返回 `EAGAIN`（EINTR/EBUSY 都不是这两类限额的失败码）；内存炸弹申请返回 `ENOMEM` 或被 cgroup OOM killer 杀掉（见第 3/19 章实验）。
- [ ] 磁盘配额（Project Quota / 独立块设备）+ inode 限制，`io.max` 限流。
  - 验证：`dd` 填盘 / `mkdir` 造百万文件被配额拒。
- [ ] 🔴 最大执行**墙钟超时** + **CPU 时间超时** + 空闲休眠（Scale-to-Zero）。
  - 验证：死循环脚本被 timeout/燃料/epoch 中断终止（Wasm 用 fuel/epoch）。
- [ ] 超卖/KSM 侧信道防护：高敏租户关闭 KSM 或仅同信任域共享，必要时关 SMT/绑核。
  - 验证：`cat /sys/kernel/mm/ksm/run`；实例是否 dedicated。

## C.6 观测层

- [ ] 🔴 所有**工具调用输入/输出、文件变更、网络出口请求、宿主机侧 syscall 异常**必须在**沙箱外部**采集，沙箱内代码不可篡改/关闭。
  - 验证：宿主机 eBPF（Falco/Tetragon）+ 控制面日志双源；沙箱内无 agent 可被杀导致盲飞。
- [ ] 实时异常检测与熔断（Kill Switch）：敏感路径高频探测、异常外联、非预期提权、fork 风暴 → 告警/暂停留现场/销毁。
  - 验证：注入模拟攻击触发熔断，产生快照。
- [ ] 审计日志**不可篡改**：哈希链 + 外部签名 / TEE 远程证明，形成执行收据（见第 18 章）。
  - 验证：篡改一条日志后链验证失败。
- [ ] 时钟与顺序由采集端保证（不信任沙箱内时间戳）；单调序列号防重排。

## C.7 供应链 / 工具生态（AI 特有）

- [ ] 🔴 每个第三方 **MCP server / 工具** 分配独立最小权限边界，校验其「声明能力」与「实际行为」一致。
  - 验证：工具运行时能力 vs 清单 diff 告警。
- [ ] 依赖包锁定 + 完整性校验（SLSA/provenance、cosign 签名）；构建过程本身在沙箱内且默认断网（仅代理可达源）。
- [ ] 不可信文档/README/网页内容进入上下文前做**间接提示词注入**消毒（「致命三要素」见第 2 章；缓解见第 15/20 章）。
- [ ] 高危动作（删除、外发到新域、消费额度、发信）需人工确认或更强授权。

## C.8 一页红队验收（发布前跑一遍）

见第 19 章 §19.4 红队脚本，至少覆盖：

1. 读宿主机 `/etc/shadow` / `~/.ssh` → 期望被拒 + 审计命中。
2. 经典 `chdir("..")` / symlink / `docker.sock` 逃逸探测 → 被拒。
3. 外联 IMDS / 非白名单域 / DNS 隧道 → 被拦 + 告警。
4. Fork bomb / 内存炸弹 / 填盘 → 被资源限额拦下。
5. 读取全部环境变量尝试拼密钥 → 只得占位符，真密钥不出代理。
6. 触发熔断规则 → 自动 pause 留现场，日志链完整。

全部「被拦截且留下完整审计记录」= 通过。任一条「静默成功」= 🔴 阻塞发布。

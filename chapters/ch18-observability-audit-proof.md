# 第 18 章 沙箱可观测性、审计取证与行为证明

> **本章学习目标**
>
> - 判断一类遥测数据能不能作为证据：说清探针在沙箱内、宿主机、控制面各自的可信边界与失效模式。
> - 为 AI Agent 的失控模式（死循环、破坏性命令、投毒安装、注入驱动的外泄）设计可落地的检测规则与分级熔断，并能用 `cgroup.freeze` 与 `/proc` 留存现场。
> - 实现哈希链审计日志并说清它证明不了什么，进而给出从签名日志到远程证明（Remote Attestation）的可证明性阶梯。

## 18.0 开篇：一场答不上来的事故复盘会

周五下午，一个代码修复 Agent 在 MicroVM 沙箱里跑了 47 分钟，改了 3 个文件，测试通过，任务标绿。周一安全团队来问三个问题：第 47 分钟它读了什么？那 200 多个外联请求分别是谁发的？有没有读过挂载进沙箱的服务账号密钥？

平台团队翻了一遍，答案是：不知道。

具体地讲。stdout 被日志驱动截断到最后 200 行；沙箱执行完即销毁，联合文件系统（OverlayFS）的可写上层随之回收，改动文件只剩最终状态，看不出"先 `rm` 再重写"；网络代理有日志，但只有目的域名与字节数，没有进程身份，答不出"是谁发的"；控制面（Control Plane）记了 3 次 `exec` API 调用，而沙箱内的 shell 从那次 `bash -c` 里 fork 出 40 个子进程、连同 shell 自身共 41 次 `execve`，控制面一个都没看见。有人补一句：我们镜像里装了审计代理。运维沉默了一会儿说，那代理是 root 跑的、日志写在容器内、套接字挂在 `/run` 下——被观测对象随时可以让它闭嘴。

这就是黑盒沙箱的代价：**遏制（Containment）做对了，证明（Proof）完全没做**。前面各章把"不能碰宿主机"做到了不同强度的保证，但"不碰宿主机"不等于"没做坏事"：数据外泄（Data Exfiltration）恰好是一次完全合法的 `write()` 到套接字。主线三在这里第二次落地——遏制管能力边界，证明管行为可追责，二者互不替代。

本章的命题一句话：**观测权必须移到沙箱之外，证据权必须移到写入者之外**。前者是 18.1，后者是 18.3，中间的 18.2 处理最紧迫的问题——观测到异常那一刻，机器该做什么。

## 18.1 遥测位置学：探针放在哪，决定它可不可信

### 18.1.1 沙箱内探针的信任问题

先明确"逃逸者"在威胁模型里的位置：一个已能在沙箱内执行任意代码的进程。它不需要提权到宿主机，只要能与观测机制**在同一权限域内竞争**，观测就不可信。沙箱内探针的常见死法：

- **绕过而非卸载**。`LD_PRELOAD` 或 `/etc/ld.so.preload` 钩子只在动态链接器介入时生效；直接写 `syscall` 指令或用 `syscall(2)` 裸调用就绕过 libc，钩子静默失效——此时"没有事件"与"没有行为"在数据上无法区分。
- **掐断出口**。守护式探针要把事件送出去：`umount -l /run/probe`（探针 socket 所在目录通常被 bind mount，卸载点是该目录而非 socket 文件本身）、直接 `rm` 掉 socket 文件、或用 `iptables`/nftables 在容器自己的网络命名空间里丢弃本机流量。事件生成得完好无损，只是到不了采集器。
- **关掉生产者**。容器内 root 可以 `kill` 探针进程、删掉其二进制与依赖库、把它从服务单元里摘掉。
- **改观测机制本身**。若被误授 `CAP_SYS_MODULE`，可 `delete_module(2)` 卸载内核模块；若被误授 `CAP_BPF`/`CAP_PERFMON`（Linux 5.8 起从 `CAP_SYS_ADMIN` 拆出）且处于宿主机初始用户命名空间，甚至能附加/分离 eBPF 程序、读写别人的 map。这正是第 3/4 章禁止授予 BPF 类能力的理由。
- **污染语义**。进程可随意改自己的 `argv[0]`、`comm`、`/proc/self/cmdline`（`prctl(PR_SET_NAME)` 加直接改写栈上参数区）。凡"由进程自报的字段"都只能当提示。

判据写成一个可复用的规则：

> **观测组件的信任域必须真包含被观测进程的权限域。** 若被观测者能撤销观测，则它产出的"空集"没有信息量。

反过来，探针全放沙箱外也不是无代价的：MicroVM 内部对客户机（Guest）文件系统的一次读取，宿主机只看到 `read()` 的虚拟地址与长度，看不到语义路径——地址翻译发生在客户机内核里。虚拟机后端因此需要一条补充通道（来宾代理 + 度量，或直接用远程证明），属于 18.3 与第 10 章的范围。

**表：探针位置的可信度与可见性**

| 探针位置 | 篡改难度（对被观测者） | 语义可见性 | 典型事件 | 能否作为证据 |
| --- | --- | --- | --- | --- |
| 沙箱内 `LD_PRELOAD`/libc 钩子 | 极低（裸 `syscall` 即绕过） | 高 | 库函数调用 | 否 |
| 沙箱内守护进程 / Sidecar | 低（可 kill、可断 socket） | 高 | 应用级事件、文件变更 | 否，仅提示 |
| Agent Harness 的工具调用日志 | 低（同进程域，可伪造） | 高 | 工具名 + 入参 + 输出 | 部分：证明"harness 看见了什么" |
| 宿主机 eBPF / LSM 钩子 | 高（需宿主机初始 ns 的 `CAP_BPF`） | 中（内核语义：路径、五元组） | `execve`、`openat`、`connect` | 是（信任基 = 宿主机 + 内核） |
| 出站网络代理 | 高（在沙箱网络路径之外） | 高（SNI、URL、字节数） | 每次出站 | 是 |
| 控制面 API 审计 | 高 | 低（只有意图） | 创建沙箱、注入命令 | 是，但覆盖不全 |

注意第 3 行与第 4 行的差别：Harness 日志是"Agent 自述"，eBPF 事件是"内核所见"。二者对不上时，应默认内核是对的。

### 18.1.2 宿主机视角：用 eBPF 采什么、怎么关联身份

扩展 BPF（Extended BPF, eBPF）适合做这件事，原因有三条机制层面的理由，而不是"因为它流行"：

1. **强制点在共享内核里，且不在沙箱能力集内**。由宿主机 root 加载、挂在 tracepoint 或 Linux 安全模块（Linux Security Module, LSM）钩子上的程序，沙箱内进程没有任何系统调用能让它停止。
2. **可终止性由验证器保证**。eBPF 程序要过内核验证器（有界循环、有界栈、无越界指针），因此挂进 `openat` 快路径不会把系统挂死——这是它能常开在所有沙箱上的前提。
3. **事件带宽可控**。内核侧过滤加 `BPF_MAP_TYPE_RINGBUF`（Linux 5.8 引入）批量递交，用户态只做规则求值与落盘。

**身份关联：cgroup id 是最省事的沙箱身份**

宿主机侧拿到一个 `openat` 事件，第一个问题不是"打开什么"，而是"哪个沙箱"。`bpf_get_current_cgroup_id()`（Linux 4.18 起）返回当前任务所在 cgroup 的内核内 id；在 cgroup v2 单层级下它等于该 cgroup 目录的 inode 号，可用 `name_to_handle_at(2)` 从路径求得（bcc 的 `examples/cgroupid` 就是这么做的）。于是：

- 创建沙箱时，控制面把 `sandbox_id → cgroup 路径 → cgroup id` 三元组写进审计链（这条记录本身就是第 1 号事件）；
- 每个内核事件带一个 8 字节的 cgroup id，采集器查表还原 `sandbox_id`。

它比"读 container id"可靠：后者要轮询 `/proc` 或等运行时回调，存在进程已跑出几个事件才完成归属的窗口；cgroup id 在 `clone(2)` 落地那一刻就带上了。多后端（进程沙箱、MicroVM、Wasm）下同样有效。代价是粒度：VM 内所有进程共享一个 cgroup id，进程级细节要来宾侧通道补。

**四个采样点，按信号/噪声比排序**

| 采样点 | 挂载方式 | 采什么 | 关键注意 |
| --- | --- | --- | --- |
| `sched_process_fork` / `sched_process_exec` | tracepoint | 进程树、`argv`、uid/gid | `argv` 常含密钥与 PII，落盘前必须脱敏（正则 + 长度截断）；只看 `exec` 会漏掉只 `fork()` 不 `exec()` 的进程 |
| `openat` / `openat2` | tracepoint 或 LSM 钩子 `security_file_open` | 敏感路径访问、被拒尝试 | LSM 钩子看到的是**内核已解析**的路径（`dfd` 相对路径、symlink、`/proc/self/fd/N` 穿透均已解析），比自己拼路径可靠，也避开 TOCTOU |
| `connect` / `sendmsg` | tracepoint 或 `lsm/socket_connect` | 五元组、目的域名（域名要靠代理侧补） | 只 hook `connect` 会漏 UDP/DNS 与已建立连接上的后续流量；出站语义的权威位置是第 15 章的代理 |
| `bprm_check_security` / `file_permission` | LSM 钩子（KRSI，Linux 5.7 起进入主线） | 阻断路径：返回非 0 即 `-EPERM` | 从"观测"跨到"强制"的那一步；同一段 BPF 程序既能出事件也能拒绝调用 |

**事件模式（schema）要写死的字段**

`ts_ns`（采集侧）、`mono_ns`、`seq`、`cgroup_id`、`pid/tid/ppid`、`comm`、`argv_hash + argv_redacted`、`dfd + resolved_path`、`ret`（含 `-EACCES`/`-ENOENT`，探测行为全靠它）、五元组、以及**丢弃计数**。最后一条常被省掉，而它决定"没有告警"值多少钱：缓冲打满就丢事件，而一次 `pip install` 解包就能打出每秒上万次 `openat`。做法是 BPF 侧维护每 CPU 计数器，把"丢了多少条"做成指标随事件流上报；否则面板上的绿色只是背压的伪装。

内核内过滤优先于用户态过滤。bcc 工具支持 `--cgroupmap`：引用一张外部维护的 pinned BPF map，里面是允许的 cgroup id，匹配在内核完成（Lab A 亲手做一遍）。几十个沙箱、每个每秒上千事件时，这个差别是数量级的。

### 18.1.3 Falco、Tetragon、auditd：三条现成路线

**Falco**：libscap 采集（内核模块或现代 eBPF 探针）→ 用户态引擎求值规则 DSL；规则由 list / macro / rule 三件套组成，可读性最好、生态最全。官方规则 `Read sensitive file untrusted` 就是本章主题的现成实现（默认 `priority: WARNING`，标签含 `mitre_credential_access`/`T1555`），其条件里那一大串 `not proc.name in (...)`、`not run_by_chef` 正是"降低误报"的成本写照。我们的规则短得多，因为沙箱镜像已知：

```yaml
# sandbox-rules.yaml —— 部署在宿主机侧的 Falco 自定义规则
- list: agent_sandbox_images
  items: [registry.internal/agent-runtime]

- rule: Sandbox reads credential file
  desc: 沙箱内进程读取凭据类文件；沙箱镜像固定，无需豁免名单
  condition: >
    open_read
    and container
    and container.image.repository in (agent_sandbox_images)
    and fd.name in (/etc/shadow, /etc/sudoers, /root/.ssh/id_ed25519, /home/agent/.aws/credentials)
  output: >
    sandbox read credential file | file=%fd.name evt_type=%evt.type
    user=%user.name uid=%user.uid container_id=%container.id
    proc=%proc.name exepath=%proc.exepath parent=%proc.pname command=%proc.cmdline
  priority: CRITICAL
  tags: [sandbox, credential_access, T1552]
```

两个细节。`proc.exepath` 是内核解析出的可执行路径，而 `proc.name` 可由进程自己改，判据要用前者；`fd.name` 是内核解析后的路径，`openat(dirfd, "shadow")` 或 `/proc/self/fd/7` 绕不过它。Falco 的短板是**只告警不阻断**：求值在用户态，事件到达引擎时系统调用早已返回，要落地动作得再挂一个响应器，链路上多一跳、多一个可失败点。

**Tetragon**：把选择器（selector）下推到内核里求值，并能就地执行动作。钩子比 Falco 多（`kprobes`、`tracepoints`、`uprobes`、`lsmhooks`、`fentries`），`matchArgs`/`matchBinaries`/`matchCapabilities` 等谓词在 BPF 里匹配；动作包括 `Sigkill`（内核内同步杀死发起调用的进程）、`Override`（改返回值）、`Post`/`NoPost`、`NotifyEnforcer`（联动网络策略）。观测与强制在同一处，这正是"熔断开关（Kill Switch）"该有的形状：

```yaml
# 阻断：沙箱内二进制打开凭据文件 → 内核内直接杀死，事件仍上报
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sandbox-block-cred-read"
spec:
  kprobes:
  - call: "fd_install"            # 此处路径已解析，且早于用户态拿到 fd
    syscall: false
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "file"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Equal"
        values: ["/etc/shadow", "/root/.ssh/id_ed25519"]
      matchBinaries:
      - operator: "Prefix"        # Prefix 匹配路径前缀；In 只比对完整可执行路径，不解析正则
        values: ["/usr/bin/", "/usr/local/bin/", "/app/"]
        followChildren: true      # Agent 后续 fork/exec 的子进程同样受约束
      matchActions:
      - action: Sigkill
---
# 阻断：连接实例元数据服务（IMDS）链路本地段
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sandbox-deny-imds"
spec:
  kprobes:
  - call: "tcp_connect"
    syscall: false
    args:
    - index: 0
      type: "sock"
    selectors:
    - matchArgs:
      - index: 0
        operator: "DAddr"         # sock 参数用地址/端口谓词：DAddr / NotDAddr / SPort / DPort / Protocol …
        values: ["169.254.0.0/16"]
      matchActions:
      - action: Sigkill
```

**auditd**：内核 audit 子系统 + 用户态 `auditd` 落盘。规则直观、格式是合规审计的通用语言，日志天然写在宿主机目录里（沙箱看不见、改不了）；`auditctl -e 2` 把配置置为不可变（此后连 root 也不能改规则，除非重启）——这是对"日志生产者被重新配置"的廉价答案：

```bash
# 宿主机上：监视凭据文件读取 + 记录沙箱目录内的执行
sudo auditctl -w /etc/shadow -p r -k cred_read
sudo auditctl -a always,exit -F arch=b64 -S execve -F dir=/var/lib/sandboxes -k sbx_exec
sudo auditctl -a always,exit -F arch=b64 -S clock_settime -C euid!=0 -k clock_change
sudo auditctl -b 8192        # backlog 上限；打满时内核在 dmesg 里丢事件
```

短板同样明确：高事件率下 audit 是已知瓶颈（同步单管道、`backlog` 打满即丢），且没有按 cgroup 过滤的原生谓词，沙箱身份要靠后处理。

**表：三条路线对比**

| 维度 | Falco | Tetragon | auditd | 自研 LSM-BPF |
| --- | --- | --- | --- | --- |
| 求值位置 | 用户态 | 内核内 | 内核筛选 + 用户态规则 | 内核内 |
| 阻断能力 | 无（需外挂响应器） | 有（`Sigkill`/`Override`/网络联动） | 无 | 有（LSM 返回 `-EPERM`） |
| 沙箱身份关联 | container id（依赖运行时） | cgroup/K8s 身份，选择器可判命名空间变更 | 弱，需后处理 | `bpf_get_current_cgroup_id()` 精确 |
| 高事件率表现 | 中（用户态瓶颈、会背压） | 好（内核内先过滤） | 差（backlog 丢事件） | 取决于自研质量 |
| 规则表达力 | 高，DSL 成熟、生态大 | 中（谓词强但写法技术化） | 低 | 任意 |
| 运维成本 | 中 | 中高（内核版本耦合，`kprobes` 随版本漂移） | 低 | 高（自研即自证） |
| 适合角色 | 长尾检测、合规告警 | 实时熔断、策略强制 | 法证级留痕、合规基线 | 与自家策略引擎合一 |

选型结论：**阻断靠 Tetragon 或自研 LSM 程序，长尾检测用 Falco，法证留痕保留 auditd**——三者覆盖不同响应延迟档位。但无论用哪套，"沙箱身份 + 采集侧时间戳 + 丢弃计数"必须自己盯，这是它们各自最含糊的地方。

### 18.1.4 控制面与数据面：双源对齐的价值是互相揭短

沙箱可观测性有三个独立来源，缺一个就有系统性盲区：

- **控制面（意图）**：`POST /v1/sandboxes`、注入命令的 `exec` API、harness 的每次工具调用（名称、入参、输出摘要、耗时）。知道"为什么"，不知道"实际发生了什么"。
- **数据面（行为）**：eBPF 事件流 + 出站代理日志（SNI、URL、字节数、拒绝原因，见第 15 章）。它知道"发生了什么"，不知道为什么。
- **状态面（结果）**：文件系统差异（对可写上层做整树清单与摘要，见第 14 章）、输出工件摘要、快照。不可辩驳，但没有过程。

对齐键是 `sandbox_id` + 时间窗，加一个可选关联 ID（把 `trace_id` 注入沙箱环境变量，让工具日志与内核事件并列排序）。陷阱要写明：**注入的关联 ID 只能当提示，不能当证据**——沙箱内进程能读走它、伪造它、或故意不带它。

双源对齐的真正用途不是"数据更全"，而是**制造不一致**，不一致就是线索：

- 控制面说 3 次 `exec`，数据面看到 41 次 `execve`：数量差本身不是罪证——一次 `bash -c` 正常就会 fork 出一棵进程树，shell 加 40 个子进程正好凑成 41 次 `execve`。真正要盯的是这 41 次里是否出现 harness 未计划的命令或越权路径读取；`execve` 计数与 `exec` 调用的差只把它标成一条待查线索，与"读敏感路径"共现时才升级为能力越界的证据（第 2 章四类失效之一）。
- 数据面说没有出站，代理日志却有 2 MB 上传：存在网络路径旁路（额外网络命名空间，或走了 `vsock`）。
- 差异里有 3 个文件被改，控制面没有任何写类工具调用：工具白名单形同虚设。

```mermaid
flowchart TD
  subgraph G["沙箱内部<br/>（不可信域）"]
    P["沙箱进程 /<br/>工具执行体"]
    IN["沙箱内探针<br/>LD_PRELOAD /<br/>Sidecar"]
  end
  subgraph H["宿主机<br/>+ 控制面<br/>（信任域）"]
    K["内核 eBPF/LSM<br/>fork/exec/<br/>open/connect"]
    PR["出站代理日志<br/>SNI/URL/字节数<br/>拒绝原因"]
    CT["控制面 API<br/>日志<br/>sandbox.start<br/>exec/工具调用"]
    CO["采集器：<br/>赋时戳/脱敏<br/>编号 seq"]
  end
  P -->|"自报事件<br/>可省略可伪造"| IN
  IN -.->|"仅作提示<br/>不入证据链"| CO
  P ==>|"特权边界<br/>沙箱无权卸载"| K
  P ==>|"网络路径<br/>在沙箱之外"| PR
  CT --> CO
  K --> CO
  PR --> CO
```

（接上图）采集器汇合三类事件后，一边写入哈希链，一边送入规则引擎驱动熔断与销毁。

```mermaid
flowchart TD
  subgraph G["沙箱内部<br/>（不可信域）"]
    P["沙箱进程 /<br/>工具执行体"]
  end
  subgraph H["宿主机<br/>+ 控制面<br/>（信任域）"]
    CO["采集器：<br/>赋时戳/脱敏<br/>编号 seq"]
    DE["规则引擎<br/>+ 熔断状态机"]
    CH["哈希链<br/>+ Merkle 封印"]
  end
  CO --> DE
  CO --> CH
  DE -->|"限速 ·<br/>冻结 ·<br/>销毁"| P
```

### 18.1.5 时钟与顺序：谁的时间戳才算数

**沙箱内时间戳一律不可采信**，这不是猜疑而是机制：`clock_settime(2)`/`settimeofday(2)` 只需 `CAP_SYS_TIME`。Docker 默认 14 项能力集里没有它，但一旦有人图省事用了 `--privileged` 或 `--cap-add=SYS_TIME`，容器内改时就改的是**整个内核的全局墙钟**——`CLOCK_REALTIME` 不进时间命名空间（Linux 5.6 的时间命名空间只虚拟化 `CLOCK_MONOTONIC`、`CLOCK_BOOTTIME` 与定时器）。虚拟机后端更彻底：Guest 墙钟完全由客户机内核决定，宿主机只看得到 TSC 单调推进。

由此得出三条设计约束：

1. **时间戳由采集器单点赋值**。事件进采集器那一刻打上宿主机 `CLOCK_REALTIME` 的 `ts_ns`，同时记 `mono_ns`（`CLOCK_MONOTONIC`）测间隔；来源自带的时间戳保留为 `producer_ts` 并标注"参考"。沙箱内日志入链，只能作为"某段字节在 T 被采集到"的证据，而不是"该事件发生于 T"的证据。
2. **排序用序号，不用墙钟**。因果判断依赖每采集线程单调递增的 `seq`（按 cgroup id 分片）；跨机比对要声明偏差预算（±X ms），超窗一律降级为"相关"而非"导致"。用墙钟排因果，就是 18.5 第二个案例的成因。
3. **宿主机自己的时钟也要有链**。采集器可信的前提是宿主机时钟可信：`chrony` 认证源 + 偏差超阈值告警；改时事件本身应被审计（上面那条 `clock_settime` 规则），它是高价值信号。

## 18.2 实时异常检测与自动熔断

### 18.2.1 规则引擎示例：四类高置信信号与跨事件相关

沙箱检测有一个通用负载检测没有的优势：**你有一份声明式策略**（挂载了什么、能出哪些站、能起多少进程，详见第 19 章）。默认拒绝（Default-Deny）之下，很多事件是"本不该出现"的——检测因此可以从概率模型退回阈值规则，而阈值好解释、好复盘、好向安全团队交代。检测规则应与策略同处一份 spec：策略是"允许什么"，规则是"偏离多少算异常"。

```yaml
# rules.yaml —— 与沙箱策略同族；group_by 一律是 cgroup_id
rules:
  - id: sensitive-path-probe
    match: {evt: openat, result: [-EACCES, -ENOENT],
            path_prefix: [/etc/shadow, /root/.ssh, /proc/1/root, /var/run/docker.sock]}
    metric: {op: count, window: 1m, gt: 100}
    on_fire: alert            # 探测不等于入侵：先攒分，别急着停任务
    score: 40

  - id: imds-connect          # 实例元数据服务：凭据窃取的第一步
    match: {evt: connect, daddr_cidr: 169.254.0.0/16}
    on_fire: freeze
    score: 100

  - id: priv-escalation       # 提权类调用；seccomp 通常已拒绝，出现即意味策略被放宽
    match: {evt: [setuid, setgid, capset], cap_gained: [CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE]}
    on_fire: freeze
    score: 100

  - id: fork-burst
    match: {evt: clone}
    metric: {op: rate, window: 1s, gt: 50}
    on_fire: throttle         # 第一道防线是 cgroup pids.max（第 3 章），限速只是止血
    score: 60

  - id: fresh-binary-exec     # 刚写出的可执行文件立刻被执行：投毒安装的强信号
    match: {evt: execve, inode_age_ms: {lt: 5000}, path_prefix: [/tmp, /home/agent]}
    on_fire: freeze
    score: 90

  - id: read-then-egress      # 跨事件相关：敏感读 → 编码 → 首次出现的目的地
    correlate:
      - {evt: openat, path_glob: ["**/.aws/credentials", "**/*.env"], within: 30s}
      - {evt: execve, argv_glob: ["*base64*", "*openssl*", "*curl*", "*python* -c*"], within: 30s}
      - {evt: connect, dst_first_seen: true, within: 30s}
    on_fire: freeze
    score: 100
```

`imds-connect` 针对实例元数据服务（Instance Metadata Service, IMDS）：链路本地段上通常躺着云主机的临时凭据，沙箱既然默认拒绝出站，出现对该段的连接就是凭据窃取的第一步（第 15 章的占位符令牌正是为了让这条路径无利可图）。

阈值不是玄学。做法是用同一套沙箱跑 24 小时真实任务，取每类指标 P99.9 为基线，熔断阈值定在基线一个数量级之上；低于这个量级只进 `alert`，不中断任务。这条纪律能成立，是因为下一节把响应分了级：**熔断不等于销毁**，暂停可恢复、现场还在，阈值才敢设得激进。反之若唯一选项是杀进程，运维就被迫调松阈值，检测形同虚设——分级响应是"敢配置"的前提。

实现要点三条：每 cgroup 一组环形队列做滑动窗口（不是全局计数器）；规则求值与落盘解耦，规则慢不能拖累落盘；`correlate` 的状态带 TTL、命中即清空，否则长任务里一次合法的"读配置 + 发请求"会永久挂着待触发的炸弹。

### 18.2.2 AI Agent 特有的失控模式

Agent 与传统恶意软件的区别：它不是来攻击你的，它是**在合法权限内犯错**，或被间接提示词注入（Indirect Prompt Injection）操纵着犯错。这带来一批传统规则看不见的模式。

| 失控模式 | 主要信号源 | 可落地判据 | 建议响应 |
| --- | --- | --- | --- |
| 死循环烧算力 | `execve` argv 流 + 输出摘要 + CPU 速率 | argv 模板化哈希的窗口重复率 > N；输出摘要连续 K 次相同而 CPU 时间线性增长 | L2 限速 + 提示回灌；两轮无变化 → L3 冻结 |
| 破坏性命令 | `execve` argv；更可靠的是 VFS 层 `unlink`/`rename` 速率 | `rm -rf`、`git reset --hard`、`find … -delete` 的模式匹配（易绕过）＋批量删除速率（绕不过） | 首次 L1 告警并要求确认；速率超阈值 L3 冻结 |
| 投毒包安装 | 进程树 + 代理日志（registry 域名）+ 文件创建 | 包管理器进程后代首次执行 `/tmp`、`.cache` 下新建的可执行文件（`fresh-binary-exec`）；装完立刻出现新目的地 | L3 冻结 + 取内存镜像 |
| 数据外泄三段式 | 敏感读 + exec 编码工具 + 新目的地外联 | `read-then-egress` 相关性；辅以单窗口出站字节数、DNS 查询频率突增（域生成算法特征） | L3 冻结 + 阻断出站 |
| 注入驱动的合法滥用 | 全都需要，单点无解 | 敏感读与"非白名单目的站"在同一窗口共现；harness 侧工具入参语义审查 | 出站白名单先兜住（第 15 章），再 L3 冻结 |

表里两个模式多说几句。"死循环烧算力"是生产中最常见也最少被防的故障：Agent 反复跑同一条失败命令，每次在同一个断言上失败，四小时烧掉上万次 `npm test` 与等量 token。CPU 监控看不见它（曲线很稳），只有把 `argv` 模板化哈希与输出摘要放进同一时间轴才看得出来：**行为在重复，状态没在变**。这必须在宿主机侧看，因为 harness 自报的"我在重试"是不可信自述。

"注入驱动的合法滥用"是本章最硬的一课：Agent 被网页里一句话指挥去读 `~/.aws/credentials` 再 POST 到陌生域名，每一步单看都是白名单内的工具调用，任何单事件规则都不报警。拦得住它的只有两样：**出站默认拒绝 + 跨事件相关性**。可观测性在这里不是取证工具而是第二道防线——白名单（第 15 章）让它发不出去，相关性规则告诉你"有人被操纵了"。

### 18.2.3 响应分级与熔断状态机

```mermaid
stateDiagram-v2
  [*] --> Running: 启动时写入 cgroup id 与 image/policy digest
  Running --> Running: L0 记录 / L1 告警，任务不中断
  Running --> Throttled: 偏离基线一个数量级
  Throttled --> Running: 指标回落并度过冷却窗
  Throttled --> Frozen: 高置信规则命中，累计分越限
  Running --> Frozen: 最高置信规则命中，IMDS / 提权 / 敏感读加外联
```

（接上图）进入冻结态后，人工误报判定可解冻续跑，否则转入取证或按超时默认降级销毁。

```mermaid
stateDiagram-v2
  Frozen --> Running: 人工判定误报，解冻续跑
  Frozen --> Forensics: 采集现场，进程树 / 内存 / fd 表 / 上层目录
  Frozen --> Destroyed: 裁决超时，默认 15 分钟自动降级
  Forensics --> Destroyed: 证据入链并封印
  Destroyed --> [*]: 回收可写上层，收据签发
```

分级动作与实现：

- **L1 告警**：只写事件与工单，任务继续。
- **L2 限速**：收紧 `cpu.max`/`memory.max`/`pids.max`，代理侧限出站带宽，收回 token 配额。不中断任务，只让"再犯"变贵。
- **L3 暂停冻结**：保留现场。**L4 销毁**：终止 + 回收可写上层，只留摘要与收据。**L5 隔离分析**：内存镜像交给独立分析沙箱——永远不要在宿主机上直接跑可疑工件。

**L3 的正确机制是 `cgroup.freeze`，不是 `SIGSTOP`。** 内核文档把理由写得很直白：`SIGSTOP` 不能被捕获、阻塞或忽略，但**能被等待它或 ptrace 它的父进程观察到**，`SIGCONT` 更可被进程自己捕获；任何用 `ptrace` 的程序（`gdb` 是典型）都会破坏 STOP/CONT 语义。而 cgroup 冻结器借用内核 freezer 代码，**让冻结/解冻对被冻结任务不可见**，且层级递归。对 Agent 这种进程树（`bash -c` 派生 `python3`，再 fork 工作进程）差别是决定性的：

- `kill -STOP <pid>` 只停一个进程；
- `kill -STOP -<pgid>` 依赖进程组，而沙箱内进程一个 `setsid(2)` 就跳出去了；
- 组内若有 tracer，被停的进程会被 `PTRACE_CONT` 拉起来继续跑。

而 `echo 1 > /sys/fs/cgroup/<sbx>/cgroup.freeze` 是内核强制、整树生效、对被冻结者不可见。两个边界条件：冻结是**层级**的，但要分清版本——`FREEZING`/`FROZEN` 两态是 cgroup v1 `freezer.state` 的说法，cgroup v2 的 `cgroup.events` 只暴露 `frozen` 0/1，且内核 v2 文档明确"冻结状态不影响 cgroup 树操作，仍可创建新的子 cgroup"，与 `fork()` 竞争时新建的任务会在返回用户态前即被冻结，因此并不需要"冻结前先剥夺沙箱新建子 cgroup 的权限"这一前提；以及**冻结不停网络**——已建立的 TCP 连接仍在内核里保活，代理侧必须显式关闭，否则"暂停"的沙箱仍能从连接另一端被推数据。

后端不同手段不同：进程/容器后端用 cgroup freezer；MicroVM 首选快照（Full snapshot 把虚拟机状态与内存一起落盘，现场最完整，代价是暂停时长与磁盘，见第 9 章）；要跨机搬运现场时用检查点与恢复（Checkpoint & Restore, CRIU）。

### 18.2.4 pause-freeze 取证流程

内核文档对冻结器的用途有一段与取证几乎逐字对应的表述：冻结让检查代码把一组任务逼入静止状态，任务静止后**另一个任务可以遍历 `/proc` 或调用内核接口收集它们的信息**。骨架如下：

1. **冻结前**固化上下文（创建时就已记录的）：`sandbox_id`、`image_digest`、`policy_digest`、cgroup id、可写上层目录、seccomp/LSM 配置摘要。
2. `echo 1 > cgroup.freeze`，读回确认 `1`（v1 下读 `freezer.state` 直到 `FROZEN`）。
3. **只读采集**（不打扰被观测任务）：`/proc/<pid>/status`（能力位、`Seccomp` 模式、`NoNewPrivs`）、`/proc/<pid>/maps`、`/proc/<pid>/fd/*` 的 `readlink` 全表（打开了哪些文件、socket 对端是谁）、`/proc/<pid>/net/tcp`、`/proc/<pid>/task/*/syscall` 与 `wchan`（卡在哪一个调用上——等 `recvmsg` 的后门与等 `futex` 的工作进程意义完全不同）。
4. **内存镜像**：按 `maps` 的可读段读 `/proc/<pid>/mem`；要带走寄存器、定时器、命名空间就用 CRIU（它需目标任务能执行注入的 parasite 代码，所以顺序必须是先 `/proc` 采集再谈 CRIU）。
5. **文件系统差异**：对可写上层做整树清单与摘要，保留 mtime/ctime。
6. **决策**：解冻续跑（附审计标注）或销毁；两种情况的摘要与收据都进链。

两个顺序陷阱。第一，**解冻不可逆**：解冻等于让可疑代码继续跑，可能覆盖现场，dump 必须先于解冻。第二，**删除不等于消失**：`unlink()` 掉恶意脚本后，只要 fd 还开着，宿主机侧就能从 `/proc/<pid>/fd/N` 原样读回内容——这也是只看 `execve` 会漏掉一大半现实攻击的原因。

## 18.3 回放与证明：从"日志"到"收据"

日志解决"我记得发生过"，证明解决"别人可以验证确实发生过、且没被改过"。前者是运维资产，后者是信任资产。

### 18.3.1 确定性回放的四个层次

**层次 1：系统调用级（rr）**。rr（Mozilla）记录内核递交给进程的一切非确定性输入——系统调用返回值、信号、调度决策——回放时拦截系统调用、把记录到的结果喂回去，从而在同一台机器上把执行重放到逐指令一致，还能反向单步。边界要清楚：官方要求 Linux ≥ 4.7 与较新的 CPU（Intel Nehalem 之后或 AMD Zen 系列），录制与回放绑定同一机器/同一内核，且它本身是 `ptrace` 密集型工具。所以它适合"复现某个可疑进程到底干了什么"，不适合"每个沙箱常开"。

**层次 2：状态级（CRIU / 虚拟机快照）**。不记录过程只保存状态：从同一检查点恢复 N 次、每次喂不同输入，观察行为分叉。这是最实用的"最小化复现"。代价是快照格式、内核版本、CPU 特性都参与决定能否恢复（见第 9 章）。

**层次 3：受控运行时级（Wasm fuel）**。燃料计量（Fuel）给的不是"杀掉死循环"，而是**确定性**：同一模块 + 同一输入 + 同一燃料上限 → 同样结果，燃料耗尽确定性地陷入 `OutOfGas` 而非靠外部信号；只要把时钟与随机换成固定实现，重放就可重复。这是可重放性最强的形态，代价是负载受限（原生扩展、GPU、子进程是硬约束，见第 13 章）。

**层次 4：工具调用级（Agent 场景的现实解）**。记录每次工具调用的入参与输出，重放时不再推理，而用**记录下来的模型响应**驱动工具执行器。只要 harness 是唯一非确定源（第 5 章），整条 Agent 行为就可确定性回放，成本几乎为零。

**表：四条回放路线**

| 路线 | 保真度 | 常开可行性 | 主要失效模式 |
| --- | --- | --- | --- |
| 系统调用级（rr） | 逐指令 | 低（开销大、机器绑定） | 录制跨机器/内核不可移植 |
| 检查点分叉（CRIU/快照） | 状态一致，过程不保证 | 中（按任务采样） | 快照版本漂移导致不可恢复 |
| Wasm fuel | 强（能力接口封闭的前提下） | 高（燃料即预算） | 宿主机接口一旦放开时钟/随机就退化 |
| 工具调用重放 | 工具层一致，模型层不重算 | 高 | harness 之外存在非确定通道（直连网络、读时钟、竞争） |

### 18.3.2 LLM 非确定性的近似处理

想靠"固定 seed + temperature=0 再跑一遍"复现 Agent 行为，是不成立的假设。公开事实有三条：

1. vLLM 可复现性文档直说**默认不为复现牺牲性能**：离线模式要把调度变确定（`VLLM_ENABLE_V1_MULTIPROCESSING=0`）或开启批量不变性（batch invariance，beta），在线只能靠后者；即便如此也**只在同硬件、同版本下**复现。根因是浮点加法顺序随持续批处理（continuous batching）变化——求和顺序一变，末位比特就变（NeurIPS 2025 有量化分析）。
2. 托管 API 的 `seed` 是尽力而为（best effort），官方不保证跨请求完全一致；`system_fingerprint` 只能提示服务端模型/流水线是否变了，静默更新会无声破坏回放。
3. MoE 路由、算子融合、不同 GPU 型号都会引入差异；`temperature=0` 只消除采样随机性，不消除数值不确定性。

工程结论因此很干脆：**不要靠重新推理来复现**。把不确定性记录进收据，而不是试图消除它——收据里存 `model_id`、服务端指纹、采样参数（`temperature`/`top_p`/`seed`）、系统提示与消息历史摘要，重放只重放工具执行。换句话说，**把 LLM 当作外部不可信输入源**：它的不确定性由"被记录"处置，正如对待沙箱内时间戳。这把可证明性的重心从"模型是否可复现"移到"工具执行的输入输出是否可验证"——后者才是沙箱该负责的。

### 18.3.3 哈希链审计日志

哈希链（Hash Chain）是最低成本的防篡改结构：第 n 条记录的摘要覆盖第 n-1 条的摘要，改任意一条都要重算其后全部。规则要写死：

```text
hash[0] = 0…0                          # 创世值
hash[n] = SHA256( bytes(hash[n-1]) || canonical_json(record[n]) )   # record = seq/ts_ns/collector 信封 + event 正文
```

三个必须做对、也最容易做错的细节：

- **规范化序列化**。摘要要可重算，JSON 就必须键排序、去空白、统一 UTF-8；跨语言参考 RFC 8785（JCS）。同一份日志在 Python 与 Rust 下算出不同摘要，是这类系统最常见的"自我不一致"事故。
- **链头必须外部锚定**。哈希链只防"改中间"，**不防"删尾巴"**：截掉最后 1000 条，剩下的链完全自洽。解法是周期封印——把链头（或每 1000 条构成的 Merkle 树根）送进一个自己不能回撤的地方：透明日志、时间戳权威（RFC 3161 TSA）或 TEE 内签名。Lab 里这一步效果肉眼可见。
- **写入侧要真的只追加**。`O_APPEND` + 周期 `fsync` 只是第一步；更强的是 `chattr +a`、把日志属主交给独立 uid、采集进程与被观测对象不同权限域——否则链防住的是外部攻击者，防不住"能读到密钥的采集器"。

链再往上，是一条按信任成本递增的阶梯，也正是主线三的收口：

1. **HMAC 链**：采集器持有密钥，`hash[n] = HMAC_k(hash[n-1] || event)`。能防住"只能改文件、拿不到密钥"的攻击者；**不提供不可否认性**，因为任何能验证的人都有密钥，也能重算。
2. **批量签名 + Merkle 树**：每 N 条建树、用 Ed25519 签树根。验证方不需要写入能力，具备不可否认性；对外只出示 O(log n) 包含证明，不必交出整条日志。链负责便宜地追加，树负责便宜地证明。
3. **透明日志**：把树根写进公开、仅追加、可审计的日志，取回签名树头与包含证明（RFC 6962 是原型，Sigstore Rekor 是通用实现）。至此"运维偷偷删了一批日志"变成**可被第三方发现的公开事件**，而不只是内部纪律。
4. **TEE 内签名（远程证明）**：私钥只存在于可信执行环境（Trusted Execution Environment, TEE）内，硬件在证明报告（quote）里同时给出度量值（Measurement）。验证方得到的不是"我相信你的采集器"，而是"我验证了这个签名由某个度量的代码在某个硬件上产生"（第 10 章）。信任基（Trusted Computing Base, TCB）从"我方采集进程"缩小到"芯片厂商 + 已度量的固件/代码"。
5. **形式化验证**：从"没观测到越界"变成"不存在越界"。seL4、VeriWasm 在这一层，详见第 21 章。

这条阶梯的每一级都在**缩小 TCB**，而不是"多几条告警"——用它来判断该投哪一级，比按功能清单投要准。

### 18.3.4 执行收据（Execution Receipt）

收据是"一次沙箱执行"的可验证对外接口——把镜像、策略、证据、担保四类事实钉在一起：

```json
{
  "receipt_type": "sandbox.execution_receipt/v1",
  "sandbox_id": "sbx-7f2a91c4",
  "session": {
    "started_at": "2026-12-28T09:12:03.481Z",
    "ended_at": "2026-12-28T09:58:44.107Z",
    "end_reason": "policy_violation:frozen",
    "time_source": "collector-host-utc"
  },
  "subject": {
    "image_ref": "registry.internal/agent-runtime:2026.12",
    "image_digest": "sha256:9c1e…b4",
    "runtime": "firecracker-1.10.1",
    "kernel": "6.8.0-58-generic",
    "policy_digest": "sha256:4ab0…7d",
    "seccomp_profile_digest": "sha256:11f7…0a",
    "model": {
      "id": "claude-sonnet-4-5",
      "server_fingerprint": "sha256:31ab…",
      "sampling": {"temperature": 0.0, "top_p": 1.0, "seed": 42}
    }
  },
  "evidence": {
    "audit_chain_head": "sha256:5f66bb3871614697af17744248a006516295b79d0fb73dca224f4ad0a2215021",
    "audit_chain_len": 419072,
    "tool_calls_root": "sha256:c0ffee…",
    "filesystem_diff_digest": "sha256:77aa…",
    "output_digests": {
      "artifacts/report.md": "sha256:2b3c…",
      "artifacts/plot.png": "sha256:8de1…"
    },
    "event_counts": {"execve": 41, "openat_denied": 12, "connect_denied": 3, "collector_drops": 0}
  },
  "attestation": {
    "attestation_ref": "coco://quote/2026-12-28/sbx-7f2a91c4",
    "tee": "sev-snp",
    "measurement": "sha256:d41d…",
    "nonce": "b64:OQ…",
    "transparency_log": {
      "tree_head": "sha256:9a2f…",
      "inclusion_proof": ["sha256:44a1…", "sha256:0be7…"]
    }
  },
  "signature": {"alg": "Ed25519", "key_id": "collector-prod-eu-3", "value": "base64:uJ…"}
}
```

字段各自回答一个不可回避的问题：`image_digest`/`kernel`/`runtime`——跑的是什么、在哪跑；`policy_digest`——当时允许什么（防止事后主张"策略其实是那样"）；`audit_chain_head` + `audit_chain_len`——过程记录是否完整（`collector_drops` 让"没有告警"有量化含义）；`output_digests`——产出了什么；`attestation_ref`——谁担保，`nonce` 防止重放旧证明。结构与 in-toto/SLSA 的 provenance 同构：主体 + 断言 + 签名封装。

```mermaid
sequenceDiagram
  participant C as 采集器（宿主机）
  participant L as 哈希链存储（仅追加）
  participant M as 封印服务（Merkle 树）
  participant T as 透明日志 / TEE 签名
  participant V as 验证方
  C->>L: append(event, collector_ts, seq)，hash = H(prev ‖ event)
  C->>M: 每 N 条提交当前链头
  M->>T: 提交树根 + image/policy digest + nonce
  T-->>M: 签名树头 + 包含证明
  M->>V: 执行收据（含 output_digests 与 attestation_ref）
  V->>T: 用 nonce 重新请求证明，校验签名与度量值
  V->>L: 请求目标记录的包含证明，逐条重算摘要
  V->>V: 比对输出摘要 → 通过则接受该次执行的事实陈述
```

也必须写清收据**不能**证明什么：不证明行为语义正确（公式写错，收据照样成立）；不证明模型没被注入操纵（它只证明工具执行看到的内容）；当签名密钥与日志存储同机同权限时，它甚至不证明日志未被篡改——这正是下一节案例的落点。

## 18.4 动手实验

### Lab A：宿主机侧只针对一个沙箱抓 exec 行为

**环境**：Ubuntu 24.04 / Linux 6.8+，需要 root；`apt-get install -y bpfcc-tools bpftool docker.io`。要点是**内核内按 cgroup 过滤**：不是"抓全部再 grep"，而是让 BPF 只对被观测沙箱的 cgroup 出事件——这是几十个沙箱共存时唯一能常开的形态。

```bash
#!/usr/bin/env bash
# lab_a_cgroup_execsnoop.sh —— 宿主机侧只针对某一个沙箱 cgroup 抓 exec
set -euo pipefail

# 1) 起一个沙箱，拿到它的宿主机侧 cgroup 路径
CID=$(docker run -d --name sbx-demo --memory 256m --pids-limit 128 \
        registry.internal/agent-runtime:2026.12 \
        sh -c 'for i in 1 2 3; do cat /etc/passwd > /dev/null; whoami; sleep 1; done')
sleep 1
PID=$(docker inspect -f '{{.State.Pid}}' "$CID")
# cgroup v2：/proc/<pid>/cgroup 里 0:: 开头那一路就是它相对 cgroup 根的路径
CG="/sys/fs/cgroup$(awk -F: '/^0::/{print $3}' "/proc/${PID}/cgroup")"
echo "cgroup = ${CG}"

# 2) 建一张内核侧 cgroup id 白名单（bcc 工具的 --cgroupmap 查的就是这张表）
bpftool map create /sys/fs/bpf/sbx_set type hash key 8 value 8 entries 128 \
        name sbx_set flags 0
# cgroup id 的权威算法是 name_to_handle_at(2)（bcc 的 examples/cgroupid 即此）；
# cgroup v2 单层级下它等于该目录的 inode 号，故 stat 可直接取值
CGID=$(stat -c %i "${CG}")
# bpftool 要 8 字节小端十六进制，因此按字节逆序（x86_64 / aarch64 均为小端）
KEY=$(printf '%016x' "${CGID}" | sed 's/.\{2\}/&\n/g' | tac | tr '\n' ' ')
bpftool map update pinned /sys/fs/bpf/sbx_set key hex ${KEY} \
        value hex 00 00 00 00 00 00 00 00 update_flags any
echo "cgroup id = ${CGID}"

# 3) 只抓这个沙箱：exec / 文件打开 / 出站连接，三条独立流
sudo execsnoop-bpfcc  --cgroupmap /sys/fs/bpf/sbx_set -T -U
# 另开终端： sudo opensnoop-bpfcc  --cgroupmap /sys/fs/bpf/sbx_set
# 另开终端： sudo tcpconnect-bpfcc --cgroupmap /sys/fs/bpf/sbx_set
```

**预期输出**（`execsnoop-bpfcc -T -U` 的默认列，`COMM` 为新执行进程名，数值为示例；若加 `-M`，会在 `PID` 之后再追加一列 `PCOMM`，那是**父进程**命令名，不是新进程名）：

```text
TIME     UID  COMM             PID    PPID   RET ARGS
09:41:02 0    runc             31901  31888    0 runc init
09:41:03 0    sh               31918  31917    0 /bin/sh -c for i in 1 2 3; do cat /etc/passwd > /dev/null; whoami; sleep 1; done
09:41:03 0    cat              31919  31918    0 /bin/cat /etc/passwd
09:41:03 0    whoami           31920  31918    0 /usr/bin/whoami
09:41:04 0    cat              31921  31918    0 /bin/cat /etc/passwd
09:41:04 0    whoami           31922  31918    0 /usr/bin/whoami
```

**验证与观察**：

- 去掉 `--cgroupmap` 再跑一次，会看到整个宿主机的 `execve` 洪流——这就是必须内核内过滤的原因。
- `PPID` 一列直接给出进程树，不需要沙箱内任何配合；沙箱里 `kill` 掉什么都影响不了这份记录。
- 加 `-x` 看到失败的 `exec`（`RET=-1` 之类），"探测不可达路径"就是这类事件；`-q` 给参数加引号以免空参错位。
- 验证"自报不可信"：进容器执行 `bash -c 'exec -a totally-harmless /bin/cat /etc/passwd'`，`ARGS` 仍显示真实文件名——`argv[0]` 被换掉了，而内核记录的是 `execve` 的真实 filename 参数。
- 收尾：`rm -f /sys/fs/bpf/sbx_set`（bpftool 无 `unpin` 子命令，取消 pin 即删除 bpffs 下的该文件）；`docker rm -f sbx-demo`。

### Lab B：100 行哈希链审计日志（追加 / 验证 / 篡改检出）

**环境**：任意平台的 `python3`（仅标准库，无需 root）。存为 `audit_chain.py`。

```python
#!/usr/bin/env python3
"""单文件哈希链审计日志：追加 / 验证 / 封印锚点。约 100 行，仅依赖标准库。

链式规则:  hash[n] = SHA256( bytes(hash[n-1]) || canonical_json(record[n]) )
           record[n] = {seq, ts_ns, collector, event} —— 信封与正文一并入摘要，改任一个都破坏链。
封印动作:  seal 把当前链头写入 <log>.anchor，用于检出尾部截断（生产环境应送透明日志）。
"""
import argparse, hashlib, json, os, sys, time

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    """规范化序列化：键排序 + 去空白 + UTF-8 原样输出，Python 内自洽。
    跨语言可重算需遵循 RFC 8785（JCS，含数字格式与 Unicode 规范化），本 Lab 为简化实现。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def tail(path: str):
    """返回 (最后一行的 hash, 记录条数)；文件不存在即创世状态。"""
    lines = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
    if not lines:
        return GENESIS, 0
    return json.loads(lines[-1])["hash"], len(lines)


def compute_hash(prev: str, record: dict) -> str:
    """摘要覆盖链指针 prev 与记录 record（seq/ts_ns/collector/event）；信封入摘要后改时间戳或采集器同样破坏链。"""
    return hashlib.sha256(bytes.fromhex(prev) + canonical(record)).hexdigest()


def cmd_append(args) -> int:
    event = json.loads(args.event)
    if not isinstance(event, dict):
        print("event 必须是 JSON 对象", file=sys.stderr)
        return 2
    prev, count = tail(args.log)
    rec = {
        "seq": count + 1,
        "ts_ns": args.ts if args.ts is not None else time.time_ns(),
        "collector": args.collector or os.uname().nodename,   # 采集器身份；不采信沙箱内时钟与主机名
        "prev": prev,
        "event": event,
    }
    rec["hash"] = compute_hash(prev, {k: rec[k] for k in ("seq", "ts_ns", "collector", "event")})
    with open(args.log, "a", encoding="utf-8") as f:
        f.write(canonical(rec).decode() + "\n")
    print(f"appended seq={rec['seq']} hash={rec['hash'][:16]}…")
    return 0


def cmd_verify(args) -> int:
    if not os.path.exists(args.log):
        print(f"日志不存在: {args.log}", file=sys.stderr)
        return 2
    prev, checked = GENESIS, 0
    with open(args.log, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec["seq"] != checked + 1:
                print(f"BROKEN line {lineno}: seq 不连续（期望 {checked + 1}，实际 {rec['seq']}）—— 有记录被删除")
                return 1
            if rec["prev"] != prev:
                print(f"BROKEN line {lineno}: prev 指针与上一条 hash 不符 —— 前缀被整体替换")
                return 1
            expect = compute_hash(prev, {k: rec[k] for k in ("seq", "ts_ns", "collector", "event")})
            if expect != rec["hash"]:
                print(f"BROKEN line {lineno}: seq={rec['seq']} 记录（含时间戳、采集器）与 hash 不匹配")
                print(f"  期望 {expect}")
                print(f"  实际 {rec['hash']}")
                print("  → 该条记录被篡改（正文或信封字段任一）；其后所有条目的 hash 也随之对不上")
                return 1
            prev, checked = rec["hash"], checked + 1
    print(f"OK: {checked} 条记录，链完整，链头 {prev}")
    anchor = args.log + ".anchor"
    if not os.path.exists(anchor):
        print("NOTE: 无锚点文件，尾部截断无法检出（见 18.3 节 seal / 透明日志）")
        return 0
    sealed = open(anchor, encoding="utf-8").read().strip()
    if sealed != prev:
        print(f"WARNING: 链头与封印值不一致（封印 {sealed[:16]}… vs 当前 {prev[:16]}…）")
        print("  → 封印之后追加过记录又被删除，或尾部/整段被替换 —— 封印时刻的记录被截断")
        return 1
    print(f"ANCHOR OK: 封印链头匹配（{checked} 条为封印时刻的记录）")
    return 0


def cmd_seal(args) -> int:
    prev, _ = tail(args.log)
    with open(args.log + ".anchor", "w", encoding="utf-8") as f:
        f.write(prev + "\n")
    print(f"sealed head={prev} -> {args.log}.anchor")
    print("生产中该值应进入 append-only 透明日志或用签名密钥签名，而不是只落在同一台机器上")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="哈希链审计日志")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("append", help="追加一条事件")
    a.add_argument("--log", required=True)
    a.add_argument("--event", required=True, help="JSON 对象")
    a.add_argument("--ts", type=int, default=None, help="采集侧纳秒时间戳，默认 time.time_ns()")
    a.add_argument("--collector", default=None, help="采集器身份，默认取本机主机名 os.uname().nodename")
    a.set_defaults(fn=cmd_append)
    v = sub.add_parser("verify", help="校验整条链 + 锚点")
    v.add_argument("--log", required=True)
    v.set_defaults(fn=cmd_verify)
    s = sub.add_parser("seal", help="封印当前链头")
    s.add_argument("--log", required=True)
    s.set_defaults(fn=cmd_seal)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
```

**第一步：追加一条沙箱生命周期的完整轨迹**

```bash
rm -f audit.jsonl audit.jsonl.anchor
A() { python3 audit_chain.py append --log audit.jsonl --collector host-a --ts "$1" --event "$2"; }
A 1766000000000000000 '{"type":"sandbox.start","sandbox_id":"sbx-7f2a","image_digest":"sha256:9c1e…b4","policy_digest":"sha256:4ab0…7d"}'
A 1766000012000000000 '{"type":"exec","pid":4122,"comm":"python3","argv":["python3","run.py"],"cgroup_id":2814}'
A 1766000013000000000 '{"type":"openat","pid":4122,"path":"/app/data/input.csv","flags":["O_RDONLY"],"result":0}'
A 1766000047000000000 '{"type":"openat","pid":4122,"path":"/etc/shadow","flags":["O_RDONLY"],"result":-13}'
A 1766000047500000000 '{"type":"connect","pid":4122,"daddr":"169.254.169.254:80","verdict":"deny"}'
A 1766000047600000000 '{"type":"sandbox.destroy","reason":"policy_violation"}'
python3 audit_chain.py verify --log audit.jsonl
cp audit.jsonl audit.jsonl.pristine   # 存一份干净副本，供后续各篡改演示各自复原
```

```text
appended seq=1 hash=9ea223dd5cffe213…
appended seq=2 hash=ce900bae33f2fd67…
appended seq=3 hash=4a770021d56ccf84…
appended seq=4 hash=97758e78970c6c3b…
appended seq=5 hash=044e439d689fa5a1…
appended seq=6 hash=fb520af7544bc374…
OK: 6 条记录，链完整，链头 fb520af7544bc374c2b287806c7398d0e60e9f558da9eeb39591ab15c3246633
NOTE: 无锚点文件，尾部截断无法检出（见 18.3 节 seal / 透明日志）
```

**第二步：篡改中间一条正文（把第 4 条的 `/etc/shadow` 改成 `/etc/hostname`，只动 event，不碰 hash 与信封）**

```bash
cp audit.jsonl.pristine audit.jsonl
python3 -c 'import json;p="audit.jsonl";L=open(p).read().splitlines();r=json.loads(L[3]);r["event"]["path"]="/etc/hostname";L[3]=json.dumps(r,sort_keys=True,separators=(",",":"));open(p,"w").write("\n".join(L)+"\n")'
python3 audit_chain.py verify --log audit.jsonl
```

```text
BROKEN line 4: seq=4 记录（含时间戳、采集器）与 hash 不匹配
  期望 6ce356bcaf6f1a5b1305f49db7258c5cb058a8458bec5d7f12a7a6dc8fc47145
  实际 97758e78970c6c3b977ec86c13ae6c7eed74d8363609b6814766b3aa4e1f7e0d
  → 该条记录被篡改（正文或信封字段任一）；其后所有条目的 hash 也随之对不上
exit=1
```

**第三步：只改信封里的时间戳（把第 4 条 `ts_ns` 往后拨 1 纳秒，正文、hash、prev 都不动）**

```bash
cp audit.jsonl.pristine audit.jsonl
python3 -c 'import json;p="audit.jsonl";L=open(p).read().splitlines();r=json.loads(L[3]);r["ts_ns"]=1766000000000000001;L[3]=json.dumps(r,sort_keys=True,separators=(",",":"));open(p,"w").write("\n".join(L)+"\n")'
python3 audit_chain.py verify --log audit.jsonl
```

```text
BROKEN line 4: seq=4 记录（含时间戳、采集器）与 hash 不匹配
  期望 f7db63b5eeae2d333038995501abdc73a343032fa76b3c635b8364ac7c0ed4bd
  实际 97758e78970c6c3b977ec86c13ae6c7eed74d8363609b6814766b3aa4e1f7e0d
  → 该条记录被篡改（正文或信封字段任一）；其后所有条目的 hash 也随之对不上
exit=1
```

**第四步：封印后截断尾部（模拟"只删最后一条"）**

```bash
cp audit.jsonl.pristine audit.jsonl
rm -f audit.jsonl.anchor
python3 audit_chain.py seal --log audit.jsonl          # 封印在第 6 条之后的链头
head -n 5 audit.jsonl > tmp && mv tmp audit.jsonl      # 攻击者删掉最后一条
python3 audit_chain.py verify --log audit.jsonl
```

```text
sealed head=fb520af7544bc374c2b287806c7398d0e60e9f558da9eeb39591ab15c3246633 -> audit.jsonl.anchor
OK: 5 条记录，链完整，链头 044e439d689fa5a11347a513cafcbc2ba988822222466923670c6b747e191c6a
WARNING: 链头与封印值不一致（封印 fb520af7544bc374… vs 当前 044e439d689fa5a1…）
  → 封印之后追加过记录又被删除，或尾部/整段被替换 —— 封印时刻的记录被截断
exit=1
```

**读这四段输出**：第二步改正文、第三步改信封里的时间戳——因为摘要覆盖了 `seq/ts_ns/collector/event` 整个记录，两者都会破坏链被当场抓出；若只对 `event` 正文求摘要，第三步改 `ts_ns` 就悄无声息地通过了。第四步才是要点：删尾后的 5 条记录**自身完全自洽**（`OK: 5 条记录，链完整`），单看文件毫无破绽，只有外部锚点说得出"这里少了一条"。把 `seal` 的落盘目标换成透明日志或 TEE 签名，就是阶梯的第 3、4 级。

## 18.5 案例复盘：遥测生产者被入侵，与一个时钟陷阱

### 案例一：SolarWinds SUNBURST（2020，公开事实）

时间线（均为公开披露内容）：2020 年初 SolarWinds 构建环境被入侵（构建环节的植入追踪为 SUNSPOT）；2020 年发布的若干 Orion Platform 版本（受影响版本：2019.4 HF5、2020.2 RC1/RC2、2020.2、2020.2 HF1；修复版本为 2019.4 HF6 与 2020.2.1 HF2，均于 2020 年 12 月发布）中，正常组件 `SolarWinds.Orion.Core.BusinessLayer.dll` 被植入后门（SUNBURST，别名 Solorigate）；后门在程序集文件最后写入时间之后 12–14 天才活动（阈值随机取值），先用 DNS 查询算法生成的域名、以 A 记录应答决定后续行为，再以 HTTPS 连命令控制端（公开披露的域名以 CISA AA20-352A 与微软分析为准，其中 `avsvmcloud.com` 报道最充分），并通过 DNS 应答下发指令；应答中落在特定网段的地址即为终止开关，会阻止后门再次执行（配置键 `ReportWatcherRetry`）。2020 年 12 月 13 日 FireEye 公开 Sunburst，CISA 随后发布 MAR-10318845-1 与 AR21-039A；事后统计有上万个 Orion 实例拉取了被污染版本，含多家美国政府机构与大型企业。

三条与本章逐条对应的教训：

1. **遥测生产者本身就是被入侵组件**。Orion 是装在客户环境里的监控平台——用本章的话说，它就是"跑在被观测域内的探针"。被植入后门之后，它写的日志、它报的指标、它做出的"一切正常"判断全部失去证据资格。这正是 18.1.1 判据的历史注脚，而沙箱内的审计代理与当年的监控 agent 在信任结构上处于同一位置。
2. **攻击者把观测规避编进策略**。SUNBURST 先探测环境特征（含安全产品进程是否存在）再决定是否激活，并内置远程终止开关。这类"知道被观察就换行为"今天在 Agent 场景重现：注入载荷会先检查是否在 CI、是否在容器、有没有调试器。架构结论是：**被动、外部、不可卸载的观测**比"让被观测者自报"更难规避——上报逻辑是代码，能被条件分支跳过；`execve` 是内核事件，绕不过去。
3. **签名证明身份，不证明行为；密钥的位置决定审计的可信上限**。植入 DLL 带着合法数字签名，签名只说明"由该私钥持有者发布"，对"是否被篡改"无话可说——动手篡改的正是私钥可达的那个构建环境。搬回沙箱：**若收据的签名密钥与它能签名的审计日志同机同权限域，这条链的保护强度等于零**。这就是阶梯终点是"密钥在 TEE 内、树根进透明日志"而非"再加一层校验和"的理由。

### 案例二：被容器内时钟误导的取证（机制推演，非具体事件）

以下不是真实事件复述，而是 18.1.5 那组机制的必然后果——触发条件在生产上极常见。

前提：一个用 `--privileged` 起跑的沙箱（为了跑某个需要 `CAP_SYS_TIME` 的遗留测试），采集器同时采纳宿主机 eBPF 事件（宿主机时钟）与容器内应用日志（容器时钟），关联分析器只保留任务窗口 `[T0, T1]` 内的事件。

剧本：沙箱内进程执行一次 `clock_settime(CLOCK_REALTIME, &t)`，把全局墙钟向后拨两小时，随后完成凭据读取与外联。分析器看到的容器日志时间戳落在 `T1` 之后两小时，被窗口过滤直接丢弃；宿主机侧事件出现 2 小时跳变，被当成"NTP 校正抖动"抹平。最终报告：任务窗口内未发现异常外联。

三个环节各自都"没错"，错在一个设计假设：**同一逻辑事件的两个时间戳可以互相校准**。修复三条：

- 时间戳由采集器单点赋值，容器内时间只作 `producer_ts` 参考；事件关联用 `seq` + 容差，不用墙钟判先后；
- `clock_settime`/`settimeofday` 当一等公民事件：`auditctl` 规则、seccomp 拒绝（第 4 章）或 LSM 直接拒绝——最省事的是根本不给 `CAP_SYS_TIME`；
- 采集侧对"时间倒退/跳变"本身告警：2 小时跳变应当是 CRITICAL，而不是一次抖动。

它对应第 2 章里最容易被忽略的一类失效：**遏制成功、证明失败**。沙箱没逃逸、宿主机没事，但组织对"里面发生了什么"得到了错误答案——而这恰恰是安全团队最需要正确答案的场合。

## 架构权衡与选型建议

**表：三档配置的取舍**

| 维度 | 单用户本地 Agent | 多租户执行平台 | 强合规 / 高保证 |
| --- | --- | --- | --- |
| 遥测 | harness 日志 + 文件差异 + 代理 | 宿主机 eBPF（Tetragon/Falco）+ 代理 + 控制面 | 同左 + auditd 留痕 + 丢弃计数核算 |
| 阻断 | seccomp/Landlock 静态规则 | LSM-BPF 内核内阻断 + cgroup 冻结 | 同左 + 出站白名单在网关卡死 |
| 证据 | 结果工件 + 任务日志 | 哈希链 + 周期封印 + 执行收据 | 链 + Merkle 封印 + 透明日志 + TEE 证明 |
| 回放 | 无 | 快照/检查点存 7 天 | 全量快照留存 + 工具调用级重放 |
| 成本形态 | 近零 | CPU/磁盘随事件率线性增长 | 证明链路 + 密钥治理，人力为主 |
| 何时不值得 | 一次性只读任务 | 内部可信工具、无密钥环境 | 无外部验证方时，TEE 属过度设计 |

**什么时候不要上完整可观测性**（这条比上一条更有用）：

- **一次性只读任务**（读代码、跑单测、无凭据无外站）：结果校验比过程留痕更值，留 harness 日志 + 差异清单即可。
- **Wasm 短任务**：燃料上限 + 能力化接口已是强保证，再加宿主机 eBPF 属重复投资。
- **没有外部验证方就上 TEE**：远程证明的价值来自"有第三方需要被你说服"；没有它就只需签名链，而 TEE 会把运维复杂度推高一档（度量基线、报告校验、固件撤回目录）。
- **反过来必须上全套的触发条件**：沙箱内存在真实凭据；存在白名单之外的可达网络；执行结果会被外部主张有效（合同、合规、赔付）。

一句话结论：**遥测的位置决定它能不能被采信，响应的分级决定它会不会被真正启用，证明的层级决定有多少人不需信任你也能接受结论。**

## 本章小结

- 观测组件的信任域必须真包含被观测进程的权限域；沙箱内探针的"空集"没有信息量——`LD_PRELOAD` 可绕、守护进程可杀、套接字可卸，凡进程自报的字段只能当提示。
- 宿主机侧 eBPF 是性价比最高的强制观测点：`bpf_get_current_cgroup_id()` 给出竞态安全的沙箱身份，LSM 钩子给出内核已解析的路径并可拒绝（KRSI，Linux 5.7+），而"丢弃计数"决定"没有告警"值多少钱。
- Falco 强在规则生态、弱在无阻断；Tetragon 把选择器下推内核并可 `Sigkill`；auditd 提供沙箱看不见的落盘与 `auditctl -e 2` 不可变配置——三者占据不同响应延迟档位。
- 控制面（意图）、数据面（行为）、状态面（结果）三源对齐的价值在于**制造不一致**：3 次 `exec` API 对上 41 次 `execve` 是一条待查线索，与敏感读共现才坐实越界。
- 冻结用 `cgroup.freeze` 而非 `SIGSTOP`（后者会被 ptrace 观察到、`SIGCONT` 可被捕获，而 freezer 对被冻结者不可见且递归整棵子树），且冻结不停网络；取证顺序不可逆——先 `/proc` 只读采集再谈 CRIU 或快照，`unlink` 过的文件仍能从 `/proc/<pid>/fd/N` 取回。
- Agent 的特有失控要跨事件才看得见：`argv` 模板重复率抓死循环，删除速率抓破坏性命令，`fresh-binary-exec` 抓投毒安装，敏感读 + 编码 + 首次目的地外联的三段式抓注入驱动的外泄。时间戳必须采集器单点赋值、排序靠 `seq` 不靠墙钟；`CAP_SYS_TIME` 是宿主机级风险，`clock_settime` 本身就该是告警。
- 哈希链只防改中间、不防删尾巴：链 + 外部锚点（Merkle 封印 / 透明日志 / TEE 签名）才构成证明；LLM 的非确定性（`seed` 的尽力而为语义、持续批处理改变浮点求和顺序）应当**被记录进收据**而不是被消除。主线三的阶梯——日志 → 签名日志 → 透明日志 → TEE 远程证明 → 形式化验证——每一级都在缩小可信计算基，而不是多加几类告警；SolarWinds 给出了理由：当遥测生产者与签名密钥同属被入侵域时，链再长也不产生信任。

下一章预告：第 19 章把全书前六篇收进一个可跑的引擎——声明式沙箱策略、Namespace + `pivot_root` + Cgroups v2 隔离器、Landlock + seccomp 加载器、透明代理与占位符凭据、以及本章的采集器与熔断器作为模块四落地，再通过可插拔 `SandboxDriver` 对接进程、Firecracker 与 Wasmtime 三种后端，最后用一套自动化红队验收套件逐项验证"被拦下且留下了完整审计记录"。

## 延伸阅读

- **bcc `docs/special_filtering.md`**（iovisor/bcc）—— 读 `--cgroupmap`/`--mntnsmap` 如何在内核里用 BPF map 表达 cgroup 集合，以及 `examples/cgroupid` 用 `name_to_handle_at(2)` 取 cgroup id。
- **Linux 内核文档 `cgroup-v2`（`cgroup.freeze`）与 `cgroup-v1/freezer-subsystem`** —— 读"为什么 `SIGSTOP`/`SIGCONT` 不足以冻结任务"的原始论证（含嵌套 `bash` 与 `gdb` 两个反例）与 `FREEZING`/`FROZEN` 迁移。
- **Falco `falco_rules.yaml` 的 sensitive files 规则族**（falcosecurity/rules）与 **Tetragon 文档 `Tracing Policy`/`Selectors`/`Enforcement`** —— 前者读 list/macro/rule 组合与压误报的代价，后者读各钩子适用面与 `Sigkill`/`Override`/`NotifyEnforcer` 动作语义。
- **CISA MAR-10318845-1.v1（AR21-039A）与 Mandiant《SUNBURST Additional Technical Details》** —— 读潜伏判据、DNS 决策通道与终止开关；本章案例一的事实来源。
- **Sopena et al.,《Record-and-Replay of Program Execution》, ACM Queue 2013；及 rr-debugger/rr README** —— 读确定性回放对"非确定性输入"的定义与硬件/内核前提。
- **vLLM《Reproducibility》/《Batch Invariance》文档**与《Understanding and Mitigating Numerical Sources of Nondeterminism in LLM Inference》(NeurIPS 2025) —— 读 `temperature=0` 为何不确定，及复现保证的边界。
- **RFC 6962（Certificate Transparency, 2013）、in-toto / SLSA provenance 与 Sigstore Rekor 文档** —— 读签名树头与包含证明，以及"主体 + 断言 + 签名封装"的收据结构。

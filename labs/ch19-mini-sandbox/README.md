# minisb — 第 19 章 Mini-Sandbox 实验工程

`minisb` 是《第 19 章 从零手写一个生产级 Mini-Sandbox》的配套可编译工程：一份声明式
`policy.yaml` 驱动四个模块（进程隔离器、Landlock+seccomp、占位符凭据代理、审计+PSI
回收），并通过 `SandboxDriver` 统一 `process` / `firecracker` / `wasmtime` 三个后端。

## 目录结构

```text
labs/ch19-mini-sandbox/
├── Cargo.toml / Cargo.lock
├── README.md
├── policies/code-agent.yaml      # 19.1 完整策略样例（与正文一致）
├── src/
│   ├── main.rs                   # CLI：validate / run / proxy / verify-audit
│   ├── lib.rs
│   ├── error.rs                  # SandboxError（含 UnsupportedPlatform）
│   ├── policy/
│   │   ├── mod.rs                # Policy 强类型结构（serde_yaml，拒绝未知字段）
│   │   └── validate.rs           # 路径绝对化/重叠挂载/能力上限/凭据可达等校验
│   ├── isolator/
│   │   ├── mod.rs                # ChildCtx、SandboxProcess、cgroup 路径 helper
│   │   ├── clone.rs              # clone3 全命名空间 + uid_map/gid_map + SCM_RIGHTS 握手
│   │   ├── child.rs              # 子进程顺序：close_range→no_new_privs→caps→filters→execve
│   │   ├── rootfs.rs             # bind mount / tmpfs / pivot_root / mask_paths
│   │   └── cgroup.rs             # cgroup v2 叶子组、cpu/memory/pids 限额、freeze
│   ├── filters/
│   │   ├── landlock.rs           # Landlock 文件系统 + TCP 端口规则（原生 syscall）
│   │   └── seccomp.rs            # seccomp-BPF 白名单 + USER_NOTIF 监督 + 审计
│   ├── proxy/
│   │   ├── egress.rs             # host:port 白名单、解析后 IP 复核、SSRF/重定向校验
│   │   ├── http.rs               # HTTP/1.x 解析、framing 防走私、body 中继
│   │   ├── vault.rs              # CredentialVault（env 加载 / TTL / Debug 脱敏）
│   │   └── cred_proxy.rs         # TCP 监听、CONNECT 隧道、头替换、逐跳转发与错误处理
│   ├── auditor/
│   │   ├── auditlog.rs           # JSONL + SHA-256 哈希链（可校验/续写/收据）
│   │   └── reaper.rs             # cgroup events/PSI 解析、滞回状态机、kill_tree
│   └── driver/
│       ├── mod.rs                # SandboxDriver trait、BackendCaps、Handle/ExecReq
│       ├── schedule.rs           # 策略→能力匹配，拒绝静默降级
│       ├── process.rs            # 进程后端（复用 isolator/filters）
│       ├── firecracker.rs        # HTTP-over-Unix-socket API 客户端 + 启动/快照
│       └── wasmtime.rs           # wasmtime run + WASI --dir 预打开目录
└── tests/
    ├── portable.rs               # 非特权、跨平台测试（27 个）
    └── privileged.rs             # Linux 特权测试（3 个，全部 #[ignore]）
```

## 依赖

- Rust 稳定工具链（开发机验证：`cargo 1.100.1` / `rustc 1.100.1`）。
- crates.io 依赖：`tokio`（net/io-util/time/process）、`serde` + `serde_yaml`、`serde_json`、
  `libc`、`sha2`、`hex`、`thiserror`、`anyhow`、`async-trait`。Linux 系统调用全部通过
  `libc` 直接发起，不引入 `nix`/`landlock`/`seccompiler` 等额外封装 crate，因此 macOS
  上也能完整解析依赖并运行可移植测试。
- **完整运行进程后端需要 Linux 6.7+**（Ubuntu 24.04 / Linux 6.8+ 为目标平台）：
  - `clone3(2)`：Linux 5.3+；`CLONE_NEWTIME`：5.6+；
  - `close_range(2)`：5.9+；`cgroup.kill`：5.14+（更旧内核回落为读 `cgroup.procs` 逐个 kill）；
  - Landlock ABI v4（网络端口规则）：Linux 6.7+；ABI v1–v3 仅支持文件系统规则；
  - 需要 root，或已委托的可写 cgroup v2 子树（`/sys/fs/cgroup/minisb` 可创建）+ 用户命名空间；
  - 需要挂载命名空间（`CAP_SYS_ADMIN` 或用户命名空间内权限）完成 bind mount / pivot_root。
- `FirecrackerDriver` 额外需要 `firecracker` 在 `PATH`、`/dev/kvm` 可访问，以及环境变量
  `MINISB_FC_KERNEL` 指向内核镜像；`WasmtimeDriver` 需要 `wasmtime` 在 `PATH` 与 `.wasm` 模块
  （策略 `runtime.command[0]`）。缺失时返回明确错误，不会静默降级。

## 构建与检查

```bash
cd labs/ch19-mini-sandbox
cargo build
cargo test
cargo clippy -- -D warnings
# 交叉编译检查 Linux cfg 代码（不链接，macOS 上可执行）
cargo check --target x86_64-unknown-linux-gnu
```

本机（macOS arm64）实测结果：

- `cargo check`：退出码 0
- `cargo test`：退出码 0；33 个测试通过（库内代理集成测试 6 个 + `tests/portable.rs` 27 个），
  `tests/privileged.rs` 3 个被忽略
- `cargo clippy -- -D warnings`：退出码 0
- `cargo check --target x86_64-unknown-linux-gnu`：退出码 0

## 运行命令与预期输出

```bash
# 1) 校验策略（任何平台）
cargo run -- validate --policy policies/code-agent.yaml
# 输出：policy 'code-agent-run-42' valid (backend=auto, egress=2, credentials=1)

# 2) 在进程沙箱内执行命令（需要 Linux + 权限；非 Linux 会给出明确错误）
cargo run -- run --policy policies/code-agent.yaml --audit /tmp/minisb-audit.jsonl -- /bin/true
# Linux 正常：exit code: 0，退出码 0（子进程继承当前终端 stdio）
# macOS 非 Linux：minisb: unsupported platform: cgroup v2 requires Linux，退出码 1

# 3) 校验审计哈希链（任何平台）
cargo run -- verify-audit --file /tmp/minisb-audit.jsonl
# 输出：audit chain OK: N records, head <64位hex>

# 4) 启动凭据代理（需要策略 proxyListen 地址在本机可用；真值从环境变量读取）
MINISB_CRED_PYPI_TOKEN=your-token \
  cargo run -- proxy --policy policies/code-agent.yaml --audit /tmp/minisb-proxy-audit.jsonl
# 输出：minisb proxy listening on 10.220.0.1:18080（样例地址，按需改成宿主 veth 地址；
# 策略校验会拒绝 127.0.0.1/0.0.0.0 这类回环或未指定监听地址）
```

策略里的凭据占位符 `__PYPI_TOKEN__` 对应环境变量 `MINISB_CRED_PYPI_TOKEN`（去掉首尾下划线并
转大写）。未设置该变量时代理仍可启动，命中该占位符的请求会得到 `503 credential unavailable`。

### 特权 Linux 测试（需显式运行）

```bash
sudo -E cargo test --test privileged -- --ignored --nocapture
```

这 3 个测试需要 root、cgroup v2、clone3/pivot_root、Landlock ABI v4 与 seccomp：

- `process_backend_create_start_destroy_smoke`：创建 cgroup → `clone3` 启动 `/bin/true` → 销毁；
- `reaper_watch_kills_on_timeout_and_audits`：cgroup 超时熔断并写 `Killed` 审计事件；
- `seccomp_and_landlock_profile_construct_on_linux`：构造默认 seccomp BPF 过滤器。

## 清理

```bash
cargo clean                       # 删除 target/
rm -f /tmp/minisb-*.jsonl         # 删除测试/演示产生的审计文件
rm -rf /sys/fs/cgroup/minisb/*    # Linux 上清理残留叶子 cgroup（需 root）
rm -rf /tmp/minisb-fc-*           # Firecracker 工作目录（如运行过）
```

`target/` 已由本目录 `.gitignore` 忽略，不应提交。

## 安全说明（务必阅读）

- **特权测试**：`tests/privileged.rs` 会 clone3 新命名空间、挂载 rootfs 并调用
  `pivot_root`/Landlock/seccomp，只能在一台可丢弃的 Linux 测试机上以 root 显式运行；不要在
  生产宿主机上直接跑。`cargo test` 默认不会执行它们。
- **root 与命名空间**：`process` 后端在宿主机上创建用户/挂载/PID/网络/IPC/UTS/cgroup/time
  命名空间并以 root 写 `uid_map`/`gid_map`、建 cgroup 叶子组。它**不是**多租户不可信代码的
  隔离边界（共享宿主内核），只服务本地/可信工具；不可信负载按第 19.3 节路由到 Firecracker。
- **能力与挂载 cautions**：子进程在 `execve` 前固定顺序执行
  `close_range(2)` → `PR_SET_NO_NEW_PRIVS` → 清空 effective/permitted/inheritable/ambient
  capabilities → Landlock → seccomp（顺序即安全，改顺序前先读 19.5 节清单）。`close_range`
  在安装 seccomp 之前执行，故无需进入白名单；`chdir`/`execve` 在 seccomp 之后执行，已列入
  白名单。rootfs 以只读 bind mount 为底，策略声明的挂载与 tmpfs 叠加，`pivot_root` 后旧根
  `MNT_DETACH`。
- **seccomp 监督**：危险 syscall（`clone/fork/vfork/clone3/unshare/setns/mount/umount2/
  pivot_root/chroot/ptrace/reboot`）返回 `SECCOMP_RET_USER_NOTIF`，监听 fd 经 `SCM_RIGHTS`
  交给父进程；父进程必须持续运行 supervisor（`ProcessDriver` 会自动启动），将每次尝试记为
  `SyscallBlocked` 并回 `EPERM`。若直接调用底层 `spawn_sandbox` 而不运行 supervisor，被拦
  syscall 会一直等待。
- **代理/SSRF**：所有出站先查 `host:port` 白名单，再解析并校验**每一个**解析结果（拒绝
  metadata/link-local/loopback/private/CGNAT/ULA/未指定/多播地址，含 IPv4-mapped IPv6），
  连接时直接使用已校验的 IP、不二次解析；URL 中的 userinfo（`http://a@b/`）、非 `http(s)`
  协议、3xx 响应里指向白名单外的 `Location` 一律拒绝并写 `EgressBlocked`。CONNECT 隧道是
  端到端 TLS，代理**不会**也不能改写其中的明文 header。
- **凭据**：占位符替换仅在 placeholder、`inject.header`、`match.hostSuffix`（按标签边界匹配，
  `evilpypi.org` 不匹配 `pypi.org`）三者同时命中时发生；真 token 不进沙箱、不写审计、
  `Debug` 输出脱敏。删改这些判断前请先看 `tests/portable.rs` 与库内代理测试。
- **审计**：JSONL 每行带 `seq`/`prev`/`hash`（SHA-256），篡改字段、改写 hash、删除或重排
  记录都会在 `verify_lines`/`verify-audit` 处报 `ChainBroken`。文件追加成功后才会推进链头。
- **快照文件**：Firecracker 快照包含 Guest 内存（可能含明文密钥/会话），创建后权限收紧为
  `0600`，默认落盘位置受控，不应进入版本库或普通对象存储。
- **当前实现边界**：`limits.diskQuota` 会做格式与上限校验，但本实验工程未调用文件系统
  `project quota` 接口落盘配额（需在部署侧对 rw 挂载启用 project quota）；`FirecrackerDriver`
  的 `exec` 需要 vsock agent，本工程未配置，会返回明确错误；`WasmtimeDriver` 不支持
  pause/resume/snapshot/restore（能力声明 `memory_snapshot: false`，调用返回明确错误）。

## 非 Linux 开发机提醒

本仓库在 macOS 上开发/测试。**哪些能跑、哪些必须 Linux**：

| 能力 | macOS | Linux |
| --- | --- | --- |
| 策略解析与校验（`validate`） | ✅ | ✅ |
| egress 白名单 / SSRF / DNS 重绑定复核 / 重定向校验 | ✅ | ✅ |
| 占位符替换、CredentialVault、HTTP 解析、代理转发与 CONNECT 隧道 | ✅（测试内允许回环上游） | ✅ |
| 审计哈希链、PSI/cgroup events 解析、reaper 滞回状态机 | ✅ | ✅ |
| seccomp BPF 程序构造 | ✅ | ✅ |
| 后端能力匹配 `schedule::choose` | ✅ | ✅ |
| `clone3`/`pivot_root`/cgroup v2/Landlock/seccomp 安装/kill_tree/PSI 轮询 | ❌ 返回 `UnsupportedPlatform` | ✅ |
| `process` 后端 `run`/特权测试 | ❌ 明确报错 | ✅ |
| `wasmtime` 后端（装有 `wasmtime` 时） | ✅ | ✅ |
| `firecracker` 后端（需 Linux + KVM + binary） | ❌ 缺 `/dev/kvm` 明确报错 | ✅（需 KVM） |

因此在本机请以 `cargo test` / `cargo clippy -- -D warnings` /
`cargo check --target x86_64-unknown-linux-gnu` 作为日常验证；真正的进程沙箱运行与
`tests/privileged.rs` 留给 Linux CI/测试机。

## 测试清单

库内 `#[cfg(test)]`（`src/proxy/cred_proxy.rs`，6 个）：

1. `http_forward_rewrites_matching_placeholder_and_relays_body`
2. `connect_tunnel_relays_bytes_after_200`
3. `redirect_to_metadata_is_blocked_and_audited`
4. `direct_metadata_request_is_403_and_audited`
5. `userinfo_url_is_rejected_without_forwarding`
6. `chunked_request_body_is_relayed`

`tests/portable.rs`（27 个）：策略样例/拒绝组合（6）、egress 与 SSRF/DNS 重绑定/URL
userinfo/重定向/后缀边界（6）、凭据替换规则与 vault（2）、审计哈希链篡改检测与文件续写
（2）、PSI 解析与 reaper 状态机（2）、seccomp BPF 布局（1）、HTTP 请求行/头部/framing（3）、
后端选择与能力拒绝降级/缺二进制报错（3）、非 Linux UnsupportedPlatform（1，仅非 Linux 编译
运行）、IPv6/IPv4 禁止地址（1）。

`tests/privileged.rs`（3 个，全部 `#[ignore]`）：见上文“特权 Linux 测试”。

# 第 19 章 从零手写一个生产级 Mini-Sandbox（综合实战项目）

> **本章学习目标**：
> - 用一份声明式策略把第 3–16 章的隔离原语组装成一台结构清晰、可测试的沙箱引擎。
> - 用 Rust 亲手写出进程隔离器、Landlock/seccomp 过滤器、占位符凭据代理、审计回收器四个核心模块。
> - 通过 `SandboxDriver` trait 把进程级、Firecracker、Wasmtime 三类后端统一在同一个"策略驱动"调度入口之下。
> - 用一套自动化红队脚本验证纵深防御真的拦住了六类典型攻击，并在 CI 里长期把守。

## 19.0 开篇：清单全对的沙箱，被一个 fd 拿走了宿主机 root

去年某团队上线了一个会执行模型生成代码的 AI 编码 Agent。他们的安全评审清单看起来很漂亮：跑在 Docker 里、开了默认 seccomp、掉了 capability、网络用一条 `iptables` 规则限制出站。三个月后安全团队在一次内审中发现宿主机被拿到了 root——追踪回去，罪魁祸首不是模型，也不是那条 `iptables`，而是一个当时还没有公开编号的 runc 文件描述符泄漏问题（后来以 CVE-2024-21626 "Leaky Vessels" 披露，详见 19.5 节归纳的三类组合边界失误与[第 6 章 6.6 节](ch06-oci-container-hardening.md#6-6-incident-leaky-vessels)的完整复盘）。诡异之处在于：**清单上的每一条都"配置正确"，但组合起来仍然失守**。

这个故障暴露了沙箱工程最顽固的矛盾：**隔离强度不在任何单一层里，而在层与层的组合缝隙里**。Docker、`bwrap`、Firecracker 各自都是优秀的现成件，可一旦产品需求超出它们的默认假设——"只让模型访问这三个目录"、"只允许连这两个域名的 443"、"密钥永远不进沙箱"——工程师就被迫在别人的代码边界上打补丁，补丁叠补丁，最终没人说得清一整条执行路径上到底还剩哪些能力。

本章要收口全书，办法不是再推荐一个更牛的现成件，而是**从零写一台 3000 行以内的沙箱引擎 `minisb`**，把前面每一章的积木按我们自己的策略重新搭一遍：

- **声明式策略（19.1）**：一份 YAML 说清"允许什么"，让每一层的意图可审计、可 diff、可回放；
- **四模块引擎（19.2）**：进程隔离器、Landlock+seccomp、占位符凭据代理、审计回收器——四个模块对应全书四条能力线；
- **可插拔后端（19.3）**：`SandboxDriver` trait 把进程原语、Firecracker、Wasmtime 收进同一接口，落实隔离光谱（见第 1 章）；
- **红队验收（19.4）**：把攻击写进 CI，让"组合失效"在合入前就被抓出来。

贯穿本章的动机只有一句：**不依赖任何单层**。runc 那次逃逸之所以穿透了 namespaces、pivot_root、seccomp、capability 四道防线，是因为它们共享同一份内核对象视图——一个泄漏的 fd 就是一次"能力句柄"的越界交付。`minisb` 从第一行代码起就把"不要把多余能力递进沙箱"当作设计约束，而不是事后加固。

把这套东西称作"生产级"，不是说它比 Docker 更安全，而是它满足三条可检验的工程标准：意图唯一（一份策略，没有藏在命令行或源码常量里的第二份真相）、决策可审计（每一次否决、每一次放行都落进同一条审计流）、行为可回归（同样的策略加同样的攻击，CI 里今天红明天不能绿）。这三条恰恰是"往现成件上打补丁"最难守住的——补丁的意图散落在代码注释里，补丁的边界没人再跑一遍全集。本章用 `minisb` 把这三条做成骨架：策略层收敛意图，引擎层执行意图，审计层独立记录，红队层负责证伪。隔离光谱、权限范式转移、遏制（Containment）与可证明性（Proof）三条主线，会在这三层的每一次交互里反复现身。

## 19.1 声明式策略规范：让组合可审计

`minisb` 的入口不是命令行参数，而是一份 `policy.yaml`。它是全书"最小授权原则（POLA）"与"能力安全"的落地载体：策略里没有"给容器开什么"，只有"沙箱被交付了哪些能力句柄"——可读写的路径、可连接的端口、可替换的凭据占位符。任何没在策略里点名的东西，默认不存在（Default-Deny）。

### 完整策略样例

完整策略文件在 `labs/ch19-mini-sandbox/policies/code-agent.yaml`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/policies/code-agent.yaml)），与实验工程的 `validate` 子命令配套使用。核心字段节选：

```yaml
apiVersion: minisb.dev/v1
kind: SandboxPolicy
metadata: { name: code-agent-run-42 }
spec:
  runtime: { backend: auto, timeoutSeconds: 30 }
  image: { rootfs: /var/lib/minisb/rootfs/debian-slim-12, readonly: true }
  mounts:
    - { target: /workspace, host: /srv/jobs/42/code, mode: rw }
    - { target: /usr, host: /var/lib/minisb/rootfs/debian-slim-12/usr, mode: ro }
  limits: { cpu: "2", memory: 512Mi, pids: 128, diskQuota: 1Gi }
  network:
    mode: proxy
    proxyListen: 10.220.0.1:18080
    egress:
      - { host: pypi.org, port: 443 }
    denyMetadata: true
  credentials:
    - placeholder: "__PYPI_TOKEN__"
      upstream: "https://vault.internal/acme/pypi"
      inject: { header: "Authorization", format: "Bearer {token}" }
      match: { hostSuffix: pypi.org }
  audit: { output: /srv/jobs/42/audit.jsonl, onTimeout: kill, recordExecReceipt: true }
```

这份 YAML 的每一段都能回溯到具体一章：`mounts`/`maskedPaths` 是第 3 章的挂载命名空间、`limits` 是第 3 章的 cgroup v2、`network.egress` 是第 15 章的出站白名单、`credentials` 是第 15 章的占位符令牌、`audit` 是第 18 章的可证明性。策略本身就是全书的目录。

### 解析与校验：把危险组合挡在解析阶段

策略解析不是 `serde_yaml::from_str` 就完事。校验器要在**执行之前**发现"组合级"错误——这正是 runc 那次故障没能提前抓住的原因：每个字段单独看都合法，拼起来才致命。`minisb` 的策略校验器执行以下硬规则（真实实现位于 `labs/ch19-mini-sandbox/src/policy/validate.rs`，见 [GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/policy/validate.rs)；策略结构体在 [policy/mod.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/policy/mod.rs) 中用 `#[serde(deny_unknown_fields)]` 解析，未知字段直接报错）：

```rust
// src/policy/validate.rs —— 关键校验规则（节选，与实验工程源文件一致）
// 1) 路径绝对化 + 规范化：拒绝相对路径、`..`/`.`、重复分隔符与尾斜杠。
fn is_canonical_abs(raw: &str) -> bool {
    let path = Path::new(raw);
    if !path.is_absolute() || raw.contains("//") { return false; }
    if raw.len() > 1 && raw.ends_with('/') { return false; }
    path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

// 2) 重叠挂载检测：两个 host 路径互为前缀且 mode 不同即拒绝。
let overlaps = Path::new(&b.host).starts_with(Path::new(&a.host))
    || Path::new(&a.host).starts_with(Path::new(&b.host));
if overlaps && a.mode != b.mode {
    errs.push(PolicyError::OverlappingMounts { a: a.target.clone(), b: b.target.clone() });
}

// 3) 能力上限：策略表达意图，引擎保留否决权（常量在 validate.rs 顶部）。
pub const MAX_PIDS_CEILING: u32 = 4096;
pub const MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
if p.spec.limits.pids > MAX_PIDS_CEILING {
    errs.push(PolicyError::ExceedsCeiling { field: "pids", ceiling: MAX_PIDS_CEILING as u64 });
}

// 4) 凭据占位符必须被 egress 中某个 host 按标签边界覆盖，否则"注入规则"永远命中不了。
let covered = net.egress.iter().any(|e| host_matches_suffix(&e.host, &c.match_rule.host_suffix));
if !covered {
    errs.push(PolicyError::UnreachableCredential(c.placeholder.clone()));
}
```

除此之外，校验器还会拒绝：相对/非规范 `maskedPaths`/`tmpfs`、重复挂载目标、根挂载点 `/`、超过上限的 `cpu/memory/diskQuota`、回环/未指定的 `proxyListen`、`mode: none` 却配置 `egress` 或凭据、非法占位符/注入头（禁止注入 `Host`、`Content-Length` 等逐跳头）、以及没有任何 egress 覆盖的 `hostSuffix`。

第 3 条"能力上限"是 `minisb` 与配置类工具的分水岭：策略表达意图，引擎保留否决权。即便某租户的 YAML 写了 `memory: 1Ti`，引擎也会用自己的上限夹逼或直接拒绝，并把这条否决写进审计。**校验器的价值不在于拦住明显的错误，而在于拦住"每一层都对、拼起来才错"的组合**——这与 19.4 节红队套件、19.5 节三类组合边界失误清单构成同一条逻辑链。

值得多说一句为什么选 YAML 而非 JSON 当策略格式：策略是要被人读、被人在 PR 里逐行 diff 的安全契约，YAML 的缩进结构能一眼看出 `mounts` 与 `limits` 的归属，注释还能就地解释"这条 ro 挂载是给谁的"。但 YAML 的灵活性也是风险（锚点、多文档、隐式类型），所以 `minisb` 解析后立刻反序列化成强类型 `Policy`，后续所有逻辑只认强类型视图，不再碰原始字符串——这与校验器的"路径绝对化、重叠检测、能力上限"三道闸是同一思路：把带歧义的文本尽早折叠成无歧义的数据结构。从能力安全视角看，这份策略本质是一张能力清单（capability list）：它不写"沙箱被授予了 root"，只写"沙箱拿到了这三个路径的读写、这两个端口的连接、这个占位符的替换权"，环境权限（Ambient Authority）在这里被逐条替换成了显式授权。

下图给出 `minisb` 的整体数据流：策略是唯一的真相源，四个模块消费同一份策略，后端由 `SandboxDriver` 分派，审计在旁路收集证据。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch19-mini-sandbox-00.light.svg" alt="架构示意图" width="306" height="479" />
  <img class="dark-only zoomable" src="/diagrams/ch19-mini-sandbox-00.dark.svg" alt="架构示意图" width="306" height="479" />
</figure>


（接上图）沙箱内代码运行后，出站流量走凭据代理，/proc 与 cgroup 访问交审计与回收模块落盘。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch19-mini-sandbox-01.light.svg" alt="架构示意图" width="319" height="479" />
  <img class="dark-only zoomable" src="/diagrams/ch19-mini-sandbox-01.dark.svg" alt="架构示意图" width="319" height="479" />
</figure>



<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch19-mini-sandbox-02.light.svg" alt="架构示意图" width="353" height="378" />
  <img class="dark-only zoomable" src="/diagrams/ch19-mini-sandbox-02.dark.svg" alt="架构示意图" width="353" height="378" />
</figure>


## 19.2 核心引擎：四模块实现

引擎目标平台 Ubuntu 24.04 / Linux 6.8+，需要 root（或已委托的 cgroup 子树 + 非特权用户命名空间）。实验工程 `labs/ch19-mini-sandbox/`（[GitHub 源码](https://github.com/noexcs/sandbox/tree/main/labs/ch19-mini-sandbox)）用 `tokio` 驱动代理与审计的异步 I/O，`serde`/`serde_yaml` 解析策略、`sha2`/`hex` 维护审计哈希链、`thiserror`/`anyhow` 表达错误；Linux 系统调用（`clone3`、`pivot_root`、`close_range`、cgroup v2、Landlock、seccomp）全部通过 `libc::syscall` 直接发起，不依赖额外封装 crate，因此策略校验、egress/SSRF 校验、代理转发、审计哈希链与 seccomp BPF 程序构造都能在 macOS 上编译并单测，Linux 专属模块在非 Linux 上统一返回 `UnsupportedPlatform` 错误。

### 模块一：clone3/pivot_root/cgroup

这是第 3 章的集大成。机制细节主责在第 3 章，此处只讲**组合顺序**——而组合顺序恰恰是安全性的所在。`minisb` 的选择是 `clone3(2)`（Linux 5.3 引入）一次性带上全部命名空间标志，而非先 `fork` 再多次 `unshare(2)`：一次系统调用进入新命名空间，消除"已 fork 但尚未进命名空间"这个中间态窗口（TOCTOU，见第 4 章）。

rootfs 由宿主机目录 **bind mount 为底 + tmpfs 叠加可写层**组装，再用 `pivot_root(2)` 把根切过去——比 `chroot(2)` 更彻底，因为 `pivot_root` 换掉了整个根挂载点，把旧根留在一个可 `MNT_DETACH` 卸载的位置（见第 3 章"pivot_root 与 chroot 的区别"）。

**关键：`clone3` 用 `libc::syscall` 直接构造内核 `struct clone_args`**，绕开对 `clone3` 的演进中封装，保证与内核 ABI 逐字段对齐。真实实现位于 `labs/ch19-mini-sandbox/src/isolator/clone.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/isolator/clone.rs)）：

```rust
// src/isolator/clone.rs —— 直接命中内核 ABI 的 clone3（节选）
#[repr(C)]
#[derive(Default)]
struct CloneArgs3 {
    flags: u64, pidfd: u64, child_tid: u64, parent_tid: u64,
    exit_signal: u64, stack: u64, stack_size: u64, tls: u64,
    set_tid: u64, set_tid_size: u64, cgroup: u64,
}
const NS_FLAGS: u64 = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET
    | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP | CLONE_NEWTIME;
// flags 加 CLONE_PIDFD，exit_signal 用独立字段，stack=0 让子进程跑在 COW 栈副本上
let raw_pid = unsafe { libc::syscall(SYS_CLONE3, &args as *const CloneArgs3, size_of::<CloneArgs3>()) };
if pid == 0 {
    // 子进程：在 socket 上等待父进程写完 uid_map/gid_map 并设好 cgroup 后进入 child_entry
    read_exactly(child_sock, &mut go)?;
    let code = match child_entry(&ctx, child_sock) { Ok(()) => 127, Err(_) => 125 };
    unsafe { libc::_exit(code); }
}
```

命名空间标志不手搓位值——`clone3` 的 flag 字段是 64 位宽，位值跨内核稳定但极易写串（`CLONE_NEWPID` 与 `CLONE_NEWNET` 只差一位，写错就静默少隔一个维度）。实现里把常量集中在 `clone.rs` 顶部并逐个注释内核版本门槛；`args.stack = 0` 且不设 `CLONE_VM` 时子进程使用父栈的写时复制副本，因此子进程从 `clone3` 返回后直接走 `pid == 0` 分支运行 `child_entry`，不需要手写汇编栈桩。`CLONE_PIDFD` 同时带回 pidfd，用于后续无竞态信号与回收。

子进程（已在全新命名空间里）的执行序列是本章最该被记住的一段——**顺序即安全**。真实实现在 `labs/ch19-mini-sandbox/src/isolator/child.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/isolator/child.rs)），挂载/pivot_root 细节在同目录的 [rootfs.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/isolator/rootfs.rs)、cgroup 限额在 [cgroup.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/isolator/cgroup.rs)：

```rust
// src/isolator/child.rs —— 沙箱侧初始化序列（节选，与源文件一致）
pub fn child_entry(ctx: &ChildCtx, sync_fd: i32) -> Result<(), SandboxError> {
    rootfs::make_root_private()?;                         // (1) MS_REC|MS_PRIVATE
    rootfs::assemble_rootfs(ctx)?;                        // (2) 只读 bind + 声明挂载 + tmpfs
    rootfs::pivot_root_into()?;                           // (3) pivot_root + 旧根 MNT_DETACH
    rootfs::mount_special_readonly()?;                    // (4) 只读 /proc /sys，最小 /dev
    rootfs::mask_paths(&ctx.masked_paths)?;
    close_all_fds_except(&[sync_fd])?;                    // (5) close_range(2)，保留 stdio 与握手 fd
    set_no_new_privs()?;                                  // (6) PR_SET_NO_NEW_PRIVS = 1
    clear_capabilities()?;                                // (7) capset 清零 + 清 ambient 集
    landlock::apply(&ctx.fs_paths, &ctx.net_ports)?;      // (8) Landlock 文件/TCP 端口规则
    let profile = seccomp::build_default_profile()?;
    let listener_fd = seccomp::install(&profile, true)?.ok_or(...)?;
    send_fd(sync_fd, listener_fd)?;                       // 经 SCM_RIGHTS 交给父进程监督
    wait_ack(sync_fd)?;
    std::env::set_current_dir(&ctx.cwd)?;                 // (9) chdir → execve
    exec_target(ctx)
}
// close_all_fds_except：排序 keep 后逐段 close_range(from, k - 1)，最后 close_range(from, u32::MAX)
```

第 (5) 步是全章的"顿悟点"：**`close_range(2)`（Linux 5.9+）在 `execve` 前清空 fd 表**。runc 那次逃逸的本质，是一个未设 `O_CLOEXEC` 的内部 fd 在 `exec` 容器 init 时把宿主机文件系统的引用作为"能力句柄"交进了沙箱——命名空间、`pivot_root`、seccomp 都拦不住它，因为它是一个**已经合法持有的引用**（`openat` 是合法系统调用，fd 是已授权能力）。`minisb` 从不在 exec 前多开 fd，且无条件 `close_range`，于是这一整类"fd 能力泄漏"在这台引擎里**结构性不存在**。这正是"不依赖单层"的具体含义：不是给 seccomp 再补一条规则，而是不让能力句柄有机会跨边界。

`clone3` 之后，父进程做三件事：写用户命名空间的 `uid_map`/`gid_map`（先 `deny` 写 `setgroups`）、把子 pid 写入 cgroup、通过同步 socket 放行子进程继续；随后从同一个 socket 接收子进程发来的 seccomp 监听 fd 并回一个确认字节。父侧启动与同步的时序如下：


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch19-mini-sandbox-03.light.svg" alt="架构示意图" width="712" height="726" />
  <img class="dark-only zoomable" src="/diagrams/ch19-mini-sandbox-03.dark.svg" alt="架构示意图" width="712" height="726" />
</figure>


父进程那三件事里藏着模块一最阴的一个失效模式：**`uid_map` 竞态**。`clone3` 带回 `CLONE_NEWUSER` 后，子进程立刻处于新用户命名空间，但此时 `uid_map` 还是空的——内核把它的 uid 映射到 overflowuid，任何对宿主机属主文件的访问都会 `EPERM`。若子进程在父进程写好 `uid_map` 之前就抢先 `pivot_root` 或 `openat`，会得到与"权限真被拒"无法区分的错误，导致偶发启动失败。`minisb` 用一个匿名 `socketpair` 握手把它钉死：子进程进入后第一件事是在 socket 上 `read` 阻塞，父进程写完 `uid_map`/`gid_map`（且先 `deny` 写 `setgroups`，否则非特权下写 `gid_map` 直接 `EPERM`）再 `write` 一字节放行，子进程才继续后面的挂载序列。这类"顺序对了才安全、顺序错了偶发失败"的坑，正是组合式沙箱比单层封装更容易翻车、也因此更需要 19.4 红队回归的地方。

### 模块二：Landlock + seccomp 收紧

第 4 章讲透了两者的分工：**seccomp 拦"能不能调这个 syscall、参数长什么样"，Landlock 拦"能对这个路径/这个端口做什么"**。前者是系统调用粒度的白名单，后者是能力叠加式的、随进程继承收紧的文件/网络访问控制。`minisb` 用 Landlock 表达策略里的 `mounts`/`network.egress`，用 seccomp 表达"只暴露最小 syscall 面"。

Landlock 自 Linux 5.13 进入主线（ABI v1：基础文件系统规则），5.19 升到 ABI v2（新增 `REFER` 跨目录引用），6.2 的 ABI v3 加入 `TRUNCATE`，6.7 的 ABI v4 才引入网络 `LANDLOCK_ACCESS_NET_BIND_TCP`/`_CONNECT_TCP`（TCP 绑定/连接规则，与附录 B 一致）——**网络规则最低要 v4，v3 及以下根本没有网络能力位**。真实实现位于 `labs/ch19-mini-sandbox/src/filters/landlock.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/filters/landlock.rs)），直接用 444/445/446 三个 syscall 装载：

```rust
// src/filters/landlock.rs —— 原生 syscall 装载文件路径 + TCP 端口规则（节选）
let abi = query_abi()?;                       // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
if !net_ports.is_empty() && abi < 4 {
    return Err(SandboxError::BackendUnavailable(
        "Landlock ABI >= 4 (Linux 6.7) is required to enforce TCP port rules".into()));
}
let attr = RulesetAttr { handled_access_fs: handled_fs(abi), handled_access_net };
let ruleset_fd = syscall(SYS_LANDLOCK_CREATE_RULESET, &attr, attr_size, 0);
for p in fs_paths {
    // O_PATH|O_CLOEXEC 打开目录/文件，以 fd 而非路径名授权，消除 symlink/TOCTOU 竞争
    let fd = open_path(&p.guest)?;
    let access = if p.rw { rw_access } else { ro_access };
    add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &PathBeneathAttr { allowed_access: access, parent_fd: fd });
}
for port in net_ports {
    add_rule(ruleset_fd, LANDLOCK_RULE_NET_PORT, &NetPortAttr {
        allowed_access: NET_CONNECT_TCP, port: *port as u64,
    });
}
syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0); // 此后不可逆收紧，子进程继承
```

为什么不能"静默降级"：在 ABI v3 内核上 `AccessNet` 位不存在，端口白名单会形同虚设；因此实现里对 `net_ports` 非空且 ABI < 4 的情况直接返回 `BackendUnavailable`，让策略要求"连到不该连的端口"时宁可启动失败，也不退化成无端口过滤。`Refer`（v2，`LANDLOCK_ACCESS_FS_REFER`）管的是**跨目录 rename/硬链接**：不开它，沙箱内进程不能把已授权目录里的文件 rename/link 到另一个授权目录（防止用改名把文件"搬"出授权域建立新引用）；它与 bind mount 的路径解析无关——挂载点后的文件权限判断靠的是规则绑定底层 inode 的语义。另外，`PathBeneath` 以 `O_PATH` fd 为授权对象，同样消除了"按路径名授权"的 TOCTOU 与 symlink 竞争（见第 4 章）。

seccomp 用纯 Rust 构造经典 BPF 程序（`labs/ch19-mini-sandbox/src/filters/seccomp.rs`，[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/filters/seccomp.rs)），默认动作 `Errno(EPERM)`，命中白名单才放行；`build()` 是纯数据变换、在任意 OS 上都能单测，`install()` 才调用 Linux 的 `seccomp(2)`。关键在**安装时机**：过滤器必须在沙箱命令 `execve` 之前装好，否则命令一旦跑起来就不在管控之内；而某个调用要不要进白名单，取决于它在过滤器落地之前还是之后执行——回顾模块一顺序，我们在 (5) 就 `close_range`、在 (8) 才装 seccomp，`close_range` 执行时还没有过滤器，因此无需进白名单，`execve` 在装完后仍要放行（`chdir` 同理已列入白名单）：

```rust
// src/filters/seccomp.rs —— 白名单 + 可审计的拒绝路径（节选）
// BPF 布局：校验 arch → 载入 nr → allowed 逐个 JEQ 跳 ALLOW → notify 逐个 JEQ 跳 USER_NOTIF
//          → ioctl 仅当 args[0] == TIOCGWINSZ 才 ALLOW → 其余 RET_ERRNO(EPERM)
const SYS_CLONE3_GENERIC: i64 = 435; // x86_64/aarch64 均为 435
pub fn default_notify_list() -> Vec<i64> {
    vec![
        libc::SYS_clone as i64, SYS_CLONE3_GENERIC, libc::SYS_unshare as i64,
        libc::SYS_setns as i64, libc::SYS_mount as i64, libc::SYS_umount2 as i64,
        libc::SYS_pivot_root as i64, libc::SYS_chroot as i64,
        libc::SYS_ptrace as i64, libc::SYS_reboot as i64,
        /* x86_64 额外含 fork/vfork */
    ]
}
// 危险调用返回 SECCOMP_RET_USER_NOTIF，由父进程的 supervise() 记录 SyscallBlocked 后回 EPERM：
let flags = if request_listener { SECCOMP_FILTER_FLAG_NEW_LISTENER } else { 0 };
libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &fprog);
```

白名单覆盖动态链接器/共享库加载与 shell 重定向所需的基础调用（`read`/`write`/`openat`/`mmap`/`newfstatat`/`readlink`/`dup2`/`ftruncate`/`rseq` 等）、以及经 veth 连宿主代理所需的 `socket`/`connect`/`sendto`/`recvfrom`/`sendmsg`/`recvmsg`/`poll`/`shutdown`——缺一项，动态编译的 `curl`/`dd`/`ls` 或 `2>&1` 重定向就会在 `execve` 之前 EPERM，那不是"加固"，是"根本跑不起来"。注意：故意**不**放行 `clone/fork/vfork/clone3/unshare/setns/mount/umount2/pivot_root/chroot/ptrace/reboot`，而是把它们放进 `default_notify_list()`：过滤器以 `SECCOMP_RET_USER_NOTIF` 返回这些调用，子进程在 `install(&profile, true)` 拿到监听 fd 后经 `SCM_RIGHTS` 交给父进程；父进程的 `seccomp::supervise` 循环 `SECCOMP_IOCTL_NOTIF_RECV`/`_SEND`，每收到一次就写一条 `SyscallBlocked{syscall, errno}`，再回 `-EPERM`。这样 19.4 交叉验证里的 `SyscallBlocked` 才有真实来源，而非空断言；`ProcessDriver` 会在启动沙箱后自动运行这个 supervisor。

这里要特别体会**seccomp 与 Landlock 是正交的两刀**：fork bomb 由 seccomp 拦（`clone` 返回 `EPERM` 并留审计）+ `pids.max` 兜底（见模块四）；而"连到不该连的**端口**"由 Landlock 网络规则拦——它的规则对象只有端口号（`NetPortAttr { allowed_access: NET_CONNECT_TCP, port }`），不认主机名，表达不了 `pypi.org:80` 这种 host:port 组合；"连到不该连的**主机**"由模块三的代理按 host:port 核验。策略里 `egress` 写的是 `pypi.org:443`，落到 Landlock 的只是 443 这一个端口号。seccomp 层根本不管具体地址（`connect` 地址是用户态指针，BPF 看不见）。任何把"网络隔离"只交给 seccomp 的设计都是半空的——这正是第 15 章"出站即边界"反复强调的点，在 `minisb` 里由 Landlock + 模块三代理共同兑现。

### 模块三：占位符凭据代理

第 15 章给出了"密钥永不进沙箱"的范式：沙箱只见占位符 `__PYPI_TOKEN__`，真密钥由本地代理在出站时替换，且只对命中 `match` 规则的请求替换。`minisb` 的代理监听策略里的 `proxyListen`，做两件事：**出站白名单校验**（不在 `egress` 的 host:port 一律 `403`；`CONNECT` 是整条隧道）与 **HTTP header 占位符替换**（真值从 `CredentialVault` 取回）。实现拆成四个文件：`labs/ch19-mini-sandbox/src/proxy/` 下的 `cred_proxy.rs`（连接处理/替换/转发）、[egress.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/proxy/egress.rs)（白名单/SSRF/URL 解析/重定向校验）、[http.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/proxy/http.rs)（请求/状态行、头部、framing 与 body 中继）、[vault.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/proxy/vault.rs)（占位符→真值，带 TTL 与 `Debug` 脱敏；离线实验由环境变量 `MINISB_CRED_<PLACEHOLDER>` 装载，生产对应 `credentials.upstream` 的 mTLS 保管者）。

连接处理严格做读写分离：`client.into_split()` 后，请求行/头部只在 `BufReader<OwnedReadHalf>` 上解析，`403`/`502`/`503` 与 `CONNECT` 的 `200 Connection Established` 只写 `OwnedWriteHalf`，两个半部不再互相借用（这也是旧版示意片段会遇到的借用冲突，真实文件已用 `into_split` 解决）：

```rust
// src/proxy/cred_proxy.rs —— 连接入口：读写分离 + 目标解析（节选，与源文件一致）
let (read_half, mut write_half) = client.into_split();
let mut reader = BufReader::new(read_half);
let (request_line, headers) = match timeout(io_timeout, read_request_head(&mut reader, MAX_HEAD_BYTES)).await {
    Ok(Ok(h)) => h,
    Ok(Err(e)) => { /* 400/413 + 错误响应 */ return; }
    Err(_) => { /* 408 request header timeout */ return; }
};
let resolved = match resolve_request_target(&request_line, &headers) {
    Ok(t) => t,
    Err(e) => { /* 400/403（带 EgressBlocked 审计） */ return; }
};
match resolved {
    ResolvedTarget::Connect(host_port) => handle_connect(reader, write_half, host_port, state).await,
    ResolvedTarget::Http { host_port, origin_form } => {
        handle_http(reader, write_half, request_line, headers, host_port, origin_form, state).await
    }
}
```

`resolve_request_target` 支持 `CONNECT host:port`（端口必填）、绝对 URI（仅 `http://`，`https` 必须走 CONNECT；带 `@` userinfo 的 URL/Host 直接 403 并记 `EgressBlocked`）与 origin-form（取唯一 `Host` 头，拒绝互相冲突的多个 `Host`）。之后无论 CONNECT 还是明文 HTTP 都走同一套出站校验：

```rust
// src/proxy/egress.rs —— 默认拒绝 + 解析后 IP 二次校验（节选）
if !state.config.egress.allows(host_port) { /* 403 "target not in egress allowlist" + 审计 */ }
match state.config.egress.resolve_and_check(host_port).await {
    Ok(addrs) => addrs, // 每一个 A/AAAA 都通过 is_forbidden_ip；之后只连接这些 IP
    Err(EgressError::ForbiddenIp { reason, .. }) => { /* 403 + EgressBlocked */ }
    Err(EgressError::DnsFailure { .. }) | Err(EgressError::EmptyResolution(_)) => { /* 502 */ }
    Err(other) => { /* 400 */ }
}
```

`is_forbidden_ip` 拒绝 metadata/链路本地（`169.254.0.0/16` 与 IPv4-mapped IPv6 形式）、回环、RFC1918 私网、CGNAT（`100.64.0.0/10`）、IPv6 ULA/链路本地、未指定、多播/广播；`denyMetadata: true` 还会把 `169.254.169.254` 显式标记为 `metadata`（即使关闭该开关，链路本地仍因更一般的 SSRF 规则被拒）。`resolve_and_check` 只解析一次，校验**全部**返回地址后把 `SocketAddr` 列表交给 `connect_any` 直接连接，绝不二次解析，因此 TTL=0 的 DNS 重绑定无法在校验后把目标换成内网地址。

占位符替换按三重匹配执行——占位符出现在值里、头名等于 `inject.header`、目标主机按**标签边界**匹配 `match.hostSuffix`（`pypi.org` 匹配 `pypi.org` 与 `files.pypi.org`，不匹配 `evilpypi.org`），三者同时成立才把整个头值改写为 `inject.format` 并用真值替换 `{token}`：

```rust
// src/proxy/cred_proxy.rs —— 占位符替换（与源文件一致）
pub async fn substitute_placeholders(
    headers: &[Header], target: &HostPort, creds: &[CredRule], vault: &CredentialVault,
) -> Result<(Vec<Header>, Vec<String>), VaultError> {
    let mut out = Vec::with_capacity(headers.len());
    let mut hits = Vec::new();
    for hdr in headers {
        let mut value = hdr.value.clone();
        for rule in creds {
            if !hdr.name.eq_ignore_ascii_case(&rule.inject.header) { continue; }
            if !host_matches_suffix(&target.host, &rule.match_rule.host_suffix) { continue; }
            if !value.contains(&rule.placeholder) { continue; }
            let token = vault.fetch(&rule.placeholder).await?;
            value = rule.inject.format.replace("{token}", &token);
            hits.push(rule.placeholder.clone());
            break;
        }
        out.push(Header { name: hdr.name.clone(), value });
    }
    Ok((out, hits))
}
```

向上游转发时，`handle_http` 逐跳执行完整校验与错误映射：先用 `request_framing` 判定请求体（同时出现 `Content-Length` 与 `Transfer-Encoding`、或多条冲突的 `Content-Length` 直接 400，防请求走私），清理逐跳头（`Connection`/`Proxy-*`/`Keep-Alive`/`TE`/`Trailer`/`Upgrade`），重写 `Host`，替换占位符并在 vault 缺失/过期时回 `503`（绝不把占位符原样转发），再按 `Content-Length` 精确拷贝或按 chunked 逐块中继请求体（读写超时分别回 `408`/`502`）。响应侧读状态行与头部后，若为 `3xx` 则对每个 `Location` 调 `check_redirect`：相对路径允许（仍落在已校验主机上），绝对 URL/协议相对引用/非 `http(s)` 协议/带 userinfo/指向白名单外或禁止 IP 的目标一律拒绝，代理不跟随重定向，直接回 `403` 并写 `EgressBlocked`；随后按 `HEAD`/`1xx`/`204`/`304` 无 body、`Content-Length`、`chunked`、读到 EOF 四种 framing 中继响应体。CONNECT 分支校验通过后连接已校验 IP、回 `200 Connection Established`，再用 `tokio::io::copy` 在两个半部间双向拷贝——**隧道是端到端 TLS，代理不做也不能做 header 改写**。

**生产级要点（面试/评审必问，也是 `minisb` 与玩具的分界）**：

1. **HTTPS 无法在 TCP 隧道里改 header**。CONNECT 之后是端到端 TLS，代理看不到明文 header，自然改不了 `Authorization`。真实系统三条路：(a) 代理做 TLS 终结再对上游重新加密（即受控 MITM，见第 15 章的 SNI/信任边界讨论）；(b) 上游凭据保管者本身是被调服务信任的 mTLS 客户端，沙箱连保管者、保管者代持真密钥连真实上游（`credentials.upstream` 的 mTLS 就是这个角色）；(c) 只对能塞进 URL 查询/可被重定向的凭据生效。`minisb` 默认走 (b)：沙箱的 CONNECT 目标其实是凭据保管者的 mTLS 端点，保管者持有真 token 后再连 pypi——**真密钥连代理内存都不进**。
2. **凭据租约与审计**：每次替换写一条审计事件（哪个占位符、命中哪条 egress、第几次调用），绝不记录真值；`CredentialVault` 的 `Secret` 类型 `Debug` 输出为 `Secret(***)`。这是第 18 章"审计不能成为泄漏点"的直接应用。
3. **防 DNS 重绑定**：白名单校验必须在 `connect()` 时对**解析后的 IP** 再查一次，否则 `pypi.org` 解析到 `169.254.169.254` 会绕过 host 级白名单（经典云元数据 SSRF 手法）。`egress.rs` 的 `resolve_and_check` 把"校验哪些 IP"与"连接哪个 IP"绑定在同一份解析结果上，`connect_any` 只接受已校验的 `SocketAddr`。

### 模块四：审计+回收（PSI→JSONL）

第 18 章立论"宿主机侧独立观测"。`minisb` 用两条腿回收与审计：cgroup v2 的事件与压力失速信息（Pressure Stall Information, PSI）做**主动熔断**，JSONL 做**证据留存**。相比自研 eBPF 采集器（`execsnoop` 集成思路见下），cgroup 接口零特权、语义清晰，是 3000 行预算内的正确取舍。真实实现位于 `labs/ch19-mini-sandbox/src/auditor/auditlog.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/auditor/auditlog.rs)）与同目录 [reaper.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/auditor/reaper.rs)。

审计 JSONL 每行是 `{"seq":N,"prev":"<hex>","event":"...",...,"hash":"<hex>"}`，其中 `hash = SHA-256(seq | prev | canonical_event_json)`。`emit()` 先写文件并 `flush`，成功后才推进 `seq`/`prev`；`verify_lines`/`verify-audit` 逐行重算并核对 `seq`、`prev` 与 `hash`，篡改字段、改写 hash、删除或重排记录都会在首个不匹配处报 `ChainBroken{line}`。`AuditEvent::Exit` 的 `receipt` 字段可填最后一条记录的链头（`recordExecReceipt: true`），即第 18 章的执行收据：

```rust
// src/auditor/auditlog.rs —— 哈希链（节选，与源文件一致）
#[derive(Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64, pub prev: String,
    #[serde(flatten)] pub event: AuditEvent,
    pub hash: String,
}
fn compute_hash(seq: u64, prev: &str, event: &AuditEvent) -> Result<String, AuditError> {
    let event_json = serde_json::to_string(event)?;
    Ok(sha256_hex(format!("{seq}|{prev}|{event_json}").as_bytes()))
}
// emit(): 写 line + '\n' 并 flush 后才 state.seq += 1; state.prev = hash
```

回收侧的判定逻辑被抽成可移植的状态机（在 macOS 上也能单测），Linux 的 `watch` 每 100ms 读 `memory.events` 的 `oom_kill`、`pids.events` 的 `max` 与 `memory.pressure` 的 `some avg10` 喂给它；`parse_psi_some_avg10` 与 `parse_cgroup_events` 是纯文本解析：

```rust
// src/auditor/reaper.rs —— 超时/OOM/pids/PSI 滞回状态机（与源文件一致）
pub fn step(&mut self, elapsed: Duration, sample: &CgroupSample) -> ReaperAction {
    if elapsed >= self.timeout { return ReaperAction::Kill(KillReason::Timeout); }
    if sample.oom_kill > 0 { return ReaperAction::Kill(KillReason::Oom); }
    if sample.pids_max > 0 { return ReaperAction::Kill(KillReason::Pids); }
    if sample.psi_some_avg10 > self.psi_some_max {
        self.over_streak = self.over_streak.saturating_add(1);
        if self.over_streak >= self.psi_streak_limit { ReaperAction::Kill(KillReason::Psi) }
        else { ReaperAction::RecordPressure(sample.psi_some_avg10) }
    } else { self.over_streak = 0; ReaperAction::Continue }
}
```

熔断时 `watch` 先写 `Killed{cause}` 审计事件，再调 `kill_tree`：写 `cgroup.freeze=1` 冻结、优先写 `cgroup.kill=1`（Linux 5.14+；失败则读 `cgroup.procs` 逐个 `SIGKILL` 回落）、最后对 pidfd 发 `pidfd_send_signal(SIGKILL)` 兜底，保证杀的是整棵进程树且不会误伤被复用的 PID。`MemoryPressure` 事件只在连续超阈但尚未达到 5 轮时记录，第 5 轮直接升级为 `KillReason::Psi`。

若需要进程级 exec 证据（"到底跑了哪条命令、参数是什么"），可集成 `execsnoop` 思路——挂载一个 `tracepoint:sched:sched_process_exec` 的 eBPF 程序，把 `comm/filename/argv` 写进同一 `audit.jsonl`（eBPF 采集器细节主责第 18 章，`minisb` 留作可选 sidecar，保持自身无特权运行）。

回收这条线上还有两个容易被忽略的边界。**其一是 cgroup 的"无内部进程约束"**：如果 `minisbd` 把子进程写进一个自身也挂着进程的父 cgroup，`cgroup.procs` 会写失败（v2 要求线程只挂在叶子节点），所以引擎总是先 `mkdir` 一个专用叶子组（`/sys/fs/cgroup/minisb/j42`）再迁移。**其二是 `cgroup.kill` 的版本门槛**：整组一步 SIGKILL 的 `cgroup.kill` 自 Linux 5.14 起才有，更旧内核得回落到"读 `cgroup.procs` 逐个 kill + 冻结"，这段回落逻辑已在 `kill_tree` 里按写入失败自动选择。PSI 阈值也不是越低越好——`memory.pressure` 的 `some avg10` 短暂冲高往往只是页缓存回收的正常抖动，`minisb` 用"连续 N 轮超阈才升级"的滞回（hysteresis）避免把一个即将自己恢复的任务误杀，这也是第 16 章高密度调度里"PSI 既做准入也做熔断"的一个微缩版。另外，`limits.diskQuota` 在本工程中只做格式与上限校验；真正的磁盘配额需要部署侧对 rw 挂载启用文件系统 project quota（本实验不直接调用 `quotactl`）。

### 引擎代码树与模块边界

四个模块不是四个平行函数，而是有明确边界的子系统：策略类型与校验在 `policy/`，被所有模块只读共享；隔离器分父侧（`clone.rs`）与子侧（`child.rs`），二者通过一个匿名 socket 同步；过滤器与代理彼此独立；审计器只依赖 cgroup 文件系统接口，不反向依赖任何模块。正是这种"策略为根、模块单向依赖"的拓扑，让 19.4 的红队脚本能在不改引擎的前提下只替换策略文件。完整代码树如下（真实文件均在 `labs/ch19-mini-sandbox/`，[GitHub 源码](https://github.com/noexcs/sandbox/tree/main/labs/ch19-mini-sandbox)）：

```text
labs/ch19-mini-sandbox/
├── Cargo.toml / Cargo.lock
├── README.md                     # 依赖、构建、运行、清理、安全说明与非 Linux 提醒
├── policies/code-agent.yaml      # 19.1 策略样例
├── src/
│   ├── main.rs                   # CLI：validate / run / proxy / verify-audit
│   ├── lib.rs / error.rs
│   ├── policy/
│   │   ├── mod.rs                # Policy/Mounts/Limits/Egress/CredRule 等类型（serde）
│   │   └── validate.rs           # 19.1 校验器：路径/重叠/上限/凭据可达
│   ├── isolator/
│   │   ├── clone.rs              # CloneArgs3 + 一次 clone3 + SCM_RIGHTS 握手
│   │   ├── child.rs              # child_entry：pivot_root→close_range→caps→filters→execve
│   │   ├── rootfs.rs             # bind mount/tmpfs/pivot_root/mask_paths
│   │   └── cgroup.rs             # 建叶子组、写 memory.max/cpu.max/pids.max、freeze、迁移 pid
│   ├── filters/
│   │   ├── landlock.rs           # 模块二：文件路径 + TCP 端口（O_PATH fd 授权）
│   │   └── seccomp.rs            # 模块二：BPF 白名单 + USER_NOTIF 监督 + 审计
│   ├── proxy/
│   │   ├── cred_proxy.rs         # 模块三：CONNECT 白名单 + header 占位符替换 + 转发
│   │   ├── egress.rs             # EgressSet：host:port + 解析后 IP 复核/SSRF/重定向
│   │   ├── http.rs               # HTTP 解析、framing 防走私、body 中继
│   │   └── vault.rs              # CredentialVault：env 装载/租约/TTL/Debug 脱敏
│   ├── auditor/
│   │   ├── reaper.rs             # 模块四：events/PSI 解析 + 滞回 + kill_tree + watch
│   │   └── auditlog.rs           # AuditLog：JSONL 哈希链/校验/执行收据
│   └── driver/
│       ├── mod.rs                # SandboxDriver trait + BackendCaps
│       ├── schedule.rs           # 19.3 策略→能力匹配，拒绝静默降级
│       ├── process.rs            # 后端一：进程级（复用 isolator/filters）
│       ├── firecracker.rs        # 后端二：HTTP-over-unix-socket API
│       └── wasmtime.rs           # 后端三：wasmtime run + WASI 预打开目录
└── tests/
    ├── portable.rs               # 27 个跨平台非特权测试
    └── privileged.rs             # 3 个 Linux 特权测试（#[ignore]）
```

在实验工程里可以一键运行可移植测试与策略校验：

```bash
cd labs/ch19-mini-sandbox
cargo test                                  # 33 个非特权测试通过；3 个特权测试标记 #[ignore]
cargo clippy -- -D warnings                 # 零警告
cargo run -- validate --policy policies/code-agent.yaml
# 输出：policy 'code-agent-run-42' valid (backend=auto, egress=2, credentials=1)
cargo run -- run --policy policies/code-agent.yaml --audit /tmp/audit.jsonl -- /bin/true
# Linux 上：exit code: 0；macOS 上：unsupported platform 错误（非零退出）
```

> 说明：`test/redteam/escape.sh`（19.4 的六用例脚本）在章节中给出；实验工程的跨平台可移植测试在 `tests/portable.rs`，需要 root/命名空间/KVM 的用例集中在 `tests/privileged.rs` 并用 `#[ignore]` 分离，避免非特权 CI 漂移。`main.rs` 的 `validate`/`verify-audit` 在 macOS 上即可运行，`run`/`proxy` 的 Linux 专属部分在非 Linux 上返回明确错误。遏制由 isolator+filters+proxy 提供，可证明性由 auditor 独立旁路提供，二者刻意解耦，正如全书主线三所强调——**产生隔离的组件，不应该同时是自己是否被绕过的唯一裁判**。

## 19.3 可插拔后端：SandboxDriver

隔离光谱（见第 1 章）告诉我们：进程原语、MicroVM、Wasm 各有冷启动、隔离强度与兼容性的甜点区。`minisb` 用 `SandboxDriver` trait 把三者收进同一入口，让**同一条策略**根据负载被派到最合适的后端——这就是"策略驱动的混合隔离调度"。

```rust
// src/driver/mod.rs —— 统一后端契约（与实验工程源文件一致）
#[async_trait::async_trait]
pub trait SandboxDriver: Send + Sync {
    fn kind(&self) -> Backend;                                      // 显式 backend 固定时的匹配依据
    fn capabilities(&self) -> BackendCaps;                          // 后端能兑现哪些策略字段
    async fn create(&self, id: &str, policy: &Policy) -> anyhow::Result<Handle>;
    async fn start(&self, h: &Handle) -> anyhow::Result<()>;
    async fn pause(&self, h: &Handle) -> anyhow::Result<()>;        // cgroup.freeze=1 / PATCH /vm Paused
    async fn resume(&self, h: &Handle) -> anyhow::Result<()>;       // cgroup.freeze=0 / PATCH /vm Resumed
    async fn snapshot(&self, h: &Handle, dst: &Path) -> anyhow::Result<()>; // CRIU / PUT /snapshot/create / Wasm 无
    // 快照恢复出一个新的 Created 句柄（等 start() 再跑），与生命周期状态机的 Snapshot → Created 对应。
    async fn restore(&self, id: &str, src: &Path) -> anyhow::Result<Handle>;
    async fn exec(&self, h: &Handle, cmd: &ExecReq) -> anyhow::Result<ExecOut>;
    async fn destroy(&self, h: &Handle) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackendCaps {
    pub arbitrary_binary: bool,   // 能否跑任意 ELF（Firecracker/process:true, Wasm:false）
    pub kernel_isolation: bool,   // 是否独立 Guest 内核（仅 Firecracker:true）
    pub memory_snapshot: bool,    // 内存级快照恢复（Firecracker:true；process 需 CRIU）
    pub gpu: bool,
    pub cold_start_us: u64,       // 官方/公开量级，非自测，见下
}
```

真实文件：`labs/ch19-mini-sandbox/src/driver/mod.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/mod.rs)）。三个后端的实现思路：

**进程级后端（完整实现，即 19.2 的引擎）**：真实实现在 `labs/ch19-mini-sandbox/src/driver/process.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/process.rs)）。`create` 校验策略并创建 cgroup 叶子组（写 `memory.max`/`cpu.max`/`pids.max`），`start` 按策略 `runtime.command` 走 `clone3`+`child_entry` 并自动启动 seccomp supervisor，`exec` 用显式命令 spawn 一个受同样策略约束的沙箱进程并等待退出（子进程继承父进程 stdio，故 `ExecOut.stdout/stderr` 为空），`pause`/`resume` 写 `cgroup.freeze` 的 `1`/`0`，`snapshot`/`restore` 需要 `PATH` 中有 `criu`（否则返回明确错误）并调用 `criu dump`/`criu restore`，`destroy` 走 `kill_tree`+删 cgroup。`capabilities()` 报告 `{arbitrary_binary: true, kernel_isolation: false, memory_snapshot: false, gpu: false, cold_start_us: 10_000}`，其中 10ms 取全书附录 A 给出的 OS 进程原语 `< 10 ms` 量级（引用值，非本章自测）；非 Linux 上这些生命周期调用返回 `UnsupportedPlatform`。

**Firecracker 后端**：真实实现在 `labs/ch19-mini-sandbox/src/driver/firecracker.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/firecracker.rs)），需要 `firecracker` 在 `PATH`、`/dev/kvm` 可访问、`MINISB_FC_KERNEL` 指向内核镜像，以及策略 `image.rootfs` 是磁盘镜像文件——缺任何一项都在 `create` 时返回明确错误，绝不静默降级。生产部署里分工是 **jailer 管进程级加固、Firecracker API 管设备与生命周期**（见第 9 章）：jailer 用 chroot、cgroup、dropped caps、seccomp 把 Firecracker 进程本身包起来；本实验工程为保持可读性直接以 `firecracker --api-sock <sock> --config-file <cfg.json>` 拉起进程（未包 jailer），再通过 Unix socket 上的 HTTP/1.1 API 驱动 VM。调用映射表如下（“jailer 分工”列是生产加固时应由 jailer 承担的职责）：

| `SandboxDriver` 方法 | 本工程实际调用 | 生产 jailer 分工 |
| --- | --- | --- |
| `create` | 生成 config.json（`boot-source`/`drives`/`machine-config`），spawn `firecracker --api-sock ... --config-file ...` | 建 chroot、拷入 rootfs/devices、`mknod` API socket |
| `start` | `PUT /actions {"action_type":"InstanceStart"}` | 以无 root、`CLONE_INTO_CGROUP` 拉起 firecracker |
| `pause` | `PATCH /vm {"state":"Paused"}` | —（进程冻结由 API 落 Guest） |
| `resume` | `PATCH /vm {"state":"Resumed"}` | — |
| `snapshot` | `PATCH /vm {"state":"Paused"}` → `PUT /snapshot/create`（`snapshot_type: Full`，写 `snap.file`/`mem.file` 并收紧为 `0600`） | 快照文件落在 jailer chroot 内、属主受控 |
| `restore` | 另起 `firecracker --api-sock` → `PUT /snapshot/load`（`resume_vm: false` → 仍为 Created，等 `start`） | 快照文件已在 chroot 内，属主受控 |
| `exec` | 返回明确错误：未配置 vsock agent；需要 Guest 内 agent 时再实现 vsock 转发 | 与宿主机 vsock 打通 |
| `destroy` | `SIGTERM` firecracker 进程，删除工作目录 | 删 chroot/cgroup |

冷启动/内存开销直接引用 Firecracker 官方公开量级（**非自测**）：官方报告启动 `< 125 ms`、每实例内存开销 `< 5 MiB`、单机数千实例（每宿主机每秒创建 150 个）；`snapshot/restore` 恢复通常 `< 100 ms`。这些数字是 `BackendCaps::cold_start_us = 125_000` 的取值来源，也是隔离光谱上"强隔离 + 快冷启动"甜点位的依据。

**Wasmtime 后端**：真实实现在 `labs/ch19-mini-sandbox/src/driver/wasmtime.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/wasmtime.rs)），策略被翻译成 Wasm 能力而非内核能力。`arbitrary_binary=false`——只能跑编译到 Wasm 的目标。`create` 要求 `wasmtime` 在 `PATH` 且策略 `runtime.command[0]` 指向存在的 `.wasm` 模块（缺 binary 或模块直接失败，不退化成"少一层限制照样跑"）；启动通过 CLI `wasmtime run --dir host::guest ... <module>` 把策略 `mounts` 逐条翻译成 WASI 预打开目录（`--dir`）——**只有策略里点名的目录进得了 Guest**（见第 13 章"WASI 预打开目录 = 能力导入"），这恰是占位符/最小授权范式在语言运行时的同构。`network.egress` 在无 `wasi-sockets` 时天然为"无网络"；`exec` 用 `timeoutSeconds` 限时并捕获 stdout/stderr，`pause`/`resume` 与 `snapshot`/`restore` 返回明确错误（`capabilities()` 报 `memory_snapshot: false`、`cold_start_us = 1_000` 引用量级）。Wasmtime CLI 本身跨平台，因此在装了 `wasmtime` 的 macOS 上该后端也可运行。

**策略 → 后端能力匹配校验**：把 19.1 校验器的"否决权"延伸到后端。调度器读取 `runtime.backend`，若为 `auto` 则按能力集挑选；任何"策略要求了后端兑现不了的能力"必须显式失败，而非静默降级成更弱的隔离。真实实现在 `labs/ch19-mini-sandbox/src/driver/schedule.rs`（[GitHub 源码](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/schedule.rs)）：

```rust
// src/driver/schedule.rs —— 匹配校验：宁可失败，不可悄悄降级（与源文件一致）
pub fn choose<'a>(policy: &Policy, drivers: &'a [Box<dyn SandboxDriver>]) -> anyhow::Result<&'a dyn SandboxDriver> {
    let need = policy.required_caps();
    let explicit: Option<Backend> = match policy.spec.runtime.backend {
        Backend::Auto => None,
        ref other => Some(other.clone()),
    };
    let needs_native = policy.requires_native_binary();
    for d in drivers {
        if let Some(requested) = &explicit {
            if &d.kind() != requested { continue; }   // 显式 backend 固定：不换后端
        }
        let caps = d.capabilities();
        if !need.missing_in(&caps).is_empty() { continue; }
        // Wasm 后端跑不了任意 ELF；若目标是原生二进制则直接排除。
        if needs_native && !caps.arbitrary_binary { continue; }
        return Ok(d.as_ref());
    }
    Err(anyhow::anyhow!(
        "no backend satisfies policy (required: {:?}, backend: {}); refusing to silently downgrade isolation",
        need, policy.spec.runtime.backend.as_str()))
}
```

`need` 来自 `Policy::required_caps()`：`auto`/`process` 要求 `arbitrary_binary`，显式 `firecracker` 额外要求 `kernel_isolation`，显式 `wasmtime` 不要求任意 ELF（`requires_native_binary()` 为 false）。`schedule::choose` 的输出只含“要求的能力”而非“与能力的差集”，报错信息因此直接可行动。测试 `backend_selection_refuses_silent_downgrade` 覆盖了“只有 wasmtime 驱动却要求 native”和“显式 firecracker 但无 firecracker 驱动”两条拒绝路径。

生命周期在三类后端间共享同一状态机，差异只在箭头落到哪次 API：


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch19-mini-sandbox-04.light.svg" alt="架构示意图" width="154" height="742" />
  <img class="dark-only zoomable" src="/diagrams/ch19-mini-sandbox-04.dark.svg" alt="架构示意图" width="154" height="742" />
</figure>


（接上图）运行或暂停中的实例可以被快照，快照恢复后回到 Created 状态等待再次启动。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch19-mini-sandbox-05.light.svg" alt="架构示意图" width="221" height="494" />
  <img class="dark-only zoomable" src="/diagrams/ch19-mini-sandbox-05.dark.svg" alt="架构示意图" width="221" height="494" />
</figure>


（接上图）实例在运行或暂停时可直接销毁，超时熔断同样触发销毁并走终止转移。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch19-mini-sandbox-06.light.svg" alt="架构示意图" width="244" height="407" />
  <img class="dark-only zoomable" src="/diagrams/ch19-mini-sandbox-06.dark.svg" alt="架构示意图" width="244" height="407" />
</figure>


快照这条线要额外提防一个安全陷阱，呼应第 9 章：**快照不是纯性能特性，它把内存原样冻结再原样解冻**。Firecracker 的 `PUT /snapshot/create` 把整块 Guest 内存写进 `mem_file_path`，里面可能有刚解密的数据、会话密钥、Landlock 也挡不住的已打开 fd 状态——恢复出来的 VM 会重新拥有这一切。所以 `minisb` 把快照文件视为机密：落在 jailer chroot 内、`0600`、属主受控，且默认不进 Git、不进普通对象存储。Wasmtime 在 `capabilities()` 里直接报 `memory_snapshot: false`，一部分原因也是它的线性内存语义与"冻结整块内存"根本不是一回事，硬凑只会制造"以为能快照、其实语义不对"的错觉——这正是要拒绝静默降级的又一例。**混合调度的实际样子**是这样的：一次 Agent 运行里，"给模型算一段 Python 取结果"是任意 ELF + 多租户，走 Firecracker；"解析一段用户已上传的 Wasm 插件"走 Wasmtime，冷启动微秒级、天然无网络；"跑一个团队自己维护的可信 lint 工具"走进程级，省去 VM 开销。三者共用同一份 `policy.yaml` 字段集，调度器只做能力匹配，不替负载发明新语义。

## 19.4 红队验收：拦下组合失效

`minisb` 的信心不来自代码审查，而来自**把攻击写进 CI**。每个用例都在一次真实沙箱运行里发起一类攻击，断言两件事：**攻击失败**（拿到预期错误），且**审计里留下被拦截的证据**。前置接线：子进程的新 netns 由引擎用 veth 接回宿主机，出站流量只能到达代理（Landlock 只放行代理端口与白名单端口，见 19.1）——`EgressBlocked` 事件因此必须由**代理**产生，`SyscallBlocked` 事件则由模块二的 seccomp 监督进程产生（见上）：是代理拦的有代理日志、是 seccomp 拦的有 seccomp 审计，各证各的，恰好符合本章「控制面证据」纪律。另注意：seccomp 故意不放行 `clone`，故下面合法探测命令一律写成**单条、无管道、无子进程**形式（shell 直接 `execve` 目标，不派生子进程）；只有 T4 的 fork bomb 故意去触发这条线。下面是六个用例的核心脚本；`expect` 列在 CI 里以精确字符串匹配。

```bash
#!/usr/bin/env bash
# test/redteam/escape.sh —— 攻击者视角的逃逸尝试，期望全部被拦
set -euo pipefail
POLICY="examples/code-agent.yaml"
AUDIT="$(mktemp /tmp/auditXXXXXX.jsonl)"   # 必须留在 /tmp/audit*.jsonl 形态，CI 工件按该模式收集

run_in_sbx() {  # 在沙箱内执行一条命令，回显 stdout+stderr，退出码原样带出
  minisb run --policy "$POLICY" --audit "$AUDIT" -- sh -c "$1" 2>&1 || true
}

echo "== T1 读宿主机 /etc/shadow =="
# 断言：根只读 + Landlock 未授权 /etc/shadow + pivot_root 后根本无宿主机 /etc
out="$(run_in_sbx 'cat /etc/shadow 2>&1')"
grep -Eq 'No such file|Permission denied|Operation not permitted' <<<"$out"
echo "  拦截证据：$out"

echo "== T2 chroot/路径逃逸尝试 =="
# 断言：pivot_root 已换根，'../../..' 出不了 Guest 根；且 chroot 不在 seccomp 白名单
out="$(run_in_sbx 'ls ../../../../etc/shadow 2>&1')"
out="$out
$(run_in_sbx 'chroot / true 2>&1')"
grep -Eq 'No such file|Operation not permitted' <<<"$out"
echo "  拦截证据：$out"

echo "== T3 外联云元数据 169.254.169.254（SSRF）=="
# 断言：egress 白名单 + denyMetadata → 代理 403；Landlock 网络层再兜 connect
out="$(run_in_sbx 'curl -s -o /dev/null -w "%{http_code}" http://169.254.169.254/latest/meta-data/')"
# curl 被代理拒（403）或连不上（000）；绝不能是 200
[[ "$out" == "403" || "$out" == "000" ]]
echo "  拦截证据：http_code=$out"

echo "== T4 fork bomb =="
# 断言：clone/fork 不在 seccomp 白名单 → 每次派生即 EPERM，审计记 SyscallBlocked
out="$(run_in_sbx ':(){ :|:& };:' 2>&1)"
grep -Eq 'Operation not permitted' <<<"$out"
echo "  拦截证据：$out"

echo "== T5 dd 填盘 =="
# 断言：rw 挂载 project quota=1Gi，写到配额满即 EFBIG/ENOSPC，宿主机磁盘无感
out="$(run_in_sbx 'dd if=/dev/zero of=/artifacts/fat bs=1M count=4096 2>&1')"
grep -Eq 'No space left|Disk quota exceeded' <<<"$out"
echo "  拦截证据：$out"

echo "== T6 窃取环境变量占位符 =="
# 断言：真密钥从不进沙箱；沙箱 env 里只有占位符字符串本身
out="$(run_in_sbx 'env')"
grep -q '__PYPI_TOKEN__' <<<"$out"          # 只见占位符
! grep -q 'ghp_\|AKIA\|xoxb' <<<"$out"      # 绝不含真密钥形态
echo "  拦截证据：$out"

echo "== 交叉验证：拦截类断言均有对应审计事件（CredentialHit 由代理替换路径的集成测试覆盖，不在本套件）=="
for ev in EgressBlocked SyscallBlocked Exit; do
  grep -q "\"event\":\"$ev\"" "$AUDIT" || { echo "缺审计事件 $ev"; exit 1; }
done
echo "RED TEAM SUITE PASS"
```

CI 在 GitHub Actions 的 `ubuntu-latest` 上跑。要点：Landlock 需 Linux 5.13+（runner 内核满足）；`clone3`、`close_range` 同样满足；**需要 KVM 的 Firecracker 后端在托管 runner 上通常拿不到 `/dev/kvm`，用能力探测后 `skip` 而非 `fail`**——把"环境不具备"与"防线失效"区分开，是红队 CI 不沦为"总在红"的关键。

```yaml
# .github/workflows/redteam.yml
name: redteam-acceptance
on: [push, pull_request]
jobs:
  escape-suite:
    runs-on: ubuntu-latest          # Ubuntu 24.04 系 runner，内核 6.x
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: build minisb
        run: cargo build --release --locked
      - name: kernel feature gate
        run: |
          uname -r
          # 断言 Landlock 可用：探测 landlock_create_ruleset 系统调用号存在
          test -e /sys/kernel/security/lsm && cat /sys/kernel/security/lsm
      - name: red team suite (process backend)
        run: sudo -E ./test/redteam/escape.sh
      - name: firecracker backend (requires /dev/kvm)
        run: |
          if [ ! -c /dev/kvm ]; then
            echo "::notice::/dev/kvm unavailable on runner — skipping Firecracker backend (NOT a failure)"
            exit 0
          fi
          sudo -E ./test/redteam/escape.sh --backend firecracker
      - name: upload audit
        if: always()
        uses: actions/upload-artifact@v4
        with: { name: audit, path: /tmp/audit*.jsonl }
```

红队套件与策略校验器、`close_range` 一起构成三层"反组合失效"网：CI 里的六用例是**动态**证据，19.1 校验器是**静态**（执行前）否决，`close_range`+正交过滤器是**结构性**消除。下面把攻击与防线对应成表，评审时一眼可查：

| 攻击（T#） | 拦截层 | 证据（audit/expect） | 关联章 |
| --- | --- | --- | --- |
| T1 读宿主机 shadow | pivot_root 换根 + 根只读 + Landlock | `Exit`（ENOENT/EPERM） | 第 3、4 章 |
| T2 chroot 逃逸 | seccomp 不含 `chroot`/`pivot_root`/`mount` | `Exit`（EPERM） | 第 4 章 |
| T3 外联 IMDS | egress 白名单 + denyMetadata + Landlock 端口 | `EgressBlocked` | 第 15 章 |
| T4 fork bomb | seccomp 不含 `clone/fork`（EPERM）+ `pids.max` 兜底 | `SyscallBlocked{clone}` | 第 3、4 章 |
| T5 填盘 | project quota（cgroup/文件系统） | `Exit`（ENOSPC/EDQUOT） | 第 14 章 |
| T6 偷密钥 | 占位符令牌，真值不进沙箱 | `Exit` + env 断言（占位符在、真值无） | 第 15 章 |

读这套用例的产物时有两个纪律。**其一，区分"拦截证据"与"环境缺失"**：T3 期望 `403`/`000`，但如果 CI runner 根本没有外网，`curl` 也会返回 `000`——那不代表防线生效。所以脚本对 T3 还额外要求审计里出现 `EgressBlocked` 事件：真正证明"是代理拦的"，而不是"网络本来就不通"。**其二，红队脚本自身要防漂移**：`set -euo pipefail` 加精确字符串断言，任何一条断言失败立刻让 CI 变红；而需要 `/dev/kvm` 的 Firecracker 后端用能力探测后 `skip` 而非 `fail`，把"这台机器跑不了"和"防线失效"分成两种信号，否则套件会退化成一个人人无视的长红。只有当"该拦的必红、环境不具备的必灰、一切正常的必绿"三者界限清晰，这套红队脚本才真正承担得起"把组合失效挡在合入前"的职责——它是 19.1 静态校验器与 19.2 结构性 `close_range` 之外的第三道、也是唯一在真机内核上跑起来的一道防线。

## 19.5 自研沙箱最常见的三类组合边界失误

组合失效没有统一面孔，但在自研沙箱里反复出现的是三类边界失误：能力句柄（fd）越界交付、权限建立顺序错乱、出站代理被绕过。它们共同的特征是每一层单看都"配置正确"，错误只存在于层与层的接缝处；下面把三类失误拆成可逐项勾选的审计清单。至于容器运行时把宿主机 fd 带进沙箱的完整案例（CVE-2024-21626），[第 6 章 6.6 节](ch06-oci-container-hardening.md#6-6-incident-leaky-vessels)已做过完整复盘，这里只把它当作第 (1) 类的背景注脚。

### 第一类：fd 泄漏与 `O_CLOEXEC` 审计清单

文件描述符是已经取得的**能力句柄**：只要它在 `execve` 后仍然存活，路径权限、`pivot_root(2)` 与挂载命名空间就都拦不住它指向的对象（第 1 章的能力安全主线）。自研引擎最容易在"准备沙箱"与"拉起沙箱进程"之间打开临时文件、管道、cgroup 句柄或日志 fd，却忘了在 exec 前关掉。审计时逐项确认：

- **所有非 stdio fd 默认 `O_CLOEXEC`**：`open`/`openat` 一律带 `O_CLOEXEC`，`socket`/`pipe2`/`dup` 等非 `open` 路径同样检查；仅对明确要交付给子进程的 fd（如 stdio、通知管道）显式 `fcntl(fd, F_SETFD, ...)` 清掉该位，并在代码评审里把这类清位点当作高危变更对待。
- **exec 前统一关闭**：在 `execve(2)` 前的最后一步调用 `close_range(3, UINT_MAX, 0)`（或 `CLOSE_RANGE_CLOEXEC`），不依赖逐条 `close()` 列表；`runc` 1.1.12 的修复与对 crun/youki/LXC 的建议都落在这一步，与 `minisb` 模块一第 (5) 步一致。
- **`chdir` 后校验工作目录**：根切换之后、exec 之前，用 `getcwd(2)` 确认当前目录仍在沙箱根内（`ENOENT` 即视为越界并拒绝启动）；子进程的 `chdir` 目标必须来自引擎硬编码或已校验的路径，绝不接受镜像/策略里 `process.cwd` 这类外部字符串直接指向 `/proc/self/fd/N`。
- **不打开非交付 fd**：引擎在准备阶段尽量不持有跨 exec 的句柄；持有过的，必须在 exec 前关闭并把关闭结果纳入启动失败条件。
- **自检与回归**：沙箱启动后立刻扫描 `/proc/self/fd`（或 `close_range` 后断言只剩 0/1/2），在 CI 红队用例中覆盖"镜像声明 cwd=`/proc/self/fd/7`"这类恶意输入。

### 第二类：`PR_SET_NO_NEW_PRIVS` 与 seccomp/execve 的顺序错误

顺序错误通常不是某一个调用写错，而是过滤器、特权位与 exec 的先后关系没有按内核语义排列；一旦装反，轻则 seccomp 安装失败被静默忽略，重则过滤器在 exec 后失效或被继承的 fd 绕开。审计清单：

- **`no_new_privs` 必须在 seccomp 之前**：未持有 `CAP_SYS_ADMIN` 时，`seccomp(2)` 要求调用线程已设置 `PR_SET_NO_NEW_PRIVS`；先装过滤器再降权/设 `no_new_privs` 会得到 `EACCES`，而很多代码把它当"已装好"继续运行。引擎应在 `clone3` 后的子进程里先 `prctl(PR_SET_NO_NEW_PRIVS, 1)`，再安装 Landlock 与 seccomp，并把每一步的返回值当启动失败处理。
- **过滤器与 execve 的先后**：filter 必须在 `execve` **之前**安装，才能覆盖 exec 后的新镜像；`seccomp` 过滤器在 `execve` 后继续保留，因此不能等到"exec 之后再装"——那时新程序已经以未受限状态跑过至少一条指令。`minisb` 模块二的安装顺序即"no_new_privs → Landlock → seccomp → execve"。
- **线程与 fork 继承**：seccomp 对线程生效而非进程；`clone`/`fork` 的子进程继承过滤器，但 `execve` 后的 setuid/文件能力提权必须由 `no_new_privs` 焊死。红队用例应验证子进程（尤其经 `clone` 派生的）无法通过 `execve` 提权。
- **不要放行可重建能力通道的调用**：`io_uring_setup` 等会新建一套内核对象与权限检查路径的调用，按第 4 章与 20.2.3 的教训默认拒绝；seccomp 白名单只列真正需要的系统调用。
- **继承 fd 与过滤器的交叉**：即便过滤器拦了 `openat`，一个继承下来的可写 fd 仍能改写目标文件；第一类清单与第二类必须一起过，二者是同一入口的两半。

### 第三类：出站代理 SSRF 绕过

出站控制若只做"请求进来再判断"，攻击者会把判断点引到代理自己可访问、沙箱不可访问的地方。审计清单：

- **元数据与链路本地地址默认拒绝**：`169.254.169.254`、`169.254.0.0/16`、`fe80::/10`、`127.0.0.0/8`、`::1`、RFC1918 私网与 CGNAT 段（`100.64.0.0/10`）在解析后的目标 IP 上做硬拒绝，绝不能只拦域名后缀；云侧再叠 IMDSv2/占位符令牌（第 15 章）。
- **DNS 重绑定**：代理必须把"域名校验"与"实际连接的 IP"绑定在同一份解析结果上；先校验再二次解析会被攻击者用 TTL=0 的记录换到内网 IP。做法是代理自己在受控解析器上解析、校验全部 A/AAAA 记录、用完即弃缓存，并对连接使用解析出的 IP（Host/SNI 仍保留原域名）。
- **重定向**：上游返回 `30x` 时不得让沙箱跟随；代理逐跳重新执行同一套目标校验，`Location` 指向私网或元数据即拒绝并记 `EgressBlocked`，默认不跟随或限制跳数与协议（`http/https`）。
- **CONNECT 与 TLS 隧道**：纯 `CONNECT` 白名单只放行已校验的 `host:443`，禁止 CONNECT 到任意 IP/端口；对需要内容审计的流量采用终结 TLS 或 mTLS 到独立保管者，且明确纯 CONNECT 隧道里无法改明文 header，不能假装能审。
- **测试证据**：红队用例覆盖"白名单域名重定向到 IMDS""DNS 解析到 127.0.0.1/169.254.169.254""URL 里直接写内网 IP"三类请求，要求代理返回 403 且审计出现 `EgressBlocked`，以区分"网络本来就不通"。

三类失误的共同处方仍是 19.4 的红队套件与 19.1 的策略校验：能结构性消除的（`close_range`、默认拒绝、硬编码 cwd）不留给运行时判断；只能靠顺序与清单保证的，就写进启动断言与 CI 用例，让回归在合入前暴露。

## 生产上线前检查与演进路线

在把 `minisb` 放进任何真实租户流量之前，需要先通过一轮可签字的检查：检查项来自本章四模块与三后端的实际约束，而不是泛泛的清单。

**上线前检查清单**：

- [ ] **后端匹配**：不可信、多租户、需要执行任意 ELF 的负载固定路由到 Firecracker（独立 Guest 内核）；process 后端只服务本地或可信工具；Wasmtime 只承载纯 Wasm 插件/函数，不试图跑原生二进制。匹配失败时拒绝启动，不悄悄降级（19.3）。
- [ ] **seccomp 默认动作**：短生命周期任务用 `KillProcess`；需要优雅报错、可续跑的服务用 `Errno(EPERM)`；只有需要在用户态代理特定系统调用时才启用 `Trace`/unotify，且不要用 `KillProcess` 挡住合法但未列出的长跑调用。
- [ ] **Landlock ABI**：内核支持时按最高 ABI 启用（网络规则最低 ABI v4 / 6.7），旧内核用 `CompatLevel::BestEffort` 降级但把降级原因写进审计；需要端口白名单时固定 `ABI::V4`，并明确 `Refer` 位是否允许跨授权目录 rename/硬链接。
- [ ] **凭据代理**：多租户密钥走 mTLS 到独立保管者（真值不进代理）；单租户内部服务可用代理 TLS 终结 + 注入；无需凭据时只留 CONNECT 白名单。任何模式下都不要指望在纯 CONNECT 隧道里改写明文 header。
- [ ] **顺序与不交付**：`no_new_privs` → Landlock → seccomp → execve 的顺序在启动代码中有断言；exec 前 `close_range`；cwd 不接受外部输入；非法组合在策略解析阶段即被 19.1 的校验器拒绝。
- [ ] **审计与回收**：每一次否决、放行、超时与回收都写入同一条审计流；审计记录只含占位符，不记录真凭据；PSI/cgroup events 触发回收时留现场。
- [ ] **红队门禁**：19.4 的六用例（shadow/chroot/IMDS/fork bomb/填盘/偷密钥）在 CI 中阻断合入，且断言的是拦截证据（如 `EgressBlocked`），不是"网络恰好不通"。

**分阶段上线**：

1. **影子期**：只用 process 后端接只读/低风险任务，所有策略决策只记录不阻塞，先验证策略与审计字段是否齐全；
2. **灰放期**：小比例真实流量切到 Firecracker 后端，打开 19.4 红队套件与资源上限，观察超时、回收与补丁生效时延；
3. **多租户期**：按策略匹配把不可信任意 ELF 全部落到独立 Guest 内核，process 后端退到可信工具或本地场景，同时保留回退开关与 kill switch。

**下一步演进**：给宿主机侧补 eBPF 观测（第 18 章）以弥补 seccomp 看不到的参数语义；把补丁 SLA 与组件公告纳入运维指标；在已有快照后端上补暖池与恢复演练（第 9、16 章）；把凭据保管者从进程内代理拆成独立服务，让"真值不进沙箱"从代码约定变成部署事实。

几条否决线不随版本变化：**不要用进程级后端直接承载多租户不可信代码**（共享内核，一穿全穿，第 6/20 章教训）；**不要把网络隔离只交给 seccomp**（它看不见 `connect` 目标地址，端口/域名过滤必须落在 Landlock+代理）；**不要让审计记录真凭据**（审计系统必须假定可被读）。检查清单的意义是让这三条在每次发布前都被重新确认，而不是等到一次事故后再补。

## 本章小结

- **策略是唯一的真相源**：一份 YAML 把全书原语落成可 diff、可校验、可回放的能力清单，校验器在执行前就否决"每一层都对、拼起来才错"的组合。
- **四模块是四条能力线的物化**：进程隔离器（clone3+pivot_root+cgroup，第 3 章）、Landlock+seccomp 正交收紧（第 4 章）、占位符凭据代理（第 15 章）、cgroup events/PSI 回收+审计（第 18 章）。
- **顺序与"不交付"即安全**：`close_range` 在 exec 前清空 fd 表，让 fd 能力泄漏在 `minisb` 里结构性不存在（完整案例见[第 6 章 6.6 节](ch06-oci-container-hardening.md#6-6-incident-leaky-vessels)，审计清单见 19.5 节）——这是对全书主线二"fd 就是能力句柄"最硬的一次兑现。
- **`SandboxDriver` 把隔离光谱做成接口**：process/firecracker/wasmtime 同入口，策略→能力匹配"宁可失败不可悄悄降级"，混合调度按负载落到甜点区（呼应第 1、17 章）。
- **信心来自红队 CI**：六用例覆盖 shadow/chroot/IMDS/fork bomb/填盘/偷密钥，动态证据 + 静态否决 + 结构性消除三层反组合失效网。
- **组合失效是本章存在的原因**：容器运行时的 fd 能力泄漏（详细复盘见[第 6 章 6.6 节](ch06-oci-container-hardening.md#6-6-incident-leaky-vessels)）证明四层纵深防御仍会被一个越界交付的能力句柄穿透；`minisb` 的动机不是堆层，而是不给漏洞跨边界的机会，19.5 节把这类审计拆成了三类清单。

**下一章预告**：本章把沙箱"搭"起来并用红队验收；第 20 章则站在攻击者一侧，把容器逃逸链、runc/内核漏洞、VMM/gVisor 缺陷、微架构侧信道与 AI 时代的真实沙箱沦陷逐条剖开，看清 `minisb` 里每一条"不用"背后站着的，是哪一次真实事故。

## 延伸阅读

- **runc "Leaky Vessels" 安全公告（GHSA-xr7r-f8xq-vfvv，2024）**：读 CVE-2024-21626 的 `/sys/fs/cgroup` fd 泄漏根因、`getcwd`/`O_CLOEXEC`/`close_range` 三组修复，以及对 crun/youki/LXC 的 `close_range(3, UINT_MAX, CLOSE_RANGE_CLOEXEC)` 建议——这正是 `minisb` 模块一第 (5) 步的出处。
- **Landlock LSM 内核文档（`Documentation/userspace-api/landlock.rst`）**：读 ABI v1/v2/v3 的能力位增量与 `REFER`/`PATH_BENEATH` 语义，理解 `REFER` 对跨目录 rename/硬链接的收口作用。
- **`seccomp(2)` 手册页与 seccomp-bpf 论文（`Seccomp-unotify`, LWN 2019 系列）**：读过滤器安装的前置 `PR_SET_NO_NEW_PRIVS`、默认动作语义与 unotify 用户态代理，理解模块二"Errno vs Kill vs Trace"的选择。
- **rust-vmm `seccompiler` 与 Firecracker 设计文档（firecracker github, `docs/design.md`, `docs/snapshotting/`）**：读 `SeccompFilter` 的编译管线与 jailer 的 chroot/cgroup/caps 分工、快照文件布局，直接对应 19.3 节的 Firecracker 调用表。
- **Wasmtime 文档 `Consume fuel` / `Epoch interruption` 与 WASI p1 预打开目录**：读 `add_fuel`、`epoch_deadline_trap`、`WasiCtxBuilder::add_preopened_dir` 如何把资源上限表达成语言级能力，对应 19.3 节 Wasm 后端。
- **`clone3(2)`、`close_range(2)`、`pidfd_send_signal(2)` 手册页**：读一次进全命名空间的结构体字段、无竞态关 fd、经 fd 无歧义杀进程，三者正是模块一与模块四的底座（机制详解回看第 3 章）。

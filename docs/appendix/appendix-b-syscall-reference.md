# 附录 B Linux 沙箱开发核心系统调用与内核接口速查

> 编号沿用 man page 惯例：`(2)` 系统调用、`(7)` 概览、`(5)` 文件格式。特性尽量标注进入主线的内核版本；实际可用性以目标发行版内核与配置（`CONFIG_*`）为准，用前务必 `man` 与 `/boot/config-$(uname -r)` 核对。

## B.1 进程、命名空间与线程

| 接口 | 节 | 用途 / 关键点 |
| :--- | :---: | :--- |
| `clone(2)` | 2 | 创建进程并可同时创建 namespace（`CLONE_NEWNS/NEWPID/NEWNET/NEWIPC/NEWUTS/NEWUSER/NEWCGROUP`）；`CLONE_PARENT` 影响父链与信号语义 |
| `clone3(2)` | 2 | `clone(2)` 的可扩展替代，`struct clone_args`；`CLONE_NEWTIME`（time ns，5.6）；用 `set_tid`/`pidfd` 字段 |
| `unshare(2)` | 2 | 让当前进程脱离某 namespace（免 fork）；`unshare -Urn` 快速试验 |
| `setns(2)` | 2 | 加入已存在的 namespace（经 `/proc/<pid>/ns/*` 或绑定挂载 fd）；`nsenter(1)` 基于此 |
| `pidfd_open(2)` | 2 | 获得表示进程的稳定 fd，避免 PID 复用竞态；配合 `seccomp`/`procfs` 安全引用 |
| `pidfd_getfd(2)` | 2 | 从目标进程克隆 fd，用于**受控**的文件描述符注入；seccomp-unotify 安全范式的关键 |
| `pidfd_send_signal(2)` | 2 | 对 pidfd 定向发信号，无 PID 复用歧义 |
| `waitid(2)` | 2 | 精确等待子进程状态（`WNOWAIT` 观察不收割） |
| `namespaces(7)` | 7 | 八大 namespace 语义与 `/proc` 接口总览 |
| `user_namespaces(7)` | 7 | UID/GID 映射、`uid_map`/`gid_map`、`setgroups`、`newuidmap` SUID helper 与内核 `max_user_namespaces` |

## B.2 文件系统与挂载

| 接口 | 节 | 用途 / 关键点 |
| :--- | :---: | :--- |
| `mount(2)` | 2 | 挂载/绑定/传播；`MS_BIND`、`MS_REC`、`MS_PRIVATE`/`MS_SLAVE`/`MS_SHARED`、`MS_RDONLY`、`MS_REMOUNT`（改属性需二次 remount） |
| `pivot_root(2)` | 2 | 切换根文件系统并把旧根移入 put_old；需先把目标设为新挂载点且非共享传播 |
| `chroot(2)` | 2 | 仅改根目录，**非安全边界**（可 `chdir("..")`+`chroot` 逃逸），见第 3 章 |
| `open_tree(2)` | 2 | 把挂载点克隆为 detached mount fd（5.2，`OPEN_TREE_CLONE` 需 `CAP_SYS_ADMIN`），配合 `move_mount`/`mount_setattr` 组装 |
| `move_mount(2)` | 2 | 在新式 API 中移动挂载（5.2）；`AT_*` 标志控制目标 |
| `fsopen(2)`/`fsconfig(2)`/`fsmount(2)` | 2 | 新式文件系统配置/挂载 API（5.2）；历史上 `fsconfig` 整型溢出 CVE-2022-0185 相关 |
| `memfd_create(2)` | 2 | 匿名内存文件，不落盘；沙箱内暂存、隐藏可执行体的双面刃 |
| `finit_module(2)`/`init_module(2)` | 2 | 加载内核模块；沙箱应经 seccomp 拒绝，除非明确 `CAP_SYS_MODULE` |
| `statx(2)` | 2 | 增强 stat，含 `STATX_DIOALIGN`（6.1）等；用于安全获取路径属性 |
| `copy_file_range(2)` | 2 | 内核内文件拷贝（CoW 可能生效），影响配额/去重语义 |
| `ioctl_ficlonerange(2)` | 2 | 文件范围 reflink（CoW 克隆），快照/去重相关 |

## B.3 特权、能力与拦截

| 接口 | 节 | 用途 / 关键点 |
| :--- | :---: | :--- |
| `prctl(2)` | 2 | `PR_SET_NO_NEW_PRIVS`（3.5，切断 setuid/dumpable 提权，Landlock/seccomp 前置）、`PR_CAPBSET_DROP`、`PR_SET_SECCOMP`、`PR_SET_PDEATHSIG`、`PR_CAP_AMBIENT` |
| `capset(2)`/`capget(2)` | 2 | 读进程五能力集（Permitted/Inheritable/Effective/Bounding/Ambient）；`capsh(1)` 调试 |
| `seccomp(2)` | 2 | operation：`SECCOMP_SET_MODE_STRICT`/`SECCOMP_SET_MODE_FILTER`、`SECCOMP_GET_ACTION_AVAIL`/`GET_NOTIF_SIZES`；`SECCOMP_FILTER_FLAG_*`（LOG/TSYNC/NEW_LISTENER） |
| `seccomp_unotify(2)` | 2 | 用户态通知代理（5.0）：`SECCOMP_IOCTL_NOTIF_RECV/NOTIF_SEND/ID_VALID/ADDFD`（前缀是 `SECCOMP_IOCTL_`，不是 `SECCOMP_FILTER_CMD_`，也没有 `GET_FD`）；`ADDFD` 由内核把代理侧 fd 装进目标进程的 fd 表，"从目标进程取已有 fd"是另一个接口 `pidfd_getfd(2)`；尺寸与开关见 `SECCOMP_GET_NOTIF_SIZES`、`SECCOMP_FILTER_FLAG_NEW_LISTENER`；TOCTOU 见第 4 章 |
| `landlock_create_ruleset(2)` | 2 | 建 Landlock 规则集（5.13），探测 ABI 版本（`LANDLOCK_CREATE_RULESET_VERSION`） |
| `landlock_add_rule(2)` | 2 | 加规则：`LANDLOCK_RULE_PATH_BENEATH`、`LANDLOCK_RULE_NET_PORT`（网络自 ABI v4 / 6.7；scope 是 ruleset 的 `scoped` 字段，不是规则） |
| `landlock_restrict_self(2)` | 2 | 生效规则集，**不可撤销**，可叠加；`flags` 在 ABI v7 前必须为 0，v7+ 控制审计日志（`LOG_*`）、v8+ 支持 `TSYNC` |
| `personality(2)` | 2 | `READ_IMPLIES_EXEC`、`ADDR_NO_RANDOMIZE` 等影响安全属性，沙箱通常显式禁止 `READ_IMPLIES_EXEC`（防可读页隐含可执行） |
| `process_vm_readv(2)`/`process_vm_writev(2)` | 2 | 跨进程内存读写，信息泄漏面之一，seccomp 常拒绝 |
| `ptrace(2)` | 2 | 跟踪/注入；`PTRACE_TRACEME`；沙箱通常禁止（`yama ptrace_scope`） |

## B.4 cgroup、资源与内存

| 接口 | 节 | 用途 / 关键点 |
| :--- | :---: | :--- |
| `cgroups(7)` | 7 | v1 多层级 vs v2 统一层级；`cgroup.controllers`、`cgroup.subtree_control` 委派 |
| `cgroup_namespaces(7)` | 7 | 隔离 `/proc/*/cgroup` 视图，隐藏宿主机 cgroup 路径 |
| `pids.max` / `cgroup.procs` | - | 防 fork bomb；`cgroup.freeze` 冻结留现场 |
| `memory.max` / `memory.high` / `memory.swap.max` | - | 硬限 / 软 throttle / swap 限；`memory.oom.group` 组级 OOM |
| `cpu.max` / `cpuset.cpus.effective` | - | CFS 配额 / CPU 亲和与绑核（缓解侧信道） |
| `io.max` | - | 块 I/O 带宽与 IOPS 限流，防磁盘 noisy neighbor |
| `sched_setaffinity(2)` | 2 | 绑核配合关闭 SMT 降低同核侧信道 |
| `userfaultfd(2)` | 2 | 用户态缺页处理，快照/迁移按需分页核心（`UFFD_FEATURE_MISSING_HUGETLBFS` 等） |
| `madvise(2)` | 2 | `MADV_DONTNEED`/`MADV_FREE`/`MADV_HUGEPAGE`；内存回收与快照差分 |
| `mlock(2)` | 2 | 锁页防敏感数据换出；机密数据驻留 |
| `process_madvise(2)` | 2 | 对 pidfd 批量 madvise（5.10），需权限 |

## B.5 虚拟化与快照

| 接口 | 节 | 用途 / 关键点 |
| :--- | :---: | :--- |
| `/dev/kvm` `KVM_CREATE_VM` | ioctl | 创建 VM（KVM 自 2.6.20；`KVM_X86_SW_PROTECTED_VM` 需 6.9+），可选机密 VM 类型 |
| `KVM_SET_USER_MEMORY_REGION` | ioctl | 注册 Guest 内存（userspace 提供 HVA） |
| `KVM_CREATE_VCPU` / `KVM_RUN` | ioctl | 创建/运行 vCPU，返回 exit reason |
| `KVM_GET_REGS`/`_SREGS`/`_MSRS`/`_XSAVE` | ioctl | 读写 vCPU 状态，快照核心 |
| `KVM irqfd`/`ioeventfd` | ioctl | 内核态中断/IO 事件直通，降低 VM-Exit 开销 |
| `/dev/vhost-net` 等 vhost 节点 | - | 数据面内核加速（virtio），接口见内核文档 `Documentation/…/vhost` |
| `KVM_XEN_HVM_*` | ioctl | Xen PV 支持（现代内核） |

## B.6 网络与凭证（沙箱相关）

| 接口 | 节 | 用途 / 关键点 |
| :--- | :---: | :--- |
| `socket(2)`/`connect(2)` | 2 | seccomp 常按 `domain`（AF_INET/INET6）过滤出站族 |
| `bind(2)`/`listen(2)` | 2 | Landlock 网络 ABI 限制绑定端口 |
| `landlock` scope `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`/`SIGNAL` | - | 约束抽象 UNIX socket 与进程间信号（ABI v6 / 6.12 起） |
| `bpf(2)` `BPF_PROG_LOAD`/`BPF_PROG_ATTACH` | 2 | TC/XDP egress 过滤、LSM hook（KRSI） |
| `getrandom(2)` | 2 | 随机源；快照克隆后熵问题见第 9 章 |
| `vmgenid` / `KVM pv clock` | - | 克隆/恢复后刷新机器唯一性与时钟 |

## B.7 快速自查清单

- 目标内核版本 vs 所需 syscall 的**最低引入版本**（用 `strace -c`/`perf trace` 枚举调用集，`ausearch -m SECCOMP,AVC` 看被拒项）。
- 容器/云环境中 namespace 或特性被 **seccomp/LSM 挡住的降级路径**。
- 敏感 syscall（`ptrace`、`process_vm_readv`、`kexec_load`、`bpf`、`init_module`、`userfaultfd`）是否已在策略中显式裁决。
- `PR_SET_NO_NEW_PRIVS` 是否在 `seccomp`/`Landlock` 之前设置。

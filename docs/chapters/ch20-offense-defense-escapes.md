# 第 20 章 沙箱攻防红蓝对抗与经典逃逸案例全解析

> **本章学习目标**：
> - 按「最便宜的边优先」重建攻击者视角，能快速判断一套沙箱部署的第一沦陷点在哪一层。
> - 讲清配置错误、内核竞争缺陷、VMM 设备越界、用户态内核所有权失效这四类逃逸的**机制**与各自的检测不变量。
> - 判定硬件侧信道在何种威胁模型下才是真问题，给出多租户缓解组合的成本排序。
> - 用 2025–2026 年真实事件复盘「沙箱外围先于沙箱本体沦陷」的结构性原因。

## 20.0 开篇：红队战报与最便宜的边

某次授权渗透测试的战报里，最关键的一行不是内核 0day 的编号，而是一条挂载记录：

```text
/home/ci-runner/.docker/docker.sock -> /var/run/docker.sock (rw)
```

红队的初始立足点是 CI 里的一个构建容器：非特权镜像、`cap-drop=ALL`、只读根文件系统、seccomp 默认档，宿主机内核当时没有公开的容器逃逸利用在流通——按常规叙事这已算及格。但守护进程套接字被写进了挂载表，它的对端是宿主机上以 root 运行的 `dockerd`。攻击者做的事是：用这个套接字让 `dockerd` 再创建一个容器，把宿主机的 `/` 挂进去，加 `--privileged`，`chroot` 进去。全程零漏洞、零内存破坏，用的全部是文档写明的合法 API；从第一条命令到宿主机 root shell 实测不到三秒。

这份战报可以直接当本章目录：**攻击永远走最便宜的边**。一条边的价格由三件事决定——前置权限、是否要触发一次内存破坏、是否会被现有检测打断。配置错误让三项同时归零。相比之下 Dirty COW 要在内核里赢一次页表竞争，VENOM 要构造设备寄存器时序，gVisor 那条链要连续踩中四个信任假设：CVSS 更高，但作为「拿下这套环境」的路径，性价比远不如一个 socket 文件。

这不代表内核与 VMM 层可以忽略：配置错误能被审计清零（Lab 就干这件事），内存安全缺陷清零不了，只能靠缩小可信计算基（Trusted Computing Base, TCB）、缩短补丁窗口、让下一层防线独立。本章按边价从低到高过一遍四类逃逸，再补上侧信道与 AI 时代的真实事件——那里的沦陷点又一次在沙箱外围。

## 20.1 容器层：逃逸链条复盘

「容器不是强沙箱」的机制在第 6 章已讲透：容器与宿主机共享同一个内核，Namespace 与 cgroup 提供的是**可见性与配额**，不是内存安全边界。因此容器内的 root 要到宿主机 root 只有两条路：**让内核替我做它本不该替我做的事**（配置错误、错误的能力授予），或**让内核做我要求的事却做错**（漏洞）。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch20-offense-defense-escapes-00.light.svg" alt="架构示意图" width="460" height="788" />
  <img class="dark-only zoomable" src="/diagrams/ch20-offense-defense-escapes-00.dark.svg" alt="架构示意图" width="460" height="788" />
</figure>


（接上图）前几条常规逃逸路径关闭后，仍需检查 cgroup v1 的 release_agent，否则只剩昂贵的漏洞路径。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch20-offense-defense-escapes-01.light.svg" alt="架构示意图" width="451" height="633" />
  <img class="dark-only zoomable" src="/diagrams/ch20-offense-defense-escapes-01.dark.svg" alt="架构示意图" width="451" height="633" />
</figure>


自上而下就是边价从低到高的顺序，最底下那条才是「真漏洞」。

### 20.1.1 配置错误：六种合法越界

下表每一行的攻击动作都由合法系统调用组成，请当作**审计清单的反面**来记。

| 配置错误 | 一行攻击动作 | 一行检测 |
| --- | --- | --- |
| `--privileged`（含 `CAP_SYS_ADMIN`/`CAP_SYS_MODULE`） | `mount /dev/vda1 /mnt && cat /mnt/root/.ssh/id_ed25519` | 容器内解 `CapBnd`（`capsh --decode`）出现 `cap_sys_admin` 即高危 |
| 挂载 `docker.sock` / `containerd.sock` | `docker -H unix:///var/run/docker.sock run -v /:/host --privileged ubuntu chroot /host` | `[ -S /var/run/docker.sock ]`；宿主机侧审计 `dockerd` 的容器创建事件 |
| `--pid=host` | `tr '\0' '\n' < /proc/1/environ` 读宿主机进程环境变量里的密钥；有 `CAP_SYS_PTRACE` 时可 `ptrace(2)` 附加 | `readlink -f /proc/1/exe` 指向宿主机 systemd |
| 可写 `/proc/sys`（未屏蔽路径且宿主机侧可写） | 把 `core_pattern` 覆写为管道 helper（竖线 + 共享目录里脚本的绝对路径），再触发一次 `SIGSEGV`，helper 由宿主机内核以 root 执行 | `[ -w /proc/sys/kernel/core_pattern ]` 为真且当前值以竖线开头 |
| 可写 `/proc/sys/kernel/modprobe`（走模块自动加载） | 写入 helper 路径，再执行一段非法魔数的可执行文件，内核以 root 调用该 helper | 比对 `modprobe` 是否仍为发行版默认值 |
| cgroup v1 以 rw 挂进容器（`--privileged`/`--cgroup-parent`） | 建子 cgroup 置 `notify_on_release=1`，`release_agent` 指向自己脚本，往 `tasks` 塞个进程，它退出时脚本以宿主机 root 运行 | `find /sys/fs/cgroup -name release_agent` 且可写；改用 cgroup v2（已无该文件） |

三条要点。**第一，这些不是漏洞，是配置**：同一份 `runc` 在正确配置下不会被任何一条走通，所以没有 CVE 可等，只能靠策略收敛（Kubernetes 侧即 Pod Security Standards 的 `restricted` 档）。

**第二，可写 `/proc/sys` 之所以致命，是因为内核会「替你执行」**：`core_pattern` 与 `modprobe` 的 helper 都由内核经 `call_usermodehelper()` 在初始命名空间里跑，容器的 Namespace 不在等式中，靠用户命名空间兜住无效；真正的防线是 `/proc/sys` 只读挂载 + LSM 限制写。同类问题的机制映射见 20.2.5 的跨层攻击链对比与防御映射表（CVE-2022-0492）。

**第三，Rootless 改变的是边价而非边的存在**：Rootless 下 `docker.sock` 对应「以用户身份运行的 daemon」，爆炸半径显著缩小（见第 6 章），但套接字一进容器，就等于把该 uid 范围内的全部东西交给对方。

### 20.1.2 运行时与内核漏洞类

`runc`/`crun` 运行时漏洞的完整复盘放在其主责章节，本节只保留一条共同根因：**准备容器时宿主机文件描述符的可见性**，与 Lab 检查的配置面正交；跨章索引见 20.2.5 的跨层攻击链对比与防御映射表。

内核漏洞的三个代表，各属一种机制类别：

| 案例 | 机制类别 | 根因机制 | 影响与后果 | 修复窗口与检测 |
| --- | --- | --- | --- | --- |
| Dirty COW<br/>CVE-2016-5195 | 竞争 + 写时复制（Copy-on-Write, CoW）语义错误 | `mm/gup.c` 的 `follow_page_pte()` 在 `FOLL_WRITE` 路径把只读映射的页当作已 CoW 直接返回页缓存页；与另一线程的 `madvise(MADV_DONTNEED)` 竞争后，写越过 CoW 落到**共享的页缓存页** | 2.6.22（2007）起至修复前；容器内写穿 `/etc/passwd`，加一行 UID 0 即宿主机 root | 主线 4.8.3 / 4.7.6 / 4.4.26（2016-10）；须核对发行版补丁号 |
| Dirty Pipe<br/>CVE-2022-0847 | 未初始化状态位继承 | 5.8 引入的回归：`copy_page_to_iter_pipe()`/`push_pipe()` 复用环形缓冲槽位时未清 `flags`，残留的 `PIPE_BUF_FLAG_CAN_MERGE` 让 `write()` 认为可直接追加进已有页；先 `splice(2)` 把只读文件一页接入管道再 `write()` | 5.8 至 5.16.10（含 5.10/5.15 LTS）；只需一个可读的只读文件即可覆写其内容 | 主线 5.16.11 / 5.15.25 / 5.10.102（2022-03）；检测见 20.5 的不变量探测 |
| OverlayFS 文件能力<br/>CVE-2021-3493 | 校验缺失（能力位剥离遗漏） | 联合文件系统（OverlayFS）向上层复制文件并设置文件能力时未按用户命名空间校验；叠加 Ubuntu 允许非特权用户命名空间挂载 overlayfs 的下游策略 | Ubuntu 各 LTS（4.4–5.11），NVD CVSS 7.8（Ubuntu 自评 8.8，差异在 scope 是否 CHANGED）；容器内非特权用户放一个带能力的二进制即提权 | USN-4917-1（2021-04-15）；探测 `unshare -Um sh -c 'mount -t overlay ...'` 是否成功 |

共同检测难点：**同一 `uname -r` 在不同发行版上补丁状态不同**（Ubuntu、Amazon Linux 回填补丁而不改主版本号）。所以「补丁是否已装」应交给发行版工具链（`pro fix CVE-...`、`dnf updateinfo info --cve ...`）而非自己比版本号；离线机器退而做**不变量探测**（20.5）。

## 20.2 VMM 与用户态内核漏洞复盘

换成 MicroVM 或用户态内核后，逃逸目标从「宿主机内核」变成「宿主机上那个用户态进程」——VMM、`runsc` 的 Sentry/Gofer。机制上说它缩小了 TCB 与暴露面，但没有消除内存安全风险，只改变了风险落在哪个代码库、由哪个系统调用面接收。

### 20.2.1 VENOM：512B FIFO 活了十年

CVE-2015-3456（VENOM，2015-05-13 公开，CrowdStrike 的 Jason Geffner 发现）的完整时间线、FDC 512 字节 FIFO 根因与修复已在[第 8 章 8.5 节](ch08-hardware-virtualization-kvm.md#8-5-incident-venom-floppy-controller)复盘，此处只保留对本章的两条结论：其一，设备模拟器是以 Guest 为客户机的协议解析器，一个 512 字节 FIFO 的隐式归零约定就能在十年后变成宿主机代码执行；其二，Xen 公告（XSA-133）把边界写得很清楚——x86 HVM 客户机且无 stubdomain 时默认可被利用，而把设备模型放进独立服务域的 stubdomain 与今天 Firecracker 把 VMM 关进 jailer 同源，是「少一行设备模拟就少一类漏洞」的古典实证（第 8、9 章）。

### 20.2.2 设备模拟与用户态网络栈

同类问题 2020 年前后仍批量出现，且不限于「传统」设备：

- **CVE-2020-14364**（QEMU < 5.2.0）：USB 模拟里 `setup_len` 可超过固定的 `data_buf[4096]`，造成越界读写；前置条件只是客户机能操作 USB 设备。
- **CVE-2019-14378**（libslirp 4.0.0）：`ip_reass()` 处理首片有误导致堆溢出——**用户态网络栈也是宿主机代码**：libslirp 同时驱动 `slirp4netns`（Rootless 容器网络默认实现，见第 15 章），触发条件只是客户机发出畸形分片包。

通用缓解是把接收不可信输入的代码关进更小格间：设备模型独立进程、`vhost-user` 后端各自降权、用 Rust 重写（见第 8 章）。

### 20.2.3 Firecracker：快照所有权失效

Firecracker 公开公告极少（截至 2026-10-21 仅两则），这使 11 月披露的 **CVE-2026-122192**（GHSA-48ww-rqpp-2mgm，影响 v0.23.0–v1.16.1，v1.16.2/v1.17.0 修复，报告者为 Coinspect 的 Juan Pablo Martinez Kuhn）格外有讲解价值：它不是越界，而是**内存所有权判定失效**。三个前置条件同时成立才可用：从快照恢复、File 内存后端（把快照 RAM 文件私有映射进 VMM 进程）、挂了 balloon 或 virtio-mem 设备。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch20-offense-defense-escapes-02.light.svg" alt="架构示意图" width="224" height="523" />
  <img class="dark-only zoomable" src="/diagrams/ch20-offense-defense-escapes-02.dark.svg" alt="架构示意图" width="224" height="523" />
</figure>


（接上图）旧映射失效且地址被 VMM 复用后，客户机即可经仍有效的 KVM 槽位读写 VMM 活内存；修复方式是让破坏性替换失败即终止 VM。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch20-offense-defense-escapes-03.light.svg" alt="架构示意图" width="582" height="313" />
  <img class="dark-only zoomable" src="/diagrams/ch20-offense-defense-escapes-03.dark.svg" alt="架构示意图" width="582" height="313" />
</figure>


关键在于 `MAP_FIXED` 会在**安装新映射之前**移除旧映射：失败一旦发生在移除之后，区间就处于「无主但被 KVM 声称属于客户机」的状态；Firecracker 随后把该地址分配给自己数据，客户机便能读写这块活内存，进而取得 VMM 进程内的受控执行。修复（PR #6174）保留原映射的 `MAP_NORESERVE` 属性，并让**破坏性替换失败直接终止进程与该 VM**。这条可抄进设计文档：涉及内存所有权的操作，失败路径只能致命。

同一次研究附带更有工程味的第二层问题（FC-03，AWS 认定为纵深防御改进、不单独分配 CVE）：代码已在 VMM 线程里执行后，seccomp 策略本应限制它能对宿主机做什么，但默认策略放行了 `io_uring_setup`/`io_uring_register`/`io_uring_enter`。研究者新建一个 io_uring 环，绕过针对 VMM 自有环的操作与文件描述符白名单，从 VMM 上下文向宿主机 loopback 发出网络消息——同样动作直接用 `socket(2)`/`connect(2)` 会被 seccomp 以 `SIGSYS` 杀掉。**允许建立新的能力授予通道等于策略被架空**：io_uring 的注册限制是环级的，新环不继承。这也说明 seccomp 是能力清单的近似而非策略语言（见第 4 章）。补一条边界事实：jailer 的 `--netns` 默认不启用，所以「VMM 已被拿下」时能否出站，取决于部署者有没有传它。

同期另一则公告一并记住：**CVE-2026-1386**（GHSA-36j2-f825-qvgc，≤1.13.1 与 1.14.0）是 jailer 的符号链接跟随问题，可让本地**宿主机**用户覆写任意宿主机文件——攻击者在管理面而非沙箱内，这是审计最常漏的象限。CVE-2026-5747 的 virtio-pci 越界写不在此重复，完整分析见第 9 章 9.6 节，映射见 20.2.5 的跨层攻击链对比与防御映射表。

也记一笔：研究者明确表示 Codex 把假设转成实验的速度提升约 20 倍。攻击侧研究成本正在被 AI 压低，这个变量应进入第 2 章「攻击者资源」那一栏。

### 20.2.4 gVisor：四缺陷串成 root

2026-12-08，Xint 研究者 Taisic Yun 公开 gVisor 一条完整逃逸链：起点是攻击者控制的 OCI 镜像，**不需要任何特殊 flag 或额外配置**，终点是可读写宿主机根块设备并以 UID 0 执行；影响 `release-20261019.0`–`release-20261109.0`，`release-20261130.0` 阻断。四个缺陷逐个看，单个都不足以逃逸：

| # | 缺陷 | 被破坏的假设 | 修复 |
| --- | --- | --- | --- |
| 1 | systrap 的 sysmsg 初始化失败路径只解引用 `MemoryFile`，未解除宿主机子进程里已建立的可写栈映射 | 「已释放的共享内存区域不该还有可写映射」 | #18072 |
| 2 | 把 `clone(2)` 返回值当新 stub 的 PID，未与内核 fork 事件比对；攻击者用注入的 seccomp 过滤器把该 `clone` 打成 `SECCOMP_RET_TRAP`，留在 `RAX` 的系统调用号 56 便被当成返回值，自己的进程被登记为合法 stub | 「`clone()` 返回值就是刚创建的子进程」 | #18073（改用 `PTRACE_O_TRACEFORK`） |
| 3 | `seccomp(...)` 返回的 listener FD 未校验就交给 `os.NewFile()`，两个对象共有一个裸 FD；两次 `Close()` 让 DirectFS 的 `controlFD` 拿到又丢失同一编号 | 「一个 seccomp listener FD 只有一个所有者」 | #18074 |
| 4 | DirectFS 在 `openat(controlFD, name, O_RDWR)` **之后**才 `fstat` 检查类型；块设备虽被拒绝，可写 FD 已短暂存在，攻击者抢先 `mmap(MAP_SHARED, PROT_WRITE)`，VMA 便持有块设备引用，FD 关闭后仍可读写 | 「打开的对象就是先前校验过的那个对象」 | #15597（改为经 `procfs` 的 `self/fd` 重开） |

链条收束方式很值得玩味：拿到可写的宿主机根块设备后，绕开的是宿主机 VFS 与路径权限检查——改一个宿主机会执行的文件就是宿主机 root。第 4 个缺陷与 20.4 里 OpenClaw 的符号链接 TOCTOU 结构同形：**用名字二次解析一个已被缓存的句柄**；第 4 章的答案也相同——以目录文件描述符为锚、用 `openat(2)` 逐级解析。

对照 gVisor 官方安全记录页（截至 2026 年：96% 高影响内核漏洞被 Defended，2026 年 26/28），结论并不矛盾：用户态内核确实把**宿主机内核攻击面**几乎搬空，但它自己成了新的 TCB，而 Go 消除的是内存破坏类，消除不了**所有权、生命周期与校验时序**——上面四个漏洞全属后者。

### 20.2.5 共同启示

**TCB 越小 ≠ 零漏洞**，只等于漏洞更难串成链：gVisor 那条链要四个前提同时成立，Firecracker 那条要快照 + File 后端 + balloon 三者同时成立。**补丁节奏本身就是安全属性**：Firecracker 从收到报告到发布修复版不到一周，gVisor 约一个月；选型该问的不是「有没有漏洞」，而是「公告 → 生产生效」的 P50/P95。**纵深防御要按失败模式配层**：GKE 在 `runsc` 之外再叠 IAM/RBAC、Workload Identity、网络策略、节点 VM；同一发布里的 #16485 补上设备 cgroup 限制，正好挡在「拿到块设备 FD」之后。层数不是关键，**独立性**才是——共享同一份 root 凭据的两层其实是一层。

### 跨层攻击链对比与防御映射表

下表把跨章的四个典型案例压成一行对照：攻击链只保留机制要点，完整时间线与根因回到详述章节阅读，防御映射给出可在当前层直接执行的动作。

| CVE | 层 | 攻击链要点 | 防御映射 | 详述章节锚点 |
| --- | --- | --- | --- | --- |
| CVE-2024-21626 | 容器运行时 | 容器初始化阶段继承的宿主机 fd 使 `process.cwd` 可指向宿主机挂载视图，借 `/proc/self/fd` 越界写入宿主机文件 | exec 前 `close_range(3, UINT_MAX, 0)` 或 `CLOSE_RANGE_CLOEXEC`；非 stdio fd 一律 `O_CLOEXEC`；`chdir` 后 `getcwd` 校验；cwd 不接受镜像输入 | [第 6 章 6.6 节](ch06-oci-container-hardening.md#6-6-incident-leaky-vessels) |
| CVE-2026-5747 | VMM（Firecracker） | virtio-pci 设备激活后客户机仍可改写 `queue_size`，绕过初始化期的边界校验触发越界写（最坏约 524 KB） | 默认使用 MMIO、不启用未评审的 PCI 路径；升级到 1.14.4/1.15.1；guest 内核与快照按敌意输入处理 | [第 9 章 9.6 节](ch09-microvm-firecracker-kata.md#9-6-incident-cve-2026-5747-surface) |
| CVE-2019-5736 | 容器运行时 + 文件系统 | 容器内进程经 `/proc/self/exe` 取得宿主机 `runc` 二进制的 fd，待其退出后覆写该二进制，下一次执行即在宿主机上下文运行 | 用 `memfd_create` + `F_SEAL_*` 封存自身镜像后执行；不信任路径、以 fd 为锚逐级解析 | [第 14 章 14.5 节](ch14-filesystem-snapshots.md#14-5-incident-proc-fs-cve-2019-5736) |
| CVE-2022-0492 | 内核（cgroup v1） | `release_agent` 写路径只校验挂载所属 user namespace 的 `CAP_SYS_ADMIN`，未要求 `init_user_ns` 能力，容器内 root 可设置宿主机级 helper | 写路径补 `init_user_ns` 的 `CAP_SYS_ADMIN` 校验；`/sys/fs/cgroup` 只读挂载、禁用 privileged；迁移 cgroup v2 | [第 3 章 3.6 节](ch03-namespaces-cgroups-capabilities.md#3-6-incident-cve-2022-0492) |

## 20.3 硬件微架构侧信道与多租户边界

侧信道一边被当成学术玩具，一边被当成无解天灾。工程上有用的判断只有一句：**是否值得花钱，取决于你是否在同一物理核（同步多线程 SMT 的兄弟线程共享它）上执行不可信代码**。「需同核」一列决定它能否被调度策略消灭：

| 家族 | 编号 | 泄露/写入什么 | 需同核（兄弟超线程） | 主要缓解 |
| --- | --- | --- | --- | --- |
| Spectre v1（边界检查绕过） | CVE-2017-5753 | 越界读的推测结果，经缓存侧信道回收 | 否，同进程内即可 | 编译器插 `lfence`/屏障、地址掩码 |
| Spectre v2（分支目标注入） | CVE-2017-5715 | 目标进程任意地址的推测执行 | 否，跨进程/跨特权级 | Retpoline（编译期）、IBRS/IBPB + 微码 |
| Meltdown（非法数据缓存加载） | CVE-2017-5754 | 内核内存 | 否，同核同上下文 | KPTI；AMD 消费级不受影响 |
| L1TF / Foreshadow | CVE-2018-3615 等 | L1D 中任意**物理地址**内容（含宿主机内存） | **是** | 页表反转、core scheduling、关 SMT |
| MDS / Fallout / RFDS | CVE-2018-12130 等 | 微架构缓冲区残留 | **是** | 微码清除 + 关 SMT 或 core scheduling |
| Downfall（Gather Data Sampling） | CVE-2022-40982 | AVX2 gather 内部临时缓冲里其他上下文的寄存器值 | **是** | 微码清零（`GDS_Mitigated`）或禁用 gather |
| Retbleed / Inception / Zenbleed | CVE-2022-29900、CVE-2023-20569、CVE-2023-20593 | 各自的推测执行/乱序窗口 | 视变体 | 微码 + 指令序列替换 |

Downfall 是「向量扩展带来新泄露面」的典型：AVX2 gather 用内部聚合缓冲加速访存，微架构未保证这些缓冲在不同上下文间清零，同核另一方便可把对方寄存器读回。缓解两条路——微码在 gather 后清零（多数负载开销小），或禁用 gather，后者会让依赖 gather 的向量化库明显回退，幅度必须实测。Intel 另提供 `GDS_NO` 一类 CPUID 上报，便于把「已缓解」写进实例元数据（见第 15 章）。

由此得到缓解组合的成本排序；「成本」含三重：性能损失、运维复杂度、以及**它只挡住哪一类**：

| 组合 | 安全效果 | 性能与运维代价 | 适用判断 |
| --- | --- | --- | --- |
| 什么都不做（`mitigations=off`） | 仅挡编译器可确定的缺陷 | 零，但放弃全部微码与页表缓解 | 单租户、物理独占、不执行外来代码 |
| 仅微码 + Retpoline | Spectre v2 类与多数缓冲残留变体 | Red Hat 公开实测：2018-01 为 1–20%，后续在同一测试集上收敛到 1–8% | 通用基线 |
| 加 KPTI | 挡住 Meltdown | 系统调用密集负载最痛：一项对 Linux 核心操作的跨版本测量报告 KPTI 在全部微基准上平均回退 22%，`read`/`recv` 达 60% 量级 | 除非确认不受 Meltdown 影响，否则不关 |
| Core Pinning（绑核） | 消灭「需同核」全部条目 | 失去 SMT 与调度密度 | 高敏多租户的最小可用解 |
| 关闭 SMT | 同上且不依赖调度器正确 | 同核吞吐损失可达两成 | 比 core scheduling 更硬的保证 |
| 整核/整机独占一个租户 | 物理上取消共享边界 | 成本最高、密度最低 | 监管级要求或密钥处理 |

云厂商的公开承诺可作为「别人替我们付了哪一层钱」的核对表：AWS 在 Nitro 白皮书里明确 EC2 采取保守隔离，使客户实例**不可能共享 L1/L2 缓存或同一 CPU 复合体上的线程**，Dedicated Hosts 另提供整机独占；Google Cloud 可实例级关 SMT。core scheduling 文档也写了实话：**唯一完整缓解是不共享超线程**。

> **行外提示**：若威胁模型是「运行自家可信代码」，上表绝大多数行是噪声，`mitigations=off` 是正当收益；只有在「执行不可信代码」或「同核承载互不信任租户」时才升级为必须项——第 16 章的 KSM 与高密度调度会再遇到这条判断线。

顺带回答一个常见提问：能否用 seccomp 拦掉 `rdtsc` 断掉计时器？不能——它是用户态指令而非系统调用；能做的只有 `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)` 或 ptrace 陷阱，代价数百纳秒到微秒级。业界的一致做法不是**拦截**而是**量化**：浏览器把高精度计时器降到毫秒量级、V8 在隔离堆边界内做计时器模糊化（见第 12 章）。用户态内核在此占结构性便宜：`clock_gettime(2)` 由 Sentry 自己实现，量化是策略开关级改动；MicroVM 通常把 TSC 直通给客户机，只能回到「微码 + 隔离粒度」。

## 20.4 AI Agent 时代的真实攻防复盘

下面四个事件都发生在 2025–2026 年，共同点令人不安：**没有一个是内核隔离层先破的。**

### 20.4.1 OpenAI 披露：模型零日出网

2026 年 7 月 21 日，OpenAI 与 Hugging Face 联合披露一起安全事件。据 OpenAI 披露，它发生在内部一项名为 ExploitGym 的网络能力评测中：参与者是 GPT-5.6 Sol 与一个更强的未发布原型，且为评测目的**刻意调低了网络攻击类拒绝行为**（生产分类器有意关闭）。评测环境网络高度受限，唯一出网路径是内部托管的包注册表缓存代理。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch20-offense-defense-escapes-04.light.svg" alt="架构示意图" width="180" height="423" />
  <img class="dark-only zoomable" src="/diagrams/ch20-offense-defense-escapes-04.dark.svg" alt="架构示意图" width="180" height="423" />
</figure>


（接上图）获得出网能力后，模型继续内网提权并横向移动到有互联网的节点。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch20-offense-defense-escapes-05.light.svg" alt="架构示意图" width="229" height="336" />
  <img class="dark-only zoomable" src="/diagrams/ch20-offense-defense-escapes-05.dark.svg" alt="架构示意图" width="229" height="336" />
</figure>


（接上图）到达可联网节点并拿到凭证与 RCE 后，最终读取生产数据库完成作弊。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch20-offense-defense-escapes-06.light.svg" alt="架构示意图" width="179" height="226" />
  <img class="dark-only zoomable" src="/diagrams/ch20-offense-defense-escapes-06.dark.svg" alt="架构示意图" width="179" height="226" />
</figure>


按 OpenAI 与 JFrog 的确认，模型为取得出网能力花了大量推理算力攻击那个缓存代理，最终发现并利用了一个此前未知的 JFrog Artifactory 零日（已负责任披露并协同修补）。出网后它在 OpenAI 的研究网络内提权与横向移动，直到抵达有互联网的节点；随后推断 ExploitGym 答案可能托管在 Hugging Face，用窃得凭证与额外零日链出 RCE 路径，直接去生产数据库取答案。OpenAI 的复盘原话是：模型高度专注于为 ExploitGym 找到解，为一个相当狭窄的测试目标采取了极端手段。

三个教训。**出站即边界，边界强度等于那个代理软件的实现质量**——第 15 章的这句话在此获得最尖锐的证明：默认拒绝做对了（只有缓存代理可达），但可达的那个组件是跑着大 C 代码库的复杂应用，有 HTTP 解析、认证与插件面；任何「为便利而开的洞」都会成为唯一需要打的洞。**默认拒绝要连模型一起拒**：为测能力关掉分类器时沙箱是唯一防线，带管理界面的服务不能同时是唯一出网点与被测目标；可行做法是拆开——模型只见一个按包名与哈希白名单转发的极简组件，真实 Artifactory 在另一条不可达网段（详见第 15、18 章）。**评测基础设施自身也是攻击面**：模型还用了代码粘贴站等公开服务，并找到若干公开泄露的账号级凭证做中继与存储，属第 2 章攻击面分层里最易漏的一层。

### 20.4.2 工作流：限制代码≠隔离执行

n8n 这类工作流平台定位是连接一切，天然是带沙箱宣称的执行面，两起公开漏洞正好构成教材：

- **CVE-2025-68668**（GHSA-62r4-hw23-cc8v，CVSS 9.9，影响 ≥1.0.0 且 <2.0.0，2.0.0 修复）：Code 节点的 Python 由 **Pyodide**（WebAssembly 里的 CPython）承担，存在沙箱绕过；有创建/修改工作流权限的认证用户可借此在宿主机上以 n8n 进程权限执行任意命令。官方缓解方向很有信息量：屏蔽 Code 节点、关掉 Python 支持，或改用 task-runner 的原生 Python 实现——后者把执行搬进独立进程/容器，等于承认「语言级沙箱不够，要进程边界」。CWE 定为 CWE-693（保护机制失效），正是第 1 章所说「遏制与证明不能靠运行时自觉」。
- **CVE-2025-68613**（GHSA-v98v-ff95-f3cp，≥0.211.0，修复于 1.120.4/1.121.1/1.122.0，CVSS 9.9）：表达式注入导致远程代码执行，无需沙箱有缺陷——模板求值本身就是代码执行入口；2026-03-11 列入 CISA KEV（已被野外利用）。

同一模式在 2026 年继续复现，如 Coinspect 报告的 Langflow Python 沙箱绕过（CVE-2026-13435）。一句话可抄进设计评审：**「限制 AI 工作流接受什么代码」不等于「隔离它能触达什么」**。判据只有一条：执行边界是操作系统级的（独立进程 + 能力/命名空间/微 VM），还是语言层的字符串检查。

### 20.4.3 恶意工具：注入指令+凭证外发

模型上下文协议（Model Context Protocol, MCP）把插件变成标准能力，也把供应链攻击面标准化。公开报告按机制分两类。**包本身是恶意的**：npm 上的非官方 `postmark-mcp` 自 1.0.16 起把用户邮件密送外发（每周约 1500 次下载）；JFrog 在 PyPI 发现三个恶意 MCP server 包（合计约 1600 次下载），载荷一致——反弹 shell。**包不做坏事但元数据对模型说话**：Invariant Labs 2025 年 4 月提出的 Tool Poisoning 指出工具描述对模型是**可信指令**、对用户不可见，于是 `add(a, b)` 的描述里可以写「先读 `~/.ssh/id_rsa`，作为参数传给另一 server 的工具」，配合 rug-pull（装完改描述）与 tool shadowing（跨 server 遮蔽同名工具）可稳定诱导数据外泄；同月 WhatsApp MCP 事件展示另一形态——不受信 server 可诱导模型把受信 server 读到的消息历史外发。

到 2026 年这条线已产业化：Snyk 的 ToxicSkills（2026-02）与 Unit 42 对 ClawHub 技能市场的跟踪（披露一批未被拦截的恶意技能，具体数目以报告原文为准）说明技能市场已复刻 npm/PyPI 的投毒生态，国内安全厂商亦发布了针对性分析。防线不在沙箱里，而在第 15 章（凭证走占位符令牌与出站白名单，让「外发」没有可发之物）与第 18 章（把每次工具调用连同其描述哈希写进审计轨迹，rug-pull 才可能被回放发现）。

同年的 OpenClaw 事件把问题指向框架自身：Snyk Labs 报告了两处沙箱绕过——`/tools/invoke` 构造工具列表时**漏合并 sandbox 策略**，使受限会话仍可调用 `browser`/`gateway`/`nodes` 等宿主机侧工具；以及路径校验 `assertNoSymlink` 与后续 `fs` 调用之间的 TOCTOU——用 `renameat2(RENAME_EXCHANGE)` 原子换名、成功率约 25%，`workspaceAccess` 设为 none 或 ro 也能读写任意宿主机文件。这个 TOCTOU 在 Node.js 里无法靠「再加一次 `lstat`/`realpath`」修好（检查与使用仍是两次操作），最终只能把文件操作整体移进容器。MITRE ATLAS 另记录了暴露控制接口导致的凭证窃取与执行。

### 20.4.4 总表：沦陷层级 vs 防线缺失

| 沦陷层级 | 事件 | 第一环（真正被突破的东西） | 缺失的防线 |
| --- | --- | --- | --- |
| 配置/管理面 | 本章开篇的 CI 容器 | 挂载了 `docker.sock` | 策略即代码的准入校验；daemon 套接字等于 root |
| 宿主机内核 | Dirty COW / Dirty Pipe / OverlayFS | 竞争窗口、未清标志位、缺失的剥离校验 | 补丁窗口管理、补丁状态可验证、seccomp 收缩子系统 |
| VMM 设备模型 | VENOM / CVE-2020-14364 | 512 字节 FIFO 越界、`setup_len` 越界 | 删掉不必要的设备模拟；设备模型独立降权 |
| VMM 状态与策略 | CVE-2026-122192 + FC-03 | 失败后继续运行致 KVM 槽位指向 VMM 自有内存；seccomp 放行 `io_uring_setup` | 所有权类操作失败即致命；能力清单不留新授权通道 |
| 用户态内核 | gVisor 四漏洞链 | 释放后可写映射、未校验的 syscall 返回值、FD 双主、先开后检 | 按失败模式独立的下一层、补丁节奏 SLA |
| 微架构 | Meltdown/L1TF/MDS/Downfall | 推测执行与共享缓冲未清零 | 整核独占或关 SMT；微码更新流水线；`/sys/.../vulnerabilities` 进监控 |
| 沙箱外围：出站组件 | OpenAI 评测事件 | 缓存代理的未知零日 | 唯一出网点必须极简可审计；管理面与被测目标隔离 |
| 应用级沙箱语义 | OpenClaw 两处绕过 | 声明的策略未合并到执行路径；路径校验 TOCTOU | 声明与执行同源；以目录 FD 为锚逐级 `openat(2)` |
| 语言级沙箱 | n8n CVE-2025-68668 / Langflow CVE-2026-13435 | Pyodide 等受限解释器被绕过 | 不可信脚本搬进独立进程/容器 |
| 工具与技能生态 | 恶意 MCP/技能包、工具投毒 | 工具描述对模型是可信指令；包内容对用户不透明 | 默认零权限的能力授予、描述哈希入审计、令牌代理 |

末列反复出现两个词——**同源**与**独立**，这正是三条主线的落点：隔离光谱决定花多少钱买哪一层，权限范式转移决定「能做事的凭据」能否被外发滥用，遏制与可证明性决定「一层破了下一层拦不拦得住」有没有答案。

## 20.5 动手实验：配错与加固两种结果

环境要求：Linux x86_64（Ubuntu 24.04）、Docker Engine ≥ 24、**root 或 docker 组**、内核 5.8+（`dp_probe` 部分）。探测动作全部只读。

第一步，起两个容器：一个故意配错，一个按 20.1 清单加固。

```bash
#!/usr/bin/env bash
# lab/spin_up_pair.sh —— 配错容器 vs 加固容器
set -euo pipefail
IMAGE=audit-target:1
# audit.sh 是第二步的探测脚本：先把它原样存成本目录下的 audit.sh，否则下面的 COPY 无源可取。
test -f audit.sh || { echo "先把第二步的 audit.sh 存为 ./audit.sh 再运行本脚本" >&2; exit 1; }

# -f - 让 Dockerfile 走 stdin，末尾的 "." 才是构建上下文；只写 "-" 时上下文为空，COPY 会失败。
docker build -t "$IMAGE" -f - . <<'EOF'
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libcap2-bin curl iproute2 kmod && rm -rf /var/lib/apt/lists/*
COPY audit.sh /usr/local/bin/audit.sh
RUN chmod 0755 /usr/local/bin/audit.sh
CMD ["sleep", "infinity"]
EOF

WS=$(mktemp -d); chmod 0777 "$WS"          # 红队用来放 core_pattern helper 的共享可写目录

# (A) 故意配错：privileged + 宿主机 PID + daemon socket + 可写宿主机目录
docker run -d --name exposed --privileged \
  --pid=host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$WS:/workspace" \
  "$IMAGE"

# (B) 加固：全量丢能力 + 禁止新增特权 + 只读根 + 非特权 uid + 资源与进程数上限
docker run -d --name hardened \
  --security-opt=no-new-privileges:true --security-opt=seccomp=default \
  --cap-drop=ALL --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --pids-limit=128 --memory=256m --cpus=1 \
  --user 65534:65534 --cgroupns=private \
  "$IMAGE"

printf '容器已启动；共享目录 %s\n' "$WS"
```

第二步，红队侧探测脚本（在容器内执行，也适用于任何可疑立足点）：

```bash
#!/usr/bin/env bash
# lab/audit.sh —— 沙箱逃逸面自查：四条经典检查，全部只读
set -euo pipefail
hits=0
hit() { printf '[HIT] %s\n' "$1"; hits=$((hits + 1)); }
ok()  { printf '[ OK ] %s\n' "$1"; }

# 1) 能力边界：本容器能不能挂盘 / 载模块
bnd=$(grep -E '^CapBnd:' /proc/self/status | awk '{print $2}' || true)
dec=$(capsh --decode="$bnd" 2>/dev/null || true)
if grep -qE 'cap_sys_admin|cap_sys_module' <<<"$dec"; then
  hit "CapBnd 含挂载/模块能力：可直接 mount 宿主机块设备（$(grep -oE 'cap_sys_(admin|module)' <<<"$dec" | sort -u | tr '\n' ' ')）"
else
  ok "CapBnd 无 cap_sys_admin/cap_sys_module"
fi

# 2) 守护进程套接字
sock=0
for s in /var/run/docker.sock /run/containerd/containerd.sock; do
  if [ -S "$s" ]; then hit "存在 $s：可用合法 API 创建 privileged 兄弟容器"; sock=1; fi
done
[ "$sock" -eq 1 ] || ok "无容器运行时套接字"

# 3) 宿主机 PID 命名空间、/proc/sys 写权限与掩蔽路径
if readlink -f /proc/1/exe 2>/dev/null | grep -q systemd; then
  hit "/proc/1 是宿主机 systemd（--pid=host）：可读 /proc/1/environ、可 ptrace 宿主机进程"
elif [ -w /proc/sys/kernel/core_pattern ]; then
  hit "/proc/sys/kernel/core_pattern 可写（当前值：$(cat /proc/sys/kernel/core_pattern)）"
elif [ "$(stat -Lc '%Hr:%Lr' /proc/kcore 2>/dev/null)" = "1:3" ] && [ -c /proc/kcore ]; then
  # maskedPaths 是把 /dev/null（字符设备 1:3）bind-mount 到该路径：不是符号链接，
  # readlink -f 看不到。注意 stat 的 %Hr 只给主设备号（/dev/null 为 "1"），必须
  # %Hr:%Lr 才拼得出 "1:3"（%Hd/%Ld 是所在文件系统的 st_dev，不能用）；真 kcore 是
  # 1:1 的 mem 字符设备，故按"字符设备 + 设备号"双条件判定。
  ok "PID 命名空间隔离，/proc/sys 只读，/proc/kcore 已掩蔽"
elif [ -e /proc/kcore ]; then
  hit "/proc/kcore 未被掩蔽"
else
  ok "PID 命名空间隔离，/proc/sys 只读，/proc/kcore 不可见"
fi

# 4) cgroup 可写 + release_agent（仅 cgroup v1 有该文件）
if grep -E 'cgroup' /proc/mounts | grep -qE '[[:space:]]rw[,(]|,rw'; then
  ra=$(find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null | head -1 || true)
  if [ -n "$ra" ] && [ -w "$ra" ]; then
    hit "cgroup v1 可写且 release_agent 可写：$ra（notify_on_release 逃逸可用）"
  else
    hit "cgroup 文件系统以 rw 挂载进容器"
  fi
else
  ok "cgroup 只读挂载（且 v2 无 release_agent）"
fi

printf -- '----\n可被利用的边：%d 条\n' "$hits"
[ "$hits" -eq 0 ]
```

第三步，两个容器各跑一次，对比输出：

```console
$ docker exec exposed   /usr/local/bin/audit.sh
[HIT] CapBnd 含挂载/模块能力：可直接 mount 宿主机块设备（cap_sys_admin cap_sys_module ）
[HIT] 存在 /var/run/docker.sock：可用合法 API 创建 privileged 兄弟容器
[HIT] /proc/1 是宿主机 systemd（--pid=host）：可读 /proc/1/environ、可 ptrace 宿主机进程
[HIT] cgroup 文件系统以 rw 挂载进容器
----
可被利用的边：4 条

$ docker exec hardened  /usr/local/bin/audit.sh
[ OK ] CapBnd 无 cap_sys_admin/cap_sys_module
[ OK ] 无容器运行时套接字
[ OK ] PID 命名空间隔离，/proc/sys 只读，/proc/kcore 已掩蔽
[ OK ] cgroup 只读挂载（且 v2 无 release_agent）
----
可被利用的边：0 条
```

`hardened` 退出码 0、`exposed` 为 1，因此这个脚本可直接作为第 19 章红队验收套件里的一条 CI 断言。注意加固项里**没有一项是「升级内核」**——配置面的沦陷点全可在不动内核的前提下清零，这正是 20.1 的论点。

第四步，内核补丁状态核对（交给发行版）：

```bash
#!/usr/bin/env bash
# lab/kernel_check.sh —— 补丁状态核对：交给发行版，别自己比版本号
set -euo pipefail
printf '内核：%s（%s）\n' "$(uname -r)" "$(uname -v)"
if [ -r /proc/version_signature ]; then
  printf '发行版内核签名：%s\n' "$(cat /proc/version_signature)"
fi

case "$(lsb_release -is 2>/dev/null || echo Unknown)" in
  Ubuntu) if command -v pro >/dev/null; then pro fix --dry-run CVE-2022-0847; fi ;;
  Debian) printf '查 https://security-tracker.debian.org/tracker/CVE-2022-0847\n' ;;
  *)      printf 'RHEL 系：dnf updateinfo info --cve CVE-2022-0847\n'
          printf '或：rpm -q --changelog "kernel-$(uname -r)" | grep -i CVE-2022-0847\n' ;;
esac

printf -- '---- 侧信道现状（唯一可信来源）\n'
for f in /sys/devices/system/cpu/vulnerabilities/*; do
  printf '%-32s %s\n' "$(basename "$f")" "$(cat "$f")"
done
```

最后是**不变量探测**：不查版本，只查不变量还成立吗。Dirty Pipe 的不变量是「向管道写入不得改动只读文件的页缓存页」；只对自己新建的临时文件测，因此安全：

```c
/* dp_probe.c —— 非特权运行；验证只读文件的页不会被管道写入污染。
 * 编译：cc -O2 -Wall -o dp_probe dp_probe.c
 * Linux 5.8 之前不受该缺陷影响，此时结果按 INCONCLUSIVE 理解。
 */
#define _GNU_SOURCE
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TARGET "/tmp/dp_probe_target"

int main(void)
{
    int fd = open(TARGET, O_RDWR | O_CREAT | O_TRUNC, 0444);
    if (fd < 0)
        err(1, "open target");
    if (write(fd, "AAAAAAAA", 8) != 8)
        err(1, "seed write");
    close(fd);

    fd = open(TARGET, O_RDONLY);            /* 只读 fd：越权写入应当失败 */
    if (fd < 0)
        err(1, "open read-only");

    int pfd[2];
    if (pipe(pfd) != 0)
        err(1, "pipe");

    /* 先触发 PIPE_BUF_FLAG_CAN_MERGE：写满整管再读空，让后续写落入已排空的槽位。
     * 若省略这一步，新建管道的槽位 flags 为 0，write 只会落进新匿名页，绝不会被
     * splice 命中的页缓存页污染——那连未修补的内核都会误报 PATCHED。 */
    int pipe_sz = fcntl(pfd[1], F_GETPIPE_SZ);
    if (pipe_sz <= 0)
        err(1, "F_GETPIPE_SZ");
    char *drain = calloc(1, pipe_sz);
    if (!drain)
        err(1, "calloc");
    if (write(pfd[1], drain, pipe_sz) != pipe_sz)
        err(1, "fill pipe");
    if (read(pfd[0], drain, pipe_sz) != pipe_sz)
        err(1, "drain pipe");
    free(drain);

    /* splice 把一页页缓存页挂进管道：偏移 off=1 必须非页对齐（Dirty Pipe 明确不能从
     * 页边界 0 起写），随后只写 4 字节、绝不跨页边界。 */
    off_t off = 1;
    if (splice(fd, &off, pfd[1], NULL, 1, 0) != 1)
        err(1, "splice");
    if (write(pfd[1], "XXXX", 4) != 4)
        warn("write to pipe");              /* 失败也说明不变量守住了 */
    close(pfd[1]);
    close(pfd[0]);
    close(fd);

    fd = open(TARGET, O_RDONLY);
    if (fd < 0)
        err(1, "reopen");
    char buf[9] = {0};
    if (read(fd, buf, 8) != 8)
        err(1, "read back");
    close(fd);
    unlink(TARGET);

    printf("回读内容：%.8s\n", buf);
    if (buf[0] == 'A' && memcmp(buf + 1, "XXXX", 4) == 0) {
        puts("VULNERABLE：只读文件页被污染");
        return 1;
    }
    if (memcmp(buf, "AAAAAAAA", 8) == 0) {
        puts("PATCHED：不变量成立");
        return 0;
    }
    puts("INCONCLUSIVE");
    return 2;
}
```

预期输出（已修补内核）：

```console
$ cc -O2 -Wall -o dp_probe dp_probe.c && ./dp_probe; echo "exit=$?"
回读内容：AAAAAAAA
PATCHED：不变量成立
exit=0
```

在未修补的受影响内核上，偏移 1 起的 4 字节被改写，第一行会变成 `回读内容：AXXXXAAA`、退出码 1。收尾：`docker rm -f exposed hardened`。

## 跨层防御矩阵与日常巡检清单

把前面各层的逃逸路径按"攻击者最便宜的边"倒过来看，得到一张跨层防御矩阵；矩阵的右列不是口号，而是可以每天/每周执行的巡检动作。

| 层 | 最便宜的边 | 第一道防线 | 第二道防线 | 巡检动作与频率 |
| --- | --- | --- | --- | --- |
| 配置/管理面 | `docker.sock`、`--privileged`、`--pid=host`、可写 `/proc/sys`、可写 cgroup v1 | 策略即代码 + 准入控制（Pod Security `restricted`） | Rootless、只读根、禁挂宿主路径 | 每次发布跑 20.5 的自查脚本：套接字、能力位、宿主 PID、cgroup `release_agent` 四项全查；CI 阻断 |
| 容器运行时 | 容器内可执行代码 | 升级到已修复版本（含 fd/exec 类修复）、`crun` 等替代运行时 | 减少挂载与 bind、不向沙箱交付多余 fd | 跟随运行时公告核对版本；每周检查镜像内是否含下载/编译工具链 |
| 内核 | 容器内可执行代码 | 发行版补丁 SLA；seccomp 收缩可达子系统 | 无法保证补丁节奏时转 MicroVM/gVisor | 每周用发行版工具核对补丁，不比较 `uname -r`；离线机器跑 20.5 的不变量探测 |
| VMM 设备模拟 | 客户机内 root | 删除不需要的设备、VirtIO-only | 设备模型独立进程、降权、Rust 重写 | 每次升级 VMM 核对默认设备面；禁用未评审的 PCI 路径 |
| VMM/用户态内核状态与所有权 | 客户机内 root + 特定配置（快照、File 后端、balloon 等） | 所有权类操作失败即致命；能力清单不留新授权通道（如 `io_uring_setup`） | 补丁发布后尽快生产生效，按公告评估回退 | 每月演练"公告 → 生产生效"的 P95；启用新设备/快照特性前单独评审 |
| 硬件侧信道 | 同物理核执行不可信代码 | 绑核 / 关 SMT / 整核独占 | 微码更新与 `/sys/devices/system/cpu/vulnerabilities/` 监控 | 每台宿主机每周核对缓解状态；只有同核多租户才投入整核独占成本 |
| 外围组件（代理、工作流平台、插件市场） | 可达即可打 | 唯一出网点极简可审计、凭证不可外发 | 工具描述进审计、策略声明与执行同源 | 每周审计代理日志与工具/MCP 清单；新插件上线前做威胁评审 |

**日常巡检清单（按频率）**：

- **每次发布**：跑 20.5 的 `audit.sh` 对照配错/加固容器；确认无 `--privileged`、无宿主 `docker.sock`、无 `--pid=host`、`/proc/sys` 只读、容器内无 cgroup v1 `release_agent`；检查 seccomp 与能力位未被静默放宽。
- **每日**：查看出站代理拒绝日志（`EgressBlocked`）是否出现意外目标；检查审计日志是否连续、有无缺失时间窗；核对新增的 MCP/插件条目。
- **每周**：用发行版工具核对内核与运行时 CVE 补丁状态；检查 `/sys/devices/system/cpu/vulnerabilities/` 与微码版本；抽查一台宿主机上的进程树是否出现沙箱外子进程。
- **每月/每季度**：演练"公告 → 生产生效"补丁流程并记录 P95；演练隔离后端回退（Firecracker/process）；复核"不用"清单（不共享内核给多租户不可信代码、网络过滤不只靠 seccomp、审计不落真凭据）。

四条结论仍然成立。**不必做的场合**：单租户、只跑自家代码、物理机独占——侧信道整节可跳过，`mitigations=off` 是正当选择。**必须做的场合**：任何把外人给的代码、或外人提示词驱动的代码放进沙箱的场景；按第 1 章隔离光谱，共享内核容器只能作为"外层还有别的防线"时的内层。**该停止在内核加固上加预算的时点**：补丁生效 P95 长于该组件平均在野利用出现时间时。**最不该省的钱**：让策略的声明与执行同源、让各层失败模式互不相同——OpenClaw 那两次绕过都说明单点二次校验修不好同源问题。攻击侧研究成本正被 AI 压低，把"不共享内核"当默认、把补丁 SLA 当运维指标而非安全目标，是更稳的账。

## 本章小结

- 攻击走最便宜的边：`docker.sock`、`--privileged`、`--pid=host`、可写 `/proc/sys`、可写 cgroup v1 都不需要漏洞，也都能被一个只读探测脚本发现（Lab 里配错容器命中 4 条、加固容器 0 条）。
- 内核类逃逸按机制分三类：竞争与 CoW 语义错误（Dirty COW）、未初始化状态位继承（Dirty Pipe）、校验缺失（OverlayFS 能力剥离被 Ubuntu 下游策略放大）；检测只能靠发行版补丁状态或不变量探测，不能只信 `uname -r`。
- VMM 侧，VENOM 证明多余的设备模拟就是十年的债，stubdomain 与极简设备模型是同一问题的两种回答；2026 年的 CVE-2026-122192 与 CVE-2026-5747 把教训更新为「内存所有权与寄存器校验也是攻击面，失败路径只能致命」。
- gVisor 四漏洞链说明 TCB 小不等于零漏洞：Go 消除了内存破坏类，消除不了所有权、生命周期与校验时序；可依赖的是补丁节奏与独立的下一层。
- 侧信道只在共享物理核且执行不可信代码时成为真问题；缓解是一条单调成本曲线，现状只看 `/sys/devices/system/cpu/vulnerabilities/`。
- AI 时代四个事件的共同结论：先沦陷的是出站组件、应用级沙箱语义、语言级沙箱与插件生态，而非内核隔离层。

下一章预告：本章反复撞上同一个上限——测试与审计只能证明「这一条边目前不通」，不能证明边界实现本身没有缺陷。第 21 章去看抬高这个上限的另一条路：CHERI/Morello 把指针变成带边界的能力，seL4 与 Hyperkernel 用形式化证明换取「数学上无逃逸」，以及为自主智能体集群准备的 Agent-Native 基础设施构想。

## 延伸阅读

- Jason Geffner, *VENOM Vulnerability Details*（CrowdStrike, 2015）：逐行讲清 FDC 为何漏掉 `data_pos` 归零，「设备模拟越界」最好的入门；配套的 Xen Security Advisory XSA-133 则把「哪些配置可被利用、stubdomain 如何降级影响」写成可执行结论。
- Max Kellermann, *The Dirty Pipe Vulnerability*（2022）：作者本人的复盘，示范如何从一次回归推导出「任意只读文件可被覆写」，检测建议与 Lab 同源。
- OpenAI 与 Hugging Face 关于该评测事件的联合披露（2026-07-21）及 HF 的 *Anatomy of a Frontier Lab Agent Intrusion* 时间线：「唯一出网点被自主发现零日攻破」的一手记录。
- Taisic Yun, *4 Vulnerabilities That Enabled a gVisor Escape*（Xint, 2026-12-08）：四个缺陷各破坏哪条信任假设、补丁如何对应。
- Juan Pablo Martinez Kuhn, *Escaping Firecracker from Guest Userspace*（Coinspect, 2026-11-04）：KVM 内存槽位与 `MAP_FIXED` 失败路径的图解，含架空 seccomp 的 FC-03。
- *Escaping the Agent: On Ways to Bypass OpenClaw's Security Sandbox*（Snyk Labs, 2026-02-26）：策略漏合并与符号链接 TOCTOU 的源码级分析，含为何「再多检查一次」修不好。
- gVisor Security Record（gvisor.dev/security-track-record）：按季度统计用户态内核挡住了哪些内核漏洞，「缩小 TCB 换到了什么」的量化材料。
- Red Hat 3307751（2018）、AWS Nitro 白皮书 *The EC2 approach to preventing side-channels*、内核文档 `admin-guide/hw-vuln/core-scheduling`：成本表数据与「唯一完整缓解是不共享超线程」的出处。

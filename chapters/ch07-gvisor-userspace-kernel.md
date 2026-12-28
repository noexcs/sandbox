# 第 7 章 用户态内核与系统调用拦截——gVisor 深度剖析

> **本章学习目标**：
>
> 1. 阐述用户态内核（User-Space Kernel）范式如何在完全不依赖硬件虚拟化的前提下削减宿主机内核攻击面。
> 2. 拆解 gVisor 的进程分工（runsc / Sentry / Gofer）与一次系统调用从应用线程到用户态内核再返回的完整路径。
> 3. 对比 ptrace、KVM、Systrap 三种系统调用拦截平台的机制、硬件前提与性能代价，解释默认平台迁移的原因。
> 4. 评估 gVisor 在 GPU 透传、快照恢复与真实性能画像下的工程适用边界，并能独立完成 runsc 部署与 syscall 可见性对比实验。

## 7.0 开篇：没有 KVM 的公有云，如何托住不可信代码

设想你是一家 Serverless 平台的内核团队负责人。租户提交任意代码——Python 脚本、编译产物、Agent 生成的未审计程序——平台必须在一批共享的通用虚拟机上把它们与彼此、与宿主机隔离开。你的选项看起来只有两个，而两个都不令人满意。

第一个选项是容器。第 6 章已经给出判决：runc 容器没有独立内核，租户代码直接面对宿主机内核完整的系统调用表，一次内核漏洞就是一次逃逸，CVE-2024-21626 里一个泄漏的文件描述符就足以让容器反过来奴役宿主机。把 seccomp 过滤器收紧可以削减调用面，但代价是兼容性不断塌方，而且过滤器本身成了策略维护的泥潭。

第二个选项是微型虚拟机（MicroVM）。Firecracker 们用 KVM 给出了干净的硬件边界，但它在很多环境里**根本跑不起来**：公有云的普通实例默认不开放嵌套虚拟化（nested virtualization），即便开放，VM 里跑 VM 的性能也高度依赖宿主机调度器与厂商心情，不可预测；ARM 实例的支持状况更参差。而你买的可能恰好就是这种实例——Cloud Run 早期团队正是被「想跑不可信多租户代码、但机器上没有可靠 KVM」这个死结逼出了第三条路。

第三条路就是本章的主角 gVisor：既然宿主机内核暴露的系统调用表是攻击面，那就**不让应用直接碰它**——用一个跑在用户态的进程把 Linux 内核的系统调用语义重新实现一遍，应用发出的每一个 `syscall` 都被劫持进这个「用户态内核」，宿主机内核只允许对它的实现者开放极小的一撮调用。它不需要任何虚拟化扩展，进程模型和容器一样轻，却把租户与宿主机内核之间隔开了一整个协议栈。

这条路的根本矛盾也由此埋下：**隔离强度来自「重新实现内核」，性能风险同样来自「重新实现内核」**——每一次系统调用都要跨越一次真实的执行边界，文件系统与网络栈的每一层都要重新走一遍用户态代码。本章先讲这个范式的世界观（7.1），再拆开 gVisor 的进程与数据流（7.2），追踪三代拦截平台的演进（7.3），最后落到特性、性能与安全记录（7.4），并用实验和真实漏洞复盘收尾。

## 7.1 用户态内核的核心理念

### 把系统调用表从「共享」变成「私有」

先量化问题。runc 容器里，租户程序能触达的宿主机内核功能面，约等于 Linux 系统调用表的全部条目——四五百项的量级（依内核版本与架构而变），外加这张表背后整个内核的复杂度。第 4 章讲过，用 seccomp 过滤器做减法可以缩小这张表，但通用工作负载要用的调用太多，减到不影响兼容性时，剩下的攻击面依然可观。

用户态内核的解法更彻底：**不在宿主机内核的调用表上做减法，而是换一张表**。gVisor 的官方安全模型文档（Architecture Guide → Security Model）把设计原则概括为两条。第一条：应用与宿主机系统 API 的直接交互被 Sentry 截断——Sentry 是运行在用户态的内核进程，它自己实现了一份 Linux 系统调用表，应用的 `read(2)` 触发的是 gVisor 对 `read(2)` 的 Go 实现，宿主机内核从头到尾不知道发生了什么。第二条：Sentry 自身对宿主机内核的调用面被压缩到一个显式枚举的极小子集，并用 seccomp 过滤器焊死。官方文档对「沙箱能对宿主机做什么」的枚举只有三类能力：

1. 与 Gofer 进程在**已连接的 socket** 上通信（Gofer 是文件代理，见 7.2）；
2. 发起「一组最小的宿主机系统调用」——不包括创建新 socket（除非显式启用宿主机网络模式），不包括打开文件（除非启用 directfs，见 7.2），剩下的主要是文件描述符的复制与关闭、同步、定时器和信号管理；
3. 在一个虚拟以太网设备上读写网络数据包。

也就是说，宿主机内核暴露给用户态的内核级功能面，被翻译成了「在几条已有描述符上收发字节」。按官方安全记录页（Security Track Record）的统计口径，自 2016 年起 GKE 安全公告收录的高影响 Linux 内核漏洞中，约 96% 被 gVisor 直接防御、4% 属于其内部实现同步修复（Patched）、另有约 1% 需要外部缓解（Mitigatable）、0% 处于可被利用状态——这份口径当然由厂商自选样本，但方向是清楚的：**攻击面从一张四百多项的系统调用表，收缩到几十个调用加几条预开描述符**。

### 内存安全语言的红利

替换整张系统调用表意味着把攻击面从宿主机内核「搬」进 Sentry——如果 Sentry 用 C 写成，那只是把同类漏洞换了个地方。gVisor 的三条工程纪律正是冲着这一点（均见于官方安全模型文档）：

- **Sentry 必须是纯 Go 二进制，禁止 CGo**。Go 的边界检查、垃圾回收与并发内存模型，把 C 内核里最高发的两类漏洞——越界读写与释放后使用（use-after-free）——从「靠人肉审计」变成「多数情况下类型与运行时直接拒绝」。
- **`unsafe` 隔离**。所有绕过类型系统的代码只能放在以 `unsafe.go` 结尾的文件里，非 `unsafe` 文件禁止导入 `unsafe` 包，审计者只需盯住一个闭合的小文件集。
- **持续模糊测试**。Sentry 被 syzkaller 等工具不间断轰击，生产崩溃会被回收成分级用例。

还有一条容易被忽视的原则同样在削减攻击面：gVisor **不做直通**——没有任何系统调用被原样传递给宿主机内核，每一个支持的调用都有独立实现；与之配套，它有意**只实现通用功能**，文件系统私有扩展、原始套接字、五花八门的 ioctl 宁缺毋滥。应用兼容性由此成为有意的牺牲品，换来的是 Sentry 自身代码量的克制（呼应第 1 章：攻击面的大小本身就是一种安全属性）。

### 这不是「ptrace 沙箱」

官方 FAQ 专门澄清了最常见的误解。传统 ptrace 沙箱（如早期 syscall 拦截器）的模式是「检查后放行」：沙箱观察调用，认为合法就放回宿主机内核执行。这有两个死穴——被放行的调用仍在宿主机内核里执行，宿主机漏洞依然可打；且检查与使用之间存在检查时刻与使用时刻竞争（Time-of-Check to Time-of-Use, TOCTOU），多线程下无法根除。gVisor 的被跟踪线程（stub）**永远不被允许进入宿主机内核完成一次调用**：调用被截下后由 Sentry 自己执行，把结果寄存器值回填再恢复用户态执行。这在谱系上更接近用户态 Linux（User-Mode Linux）——重新实现，而非审查放行。

下表把本章范式与前后两章的邻居放在一起对照：

| 维度 | runc 容器（第 6 章） | gVisor（本章） | MicroVM（第 9 章） |
| --- | --- | --- | --- |
| 谁实现系统调用语义 | 宿主机内核 | Sentry（用户态 Go 内核） | Guest 内核（经硬件虚拟化） |
| 应用可否直达宿主机内核 | 可以（完整调用表） | 不可以（一律由 Sentry 接管） | 不可以（隔 VMX 根模式） |
| 宿主机内核暴露给「不可信侧」的面 | 完整系统调用表 | 几十个调用 + 预开描述符 | 虚拟机监视器 ioctl（`/dev/kvm`）+ 模拟设备 |
| 硬件前提 | 无 | 无（KVM 平台除外） | 需要虚拟化扩展 |

## 7.2 gVisor 内部架构全景

### 四个进程，各守一段信任边界

gVisor 的一次部署由分工明确的进程组成。`runsc` 是 OCI（Open Container Initiative）运行时规范的命令行入口，`docker`/`containerd` 通过它 `create`/`start` 容器，其角色与 runc 等价（见第 6 章），所以集成进 Kubernetes 就是注册一个 RuntimeClass 的事。真正的隔离发生在它拉起的子进程里：

- **Sentry**：用户态内核本体，Go 实现的 Linux 系统调用表、虚拟文件系统（VFS）、内存管理与用户态网络栈（netstack）。应用的所有线程都以「stub」形式由 Sentry 调度，运行在按容器建立的独立地址空间里。
- **Gofer**：独立的文件代理进程，**容器文件系统在宿主机侧的唯一属主**。Sentry 自己对宿主机文件系统一无所能——它的挂载命名空间恒为空。Gofer 与 Sentry 之间历史上说 9P 协议，现行默认已是 gVisor 自研的轻量协议 LISAFS，RPC 语义相同：路径解析、打开、读写都发往 Gofer 执行。
- **netgofer（实验特性，可选）**：网络栈（netstack）始终在 Sentry 进程内运行；实验性开关 `--netgofer`（取值 `off|proxy|proxy-loopback`，默认 `off`）会拉起一个边车网络代理进程，Sentry 的出网流量改经 Unix socket 交给它代发——移出进程的是「向宿主机网络开口」这条通道本身，而不是 netstack。
- 宿主机内核始终在场，但只与上述进程以极小的调用面交互，且每个进程各自裹着严格的 seccomp 过滤器（seccomp 机制本身见第 4 章）。

```mermaid
flowchart TB
  subgraph sandbox["gVisor 沙箱<br/>实例，每进程<br/>各被 seccomp<br/>过滤器包裹"]
    app["应用线程<br/>（stub，独立<br/>地址空间）"]
    sentry["Sentry：<br/>用户态内核<br/>syscall 表 +<br/>VFS + 内存管理"]
    netd["netstack<br/>（Sentry 内运行；<br/>--netgofer 实验<br/>代理出网）"]
    gofer["Gofer：<br/>文件代理<br/>LISAFS/9P<br/>服务端"]
  end
  runsc["runsc：<br/>OCI 运行时入口<br/>create/start<br/>checkpoint"]
  hostfs["宿主机内核：<br/>文件系统"]
  hostnet["宿主机内核：<br/>veth / TAP<br/>设备"]
  nvidia["宿主机内核：<br/>NVIDIA KMD<br/>（仅 nvproxy<br/>场景）"]
  runsc -->|"创建并监管"| sandbox
  app -->|"syscall<br/>被平台层截获<br/>永不进入<br/>宿主机内核"| sentry
  sentry -->|"LISAFS/9P RPC<br/>directfs 下<br/>预捐赠挂载点 FD"| gofer
  gofer -->|"openat(2) 等<br/>少量宿主机调用"| hostfs
  sentry <-->|"裸以太网帧"| netd
  netd -->|"预开设备 fd<br/>上的读写"| hostnet
  sentry -->|"按驱动版本<br/>白名单的<br/>ioctl(2)"| nvidia
```

注意图中两条「出境」通道都刻意保持了最小语义：文件路径解析永远发生在 Gofer 一侧，宿主机内核看不到沙箱的目录名；网络上宿主机内核只会看到某条 veth 上「出现了帧」，它的 TCP/IP 栈、netfilter、conntrack 对沙箱内部的连接一无所知——不是被过滤了，而是这些连接从来就不存在于宿主机的概念里。

### directfs：性能与边界之间的默认折中

每读一个字节都要走「Sentry → RPC → Gofer → 宿主机调用 → 原路返回」显然昂贵。gVisor 因此默认启用了 directfs：Gofer 在启动时把各挂载点的文件描述符「捐赠」给 Sentry，此后 Sentry 用 `openat(2)`、`fchownat(2)` 这类基于 FD 的调用直接操作文件树。安全性靠三条护栏兜底：Sentry 的 seccomp 过滤器**强制**所有宿主机 `openat(2)` 携带 `O_NOFOLLOW`（符号链接解析被焊死在过滤器参数检查层，呼应第 4 章「按参数过滤」的能力）；能用的根仅限 Gofer 捐赠出的挂载点 FD；宿主机文件描述符不得在启动时泄漏进沙箱。以 `--directfs=false` 可退回「Gofer 代劳一切」的严格模式，用性能换更小的 Sentry 能力面。这个「先检查、后移交句柄，此后只认句柄」的结构，正是主线二里从环境权限到能力句柄的教科书式转换：Sentry 拿到的不是「访问宿主机文件系统的权力」，而是「对指定子树的访问能力」。

## 7.3 系统调用拦截平台演进：ptrace → KVM → Systrap

用户态内核的一切建立在「截获每条系统调用」上。gVisor 把这层抽象成 Platform 接口（分配地址空间、切换执行上下文、映射内存、拦截调用），三代实现正是同一接口的三种写法。

### ptrace 时代：便宜但慢

第一代 ptrace 平台用 `PTRACE_SYSEMU` 驱动 stub 线程：每次执行到系统调用指令，宿主机内核就停下来，Sentry 作为 tracer 被唤醒、读取寄存器、代为执行，再以 `PTRACE_SYSEMU`（单步调试时 `PTRACE_SYSEMU_SINGLESTEP`）恢复——下一条系统调用会再次停在进入点，而不是被放回宿主机内核执行。它的优点是**无处不在**——任何 ptrace 能用的地方（包括无嵌套虚拟化的虚拟机、ARM）都能跑。缺点是每条系统调用都要付一次「陷入—停止—唤醒 tracer—恢复」的完整往返，调度器全程在场，上下文切换开销极高；信号投递同样要经 ptrace 转发，延迟雪上加霜。官方平台指南对此的措辞毫不留情：「ptrace 平台上下文切换开销高，系统调用密集型应用要付出性能惩罚……Systrap 几乎总是更好的选择」。

### KVM 平台：向硬件虚拟化借速度

第二代 KVM 平台（`--platform=kvm`）让 Sentry 同时扮演虚拟机监视器（VMM）与客户机：应用线程运行在 Intel VT-x 的非根模式（non-root）里，`syscall` 指令触发 VM-Exit，Sentry 自己在宿主机用户态处理这个退出并完成调用——拦截变成了「免费的」硬件机制，不需要宿主机内核调度器介入每一次系统调用。裸金属上这是最快的路径；代价一是要 `/dev/kvm`，二是回到本章开头的死结：嵌套虚拟化下性能不可预测，而且正如 7.0 节所述，很多环境压根不提供 KVM。（硬件扩展本身的机制在第 8 章展开。）另一个有意思的推论：KVM 平台下 Sentry 对宿主机的调用需求基本收敛为驱动 `/dev/kvm` 的少量控制 ioctl 加内存管理调用，其 seccomp 过滤器可以收紧到三代平台里最极端的程度——**拦截路径越封闭，Sentry 自己的宿主机面也越小**。

### Systrap：seccomp 陷阱 + 共享内存 + 自改写跳板

第三代 Systrap 平台是如今（2023 年中起）的默认平台，目标是「在虚拟机里、没有 `/dev/kvm` 也能快」。它把三件已有武器拼成一条流水线：

1. **seccomp 陷阱**。给 stub 线程安装 `SECCOMP_RET_TRAP` 动作的过滤器：任何系统调用尝试都不会真正执行，宿主机内核改为向该线程投递 `SIGSYS`（seccomp 各返回动作的语义见第 4 章）。
2. **共享内存旁路**。Sentry 预分配与 stub 共享的内存区。`SIGSYS` 处理函数从信号上下文取出系统调用号与参数写进共享内存环，唤醒 Sentry 执行，结果再经共享内存回写寄存器。相比 ptrace，宿主机内核调度器不再逐调用出场。
3. **x86_64 热路径自改写**。官方在 2023 年 4 月的 Systrap 发布博客里给出了点睛的一笔：信号处理函数会识别应用代码里 `mov $nr, %eax; syscall` 这 7 字节指令模式，通知 Sentry 把它替换成一条 `jmp *%gs:offset` 跳板——直接跳到与信号处理等价的存根代码，系统调用号编码在跳板偏移里。热点路径从此跳过 seccomp 过滤器求值与信号栈构造；每个被改写的系统调用点都对应一个偏移，编号不丢。ARM64 无此优化，但仍受益于前两步。

一次 Systrap 系统调用的完整时序如下：

```mermaid
sequenceDiagram
  participant A as 应用线程（stub）
  participant K as 宿主机内核
  participant S as Sentry
  A->>A: 设置调用号与参数，执行 syscall 指令
  A->>K: 陷入 seccomp 过滤器，命中 SECCOMP_RET_TRAP
  K-->>A: 投递 SIGSYS（系统调用从未被执行）
  A->>S: 信号处理函数把调用号/参数写入共享内存并通知 Sentry
  S->>S: 查自己的 syscall 表执行（VFS、netstack、mm 均为 Go 实现）
  S-->>A: 结果经共享内存回写，恢复寄存器现场
  A->>A: 从 syscall 指令的下一条指令继续
  Note over A,S: x86_64 热路径：syscall 指令已被替换为 jmp 跳板，跳过信号栈构造，直接进存根
```

Systrap 用 ptrace 初始化线程、用 seccomp 与共享内存跑热路径，兼得两者的兼容性（无需虚拟化）与接近 KVM 裸金属的体验。ptrace 平台自此标记为不再支持、将从代码库移除。

| 维度 | ptrace | KVM | Systrap（默认） |
| --- | --- | --- | --- |
| 拦截机制 | `PTRACE_SYSEMU` 停止/恢复 | `syscall` 触发 VM-Exit，Sentry 充当 VMM | `SECCOMP_RET_TRAP` + SIGSYS + 共享内存 + jmp 跳板 |
| 硬件前提 | 无 | 需要 `/dev/kvm`（裸金属最佳，嵌套下劣化） | 无 |
| 每次调用的宿主机内核参与 | 完整调度往返 | 一次 VM-Entry/Exit | 一次信号投递（热路径可再省） |
| 适用场景 | 遗留兼容，正在退场 | 裸金属、对 syscall 延迟极度敏感 | 虚拟机内、ARM、通用生产 |
| 现状 | 已弃用，待移除 | 可选 | 2023 年中起默认 |

## 7.4 高级特性、性能画像与安全记录

### netstack：宿主机网络栈的完全旁路

netstack 是 gVisor 用 Go 从头实现的 TCP/IP 协议族（TCP/UDP/ICMP、socket 语义、路由与 netfilter 的常用替身子集），始终跑在 Sentry 进程内，实验性的 netgofer 边车只代理其向宿主机开口的出网通道（见 7.2）。Sentry 对宿主机的网络需求退化为「在一条预开的 veth/TAP 描述符上收发裸以太网帧」，宿主机内核的网络子系统因此暴露出近似于零的、可被沙箱内代码构造的面——第 2 章攻击面分层里的「传输层/网络层」一整层被从信任基里搬走了。副作用同样明显：所有 TCP 状态机跑在用户态 Go 代码里，高吞吐场景要付 CPU 与延迟的代价；宿主机上的 `ss`/conntrack/eBPF 网络可观测工具对沙箱内部连接视而不见，运维观测必须换到沙箱侧或策略侧（出站治理详见第 15 章）。

### nvproxy：GPU ioctl 代理与它诚实地说出的边界

AI 推理沙箱绕不开 GPU。gVisor 的 GPU 透传代理（nvproxy）以 `--nvproxy` 开启：Sentry 在沙箱内虚拟出 `/dev/nvidiactl`、`/dev/nvidia-uvm`、`/dev/nvidia#` 三类设备节点，应用对它们的 `ioctl(2)` 经参数拷贝进 Sentry 地址空间后，被转发给宿主机 NVIDIA 内核模式驱动（KMD）——ioctl 近乎直通，不做驱动逻辑模拟，所以官方 GPU 文档称 GPU 密集型负载的额外开销可忽略（negligible）。

安全的代价则是精细的白名单工程：宿主机 seccomp 过滤器按 NVPROXY 支持的**驱动版本**枚举允许的系统调用号与参数组合（每个驱动版本一套 ABI，`runsc nvproxy list-supported-drivers` 可查当前窗口），未列入的 ioctl 直接被过滤器拒绝。官方文档罕见地用加粗写明了边界：**NVIDIA 驱动本身的漏洞不在 nvproxy 的保护范围内**——ioctl 毕竟被原样转发进了内核模块；沙箱内也不会获得 DMA 层面的校验，被透传的是设备而不是硬件隔离。换句话说，nvproxy 把「租户 × 宿主机内核」的攻击面收缩保住了，「租户 × GPU 驱动」的攻击面原样留在原地，**驱动必须照常在安全窗口内更新**。这也解释了 nvproxy 支持窗口为何如此克制：仅若干代 GPU 微架构、若干驱动版本、仅 `compute`/`utility` 能力默认放行。

### 快照与恢复：Serverless 冷启动的复用器

因为内核状态本来就是一份用户态 Go 对象图，gVisor 把**快照 / 恢复（Checkpoint/Restore）做成了运行时一等公民**（机制见官方 Checkpoint/Restore 文档）：

```bash
runsc checkpoint --image-path=/var/lib/gvisor/ckpt0 --leave-running <容器 id>
runsc create <新容器 id> && runsc restore --image-path=/var/lib/gvisor/ckpt0 <新容器 id>
```

restore 默认后台进行：内核状态一就绪应用就开始执行，剩余内存页与文件数据异步加载，应用缺哪页就优先拉哪页（与第 9 章 Firecracker 的按需分页（Demand Paging）思路同构），官方称之为压低「时间到第一条指令」。对大模型类应用，checkpoint 默认跳过全零页以砍掉快照体积；GPU 容器可借助 `cuda-checkpoint` 自动化联动。时钟语义被严格定义（`CLOCK_MONOTONIC` 冻结、`CLOCK_BOOTTIME`/`CLOCK_REALTIME` 前跳），CPU 特性差异用 `dev.gvisor.internal.cpufeatures` 注解钉死以保证跨机型可恢复。对 Serverless 场景，这意味着「装好依赖、导完模型、预热完缓存」的进程树可以被冻结成文件、按请求在集群任意节点批量唤醒——冷启动从「重新执行初始化」变成「读一个快照文件」。gVisor 甚至允许沙箱内应用在初始化完成时**自我触发** checkpoint（`/proc/gvisor/checkpoint` 可写注解）。

### 性能画像：一句话「看调用频率」

gVisor 不发布单一总分，官方 Systrap 博客用四个真实负载给出了方向性画像（仓库内 `test/benchmarks` 持续回归）：编译类负载（海量 `open`/`stat`/小文件读写）受系统调用与文件系统双重开销，是 gVisor 最吃亏的画像；ffmpeg 式编解码几乎全在用户态计算，接近原生；TensorFlow CPU 训练居中；Redis 这类高频网络往返被系统调用延迟放大。定式可以收束为：**CPU 密集接近原生，系统调用/IO 密集显著变慢，网络吞吐换 CPU**。做容量规划时应当用自家负载实测，而不是引用任何博客柱状图的像素高度。

## 7.5 动手实验：部署 runsc，看清「谁在执行系统调用」

环境要求：Ubuntu 24.04、Linux 6.8+（gVisor 最低要求 5.9）、Docker CE；x86_64 或 ARM64；宿主机无需任何虚拟化支持。需要 root（安装与观测阶段）。

### Lab 1：安装与 Docker 集成

```bash
#!/usr/bin/env bash
# ch07_install_runsc.sh —— 安装 runsc 并接入 Docker（官方 apt 渠道）
set -euo pipefail
sudo apt-get update
sudo apt-get install -y apt-transport-https ca-certificates curl gnupg
curl -fsSL https://gvisor.dev/archive.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
  | sudo tee /etc/apt/sources.list.d/gvisor.list > /dev/null
sudo apt-get update
sudo apt-get install -y runsc   # 若已安装 Docker，apt 包会自动写入运行时配置
sudo systemctl restart docker
docker run --rm --runtime=runsc hello-world
```

预期输出与 runc 完全一致（含 `Hello from Docker!` 一行）——这正是 gVisor 的设计目标：租户无感。apt 安装的 deb 包会把 runsc 二进制放在 `/usr/bin/runsc` 并自动写入 Docker 运行时配置；若运行时未出现，先执行官方命令 `sudo runsc install`，确需手工写配置时再改 `/etc/docker/daemon.json` 后重启（注意：`/usr/local/bin/runsc` 是 tarball 安装路径，apt 安装应写 `/usr/bin/runsc`）：

```json
{
  "runtimes": {
    "runsc": {
      "path": "/usr/bin/runsc"
    }
  }
}
```

生产提示：**不要**把 runsc 设为全局默认运行时，按需通过 `--runtime` 或 Kubernetes RuntimeClass 选用（详见第 16 章）。

### Lab 2：内核版本字符串与进程拓扑

```bash
#!/usr/bin/env bash
set -euo pipefail
echo "== runc 容器 =="
docker run --rm --runtime=runc alpine:latest uname -r
echo "== runsc 容器 =="
docker run --rm --runtime=runsc alpine:latest uname -r
```

runc 容器打印的正是宿主机内核版本；runsc 容器打印的是 Sentry 提供的兼容版本串（历史上长期为 `4.4.0`，具体值随 runsc 版本变化）。再看进程拓扑——runc 容器里跑的是 `sh`/`node` 本身，而 gVisor 宿主机侧：

```bash
docker run -d --name gv-demo --runtime=runsc alpine:latest sleep 600
docker top gv-demo          # 容器 PID 对应的其实是 Sentry 进程
pgrep -a 'runsc' | grep -v containerd   # 可见 sentry 与 gofer 等分工进程
```

### Lab 3：系统调用可见性——宿主机内核真的什么都没看见

```bash
#!/usr/bin/env bash
# 在 runsc 容器里持续出网，宿主机 strace 观察该容器 PID 的系统调用
set -euo pipefail
docker run -d --name gv-net --runtime=runsc alpine:latest \
  sh -c 'while true; do wget -qO- https://example.com >/dev/null 2>&1 || true; sleep 2; done'
PID=$(docker inspect -f '{{.State.Pid}}' gv-net)
timeout 8 sudo strace -f -p "$PID" -e trace=network,read,write -qq 2>&1 | head -n 30 || true
docker rm -f gv-net
```

预期输出：只有对**已存在**描述符的 `sendto`/`recvfrom`/`read`/`write`（veth 设备上的帧搬运），而**没有任何** `socket()`、`connect()`，也没有指向 `example.com` 的 `getaddrinfo` 触发的查询——域名解析与 TCP 握手整个发生在 Sentry 用户态代码里，宿主机内核没有能记录它们的对象。（个别平台版本下 Sentry 自身占用 ptrace 子系统，attach 可能失败；此时改用 `sudo ls -l /proc/$PID/fd` 观察：Sentry 手里只有个位数的描述符——Gofer socket、veth、日志——而不是连接列表。）对称地，沙箱内 `strace` 看到的那张调用表，也是 Sentry 实现并喂给它的视图；你无法用它证明宿主机内核执行过任何东西。

### Lab 4：`getpid(2)` 微基准——把开销变成数字

```c
/* getpid_bench.c —— 测 getpid(2) 系统调用吞吐，量级参考，勿当产品基准
 * 注意：glibc（≥2.25）在用户态缓存 PID，getpid() 不再陷入内核，
 * 必须用 syscall(2) 直接发系统调用，否则两组测到的都只是用户态函数
 * 编译（宿主机，需 gcc）: gcc -O2 -static -o /tmp/getpid_bench getpid_bench.c
 * 静态链接后可在 musl 容器内直接运行 */
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int main(void) {
    struct timespec t0, t1;
    long n = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) { perror("clock_gettime"); return 1; }
    do {
        for (int i = 0; i < 1000; i++) {
            if (syscall(SYS_getpid) == -1) { perror("syscall(SYS_getpid)"); return 1; }
        }
        n += 1000;
        if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) { perror("clock_gettime"); return 1; }
    } while (t1.tv_sec - t0.tv_sec < 3);
    double s = (double)(t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("%ld calls in %.2fs -> %.0f calls/s\n", n, s, n / s);
    return 0;
}
```

```bash
#!/usr/bin/env bash
set -euo pipefail
gcc -O2 -static -o /tmp/getpid_bench getpid_bench.c
for RT in runc runsc; do
  printf '%-6s ' "$RT"
  docker run --rm --runtime="$RT" -v /tmp/getpid_bench:/bench:ro alpine:latest /bench
done
```

预期量级：`runsc` 组的 calls/s 明显低于 `runc` 组（runc 里 `getpid` 就是宿主机内核的一条廉价系统调用；runsc 里它要完整走一遍 7.3 节的截获路径）。官方 Systrap 博客的对照显示：ptrace 平台下这种单调用往返慢到应用无法忍受，Systrap 显著收窄差距但仍远逊原生——**请用本机实测值做容量测算**，本实验只为让你亲手量出「每条系统调用多付一次跨界」这件事。

### Lab 5：checkpoint / restore——让计数器活过快照

```bash
#!/usr/bin/env bash
# Docker 集成路径：checkpoint 会暂停并停止容器，restore 回同一容器
set -euo pipefail
docker run -d --name gv-ckpt --runtime=runsc busybox:latest \
  sh -c 'i=0; while true; do i=$((i+1)); echo "tick $i"; sleep 2; done'
sleep 9
docker checkpoint create gv-ckpt snap1
docker start --checkpoint snap1 gv-ckpt
sleep 5
docker logs --tail 5 gv-ckpt
docker rm -f gv-ckpt
```

预期输出（示意）：`tick` 序列**跨过快照连续递增**（如 `tick 4/5/6` 后接 `tick 8/9/10`），既不回卷也不重置——变量 `i` 作为 Sentry 快照里的应用内存被原样恢复；`sleep(2)` 的剩余时长也按 `CLOCK_MONOTONIC` 冻结语义续跑。这正是 7.4 节「预热一次、处处唤醒」的最小原型。裸 `runsc checkpoint/restore` 还允许恢复到新容器，Docker 层暂要求同容器（见官方文档兼容性小节）。

## 7.6 事故复盘：一个「沙箱外面」的符号链接——CVE-2024-0132

**时间线**（据 NVIDIA 安全公告、GitHub Security Advisory `GHSA-mjjw-553x-87pq` 与 Wiz 研究文章）：

- 2024 年：安全公司 Wiz 披露 NVIDIA Container Toolkit（NCT）1.16.1 及更早版本存在检查时刻与使用时刻竞争（TOCTOU）漏洞，编号 CVE-2024-0132，评级 Critical。
- 2024 年 9–10 月：NVIDIA 发布安全公告，修复随 NCT 1.16.2 上线（同时修复的还有特制镜像可在宿主机文件系统创建空文件的问题 CVE-2024-0133——数据篡改类，使用 CDI 路径不受影响；后续 1.17.0 再修的同类残留 CVE-2024-0134 同样是特制镜像在宿主机创建未授权文件）。
- gVisor 官方安全记录页将 CVE-2024-0132 列为 Patched，并明确标注「该缺陷发生在容器沙箱边界之外」，影响范围「使用 GPU 的开源容器栈」。

**根因机制**。NCT 的传统工作方式是宿主机侧 prestart 钩子：以 root 身份读取**不可信容器镜像里的目录内容**，把 NVIDIA 驱动库与设备节点挂载/复制到容器指定路径。问题出在「检查—使用」两步之间：恶意镜像在驱动文件的目标路径预先放置符号链接，钩子先检查路径、随后（在竞争窗口内被换成符号链接后）跟随它读写——宿主机 root 进程被容器内容指挥着对任意宿主机路径做文件操作，造成越权访问宿主机文件乃至进一步提权。用第 1 章的语言说，这是教科书级的**困惑的代理人（Confused Deputy）**：手握宿主机 root 环境权限的钩子，接受了低权输入（镜像内路径）的指令。

**与 gVisor 的关系**。漏洞不在 Sentry 也不在 Gofer 的代码里，而在「把 GPU 递进沙箱」的**装配工序**上——用 nvidia-container-runtime 垫片 + runsc 的环境同样中招：gVisor 隔离的是容器**运行期**，钩子执行在**启动前**的宿主机全权上下文里，那时沙箱还不存在。gVisor 阵营的结构性回应正是 7.4 节的 nvproxy + CDI 路线：设备打开发生在沙箱内（Sentry 虚拟设备节点 + ioctl 白名单），库文件的符号链接操作经 CDI 的 `createContainer` 钩子由 runsc 放进**沙箱内**执行——需要宿主机 root 代劳的工序越砍越短。

**启示**。其一，画威胁模型时边界不能只画到沙箱进程组，还要把所有「以宿主机特权触碰租户可控数据」的装配、清理、日志收集进程纳入信任基（TCB）——第 2 章的攻击面分层里这属于「运行时周边工具」层，最容易漏。其二，防线从「钩子自行判断路径可不可信」退化为「宿主机 root 不再跟随任何来自镜像的符号链接/不再按镜像内容操作路径」，正是能力范式（能干活的是被明确授予窄能力的进程，不是全权代理人）的又一次落地。

**近况延伸**。用户态内核自身的代码体量终究是新的攻击面，2026 年下半年到年底有两起各自独立、根因不同的事件。**其一**是 Gofer 的设备透传面：`CVE-2026-96812` / `GHSA-3chr-j932-q9pc` 于 2026 年 9 月 25 日收录进 GitHub Advisory Database——攻击者在容器镜像里预置 `/dev/cuse` 设备节点，Gofer 会把该字符设备透传给容器，经 CUSE 注册宿主机设备并利用其不受限 ioctl 改写 root 权限的 udev 辅助进程内存，取得宿主机 root；GHSA 记录的修复为 commit `573a9e73cf844f`。**其二**是 Theori 旗下 Xint 团队（研究员 Taisic Yun）于 2026 年 12 月 8 日公开的四缺陷串联逃逸链，它不涉及 `/dev/cuse`，而是 systrap 共享内存的 use-after-free（#18072）、`clone()` 返回值未校验被当作新 stub PID（#18073）、seccomp listener FD 的双重属主（#18074），以及 DirectFS「先 open 后查类型」导致宿主块设备 FD 被复用（#15597）；受影响版本为 `release-20261019.0`–`release-20261109.0`，修复分别落在 `release-20261116.0`（#15597）与 `release-20261130.0`（#18072–18074），另有一份绕过 #15597 的第五缺陷报告仍处于厂商协调（vendor review）阶段。两起事件的根因分属两类：前者是**设备透传面**（Gofer 把不该给的字符设备递进了沙箱），后者是**共享内存与文件描述符的生命周期假设**（UAF、返回值未校验、FD 双重属主与复用）。完整的利用链拆解属于第 20 章的攻防复盘，这里只取教训：**「比内核小的攻击面」不等于「零攻击面」，把 Sentry/Gofer 的更新纪律与宿主机内核同等级对待，才配得上它带来的收益**。

## 架构权衡与选型建议

| 决策因子 | runc + seccomp 加固（第 6 章） | gVisor（本章） | Firecracker 类 MicroVM（第 9 章） |
| --- | --- | --- | --- |
| 宿主机内核暴露 | 完整调用表（可裁剪） | 几十个调用 + 预开 FD | `/dev/kvm` + 极简设备模型 |
| 硬件依赖 | 无 | 无（Systrap 默认） | 必须有 KVM/嵌套虚拟化 |
| 内核兼容性（eBPF、io_uring、原始套接字、嵌套容器） | 完整 | 有意子集，缺得多 | Guest 里完整 |
| 系统调用密集负载 | 最快 | 显著开销 | 接近原生但多一层 VM |
| 快照/暖启动工程 | 需 CRIU，脆弱 | 运行时一等公民，含 GPU/后台加载 | 成熟方案，详见第 9 章 |
| GPU | NCT 钩子路线（见 7.6 教训） | nvproxy 白名单代理 | 原生不支持，替代路线详见第 9 章 |
| 每实例额外常驻 | 运行时为瞬时进程，可忽略 | 每沙箱一个 Sentry/Gofer 常驻，随沙箱内负载增长 | 官方口径每实例 <5 MiB |
| 典型画像 | 半可信内部负载 | 无 KVM 环境的多租户不可信代码、AI Agent/代码执行、需要快恢复的 Serverless | 有裸金属/KVM 可用的强隔离多租户 |

**什么时候用 gVisor**：跑不可信代码且（a）拿不到 KVM 或嵌套虚拟化性能不可控，或（b）不想为强隔离放弃容器的网络/存储/编排生态（OCI、CNI、RuntimeClass 直接复用），或（c）快照-恢复是你的核心商业模式。Google Cloud Run 与 GKE 的 gVisor RuntimeClass 就是 (a)+(b) 的注脚，各家 AI Agent 代码执行沙箱大量采用属于 (c)。**什么时候别用**：负载依赖 Sentry 未实现的内核特性（io_uring、`perf_event_open(2)` 类观测、嵌套容器、大量定制 ioctl）——先查官方兼容性矩阵再承诺；CPU 密集且能拿到 KVM 时，MicroVM 的边界更干净；完全可信的内部负载则 runc 加固即可，没必要为隔离付系统调用税（选型决策树在第 17 章收敛）。

## 本章小结

- 用户态内核的本质是**换表而非裁表**：Sentry 用 Go 重新实现 Linux 系统调用表、VFS 与 netstack，应用永远够不到宿主机内核；Sentry 自己则被 seccomp 焊在「预开描述符上的字节搬运」这一最小面内（呼应主线一：隔离光谱上位于容器与 MicroVM 之间的独立物种）。
- 信任基被拆成 runsc / Sentry / Gofer 进程组（网络出网通道可选实验性 netgofer 边车），Gofer 持有容器文件系统在宿主机侧的唯一属主身份，directfs 用「FD 捐赠 + `O_NOFOLLOW` 强制」在性能与边界间取默认折中——困惑的代理人被改造成能力句柄（主线二）。
- 拦截平台从 ptrace 的全程调度往返，到 KVM 借硬件虚拟机（裸金属限定），再到 Systrap 的 seccomp 陷阱 + 共享内存 + x86_64 jmp 跳板——后者让强隔离在无虚拟化环境（含 ARM）里第一次变得便宜。
- 性能画像可收束为一句话：开销 ≈ 系统调用频率 × 单次跨界成本；特性上 nvproxy 白名单代理 GPU ioctl 并诚实划界，快照/恢复是 Serverless 冷启动复用的运行时级答案。
- CVE-2024-0132 提醒我们：隔离叙事最薄弱处常在沙箱边界**之外**的装配工具链；而 2026 年末的链式漏洞研究提醒我们：用户态内核自身也需要严格的更新与收缩纪律。

下一章预告：Systrap 告诉我们没有虚拟化也能跑，但 KVM 平台的 VM-Exit 和 Firecracker 的整个产品都立在硬件虚拟化扩展上——第 8 章我们把 VT-x/AMD-V 的根模式、EPT/NPT 两级页表和 KVM 的用户态 API 一次讲透，为随后的微型虚拟机篇章备好底层地图。

## 延伸阅读

- **gVisor 官方安全模型文档**（gvisor.dev/docs/architecture_guide/security/）：两条设计原则、沙箱对宿主机能力面的三分类枚举与 `unsafe.go` 工程纪律的一手出处。
- **Systrap 发布博客**（Konstantin Bogomolov，gvisor.dev/blog/2023-04-28/systrap-release/）：`SECCOMP_RET_TRAP`、共享内存、`jmp *%gs:offset` 自改写的原始记述，附编译/ffmpeg/TensorFlow/Redis 四类负载对照。
- **gVisor 平台指南与性能指南**（gvisor.dev/docs/architecture_guide/platforms/、.../performance/）：`Platform` 接口抽象、三平台取舍与系统调用开销的官方分析框架。
- **「Containing a Real Vulnerability」博客**（gvisor.dev/blog/2020-09-18/）：Sentry 真实漏洞如何在 seccomp 纵深下被遏制的第一手案例，主线三「遏制」的范本。
- **Directfs 博客**（gvisor.dev/blog/2023-06-27/directfs/）：FD 捐赠与 `O_NOFOLLOW` 强制的设计推演，7.2 节的完整背景。
- **NVIDIA Container Toolkit 安全公告与 GHSA-mjjw-553x-87pq**、**Wiz 的 CVE-2024-0132 深度文章**（wiz.io/blog/nvidia-ai-vulnerability-deep-dive-cve-2024-0132）：装配工具链 TOCTOU 的完整利用机制与修复版本线。
- **User-Mode Linux**（Jeff Dike, 2001，USENIX 5th Annual Linux Showcase & Conference / Ottawa Linux Symposium）：用户态内核不是新物种的历史源头，与 7.1 节的谱系论对照阅读。
- **gVisor Checkpoint/Restore 文档**（gvisor.dev/docs/user_guide/checkpoint_restore/）：后台恢复、零页排除、CPU 特性钉死与 `cuda-checkpoint` 联动的权威定义。

# 第 9 章 MicroVM 架构与核心实现——Firecracker、Cloud Hypervisor 与 Kata Containers

> **本章学习目标**：
> - 掌握 Firecracker「以删除设备换安全与速度」的设计逻辑，能解释 jailer 的进程沙箱构造顺序与 seccomp 白名单的作用边界；
> - 理解 Cloud Hypervisor、libkrun、Kata Containers 在「设备丰富度—隔离强度—启动速度」三角中的不同落点；
> - 能为 Agent 沙箱平台设计「快照模板 + 秒级克隆」的恢复链路，并识别熵重复、时钟跳变、TCP 序列号重放三类快照克隆陷阱；
> - 动手完成一次 microVM 冷启动、vsock 双端通信与「pause → create → load → resume」全流程计时。

## 9.0 开篇：冷启动的数学题

2018 年前后，AWS Lambda 正面临一个典型的规模化困境：函数调用以每月数万亿（trillions）次请求/事件的量级增长，单个客户函数在突发流量到来时需要在秒级补充大量执行环境，流量过去又归零。Lambda 最初的隔离方案是「Linux 容器隔离函数、EC2 虚拟机隔离客户」——但容器共享宿主机内核，一个内核漏洞就可能让不同客户的函数互相看见；而传统虚拟机的启动延迟以秒计，内存开销以百 MB 计，在「平均每次执行可能只有几十毫秒」的负载上完全摊不平。

更锋利的是排队论这把刀。Lambda 的工程师在 NSDI 2020 论文里算了一笔账（Little 定律）：要让用户请求不等待虚拟机启动，宿主机上必须常驻一个预启动的 microVM 暖池（Warm Pool），池子大小 ≈ 创建速率 × 创建延迟。若启动耗时 125 ms，每 8 次/秒的创建速率只需备 1 台预热实例；若启动耗时退化到 2 s，同样的流量就要白养 16 台。启动速度直接决定了整机的经济模型。

于是 Firecracker 团队给自己立了三个硬性设计目标（Agache et al., NSDI 2020）：**冷启动（Cold Start）到应用代码执行小于 125 ms；每个实例的 VMM 自身内存开销小于 5 MiB；单宿主机每秒最多创建 150 台 microVM**——同时保持 KVM 虚拟机级别的硬件隔离，单机运行数千台。这三个数字不是基准测试的花边，而是整章的坐标系：后面每一个设计决策——砍掉什么设备、要不要 BIOS、快照里存什么——都可以用「它是否服务这三条」来检验。

本章沿四个层次展开：Firecracker 的极简主义实现（9.1）、往「设备更多」方向生长的 Cloud Hypervisor 与 libkrun（9.2）、把 microVM 缝回 Kubernetes 生态的 Kata Containers（9.3），以及把冷启动从毫秒推向「瞬间」的快照与恢复工程（9.4）。KVM 的 VM-Entry/VM-Exit、EPT 地址翻译与 VirtIO 队列机制是第 8 章的主责，本章直接引用不再展开。

## 9.1 Firecracker 深度剖析

### 9.1.1 设备清单：一份「没有」的清单

Firecracker 用 Rust 实现，约 5 万行代码（含测试与自动生成的绑定），相比之下第 8 章对比过的 QEMU 超过 140 万行——论文称削减了 96% 的代码量。它脱胎于 Chrome OS 的 crosvm，主要工作是「删代码」：USB、GPU、9p 文件系统协议全部移除。进程模型是简单的 process-per-VM：一台 microVM 一个 Firecracker 进程，杀掉进程即销毁虚拟机，没有虚拟机迁移，也没有编排逻辑——编排在上面已有的容器栈里。

它的设备模型可以按「存在即攻击面」逐条审视：

| 设备 | 实现方式 | 说明 |
| --- | --- | --- |
| 串口（16550 UART） | 模拟，约 250 行 | 客户机控制台，`console=ttyS0` |
| i8042 键盘控制器 | 部分模拟，不足 50 行 | 只保留一个用途：响应 guest 的复位写入 |
| `virtio-net` | 半虚拟化，`virtio-mmio` 传输 | 后端是宿主机 TAP 设备，内置令牌桶限速器 |
| `virtio-block` | 半虚拟化 | 后端直接落到宿主机内核的文件/块设备，内置 IOPS 与带宽限速 |
| `virtio-vsock` | 半虚拟化 | 宿主机 AF_UNIX 与客户机 AF_VSOCK 的双向映射，9.5 实验主角 |
| `virtio-balloon` | 半虚拟化 | 宿主机回收客户机空闲内存，支撑高密度超卖 |
| `virtio-rng` | 半虚拟化，v1.4.0（2023-07）起可选 | 熵设备，向 guest 内核注熵，见 `/entropy` API |
| MMDS | 模拟的元数据服务 | 应答 169.254.169.254 的链路本地请求，避免 guest 访问真实 IMDS（凭证代理详见第 15 章） |

同样重要的是**没有**的东西：没有 BIOS/UEFI，不引导任意内核（只支持直接加载 Linux 内核镜像）；长期没有 PCI——2025-08 发布的 v1.13.0 才引入 `--enable-pci` 启动开关，把 virtio 设备从默认的 MMIO 传输换成 virtio-pci 传输以换取更高 I/O 吞吐，这是「可选打开的传输层」，依然没有 BIOS/UEFI、没有通用 PCI 拓扑，也不提供物理设备直通；没有 USB、声卡、显卡；没有 9p/virtio-fs 文件系统直通（存储只暴露块设备——论文的理由很直白：文件系统实现庞大而复杂，只给块 I/O 能把宿主机内核的暴露面挡在文件系统层之外）。

这带来一个直接后果：**Firecracker 原生不支持 GPU 直通**。原因值得展开，因为它是「极简换安全」逻辑的教科书案例。GPU 只能经 PCI 拓扑挂载：VMM 必须实现 PCI 配置空间读写、BAR 映射的 MMIO 窗口、MSI/MSI-X 中断路由，直通还要求把设备 DMA 暴露给 vIOMMU 约束——这一整套（配置空间解析、BAR 重定位、DMA 重映射）每一个都是历史上虚拟机逃逸的高发区，且与「数千台短生命周期小虚拟机」的规模假设冲突（论文原话：硬件当时还不足以支撑数千台瞬态虚拟机的直通需求）。需要 GPU 的替代思路是：换 VMM——用 Cloud Hypervisor 的 VFIO 直通（9.2）；或者换隔离范式——在共享内核阵营用 gVisor 的 `nvproxy` 设备代理（第 7 章）。9.6 节的 CVE-2026-5747 会证明：即便只引入 virtio 的 PCI 传输这一小块，事故也会准时到场。

### 9.1.2 裁剪固件直启与性能关键路径

传统 x86 虚拟机的启动要跑固件（BIOS/UEFI）→ 引导加载器 → 内核三段路。Firecracker 全部跳过：VMM 直接把未压缩的 vmlinux ELF（或 PVH/bzImage）装载进客户机内存，按 Linux 启动协议摆好零页与命令行，从内核入口点开始执行。没有固件就没有设备枚举，virtio-mmio 设备以固定地址「写死」在设备布局里，内核靠命令行与平台描述发现它们。

论文披露的启动工程细节几乎逐项对应着可省下的毫秒：内核关闭串口详细日志省约 70 ms；未压缩内核省约 40 ms 解压时间；按「只留 virtio 与串口驱动、全部内建不编模块」裁剪后的内核仅 4.0 MB（同期 Ubuntu 内核 6.7 MB 外加 44 MB 模块），还避免了内核在启动时探测那些根本不被模拟的遗留设备的超时；静态配置一块网卡增加约 20 ms。作为对照，QEMU 必须配 BIOS 才起得来，即便换 20 ms 级别的精简固件 qboot，也在为不存在的东西付费。

运行期结构上，每个 Firecracker 进程内有三类线程：**API 线程**（处理 Unix socket 上的 REST 请求）、**单个 VMM 线程**（epoll 事件循环串行模拟所有设备——单线程设备模型既是复杂度约束也是快照可串行化的前提）、以及**每个 vCPU 一个线程**，阻塞在 `KVM_RUN`（第 8 章）。内存路径上，客户机地址空间是一次性 mmap 的匿名内存经 `KVM_SET_USER_MEMORY_REGION` 注册而来，页按需落入；论文时代团队还在评估把内存分配与内核装载挪进配置阶段、让启动路径只剩最后一步。这也是为什么「做全量快照」反而昂贵：文档明确说明全量快照会把全部客户机内存 fault-in 后写盘，取快照是写路径重、恢复是读路径轻（快照机制本身见 9.4）。

顺带一提性能的另一面：极简不是免费的。论文实测（EC2 m5d.metal，2020）当时版本的 `virtio-block` 串行处理 I/O、不实现 flush-to-disk，4 kB 随机读约 13 000 IOPS，距裸盘 340 000 IOPS 有量级差距；网络约 15 Gb/s 单流。六年后的今天吞吐已有大幅改善，但「够用即可」的取舍没有变。

### 9.1.3 jailer：给看门人上锁

VMM 自己仍是宿主机上的进程——假设 guest 内核（被当作攻击者）找到一个漏洞打进 VMM 代码，纵深防御从哪里接住它？答案是 `jailer` 辅助进程。NSDI 论文给出了量化承诺：**默认 seccomp-bpf 配置只放行 24 个系统调用，且每个都带参数过滤；ioctl 白名单 30 个，其中 22 个是 KVM 的 ioctl 接口所需**（v0.20 时期数据，随版本演进略有变化，量级不变——对照论文引用的 QEMU 需要多达 270 个不同系统调用）。

jailer 的操作序列本身就是一份 Linux 进程加固教程，每一步都对应一个内核原语：

1. 校验全部路径与 VM ID；关闭继承的文件描述符、清空环境变量；
2. `setrlimit(2)` 设定资源上限（未显式指定时 `no-file` 默认压到 2048）；
3. 创建 cgroup 子目录并写入本进程 PID——jailer 同时支持 cgroup v1 与 v2（`--cgroup-version`），并可用 `--parent-cgroup` 把 VM 挂进自定义层级；
4. `unshare(2)` 进入新挂载命名空间，将全部挂载点设为私有后 bind-mount 监狱根目录，`pivot_root(2)` 切换根，`umount2(2, MNT_DETACH)` 卸载旧根，最后再 `chroot(2)` 加固一道；
5. `mknod(2)` 在 jail 内重建 `/dev/kvm` 与 `/dev/net/tun` 字符设备，`chown(2)` 给目标 uid/gid——这是 jail 内进程能接触宿主机内核的**全部**设备入口；
6. 可选 `setns(2)` 加入指定网络命名空间（`--netns`）；可选 `--daemonize` 调 `setsid(2)` 脱离终端；可选 `--new-pid-ns` 用 `clone(2, CLONE_NEWPID)` 让 Firecracker 成为新 PID 命名空间的 init(1)；
7. `setuid(2)`/`setgid(2)` 丢弃特权，最后 `execve(2)` 出 Firecracker。

seccomp 过滤器则由 Firecracker 进程自己在启动时按线程角色加载。注意威胁模型的诚实声明：jailer 的输入（`--exec-file`、`--netns` 等路径）全部被视为可信，**执行 jailer 的运维方在信任基（Trusted Computing Base, TCB）之内**——jailer 防的是 guest 方向的逃逸，不防宿主机上的恶意调度器。

```mermaid
flowchart TB
    subgraph guest["microVM 客户机"]
        WK["不可信工作负载"] --> GK["独立客户机内核"]
    end
    subgraph fc["Firecracker<br/>进程<br/>（jailer<br/>已加固）"]
        API["API 线程<br/>Unix socket<br/>REST"]
        VMMT["VMM 线程<br/>epoll +<br/>virtio-mmio<br/>串口 / i8042"]
        VC["vCPU 线程 × N<br/>阻塞在 KVM_RUN"]
    end
    subgraph jail["jailer 约束<br/>（进程级）"]
        C1["pivot_root +<br/>chroot<br/>文件监狱"] ~~~ C2["cgroup v1/v2<br/>资源隔离"]
        C2 ~~~ C3["setuid/setgid<br/>降权"]
        C3 ~~~ C4["setrlimit<br/>资源上限"]
        C4 ~~~ C5["seccomp 白名单<br/>约二十余个调用"]
    end
    HK["宿主机内核：<br/>KVM<br/>/dev/kvm"]
    WK -.->|"系统调用<br/>只触及<br/>客户机内核"| GK
    GK ==>|"VM-Exit<br/>（硬件边界）"| VC
    VC --- VMMT
    API --- VMMT
    fc --- jail
    VMMT -->|"virtio 后端<br/>内核文件/TAP"| HK
    VC -->|"ioctl(2)，仅<br/>30 个 KVM 调用"| HK
```

### 9.1.4 Snapshot API：把「恢复」也做成极简

Firecracker 的快照功能（v0.25 起逐步成型）只有四个 API：`PATCH /vm` 的 Paused/Resumed 切换，`PUT /snapshot/create` 与 `PUT /snapshot/load`。设计上克制到近乎冷酷：快照就是两个文件（设备与 vCPU 状态文件 + 客户机内存镜像文件），块设备后端文件由用户自己管理；状态文件里嵌一个 64 位 CRC 做意外损坏的最低校验，但官方明确声明**快照文件在威胁模型里属于可信输入，完整性与机密性（快照里有全部内存明文，密钥、令牌都在里面）必须由集成方负责**——加密、签名、访问控制都在平台层做。机制细节与安全陷阱是 9.4 的主责。

## 9.2 Cloud Hypervisor 与 libkrun：设备光谱的中段

### 9.2.1 Cloud Hypervisor：给「需要更多设备的强隔离沙箱」

Cloud Hypervisor（CH）与 Firecracker 同源于 rust-vmm 社区，起点相似——Rust、virtio、最小模拟——但选择了相反的演化方向：**往设备丰富度上长**。它的官方目标清单直接写着 CPU、内存、PCI 热插拔与虚拟机间迁移。相对 Firecracker 的关键差异：

- **热插拔**：vCPU 在线增减；内存热插默认走 `virtio-mem` 协议（ACPI 热插拔方式已弃用）；PCI 设备热插拔。
- **VFIO 设备直通**：物理设备（含 GPU）绑定 `vfio-pci` 后整卡传入虚拟机，配合 vIOMMU 约束 DMA；新代码路径已转向 iommufd 接口，传统 VFIO container/group 接口自 v55 起弃用。
- **vhost-user 全家桶**：块、网络、文件系统均可交给外部用户态后端进程实现，把性能热点和故障域挪出 VMM。
- **CPU 拓扑与 NUMA**：命令行可描述插槽/核/线程拓扑、vCPU 绑核（Core Pinning）、核调度（core scheduling）与 NUMA 节点绑定——数据库类租户需要 guest 看见真实拓扑。
- **更完整的启动模型**：支持直接内核引导（PVH/bzImage），也支持 Rust 编写的轻量固件 hypervisor-fw 和 edk2 UEFI 固件，因此能跑 Windows 客户机。
- **运维能力**：快照/恢复与热迁移都是内置功能，自 v54 起保证两个大版本（n-2）间的兼容。宿主机内核最低要求 6.8；除 KVM 外还支持微软 Hypervisor（MSHV）。

一句话定位：Firecracker 删掉的世界，正是 CH 卖给你的世界。沙箱平台若需要 GPU 直通、设备热插或「像真云 VM 一样」的 guest 体验，CH 是 Rust 阵营的默认选项——它也因此是 Kata Containers 与机密计算容器（第 10 章）的主力后端。

### 9.2.2 libkrun：把 VMM 做成一个库

libkrun 走了另一条路：**VMM 不是守护进程而是嵌入库**——应用直接在自己的进程里用 C/Rust API 声明 vCPU、内存、设备并启动虚拟机。平台后端：Linux 用 KVM，macOS 用 Apple 的 Hypervisor.framework（Apple 的另一个高层框架 Virtualization.framework 则被 Colima/Tart 等产品用于 `vz` 驱动），Windows Hypervisor Platform 在开发中；还有变体库直接用 AMD SEV 与 Intel TDX 启动加密虚拟机（衔接第 10 章）。

设备模型与 Firecracker 同样克制（virtio-block/net/vsock/console/balloon/rng，可选 virtio-gpu），网络可以走 `virtio-net` 加用户态代理（passt/gvproxy），或者用 TSI（Transparent Socket Impersonation）把 guest 的 socket 调用直接翻译成宿主机网络栈上的操作，跳过虚拟网卡。生态上，`crun` 以 `krun` 运行时直接把 OCI 容器跑进 microVM；`krunkit` 在 macOS 上跑带 GPU 加速的 VM；`virtx` 等项目用它在笔记本上给 AI Agent 开一次性虚拟机。libkrun 的 README 有一条值得每个平台团队抄进设计文档的警示：**虚拟机边界只约束 CPU 与内存，不约束任何经设备暴露的宿主机资源——共享目录挂什么、TAP/网络用什么权限，必须由嵌入方自己收敛**。这正是本地 Agent 沙箱（第 5 章）里「设备即权限」原则（POLA）的又一次出现。

## 9.3 Kata Containers：把 microVM 缝回 Kubernetes

Firecracker 和 CH 都刻意不做编排与容器语义。谁来向 kubelet 假装「我是一个普通容器运行时」？Kata Containers 就是这件转接器。

### 9.3.1 架构与创建时序

Kata 的运行时是一个 containerd shim v2（「shimv2」）兼容二进制 `containerd-shim-kata-v2`：每个 Pod 一个 shim 实例，gRPC 双向通道。shim 内嵌 virtcontainers 库，把 Pod/容器语义翻译成 VMM 操作；客户机内部跑一个 Rust 编写的 `kata-agent` 常驻进程（经 ttrpc 协议通信），充当 guest 侧的「runc」。

```mermaid
sequenceDiagram
    participant KL as kubelet
    participant CD as containerd
    participant SH as shimv2（virtcontainers）
    participant HV as Hypervisor（QEMU/CLH/FC）
    participant AG as kata-agent（Guest 内）
    KL->>CD: RunPodSandbox
    CD->>SH: Create（gRPC task/service）
    SH->>SH: 运行 CNI，取得 Pod 网络（veth 已配好 IP）
    SH->>HV: 启动 VMM，创建轻量 VM
    Note over HV: 客户机根文件系统：guest image<br/>经 DAX/pmem 或 virtio-fs 共享
    HV-->>AG: 内核启动，agent 作为 init 拉起
    SH->>AG: CreateSandbox（ttrpc over vsock）
    Note over SH,AG: rootfs 与卷经 virtio-fs 共享<br/>块卷经 virtio-blk/scsi 直通
    SH->>AG: CreateContainer + StartContainer
    AG->>AG: 在 Guest 内核上创建 Namespace/Cgroup<br/>（等价 runc 的隔离）
    AG-->>SH: 容器就绪
    SH-->>CD: 就绪
    CD-->>KL: Pod Running
```

关键机制三句话讲透。**rootfs**：Pod 级客户机镜像（含 agent）作为 VM 根文件系统（现代默认 erofs，经 pmem + DAX 直接访问）；每个容器在 OCI bundle 里的 rootfs 目录由宿主机侧准备好，经 `virtio-fs` 共享进 guest，agent 在 guest 内核上再切一层 Namespace/Cgroup 容器环境——所以 Kata 是「VM 隔离 + 容器隔离」的双层结构，guest 内被容器化的工作负载连 VM 根目录都看不见。**网络**：CNI 照常运行在**宿主机**上——kubelet 视角的 Pod netns、veth、IPAM 一切不变，Kata 只是把 CNI 配好的那个接口作为 virtio-net 设备送进虚拟机，于是 guest 里的 `eth0` 直接携带 CNI 分配的 IP，Service/NetworkPolicy 语义不需要任何改动。**存储**：CSI 块卷在宿主机完成 attach 后，整盘以 virtio-blk/scsi 传入，由 agent 在 guest 内格式化挂载；hostPath/ConfigMap 这类文件卷则走 virtio-fs 共享——9.6 节的 Kata 案例正出在这条文件共享路径上。

「一个 Pod 一台独立内核」还意味着：Pod 内容器共享 VM、跨 Pod 容器共享宿主机内核的数量归零，内核漏洞的爆炸半径（Blast Radius）从整节点缩小到单 Pod。代价是每 Pod 一台 VM 的固定开销与热插拔压力，这正是 K8s 集成对后端 VMM 提出与 Lambda 相反要求的原因。

### 9.3.2 多 Hypervisor 后端

Kata 通过 RuntimeClass（K8s 调度接入点，详见第 16 章）暴露多种后端，配置文件（如 `configuration-qemu.toml`、`configuration-fc.toml`）选择：

| 维度 | QEMU | Cloud Hypervisor | Firecracker | Dragonball（内嵌） |
| --- | --- | --- | --- | --- |
| virtio-fs 共享 rootfs | ✅（DAX） | ✅ | ❌（不支持 virtio-fs/9p；rootfs 需块设备/devmapper 后端） | ✅ |
| CPU/内存/设备热插拔 | ✅ | ✅ | ❌ | 部分 |
| VFIO 直通（GPU） | ✅ | ✅ | ❌ | ❌ |
| 进程自锁（jailer 类） | 外部加固 | seccomp/内置沙箱 | 官方 jailer | 随 runtime-rs |
| 快照/模板 | 有 | 有（n-2 兼容） | 有 | 有 |
| 定位 | 功能全、兼容性最好 | 云工作负载主力 | 启动最快、面最小 | 免外部 VMM 进程、Rust 原生 |

注意表里最有信息量的一格：Firecracker 既无 virtio-fs 也没有 9p（9.1.1），Kata 在其上只能用块设备（官方 Firecracker how-to 要求以 devmapper 等块后端作 backing store）承载 rootfs，文件级卷共享没有去路——设备清单的取舍不会因为「我们只是在用 K8s」而豁免。Kata 3.x 起还有 Rust 运行时的 `runtime-rs` 与内嵌 VMM 库 Dragonball 组合，把「shim 进程里直接跑一个 VMM 库」做到了官方实现里——与 libkrun 殊途同归。

## 9.4 快照与极速恢复：Agent 沙箱的秒开引擎

### 9.4.1 为什么 Agent 沙箱把快照当一等公民

对第 1 章隔离光谱而言，快照做了一件改变坐标系的事：它把「冷启动成本」从函数签名里删掉了。Agent 代码解释器类产品（E2B 一类平台，托管平台解剖详见第 17 章）的标准玩法是：golden 镜像 boot 到「语言运行时与依赖全部预热完毕」的时刻打快照存成模板；此后每个用户任务不再走冷启动，而是从快照**恢复**——恢复不需要加载内核、不需要解压依赖、不需要暖池占内存，一台模板快照可以孵化成千上万个克隆。闲置的会话则反向做成快照落盘，实现缩容至零（Scale-to-Zero）。Firecracker 论文时代快照还是实验特性，今天它已经是整个品类的商业底座。

### 9.4.2 快照里到底有什么

`PUT /snapshot/create` 之前必须先 `PATCH /vm {"state":"Paused"}`：所有 vCPU 线程停下，设备模拟停摆，in-flight 块 I/O 被 drain，块设备后端文件 `fsync`。然后快照分三路写出：

1. **vCPU 状态**：对每个 vCPU 经 KVM 接口读出寄存器集——通用/段寄存器、FPU/SIMD 状态、 LAPIC、MSR 列表（x86_64）、寄存器序（CPUID/MSR 清单随快照固化，这也是恢复要求同构 CPU 的根因）等。论文与文档级细节：TSX 控制位等个别 MSR 需 CPU 模板才能跨恢复保留；快照若打在 guest 内核启动完成之前，恢复时注入的设备通知可能把还没装好中断处理的内核打崩，所以官方建议「boot 完成后再打快照」。
2. **设备状态**：virtio 每个队列的 desc/avail/used 环位置、特征协商结果、串口与定时器的模拟状态。恢复时设备状态与驱动状态必须自洽，这解释了 vsock 的粗暴处理：`SnapshotCreate` 时向 guest 驱动发 `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET`，**已建立的 vsock 连接全部断开，监听 socket 保留**（VirtIO 规范定义的标准复位事件）。
3. **内存页**：全量快照写出整幅内存镜像并 fsync（可选 `sync_snapshot_files:false` 跳过，靠宿主机页缓存换速度）；增量（Diff）快照只写「自上次快照以来变脏的页」，生成稀疏文件，再用 `snapshot-editor edit-memory rebase` 逐层合回基底。脏页来源二选一：`track_dirty_pages:true` 启用 KVM 脏页日志（精确但每次写页都记账，且与透明大页互斥）；不开则退化为 `mincore(2)` 判断「页在不在内存里」——只能粗于真实脏集，且关 swap 才能用。增量快照至今仍是开发者预览状态。

### 9.4.3 恢复：MAP_PRIVATE、CoW 与 userfaultfd

恢复侧的魔法在于**内存根本不全量加载**。`PUT /snapshot/load`（只允许在新进程 boot 之前调用）拿到内存文件后，File 后端的做法是对文件建立 `mmap(2, MAP_PRIVATE)` 映射：客户机读到某页时才由页缓存从文件缺页调入，写任何页则经写时复制（Copy-on-Write, CoW）落到匿名页。恢复时间因此与「快照文件多大」几乎无关，只取决于头几页的缺页延迟——这正是 9.4.1 里「秒开」的物理来源，代价是那份内存文件在整个克隆的生命周期里都不能动（它持续充当只读后备，改写文件等于篡改客户机记忆）。

File 后端把缺页交给内核，页服务只能来自本地文件。要自定义页的来源与顺序（远程对象存储、P2P、预取策略），用 `backend_type: "Uffd"`：`/snapshot/load` 时通过一条 Unix socket 把用户态缺页处理（userfaultfd, `userfaultfd(2)`）的文件描述符传给平台自己的页服务进程，guest 触发的每次缺页变成一条消息（含故障地址与 fd 传递），页服务读回对应页后用 `UFFDIO_COPY` ioctl 注入。这与后拷贝迁移（Post-copy Migration）是同一套技术；第 14 章的镜像按需拉取在文件系统层做的是同一件事。v1.x 新增的 SharedMemfd 后端则把客户机内存收敛成单个 memfd 一并交给用户态进程，便于多实例共享与 CoW 编排。

```mermaid
stateDiagram-v2
    [*] --> Booting: 冷启动
    Booting --> Running: 内核与应用就绪
    Running --> Paused: PATCH /vm Paused<br/>drain IO + fsync 块设备
    Paused --> Running: PATCH /vm Resumed（原地恢复）
    Paused --> SnapshotFiles: PUT /snapshot/create<br/>vCPU 状态 + 设备状态 + 内存页
    SnapshotFiles --> Loading: 新进程 PUT /snapshot/load<br/>File（MAP_PRIVATE）或 Uffd（userfaultfd）
    Loading --> Paused2: 状态装入，保持 Paused
    Paused2 --> Running2: PATCH /vm Resumed<br/>缺页按需调入
    Running --> SnapshotFiles: 会话闲置时反向快照<br/>（Scale-to-Zero）
```

### 9.4.4 一个快照、N 个克隆：fork 语义与三个陷阱

从快照恢复一次与从同一快照恢复一万次，是两种性质完全不同的操作。前者像进程 exec 出子进程后再没人动过原点，后者是**时间线分叉**：所有克隆从同一微秒继续生长，它们共享快照瞬间的内存明文、内核 PRNG 状态、已建立连接的序列号、墙钟读数。Firecracker 官方文档的措辞非常严厉：无法保证「本应唯一的东西保持唯一」时，**同一快照被恢复执行多次即视为不安全**——唯一标识符、随机数及随机数种子、guest OS 熵池、一次性令牌全部算在内。平台工程要逐项接住：

**陷阱一：熵与密钥重复。** guest 内核 `/dev/urandom`、`getrandom(2)` 的用户态读取都源自 CRNG 状态——快照把它原样冻结了。一万台克隆在恢复后各自「随机」生成的 TLS 私钥、会话 cookie、UUID 会同出一源。对策链条是标准化的：VM Generation ID（VMGenID）虚拟设备暴露一个 16 字节随机标识符，VMM 在每次从快照恢复时更换其值并注入通知；Linux 5.18 起（ACPI 平台；6.10 起扩展到 DeviceTree 平台）内核收到通知后**用新值给内核 PRNG 重新播种**——Firecracker 在 x86 与 aarch64 上默认启用该设备，恢复 vCPU 前完成换值与中断注入。但注意官方画的红线：**这救得了内核熵池，救不了用户态**——应用进程缓存在堆里的随机数、已签发的令牌照样克隆。用户态自检的机制是 VMClock 规范：`vmclock_abi` 结构里的 `vm_generation_counter` 在恢复后原子地呈现新值，用户态 PRNG 库可以 mmap 它并轮询，或直接 `poll(2)` 等通知。E2B 类平台的通用做法更进一步：模板快照必须在「任何密钥被生成之前」截取，运行期密钥经 vsock/MMDS 从控制面按实例注入——MMDS 的数据存储本来就不随快照持久化。

**陷阱二：时钟。** 恢复出来的 guest 墙钟停在快照时刻，官方明确把校时责任推给 guest 侧；挂 `kvm-clock` 时钟源的 x86_64 可选在 load 时带 `clock_realtime: true`（要求宿主机内核 ≥ 5.16 且快照源也使用 TSC 系时钟），由 KVM 把实时钟差写进客户机可见的 pvclock 墙钟——guest 读钟会突然前跳。9.5 实验会直观看到 echo 响应里回带的 guest 时间戳停留在快照时刻，就是这个效应的现场演示。单调钟同理：从 load 到首次 resume 之间的空档对 guest 完全隐形。

**陷阱三：网络与 TCP 序列号重放。** 一万台克隆带着同一 IP、同一 MAC、同一份 ARP 缓存苏醒；更糟的是快照里若存在 ESTABLISHED 连接，所有克隆会沿同一条序列号继续发包——对端内核分不清它们，旧克隆（或已销毁克隆残留在网络中的重传段）发来的合法序列号 ACK 能确认新克隆的报文，乱序段能直接让对端或自己触发 RST，连接在互相投毒中死掉。官方参考方案（network-for-clones 文档）承认这是平台层拼图：每个克隆进独立网络命名空间，让同名 TAP 设备合法共存，再用 `iptables`/`nft` 的 NAT 做 SNAT/DNAT 让「同一 guest IP」映射到不同的克隆地址，恢复后在 guest 内 `ip neigh flush` 清空 ARP/邻居表；快照里预先把要用的 TCP 连接关干净（让 agent 在恢复钩子里重连）永远比对抗序列号便宜。

```bash
# 克隆网络命名空间与 TAP 的最小骨架（veth + iptables MASQUERADE 的完整出网/NAT 方案见官方 network-for-clones 文档）
sudo ip netns add fc0
# mode 只能是 tun/tap；TAP 属主须与实际运行 Firecracker 的身份一致（配 jailer 时用其 --uid/--gid）
sudo ip netns exec fc0 ip tuntap add name vmtap0 mode tap user "$(id -u)" group "$(id -g)"
sudo ip netns exec fc0 ip addr add 192.168.241.1/29 dev vmtap0
sudo ip netns exec fc0 ip link set vmtap0 up
# 恢复时若宿主机 TAP 名字不同，可用 load API 的 network_overrides 直接改绑：
#   "network_overrides": [{ "iface_id": "eth0", "host_dev_name": "vmtap0" }]
```

## 9.5 动手实验：冷启动、vsock 回声与快照计时

**环境要求**：Ubuntu 24.04（内核 6.8+）；x86_64 或 aarch64；可访问 `/dev/kvm`——裸金属实例（AWS 仅 `.metal` 型号有 KVM），或支持嵌套虚拟化的云主机/本地机器；需要 root（sudo）；工具：`curl`、`jq`、`ssh`、`ssh-keygen`、`unsquashfs`（squashfs-tools）、`mkfs.ext4`、`python3`。guest 内核与 rootfs 直接取 Firecracker 官方 CI 产物（方法即官方 `docs/getting-started.md`）。

### 步骤一：取二进制、内核与 rootfs

```bash
#!/usr/bin/env bash
# lab_step1_fetch.sh —— 下载 firecracker 与 CI 的 vmlinux + ubuntu rootfs
set -euo pipefail
ARCH="$(uname -m)"
latest=$(basename "$(curl -fsSLI -o /dev/null -w %{url_effective} \
  https://github.com/firecracker-microvm/firecracker/releases/latest)")
curl -fL "https://github.com/firecracker-microvm/firecracker/releases/download/\
${latest}/firecracker-${latest}-${ARCH}.tgz" | tar -xz
mv "release-${latest}-${ARCH}/firecracker-${latest}-${ARCH}" ./firecracker
mv "release-${latest}-${ARCH}/jailer-${latest}-${ARCH}" ./jailer

S3="https://s3.amazonaws.com/spec.ccfc.min"
PREFIX=$(curl -fsSL "$S3?list-type=2&prefix=firecracker-ci/&delimiter=/" \
  | grep -oP "(?<=<Prefix>)firecracker-ci/[0-9]{8}-[^/]+/(?=</Prefix>)" | sort | tail -1)
KERNEL_KEY=$(curl -fsSL "$S3?list-type=2&prefix=${PREFIX}${ARCH}/vmlinux-" \
  | grep -oP "(?<=<Key>)(${PREFIX}${ARCH}/vmlinux-[0-9]+\.[0-9]+\.[0-9]+)(?=</Key>)" \
  | sort -V | tail -1)
wget -q -O vmlinux "$S3/${KERNEL_KEY}"
ROOTFS_KEY=$(curl -fsSL "$S3?list-type=2&prefix=${PREFIX}${ARCH}/ubuntu-" \
  | grep -oP "(?<=<Key>)(${PREFIX}${ARCH}/ubuntu-[0-9]+\.[0-9]+\.squashfs)(?=</Key>)" \
  | sort -V | tail -1)
wget -q -O rootfs.squashfs "$S3/${ROOTFS_KEY}"
unsquashfs -q rootfs.squashfs
ssh-keygen -f id_rsa -N "" -q
mkdir -p squashfs-root/root/.ssh
cp id_rsa.pub squashfs-root/root/.ssh/authorized_keys
sudo chown -R root:root squashfs-root
truncate -s 1G rootfs.ext4
sudo mkfs.ext4 -q -d squashfs-root -F rootfs.ext4
ls -l ./firecracker ./vmlinux ./rootfs.ext4
```

### 步骤二：启动 microVM（冷启动计时）+ vsock 设备

```bash
#!/usr/bin/env bash
# lab_step2_boot.sh —— 启动 API 服务、配置并冷启动，随后在 guest 起 vsock echo
set -euo pipefail
API=/tmp/firecracker.socket; SOCK=./v.sock
sudo setfacl -m u:${USER}:rw /dev/kvm 2>/dev/null || true

# 宿主机侧 TAP（guest IP 由 rootfs 内 fcnet-setup.sh 依 MAC 推导为 172.16.0.2）
sudo ip link del tap0 2>/dev/null || true
sudo ip tuntap add dev tap0 mode tap user "$(id -u)" group "$(id -g)"
sudo ip addr add 172.16.0.1/30 dev tap0
sudo ip link set dev tap0 up

sudo rm -f "$API" "$SOCK"   # 前次运行可能残留 root 所有的 socket，须以 sudo 删除
sudo ./firecracker --api-sock "$API" &
sleep 0.5
api() { sudo curl -fsS --unix-socket "$API" -X "$1" "http://localhost$2" \
        -H 'Content-Type: application/json' -d "${3:-}"; }

api PUT /machine-config '{"vcpu_count":2,"mem_size_mib":1024}'
api PUT /boot-source "{
  \"kernel_image_path\": \"$(pwd)/vmlinux\",
  \"boot_args\": \"console=ttyS0 reboot=k panic=1 pci=off nomodules root=/dev/vda rw\"
}"
api PUT /drives/rootfs "{
  \"drive_id\": \"rootfs\", \"path_on_host\": \"$(pwd)/rootfs.ext4\",
  \"is_root_device\": true, \"is_read_only\": false
}"
api PUT /network-interfaces/net1 '{"iface_id":"net1","host_dev_name":"tap0","guest_mac":"06:00:AC:10:00:02"}'
api PUT /vsock '{"guest_cid":3,"uds_path":"'"$(pwd)/v.sock"'"}'
T0=$(date +%s%N)
api PUT /actions '{"action_type":"InstanceStart"}'
echo "InstanceStart API 往返约 $(( ($(date +%s%N)-T0)/1000000 )) ms（InstanceStart 在 vCPU 开跑后即返回，不代表 guest 已就绪）"

# 冷启动到可用：InstanceStart → sshd 可达（与上面的 API 往返是两个不同指标）
T1=$(date +%s%N)
until ssh -n -i id_rsa -o StrictHostKeyChecking=no -o ConnectTimeout=1 root@172.16.0.2 true 2>/dev/null; do sleep 0.2; done
echo "冷启动（InstanceStart→sshd 可达）约 $(( ($(date +%s%N)-T1)/1000000 )) ms"
cat > echo_srv.py <<'PY'
import socket, threading
from datetime import datetime
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.bind((socket.VMADDR_CID_ANY, 52)); s.listen(8)
def serve(c):
    with c:
        while (d := c.recv(1024)):
            c.sendall(d + b" |guest_time=" +
                      datetime.now().isoformat().encode())
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
PY
scp -q -i id_rsa -o StrictHostKeyChecking=no echo_srv.py root@172.16.0.2:/root/
ssh -i id_rsa -o StrictHostKeyChecking=no root@172.16.0.2 \
  'nohup python3 /root/echo_srv.py >/dev/null 2>&1 &'
echo "echo server 已在 guest 的 vsock 端口 52 监听"
```

内核参数说明：`console=ttyS0` 接串口控制台；`reboot=k panic=1` 让 guest 的 `reboot` 与内核 panic 都终止 VMM 进程（Firecracker 不实现电源管理）；`pci=off nomodules` 跳过 PCI 枚举并声明无模块可用（当前 CI 内核本就无需这两项，保留是为了演示——更老的集成还常见 `noapic`，用于跳过对不被模拟的遗留中断控制器的探测）。官方最小集只有前三项。

### 步骤三：宿主机经 UDS 验证 vsock 回声

```bash
#!/usr/bin/env python3
# lab_step3_vsock.py —— 宿主机侧回声测试（AF_UNIX + CONNECT 文本协议）
import socket
u = socket.socket(socket.AF_UNIX); u.connect("./v.sock")
u.sendall(b"CONNECT 52\n")
print("握手:", u.recv(16))          # 预期: OK <hostside_port>\n
u.sendall(b"hello-microvm")
print("回声:", u.recv(128))
```

预期输出片段：

```text
握手: b'OK 1073741824\n'
回声: b'hello-microvm |guest_time=2026-12-28T02:1x:xx.xxxxxx'
```

### 步骤四：快照创建与恢复计时（含 vsock 复位与时钟跳变观察）

```bash
#!/usr/bin/env bash
# lab_step4_snapshot.sh —— pause → create → 终止进程 → 新进程 load → resume 计时
set -euo pipefail
API=/tmp/firecracker.socket
api() { sudo curl -fsS --unix-socket "$API" -X "$1" "http://localhost$2" \
        -H 'Content-Type: application/json' -d "${3:-}"; }

api PATCH /vm '{"state":"Paused"}'
api PUT /snapshot/create "{\"snapshot_type\":\"Full\",\"snapshot_path\":\"./vmstate\",\"mem_file_path\":\"./memfile\"}"
ls -l vmstate memfile          # memfile 与客户机内存同尺寸（此处 1 GiB）
sudo pkill -f 'firecracker --api-sock' || true ; sleep 1   # 进程由 sudo 启动，须以 sudo 终止

sudo rm -f "$API" ./v.sock; sudo ./firecracker --api-sock "$API" &
sleep 0.5
T1=$(date +%s%N)
api PUT /snapshot/load "{
  \"snapshot_path\":\"./vmstate\",
  \"mem_backend\":{\"backend_type\":\"File\",\"backend_path\":\"$(pwd)/memfile\"},
  \"resume_vm\":true
}"
python3 lab_step3_vsock.py     # 立即测回声
echo "load+resume→首次回声往返 $(( ($(date +%s%N)-T1)/1000000 )) ms"
```

预期输出与三个观察点：

1. `memfile` 尺寸等于客户机配置内存（全量快照把 fault-in 与写盘都做满）；
2. 回声仍然成功——快照时刻的 vsock **监听** socket 活过了恢复（已建立连接则会被复位断开），但回声里的 `guest_time` 停在快照时刻附近：这就是 9.4.4 陷阱二的现场演示，宿主机侧校时或 `clock_realtime` 是后续功课；
3. load→首次可用往返在本地裸机上通常是单位数到几十毫秒量级，且与 1 GiB 的内存文件几乎无关（`MAP_PRIVATE` 按需缺页的直接证据）；具体数字取决于你的存储与页缓存热度，请用本脚本自测，不要引用任何「标准值」。

工程加固版请用 jailer 起跑（生产铁律）：`sudo ./jailer --id lab --exec-file $(pwd)/firecracker --uid 400000 --gid 400000 --cgroup-version 2 --parent-cgroup vm-lab --netns /var/run/netns/fc0 -- ...`，注意快照 load 要求相对路径一致，跨 jail 恢复用 `drive_overrides`/`vsock_override`/`network_overrides`。

## 9.6 事故复盘：CVE-2026-5747——「最小攻击面」是进行时

Firecracker 自 2018 年 11 月首发以来近八年无公开逃逸 CVE 的纪录，在 PCI 传输落地后不到一年被打破。这不是巧合，值得完整复盘。

**时间线**：2025-08-28，v1.13.0 引入 `--enable-pci`（virtio-pci 传输，默认仍为 MMIO）；2026-04-07，AWS 发布安全通告 2026-015-AWS 与 GHSA-776c-mpj7-jm3r，编号 CVE-2026-5747，致谢 Anthropic 经 AWS 漏洞披露计划上报；修复发布于 v1.14.4 与 v1.15.1。

**受影响版本**：Firecracker 1.13.0–1.14.3 与 1.15.0，x86_64 与 aarch64。

**机制**：virtio-pci 传输里的越界写（out-of-bounds write）。触发路径是「设备激活之后再修改 virtqueue 配置寄存器」：virtio 规范允许驱动在协商后通过 PCI 能力结构配置队列地址/长度，VMM 侧若按设备激活时缓存的旧边界校验、而配置寄存器仍可在激活后被 guest 改写，两者的窗口差就构成一次宿主机内存越界写。在「guest 内核默认敌对」的威胁模型里，一个 guest 内 root 用户即可让 Firecracker 进程崩溃（多租户下的 DoS）；升级到宿主机任意代码执行还需要额外前提（自定义 guest 内核、特定快照配置），AWS 通告明确没有任何 AWS 服务受影响——但沙箱产品的威胁模型从来是「假设可以换内核的敌意租户」，不能拿云厂商的暴露面给自己的风险定价。

**修复与缓解**：1.14.4/1.15.1 修补；官方缓解措施极具信息量——PCI 传输本来就是 `--enable-pci` 显式开启的，默认 MMIO 传输不受影响，回退即可，代价是 virtio I/O 吞吐下降、延迟上升。

**启示**（逐条对应本章主线）：

1. **攻击面是移动的**。2019 年删掉 PCI 让 Firecracker 守住了「约二十余个系统调用」的信任基；2025 年为性能重新引入 PCI 传输，2026 年 CVE 就到账。安全属性必须每次重新证明，不能靠历史惯性——这正是全书反复强调「遏制需要持续工程」的注脚。
2. **默认拒绝的爆炸半径控制生效了**。opt-in 的开关设计让绝大多数生产部署（默认 MMIO）根本不在受击面内——最小化哲学的真实回报不是「永不出洞」，而是洞出现时多数人以零成本绕行。
3. **对 Agent 沙箱平台的可操作清单**：升级依赖时读 CHANGELOG 而不只是版本号；对启用的非默认设备路径做单独威胁评审；guest 内核与快照文件在威胁模型里按敌意输入处理（本例的宿主机 RCE 前提恰恰是「自定义内核 + 特定快照配置」）；seccomp/jailer 这层最后防线的价值要在演练里验证。

**关联案例（Kata，供 9.3 对照）**：KCSA-CVE-2020-28914（修复于 1.11.5/1.12.0/2.0，Alex Chapman 上报）：Kubernetes hostPath 卷以 `readOnly: true` 挂进 Kata Pod 时，容器内是只读 bind mount，但 guest VM 里那份共享路径本身仍以可写方式挂载（`/run/kata-containers/shared/sandboxes/<pod-id>/...`）。一旦容器逃逸到 guest 根环境，「只读」卷可被任意改写甚至删除，同节点共享该卷的其他 Pod 直接读到被污染的视图——修复是把只读语义贯穿到 guest 挂载层，而非只在容器视图层做遮羞布。教训与第 6 章同构：**权限语义必须在每一层边界上重新执行，任何「只在这一层生效」的只读都不是只读**。

## 架构权衡与选型建议

| 维度 | Firecracker | Cloud Hypervisor | Kata Containers（QEMU/CLH 后端） | libkrun |
| --- | --- | --- | --- | --- |
| 冷启动 | 最快（论文目标 <125 ms） | 快（同量级，功能更多） | 中（VM + agent 就绪链路） | 快（库内嵌，链路最短） |
| VMM 自身开销 | 约 3 MiB 级（论文实测） | 约 13 MiB 级（论文实测） | 随后端而定 | 嵌入宿主机进程 |
| 设备面 | 极小；无 PCI（virtio-pci 需显式开） | 大：热插拔/VFIO/vhost-user | 随后端而定 | 中小；可选 GPU(virtio)/TSI |
| GPU/直通 | ❌（VFIO 支持在推进中） | ✅ | 随 CLH/QEMU 后端 | 经 krunkit 等，非物理直通 |
| 快照生态 | 平台级事实标准（UFFD 可编排） | 内置，n-2 兼容 | 依赖后端 | SEV/TDX 变体 |
| K8s 原生度 | 需自建集成（或经 Kata/MicroVM 产品） | 经 Kata 或直用 | ✅ RuntimeClass 即插 | 经 crun krun / Podman |
| 跨平台 | Linux only | Linux（KVM/MSHV） | Linux | Linux/macOS（+WHP 开发中） |
| 典型用户 | Lambda 型函数/Agent 沙箱平台 | 云 VM、机密容器后端 | 多租户 K8s、强隔离 Pod | 本地开发者沙箱 |

选型结论，按「什么时候不选」讲更诚实：

- **选 Firecracker，如果你在做高密度、短生命周期、纯 Linux 的不可信执行环境**（Serverless、Agent 代码执行）。不要选它的场景：需要 GPU/PCI 直通、需要设备热插拔、guest 需要 UEFI/Windows、或者你在单机只有个位数 VM（此时任何 VMM 的开销差异都不值得极简的兼容性代价）。
- **选 Cloud Hypervisor，如果你要「更像云 VM 的强隔离沙箱」**：GPU 直通、热插拔、vhost-user 生态、Windows 客户机。不要选它做十万级密度暖池——它保留的每一样设备都在收启动与内存税。
- **选 Kata，如果隔离决策发生在 Kubernetes 边界上**：多租户 Pod、不可信镜像、需要 CNI/CSI 原样工作。不要选它的场景：冷启动直接面向交互延迟且规模巨大（Kata+QEMU 的 Pod 创建远慢于函数冷启动）；对 guest 内文件共享有强一致性/高吞吐要求时，逐项核对后端的 virtio-fs 能力。
- **选 libkrun，如果你要把「一台小虚拟机」作为库嵌进自己的应用**，尤其是 macOS 上的本地 Agent 沙箱。永远记住它文档的警告：VM 边界不管设备暴露的宿主机资源，设备即权限，权限收敛是你（嵌入方）的责任。

## 本章小结

- Firecracker 用「删」字立身：50k 行 Rust、个位数设备、无固件直启、jailer 以 `pivot_root(2)` + cgroup + `setuid(2)` + 约二十余个系统调用的 seccomp 白名单锁死 VMM 自己；`<125 ms / <5 MiB / 150 台每秒` 的三个数字让 VM 级隔离第一次在 Serverless 经济学里成立。
- Cloud Hypervisor 与 libkrun 沿设备丰富度与嵌入性补齐光谱：热插拔、VFIO、vhost-user 给了直通 GPU 的强隔离沙箱一条 Rust 之路；libkrun 把 VMM 变成库，把「设备即权限」的 POLA 责任交还嵌入方。
- Kata Containers 证明 Pod 级独立内核与 K8s 生态可以兼容：CNI 留在宿主机、块卷走 virtio-blk 直通、文件卷走 virtio-fs，代价是设备取舍随 Hypervisor 后端逐格兑现。
- 快照把冷启动从坐标系里删掉：vCPU 寄存器 + 设备状态 + 内存页三个平面，恢复端以 `MAP_PRIVATE`/CoW 与 userfaultfd 实现按需分页；但「一个快照 N 个克隆」引入熵重复、时钟跳变与 TCP 序列号重放三类唯一性破坏，VMGenID、VMClock、网络命名空间 + NAT 是标准化答案。
- CVE-2026-5747 与 CVE-2020-28914 共同提醒：最小攻击面是持续工程，不是历史功绩；权限与唯一性语义必须在每一层边界重新执行。

下一章预告：本章的一切信任都押在宿主机内核与 VMM 诚实工作的前提上——如果宿主机管理员和云厂商本身也不可信呢？第 10 章把信任边界倒转，进入 AMD SEV-SNP、Intel TDX 与机密 GPU 的机密计算世界，并把远程证明接进执行收据（第 18 章）的证明主线。

## 延伸阅读

- Agache et al., *Firecracker: Lightweight Virtualization for Serverless Applications*, NSDI 2020（USENIX）——本章数字与决策的第一现场；精读 §3 设备模型与 §3.4.1 jailer、§4.1.2 Lambda 工作器架构。
- Firecracker 官方文档 `docs/jailer.md` 与 `docs/snapshotting/snapshot-support.md`（含 `network-for-clones.md`、`random-for-clones.md`、`handling-page-faults-on-snapshot-resume.md`）——快照唯一性三陷阱的权威措辞与官方补救方案都在里面。
- AWS 安全通告 2026-015-AWS 与 GHSA-776c-mpj7-jm3r（CVE-2026-5747）——virtio-pci 传输越界写的完整披露与修复版本；Anthropic 上报。
- Kata Containers 架构文档 `docs/design/architecture/`（kata-containers/kata-containers）——shimv2/agent/virtio-fs 全链路的官方叙述，附 1.x 架构史。
- KCSA-CVE-2020-28914 公告（kata-containers/community 仓库 VMT/KCSA）——只读卷语义在 guest 层失守的完整复现步骤。
- Cloud Hypervisor README 与 `docs/memory.md`、`docs/hotplug.md`——热插拔（virtio-mem）、VFIO、快照 n-2 兼容承诺的规范出处。
- libkrun README 与 `docs/security-model.md`——嵌入型 VMM 的威胁模型范本；另见 crun 的 `krun.1.md`（OCI 容器进 microVM）。
- Microsoft, *Virtual Machine Generation Identifier (VMGenID)* 规范与 systemd 社区的 VMClock 规范（uapi-group.org）——恢复后唯一性的两项标准化机制。
- `userfaultfd(2)` man page 与 virtio 规范 v1.1 的 `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` 节——恢复端按需分页与 vsock 复位的底层依据。

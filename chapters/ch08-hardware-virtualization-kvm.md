# 第 8 章 硬件虚拟化底层原理与精简 VMM 设计

> **本章学习目标**
>
> - 说清 VT-x/AMD-V/ARM EL2 各自把「虚拟机」这个概念落在哪个硬件结构上（VMCS/VMCB/HCR_EL2），并能列举 VM-Entry/VM-Exit 的主要触发源及其代价。
> - 解释 GVA→GPA→HPA 三段式地址翻译，以及影子页表被 EPT/NPT 取代的根本原因与 TLB 刷新代价的缓解手段。
> - 掌握 `/dev/kvm` 控制面 ioctl 序列与 vCPU 运行循环，理解 VirtIO 半虚拟化设备模型如何把「设备模拟」从 VMM 中剥离或最小化。
> - 理解传统全功能 VMM（QEMU）在沙箱场景下的两个致命问题——启动时间与攻击面——以及 rust-vmm 生态给出的答案，能亲手写出一个约百行的最小 VMM。

## 8.0 开篇：工程问题与核心矛盾

一个 AI Agent 代码执行平台团队第一次做隔离 POC 时，往往会得到这样一组数字。用 `qemu-system-x86_64 -m 512` 起一台标准虚拟机：BIOS 自检、PCI 枚举、GRUB、内核解压、systemd 串行点亮所有服务，约 20 秒后 shell 才可用；QEMU 进程常驻内存 200 MiB 以上；单台宿主机并发创建 VM 的速率是个位数每秒。而 Firecracker 官方规范给出的指标是：单实例冷启动 <125 ms、每个 MicroVM（微型虚拟机）额外内存开销 <5 MiB、单宿主机每秒可创建 150 台。同样跑在 KVM 上、同样使用硬件虚拟化扩展，差了整整两个数量级。

这个反差在 2018 年前后促使整个行业重新审视一个被默认答案掩盖的问题：**一台虚拟机到底需要哪些代码？**传统 VMM（Virtual Machine Monitor，虚拟机监视器）为「让客户机以为自己是一台 1981 年以来的任何一台 PC」付出了巨大代价：完整的 BIOS/UEFI 固件、上百个设备的寄存器级模拟、ACPI/SMBIOS 表格生成。这套兼容性机器既拖慢了启动，又把几十万个可以直接被 Guest 代码触碰的 C 语言分支塞进了可信计算基（Trusted Computing Base，TCB）。而沙箱场景的「客户机」从来不是 Windows XP 光盘镜像，而是我们自己编译的精简 Linux 内核——它不需要假装自己是 PC。

本章回答硬件虚拟化给了 VMM 什么、没给什么：CPU 和内存的虚拟化今天几乎完全由硬件承担（8.1 节）；KVM 如何把剩余的机械活组织成一个极小的 ioctl 控制面，设备接口如何用 VirtIO 标准化（8.2 节）；以及 QEMU 的历史包袱如何催生 rust-vmm 组件生态（8.3 节）。8.4 节动手写一个约百行的最小 VMM，8.5 节复盘一个把「设备模拟即攻击面」演绎到极致的真实漏洞。这条线索直通第 9 章：MicroVM 三巨头是本章原理的工程化成品。

## 8.1 CPU 与内存硬件辅助虚拟化

### 8.1.1 Ring 压缩的终结：VT-x、AMD-V 与 ARM EL2

Popek 与 Goldberg 在 1974 年给出了可虚拟化 ISA 的形式条件：特权指令在用户态执行时行为必须发生可察觉的变化（良性陷阱）。x86 恰好是最著名的反例——十余条敏感指令（`SGDT`、`SIDT`、`POPF` 等）在 ring3 执行时静默失败而非触发异常，Guest 内核会立刻发现异常。在硬件扩展落地前，工业界用两条绕行路线撑起了虚拟机市场：二进制动态翻译与 hosted VMM（VMware Workstation，Sugerman、Venkitachalam、Lim，USENIX ATC 2001）与环压缩技巧（Xen 早期用任务门在 ring1 跑客户机内核、用户模式 Linux 用系统调用替代特权指令，见第 3 章）。共同点是软件替 CPU 补课，性能与正确性都打了折扣。

硬件辅助虚拟化把补课改成了改教材。x86 的做法是在 ring 模型之外再加一个维度：**根模式（VMX root）与非根模式（VMX non-root）**。Intel VT-x（2005 年末随 Pentium 4 出货，AMD-V/SVM 于次年 2006 年随 Opteron/Athlon 64 跟进）引入 `VMXON`/`VMLAUNCH`/`VMRESUME` 指令；AMD SVM 用 `VMRUN`/`VMEXIT`。核心数据结构是一份 4 KiB 的硬件状态包：Intel 称 VMCS，AMD 称 VMCB。它包含四个逻辑区域：Guest 状态区（寄存器、控制寄存器、段描述符缓存）、Host 状态区、控制区与只读退出信息区。VMM 在根模式执行 `VMLAUNCH`（首次）或 `VMRESUME`（之后），CPU 从 VMCS 装载 Guest 状态、切入非根模式直接跑在物理核上——**Guest 的绝大多数指令没有任何开销，它就是在裸硬件上执行**。当 Guest 触到控制区里设定的拦截条件时，CPU 硬件自动完成现场保存（Guest 状态写回 VMCS、Host 状态从 VMCS 装载）、切回根模式并从固定的入口地址继续执行——这就是 VM-Exit。控制区里的每一位都是一次「是否拦截」的交易，这也是 VM-Exit 触发源的完整清单（Intel 手册列出的基本退出原因有 60 余种）：

| 触发源类别 | 典型指令/事件 | 退出原因（Intel 命名） | 处理方 | 高频代价与缓解 |
| --- | --- | --- | --- | --- |
| 显式拦截指令 | `CPUID` | `CPUID` | KVM 内核态 | 每次约数千周期；Guest 通常只在启动期执行 |
| MSR 访问 | `RDMSR`/`WRMSR`（按 MSR bitmap 拦截） | `MSR_READ`/`MSR_WRITE` | 多数内核态；可用 MSR filter（`KVM_CAP_X86_MSR_FILTER` + `KVM_X86_SET_MSR_FILTER`，见 8.2）收紧 | 虚拟化 TSC/定时器类 MSR 高频，KVM 在软件里模拟 |
| 停机/等待 | `HLT` | `HLT` | 有内核态 irqchip 时内核调度让出；无 irqchip 时交给用户态 | halt-polling 让宿主机自旋数百微秒避免睡醒开销 |
| 自旋锁 | `PAUSE` | `PAUSE`（pause-loop exiting） | 内核态 | 防止 Guest 自旋钉死物理核 |
| 端口 I/O | `IN`/`OUT`（按 I/O bitmap） | `IO_IN`/`IO_OUT` | 用户态设备模拟 | 每字节一次退出；用 virtio 共享内存环摊薄（8.2 节） |
| 内存访问 | 访问 MMIO 区域 | `EPT_VIOLATION`（GPA 落在设备窗口） | 用户态（`KVM_EXIT_MMIO`） | virtio-pci BAR 访问；批量 doorbell 摊薄 |
| 缺页 | Guest 访问未映射 GPA | `EPT_VIOLATION`（GPA 是合法 RAM） | KVM 内核态补页 | 冷启动内存风暴；快照恢复按需分页（第 9 章） |
| 外部中断 | 宿主机收到设备中断/定时器 | `EXTERNAL_INTERRUPT` | 内核态注入虚拟中断后直接重入 | 中断窗口控制决定能否立即注入 |
| 异常 | #GP/#PF 等（按异常 bitmap） | `EXCEPTION` | 内核态 | 一般不拦截，让 Guest 自己处理 |
| 主动超调用 | `VMCALL`/`VMMCALL` | `VMCALL`/`VMMCALL` | 用户态或内核（Hyper-V 模拟） | 半虚拟化通道，本身可控 |
| 致命状态 | triple fault | `TRIPLE_FAULT` → `KVM_EXIT_SHUTDOWN` | 用户态决定重启或销毁 | — |

值得单独记住三个「主动让步」的退出：`KVM_EXIT_HLT`、`KVM_EXIT_IO`、`KVM_EXIT_MMIO`——前两者正是 8.4 节 Lab 用到的全部退出：Guest 经 0x402 端口写输出是 `KVM_EXIT_IO`，`HLT` 后停机是 `KVM_EXIT_HLT`；`KVM_EXIT_MMIO` 则对应 8.2.1 提到的 virtio-pci BAR 读写，该 Lab 全程不碰 virtio。一次退出+重入的固定开销在现代 x86 上是数千时钟周期量级，且 Spectre/L1TF 等漏洞的缓解措施（retpoline、进入前刷缓存/微架构状态）进一步加重了它——KVM Forum 2019 上 Andrea Arcangeli 的 VM-Exit 微优化工作正是为此。因此虚拟化性能工程的主旋律从来不是「让退出更快」，而是**消灭退出**：virtio 批量传输摊薄 I/O 退出、halt-polling 摊薄 HLT、in-kernel irqchip（`KVM_CREATE_IRQ_CHIP`）让中断注入完全不出内核、`KVM_CAP_X86_DISABLE_EXITS`（Linux 4.17+）甚至允许对可信 Guest 关闭 HLT/PAUSE/MWAIT 拦截。

AMD-V 的对应物：VMCB + 两张拦截位图（MSRPM、IOPM）+ ASID（给 TLB 项打虚拟机上下文标签）。ARM 没有补丁可打：它本来就有 Exception Level 体系，虚拟化扩展（ARMv7-A 2011 年引入；ARMv8-A 起 EL2 成为标配）在 EL1（Guest 内核）之上加了 EL2——Hypervisor 运行于此，通过 `HCR_EL2` 的陷阱控制位把 EL1/EL0 的敏感系统寄存器与异常路由到 EL2 的向量表；ARMv8.1-VHE 进一步允许宿主机内核自身直接运行在 EL2，省掉模式切换。SMMU（ARM 的 IOMMU）为设备 DMA（直接内存访问，Direct Memory Access）提供同样的地址翻译与拦截，透传场景下它的页表同样是 TCB 的一部分（详见第 9 章 VFIO/GPU 直通）。

嵌套虚拟化下的退出代价还要再乘一个系数：L2 的一次退出要先由 L1 的 VMM 看到、再由 L0 的 VMM 处理，KVM Forum 2017 对嵌套 KVM 的剖析显示热点几乎全部堆在退出路径的模拟上——这也是本章不把嵌套展开的原因：它把每个概念都放大一遍，却几乎不产生新概念。做退出画像的实用手段就是 Lab 降级方案里的 `kvm_stat`/`perf` tracepoint 组合：先测退出速率，再按 8.1.1 的清单归因，最后用 8.2 节的武器（virtio 化、halt-polling、in-kernel irqchip、ioeventfd）逐类消灭。

### 8.1.2 内存虚拟化：从影子页表到 EPT/NPT 二维页表

内存是虚拟化里最难白拿的一块，因为 x86 有两套页表体系叠加的先天负担：段式+页式混合的 GVA→GPA 翻译本来就由 Guest 内核独立掌管，而 Guest 以为的「物理地址」（GPA）在宿主机上根本不存在——它只是宿主机进程地址空间里一段 `mmap` 区域的偏移（8.2 节的内存槽位注册正是登记这张映射表）。完整翻译链条是三段式：

```mermaid
flowchart TD
    A["GVA<br/>Guest 虚拟地址"] -->|"Guest 页表<br/>CR3 指向"| B["GPA<br/>Guest 物理地址"]
    B -->|第二阶段：<br/>EPT/NPT<br/>或影子页表| C["HPA<br/>宿主机物理地址"]
    C --> D[("DRAM")]
```

**第一段（GVA→GPA）**由 Guest 自己管，硬件原生支持。**问题在第二段**：早期没有任何硬件支持，只能由 VMM 软件构造并维护「影子页表」（Shadow Page Table）：把「Guest 页表 ∧ 宿主机物理内存现状」合成一张宿主机硬件真正使用的页表（Robin & Irvine 2000 的 x86 分页分析即为此工作）。影子页表有两个结构性缺陷。其一，它是缓存而非真相：Guest 修改自己的页表项（这是 `set_pte` 级别的普通内存写指令！）时，VMM 无法直接察觉，必须对 Guest 页表所在页做读追踪（write-protect）并在每次修改时同步——`MOV CR3` 加载新页表根时更是全量重建。其二，`mmu_lock` 竞争：Guest 换页、换进程（换 CR3）、宿主机回收内存（KSM、气球、内存槽热插拔）都会触发影子同步，多 vCPU 同时缺页时 VMM 的 MMU 锁成为串行点。

硬件的答案是**两阶段翻译**：Intel EPT（Extended Page Tables，扩展页表，2008 年 Nehalem）、AMD NPT（Nested Page Tables，嵌套页表，2007 年 Barcelona），ARM 体系里称为 Stage-1（GVA→GPA，Guest 页表）+ Stage-2（GPA→HPA，`VTTBR_EL2` 指向的二级翻译表）二级地址翻译。VMM 只需为每台 VM 维护一张静态的 GPA→HPA 表，硬件自动完成两跳拼接，`mmu_lock` 压力骤降。代价是页表遍历（page walk）变成二维：一次 GVA→HPA 最坏需要 4×4 层嵌套查表，即 24 次内存访问（Intel 手册给出的 4 级+4 级最坏情况）——TLB miss 的惩罚被放大数倍，大内存高缺页率的负载（数据库、Java 应用）受害最深。于是又有了三层缓解：**VPID/ASID/VMID** 给 TLB 项打虚拟机上下文标签，vCPU 之间切换不再需要全刷 TLB；EPT 场景下 TLB 项以 EPTP（EPT 基址）为隐含标签，用 `INVEPT`/`INVVPID` 指令做定向刷新（二者在 SVM 里合并为 VMCB flush 控制位）；`VMFUNC` 允许 Guest 在不退出的情况下原子切换 EPTP，实现客户机内隔间（Chromium 的 Site Isolation 之外，进程内内存隔间如 Intel PST 也走这条路，与第 11 章 SFI 思想呼应）。KVM 内部至今仍保留两套 MMU 实现：无 EPT/NPT 时的影子 MMU，与 2020 年进主线、按 EPT 项（而非 Guest 页表）组织的 TDP MMU——后者把多 vCPU 缺页并发的锁粒度做到了 SPTE 级别，是「硬件有了、软件反而要重写」的典型注脚。

一句话总结本节：CPU 与内存虚拟化已经是**硬件给定的常量**，任何现代 VMM 在这两块的工作量都只剩下「配置表 + 处理退出」。真正决定 VMM 大小、快慢、脆弱程度的，是硬件唯一没管的东西——设备。

## 8.2 Linux KVM 与半虚拟化设备模型

KVM 不是一台完整的虚拟机监视器，而是 Linux 内核的一组模块（x86 为通用 `kvm.ko` + 架构模块 `kvm-intel.ko`/`kvm-amd.ko`；arm64 的架构代码直接并入 `kvm.ko`，没有独立的架构模块）：它把裸硬件的进入/退出原语包装成一组 `ioctl(2)`，将 vCPU 调度到普通内核线程上（于是 cgroup、调度器、CPU 绑核全部免费复用，见第 3 章），但**故意不做设备模拟**——设备永远在用户态进程（QEMU、crosvm、Firecracker……统称用户态 VMM）里。这个「内核机制 + 用户态策略」的分层是 KVM 与 monolithic hypervisor（如 Xen、Hyper-V）的根本分歧，也决定了本章后续所有 API 的形状。

### 8.2.1 /dev/kvm 控制面：ioctl 序列与 vCPU 运行循环

一个用户态 VMM 对 `/dev/kvm` 的全部依赖可以压缩成七步 `ioctl(2)` 调用（展开约十来个）：

1. `open(2)` `/dev/kvm` → KVM 系统 fd；`KVM_GET_API_VERSION` 应返回 12，`KVM_CHECK_EXTENSION` 探测能力位。
2. `KVM_CREATE_VM` → VM fd。一台 VM 就是一个 fd，文件描述符天然就是沙箱的资源句柄——jailer 的 chroot 里只塞这一个 fd（第 9 章）。
3. `KVM_SET_USER_MEMORY_REGION` → 注册一个内存槽：Guest 物理地址区间 ↔ 宿主机用户态虚拟地址区间的映射。Guest 的全部内存就是宿主机进程的一段 `mmap`，后续按需分页由 EPT violation → 宿主机缺页 → 分配物理页这条标准路径完成。
4. `KVM_CREATE_IRQ_CHIP` + `KVM_SET_GSI_ROUTING`（可选）→ 内核态虚拟中断控制器，让中断注入不出内核。
5. `KVM_CREATE_VCPU` → vCPU fd；`mmap(2)` 该 fd 得到一页共享内存 `struct kvm_run`——内核与用户态之间双向传递退出原因与数据的信箱（rust-vmm 的 `kvm-ioctls` 已把这页 mmap 自动化）。
6. `KVM_GET_SUPPORTED_CPUID`/`KVM_SET_CPUID2`、`KVM_GET_SREGS`/`KVM_SET_SREGS`、`KVM_SET_REGS` → 定义 CPU 身份与初始状态（8.4 节用它直接构造实模式入口）。
7. `KVM_RUN` → 进入 Guest；返回时读 `kvm_run->exit_reason` 处理，再次循环。

vCPU 主循环的真实形状如下（示意；8.4 节给出可运行版本）：

```text
// 伪码: vCPU 运行循环, 标注哪些退出根本到不了用户态
loop {
    vcpu.KVM_RUN();
    switch (run.exit_reason) {
        // —— 以下全部在 KVM 内核态消化, 用户态不可见 ——
        // EPT violation(GPA 是合法内存): gfn_to_pfn → 宿主机缺页 → 重入
        // CPUID / 大部分 MSR / PAUSE(PLE) / HLT(halt-polling)
        // 外部中断 + in-kernel irqchip 注入 → 直接重入

        // —— 以下需要用户态 VMM 出手 ——
        KVM_EXIT_MMIO => 设备模型处理 virtio-pci BAR 读写; 回填数据;
        KVM_EXIT_IO   => 设备模型处理 IN/OUT(串口、遗留设备); 回填数据;
        KVM_EXIT_HLT  => 无 irqchip 时的停机语义: 本 VMM 的关机/退出路径;
        KVM_EXIT_SHUTDOWN => triple fault: 记录并销毁 VM;
        KVM_EXIT_FAIL_ENTRY => VM-Entry 被硬件拒绝: 状态不合法, 通常是 VMM 的 bug;
        KVM_EXIT_MEMORY_FAULT => 私有/共享内存转换(SEV-SNP/TDX 机密计算, 详见第 10 章);
    }
}
```

两个快通道值得点名。**ioeventfd**：`KVM_IOEVENTFD` 把一个（GPA, 值）组合注册为 eventfd 写事件，Guest 对 virtio doorbell 寄存器的写由 KVM 在退出路径上直接 `eventfd_signal` 唤醒设备线程，**不产生用户态退出**；**irqfd** 反向同理，设备线程写 eventfd，KVM 直接注入中断。virtio 设备每包数据在理想路径上可以完全不触发 VM-Exit——这是半虚拟化设备模型性能的全部秘密。另外，`KVM_X86_SET_MSR_FILTER` 允许 VMM 声明 Guest 可触碰的 MSR 白名单——用户态 VMM 给内核态机制「上锁」的一个漂亮例子。

### 8.2.2 VirtIO：把设备接口从「模拟硬件」改成「约定协议」

设备模拟的困境在于：Guest 驱动面对的必须是一个它**相信**是硬件的对象，而全硬件保真度意味着寄存器级的解析器——VENOM（8.5 节）就是这类解析器出的事。半虚拟化（paravirtualization）的思路是承认双方都是自己的代码：让 Guest 驱动知道对方不是真硬件，直接约定一个对软件友好的接口。VirtIO 就是这个约定的标准化版本（Linux 内核内置驱动，规范由 OASIS 维护），核心数据结构只有一种：**virtqueue（虚拟队列）**，一个由描述符表、可用环与已用环三部分组成的共享内存协议。

```mermaid
sequenceDiagram
    participant G as "Guest 驱动"
    participant V as "VMM 设备后端"
    G->>G: 在描述符表(desc)上挂缓冲链: GPA+长度+可写标志
    G->>V: 把链头写入可用环(avail), 更新 avail.idx, 发通知(MMIO 寄存器写或 ioeventfd)
    V->>V: 读 avail.ring, 沿 desc.next 收集缓冲, 按 GPA 直接 gather/scatter 读写
    V->>G: 写已用环(used) 完成项, 更新 used.idx, 注入中断(irqfd/MSI-X)
    G->>G: 回收已用描述符与缓冲, 复用
```

三张表各司其职：描述符表（desc）是带 `addr/length/flags/next` 字段的缓冲链节点；可用环（avail ring）是生产者指针——「这些链给你处理」；已用环（used ring）是完成队列——「这些链处理完了，产出多少字节」。通知与中断只是快慢路径的提示：双方靠 `idx` 比对即可工作，通知丢了也能靠对侧轮询兜底。VirtIO 1.1 之后另有 packed ring 布局（单环复用，缓存友好），概念不变，本书不展开。

virtqueue 与传输层（transport）解耦，部署中常见两种：

| 维度 | virtio-mmio | virtio-pci |
| --- | --- | --- |
| 发现方式 | 无枚举；Guest 靠设备树/内核命令行 `virtio_mmio.device=` 被告知基址 | PCI 枚举 + capability 链表，固件参与 |
| 实现代价 | 一个 512 B 寄存器帧，几十行状态机 | 需实现 PCI host bridge、BAR 分配、配置空间、MSI-X 表 |
| 中断 | 一个固定 IRQ | 每队列独立 MSI-X 向量 |
| 典型采用 | Firecracker（配合裁剪固件直启内核） | QEMU、Cloud Hypervisor、crosvm |
| 对固件的要求 | 几乎为零 | 需要 PCI 枚举固件（BIOS/UEFI/内核 ACPI 解析） |

传输层之下还有数据面的位置问题。**vhost-net** 把 virtio-net 的数据面从用户态 VMM 搬进内核线程（`/dev/vhost-net`，VMM 经 ioctl 交出 TAP fd 与内存表，此后收发包不再经过 VMM 主循环）；**vhost-user** 把数据面搬进独立守护进程（DPDK/OVS/SPDK），经 Unix 套接字传递共享内存 fd。注意「搬出 VMM」改变的是性能与 VMM 代码量，**不自动扩大或收紧安全边界**：vhost 数据面要么在内核（扩大了内核 TCB），要么在另一个进程（需要独立的沙箱与鉴权，详见第 15 章）。多租户不可信场景下，Firecracker 式的「全在 VMM 进程内、进程本身被 seccomp 锁死」反而是更简单的答案。

### 8.2.3 全设备模拟的代价：兼容性的两个账单

把 8.2 节的两本账摊开。第一本是**启动时间**：传统 x86 启动链 POST → PCI 枚举 → SMBIOS/ACPI 表 → 引导加载器 → 内核 → init，每一环都依赖上一环模拟出的硬件行为，QEMU 全链走完要数十秒；而沙箱场景里 Guest 内核是自己编译的，可以按 Linux 启动协议直接装载进内存、由 VMM 构造好分页与寄存器状态一步跳入内核入口，固件与整个遗留环节归零——这正是 Firecracker 125 ms 的第一块拼图。第二本是**攻击面**：一个设备模拟器的本质是一个**以 Guest 为客户机的网络服务**——Guest 内核态代码通过 MMIO/PIO 喂给它任意字节序列，它必须正确解析每一个。QEMU 为此维护的遗留设备（软盘、IDE、USB 主机控制器、VMware backdoor……）没有任何一个在沙箱里被用到，但每一个都默认在线。VENOM 只是这扇门后最早被发现的访客：详见第 20 章的系统性梳理；本章 8.5 节完整复盘它。

## 8.3 从传统 QEMU 到 Rust 精简 VMM 革命

### 8.3.1 QEMU 的结构性负担

QEMU 是 2003 年起历经二十余年、数百万行级别的 C 代码，支持十余种 CPU 架构的指令翻译（TCG）与上百种设备模拟，是桌面/私有云虚拟化的无冕之王——也是本章反复提到的「兼容性账单」的最大持有者。对多租户沙箱而言它的问题不在质量（其社区是全世界虚拟化代码评审最严格的社区之一），而在**它没有被设计成只需要最小设备集的样子**：QOM 对象模型、机器类型矩阵（`pc-i440fx-*`/`pc-q35-*`）、以及「默认机型的设备清单」由二十年的兼容性惯性决定，而非当前场景决定。VENOM（CVE-2015-3456）是账单兑现的早期大事件（一句话版本：没人用却默认模拟的软盘控制器，让 Guest 里的 root 溢出宿主机堆——8.5 节详述）；此后 slirp 用户态网络的 CVE-2019-14378（IPv6 分片堆溢出）与 CVE-2020-7211（TFTP 目录穿越，仅 Windows 宿主）都证明：**每保留一个 Guest 可达的解析器，就保留一次 CVE 抽奖机会**。第 20 章将继续展开 VMM 与容器内核的攻击面全景。

### 8.3.2 rust-vmm：把 VMM 拆成可组合的积木

2019 年前后，Google 的 crosvm 与 AWS 的 Firecracker 把「设备列表删到最小」的共识进一步工程化：既然 VMM 剩下的是 ioctl 封装、页表配置与 virtqueue 状态机，那就用 Rust 把这些公共件抽成 crates.io 上的独立组件，各项目只写差异化部分。rust-vmm 项目就是这批积木的集合：

```mermaid
flowchart TD
    subgraph 组件层["rust-vmm<br/>组件层"]
        M["vm-memory<br/>Guest 内存抽象"] ~~~ K["kvm-ioctls<br/>kvm-bindings<br/>KVM API 封装"]
        K ~~~ V["virtio-queue<br/>virtqueue<br/>状态机"]
        V ~~~ VD["virtio-device<br/>设备抽象层"]
        VD ~~~ VH["vhost<br/>vhost-user/net"]
        VH ~~~ LL["linux-loader<br/>bzImage/ELF<br/>装载"]
        LL ~~~ AC["acpi_tables<br/>固件表生成"]
        AC ~~~ SU["vmm-sys-util<br/>eventfd/epoll"]
        SU ~~~ EM["event-manager<br/>事件循环"]
    end
    subgraph VMM 层["各自演化的 VMM"]
        DB["Dragonball<br/>Kata 内置沙箱"] ~~~ FC["Firecracker<br/>极简 MMIO<br/>设备集"]
        FC ~~~ CH["Cloud<br/>Hypervisor<br/>PCI/热插拔/<br/>VFIO"]
        CH ~~~ CR["crosvm<br/>进程级设备沙箱"]
    end
    FC --> K
    FC --> M
    FC --> V
    CH --> K
    CH --> LL
    CR --> V
    CR --> EM
    DB --> CH
```

需要校准的预期是：**rust-vmm 不是「一个 Rust 版 QEMU」，而是「造 VMM 的标准件库」**——Firecracker、Cloud Hypervisor、crosvm 共享同一批底层 crate，却在设备清单、传输层、扩展性上分道扬镳。内存安全语言消除的是整类越界/释放后使用漏洞（正是 VENOM 的漏洞类别），但借用检查器管不了设备状态机把 GPA 当偏移算错的逻辑错误——vm-memory 的 `GuestAddress` 类型系统 + `read_obj`/`write_obj` 边界检查接口，就是为了把这类错误变成编译期或显式 `Err`。

| 项目 | 起源/维护方 | 传输层 | 设备清单 | 定位与特性 | 本章视角 |
| --- | --- | --- | --- | --- | --- |
| QEMU | 社区（2003 起） | 全 ISA/PCI/PCIe | 上百设备 | 全功能、架构最全、TCG 跨架构模拟 | 兼容性账单的反面教材与基准 |
| crosvm | Google（ChromeOS） | PCI 为主 | 精简 VirtIO，每设备一进程沙箱（minijail） | ARCVM/Android 虚拟化；组件最早反哺 rust-vmm | 「设备进程隔离」路线 |
| Cloud Hypervisor | Intel 发起，2019 | virtio-pci | 精简 VirtIO | 云 VM：CPU/内存/设备热插拔、VFIO 直通、完整 ACPI | 「功能与 Rust 兼得」路线 |
| Firecracker | AWS，2018 | virtio-mmio（新版受限 PCI） | net/block/vsock/balloon+串口 | serverless/多租户不可信代码；<125 ms/<5 MiB；jailer | 极致删减路线，第 9 章主责 |
| Dragonball | Kata Containers（阿里贡献） | 库形态内置 | 按 Kata 需要 | 嵌入宿主机侧 shim/runtime-rs 进程（库形态），省去独立 VMM 进程；kata-agent 仍在 guest 内 | 与第 9 章 Kata 生态衔接 |

三巨头与 libkrun 的工程细节（jailer、快照、GPU 直通边界）均为第 9 章主责，本章不再展开。

## 8.4 动手实验：约百行写出能跑真实虚拟机的最小 VMM

**目标**：用 rust-vmm 的 `kvm-ioctls` 创建一个 VM，把 512 字节的手工汇编引导扇区装载进 Guest 内存的 `0x7C00`，让 Guest 在 16 位实模式下逐字节写出问候语（经 I/O 端口 `0x402`，KVM 世界久负盛名的约定调试端口），最后 `HLT` 退出。全程不碰 BIOS、不碰 virtio——你会看到一台「虚拟机」的本质只需要这么多代码。

**环境要求**：Linux x86_64（QEMU/KVM 虚机开启嵌套虚拟化，或裸金属/GCP N1+N2 等支持嵌套的实例）；`/dev/kvm` 对当前用户可读写（`ls -l /dev/kvm`；Ubuntu：`sudo usermod -aG kvm $USER` 后重新登录）。不需要 root。代码按 `kvm-ioctls 0.25.x` / `kvm-bindings 0.14.x` 编写，已在 `cargo check --target x86_64-unknown-linux-gnu` 下验证编译通过。

**第一步：手工汇编引导扇区。**下面 19 条字节就是一条完整的 16 位程序：从 `0x7C00` 处开始扫描本扇区，遇 `0x00` 结束，每个字符经 `out` 指令写往端口 `0x402`，然后 `HLT`。用 clang 的 16 位模式可以从汇编源再生成并核对这些字节（`clang -target x86_64-unknown-none -c bs.s`，`objdump -d bs.o`）：

```nasm
; bs.s —— .code16, 消息在前, 代码在后, 与 Rust 侧 BOOT_SECTOR 布局一致
msg:
    .ascii "Hello from a handcrafted boot sector!\n"
    .byte 0
_start:
    movw  $0x7c00, %bx    ; BB 00 7C  加载基址(等价 BIOS 的 DS/CS 归一)
    xorw  %si, %si        ; 31 F6     偏移归零
loop:
    movb  (%bx,%si), %al  ; 8A 00     读一个字节
    testb %al, %al        ; 84 C0     到字符串尾?
    jz    done            ; 74 07
    movw  $0x402, %dx     ; BA 02 04  KVM 世界的调试输出端口
    outb  %al, %dx        ; EE        → KVM_EXIT_IO, 到用户态打印
    incw  %si             ; 46
    jmp   loop            ; EB F3
done:
    hlt                   ; F4        → KVM_EXIT_HLT, 回到 VMM 主循环
```

**第二步：VMM 本体**（`Cargo.toml` 依赖 `kvm-ioctls = "0.25"`、`kvm-bindings = "0.14"`、`libc = "0.2"`）：

```rust
//! minivmm —— 最小 KVM VMM:加载 512 字节手工引导扇区,经 I/O 端口 0x402 输出,HLT 退出。
//! 运行环境:Linux x86_64,当前用户对 /dev/kvm 可读写(Ubuntu:将用户加入 kvm 组)。
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use std::io::Write;

// 引导扇区里的代码(手工汇编,clang -target x86_64-unknown-none -c -m16 等价):
//   mov bx, 0x7c00 / xor si, si / loop: mov al,[bx+si] / test al,al / jz done
//   mov dx, 0x402 / out dx, al / inc si / jmp loop / done: hlt
const CODE: &[u8] = &[
    0xbb, 0x00, 0x7c, 0x31, 0xf6, 0x8a, 0x00, 0x84, 0xc0, 0x74, 0x07, 0xba, 0x02, 0x04, 0xee,
    0x46, 0xeb, 0xf3, 0xf4,
];
const MSG: &[u8] = b"Hello from a handcrafted boot sector!\n";

const MEM_SIZE: usize = 0xA_0000; // 640 KiB:传统 PC 低端内存布局
const SECT_GPA: u64 = 0x7C00;     // 引导扇区约定的 guest 物理加载地址

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let kvm = Kvm::new()?;
    println!("KVM API 版本: {} (期望 12)", kvm.get_api_version());
    let vm = kvm.create_vm()?;

    // Guest 内存就是宿主机的普通匿名映射,这是 KVM 内存模型的核心
    let hva = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            MEM_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if hva == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error().into());
    }
    let region = kvm_userspace_memory_region {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: MEM_SIZE as u64,
        userspace_addr: hva as u64,
    };
    // SAFETY: 单槽位、无重叠,userspace_addr 指向刚 mmap 的内存
    unsafe { vm.set_user_memory_region(region)? };

    // 组装 512 字节引导扇区:消息 + 0x00 串尾 + 代码 + 零填充 + 0x55AA 引导签名
    // 扫描循环靠 0x00 终止,MSG 以 \n 结尾,须补一个 0 作串尾;代码紧随其后
    let mut sector = vec![0u8; 512];
    sector[..MSG.len()].copy_from_slice(MSG);
    sector[MSG.len()] = 0x00;
    let code_off = MSG.len() + 1;
    sector[code_off..code_off + CODE.len()].copy_from_slice(CODE);
    sector[510] = 0x55;
    sector[511] = 0xAA;
    // SAFETY: 写入目标在 [hva, hva+MEM_SIZE) 内
    unsafe {
        std::ptr::copy_nonoverlapping(
            sector.as_ptr(),
            (hva as *mut u8).offset(SECT_GPA as isize),
            sector.len(),
        )
    };

    let mut vcpu = vm.create_vcpu(0)?;

    // 直接构造 16 位实模式入口,跳过 BIOS:CS.base=0x7C00;实模式取指地址 = CS.base + RIP,
    // 入口必须指向代码起点(消息 + 0x00 之后),而非偏移 0 处的消息字符串
    let mut sregs = vcpu.get_sregs()?;
    sregs.cr0 = 0x10; // 实模式;ET 位(bit 4)在 VMX 硬件校验中固定为 1
    sregs.cs.selector = 0;
    sregs.cs.base = SECT_GPA;
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    regs.rip = code_off as u64; // 代码在扇区内的偏移(本例 39)
    regs.rflags = 2; // bit 1 恒置位
    vcpu.set_regs(&regs)?;

    println!("vCPU 就绪,进入 KVM_RUN 循环…");
    loop {
        match vcpu.run()? {
            VcpuExit::IoOut(0x402, data) => {
                // 约定调试端口:guest 每写一字节,宿主机侧打印一字节
                std::io::stdout().write_all(data)?;
                std::io::stdout().flush()?;
            }
            VcpuExit::IoOut(port, _) => println!("! 未处理的端口写: {port:#x}"),
            VcpuExit::IoIn(port, data) => {
                println!("! 未处理的端口读: {port:#x}");
                data.fill(0);
            }
            VcpuExit::Hlt => {
                println!("[exit] KVM_EXIT_HLT:guest 已停机,本次虚拟机生命周期结束");
                break;
            }
            VcpuExit::Shutdown => {
                println!("[exit] KVM_EXIT_SHUTDOWN:guest 触发 triple fault 等致命事件");
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                println!("[exit] KVM_EXIT_FAIL_ENTRY:VM-Entry 被硬件拒绝, reason={reason:#x}, cpu={cpu}");
                break;
            }
            other => println!("[exit] 其它退出原因: {other:?}"),
        }
    }
    Ok(())
}
```

**第三步：运行与验证。**

```bash
set -euo pipefail
# 1) 确认 KVM 可用(无此文件或权限不足时见本节末「降级方案」)
ls -l /dev/kvm
# 2) 编译运行(minivmm/ 即上述工程)
cargo run --release
# 预期输出:
#   KVM API 版本: 12 (期望 12)
#   vCPU 就绪,进入 KVM_RUN 循环…
#   Hello from a handcrafted boot sector!
#   [exit] KVM_EXIT_HLT:guest 已停机,本次虚拟机生命周期结束
```

逐行对照 8.2.1 节的 ioctl 序列：`Kvm::new`（open+版本探测）、`create_vm`、`set_user_memory_region`（Guest RAM＝匿名 mmap）、`create_vcpu`（`kvm-ioctls` 内部完成 `kvm_run` 页的 mmap）、`set_sregs/set_regs`（直接构造实模式入口——注意 `cs.base=0x7C00` 这行：真实 x86 复位后 CS.base=0xFFFF0000、RIP=0xFFF0，BIOS 的 reset 代码跳来跳去才落到 0x7C00；VMM 有权一步到位）、然后是运行循环。如果看到 `KVM_EXIT_FAIL_ENTRY`，十有八九是 sregs 状态不满足 VM-Entry 硬件校验（如 cr0 的 ET 位、CS 段属性被随意改动）。

**降级方案：没有 /dev/kvm 怎么办。**macOS（本章代码无法运行，Apple 平台的虚拟化走 Virtualization.framework/EL2 路线，见第 5 章）或无嵌套虚拟化的云主机上，退而观察**别人的** exit 分布——在一台跑着 QEMU Guest 的 Linux 宿主机上：

```bash
sudo kvm_stat -d 5           # 每 5 秒一轮直方图（需 root 与内核 KVM tracepoint，缺失时可能无输出）
# 示意输出(数值随负载而变):
#  kvm_exit                     218433   0.04
#  kvm_entry                    218415   0.04
#  kvm_page_fault                 9102   0.01
#  kvm_mmu_page_fault             9100   0.01
```

用 `perf stat -e 'kvm:*' -a sleep 5` 可拿到等价计数。让 Guest 跑 `yes > /dev/null`、编译内核、或 `stress-ng --switch`，观察 `kvm_exit`/`kvm_entry` 速率的变化，再对照 8.1.1 的退出源清单猜测主因——这是给任何虚拟化负载做性能画像的第一手方法。

## 8.5 事故复盘：VENOM——没有人关掉的软盘控制器

**CVE-2015-3456（VENOM），QEMU 软盘控制器（FDC）命令 FIFO 越界写，Guest→Host 代码执行。**

**时间线**。2015-04-30，CrowdStrike 研究员 Jason Geffner 将漏洞提交给发行版私有的 distros 协调列表；05-13 凌晨 QEMU 上游合并修复补丁、Red Hat 的 Petr Matoušek 发布分析文章《VENOM – don't get bitten》，同日 12:22 UTC CrowdStrike 在 oss-security 公开完整技术细节，媒体按「Virtualized Environment Neglected Operations Manipulation」给出 VENOM 代号。据 git 追溯，引入缺陷的 FDC 命令处理代码在 QEMU 代码库中已存在约十年——十年间没有任何安全工具路过这段从未被真实使用的代码。

**根因**。FDC 的 PIO 数据端口（基址 `0x3F0` 起）背后是一个 512 字节的命令 FIFO，`struct FDCtrl` 中的 `data_pos`/`data_len` 扮演「参数收集状态机」。`fdctrl_write_data()` 每收到一个字节就执行 `fdctrl->fifo[fdctrl->data_pos++] = value`，收满参数后调用命令处理函数；32 条命令中 30 条会在处理结束时复位 `data_pos`——边界安全完全依赖这个**隐式协议**。两个处理函数违背了协议：`READ ID` 把复位推迟到 20 ms 定时器到期，窗口期内字节可无限写入；`DRIVE SPECIFICATION COMMAND` 只在第 5 个参数字节最高位为 1 时复位，为 0 时两条分支都不命中，`data_pos` 永不归零。攻击者（Guest 里任何拥有 `CAP_SYS_RAWIO` 的代码——即任何 root）只需对 `0x3F5` 持续写出超过 512 字节，就溢出到 `FDCtrl` 结构体的相邻堆字段，修正相邻指针后即可升级为宿主机 QEMU 进程内的任意写。发现者的公开材料止步于「潜在任意代码执行」，Petr Matoušek 评估其实际利用需要堆布局配合、难度不低——但这不影响定性：**Guest 用户态/root 一行 `out` 指令序列即可触碰宿主机堆**。

**影响面**。x86 默认机型（`pc-i440fx` 等）无条件创建 FDC——即便虚拟机从未配置软驱。凡内嵌 QEMU 设备模型的方案全部中招：KVM/QEMU 发行版（RHEL/CentOS/Ubuntu，含各大公有云的 VPS 产品线）、Xen 的 QEMU 设备模型、以及设备代码与 QEMU 同源的 VirtualBox。一台宿主机上一台 Guest 被拿下，同宿主机全部租户数据即失守——爆炸半径等于整台物理机。

**修复**。Kevin Wolf 的「fdc: Clean up and fix command processing」系列不是打一个边界检查补丁了事，而是重写了命令处理状态机，让「参数收集完毕」成为显式控制流而非处理器间的口头约定；QEMU 2.4+ 的机型不再默认实例化 FDC，发行版同步关掉了这条拦截路由。真正的长期解来自本章另一条线：精简 VMM 干脆没有这个设备——Firecracker 的设备清单（串口+virtio-net/block/vsock/balloon）里没有可供 VENOM 类漏洞栖身的遗留控制器。

**启示**。其一，**设备模拟器是以 Guest 为攻击对象的协议解析器**，它运行在宿主机特权进程里，却没有网络服务那样成熟的隔离与审计；按攻击面建模的标准动作（默认关闭、按需开启、面向不可信输入的解析器 fuzz）对待它是必须的。其二，**从未被使用的代码 = 从未被测试的代码**：十年无人触发的路径不在任何人的 fuzz 覆盖内，「默认携带、无人显式使用」的配置是漏洞温床（第 2 章的攻击面四分法里这就是「未使用且暴露」象限）。其三，删除优于修补：设备清单上的每一次删除同时缩小 TCB、缩短启动链、消除一类 CVE——这正是 8.3 节全部论证的注脚。第 20 章将把 VENOM 放回 VMM/gVisor/容器内核漏洞的完整攻击链语境中继续讨论，并复盘其后续利用技术。

## 架构权衡与选型建议

本章的三笔账（退出开销、启动链、攻击面）最终都兑换成同一个选型问题：**你的 VMM 里允许存在哪些代码？**

| 场景 | 推荐 | 理由（对应本章内容） |
| --- | --- | --- |
| 多租户不可信代码/AI Agent 执行（第 17 章主责） | Firecracker 系 MicroVM，virtio-mmio 最小设备集 | 启动账（8.2.3）+ 攻击面账（8.5）同时最优；jailer 纵深详见第 9 章 |
| 需要 GPU/网卡直通、热插拔的「正经云 VM」 | Cloud Hypervisor（或 QEMU 成熟栈） | 需要 PCI/ACPI/VFIO 全套兼容（8.1.1 SMMU、8.3.2 表），删无可删 |
| 桌面级本地沙箱（macOS/Windows 开发机） | Virtualization.framework/AppContainer、WSL2（第 5 章） | 平台自带 EL2/Hyper-V，无需自建 VMM |
| 需要跑 Windows/任意 OS 镜像 | QEMU | 只有全设备模拟配得上「任意」二字 |
| 自研 VMM 内核/定制设备 | rust-vmm 组件（如 8.4 节 Lab 的骨架） | 控制面只有七步 ioctl 调用，真正的工程量在设备状态机的正确性 |

**什么时候不用硬件虚拟化沙箱**：信任边界在单进程内（用第 11–13 章的 SFI/Isolate/Wasm）；或工作负载需要完整 GPU 图形栈而你不愿承担直通复杂度（用第 5/9 章的 libkrun/vfio 路线再评估）。**什么时候不用全功能 QEMU**：只要 Guest 镜像是你可控的 Linux 内核，全设备模拟的两本账就是白付的成本——这正是 MicroVM 存在的全部理由。

## 本章小结

- x86 的 ring 压缩矛盾由 VT-x/AMD-V 的根/非根模式终结：VMCS/VMCB 是硬件级状态包，Guest 指令默认零开销执行，代价集中在 VM-Exit——性能工程的主旋律是消灭退出而非加速退出。
- 内存虚拟化的关键跃迁是影子页表 → EPT/NPT 二维页表：`mmu_lock` 串行点消失，换来 24 次访存最坏情况与 TLB 标签体系（VPID/ASID/VMID、INVEPT、VMFUNC）的精细管理。
- KVM 把 VM 压成一个 fd、把 vCPU 压成一个内核线程、把全部控制面压成七步 `ioctl(2)` 调用；设备留给用户态，快通道交给 ioeventfd/irqfd。
- VirtIO 用「描述符表＋可用环＋已用环」的 virtqueue 协议替代寄存器级硬件谎言；传输层（mmio/pci）与数据面位置（VMM 进程/vhost 内核/vhost-user 进程）是三个独立的工程决策。
- QEMU 的百万行级兼容性机器在沙箱场景里是双重负债（启动时间、Guest 可达解析器），rust-vmm 把它拆成可复用积木，三巨头各取一瓢——VENOM 证明每一行无人使用的设备代码都是延迟兑现的 CVE。
- 8.4 节的百行代码验证了本章论点：一台「虚拟机」的必需品只有内存槽、一个 vCPU 和一台处理退出的状态机。
- **下一章预告**：第 9 章将把本章原理工程化为产品——Firecracker 如何用「裁剪固件直启内核 + jailer 自锁」兑现 <125 ms 与 <5 MiB，Cloud Hypervisor 与 Kata 如何在删减与生态之间取位，以及快照/恢复如何让本章手搭的那台虚拟机的后代实现毫秒级「复活」。

## 延伸阅读

- Intel SDM Vol.3C Ch.27–33 与 Appendix B：VMX 进入/退出规则、VMCS 字段全表与 CR 固定位约束——写 VMM 前必读的规范正文。
- AMD64 APM Vol.2 Ch.15「SVM」：VMCB、MSRPM/IOPM 与 ASID 的权威定义，与 Intel 模型对照阅读可加深「抽象层」理解。
- Popek & Goldberg, *Formal Requirements for Virtualizable Third Generation Architectures*, CACM 1974：虚拟化可行性的理论起点，x86「不可虚拟化」结论的出处。
- Sugerman, Venkitachalam, Lim, *Virtualizing I/O Devices on VMware Workstation's Hosted Virtual Machine Monitor*, USENIX ATC 2001：硬件扩展之前工业界最硬的软件答案（VMware hosted VMM 的一手论文，CPU 侧用二进制动态翻译、I/O 侧用两阶段映射），理解硬件「给了什么」的最佳对照组。
- Robin & Irvine, *Analysis of the Intel Pentium's Segmentation and Paging Mechanisms and of the Implementation of Virtual Machines on the Pentium*, USENIX 2000：影子页表时代的系统性分析。
- Linux 内核文档 `Documentation/virt/kvm/api.rst`：KVM ioctl 的唯一权威定义，8.2.1 节每个调用在此都有逐字段规格。
- oss-security 邮件列表 Jason Geffner 的 VENOM 完整披露（2015-05-13）与 Petr Matoušek《VENOM – don't get bitten》：设备模拟攻击面最好的第一手教材，代码级根因分析范本。
- rust-vmm 文档站与 `kvm-ioctls`/`vm-memory`/`virtio-queue` 仓库：8.4 节 Lab 的依赖源码；`kvm-ioctls` 文档示例与本章 Lab 同构，值得逐行对照。
- Virtualization Compendium（Victor Bona, virtualization-compendium）：面向 VMM 作者的 KVM API/x86 启动状态速查，8.4 节常见 FAIL_ENTRY 排错的实用参考。

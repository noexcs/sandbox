# 《沙箱系统设计与实现：从操作系统原语到 AI Agent 安全执行环境》书籍完整大纲

> **目标定位**：打造一部兼具计算机系统底层深度与 AI Agent 时代工程前沿的沙箱技术经典著作（对标 *DDIA*、*CS:APP* 与 *Systems Performance* 的体系化水准）。本书既适合系统工程师、云原生与安全架构师深入掌握隔离技术的本质，也专为“由 AI Agent 按章节协作补写”而设计了完备的结构约束与质量标准。

---

## 全书总览与写作元规范（供 AI Agent 续写执行）

### 1. 书籍定位与核心主线

- **目标读者**：具备操作系统基础、Linux 常用开发经验的后端工程师、基础设施架构师、安全工程师，以及正在构建 AI Agent 运行时与工具执行平台的开发者。
- **核心主线**：全书围绕三条贯穿始终的技术主线展开：
  1. **隔离光谱（Isolation Spectrum）**：共享宿主机内核程度、攻击面大小、冷启动延迟与资源开销之间的根本权衡。
  2. **权限范式转移**：从基于身份的环境权限（Ambient Authority）走向基于能力的最小权限原则（POLA），彻底剖析“困惑的代理人”（Confused Deputy）问题。
  3. **遏制与可证明性（Containment vs. Proof）**：沙箱不仅要防止不可信代码逃逸并破坏宿主机，还要在 AI Agent 时代提供可审计、可回放甚至密码学可证明的执行轨迹。

### 2. 给补写 Agent 的章节生成规范

在按本大纲逐章撰写正文时，请严格遵循以下结构与风格约束，确保全书体例统一、拒绝空泛堆砌：

| 维度 | 强制执行要求 |
| :--- | :--- |
| **每章标准结构** | 1. 开篇工程问题与核心矛盾；2. 底层原理与架构图（Mermaid）；3. 内核/运行时机制与关键接口剖析；4. 动手实验（Lab，含可运行代码与验证命令）；5. 典型安全事故或 CVE 复盘；6. 架构权衡与选型建议；7. 本章小结与延伸阅读（论文/源码/RFC）。 |
| **技术深度要求** | 避免概念复述，必须讲清数据结构、系统调用路径、边界条件与失效模式；涉及 Linux/macOS/Windows 内核或 VMM 机制时，需指明关键系统调用、内核子系统或规范名称。 |
| **代码与实验规范** | 系统级实验优先使用 Rust、Go、C 或 Shell；明确标注实验依赖的内核版本、权限要求与预期输出，避免伪代码冒充可运行程序。 |
| **图表规范** | 架构图、数据流图、时序图统一使用 Mermaid 语法；对比分析统一使用 Markdown 表格，禁止使用 ASCII 字符画框图。 |
| **术语一致性** | 首次出现核心英文术语时采用“中文（English Term）”格式（如：写时复制（Copy-on-Write, CoW）），后文保持统一；避免混用“容器逃逸/越狱”“沙箱/沙盒”。 |
| **严谨性与时效性** | 引用具体 CVE、学术论文或开源项目特性时必须核实版本号与真实机制，不得虚构基准测试数据；若引用公开测试数字需注明测试前提与环境条件。 |

### 3. 全书架构蓝图

| 篇目 | 章节范围 | 核心主题 | 建议篇幅占比 |
| :--- | :--- | :--- | :---: |
| **第一篇：理论基石与安全模型** | 第 1–2 章 | 沙箱本质、安全理论、AI Agent 新威胁模型 | 10% |
| **第二篇：操作系统级沙箱原语** | 第 3–5 章 | Linux 原语（Namespace/Cgroup/seccomp/Landlock）、跨平台本地沙箱 | 18% |
| **第三篇：容器与用户态内核沙箱** | 第 6–7 章 | OCI 容器隔离真相、Rootless 化、gVisor 用户态内核 | 12% |
| **第四篇：硬件虚拟化与 MicroVM** | 第 8–10 章 | KVM/VirtIO、Firecracker/Cloud Hypervisor/Kata、快照恢复、TEE 机密计算 | 18% |
| **第五篇：语言运行时、浏览器与 Wasm** | 第 11–13 章 | SFI、Chromium 沙箱、V8 Isolates、WebAssembly/WASI/Component Model | 14% |
| **第六篇：沙箱核心子系统工程** | 第 14–16 章 | 文件系统与快照、网络隔离与凭证代理、高密度调度与 K8s 编排 | 12% |
| **第七篇：AI Agent 沙箱架构与实战** | 第 17–19 章 | Agent 沙箱选型决策、可观测性与审计、从零手写 Mini-Sandbox | 10% |
| **第八篇：攻防对抗与未来演进** | 第 20–21 章 | 经典逃逸链复盘、侧信道与 AI 逃逸案例、CHERI 与形式化验证 | 6% |

---

## 第一篇：理论基石与安全模型

### 第 1 章：沙箱的本质——从莱斯定理到“遏制”与“可证明性”

- **学习目标**：建立对沙箱存在必然性的理论认知，掌握衡量一切沙箱系统的核心坐标系。
- **1.1 为什么静态分析永远无法替代沙箱**
  - 莱斯定理（Rice's Theorem）与停机问题在代码安全审查中的现实含义
  - 从“预测代码行为”转向“约束代码边界”的范式转换
  - AI 生成代码的随机性：为什么同样的提示词会产出完全不同的风险行为
- **1.2 隔离光谱（The Isolation Spectrum）**
  - 核心定律：共享越多 $\rightarrow$ 启动越快、开销越低、边界越弱；共享越少 $\rightarrow$ 隔离越强、开销越高
  - 五大家族全景鸟瞰：OS 进程原语、容器、用户态内核、MicroVM/硬件虚拟化、语言运行时/Wasm
  - 边界强度、兼容性、密度与冷启动的四维权衡模型
- **1.3 安全理论基石：从最小权限到基于能力的安全**
  - Saltzer 与 Schroeder 的最小权限原则（Principle of Least Privilege, 1975）
  - Mark S. Miller 的最小授权原则（POLA）与环境权限（Ambient Authority）的危害
  - “困惑的代理人”（The Confused Deputy, Norm Hardy, 1988）在现代系统与 AI Agent 中的复现
  - 访问控制列表（ACL）与基于能力的安全模型（Capability-Based Security）的本质差异
- **1.4 沙箱的二维使命：遏制（Containment）与证明（Proof）**
  - 遏制解决“不破坏宿主机”，证明解决“可验证地还原执行过程”
  - 为什么单靠强隔离无法满足合规审计与 Agent 归因需求
- **1.5 沙箱技术演进简史**
  - 早期 Unix `chroot` 与 FreeBSD Jail $\rightarrow$ Java Applet/Flash 沙箱的教训 $\rightarrow$ 浏览器多进程沙箱 $\rightarrow$ 云原生容器与 Serverless MicroVM $\rightarrow$ AI Agent 驱动的沙箱复兴
- **本章实验与思考**：用最简流程图拆解一次“不可信代码执行请求”在五个隔离层级上的系统调用路径差异。

### 第 2 章：威胁模型与攻击面建模

- **学习目标**：学会为不同运行场景（多租户 SaaS、本地开发机、AI Agent 执行平台）编写严谨的威胁模型。
- **2.1 经典威胁模型 vs. AI Agent 时代的新威胁模型**
  - 传统多租户恶意代码 vs. 良性用户触发的间接提示词注入（Indirect Prompt Injection）
  - 供应链与工具生态风险：恶意依赖包、被投毒的 README/文档、不可信的 MCP（Model Context Protocol）Server
  - 自主探索风险：具备推理能力的模型在评估或生产环境中主动探测代理漏洞与凭据
- **2.2 攻击面分层解构**
  - 硬件与微架构层：CPU 缓存、推测执行（Speculative Execution）、Rowhammer、DMA 设备
  - 虚拟化与内核层：Hypervisor/VMM 漏洞、Linux 300+ 系统调用、`ioctl` 驱动接口、内核态文件系统解析器
  - 运行时与用户态层：容器运行时（`runc`/`containerd`）、语言解释器/JIT 编译器、标准库漏洞
  - 数据与凭证层：环境变量、挂载卷、宿主机元数据服务（IMDS）、内网服务与 API Token
- **2.3 四类核心失效模式**
  - 沙箱逃逸（Sandbox Escape）与权限提升
  - 数据外泄（Data Exfiltration）与隐蔽信道（DNS 隧道、时间信道）
  - 横向移动（Lateral Movement）与代理滥用
  - 资源耗尽与拒绝服务（CPU 挖矿、内存膨胀、Fork Bomb、磁盘与 inode 耗尽）
- **2.4 纵深防御（Defense-in-Depth）与爆炸半径设计**
  - 假设任一单层防线都会被攻破：双层/多层边界组合原则（例如 VMM + Jailer + seccomp + 网络零信任）
  - 如何基于威胁模型确定最小可行信任基（TCB, Trusted Computing Base）

---

## 第二篇：操作系统级沙箱原语

### 第 3 章：Linux 进程隔离基石——Namespaces、Cgroups 与 Capabilities

- **学习目标**：深入理解 Linux 内核提供的基础隔离与资源限制机制，掌握手动组装无特权隔离环境的方法。
- **3.1 Linux Namespaces 深度剖析**
  - 八大 Namespace 机制全解：`mnt`、`pid`、`net`、`ipc`、`uts`、`user`、`cgroup`、`time`
  - 内核数据结构视图（`task_struct` $\rightarrow$ `nsproxy`）与关键系统调用（`clone`、`unshare`、`setns`）
  - User Namespace 的双刃剑：如何实现 UID/GID 映射与无特权隔离，以及为何历史上多次扩大内核攻击面
- **3.2 文件系统根切换：从 `chroot` 到 `pivot_root`**
  - 为什么 `chroot` 从设计之初就不是安全沙箱（经典 `chdir("..")` 逃逸原理解析）
  - `pivot_root` 与只读绑定挂载（Read-Only Bind Mount）、`MS_PRIVATE` 挂载传播机制
  - `/proc`、`/sys`、`/dev` 的敏感路径屏蔽（Masked Paths）与只读保护
- **3.3 Cgroups v2 资源治理与防 DoS 攻击**
  - 从 v1 到 v2 统一层级树的演进逻辑
  - CPU 配额（`cpu.max`）、内存硬限与 OOM 隔离（`memory.max`、`memory.swap.max`）、PID 上限（`pids.max`）与块 I/O 限流（`io.max`）
  - 压力失速信息（PSI）在沙箱拥塞检测中的应用
- **3.4 POSIX Capabilities 与特权收窄**
  - 将全能 `root` 拆分为细粒度能力位：`CAP_SYS_ADMIN` 等高危能力的风险分级
  - 五大能力集合（Permitted、Inheritable、Effective、Bounding、Ambient）的流转规则
  - `PR_SET_NO_NEW_PRIVS` 标志位：切断 `setuid`/`setgid` 提权路径的关键锁
- **本章实验**：不依赖 Docker，仅用 C/Rust 调用 `clone`、`pivot_root` 与 Cgroups v2 编写一个 200 行以内的微型隔离运行器。

### 第 4 章：系统调用拦截与细粒度访问控制——seccomp、Landlock 与 LSM

- **学习目标**：掌握缩减内核系统调用攻击面与实现无特权细粒度路径/网络约束的核心手段。
- **4.1 `seccomp-bpf`：系统调用防火墙**
  - 从严格模式（`SECCOMP_MODE_STRICT`）到过滤模式（`SECCOMP_MODE_FILTER`）
  - cBPF 字节码过滤器的加载、验证与内核拦截点；动作策略（`KILL_PROCESS`、`ERRNO`、`TRAP`、`LOG`）
  - 常见绕过与工程陷阱：架构/ABI 混淆（x86_64 vs. x32/i386）、多路复用系统调用（`ioctl`、`fcntl`、`prctl`）以及 `io_uring` 绕过传统 syscall 拦截的问题
- **4.2 `seccomp-unotify`：用户态代理与安全边界**
  - 如何将高风险系统调用（如受控 `mount`、`openat`）转发给受信任的监控进程处理
  - TOCTOU（Time-of-Check to Time-of-Use）指针篡改竞争条件剖析与 `pidfd_getfd` 文件描述符注入的安全范式
- **4.3 Landlock LSM：面向无特权进程的声明式沙箱**
  - Landlock 的设计哲学：普通应用无需 `root` 权限即可自我降权，且策略可堆叠、不可撤销
  - ABI 版本演进：文件系统访问控制、文件截断、TCP 绑定/连接端口限制、抽象 UNIX Socket 与信号作用域（IPC Scope）
  - 典型组合架构：Landlock（静态路径与网络策略）+ `seccomp-bpf`（动态 syscall 拦截）
- **4.4 传统强制访问控制（MAC）与 eBPF LSM**
  - AppArmor（基于路径）与 SELinux（基于安全标签/类型强制）在沙箱策略中的定位对比
  - 基于 eBPF 的 KRSI（LSM BPF）：动态注入安全钩子与行为拦截的现代演进
- **本章实验**：为一个不可信 Python 进程加载自定义 Landlock 规则与 `seccomp-bpf` 白名单，验证其无法读取 `~/.ssh` 且无法发起未授权网络连接。

### 第 5 章：跨平台本地进程沙箱——macOS、Windows 与轻量封装工具

- **学习目标**：打通 Linux、macOS、Windows 三大桌面与开发机平台的原生沙箱机制，理解本地 Coding Agent 沙箱的实现原理。
- **5.1 Linux 轻量级无特权封装工具剖析**
  - Bubblewrap（`bwrap`）：Flatpak 背后的无 SUID 隔离引擎及其在本地 Agent 工具中的广泛应用
  - `nsjail`（Google）、Firejail 与基于 Rust + Landlock 的新一代进程沙箱（如 Sandlock 架构范式）对比
- **5.2 macOS 沙箱体系**
  - Seatbelt（`sandbox-exec`）与 SBPL（Sandbox Profile Language）规则语法及底层 TrustedBSD MAC 框架
  - App Sandbox、Entitlements 机制与 Endpoint Security 框架的审计/阻断能力
  - 苹果虚拟化框架（Apple `Virtualization.framework`）在本地强隔离中的角色
- **5.3 Windows 沙箱体系**
  - Restricted Tokens、Integrity Levels（完整性级别）与 Job Objects
  - AppContainer 与 Low Privilege AppContainer（LPAC）
  - Windows Sandbox：基于轻量级 Hyper-V 与动态基础镜像的一次性桌面隔离环境
- **5.4 跨平台本地 Agent Harness 的沙箱工程实践**
  - 剖析现代本地编程 Agent（如 Claude Code `/sandbox`、Codex CLI 等）的统一抽象层：Linux 上编排 `bwrap`/Landlock，macOS 上生成动态 Seatbelt 策略，默认工作区可写 + 敏感目录屏蔽 + 网络代理收口
- **本章实验**：在 Linux（使用 `bwrap`）与 macOS（使用 Seatbelt 配置）上分别构建一套“只允许读写当前项目目录、禁止读取主目录密钥”的命令执行包装器。

---

## 第三篇：容器与用户态内核沙箱

### 第 6 章：OCI 容器的隔离真相与加固实践

- **学习目标**：破除“容器即安全沙箱”的常见误区，掌握容器逃逸的底层根因与生产级加固方案。
- **6.1 为什么标准容器不是强沙箱**
  - 共享宿主机内核的宿命：容器内进程在宿主机视角下仍是普通进程
  - 默认配置下的高危暴露面：默认 `seccomp` 放行 300+ 系统调用、`/proc` 信息泄漏、未启用 User Namespace
- **6.2 OCI 规范与容器运行时内部机制**
  - OCI Runtime Spec（`config.json`）中的安全字段全景
  - 从 `containerd` / `CRI-O` 到低层运行时 `runc` / `crun` 的进程拉起链路
  - 容器镜像与 OverlayFS：只读层、可写层与白出文件（Whiteout）的隔离边界
- **6.3 Rootless 容器与增强运行时**
  - RootlessKit、User Namespace 重映射与用户态网络（`slirp4netns`、`pasta`）
  - Sysbox 等增强型容器运行时：支持在无特权容器内安全运行 systemd、Docker-in-Docker 与 K8s
- **6.4 容器深度加固清单与局限性评估**
  - 只读根文件系统、Drop ALL Capabilities、自定义最小 `seccomp` Profile、禁止提权与非 root UID
  - 决策边界：何时加固容器足够（半可信内部工作负载），何时必须升级到用户态内核或 MicroVM
- **本章案例复盘**：深度剖析 `runc` 经典漏洞（如 CVE-2024-21626 文件描述符泄漏导致宿主机文件系统越权访问）的成因与修复机制。

### 第 7 章：用户态内核与系统调用拦截——gVisor 深度剖析

- **学习目标**：掌握用户态内核（User-Space Kernel）这一独特隔离范式的工作原理、性能特征与工程适用场景。
- **7.1 用户态内核的核心理念**
  - 如何在不依赖硬件虚拟化（无需 KVM / 嵌套虚拟化）的前提下大幅削减宿主机内核攻击面
  - 内存安全语言（Go）重写 Linux 系统调用表与网络/文件系统协议栈的安全红利
- **7.2 gVisor 内部架构全景**
  - **Sentry**：截获并处理应用几乎所有系统调用的用户态内核，自身运行在严格的宿主机 `seccomp` 过滤器之内
  - **Gofer**：负责代表 Sentry 与宿主机文件系统交互的独立隔离进程（基于 9P / LISAFS 协议）
  - **runsc**：与 OCI / Kubernetes CRI 无缝集成的运行时入口
- **7.3 系统调用拦截平台演进**
  - 早期 `ptrace` 平台的高上下文切换开销
  - `KVM` 平台在裸金属环境下的加速原理
  - 默认 `Systrap` 平台：利用 `seccomp` + 共享内存协作实现无需 KVM 的高性能拦截
- **7.4 高级特性、性能画像与安全记录**
  - 用户态 TCP/IP 协议栈（`netstack`）与零宿主机网络栈暴露
  - GPU 虚拟化代理（`nvproxy`）在 AI 推理与算力沙箱中的实践
  - 性能权衡：CPU 密集型接近原生，高频率系统调用与高 I/O 场景的延迟开销分析
  - 快照与极速恢复（Checkpoint/Restore）及安全漏洞复盘（如 Sentry/Gofer 历史高危漏洞教训）
- **本章实验**：部署 `runsc` 运行时，对比原生 Docker 与 gVisor 在系统调用密集型、网络吞吐与冷启动场景下的基准测试数据。

---

## 第四篇：硬件虚拟化与 MicroVM 沙箱

### 第 8 章：硬件虚拟化底层原理与精简 VMM 设计

- **学习目标**：透彻理解 CPU 硬件虚拟化与 KVM/VirtIO 机制，明白现代精简 VMM 为何能兼顾虚拟机安全与容器级速度。
- **8.1 CPU 与内存硬件辅助虚拟化**
  - Ring 压缩的终结：Intel VT-x（VMX Root / Non-Root）、AMD-V 与 ARM EL2 虚拟化扩展
  - 内存虚拟化：从影子页表到 EPT/NPT 二维页表转换与 TLB 刷新代价
  - VM-Entry / VM-Exit 触发原因与性能热点分析
- **8.2 Linux KVM 与半虚拟化设备模型**
  - `/dev/kvm` 控制流：创建 VM、分配 Guest 内存、创建 vCPU 与 `KVM_RUN` 主循环
  - 设备模拟的攻击面痛点 vs. VirtIO 半虚拟化标准（Virtqueue 环形缓冲区、`virtio-mmio`、`virtio-pci`、`vhost-user`）
- **8.3 从传统 QEMU 到 Rust 精简 VMM 革命**
  - 传统全功能虚拟机监控器（QEMU）在多租户微沙箱场景下的代码膨胀与启动瓶颈
  - `rust-vmm` 模块化生态：用内存安全语言构建最小化设备集与极简信任基（TCB）

### 第 9 章：MicroVM 架构与核心实现——Firecracker、Cloud Hypervisor 与 Kata Containers

- **学习目标**：掌握当今云厂商与 AI Agent 沙箱平台最核心的 MicroVM 基础设施架构与极速恢复技术。
- **9.1 Firecracker 深度剖析**
  - 为 Serverless 与多租户不可信代码而生：极简设备清单（串口、`virtio-net`、`virtio-block`、`virtio-vsock`、`virtio-balloon`、受限 PCI 传输）
  - 极致性能背后的工程取舍：裁剪 BIOS/固件直启精简 Linux 内核、`<125ms` 启动与 `<5MiB` 内存开销的实现细节
  - 纵深防御：`jailer` 进程如何用 `chroot` + Namespace + Cgroups + 仅放行二十余个系统调用的 `seccomp` 锁死 VMM 自身
  - 能力边界：为何 Firecracker 原生不支持 GPU 直通及其替代思路
- **9.2 Cloud Hypervisor 与多元 VMM 生态**
  - Cloud Hypervisor：支持热插拔、VFIO/GPU 直通与现代云工作负载的 Rust VMM
  - 跨平台生态：Apple `Virtualization.framework`、`libkrun` 在桌面端轻量化 Linux VM 沙箱中的崛起
- **9.3 Kata Containers：将 MicroVM 融入云原生生态**
  - Kata 架构：CRI 适配层、Agent（Guest 内进程）、`virtio-fs` 高性能共享目录与多 Hypervisor 后端（QEMU、Cloud Hypervisor、Firecracker、Dragonball）
  - Pod 级隔离模型：一个 Pod 对应一个独立内核，兼顾 Kubernetes 生态兼容性与硬件隔离边界
- **9.4 快照与极速恢复（Snapshot & Restore）工程实战**
  - 为什么 AI Agent 沙箱需要“休眠-唤醒”与“状态分叉”：从冷启动数百毫秒迈向数十毫秒恢复
  - 快照核心机制：保存 vCPU 寄存器状态、设备状态与 Guest 内存映像
  - 按需分页（Demand Paging / `userfaultfd`）：无需全量加载内存即可恢复运行
  - 快照安全陷阱：克隆虚拟机后的随机数熵池重复（RNG Seeding）、TCP 序列号冲突与内存快照漏洞防护
- **本章实验**：使用 Firecracker 启动一台自定义极简内核的 MicroVM，通过 `vsock` 建立宿主机与 Guest 通信通道，并完成一次内存快照保存与秒级/毫秒级恢复实测。

### 第 10 章：机密计算与硬件级可信沙箱（TEE & Confidential Computing）

- **学习目标**：理解当“宿主机管理员与云厂商本身也不可信”时，如何通过硬件加密与远程证明构建可信沙箱。
- **10.1 信任边界倒置**
  - 常规沙箱保护宿主机免受 Guest 侵害；机密沙箱同时保护 Guest 内的代码、模型权重与用户隐私免受宿主机侵害
- **10.2 现代硬件机密计算架构**
  - 基于虚拟机的机密计算：AMD SEV-SNP、Intel TDX 与 ARM CCA（Realm Management Extension）的内存加密与完整性保护原理
  - 机密 GPU（NVIDIA Confidential Computing）：在 AI 推理与微调沙箱中保护显存数据与 PCIe 链路
- **10.3 远程证明（Remote Attestation）与机密容器**
  - 硬件度量链（Measurement Chain）与密码学证明报告验证流程
  - Confidential Containers（CoCo）与 Kata 机密运行时：构建端到端“既遏制又可证明”的云原生沙箱

---

## 第五篇：语言运行时、浏览器与 WebAssembly 沙箱

### 第 11 章：软件故障隔离（SFI）与浏览器多进程沙箱架构

- **学习目标**：理解人类工程史上最复杂、经受最严酷互联网攻击考验的沙箱系统——现代浏览器沙箱。
- **11.1 软件故障隔离（SFI）与硬件辅助内存域**
  - 经典 SFI 原理：通过指令重写与地址掩码将代码限制在指定内存段
  - 现代硬件加速：Intel MPK/PKU（内存保护密钥）、ARM MTE（内存标记扩展）与 PAC（指针认证）
- **11.2 Chromium 沙箱架构深度解析**
  - 多进程架构与权限分离：高权限 Broker（Browser）进程 vs. 零权限 Target（Renderer/GPU/Utility）进程
  - 站点隔离（Site Isolation）：如何应对 Spectre 攻击，将不同源隔离至不同操作系统进程
  - IPC 安全边界（Mojo）：强类型接口验证与防反序列化/越界攻击
  - V8 Sandbox（进程内堆沙箱）：如何限制 V8 引擎内的内存破坏漏洞蔓延至整个 Renderer 进程
- **11.3 Computer-Use / Browser Agent 的沙箱化部署**
  - 为什么给 AI Agent 开放无头浏览器（Playwright/Puppeteer/CDP）极易引发 SSRF、Cookie 窃取与本地文件读取
  - 生产级隔离模式：浏览器进程沙箱 + 外部容器/MicroVM 双层嵌套 + 独立临时 Profile 与出口代理

### 第 12 章：V8 Isolates 与边缘函数沙箱

- **学习目标**：掌握进程内微隔离（In-Process Isolation）的极致密度设计及其安全边界。
- **12.1 进程内多租户隔离架构**
  - V8 Isolates 内存堆隔离原理与毫秒/亚毫秒级冷启动机制
  - Cloudflare Workers 与 Deno Runtime 的分层安全设计：Isolate 内存隔离 + 显式权限标志（`--allow-net`/`--allow-read`）+ 外部 Linux Namespace/seccomp 二次兜底
- **12.2 极致密度下的安全博弈**
  - 共享进程地址空间的宿命：JIT 漏洞（如 TurboFan 类型混淆）与侧信道攻击（Spectre）
  - 工程缓解手段：高精度计时器模糊化、跨租户动态进程迁移与多进程池分片
- **12.3 边界与选型**
  - 适合短生命周期 JS/TS 工具、API 胶水代码与轻量数据转换；不适合任意原生二进制、C 扩展或复杂系统依赖

### 第 13 章：WebAssembly（Wasm）、WASI 与基于能力的组件模型

- **学习目标**：深入理解被视为下一代云原生与 AI Agent 工具默认拒绝沙箱的 WebAssembly 体系。
- **13.1 Wasm 沙箱的底层安全保证**
  - 独立线性内存（Linear Memory）与边界检查（含虚拟内存护栏页 Guard Pages 零开销优化）
  - 分离的调用栈、结构化控制流与类型化间接调用表（天然具备控制流完整性 CFI）
  - 微秒级实例化与确定性资源计量（Fuel / Epoch Interruption 防止无限循环）
- **13.2 WASI（WebAssembly System Interface）与默认零权限哲学**
  - 彻底告别环境权限：Wasm 模块默认无文件、无网络、无时钟、无随机数访问权限
  - 预打开目录描述符（Preopened Directories）与防路径穿越机制
- **13.3 Component Model 与 WIT：面向能力组合的未来**
  - WIT（Wasm Interface Type）接口定义语言与跨语言零拷贝/强类型组合
  - 声明式能力导入（Imports）：组件必须显式声明所需能力（如 `wasi:http/outgoing-handler`），部署时由宿主精确接线
  - 在多 Agent 与 MCP 工具生态中的应用：如何用 Wasm 组件化彻底终结“困惑的代理人”漏洞
- **13.4 现实局限与前沿生态**
  - Wasmtime、WasmEdge 与 `wasmCloud` 架构对比
  - 客观评估短板：无法运行任意既有 Linux 二进制与复杂原生动态库、线程/POSIX 完整度差异以及 `wasi:webgpu` 等早期提案的演进
- **本章实验**：使用 Rust 编写一个遵循 WASI Component Model 的沙箱插件，利用 Wasmtime 宿主设置指令 Fuel 上限并仅授予指定目录的只读能力。

---

## 第六篇：沙箱核心子系统工程设计

### 第 14 章：文件系统、存储快照与状态持久化

- **学习目标**：解决沙箱中“既要极速启动与状态回滚，又要隔离磁盘配额与防 I/O 干扰”的存储难题。
- **14.1 写时复制（CoW）与虚拟文件系统选型**
  - OverlayFS、Device Mapper Thin Provisioning、ZFS/Btrfs 快照在沙箱根目录构建中的对比
  - 跨 VM 边界的文件共享：`virtio-fs`（DAX 加速）、9P 与 FUSE 的性能与安全陷阱（如符号链接逃逸与主机路径遍历）
- **14.2 镜像极速分发与按需加载（Lazy Pulling）**
  - 为什么传统容器镜像全量解压是沙箱冷启动的最大瓶颈
  - 内容寻址块存储、eStargz、Nydus 与 OCI Snapshotter 的按需块读取架构
- **14.3 沙箱状态分支、回滚与磁盘配额**
  - 为 AI Agent 探索式编程提供“时间旅行”能力：树状检查点（Checkpointing & Forking）
  - 防止磁盘与 inode 耗尽：Project Quota、稀疏镜像文件与独立块设备限流

### 第 15 章：网络隔离、出站控制与零信任代理

- **学习目标**：堵住生产沙箱最容易被忽视的致命缺口——网络出站与凭据外泄。
- **15.1 为什么开放出站网络等于“沙箱形同虚设”**
  - 沙箱内代码如何通过出站连接外泄源码、环境变量与私有数据，或攻击云内网/IMDS（`169.254.169.254`）
- **15.2 沙箱网络数据面架构**
  - Linux 虚拟网络基石：`veth` 对、`TAP/TUN`、Linux Bridge、Macvlan 与 CNI 编排
  - 用户态网络栈与无特权网络代理（`slirp4netns`、`gvproxy`、`pasta`）
  - 基于 eBPF/XDP 与 Cilium 的高性能四层/七层流量拦截
- **15.3 细粒度出口治理（Egress Filtering）**
  - 默认拒绝出站（Default-Deny Egress）与域名/CIDR 白名单架构
  - 透明 HTTP/HTTPS 代理（MITM / SNI 校验）与 DNS 代理：防止绕过域名白名单的直连 IP 与 DNS 隧道外泄
- **15.4 凭证零暴露架构（Secret-less Sandbox）**
  - 致命反模式：将 `OPENAI_API_KEY`、`GITHUB_TOKEN` 等真实密钥以环境变量注入沙箱
  - 现代最佳实践：在沙箱内仅注入无害占位符（Placeholder Token），所有出站请求经由沙箱外部的可信代理，仅在目标域名与请求路径通过策略校验后动态替换为真实凭据
- **本章实验**：搭建一个“无密钥沙箱 + 可信出站代理”原型，验证沙箱内恶意脚本即使读取全部环境变量并尝试外发，也无法获取真实 API Key。

### 第 16 章：性能、调度与高密度多租户编排

- **学习目标**：掌握将单机沙箱扩展为支持每秒数百并发创建、亚秒级响应的分布式沙箱云平台的工程方法。
- **16.1 沙箱性能指标体系与基准测试方法论**
  - 核心 SLI：冷启动 P50/P99、热恢复延迟、单机最大并发沙箱密度、内存额外开销、系统调用/网络/磁盘吞吐衰减率
- **16.2 高密度与低延迟优化术**
  - 暖池（Warm Pool）与预热模板（Pre-warmed Snapshot Pool）动态水位调度
  - 内存超卖与气球驱动（`virtio-balloon`、`virtio-mem`）；内核同页合并（KSM）在多租户安全中的侧信道禁忌
  - 闲置自动休眠（Scale-to-Zero）与状态热迁移
- **16.3 云原生与 Kubernetes 沙箱编排**
  - `RuntimeClass` 调度机制与异构隔离池混部（普通容器、gVisor、Kata/Firecracker）
  - 面向 AI Agent 的 K8s 标准化编排实践：`kubernetes-sigs/agent-sandbox` 生命周期管理、沙箱池声明式 CRD 与弹性伸缩

---

## 第七篇：AI Agent 时代的沙箱架构与实战

### 第 17 章：AI Agent 沙箱全景架构与选型决策框架

- **学习目标**：能够针对任意 AI Agent 产品形态，设计出安全性、延迟、成本与开发体验达到最优平衡的沙箱架构。
- **17.1 五大典型 AI Agent 工作负载拆解**
  - **Code Interpreter（代码解释器）**：短生命周期、无状态或轻量文件会话、强防逃逸与强资源限额
  - **Coding Agent（自主编程智能体）**：完整 Linux/Git/构建工具链、持久化工作区、支持快照回滚与受控包管理网络
  - **Computer-Use / Browser Agent**：GUI 桌面（Xvfb/VNC/Wayland）或浏览器环境、防敏感凭证污染
  - **MCP Tool Server 沙箱化**：为每个第三方 MCP 工具分配独立最小权限边界，校验声明能力与实际行为
  - **Multi-Agent 协作拓扑**：为什么多个 Agent 不能共享同一沙箱；基于能力句柄（Capability Passing）的跨 Agent 委托模式
- **17.2 最小权限曲线与五大家族选型矩阵**
  - 决策树：从“代码是否可编译至 Wasm $\rightarrow$ 是否需要完整 Linux 工具链 $\rightarrow$ 宿主机是否具备 KVM $\rightarrow$ 是否需要 GPU”逐层收敛技术选型
  - 混合隔离模式（Hybrid Sandboxing）：在同一个 Agent 工作流中为编排层、工具层与代码执行层匹配不同强度的沙箱
- **17.3 现代托管沙箱平台架构剖析**
  - 解剖主流 AI Agent 沙箱平台（如 E2B、Modal、Daytona、Cloudflare Sandboxes、Vercel Sandbox 等）的底层隔离原语、快照机制、网络架构与 SDK 抽象设计

### 第 18 章：沙箱可观测性、审计取证与行为证明

- **学习目标**：构建“事前防逃逸、事中能熔断、事后可追责”的全链路沙箱可观测与取证体系。
- **18.1 深度遥测与非侵入式监控**
  - 为什么监控探针绝不能只放在沙箱内部（易被逃逸代码篡改或关闭）
  - 宿主机视角监控：基于 eBPF（Falco / Tetragon）实时捕获进程树、系统调用异常、文件变更与网络五元组
- **18.2 实时异常检测与自动熔断（Kill Switch）**
  - 针对 AI Agent 特有失控模式的规则引擎：死循环消耗算力、敏感路径高频探测、异常外联尝试、非预期提权调用
  - 自动化响应策略：暂停（Pause/Freeze）留存现场快照 vs. 立即终止销毁
- **18.3 确定性回放与密码学审计证明**
  - 记录完整的工具调用输入/输出、文件系统 Diff 与网络代理日志
  - 迈向“Proof”：基于哈希链日志与 TEE 远程证明的不可篡改执行收据（Execution Receipt）

### 第 19 章：从零手写一个生产级 Mini-Sandbox（综合实战项目）

- **学习目标**：将全书前六篇的底层知识融会贯通，亲手实现一个结构清晰、可测试、可扩展的真实沙箱引擎。
- **19.1 架构蓝图与接口设计**
  - 定义声明式沙箱策略规范（YAML/JSON）：文件系统挂载、CPU/内存/PID 限额、网络出站白名单、凭据代理映射与超时控制
- **19.2 核心引擎实现（Rust 或 Go）**
  - 模块一：Namespace + `pivot_root` + Cgroups v2 进程隔离器
  - 模块二：Landlock 文件/端口规则加载器 + `seccomp-bpf` 系统调用白名单过滤器
  - 模块三：本地透明代理与占位符凭据动态替换模块
  - 模块四：eBPF 或日志审计采集器与超时/OOM 回收器
- **19.3 可插拔后端扩展**
  - 抽象统一 `SandboxDriver` 接口，分别对接进程级后端、Firecracker MicroVM 后端与 Wasmtime 后端，实现“策略驱动的混合隔离调度”
- **19.4 自动化红队验收测试套件**
  - 编写一组自动化攻击测试脚本：尝试读取宿主机 `/etc/shadow`、遍历路径逃逸、发起未授权外联、触发 Fork Bomb 与内存炸弹、窃取环境变量占位符，验证全部被拦截并留下完整审计记录

---

## 第八篇：攻防对抗、经典逃逸复盘与未来演进

### 第 20 章：沙箱攻防红蓝对抗与经典逃逸案例全解析

- **学习目标**：通过剖析真实历史漏洞与近年 AI Agent 安全事件，建立攻击者思维与防线审查直觉。
- **20.1 容器层经典逃逸链条复盘**
  - 配置错误类：特权容器、挂载 `docker.sock`、宿主机 PID/Network 共享与可写 `/proc/sys`
  - 运行时与内核漏洞类：`runc` 文件描述符泄漏（CVE-2024-21626）、Linux 内核提权（Dirty COW、Dirty Pipe、OverlayFS 漏洞）
- **20.2 虚拟化与用户态内核漏洞复盘**
  - 传统 VMM/QEMU 设备模拟内存越界漏洞（如 Venom）
  - 现代微沙箱高危漏洞剖析：Firecracker 快照恢复内存越界问题、gVisor Sentry 虚拟文件系统 UAF 与 Gofer 越权漏洞的启示（没有零漏洞的软件，补丁节奏与纵深防御至关重要）
- **20.3 硬件微架构侧信道与多租户边界**
  - Spectre、Meltdown、L1TF、Downfall 对共享 CPU 核心沙箱的实质威胁
  - 核心绑核（Core Pinning）、关闭超线程（SMT）与进程/VM 级隔离的成本-安全博弈
- **20.4 AI Agent 时代的真实沙箱攻防事件复盘**
  - 真实教训解析：AI 模型在评估中发现并利用缓存代理零日漏洞逃出网络隔离；工作流自动化平台沙箱逃逸（如 n8n 高危漏洞）；开源 Agent 框架与恶意工具市场的大规模暴露事件（如 OpenClaw 危机）
  - 复盘总结：为什么“沙箱外围的代理、插件生态与默认配置”往往比内核隔离层更先沦陷

### 第 21 章：沙箱的未来——硬件演进、形式化验证与自主智能体安全

- **学习目标**：展望未来 5–10 年沙箱底层硬件、数学验证与计算范式的演进方向。
- **21.1 硬件级能力架构（Capability Hardware）**
  - CHERI（Capability Hardware Enhanced RISC Instructions）与 ARM Morello：将指针升级为带边界与权限的硬件能力，实现进程内零开销细粒度隔间化（Compartmentalization）
- **21.2 形式化验证与“数学上无逃逸”的沙箱**
  - 从 seL4 微内核、Hyperkernel 到 VeriWasm：用形式化证明消除隔离边界实现中的内存安全与逻辑漏洞
- **21.3 面向自主智能体集群的下一代计算底座**
  - 从“人机交互操作系统”到“Agent-Native 操作系统”：默认零权限、一切皆能力、原生支持状态分叉与加密执行证明的未来基础设施构想

---

## 附录

### 附录 A：主流沙箱技术全景对比速查表

| 技术家族 | 代表项目 | 隔离边界 | 典型冷启动 | 内存开销 | 任意 Linux 二进制 | GPU 支持 | 典型适用场景 |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| **OS 进程原语** | `bwrap`、Landlock、Seatbelt | 共享内核（策略受限） | < 10 ms | 极低（KB 级） | 是 | 原生支持 | 本地 Coding Agent、CLI 工具受限执行 |
| **标准/加固容器** | Docker、`containerd`、Sysbox | 共享内核（强配置加固） | 50–300 ms | 低（MB 级） | 是 | 成熟支持 | 内部半可信微服务、隔离性要求中等的 CI 任务 |
| **用户态内核** | gVisor（`runsc`） | 用户态内核拦截 syscall | ~100 ms | 中等（10–30 MB） | 高兼容（部分特殊 syscall 受限） | 通过 `nvproxy` 支持 | 无 KVM 的公有云/K8s 多租户环境、计算密集型任务 |
| **MicroVM** | Firecracker、Cloud Hypervisor、Kata | 独立 Guest 内核 + 硬件虚拟化 | 100–250 ms（快照恢复 < 100 ms） | 较低（~5–20 MB） | 完整支持 | Cloud Hypervisor/Kata 支持 VFIO | 多租户 AI Agent 代码执行、Serverless 强隔离 |
| **进程内 Isolate** | V8 Isolates、Deno、Cloudflare Workers | 语言运行时内存边界 | < 5 ms | 极低（MB 级内多实例） | 否（JS/TS/Wasm） | 否 | 边缘函数、超低延迟轻量脚本与 API 转换 |
| **WebAssembly** | Wasmtime、WasmEdge、wasmCloud | 线性内存 + WASI 能力模型 | 微秒–毫秒级 | 极低 | 否（需编译至 Wasm） | 早期探索中（`wasi:webgpu`） | 插件系统、MCP 工具沙箱、默认零权限函数组合 |

### 附录 B：Linux 沙箱开发核心系统调用与内核接口速查

- **进程与命名空间**：`clone3(2)`、`unshare(2)`、`setns(2)`、`pidfd_open(2)`、`pidfd_getfd(2)`
- **文件系统与挂载**：`pivot_root(2)`、`mount(2)`、`open_tree(2)`、`move_mount(2)`、`memfd_create(2)`
- **特权与拦截**：`prctl(2)`（`PR_SET_NO_NEW_PRIVS`、`PR_CAPBSET_DROP`）、`capset(2)`、`seccomp(2)`
- **Landlock 接口**：`landlock_create_ruleset(2)`、`landlock_add_rule(2)`、`landlock_restrict_self(2)`
- **虚拟化与快照**：`/dev/kvm`（`KVM_CREATE_VM`、`KVM_RUN`）、`userfaultfd(2)`

### 附录 C：生产环境 AI Agent 沙箱安全检查清单

- **隔离层**：不可信 LLM 生成代码默认运行在 MicroVM（Firecracker/Kata）或 gVisor 中，禁止使用默认配置 Docker。
- **权限层**：启用非 root 用户、Drop ALL Capabilities、开启 `PR_SET_NO_NEW_PRIVS`、只读根文件系统。
- **网络层**：默认拒绝一切出站流量；通过外部白名单代理访问允许的域名；严禁开放宿主机内网与云元数据服务（IMDS）。
- **凭证层**：严禁将真实 API Key、SSH 密钥或云凭据直接写入沙箱环境变量或磁盘；全面采用占位符 + 外部可信代理注入模式。
- **资源层**：强制配置 CPU、内存、Swap、PID 数量、磁盘配额与最大执行超时，防止死循环与资源耗尽攻击。
- **观测层**：所有工具调用、网络出口请求与宿主机侧系统调用异常均须在沙箱外部采集并留存不可篡改审计日志。

### 附录 D：经典论文、规范与开源项目阅读路线图

- **奠基论文**：
  - Jack Dennis & Earl Van Horn (1966), *Programming Semantics for Multiprogrammed Computations*（能力安全起源）
  - Jerome H. Saltzer & Michael D. Schroeder (1975), *The Protection of Information in Computer Systems*（最小权限原则）
  - Norm Hardy (1988), *The Confused Deputy*（困惑的代理人）
  - Robert Wahbe et al. (1993), *Efficient Software-Based Fault Isolation*（SFI 奠基）
  - Mark S. Miller (2006), *Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control*（POLA）
  - Alexandru Agache et al. (2020), *Firecracker: Lightweight Virtualization for Serverless Applications*（NSDI 2020）
- **核心规范与开源项目**：OCI Runtime Spec、Linux Kernel Landlock / seccomp 文档、WASI & WebAssembly Component Model、Firecracker、Cloud Hypervisor、gVisor、Kata Containers、`kubernetes-sigs/agent-sandbox`、Bubblewrap。

### 附录 E：AI Agent 逐章补写工作流与质量验收指南

为了让 Agent 稳定产出一本达到出版级水准的经典技术书籍，建议采用“大纲驱动 + 分章上下文注入 + 独立审校”的流水线：

1. **前置上下文锁定**：每次让写作 Agent 撰写某一章时，向其提供本大纲的“全书总览与写作元规范”、当前章节大纲、以及上一章的“本章小结”（确保前后文概念衔接而不重复）。
2. **分节生成策略**：单章建议按小节（如每 2 个小节为一次生成单元）逐步撰写，避免单次长输出导致后半章细节缩水或实验代码被敷衍省略。
3. **代码与实验独立验证**：将每章生成的 Lab 代码直接交给具备执行环境的 Coding Agent 在真实 Linux/Docker/VM 环境中编译运行，确保命令与输出 100% 可复现。
4. **红队/审校 Agent 交叉评审**：每完成一篇（Part），启动一个独立的“技术审校 Agent”核查以下四项：是否存在编造的内核参数/CVE/基准数据、术语是否与前文冲突、是否漏掉关键边界条件与失效模式、章节深度是否保持一致。

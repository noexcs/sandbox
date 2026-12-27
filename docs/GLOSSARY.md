# 全书术语表（中英对照 · 唯一译名）

> 译名一经确定不得更改；章节作者发现缺失术语时按「中文（English, 缩写）」格式首次引入，并保持前后一致。

## 核心概念

| 英文 | 中文（定译） | 备注 |
| --- | --- | --- |
| Sandbox | 沙箱 | 不写「沙盒」 |
| Isolation Spectrum | 隔离光谱 | 全书主线一 |
| Ambient Authority | 环境权限 | 主线二反面 |
| Principle of Least Privilege (POLP) | 最小权限原则 | Saltzer & Schroeder 1975 |
| Principle of Least Authority (POLA) | 最小授权原则 | Mark S. Miller；与 POLP 区分使用 |
| Confused Deputy | 困惑的代理人 | Norm Hardy 1988 |
| Capability-Based Security | 基于能力的安全 / 能力安全 | 能力句柄 = capability handle |
| Containment | 遏制 | 主线三正面 1 |
| Proof (Provable Execution) | 可证明性 | 主线三正面 2 |
| Trusted Computing Base (TCB) | 可信计算基 / 信任基 | 首次用全称 |
| Threat Model | 威胁模型 | |
| Attack Surface | 攻击面 | |
| Blast Radius | 爆炸半径 | |
| Defense-in-Depth | 纵深防御 | |
| Zero Trust | 零信任 | |
| Sandbox Escape | 沙箱逃逸 | 不写「越狱」 |
| Jailbreak | 越狱 | 仅限 Prompt 注入语境 |
| Indirect Prompt Injection | 间接提示词注入 | |
| Data Exfiltration | 数据外泄 | |
| Covert Channel | 隐蔽信道 | |
| Lateral Movement | 横向移动 | |

## 操作系统原语

| 英文 | 中文 |
| --- | --- |
| Namespace | 命名空间 |
| Control Group (cgroup) | 控制组（保留英文 cgroup 亦可） |
| Linux Security Module (LSM) | Linux 安全模块 |
| Mandatory Access Control (MAC) | 强制访问控制 |
| Discretionary Access Control (DAC) | 自主访问控制 |
| Access Control List (ACL) | 访问控制列表 |
| Mount Namespace | 挂载命名空间 |
| User Namespace | 用户命名空间 |
| Pivot Root | 根切换（`pivot_root` 保留代码体） |
| Bind Mount | 绑定挂载 |
| Mount Propagation | 挂载传播 |
| Masked Paths | 屏蔽路径 |
| Pressure Stall Information (PSI) | 压力失速信息 |
| Capabilities | 能力位（POSIX Capabilities） |
| No New Privs | 禁止新增特权（`PR_SET_NO_NEW_PRIVS`） |
| Secomp Filter | seccomp 过滤器 |
| User-Notification | seccomp 用户态通知（unotify） |
| Time-of-Check to Time-of-Use (TOCTOU) | 检查时刻与使用时刻竞争 |
| Landlock | Landlock（保留英文，LSM 名） |
| Berkeley Packet Filter (cBPF) | 经典 BPF |
| Extended BPF (eBPF) | 扩展 BPF |
| Kernel Runtime Security Instrumentation (KRSI) | 内核运行时安全插桩（LSM BPF） |
| Seatbelt / SBPL | macOS Seatbelt 沙箱 / 沙箱配置语言 |
| Endpoint Security | macOS 端点安全框架 |
| Restricted Token | 受限令牌 |
| Integrity Level | 完整性级别 |
| Job Object | 作业对象（Windows） |
| AppContainer | AppContainer（保留英文） |
| Windows Sandbox | Windows 沙箱 |

## 容器 / 用户态内核

| 英文 | 中文 |
| --- | --- |
| Open Container Initiative (OCI) | 开放容器倡议 |
| Runtime Spec | 运行时规范 |
| Rootless | 无根 / Rootless |
| Whiteout file | 白出文件 |
| Overlay Filesystem (OverlayFS) | 联合文件系统（OverlayFS） |
| Copy-on-Write (CoW) | 写时复制 |
| User-Space Kernel | 用户态内核 |
| Sentry / Gofer / runsc | 保留英文（gVisor 组件名） |
| ptrace | ptrace（保留） |
| Systrap | Systrap（gVisor 拦截平台，保留） |
| netstack | 用户态网络栈（netstack） |
| nvproxy | GPU 透传代理（nvproxy） |

## 虚拟化 / MicroVM / TEE

| 英文 | 中文 |
| --- | --- |
| Virtual Machine Monitor (VMM) / Hypervisor | 虚拟机监视器 / 虚拟机管理器 |
| VM-Entry / VM-Exit | 虚拟机进入/退出（保留英文） |
| Extended Page Tables (EPT) | 扩展页表 |
| Nested Page Tables (NPT) | 嵌套页表 |
| Second Level Translation (S2) | ARM 二级地址翻译 |
| Kernel-based Virtual Machine (KVM) | KVM（保留） |
| Virtqueue / VirtIO | VirtIO（保留）， virtqueue = 虚拟队列 |
| vhost-user | vhost-user（保留） |
| MicroVM | 微型虚拟机（MicroVM） |
| Jailer | jailer（Firecracker 隔离辅助进程，保留） |
| vsock | 虚拟套接字（vsock） |
| Snapshot / Restore | 快照 / 恢复 |
| Demand Paging | 按需分页 |
| userfaultfd | 用户态缺页处理（userfaultfd） |
| Post-copy Migration | 后拷贝迁移 |
| Trusted Execution Environment (TEE) | 可信执行环境 |
| Confidential Computing | 机密计算 |
| Remote Attestation | 远程证明 |
| Measurement | 度量 |
| Secure Encrypted Virtualization - Secure Nested Paging (SEV-SNP) | AMD SEV-SNP |
| Trust Domain Extensions (TDX) | Intel TDX |
| Confidential Compute Architecture (CCA) / RME | ARM CCA / Realm Management Extension |
| Root of Trust | 信任根 |

## 语言运行时 / 浏览器 / Wasm

| 英文 | 中文 |
| --- | --- |
| Software Fault Isolation (SFI) | 软件故障隔离 |
| Memory Protection Keys (MPK/PKU) | 内存保护键 |
| Memory Tagging Extension (MTE) | 内存标记扩展 |
| Pointer Authentication Code (PAC) | 指针认证码 |
| Site Isolation | 站点隔离 |
| Broker / Target process | 代理（Broker）进程 / 目标（Target）进程 |
| V8 Sandbox | V8 堆沙箱（与进程沙箱区分） |
| Isolate | 隔离堆（V8 Isolate） |
| Just-In-Time (JIT) | 即时编译 |
| Control-Flow Integrity (CFI) | 控制流完整性 |
| Linear Memory | 线性内存 |
| Guard Page | 护栏页 |
| Fuel | 燃料计量（Wasm fuel） |
| Epoch Interruption | 纪元中断 |
| WebAssembly System Interface (WASI) | WASI（保留） |
| Preopened Directory | 预打开目录 |
| Component Model | 组件模型 |
| Wasm Interface Type (WIT) | WIT 接口定义 |
| Headless Browser | 无头浏览器 |
| Chrome DevTools Protocol (CDP) | Chrome 调试协议 |

## 存储 / 网络 / 平台

| 英文 | 中文 |
| --- | --- |
| Device Mapper Thin Provisioning | 设备映射精简配置 |
| Lazy Pulling | 按需拉取（懒加载镜像） |
| Nydus / eStargz | 保留 |
| virtio-fs / DAX | virtio-fs / 直接访问（DAX） |
| Filesystem in Userspace (FUSE) | 用户态文件系统（FUSE） |
| Project Quota | 项目配额 |
| Checkpoint & Restore (CRIU) | 检查点与恢复 |
| veth pair | 虚拟以太网对 |
| TAP/TUN | TAP/TUN（保留） |
| Container Network Interface (CNI) | 容器网络接口 |
| Egress / Ingress | 出站 / 入站 |
| Default-Deny | 默认拒绝 |
| Man-in-the-Middle (MITM) | 中间人 |
| Server Name Indication (SNI) | 服务器名称指示 |
| Instance Metadata Service (IMDS) | 实例元数据服务 |
| Placeholder Token | 占位符令牌 |
| Secret-less | 无密钥（零密钥） |
| Cold Start | 冷启动 |
| Warm Pool | 暖池 |
| Scale-to-Zero | 缩容至零（闲置休眠） |
| Kernel Same-page Merging (KSM) | 内核同页合并 |
| Single Root I/O Virtualization (SR-IOV) | 单根 I/O 虚拟化 |
| Direct Memory Access (DMA) | 直接内存访问 |
| RuntimeClass | RuntimeClass（K8s 保留） |
| Custom Resource Definition (CRD) | 自定义资源定义 |
| Model Context Protocol (MCP) | 模型上下文协议（MCP） |
| Kill Switch | 熔断开关 |
| Audit Trail | 审计轨迹 |
| Execution Receipt | 执行收据 |
| Hash Chain | 哈希链 |
| Replay (Deterministic Replay) | 确定性回放 |
| Core Pinning | 绑核 |
| Simultaneous Multithreading (SMT) | 同步多线程（超线程） |
| Formal Verification | 形式化验证 |
| Compartmentalization | 隔间化 |
| CHERI | CHERI（保留） |

## 缩写约定

- 首次出现：「中文（English, 缩写）」；此后用缩写或中文之一，不再重复展开。
- 代码体（`seccomp`、`runc`、`cgroup`、`vsock`）在正文出现时保持代码体，不加中文引号。

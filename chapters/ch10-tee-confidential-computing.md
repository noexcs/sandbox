# 第 10 章 机密计算与硬件级可信沙箱（TEE & Confidential Computing）

> **本章学习目标**
>
> - 说清「宿主机不可信」这一威胁模型反转之后，沙箱的保护对象、根信任位置与失效模式发生了哪些变化。
> - 掌握 AMD SEV-SNP、Intel TDX、Arm CCA 三套内存加密与完整性方案的机制差异，以及 NVIDIA 机密 GPU 如何与 CPU TEE 拼成一条信任链。
> - 能独立复算一次 SEV-SNP 启动度量（launch digest），并解释远程证明报告中「签名有效」「度量匹配」「TCB 达标」三件事为什么缺一不可。
> - 能用 Confidential Containers（CoCo）的组件语言描述一个端到端「既遏制又可证明」的云原生沙箱，并判断哪些场景不该上机密计算。

## 10.0 开篇：把模型权重交给「别人家的运维」

假设你在一家做代码补全模型的创业公司工作。产品要跑推理，自己买 GPU 排期要等四个月，于是签了某云的机密虚拟机实例：8 卡 H100，按小时计费，客户代码在里面执行，模型权重也在里面加载。上线前夜，安全负责人在评审会上问了一个此前所有沙箱章节都没有覆盖过的问题：

> 「云厂商的宿主机运维——他们手里有 root、有 IPMI/BMC、有 live migration 的能力、有我们那台物理机上所有内核的构建产物——他能不能在我们跑推理的时候，把显存里的权重 dump 出来？」

前九章的全部工具箱在这里全部失效。第 3–5 章的 Namespace、cgroup、seccomp 拦的是**Guest 内的进程越界**；第 6–7 章的容器与 gVisor 缩的是**共享内核的攻击面**；第 8–9 章的 KVM/MicroVM 用硬件虚拟化把 Guest 与宿主机内核隔开——但请注意第 8 章那句话的主语：KVM 是**宿主机内核的一部分**，`/dev/kvm` 上的 `KVM_SET_USER_MEMORY_REGION`、`process_vm_readv(2)`、`ptrace(2)`、以及宿主上任何一个 `CAP_SYS_ADMIN` 进程，都能读到那台虚拟机的**全部客户机内存明文**。虚拟化的隔离是「双向的墙，但钥匙只在一边」：VM-Exit 的语义要求 VMM 有权访问客户机物理内存（EPT/NPT 只是把 GPA 翻成 HVA，加密与拒绝访问从来不在虚拟化的原始设计目标里）。第 9 章讲快照时我们已经踩到过这个前提：正因为宿主能读客户机内存，把内存快照落盘就等于把密钥泄露给了宿主。

所以本章换的是**假设**，不是机制的堆叠。一旦允许「宿主机的 ring 0 也在攻击者手里」，沙箱必须回答三个新问题：

1. **谁来保管密钥？** 软件栈里已经没有可信的位置，密钥必须来自硬件（片上信任根，Root of Trust），并且对宿主机软件不可读。
2. **怎么让客户机启动过程可验证？** 既然宿主能改你的镜像、你的内核、你的命令行，那么它改了什么必须能被**密码学地**发现——这就是度量（Measurement）与远程证明（Remote Attestation）。
3. **证明之后拿什么？** 证明本身不产生隔离，它产生的是一个授权判断：验证方（verifier）只有在一台可信客户机面前才肯交出解密密钥（模型权重、镜像密钥、租户数据）。

这三问分别对应本章的 10.1（信任模型反转）、10.2（硬件架构）、10.3（证明与机密容器）。这也是全书主线三「遏制 vs. 可证明性」第二次正式登场：第 2 章立论、第 18 章做宿主机侧的审计轨迹，而本章是**第一次把可证明性做成硬件原语**。

## 10.1 信任模型反转：从「防 Guest 害宿主」到「防宿主害 Guest」

### 10.1.1 一张表看清反转

| 维度 | 常规沙箱（第 3–9 章） | 机密计算沙箱（本章） |
| --- | --- | --- |
| 保护对象 | 宿主机内核、宿主上的其他租户 | 客户机内的代码、数据、模型权重、租户隐私 |
| 假定的攻击者 | Guest 内不可信代码（含内核漏洞利用） | 宿主机 root、hypervisor/VMM 实现、离线拔内存条的运维 |
| 信任根位置 | 宿主机内核与硬件（CPU 权限环） | CPU 片上密钥（AMD PSP / Intel SEAM 与 MKTME / Arm EL3），宿主机软件在信任基之外 |
| 核心机制 | 隔离与限制：Namespace、seccomp、EPT、VirtIO | 加密（内存/链路）+ 完整性元数据（RMP/PAMT/GPT）+ 度量与签名报告 |
| 「逃逸」的含义 | 从受限执行环境进入宿主内核 | 从客户机加密边界泄露明文，或让度量报告说谎 |
| 主要失效模式 | 内核/VMM 漏洞、配置错误（`--privileged`） | 共享内存窗口、固件与 TEE 模块逻辑漏洞、电压/微架构侧信道、镜像供应链 |
| 交付物 | 「没破坏宿主」这一事后事实 | 一份可被第三方验证的**证据**：签名报告 + 度量值 |
| 典型代价 | 冷启动、系统调用开销 | 加密带宽与跳板缓冲区拷贝、证明链路运维、参考值管理 |

反转不是「更严格一点」，而是**换了一条隔离光谱的轴**（呼应第 1 章主线一）。前九章沿着「共享宿主内核的程度」排布；本章的沙箱在光谱上的位置几乎与第 9 章的 MicroVM 重合——CoCo 就是一个 Kata 虚拟机——多出来的那一层不是隔离强度，而是**可证明性**：同一台 Kata Pod，加了 SEV-SNP/TDX 之后，「宿主看不见我」从「实现得好所以没出事」变成了一个可以用签名报告向租户证明的命题。

### 10.1.2 硬件到底保证了什么

三家 CPU 的机密计算给出的保证可以压成三句：

1. **机密性**：客户机私有内存页在 DRAM 上是密文，宿主机软件（含 hypervisor、`/dev/mem`、`kexec` 后的新内核）读到的是密文或全 0。密钥在片内，软件不可读，VM 生命周期结束后销毁。
2. **完整性/所有权**：宿主机不能把客户机的一页物理内存**重新映射**到另一个 GPA、不能把它变成自己的页、不能拿旧快照回放（replay）。实现方式三家不同：AMD 用反向映射表（Reverse Map Table, RMP）做逐页反查，Intel 用 TDX 模块维护的页元数据（PAMT）与私有 KeyID，Arm 用粒度保护表（Granule Protection Table, GPT）给每个粒度（granule）打物理地址空间标签。
3. **可证明性**：客户机能拿到一份由片内私钥签名的报告，内含启动度量值与运行时扩展度量寄存器；报告里可以嵌入调用者提供的 64 字节 `REPORT_DATA`，用来绑定 nonce，防重放。

一句话：**硬件保证的是「某类攻击者做不到的事」，不是「这段代码语义正确」**。下面这条否定清单和上面的保证同样重要——它决定了你要不要在 TEE 里面再放一个 seccomp。

### 10.1.3 TEE 不防什么（工程边界清单）

| 类别 | 现状 | 工程后果 |
| --- | --- | --- |
| 高级物理攻击（总线探针/interposer、封装内探测、故障注入） | 厂商明确排除在威胁模型之外；AES-XTS 在总线上的密文不抗探针 | 不要把 TEE 当作「机房可以交给对手」的方案；它抗的是「机房可信但运维软件不可信」 |
| 微架构侧信道（Spectre 族、TSX 乱码执行、缓存探针） | 部分缓解（微码、`mmio_stale_data`、`MDS`/`TAA` 关闭 SMT） | 单物理核混租仍是敏感场景的禁忌（呼应第 16 章 KSM/气球侧信道禁忌） |
| 供电/时钟故障注入 | 曾真实攻破 SGX（10.5 节 Plundervolt） | 度量值正确≠计算结果正确 |
| 固件/TEE 模块逻辑漏洞 | 持续出现，靠 TCB 版本号 + 微码/模块升级 | 验证策略必须校验 TCB 版本，不能只看度量匹配 |
| 共享内存窗口 | 为 I/O 存在，本质明文（下节展开） | 密钥/权重严禁流经共享页；驱动与 virtio 后端是审计重点 |
| 可用性 | 宿主机随时可断电、丢包、拒绝服务 | 需要外部仲裁（多副本、透明日志），TEE 不提供活性 |
| 客户机内部逻辑漏洞 | 与在座任何软件一样 | 证明通过后仍需最小权限与 egress 控制（第 4/15 章） |
| 度量≠授权 | 报告只描述「跑的是哪个镜像」，不评判「该不该给你密钥」 | 策略引擎（Rego/参考值）才是决策点，且必须默认拒绝 |

### 10.1.4 最容易被忽略的洞：共享内存窗口

AMD SEV 把「这一页要不要加密」编码进了客户机物理地址（GPA）的最高位之一，习惯上称 **C-bit（加密位）**：置位表示该页按本 VM 的密钥加解密，清零表示按宿主可见的明文映射。位置随 CPU 而定（Milan/Genoa 上通常为 GPA bit 51，具体值由 `CPUID 0x8000001F.EAX[5:0]` 报告），Linux 用 `cc_platform_has(CC_ATTR_MEM_ENCRYPT)` 与 `set_memory_decrypted()` 一类接口维护。凡是客户机为了 DMA 主动降为共享的页——virtqueue 环、`vhost` 的描述符、以及受限 DMA 用的跳板缓冲区（bounce buffer，Linux 上即 `swiotlb` 受限池）——在宿主机眼里都是**明文且可篡改**。

这带来两条硬性纪律，后文的机密 GPU 与机密容器设计全部围绕它们展开：

- **机密性方向**：明文数据在跨越私有/共享边界前必须已经被应用层或 GPU 侧密钥加密。NVIDIA 机密 GPU 之所以要在宿主的共享内存里放「加密后的跳板缓冲区」，正是因为宿主 DMA 只能触及共享页。
- **完整性方向**：宿主可以静默改共享页的内容（这不是越权，而是它的地盘），因此 Guest 侧对来自共享缓冲区的每一个描述符长度、每一个响应都必须校验，否则就是第 9 章 VirtIO 攻击面的翻版。学术侧已有的 Ciphertext/共享页侧信道研究，正是通过观察跳板缓冲区的**明文残余与流量形状**反推模型输入——这条路径不是「密码被破」，而是「边界被用错」。

## 10.2 现代硬件机密计算架构

### 10.2.1 AMD SEV-SNP：逐 VM 密钥 + RMP + VMPL

SEV（Secure Encrypted Virtualization）从 Linux 4.16 起进入主机内核，SEV-ES（加密 VMCS/寄存器状态，客户机侧 5.11）解决「连 vCPU 寄存器都被宿主看到」的问题，而真正把信任模型反转做实的是 **SEV-SNP（Secure Nested Paging）**：主机侧 KVM 支持直到 Linux 6.11 才进入主线（此前发行版靠 out-of-tree 补丁），客户机侧最低 5.19、推荐 6.11（`guest_memfd` 与完整证明能力齐备）。

**内存加密。** 加密引擎位于片上内存控制器，不在核心里，因此对软件透明：AES-128-XTS（Milan 世代）到 AES-256-XTS（第四代 EPYC Genoa 起，客户机可通过 guest policy 的 `MEM_AES_256_XTS` 位强制要求）。每 VM 一个密钥（TEK），由片上 AMD 安全处理器（PSP/ASP）用平台密钥层级派生，软件永远拿不到密钥本身。XTS 是**可 tweaking 的确定性构造**：同一页同一密钥下密文可复现，因此单靠加密不能防「把整页搬走再搬回来」，完整性必须由下面的 RMP 补上。

**RMP：把「谁拥有这一页」写成硬件表。** RMP 是系统级结构，每个 4 KiB DRAM 页对应一条条目，记录该页当前归属的 VM（ASID）、所属 GPA、页类型（Regular、VMSA、Secrets、CPUID、Zero、Unmeasured 等）以及**按 VMPL 分开的四组读写权限位**。任何客户机访存都要做两遍翻译：NPT 把 GPA→SPA，然后硬件用 RMP 反查「SPA 是否登记给你、GPA 是否对得上、权限是否允许」。宿主想玩「把你的代码页重映射成我的可写页」「用旧镜像的页回放」这类攻击，会在反查处直接 RMP fault——AMD 的处理是终止该 VM（fail-stop），而不是悄悄返回错误数据。这就是 SNP 名字里「Secure Nested Paging」的实质：**补上第 8 章 EPT/NPT 从未设防的那一侧**。

**VMPL（Virtual Machine Privilege Level）。** SNP 在客户机内部再切 4 个特权级（VMPL0 最高），RMP 按 VMPL 存权限。用途是让「客户机里的特权服务」不必是宿主：Hyper-V 的 VSM、开源的 CoCONUT-SVSM 把页表/中断策略放进 VMPL0，普通 OS 跑在 VMPL2，权限由 RMP 硬性约束，即使 OS 被攻破也改不动关键页。这是「隔间化」（第 1 章）在客户机内部的复用。

**度量与报告。** 启动流程是 `SNP_LAUNCH_START` / `SNP_LAUNCH_UPDATE` / `SNP_LAUNCH_FINISH`（QEMU `-object sev-snp-guest,...` 驱动），固件按 GCTX 逐页累积一个 SHA-384 摘要链，称为**启动度量（launch digest）**。它的更新式简单到可以手算（SNP Firmware ABI #56860 §8.17.2），本章 10.4 节会当场复算：

```text
LD_{i+1} = SHA384( LD_i ‖ SHA384(page_contents) ‖ PAGE_INFO )
PAGE_INFO = u16(0x0070) ‖ u8(page_type) ‖ u8(is_imi) ‖ u8[4](VMPL3/2/1 权限与保留) ‖ u64(GPA)
```

关键在最后的 `u64(GPA)`：**页面内容与其应处地址被绑进同一个摘要**。宿主即便复制了一页合法密文并放到别的 GPA，度量也会变——RMP 是运行时防线，度量是启动时防线，两道防线盯的是同一件事。运行期客户机用 `VMGEXIT` + `SNP_GUEST_REQUEST` 向固件索取报告，固件用自己的 VCEK（Versioned Chip Endorsement Key，由芯片唯一 ID 与当前 TCB 版本派生）以 ECDSA-P384 签名；验证方要沿着 ARK（AMD Root Key）→ ASK → VCEK 的证书链校验，而 VCEK 证书需按芯片 `hwid` + TCB 版本从 AMD KDS（Key Distribution Service）在线或离线拉取。**这一步失败在实践里最常见**：不是密码学错了，而是你缓存的 VCEK 证书对应的 TCB 版本比芯片上报的旧。

### 10.2.2 Intel TDX：SEAM 里的 TDX 模块 + 私有 KeyID

Intel 的路线把「可信的那段代码」显式做成了一个模块。第 8 章我们知道 VMX root 模式在 hypervisor 一侧；TDX 引入 **SEAM（Secure Arbitration Mode）** 与 SEAMRR 定义的隔离地址区间，比 VMX root 更受保护的模式里运行 **TDX 模块**（TDX module，一段由 CPU 度量后才允许加载的 Intel 签名代码）。宿主机的所有敏感 VM 操作都必须通过 SEAM 调用（`TDH.MEM.*`、`TDH.VP.*`）请求 TDX 模块执行，模块自己维护信任，宿主只当「调度器 + 搬运工」。客户机在 TDX 里叫 **TD（Trust Domain）**。

**内存：MKTME 的多密钥 + 私有 KeyID。** Intel TME-MK（Total Memory Encryption with Multiple keys）在内存控制器里持有一张密钥表（Key Encryption Table），物理地址高位携带 KeyID。BIOS 把 KeyID 空间切成两组：共享 KeyID（普通内存）与**私有 KeyID**，而私有 KeyID 只允许从 SEAM 内通过 `PCONFIG` 编程，宿主写不进密钥、也解不出密文。页的所有权由 TDX 模块的 **PAMT（Physical Asset Metadata Table）** 记录，页有明确状态机：宿主分配的页必须经客户机 `TDG.MEM.PAGE.ACCEPT` 接受后才成为 TD 私有页，防止宿主「塞一页脏数据」冒充你的内存。与 AMD 的区别值得记住：**TDX 1.0 的私有内存以机密性为主，逐页密码学完整性并非全量提供**，完整性主要落在 SEAM 区间与 TD 控制结构上，所有权与防 remap 靠 PAMT + 私有 KeyID 的访问控制。

**度量：MRTD + 4 个 RTMR。** TD 构建期，固件与镜像页通过 `TDH.MR.EXTEND` 累加，`TDH.MR.FINALIZE` 冻结成 **MRTD**（相当于 SEV 的 launch digest，也相当于 TPM 的 PCR[0] 位置）；运行期客户机用 `TDG.MR.RTMR.EXTEND` 扩展 **RTMR[0..3]**（GRUB/kernel/initrd/cmdline 分层落位，与第 9 章 UEFI 度量启动的思路一致）。报告路径分两段：客户机 `TDG.MR.REPORT` 得到 **TDREPORT**（CPU 硬件密钥 MAC，本地可信），再交给 Quoting Enclave（QE，一个跑在 SGX 里的飞地，通常由 Quote Generation Service 通过 Unix socket/ TCP 提供）转成 **TD Quote**——用平台 PCK 签名，证书链挂到 Intel SGX Root CA，验证时还需 TCB info、QE identity、CRL 等「collateral」。这段历史包袱值得记住：TDX 的远程证明签名基础设施**寄生在 SGX 上**，而 SGX 正是 10.5 节 Plundervolt 打中的那个特性。

Linux 侧时间线：TD 客户机驱动自 6.2 进入主线（`/dev/tdx-guest`，`TDX_CMD_GET_REPORT0`），Quote 生成接口 `TDX_CMD_GET_QUOTE` 在 6.6 补齐，而**主机侧 KVM 的 TDX 支持直到 Linux 6.16 才合入**——这解释了为什么 2024 年之前的机密 VM 产品几乎都跑在带外内核上。

### 10.2.3 Arm CCA/RME：第四个世界 + 粒度保护表

Arm 的思路不是「加密 + 一张反查表」，而是**在地址空间里加一个世界**。Trustzone 原本把处理器切成 Secure / Non-secure / Root（EL3）三个世界；Armv9-A 的 **RME（Realm Management Extension, FEAT_RME）** 加入第四个世界 **Realm**，并给每个物理粒度（granule）打上 2 bit 的**物理地址空间（Physical Address Space, PAS）**标签。翻译之后、访存之前，硬件多插一道**粒度保护检查（Granule Protection Check, GPC）**：用 EL3 掌握的**粒度保护表（GPT）**查这个物理地址属于哪个 PAS，与客户机当前世界不符就抛 **Granule Protection Fault（GPF）**。

这一步为什么关键：第 8 章说过，页表是宿主机的—— hypervisor 控制 Stage-2 翻译，所以任何靠页表的隔离都不可能防住 hypervisor 本身。GPC 恰好补了这个：**它检查的是物理地址归属，宿主 EL2 无权改写 GPT**。内存从宿主侧进入 Realm 必须显式「委托」（delegate）：Non-secure 侧通过 **RMI（Realm Management Interface）** 调用 `RMI_GRANULE_DELEGATE` 把粒度交给 Root/Realm，之后宿主连读它都拿不到明文。

Realm 内部由 **RMM（Realm Management Monitor）** 管理——它跑在 Realm EL2，是「客户机里的 hypervisor」，宿主通过 RMI 创建 **REC（Realm Execution Context）**，客户机内核通过 **RSI（Realm Service Interface）** 请求服务（共享页、中断、度量扩展、生成证明 token）。度量模型与前两家同构但命名不同：RMM 在 Realm 激活时算出 **RIM（Realm Initial Measurement）**，占 5 个度量槽的第 0 槽；运行期由 `RSI_MEASURE_EXTEND` 扩展 4 个 **REM（Realm Extensible Measurement）** 槽。报告由 RMM 直接生成 CBOR 格式的 **EAT（Entity Attestation Token）** token（标准化在 draft-ffm-rats-cca-token），签名密钥由平台密钥层级背书，验证方需要厂商下发的平台验证密钥——Arm 生态的证书链比 x86 两家更依赖 SoC 厂商，这也是今天 CCA 落地（Neoverse N3/V3 世代、TF-RMM + CVM 项目）在验证侧最不成熟的一环。

### 10.2.4 机密 GPU：CPU TEE 只是入场券

回到开篇那个问题：H100 的 80 GB HBM 显存里躺着模型权重，而上面三套机制**一行都管不到显存**。原因有三层，值得逐层说透：

1. **显存不在 CPU 的内存加密通路上。** 内存加密引擎在 CPU 的 DRAM 控制器上，GPU 的 HBM 由 GPU 自己的内存子系统管理，不经过 C-bit、也不带 KeyID。
2. **DMA 绕过虚拟地址空间。** 第 3 章讲 `/dev/mem` 时说过：DMA 是「设备直接读写物理内存」的旁路。GPU 要做 DMA，就必然落在客户机物理内存上，而那只能是被宿主可见的共享页。
3. **驱动在不可信侧。** 传统部署里 `nvidia.ko` 跑在宿主机内核，任何一次 H2D 拷贝的指针、长度、内容对宿主驱动全透明——把宿主移出信任基之后，这个组件本身就是最大的泄露面。

NVIDIA 在 Hopper（H100）上给出的答案是「CPU TEE + GPU 安全处理器 + 链路加密 + 双端证明」四件套：

- **建立会话（SPDM）**：客户机里的开源内核模块加载后，与 GPU 固件中的 CC 逻辑通过 PCIe 的 SPDM（Security Protocol and Data Model）协议互相认证：GPU 出示 x509 设备证书链（每 SKU 的设备 ID 证书，链到 NVIDIA 根）与**设备度量报告**（GPU 固件、VBIOS/gSP 镜像、PCIe 防火墙与 MIG 隔离配置等静态与动态度量），双方协商出会话密钥。此后命令与数据只在会话内以密文往返。
- **搬数据（IDE + 加密跳板缓冲区）**：平台支持时用 **PCIe IDE（Integrity and Data Encryption）** 做链路层加密与完整性保护；不支持 IDE 的平台（以及所有需要 DMA 的场景）在宿主的共享内存里放**加密后的跳板缓冲区**——明文只存在于客户机私有内存与 GPU 显存两端，宿主看到的永远是密文，代价是额外一次 CPU 侧拷贝与加密。白皮书给出的加密通路吞吐上限约为 **4 GB/s**（受 CPU 加密能力限制），这就是「小 batch、token 逐条进出」的推理最受伤的原因：算力没变，边界上的带宽与拷贝变了。
- **拼接信任链**：驱动把 GPU 的度量报告哈希 extend 进 TD 的 RTMR（TDX 平台）或绑定进 SNP 报告的 `REPORT_DATA`，于是**一份 CPU 侧的签名报告同时代言了 GPU**：验证方看到的不只是「固件与内核度量匹配」，还包括「里面那张卡的固件度量匹配、并且它通过了 SPDM 认证」。
- **验证方补一手**：GPU 报告的参考度量（golden measurements）来自 NVIDIA 的 **RIM（Reference Integrity Manifest）服务**，设备证书链与吊销状态可交给 NRAS（NVIDIA Remote Attestation Service）或本地 Verifier 库完成——这也是「RIM」这个缩写在 Arm（Realm Initial Measurement）与 NVIDIA（Reference Integrity Manifest）语境里完全不同的两个含义，读文档时容易踩。

```mermaid
flowchart LR
    subgraph CVM["客户机私有内存（CPU TEE 边界内）"]
        K["模型权重（明文）"]
        DRV["开源 GPU 内核模块<br/>+ SPDM 会话密钥"]
        RTMR["RTMR / 度量寄存器"]
    end
    subgraph SHARED["宿主可见的共享内存"]
        BB["加密跳板缓冲区<br/>（密文 + virtqueue 环）"]
    end
    subgraph GPU["H100（GPU 安全边界内）"]
        SEC["GPU 安全逻辑<br/>度量 + x509 设备证书"]
        VRAM["HBM 显存（明文）"]
    end
    HOST["宿主机 root / VMM<br/>（假定攻击者）"]
    VER["验证方 + 策略引擎<br/>RIM 参考值 / 证书链 / TCB"]

    K -->|「驱动加密后再出边界」| BB
    BB -->|「DMA + PCIe IDE 链路加密」| SEC
    SEC -->|「入卡解密」| VRAM
    DRV -.->|「SPDM 双向认证」| SEC
    SEC -.->|「设备度量报告」| RTMR
    RTMR -.->|「签名报告 + 证据」| VER
    VER -.->|「验证通过才释放密钥」| DRV
    HOST -.->|「看得见：密文、DMA 时序、页访问模式<br/>看不到：明文、权重」| BB
```

必须同时记住这套方案的**坦承边界**：显存自身不加密（防的是软件与常规物理访问，封装内探针不在范围内）；多卡 NVLink 域内是明文，机密域等于一个 NVLink 分区；宿主始终看得见传输的**大小与时序**（元数据侧信道）。NVIDIA 官方在并发 1–16 的推理测试里报告 CC-on 保留了 CC-off 输出吞吐的 96.1–98.2%——这个数字是真实的，但它的条件是「大 batch、计算密集」；换成交互式低并发、频繁小对象 H2D/D2H 的 Agent 工作负载，第三方复现的开销可以到两位数百分比。选型时不要抄一个百分比，要抄它的条件。

### 10.2.5 三套架构对照

| 维度 | AMD SEV-SNP | Intel TDX | Arm CCA / RME |
| --- | --- | --- | --- |
| 隔离实现 | 逐 VM 内存加密（AES-XTS）+ RMP 逐页反查 | TDX 模块 + PAMT 页状态机 + MKTME 私有 KeyID | PAS 标签 + GPT/GPC 硬件检查 |
| 防宿主 remap/回放 | RMP 强校验，违规即终止 VM | 私有 KeyID 访问控制 + 页必须被客户机 ACCEPT | GPF 异常，GPT 由 EL3 独占 |
| 逐页密码学完整性 | 有（RMP + 启动度量） | 1.0 以机密性为主，完整性集中在 SEAM 区与 TD 控制结构 | 依赖 PAS 归属与 RIM 度量 |
| 内部再分层 | VMPL0–3（SVSM/VSM） | TD 内单一信任域 | Realm EL2 的 RMM + REC |
| 度量寄存器 | 启动度量（launch digest，SHA-384 GCTX） | MRTD + RTMR[0..3] | RIM（槽 0）+ REM[1..4] |
| 报告签名者 | 固件 VCEK（芯片 ID + TCB 派生），ARK→ASK→VCEK | TDREPORT（CPU MAC）→ QE 签 TD Quote（PCK 链） | RMM 生成 EAT/CBOR token，平台密钥背书 |
| 参考值/证书服务 | AMD KDS | Intel SGX PCK CRL / TCB info / QE identity（DCAP） | 厂商平台验证密钥 + Arm token profile |
| 主机内核门槛 | KVM 支持 Linux 6.11 | KVM 支持 Linux 6.16 | 依赖 TF-A/TF-RMM + 宿主 6.x 系列 |
| 心智模型 | 「给 VM 加一张硬件房产证」 | 「把 hypervisor 换成一个可度量的模块」 | 「给物理内存加一个世界标签」 |

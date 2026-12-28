# 第 10 章 机密计算与硬件级可信沙箱（TEE & Confidential Computing）

> **本章学习目标**
>
> - 说清「宿主机不可信」这一威胁模型反转之后，沙箱的保护对象、根信任位置与失效模式发生了哪些变化。
> - 掌握 AMD SEV-SNP、Intel TDX、Arm CCA 三套内存加密与完整性方案的机制差异，以及 NVIDIA 机密 GPU 如何与 CPU TEE 拼成一条信任链。
> - 能独立复算一次 SEV-SNP 启动度量（launch digest），并解释远程证明报告中「签名有效」「度量匹配」「TCB 达标」三件事为什么缺一不可。
> - 能用 Confidential Containers（CoCo）的组件语言描述一个端到端「既遏制又可证明」的云原生沙箱，并判断哪些场景不该上机密计算。

## 10.0 开篇：把模型权重交给「别人家的运维」

假设你在一家做代码补全模型的公司工作。自建 GPU 排期要等四个月，于是签了某云的机密虚拟机实例：8 卡 H100，客户代码与模型权重都在里面跑。上线前夜，安全负责人问了一个前九章都没覆盖的问题：

> 「云厂商的宿主机运维——他们手里有 root、有 IPMI/BMC、有 live migration 的能力、有我们那台物理机上所有内核的构建产物——他能不能在我们跑推理的时候，把显存里的权重 dump 出来？」

前九章的工具箱在这里全部失效。第 3–5 章的 Namespace、cgroup、seccomp 拦的是**Guest 内的进程越界**；第 6–7 章的容器与 gVisor 缩的是**共享内核的攻击面**；第 8–9 章的 KVM/MicroVM 用硬件虚拟化隔开 Guest 与宿主机内核——但请注意主语：KVM 是**宿主机内核的一部分**，`/dev/kvm` 上的 `KVM_SET_USER_MEMORY_REGION`、`process_vm_readv(2)`、`ptrace(2)`、以及宿主机上任何一个 `CAP_SYS_ADMIN` 进程，都能读到那台虚拟机的**全部客户机内存明文**。虚拟化的隔离是「双向的墙，但钥匙只在一边」：VM-Exit 的语义要求 VMM 有权访问客户机物理内存（EPT/NPT 只翻译地址，加密与拒绝访问从来不在虚拟化的原始目标里）。第 9 章讲快照时已踩过这个前提：宿主机能读客户机内存，内存快照落盘就等于把密钥交给宿主机。

所以本章换的是**假设**，不是机制的堆叠。一旦允许「宿主机的 ring 0 也在攻击者手里」，沙箱必须回答三个新问题：

1. **谁来保管密钥？** 软件栈里已经没有可信的位置，密钥必须来自硬件（片上信任根，Root of Trust），并且对宿主机软件不可读。
2. **怎么让客户机启动过程可验证？** 宿主机能改你的镜像、内核、命令行，那么它改了什么必须能被**密码学地**发现——这就是度量（Measurement）与远程证明（Remote Attestation）。
3. **证明之后拿什么？** 证明不产生隔离，它产生一个授权判断：验证方（verifier）只在一台可信客户机面前才肯交出解密密钥（权重、镜像密钥、租户数据）。

这三问分别对应 10.1（信任模型反转）、10.2（硬件架构）、10.3（证明与机密容器）。为此而生的硬件边界叫**可信执行环境（Trusted Execution Environment, TEE）**，围绕它的整套工程叫**机密计算（Confidential Computing）**。这也是主线三「遏制 vs. 可证明性」第二次正式登场：第 2 章立论、第 18 章做宿主机侧审计轨迹，本章第一次**把可证明性做成硬件原语**。

## 10.1 信任模型反转：从「防 Guest 害宿主机」到「防宿主机害 Guest」

### 10.1.1 一张表看清反转

| 维度 | 常规沙箱（第 3–9 章） | 机密计算沙箱（本章） |
| --- | --- | --- |
| 保护对象 | 宿主机内核、宿主机上的其他租户 | 客户机内的代码、数据、模型权重、租户隐私 |
| 假定的攻击者 | Guest 内不可信代码（含内核漏洞利用） | 宿主机 root、hypervisor/VMM 实现、离线拔内存条的运维 |
| 信任根位置 | 宿主机内核与硬件（CPU 权限环） | CPU 片上密钥（AMD PSP / Intel SEAM 与 MKTME / Arm EL3），宿主机软件在信任基之外 |
| 核心机制 | 隔离与限制：Namespace、seccomp、EPT、VirtIO | 内存与链路加密 + 页完整性元数据 + 度量与签名报告（10.2） |
| 「逃逸」的含义 | 从受限执行环境进入宿主机内核 | 从客户机加密边界泄露明文，或让度量报告说谎 |
| 主要失效模式 | 内核/VMM 漏洞、配置错误（`--privileged`） | 共享内存窗口、固件与 TEE 模块逻辑漏洞、电压/微架构侧信道、镜像供应链 |
| 交付物 | 「没破坏宿主机」这一事后事实 | 一份可被第三方验证的**证据**：签名报告 + 度量值 |
| 典型代价 | 冷启动、系统调用开销 | 加密带宽与跳板缓冲区拷贝、证明与参考值运维 |

反转不是「更严格一点」，而是**换了一条隔离光谱的轴**（呼应第 1 章主线一）。本章沙箱在光谱上的位置几乎与第 9 章的 MicroVM 重合——CoCo 就是一台 Kata 虚拟机——多出来的那层不是隔离强度，而是**可证明性**：同一台 Kata Pod 加了 SEV-SNP/TDX 之后，「宿主机看不见我」从「实现得好所以没出事」变成可以用签名报告向租户证明的命题。

### 10.1.2 硬件到底保证了什么

三家 CPU 的机密计算给出的保证可以压成三句：

1. **机密性**：客户机私有内存在 DRAM 上是密文，宿主机软件（hypervisor、`/dev/mem`、`kexec` 后的新内核）只能读到密文或全 0；密钥在片内，软件不可读，VM 结束即销毁。
2. **完整性/所有权**：宿主机不能把客户机的一页物理内存**重新映射**到另一个 GPA、不能把它变成自己的页、不能拿旧快照回放（replay）。实现方式三家不同：AMD 用反向映射表（Reverse Map Table, RMP）做逐页反查，Intel 用 TDX 模块维护的页元数据（PAMT）与私有 KeyID，Arm 用粒度保护表（Granule Protection Table, GPT）给每个粒度（granule）打物理地址空间标签。
3. **可证明性**：客户机能拿到一份片内私钥签名的报告，内含启动度量与运行期扩展度量寄存器；报告可嵌入调用者给的 64 字节 `REPORT_DATA` 绑定 nonce，防重放。

一句话：**硬件保证的是「某类攻击者做不到的事」，不是「这段代码语义正确」**。下面的否定清单与上面的保证同样重要——它决定你要不要在 TEE 里再放一个 seccomp。

### 10.1.3 TEE 不防什么（工程边界清单）

| 类别 | 现状 | 工程后果 |
| --- | --- | --- |
| 高级物理攻击（总线探针、封装内探测、故障注入） | 厂商明确排除在威胁模型之外；总线上的密文不抗探针 | 不要把 TEE 当「机房可以交给对手」的方案；它抗的是「机房可信、运维软件不可信」 |
| 微架构侧信道（Spectre 族、TSX 乱码执行、缓存探针） | 只有部分缓解（微码、关 SMT） | 单物理核混租仍是敏感场景的禁忌（呼应第 16 章侧信道禁忌） |
| 供电/时钟故障注入 | 曾真实攻破 SGX（10.5 节） | 度量值正确≠计算结果正确 |
| 固件/TEE 模块逻辑漏洞 | 持续出现，靠 TCB 版本号 + 微码/模块升级 | 验证策略必须校验 TCB 版本，不能只看度量匹配 |
| 共享内存窗口 | 为 I/O 存在，本质明文（下节展开） | 密钥/权重严禁流经共享页；驱动与 virtio 后端是审计重点 |
| 可用性 | 宿主机随时可断电、丢包、拒绝服务 | 需要外部仲裁（多副本、透明日志），TEE 不提供活性 |
| 客户机内部逻辑漏洞 | 与普通软件一样会出漏洞 | 证明通过后仍需最小权限与 egress 控制（第 4/15 章） |
| 度量≠授权 | 报告只描述「跑的是哪个镜像」，不评判该不该给密钥 | 策略引擎（Rego/参考值）才是决策点，且须默认拒绝 |

### 10.1.4 最容易被忽略的洞：共享内存窗口

AMD SEV 把「这一页要不要加密」编码进客户机物理地址（GPA）的最高位之一，称 **C-bit（加密位）**：置位表示按本 VM 密钥加解密，清零表示对宿主机明文可见。位置随 CPU 而定（Milan 为 GPA bit 47，Genoa/Turin 为 bit 51，具体值由 `CPUID 0x8000001F.EAX[5:0]` 报告），Linux 用 `cc_platform_has(CC_ATTR_MEM_ENCRYPT)` 与 `set_memory_decrypted()` 一类接口维护。凡是客户机为了 DMA 主动降为共享的页——virtqueue 环、`vhost` 的描述符、以及受限 DMA 用的跳板缓冲区（bounce buffer，Linux 上即 `swiotlb` 受限池）——在宿主机眼里都是**明文且可篡改**。

两条硬性纪律，后文的机密 GPU 与机密容器都围绕它们展开：

- **机密性方向**：明文数据在跨越私有/共享边界前必须已经被应用层或 GPU 侧密钥加密。NVIDIA 机密 GPU 之所以要在宿主机的共享内存里放「加密后的跳板缓冲区」，正是因为宿主机 DMA 只能触及共享页。
- **完整性方向**：宿主机可以静默改共享页内容（这不是越权，而是它的地盘），因此 Guest 侧对来自共享缓冲区的每个描述符长度、每个响应都必须校验，否则就是第 9 章 VirtIO 攻击面的翻版。已有的共享页侧信道研究正是靠观察跳板缓冲区的**明文残余与流量形状**反推模型输入——这条路径不是「密码被破」，而是「边界被用错」。

## 10.2 现代硬件机密计算架构

### 10.2.1 AMD SEV-SNP：逐 VM 密钥 + RMP + VMPL

SEV（Secure Encrypted Virtualization）自 Linux 4.16 进入主机内核，SEV-ES（客户机侧 5.11）解决「连 vCPU 寄存器都被看到」，但真正把反转做实的是 **SEV-SNP（Secure Nested Paging）**：主机侧 KVM 支持直到 Linux 6.11 才进主线，客户机侧最低 5.19、推荐 6.11（`guest_memfd` 与完整证明齐备）。

**内存加密。** 加密引擎位于片上内存控制器，不在核心里，因此对软件透明：AES-128-XTS（Milan 世代）到 AES-256-XTS（第四代 EPYC Genoa 起，客户机可通过 guest policy 的 `MEM_AES_256_XTS` 位强制要求）。每 VM 一个密钥（TEK），由片上 AMD 安全处理器（PSP/ASP）用平台密钥层级派生，软件永远拿不到密钥本身。XTS 是**确定性的可 tweaking 构造**：同一页同一密钥下密文可复现，所以单靠加密防不了「整页搬走再搬回来」，完整性必须由下面的 RMP 补上。

**RMP：把「谁拥有这一页」写成硬件表。** RMP 是系统级结构，每个 4 KiB DRAM 页对应一条条目，记录该页当前归属的 VM（ASID）、所属 GPA、页类型（Regular、VMSA、Secrets、CPUID、Zero、Unmeasured 等）以及**按 VMPL 分开的四组读写权限位**。任何客户机访存都要做两遍翻译：NPT 把 GPA→SPA，然后硬件用 RMP 反查「SPA 是否登记给你、GPA 是否对得上、权限是否允许」。宿主机要「把你的代码页重映射成它的可写页」或「用旧页回放」，会在反查处直接 RMP fault——AMD 的处理是终止该 VM（fail-stop），而不是悄悄返回错误数据。这就是 SNP 名字里「Secure Nested Paging」的实质：**补上第 8 章 EPT/NPT 从未设防的那一侧**。

**VMPL（Virtual Machine Privilege Level）。** SNP 在客户机内部再切 4 个特权级（VMPL0 最高），RMP 按 VMPL 存权限，于是「客户机里的特权服务」不必由宿主机担任：Hyper-V 的 VSM、开源的 CoCONUT-SVSM 把页表与中断策略放进 VMPL0，普通 OS 跑在 VMPL2，即使 OS 被攻破也改不动关键页——「隔间化」（第 1 章）在客户机内部的复用。

**度量与报告。** 启动流程是 `SNP_LAUNCH_START` / `SNP_LAUNCH_UPDATE` / `SNP_LAUNCH_FINISH`（QEMU `-object sev-snp-guest,...` 驱动），固件按 GCTX 逐页累积 SHA-384 摘要链，即**启动度量（launch digest）**。它的更新式简单到可以手算（SNP Firmware ABI #56860 §8.17.2），10.4 节当场复算：

```text
LD_{i+1} = SHA384( LD_i ‖ SHA384(page_contents) ‖ PAGE_INFO )
PAGE_INFO = u16(0x0070) ‖ u8(page_type) ‖ u8(is_imi) ‖ u8[4](VMPL3/2/1 权限与保留) ‖ u64(GPA)
```

关键在最后的 `u64(GPA)`：**页面内容与其应处地址被绑进同一个摘要**——即使复制一页合法密文放到别的 GPA，度量也会变。RMP 是运行时防线，度量是启动时防线，两道防线盯的是同一件事。运行期客户机用 `VMGEXIT` + `SNP_GUEST_REQUEST` 向固件索取报告，固件用自己的 VCEK（Versioned Chip Endorsement Key，由芯片唯一 ID 与当前 TCB 版本派生）以 ECDSA-P384 签名；验证方要沿着 ARK（AMD Root Key）→ ASK → VCEK 的证书链校验，而 VCEK 证书需按芯片 `hwid` + TCB 版本从 AMD KDS（Key Distribution Service）在线或离线拉取。**这一步失败在实践里最常见**：不是密码学错了，而是你缓存的 VCEK 证书对应的 TCB 版本比芯片上报的旧。

### 10.2.2 Intel TDX：SEAM 里的 TDX 模块 + 私有 KeyID

Intel 的路线是把「可信的那段代码」做成一个模块。第 8 章我们知道 VMX root 在 hypervisor 一侧；TDX 引入 **SEAM（Secure Arbitration Mode）** 与 SEAMRR 定义的隔离区间，在其中运行 **TDX 模块**（由 CPU 度量后才允许加载的 Intel 签名代码）。宿主机所有敏感 VM 操作都要经 SEAM 调用（`TDH.MEM.*`、`TDH.VP.*`）请求模块执行：模块维护信任，宿主机只当「调度器 + 搬运工」。TDX 里的客户机叫 **TD（Trust Domain）**。

**内存：MKTME 的多密钥 + 私有 KeyID。** Intel TME-MK（Total Memory Encryption with Multiple keys）在内存控制器里持有一张密钥表，物理地址高位携带 KeyID。BIOS 把 KeyID 切成共享组与**私有 KeyID**，后者只允许从 SEAM 内用 `PCONFIG` 编程，宿主机写不进密钥、也解不出密文。页所有权由 TDX 模块的 **PAMT（Physical Asset Metadata Table）** 记录：宿主机分配的页必须经客户机 `TDG.MEM.PAGE.ACCEPT` 接受才成为 TD 私有页，防止它「塞一页脏数据」冒充你的内存。与 AMD 的区别值得记住：**TDX 1.0 的私有内存以机密性为主，逐页密码学完整性并非全量提供**，完整性主要落在 SEAM 区间与 TD 控制结构上，所有权与防 remap 靠 PAMT + 私有 KeyID 的访问控制。

**度量：MRTD + 4 个 RTMR。** TD 构建期，固件与镜像页通过 `TDH.MR.EXTEND` 累加，`TDH.MR.FINALIZE` 冻结成 **MRTD**（相当于 SEV 的 launch digest，也相当于 TPM 的 PCR[0] 位置）；运行期客户机用 `TDG.MR.RTMR.EXTEND` 扩展 **RTMR[0..3]**（GRUB/kernel/initrd/cmdline 分层落位，与第 9 章 UEFI 度量启动的思路一致）。报告路径分两段：客户机 `TDG.MR.REPORT` 得到 **TDREPORT**（CPU 硬件密钥 MAC，仅本地可信），再交给 Quoting Enclave（QE，一个跑在 SGX 里的飞地，通常由 Quote Generation Service 提供）转成 **TD Quote**——用平台 PCK 签名，证书链挂到 Intel SGX Root CA，验证还需 TCB info、QE identity、CRL 等 collateral。这段历史包袱值得记住：TDX 的签名基础设施**寄生在 SGX 上**，而 SGX 正是 10.5 节被打中的那个特性。

Linux 侧时间线：TD 客户机驱动自 6.2 进入主线（`/dev/tdx-guest`，其 ioctl 只有 `TDX_CMD_GET_REPORT0` 一个），Quote 生成自 6.7 起改由 TSM（Trusted Security Module）的 configfs 接口（`/sys/kernel/config/tsm/report`）提供给 QGS；而**主机侧 KVM 的 TDX 支持直到 2025 年才合入主线（6.16）**——这解释了为什么 2024 年之前的机密 VM 产品几乎都跑在带外内核上。

### 10.2.3 Arm CCA/RME：第四个世界 + 粒度保护表

Arm 的思路不是「加密 + 一张反查表」，而是**在地址空间里加一个世界**。Trustzone 原本把处理器切成 Secure / Non-secure / Root（EL3）三个世界；Armv9-A 的 **RME（Realm Management Extension, FEAT_RME）** 加入第四个世界 **Realm**，并给每个粒度（granule）打 2 bit 的**物理地址空间（Physical Address Space, PAS）**标签。翻译之后、访存之前多插一道**粒度保护检查（Granule Protection Check, GPC）**：用 EL3 掌握的**粒度保护表（GPT）**查该物理地址属于哪个 PAS，与世界不符就抛 **Granule Protection Fault（GPF）**。

这一步为什么关键：第 8 章说过页表是宿主机的——hypervisor 控制 Stage-2 翻译，所以靠页表的隔离不可能防住 hypervisor 本身。GPC 恰好补上：**它查的是物理地址归属，宿主机 EL2 无权改写 GPT**。内存进入 Realm 必须显式「委托」（delegate）：Non-secure 侧用 **RMI（Realm Management Interface）** 的 `RMI_GRANULE_DELEGATE` 交出粒度，之后宿主机连读都拿不到明文。

Realm 内部由 **RMM（Realm Management Monitor）** 管理——它跑在 Realm EL2，是「客户机里的 hypervisor」，宿主机通过 RMI 创建 **REC（Realm Execution Context）**，客户机内核通过 **RSI（Realm Service Interface）** 请求服务（共享页、中断、度量扩展、生成证明 token）。度量模型与前两家同构但命名不同：RMM 在 Realm 激活时算出 **RIM（Realm Initial Measurement）**，占 5 个度量槽的第 0 槽；运行期由 `RSI_MEASURE_EXTEND` 扩展 4 个 **REM（Realm Extensible Measurement）** 槽。报告由 RMM 直接生成 CBOR 格式的 **EAT（Entity Attestation Token）** token（标准化在 draft-ffm-rats-cca-token），签名密钥由平台密钥层级背书，验证方需要厂商下发的平台验证密钥——证书链比 x86 更依赖 SoC 厂商，这是今天 CCA 落地（Neoverse N3/V3、TF-RMM + CVM 项目）在验证侧最不成熟的一环。

### 10.2.4 机密 GPU：CPU TEE 只是入场券

回到开篇的问题：H100 的 80 GB HBM 显存里躺着模型权重，而上面三套机制**一行都管不到显存**。原因有三层：

1. **显存不在 CPU 的内存加密通路上**：加密引擎在 CPU 的 DRAM 控制器上，GPU 的 HBM 走自己的内存子系统，既不经过 C-bit，也不带 KeyID。
2. **DMA 是旁路**：GPU 要 DMA 就必然落在客户机物理内存上，而那只能是对宿主机可见的共享页（见 10.1.4）。
3. **驱动在不可信侧**：传统部署里 `nvidia.ko` 跑在宿主机内核，每次 H2D 拷贝的指针、长度、内容对它全透明——宿主机移出信任基之后，这个组件本身就是最大的泄露面。

NVIDIA 在 Hopper（H100）上的答案是「CPU TEE + GPU 安全逻辑 + 链路加密 + 双端证明」四件套：

- **建立会话（SPDM）**：客户机里的开源内核模块加载后，与 GPU 固件中的 CC 逻辑经 PCIe 的 SPDM（Security Protocol and Data Model）协议互相认证：GPU 出示 x509 设备证书链（设备 ID 证书链到 NVIDIA 根）与**设备度量报告**（GPU 固件、VBIOS/gSP、PCIe 防火墙与 MIG 隔离配置等度量），双方协商出会话密钥，此后命令与数据只在会话内以密文往返。
- **搬数据（IDE + 加密跳板缓冲区）**：平台支持时用 **PCIe IDE（Integrity and Data Encryption）** 做链路层加密与完整性保护；不支持 IDE 的平台（以及所有 DMA 场景）在宿主机共享内存里放**加密后的跳板缓冲区**——明文只存在于客户机私有内存与 GPU 显存两端，代价是额外一次 CPU 侧拷贝与加密。白皮书给出的加密通路吞吐上限约为 **4 GB/s**（受 CPU 加密能力限制），这就是「小 batch、token 逐条进出」的推理最受伤的原因：算力没变，边界上的带宽与拷贝变了。
- **拼接信任链**：驱动把 GPU 度量报告的哈希 extend 进 TD 的 RTMR（TDX 平台）或绑定进 SNP 报告的 `REPORT_DATA`，于是**一份 CPU 侧的签名报告同时代言了 GPU**：验证方看到的不只是固件与内核度量匹配，还包括那张卡的度量匹配且通过了 SPDM 认证。
- **验证方补一手**：GPU 报告的参考度量（golden measurements）来自 NVIDIA 的 **RIM（Reference Integrity Manifest）服务**，证书链与吊销状态交给 NRAS（NVIDIA Remote Attestation Service）或本地 Verifier 库。注意「RIM」在 Arm（Realm Initial Measurement）与 NVIDIA（Reference Integrity Manifest）两处含义完全不同，读文档容易踩。

```mermaid
flowchart TD
    subgraph CVM["客户机私有内存<br/>（TEE 边界内）"]
        K["模型权重<br/>（明文）"]
        DRV["GPU 驱动<br/>+ SPDM<br/>会话密钥"]
        RTMR["RTMR /<br/>度量寄存器"]
    end
    subgraph SHARED["宿主机可见<br/>共享内存"]
        BB["加密跳板缓冲区<br/>密文 +<br/>virtqueue 环"]
    end
    subgraph GPU["H100（GPU<br/>安全边界内）"]
        SEC["GPU 安全逻辑<br/>度量 +<br/>设备证书"]
        VRAM["HBM 显存<br/>（明文）"]
    end
    HOST["宿主机 root /<br/>VMM<br/>（假定攻击者）"]
    VER["验证方 +<br/>策略引擎<br/>RIM/证书链/TCB"]

    K -->|驱动加密后再<br/>出边界| BB
    BB -->|DMA+PCIeIDE| SEC
    SEC -->|「入卡解密」| VRAM
    DRV -.->|SPDM双向认证| SEC
    SEC -.->|设备度量报告| RTMR
    RTMR -.->|签名报告+证据| VER
    VER -.->|验证通过才释<br/>放密钥| DRV
    HOST -.->|「看得见密文/DMA<br/>看不到明文权重」| BB
```

必须同时记住这套方案的**坦承边界**：显存自身不加密（封装内探针不在范围内）；多卡 NVLink 域内是明文，机密域等于一个 NVLink 分区；宿主机始终看得见传输的**大小与时序**（元数据侧信道）。NVIDIA 官方博客（2026-09）报告了一组 CC-on 保留 CC-off 输出吞吐 96.1–98.2% 的推理数据——数字真实，但要看清前提：测试平台是 8×B200 跑 DeepSeek-R1（TP=8、32K 输入/1K 输出、并发 1–16），且该负载是作者刻意选来**暴露**开销的 long context、长输出、低并发场景（prefill 计算重，摊薄了加密通路的占比）；换成交互式、频繁小对象 H2D/D2H 的 Agent 负载，第三方复现的开销能到两位数百分比。选型时不要抄百分比，要抄它的前提——哪一代卡、哪一种负载。

### 10.2.5 三套架构对照

| 维度 | AMD SEV-SNP | Intel TDX | Arm CCA / RME |
| --- | --- | --- | --- |
| 隔离实现 | 逐 VM 内存加密（AES-XTS）+ RMP 逐页反查 | TDX 模块 + PAMT 页状态机 + MKTME 私有 KeyID | PAS 标签 + GPT/GPC 硬件检查 |
| 防宿主机 remap/回放 | RMP 强校验，违规即终止 VM | 私有 KeyID + 页须经客户机 ACCEPT | GPF 异常，GPT 由 EL3 独占 |
| 逐页密码学完整性 | 有（RMP + 启动度量） | 1.0 以机密性为主，完整性集中在 SEAM 区与 TD 控制结构 | 依赖 PAS 归属与 RIM 度量 |
| 度量寄存器 | 启动度量（launch digest，SHA-384 GCTX） | MRTD + RTMR[0..3] | RIM（槽 0）+ REM[1..4] |
| 报告签名者 | VCEK（芯片 ID + TCB 派生），ARK→ASK→VCEK | TDREPORT（CPU MAC）→ QE 签 Quote（PCK 链） | RMM 出 EAT/CBOR token，平台密钥背书 |
| 参考值/证书服务 | AMD KDS | Intel SGX PCK CRL / TCB info / QE identity（DCAP） | 厂商平台验证密钥 + Arm token profile |
| 主机内核门槛 | KVM 支持 Linux 6.11 | KVM 支持 Linux 6.1x（2025） | TF-A/TF-RMM + 宿主机内核 6.x |
| 心智模型 | 「给 VM 一张硬件房产证」 | 「把 hypervisor 换成可度量的模块」 | 「给物理内存加世界标签」 |

## 10.3 远程证明与机密容器

### 10.3.1 度量链：谁度量谁，度量到哪里

硬件只提供「一个可签名的寄存器」，真正有意义的是**度量链**：启动时每一环把下一环度量进去，链条断裂处就是信任断裂处。三家命名不同，结构一致：

| 阶段 | AMD SEV-SNP | Intel TDX | Arm CCA | 典型落点 |
| --- | --- | --- | --- | --- |
| 硬件与固件自证 | 固件 + PSP 派生 VCEK | SEAM 加载并度量 TDX 模块 | EL3/Root 世界 + 厂商密钥 | 签名者身份 + TCB 版本 |
| 初始镜像（OVMF/GRUB） | launch digest（GCTX 逐页） | MRTD（`TDH.MR.EXTEND`→`FINALIZE`） | RIM（RMM 按描述符累加） | 「固件+引导」层 |
| 内核 / initrd / 内核命令行 | 固件把三者的 SHA-256 写进 `SNP_KERNEL_HASHES` 元数据页，该页按普通页进 GCTX | RTMR[1]（GRUB/kernel/initrd/cmdline 分层） | REM[1..2]（`RSI_MEASURE_EXTEND`） | 「客户机 OS 是什么」 |
| 运行期组件 | VMPL 策略页、SVSM | RTMR[2..3]（CoCo 用 `initdata` 与事件日志） | REM[3..4] | 「镜像/策略是什么」 |
| 加速器 | — | GPU 度量报告哈希 extend 进 RTMR | — | 「那张卡是什么」 |

**内核命令行必须在度量里**，这是本章与第 9 章快照话题的直接接口：命令行里能塞 `init=/bin/sh`，能关掉 IOMMU。只度量内核字节而不度量 `--append`，攻击面就退化成「宿主机可以挑启动方式」。CoCo 把这条经验固化成 `initdata`：一段部署方生成的 TOML/YAML，度量进寄存器，客户机启动后校验其哈希，与度量值不符的 initdata 一律拒绝服务——配置也被纳入证明，这是配置漂移（drift）在机密计算里的解法。

### 10.3.2 一次验证必须点头三件事

拿到证据（evidence）后，验证方（verifier）的判断分三段，缺一不可；实践里最常见的错误，是把第一段通过当成「验证通过」。

1. **签名与证书链有效**：签名能沿链验到厂商根（AMD ARK→ASK→VCEK；Intel PCK→Intel SGX Root CA；NVIDIA 设备 ID 证书→NVIDIA 根；Arm 平台验证密钥），且未过期、未被吊销（CRL）。这一步只回答「报告确实是这颗芯片签的」。
2. **度量等于参考值（reference value）**：报告度量与「你本来打算部署的那个镜像」的度量逐字段相等。参考值要么自己离线算（10.4 节 Lab 干的就是这件事），要么从**透明日志（Rekor 一类的 append-only 日志）**取构建期写入的值——后者公开可审计，避免「换镜像的同时换了参考值」。
3. **策略达标**：TCB 版本不低于要求（微码/模块打过补丁没有）、属性位正确（比如有没有被允许调试）、报告新鲜（`REPORT_DATA`/nonce 绑定本次会话，防重放）、且**GPU 证据在同一份 token 的声明里**。策略引擎按 RATS（Remote ATtestation procedureS）模型输出**结果 token**（CoCo 里是可承载业务声明的 EAR token，规则用 Rego 写）。

```mermaid
sequenceDiagram
    autonumber
    participant OP as 部署方 / 镜像构建
    participant TL as 透明日志（Rekor）
    participant CL as 客户机内证明方（attester: AA）
    participant HW as CPU TEE / GPU
    participant KBS as Key Broker Service + 策略引擎（Rego）
    participant REG as 镜像仓库

    OP->>TL: 构建时写入参考度量（镜像/固件/cmdline）
    CL->>HW: 索取报告，runtime data 绑定 nonce
    HW->>HW: 固件/模块用片内私钥签名<br/>（SEV 报告 / TD Quote / CCA token）
    Note over HW: GPU 场景：GPU 度量已 extend 进 RTMR
    HW-->>CL: 签名证据（evidence）+ 证书链
    CL->>CL: 把镜像度量 extend 进运行期度量槽
    CL->>KBS: POST /kbs/v0/auth（nonce）→ /kbs/v0/attest（evidence + runtime data）
    KBS->>TL: 拉取参考值
    KBS->>KBS: ①验签与证书链 ②度量比对 ③TCB/新鲜性/策略（Rego）
    KBS-->>CL: 通过 → 签发 EAR token；不通过 → 拒绝（默认拒绝）
    CL->>REG: 凭 token 换取仓库凭据 / 拉取并解密镜像层
    REG-->>CL: 密文镜像（宿主机全程只见密文）
    CL->>CL: 客户机内解密、验签（cosign），交付给 kata-agent
```

注意第 13–15 步的顺序：**先证明，再给凭据**。这与第 15 章的占位符令牌是同一范式——把「长期有效的秘密」换成「一次一验后按需下发的小秘密」，正是主线二（环境权限 → 最小授权）在机密计算里的落点。宿主机全程只搬运密文与证据：既读不到密钥，也无法伪造证据（伪造需要片内私钥）。

### 10.3.3 Confidential Containers：把 MicroVM 与证明拼成一条流水线

CoCo（Confidential Containers，CNCF 项目）不重新发明沙箱，而是**在第 9 章的 Kata 上换 runtime 并加证明**：Kata 提供「一个 Pod 一个 MicroVM」的遏制，机密运行时（QEMU/Cloud Hypervisor 的 `sev-snp-guest`/`tdx` 模式）提供加密与度量，客户机里的组件把证明接进容器流水线。

| 组件 | 位置 | 职责 |
| --- | --- | --- |
| `qemu` / `cloud-hypervisor` + 机密模式 | 宿主机 | 用硬件模式起 VM；它已不是可信方，只是搬运工 |
| attestation-agent（AA） | 客户机 | 取证据、扩展事件（`/aa/evidence?runtime_data=…`）、校验 initdata |
| confidential-data-hub（CDH）+ `cc_kbc` | 客户机 | 与 KBS 完成证明握手，取回密钥/凭据，充当 `ocicrypt` 的 keyprovider |
| image-rs | 客户机 | **guest-pull**：客户机直连仓库拉镜像、验 cosign 签名、解密层，宿主机的 containerd 不再参与镜像内容 |
| Trustee（KBS + AS + RVPS） | 集群外/独立信任域 | 验证证据、跑 Rego 策略、提供/校验参考值（含 Rekor 后端）、签 EAR token |
| `peer-pods` / RuntimeClass | Kubernetes | 把机密 VM 抽象成一种 RuntimeClass，调度与运维沿用 K8s 语义 |

其中 **guest-pull 是被低估的关键改动**。常规 Kata 由宿主机上的 containerd 拉好镜像再用 `virtio-fs` 透传——镜像内容对宿主机完全可见，等于「加密了内存，却把文件系统递了出去」。CoCo 改为客户机内 `image-rs` 直连 HTTPS 拉取，仓库凭据在证明通过后才由 KBS 下发，层解密也在客户机里做（`ocicrypt` 的 JWE 层），宿主机的 CRI 只看见密文层与元数据。签名策略（cosign 公钥或 `reject`/`insecureAcceptAnything`）同样在客户机内判定——**验证点必须在可信侧**，否则验证结果本身可被宿主机丢弃。

托管生态一句话现状：Azure 用 **Confidential Containers on AKS**（SEV-SNP 节点池 + Azure Attestation + 镜像参考值）产品化；Google 侧是 **Confidential GKE Nodes / Confidential Space**；口径都收敛到「Kata 类运行时 + 厂商证明服务 + 策略化验证」。**没有机密硬件也能跑通流程**：CoCo 提供 sample/软件 TEE 驱动，先把「取证 → 验证 → 放行密钥」的协议栈跑起来——这也是下一节 Lab 的退路。

## 10.4 动手实验：在任何一台开发机上复算 SEV-SNP 启动度量

**路线选择。** 本实验走**离线复算**：`sev-snp-measure` 是纯 Python 的度量计算器，不碰硬件指令，因此在 Apple Silicon 笔记本、没有 SEV 的旧 Xeon、甚至容器里都能跑。它算的正是**验证方要预测的那个值**——先算出「这套固件+内核+initrd+命令行该得到什么度量」，再拿它当参考值。有硬件时见 10.4.5/10.4.6。

> 诚实前提：本实验验证**度量的构造与敏感性**（输入变则度量必变、地址被绑进摘要），不验证硬件加密强度与签名链有效性——后者必须有芯片配合。

### 10.4.1 环境准备

```bash
# 依赖：Python 3.8+（仅用 hashlib/struct/uuid）、openssl、coreutils、GNU sed/awk
# 验证过的环境：macOS 15 + Python 3.9.6 + sev-snp-measure 0.0.12；
# Ubuntu 24.04 + Python 3.12 + 同一版本同样可复现（度量与主机 CPU 无关）
set -euo pipefail
mkdir -p ~/cclab && cd ~/cclab
python3 -m venv .venv && . .venv/bin/activate
pip install sev-snp-measure
sev-snp-measure --version   # 记下版本：不同版本的 VMSA 构造细节可能不同
```

### 10.4.2 摆出度量的输入：一个带 ASEV 元数据的固件桩

真实环境里 `--ovmf` 指向固件构建产物（如 AmdSev 的 `OVMF.fd`）。为在任何机器上可复现，下面的脚本**合成**一个 1 MiB 的 OVMF 桩，摆出度量真正关心的两处结构：尾部 **OVMF 页脚表**（重置块、元数据与内核摘要表的坐标）与 **`ASEV` 元数据**（逐段声明哪些 GPA 是安全内存/secrets/CPUID/内核摘要表）。

```python
#!/usr/bin/env python3
"""构造一个带 OVMF 表与 ASEV 元数据的最小 OVMF 桩（synthetic stub）。
真机环境请直接用固件构建产物（如 AmdSev 的 OVMF.fd）替换本桩。
"""
import struct, sys, uuid

OVMF_TABLE_FOOTER_GUID  = "96b582de-1fb2-45f7-baea-a366c55a082d"
SEV_HASH_TABLE_RV_GUID  = "7255371f-3a3b-4b04-927b-1da6efa8d454"
SEV_ES_RESET_BLOCK_GUID = "00f771de-1a7e-4fcb-890e-68c77e2fb44e"
OVMF_SEV_META_DATA_GUID = "dc886566-984a-4798-a75e-5585a7bf67cc"
SEC_MEM, SECRETS, CPUID, KERNEL_HASHES = 1, 2, 3, 0x10

def guid_le(s: str) -> bytes:
    return uuid.UUID("{" + s + "}").bytes_le

def entry(guid_str: str, data: bytes) -> bytes:
    # 页脚表自尾部向前解析：条目在缓冲区里是 [data][size][guid]，
    # size 覆盖 18 字节头（size 2 + guid 16）加上 data。
    return data + struct.pack("<H", 18 + len(data)) + guid_le(guid_str)

def main(out_path: str, size: int = 2 << 19) -> None:
    image = bytearray(b"\xff" * size)

    # 1. ASEV 元数据：告诉测量逻辑「哪些 GPA 属于什么性质的页」
    meta_off_from_end = 0x800                      # 相对镜像末尾的偏移
    meta_start = size - meta_off_from_end
    sections = [
        (0x00800000, 0x1000, SEC_MEM),         # 安全内存  -> zero pages
        (0x00810000, 0x1000, SECRETS),         # secrets 页
        (0x00820000, 0x1000, CPUID),           # cpuid 页
        (0x00830000, 0x1000, KERNEL_HASHES),   # kernel/initrd/cmdline 摘要表
    ]
    hdr  = b"ASEV" + struct.pack("<III", 16 + 12 * len(sections), 1, len(sections))
    body = b"".join(struct.pack("<III", gpa, sz, typ) for gpa, sz, typ in sections)
    image[meta_start:meta_start + len(hdr) + len(body)] = hdr + body

    # 2. 页脚表：固件把上面这些结构的坐标写在镜像尾部
    table  = entry(SEV_ES_RESET_BLOCK_GUID, struct.pack("<I", 0xFFFFFFF0))
    table += entry(OVMF_SEV_META_DATA_GUID, struct.pack("<I", meta_off_from_end))
    table += entry(SEV_HASH_TABLE_RV_GUID,  struct.pack("<Q", 0x00830000))
    footer = struct.pack("<H", 18 + len(table)) + guid_le(OVMF_TABLE_FOOTER_GUID)
    start = size - 32 - 18 - len(table)      # 页脚表结束于镜像末尾前 32 字节
    image[start:start + len(table)] = table
    image[size - 50:size - 32] = footer

    open(out_path, "wb").write(image)
    print(f"{out_path}: {size} bytes, image base GPA = {(1 << 32) - size:#x}")

if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2], 0) if len(sys.argv) > 2 else 2 << 19)
```

```bash
./mk_ovmf_stub.py ovmf-stub.fd
printf 'fake-bzImage-payload' > bzImage      # 度量只看字节，用假文件即可演示敏感性
printf 'fake-initrd-payload'  > initrd
# 输出：ovmf-stub.fd: 1048576 bytes, image base GPA = 0xfff00000
```

### 10.4.3 用官方工具算，再手算一遍对拍

```bash
# ① 只算固件度量（部署时它是最稳定的那一段，可单独固定住）
sev-snp-measure --mode snp:ovmf-hash --ovmf ovmf-stub.fd
# e720ca3986d91d97dfa9a6dc6952d0e9af7e44b54453258e8d9f5db5bd9e52f2b8e0f74f5cdf2d17826033d172085daf

# ② 完整启动度量：固件 + 元数据页 + 内核/initrd/命令行 + VMSA
sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Milan --vmm-type QEMU \
  --ovmf ovmf-stub.fd --kernel bzImage --initrd initrd \
  --append "console=ttyS0 reboot=k panic=1" --guest-features 0x1
# 5b9290cf36cd7d3b2a27a9e887b7a4bbd0a5943a5ba4f68c332c6cd5d33af7fd3948ccb3e4aef327d476f303d6a5f3f8

# ③ 复用①的固件度量：结果必须与②逐位相同（说明固件度量可独立缓存/固定）
sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Milan --vmm-type QEMU \
  --ovmf ovmf-stub.fd --snp-ovmf-hash e720ca3986d91d97dfa9a6dc6952d0e9af7e44b54453258e8d9f5db5bd9e52f2b8e0f74f5cdf2d17826033d172085daf \
  --kernel bzImage --initrd initrd --append "console=ttyS0 reboot=k panic=1" --guest-features 0x1
# 5b9290cf36cd7d3b2a27a9e887b7a4bbd0a5943a5ba4f68c332c6cd5d33af7fd3948ccb3e4aef327d476f303d6a5f3f8
```

再把更新式自己实现一遍，确认所谓「硬件级可信」的启动度量，全部秘密就是 112 字节的一次哈希串联：

```python
#!/usr/bin/env python3
"""不用任何厂商库，手工复算 SEV-SNP 启动度量的固件前缀（AMD SNP Firmware ABI #56860 §8.17.2）。"""
import hashlib, struct, sys

FOUR_GB, PAGE = 1 << 32, 4096
NORMAL = 1

def gctx_update(ld: bytes, page_type: int, gpa: int, content_hash: bytes) -> bytes:
    buf = ld + content_hash + struct.pack("<HBBBBBB", 0x70, page_type, 0, 0, 0, 0, 0) \
          + struct.pack("<Q", gpa)
    assert len(buf) == 112, len(buf)          # 48 摘要 + 48 页哈希 + 16 页描述
    return hashlib.sha384(buf).digest()

data = open(sys.argv[1], "rb").read()
gpa_base, ld = FOUR_GB - len(data), bytes(48)          # LD0 = 48 字节全 0
for off in range(0, len(data), PAGE):
    page = data[off:off + PAGE]
    ld = gctx_update(ld, NORMAL, gpa_base + off, hashlib.sha384(page).digest())
print("LD =", ld.hex())
```

```bash
./gctx_ovmf_hash.py ovmf-stub.fd
# LD = e720ca3986d91d97dfa9a6dc6952d0e9af7e44b54453258e8d9f5db5bd9e52f2b8e0f74f5cdf2d17826033d172085daf
# 与 ① 完全一致
```

### 10.4.4 两个必须亲眼看到的性质

**性质一：GPA 被绑进度量——即「宿主机 remap 会破坏度量」。** 同一段页内容，只把 GPA 从固件基址挪到 `0x1000`，第一步摘要就变了：

```bash
# gctx_one_step.sh：用 openssl 完成一次 GCTX 更新，证明 GPA/页类型被绑进度量
set -euo pipefail
ld0=$(printf '00%.0s' {1..48})                       # LD0 = 48 字节全 0
h=$(dd if=ovmf-stub.fd bs=4096 count=1 status=none | openssl dgst -sha384 -binary | xxd -p -c 64)

mk_info() {                                          # $1 = GPA
  printf '7000'                                      # page_info_len = 0x0070（小端）
  printf '01'                                        # page_type = 1（normal）
  printf '00000000'                                  # is_imi + VMPL3/2/1 权限位
  printf '00'                                        # 保留
  printf '%016x' "$1" | sed 's/../& /g' | awk '{for(i=NF;i>0;i--) printf "%s",$i}'
}

for gpa in 0xfff00000 0x00001000; do
  info=$(mk_info "$gpa")
  ld1=$(printf '%s%s%s' "$ld0" "$h" "$info" | xxd -r -p | openssl dgst -sha384 -hex | awk '{print $NF}')
  echo "GPA=$(printf '0x%016x' "$gpa")  LD1=$ld1"
done
# GPA=0x00000000fff00000  LD1=743f4d6da88cf77a044822e84964fafc4a256c93ae34c771922c4e6a302b67275f8f8bdb24946dfe61b6ae0cd6fafa02
# GPA=0x0000000000001000  LD1=40ac0ab4eec77b9ab09861a824fc2bc47ce641c3dededac037a91eaff09ec823665e001fe2765b49dc7244c5a9684463
```

**性质二：命令行改一个词，度量面目全非**——正是 10.3.1「cmdline 必须在度量里」的量化证据：

```bash
sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Milan --vmm-type QEMU \
  --ovmf ovmf-stub.fd --kernel bzImage --initrd initrd \
  --append "console=ttyS0 reboot=k panic=1 oops=panic" --guest-features 0x1
# ee7cbbecbde02de1871e8f560d1c8c2d3f30ef15995d7d14091da4b9ab9c7e5b1ca554b170692c655c88867282ab48e1  ← 与 ② 完全不同

# vCPU 数量也是度量输入（VMSA 页逐台进 GCTX），扩缩容会改变度量：
sev-snp-measure --mode snp --vcpus 4 --vcpu-type EPYC-Milan --vmm-type QEMU \
  --ovmf ovmf-stub.fd --kernel bzImage --initrd initrd \
  --append "console=ttyS0 reboot=k panic=1" --guest-features 0x1 --output-format base64
# mqMdtYlVDCEEYQRU5euXxyz1k1E8tq7HS5EAJ7M1EeixZDEcZFPjQ8Dhll9+r5wa
```

两条合起来读：**度量对配置多敏感，参考值运维就有多痛苦**。vCPU 数、机型（`--vcpu-type` 改的是 VMSA 里的 CPUID/签名）、命令行、固件小版本，每项都要一份参考值——所以生产上倾向固定机型与规格，把可变项赶进 `initdata`/RTMR 的运行期扩展。

**排错记录（本实验真实踩过）**：`--kernel` 与元数据不匹配时工具拒绝计算，报 `Error: Kernel specified but OVMF metadata doesn't include SNP_KERNEL_HASHES section`。含义即 10.3.1 表第三行——内核摘要需要 `SNP_KERNEL_HASHES` 元数据段承载，固件没声明就无法把内核/initrd/cmdline 纳入度量。真机上遇到它，多半用了不带 AmdSev 元数据的通用 `OVMF.fd`。

### 10.4.5 无硬件跑通验证器：把「证明 → 放行密钥」流程先立起来

上面解决的是「我知道怎么算」，还缺「验证方怎么判」。CoCo 的 sample TEE 驱动可在无机密硬件环境下跑通协议栈（**只用于验证流程与策略，不提供任何机密性**，官方文档同样声明）：

```bash
# 客户机侧（此处用普通 VM/容器代替）：AA 暴露 REST，runtime data 绑定本次 nonce
RD=$(openssl rand -hex 32)
curl -sS "http://127.0.0.1:8006/aa/evidence?runtime_data=${RD}" | tee evidence.json
curl -sS "http://127.0.0.1:8006/aa/token?runtime_data=${RD}"    # 需要已配置好 KBS 才有结果

# 验证侧（Trustee 的 KBS 协议，三步：拿 nonce → 交证据 → 取资源）
NONCE=$(curl -sS -X POST "$KBS/kbs/v0/auth" -d '{"nonce":null}' | jq -r .nonce)
curl -sS -X POST "$KBS/kbs/v0/attest" \
  -d "{\"tee_pub_key\":{...},\"evidence\":$(jq -c . evidence.json),\"runtime_data\":\"${RD}\"}" \
  | jq -r .token                      # 通过才有 EAR token；策略不满足直接 4xx

# 用 token 换密钥/仓库凭据 —— 宿主机全程看不到明文密钥
curl -sS -H "Authorization: Bearer $TOKEN" "$KBS/kbs/v0/resource/default/weight/aes-key"
```

参考值与策略的思路，用 cosign 的心智模型最贴切（以下命令为**示意**，只表达验证顺序，非某个工具的准确 CLI）：

```bash
# 示意：cosign 风格的「验签 + 比对参考值 + 策略判定」三段验证
cosign verify --key cosign.pub "$IMAGE"                  # ① 供应链身份：谁构建的
coco-reference extract "$IMAGE" | tee rv.json            # ② 构建期算出的度量（写入 Rekor）
attester-verify --evidence evidence.json \
                --reference rv.json \
                --policy  'input.measurement == reference.launch_digest
                           and input.tcb.tee_tcb_splm >= 0x0300002F
                           and input.report_data == nonce' \
                --out ear.token                          # ③ 度量比对 + TCB 下限 + 新鲜性
# 任一段失败即整体拒绝；「验签成功」永远不等于「可以放行」
```

### 10.4.6 有硬件时：真机对拍与共享窗口观测

以下命令需要对应 CPU/固件（EPYC Milan+，或 Sapphire Rapids+ 且主机内核达到相应门槛：AMD 线 ≥6.11，Intel TDX 线为 2025 年后的发行版内核），且**必须由有 root 的运维在专用机器上执行**——这里的讽刺是：跑机密计算实验的前提，是先完全信任这台宿主机。

```bash
# SEV-SNP：QEMU 起客户机，并把离线算出的度量当作验收基线（示意，参数随 QEMU 版本变化）
sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Genoa --vmm-type QEMU \
  --ovmf /usr/share/OVMF/OVMF.fd --kernel vmlinuz --initrd initrd.img \
  --append "console=ttyS0" --guest-features 0x1
qemu-system-x86_64 -object sev-snp-guest,id=sev0,policy=0x3033,cbitpos=51,reduced-phys-bits=1 \
  -machine confidential-guest-support=sev0,cvm=on ...
# 进客户机后索取报告，与上面离线值比对（报告字段 MEASUREMENT 应逐位相等）
openssl rand 64 > req.bin   # report 需要一个 64 字节的请求文件，其内容会写进报告的 REPORT_DATA 字段
./snpguest report ./report.bin req.bin --vmpl 0   # 也可用 --random 让 snpguest 自行生成请求数据
openssl base64 -in report.bin -out report.b64    # 交给 verifier 的就是这坨

# Intel TDX：QEMU + TDX 模块，Quote 由 QGS 生成（示意）
qemu-system-x86_64 -object tdx-guest,id=tdx,quote-generation-service=vsock:2:4050 \
  -machine memory-encryption=tdx,cvm=on ...
# 客户机内：/dev/tdx-guest 只暴露 TDX_CMD_GET_REPORT0（Linux ≥ 6.2）；
# Quote 自 6.7 起经 TSM configfs（/sys/kernel/config/tsm/report）取回

# 共享窗口的可观测证据：受限 DMA 的跳板缓冲区确实被大量使用
cat /sys/kernel/debug/swiotlb/io_tlb_used /sys/kernel/debug/swiotlb/io_tlb_nslabs
# 该池里的页在宿主机眼里是明文 —— 10.1.4 的两条纪律在这里变成一行命令
```

## 10.5 事故复盘：Plundervolt——电压能把「硬件保证」打成一句话

本章反复说「硬件保证」，就必须回答：**这些保证在什么条件下会失效**。最干净的一课来自 Intel SGX——本章三家之外最早进生产的 TEE 特性。

**时间线**

| 时间 | 事件 |
| --- | --- |
| 2019-06-07 | Murdock、Garcia、Oswald、Van Bulck、Gruss、Piessens 向 Intel 报告：软件降压可破坏 SGX 飞地内的计算完整性 |
| 2019-12-10 | Intel 公开披露，编号 CVE-2019-11157 / INTEL-SA-00289，发布微码更新（配合 BIOS）关闭电压调节接口 |
| 2020-05 | 论文 *Plundervolt* 发表于 IEEE S&P 2020 |
| 2020-08 | V0LTpwn（USENIX Security 2020）证明同一手法在一般 x86 模式下也能破坏完整性 |

**机制**。CPU 的动态调压接口（部分平台上的隐藏 MSR `0x150`）本为超频/节能而设，写入负电压偏移即可让核心长期欠压。作者的打法是：先在飞地外把电压压到临界点，再由**攻击者控制的宿主机代码**掐准 `EENTER` 的时刻，把电压跌落压在飞地内若干条指令上。结果不是崩溃，而是**静默的计算错误**——同样的输入得到错误输出，而飞地的内存保护、加密、度量全部照常工作：被篡改的是运算，不是内存。作者攻破的具体目标全是密码运算：飞地内的 ECDSA 签名（`sgx_ecdsa_sign`）、RSA-CRT 私钥运算（一次故障输出即可用 `gcd` 反推出密钥因子）、以及 AES-GCM 的 MAC。最要命的是签名类目标：连「给证明报告签名」路径上的乘法都能被扰动，信任链根端就不再可靠。

**根因**不是某行代码写错，而是**攻击面归类错了**：SGX 的威胁模型排除物理与模拟攻击，于是把电压调节接口归入「运维/超频功能」，视为低危的本地特权接口；可 SGX 的威胁模型**恰恰要求把 OS 假定完全不可信**，而写这个 MSR 只要本地特权。两处模型的差集就是这条攻击路径。修复方式也印证了这点：Intel 无法在 SGX 语义内修复（飞地管不了 OS 写 MSR），只能用微码**取消这个接口**——收缩攻击面，而非修 bug。

**同期另两类「TEE 被逻辑攻破」的案例**，机制不同，教训同源：

- **Load Value Injection（LVI，CVE-2020-0551 / INTEL-SA-00334，2020-03-10）**：非特权侧先把 L1D 缓存行填成攻击者选定的值，再触发飞地内异常/中断；飞地在异步事件返回时的加载可能命中那条被污染的缓存行，于是「攻击者写、飞地读」这条跨边界数据流被打开。它不违反任何内存保护规则，违反的是「飞地的秘密出不去」。Intel 的缓解（进出飞地冲刷 L1D、调整可疑加载）代价高昂，对「仅以屏蔽内存内容为目的」的用法保护有限——这是设计层面的隔离缺口，不是实现漏洞。
- **瞬态执行类**：ZombieLoad 等（2019，RIDL/Fallout 家族）用 TSX 事务的乱码执行把飞地数据搬进攻击者寄存器，事务回滚也撤不回已落到缓存/寄存器的数据；SgxPectre（EuroS&P 2019，期刊扩展版 2020）更进一步，直接利用**飞地内程序自己的** Spectre v1 gadget 泄密钥。缓解（关 TSX、关 SMT、序列化指令）都在性能上收税。

**对『硬件 ≠ 数学证明』的三点启示**：

1. **度量只覆盖「字节是什么」，不覆盖「计算做对没有」。** Plundervolt 里度量值正常、签名结构合法，但签名值与密钥已被故障改变。把「证明通过」等同于「结果可信」的设计都缺一道：关键计算要有冗余或校验（配对验证、双算比对）。
2. **信任边界的强度取决于最容易被归错类的那个接口。** 电压 MSR、`/dev/mem`、共享内存页、内核里的 GPU 驱动，都是「历史上被认为是运维/性能接口」的东西。做威胁模型时值得专门问一遍：**哪些接口的权限假设与最坏假设不一致？**
3. **TEE 不撤销纵深防御。** 客户机里依然要 seccomp（第 4 章）、egress 白名单（第 15 章）、最小权限（第 3 章）；反过来也成立——第 9 章的 MicroVM 加固在 TEE 里依然必要，因为宿主机不可信 ≠ 客户机内的应用不可破。

## 架构权衡与选型建议

| 你的处境 | 建议 | 理由 |
| --- | --- | --- |
| 模型权重/微调数据租公有云 GPU，客户是强合规行业 | 上机密 VM + 机密 GPU（SEV-SNP/TDX + H100 CC），并把参考值写进透明日志 | 唯一能向第三方**举证**「宿主机看不到」的方案；GPU 是权重所在，CPU TEE 单独上等于没上 |
| 多租户跑不可信代码（第 17 章那类 Agent 沙箱、代码执行） | **不要**为此上机密计算，Firecracker/Cloud Hypervisor + 加固足够 | 威胁模型是「租户害宿主机」而非反之；TEE 只添冷启动与参考值运维成本 |
| 需要「可审计执行」但不需要保密（合规取证、审计轨迹） | 用第 18 章的哈希链/执行收据，成本远低于 TEE | 你要的是可证明性的「记录」部分，不是加密部分 |
| 交互式低并发推理、频繁小对象 H2D/D2H 的 Agent 工作负载 | 先测边界开销再决定；必要时接受开销或把边界批量化 | 加密通路吞吐上限与跳板缓冲区拷贝在低 batch 下最伤（10.2.4） |
| 多卡训练（大 NVLink/IB 域、吞吐优先） | 现阶段不适合 CC 模式 | 机密域等于一个 NVLink 分区，拓扑受限、性能税明显 |
| 需要频繁扩缩容/快照复用的 Agent 会话 | 把可变项从启动度量里搬出去（固定机型规格，配置走 `initdata`/RTMR 扩展） | vCPU 数、机型、命令行都会改度量（10.4.4），否则参考值矩阵会爆炸 |
| 只是想让「内存加密」听起来更高级 | 别上；先把第 6 章的加固清单做完 | 多数「需要 TEE」的需求其实是 `--privileged` 与镜像供应链没管住 |

三条「明确不该用」的判据，比上面的场景表更值得贴在墙上：

1. **你的秘密会流经共享窗口**（驱动把明文写进 bounce buffer、把密钥塞进命令行、把 token 打进日志）——这时 TEE 给的安全感全是假的。
2. **你没有能力维护参考值**。参考值随每次固件/内核/镜像构建而变；没有 CI 侧的度量生成与透明日志，你最终会把策略写成 `allow = true`。
3. **你把远程证明当授权系统用**。证明回答「这是不是那台/那个镜像」，不回答「这个用户能不能拿这份数据」——后者仍是第 15 章的令牌与策略问题。

放回全书坐标：机密计算没有让隔离「更强」，而是让它**可被证明**——同一套 Kata MicroVM 加上 SNP/TDX 与证明之后，交付物从「我们做了这些加固」变成「这是证据，你自己验」。第 18 章的哈希链记录「发生了什么」，本章的签名报告声明「运行在什么之上」。

## 本章小结

- **信任模型反转是本章的根本变化**：攻击者集合加入了宿主机 root 与 VMM，密钥必须来自片上信任根，宿主机软件移出信任基；前九章的机制不作废，而是整体搬进客户机内部继续工作。
- **三家三种哲学**：AMD 用 RMP 逐页反查（房产证模型，完整性最强，KVM 6.11）；Intel 把可信逻辑做成 SEAM 里的 TDX 模块 + 私有 KeyID（模块模型，1.0 以机密性为主，主机侧支持 2025 年才进主线）；Arm 用 PAS 标签 + GPT/GPC 硬拦截（世界标签模型）。机密 GPU 是 SPDM 认证 + IDE/跳板缓冲区 + 度量并入 CPU 报告的拼接信任链。
- **共享窗口是设计后果，不是 bug**：C-bit 清零页、virtqueue、`swiotlb` 池对宿主机永远是明文且可篡改；机密性靠「出边界前已加密」，完整性靠「Guest 侧一律校验」。
- **启动度量 = 逐页 SHA-384 串联，且 GPA 被绑进摘要**：10.4 节在无机密硬件的开发机上算出了与工具逐位一致的值，并看到「换 GPA 变」「命令行改一个词变」「vCPU 数变」。
- **验证三件事缺一不可**：签名链有效、度量等于参考值、策略（TCB 下限 + nonce 新鲜性 + 属性位）达标；缺第二段等于把别人的合法报告当通行证，缺第三段等于把过期微码的机器放进生产。
- **CoCo 是组合拳**：Kata（遏制）+ 硬件模式（加密与度量）+ AA/CDH/image-rs/Trustee（可证明性、guest-pull、先证明后发凭据），配置也纳入度量（`initdata`）。
- **硬件≠数学证明**：Plundervolt 证明「度量正确」与「计算正确」是两件事，LVI 与瞬态执行漏洞证明微架构数据流可绕过隔离语义。纵深防御不因上 TEE 而撤销。

**下一章预告**：本章把不可信的一侧推到物理硬件边界，第 11 章则走向另一个极端——**不依赖任何硬件特权**，用指令级约束（软件故障隔离 SFI、MPK/PKU、MTE、PAC）与进程级分权，把人类工程史上最复杂的沙箱——Chromium 多进程架构与站点隔离——拆开给你看，并回答一个现实问题：给 AI Agent 开放一个无头浏览器，究竟该包几层。

## 延伸阅读

- **AMD *SEV-SNP Firmware ABI Specification*（发布号 56860）**：`SNP_LAUNCH_START/UPDATE/FINISH`、GCTX 与 §8.17.2 的 `PAGE_INFO` 布局、`SNP_GUEST_REQUEST` 报告——10.4 的更新式即出自此处；顺带读 guest policy 位（含 `MEM_AES_256_XTS`）。
- **Intel *TDX Module Base Architecture Specification*（348549）与 TDX 白皮书**：SEAM/SEAMRR、KeyID 分区与 `PCONFIG` 限制、PAMT 页状态机与 `TDH.MR.*`/`TDG.MR.*` 的分工，理解「宿主机只能通过模块干活」的必读件。
- **Arm *Realm Management Monitor Specification*（DEN0137）+ RME 固件接口文档**：RIM/REM 度量槽、RMI/RSI 调用集、`RMI_GRANULE_DELEGATE` 与 GPT/GPF；再配 draft-ffm-rats-cca-token 看 token profile。
- **NVIDIA *Confidential Compute on NVIDIA Hopper H100* 白皮书（WP-11459）**：SPDM 会话建立、IDE 与加密跳板缓冲区、加密通路吞吐上限；想读顺一些可先看 ACM Queue 的 *Creating the First Confidential GPUs*（2023）。
- **Murdock, Garcia, Oswald, Van Bulck, Gruss, Piessens, *Plundervolt: Software-based Fault Injection Attacks against Intel SGX*, IEEE S&P 2020**：故障注入如何静默改变飞地内密码运算，以及为何只能靠取消接口来修。
- **Van Bulck, Minkin, Moghimi, Schwarz, Lipp 等, *Load Value Injection*, IEEE S&P 2020（CVE-2020-0551）**：跨 enclave 边界的 L1 值注入，最好的「隔离语义 vs. 微架构现实」教材。RATS 参考模型见 RFC 9334。
- **`virtee/sev-snp-measure` 源码**（`gctx.py` 仅百来行）与 **confidential-containers/guest-components**（attestation-agent、confidential-data-hub、image-rs）：前者是本章 Lab 的参照实现，后者是机密容器流水线的真实代码；配 confidentialcontainers.org 文档看组件边界。

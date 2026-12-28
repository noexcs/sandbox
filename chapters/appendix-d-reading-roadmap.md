# 附录 D 经典论文、规范与开源项目阅读路线图

> 按「奠基理论 → 各家族核心系统 → 现代规范与工程实践 → AI 时代新威胁」组织。每条给出**读什么、读哪几节、为什么**。🔁 标记者为反复精读项。

## D.1 奠基论文（按年代）

| 年份 | 论文 / 作者 | 读什么 | 关联章节 |
| :--- | :--- | :--- | :--- |
| 1966 | *Programming Semantics for Multiprogrammed Computations*（Dennis & Van Horn） | 能力安全（capability）的起源概念：以对象句柄而非全局名字授权 | 1、13 |
| 1974 | 🔁 *Protection*（Lampson，ACM SIGOPS Operating Systems Review 8(1)） | 访问矩阵模型与保护域：现代访问控制理论起点（同名的 *Protection in Operating Systems* 是下一条 HRU 论文） | 1 |
| 1975 | 🔁 *The Protection of Information in Computer Systems*（Saltzer & Schroeder） | 八大设计原则：经济机制、全中介、最小权限、开放设计、最小特权心理……逐条对应到今天 | 1、5、15 |
| 1976 | *Protection in Operating Systems*（Harrison, Ruzzo & Ullman，CACM） | 把保护矩阵形式化后证明其安全性判定不可解——"策略能否被算法验证"的边界 | 1 |
| 1988 | 🔁 *The Confused Deputy*（Norm Hardy） | 权限混淆的精确构造与「capability 传递」解药；理解 MCP/代理鉴权必读 | 1、13、15 |
| 1993 | *Efficient Software-Based Fault Isolation*（Wahbe, Lucco, Anderson, Graham） | SFI 原始思想：指令重写 + 地址掩码；今天 Wasm/V8/NaCl 的祖先 | 11、13 |
| 2005 | *The Sorcerer's Apprentice*（Halderman 等，IEEE Security & Privacy Magazine） | 环境权限（ambient authority）在计划任务中的失控——Ambient 危害的经典 | 1、15 |
| 2006 | 🔁 *Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control*（Mark S. Miller，博士论文） | POLA 的完整论证、E 语言能力模型、与「对象能力」的严格定义 | 1、13 |
| 2009 | *seL4: Formal Verification of an OS Kernel*（Klein 等，SOSP 2009） | 机器可检验的功能正确性证明；验证成本与「假设边界」（2010 CACM 为综述版） | 21 |
| 2017 | *Hyperkernel: Push-Button Verification of an OS Kernel*（Nelson 等，SOSP） | 复用 x86 硬件隔离 + SMT 一键验证的极简内核，小 TCB 验证模板 | 21 |
| 2020 | 🔁 *Firecracker: Lightweight Virtualization for Serverless Applications*（Agache 等，NSDI 2020） | MicroVM 设计目标、jailer 纵深、冷启动/密度数据口径 | 8、9 |
| 2021 | *Доверяй, но проверяй: SFI Safety for Native-Compiled Wasm*（VeriWasm，Johnson 等，NDSS） | 对编译后的 Wasm 原生二进制出具 SFI 隔离证明，Fastly 生产部署 | 21 |

## D.2 系统实现类论文（读懂一个家族）

- **gVisor**：官方设计文档 *The gVisor API Manual* 与 blog《The gVisor open source sandbox》。读 Sentry/Gofer/netstack 的职责切分与平台（ptrace→KVM→systrap）演进。→ 第 7 章
- **KVM**：*kvm: the Linux Virtual Machine Monitor*（Kivity、Kamay、Laor、Lublin、Liguori，Linux Symposium 2007）+ 内核 `Documentation/virt/kvm/api.rst`。读 VMCS/VM-Exit 与 `KVM_RUN` 循环。→ 第 8 章
- **VirtIO**：*VirtIO: Towards the Integration of I/O Virtualization* 与 OASIS VirtIO 1.x 规范第 2 章（split/packed virtqueue）。→ 第 8 章
- **Chromium**：Chromium Security 设计文档（Sandbox Design、Site Isolation、V8 Sandbox 系列 blog）。读「目标进程零权限 + Broker 中介 + IPC 强类型」。→ 第 11 章
- **V8**：V8 Security blog《Sandboxing in V8 and beyond》《On "danger V8"》。读 V8 Sandbox 如何把引擎 RCE 降级为受限读写。→ 第 12 章
- **CHERI**：*The CHERI capability model: Revisiting RISC in an age of risk*（Woodruff 等，ISCA 2014）；工程口径续读 *CHERI: A Hybrid Capability-System Architecture for Scalable Software Compartmentalization*（Watson 等，IEEE S&P 2015）+ Morello 平台文档。→ 第 21 章
- **侧信道**：*Spectre Attacks*（Kocher 等）、*Meltdown*（Lipp 等）、*L1TF/Foreshadow*、*Downfall*（Moghimi 等，USENIX Security 2023）。各读 threat model 与缓解章节。→ 第 20 章

## D.3 核心规范（工程必读）

| 规范 | 关键部分 | 关联 |
| :--- | :--- | :--- |
| OCI Runtime Specification | `config.json` 安全字段：`linux.namespaces`、`uidMappings`、`capabilities`、`seccomp`、`maskedPaths`、`readonlyPaths`、`resources` | 3、6 |
| Linux `man-pages` | `namespaces(7)`、`user_namespaces(7)`、`cgroups(7)`、`seccomp_unotify(2)`、`landlock_*` | 3、4、附录 B |
| Landlock 内核文档 | `Documentation/userspace-api/landlock.rst` + ABI 版本表 | 4 |
| WASI Preview 2 / 0.2 | WASI `filesystem`、`sockets`、`http`、`io` 的预打开/能力模型 | 13 |
| WebAssembly Component Model / WIT | `canonical-abi`（lift/lower）、`wasi:http/*` handler 接口 | 13 |
| VirtIO 1.2 | virtqueue 布局、MMIO/PCI transport | 8 |

## D.4 开源项目（按「先跑起来再读源码」排序）

- **Bubblewrap（`bwrap`）**：最小无 SUID 隔离引擎。读 `bubblewrap.c` 里 namespace 组装与 bind mount 顺序。→ 第 5 章
- **runc**：读 `specconv`/`createLinux` 路径与 CVE-2024-21626 修复 commit（fd 泄漏 closeFrom）。→ 第 6 章
- **gVisor**：读 `runsc` 启动、`pkg/sentry` syscall 表、`gofer` 9P/LISAFS。→ 第 7 章
- **Firecracker**：读 `vmm` 主循环、`jailer` 的 chroot/cgroup/seccomp 组装、`snapshot` 模块。→ 第 9 章
- **Cloud Hypervisor**：读 `vm-virtio`/`vm-device`、`vfio`/热插拔。→ 第 9 章
- **Kata Containers**：读 `runtime-rs`/virtcontainers、`agent`、`virtio-fs` 集成。→ 第 9 章
- **rust-vmm**：`kvm-ioctls`、`vm-memory`、`virtio-queue`——现代 VMM 的乐高块。→ 第 8 章
- **Wasmtime**：读 `cranelift` 编译流、`InstancePre`/pooling allocator、`fuel`/`epoch` 中断、`wasi-common` 预打开。→ 第 13 章
- **kubernetes-sigs/agent-sandbox**：读 `SandboxTemplate`/`SandboxClaim` CRD 与控制器生命周期。→ 第 16、17 章
- **Landlock（`landlock` crate / sandboxer 示例）**：读 ruleset 构建与 ABI 探测。→ 第 4、19 章
- **Falco / Tetragon**：读 syscall-event 规则 DSL 与 eBPF 探针挂载。→ 第 18 章

## D.5 AI 时代新威胁（持续跟踪，时效性强）

- OWASP *Top 10 for LLM Applications*（尤其 LLM01 提示注入、LLM06 过度代理——2023 版编号 LLM08）。
- Simon Willison 关于 **Prompt Injection** 与「**lethal trifecta**（私有数据 + 不可信内容 + 对外通信通道）」的系列文章。→ 第 2、15、20 章
- OpenAI《**Codex** 长任务 / 沙箱逃逸》与 Anthropic《Claude Code 沙箱》类**官方博客**（逃逸与隔离实践一手来源）。→ 第 17、20 章
- 恶意 **MCP server / 工具生态** 安全研究报告（供应链 + 间接注入）。→ 第 2、13、20 章
- NVIDIA *Confidential Computing* 白皮书与远程证明（RIM/SPDM）文档。→ 第 10 章

## D.6 三条阅读路线（按目标）

- **打地基（2 周）**：Saltzer&Schroeder → Miller POLA → `namespaces(7)`/`cgroups(7)`/`seccomp_unotify(2)` → 第 3/4 章实验全跑一遍。
- **上生产（1 周）**：Firecracker 论文 → OCI Runtime Spec 安全字段 → 附录 C 清单 → 第 15/17/19 章。
- **看前沿（随时）**：CHERI/Morello → seL4/Hyperkernel/VeriWasm → Agent-Native OS → OWASP LLM Top 10 + lethal trifecta。

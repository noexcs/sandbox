# 全书总览（章节作者必读）

**书名**：《沙箱系统设计与实现：从操作系统原语到 AI Agent 安全执行环境》

**定位**：兼具系统底层深度与 AI Agent 时代工程前沿的沙箱技术专著，对标 DDIA / CS:APP / Systems Performance 的体系化水准。读者具备 OS 基础与 Linux 开发经验。

## 三条贯穿主线（每章在相应位置呼应，勿空喊口号）

1. **隔离光谱（Isolation Spectrum）**：共享宿主机内核程度 ↔ 攻击面 ↔ 冷启动 ↔ 资源开销的根本权衡。第 1 章建立坐标系，第 17 章收敛为选型矩阵。
2. **权限范式转移**：环境权限（Ambient Authority）→ 基于能力的最小授权（POLA）。第 1 章立论；第 4/13/15 章分别给出机制例证（Landlock 能力堆叠、WASI 能力导入、占位符令牌代理）。
3. **遏制与可证明性（Containment vs. Proof）**：遏制=不破坏宿主机；证明=可审计/可回放/可验证执行轨迹。第 2/18 章展开，第 10/18 章给密码学证明。

## 八篇 21 章地图与「主责」分工

| 章 | 标题 | 主责领域（其他章引用勿重复展开） |
| --- | --- | --- |
| 01 | 沙箱的本质 | 隔离光谱、安全理论（最小权限/POLA/困惑代理人/能力安全）、遏制 vs 证明、演进史 |
| 02 | 威胁模型与攻击面建模 | 威胁模型方法论、AI 新威胁（提示注入/MCP）、攻击面分层、四类失效模式、纵深防御与 TCB |
| 03 | Namespaces / Cgroups / Capabilities | 八大 Namespace、clone/unshare/setns、pivot_root、Cgroups v2、PSI、五大能力集、NO_NEW_PRIVS |
| 04 | seccomp / Landlock / LSM | seccomp-bpf、unotify、TOCTOU/pidfd、Landlock ABI、AppArmor/SELinux/KRSI |
| 05 | 跨平台本地沙箱 | bwrap/nsjail/Firejail、macOS Seatbelt/App Sandbox/Virtualization.framework、Windows 受限令牌/Job Object/AppContainer、本地 Agent Harness |
| 06 | OCI 容器真相 | 容器≠强沙箱、OCI Spec 安全字段、runc/crun 链路、OverlayFS、Rootless、Sysbox、加固清单、CVE-2024-21626 |
| 07 | gVisor | 用户态内核范式、Sentry/Gofer/runsc、ptrace→KVM→Systrap、netstack、nvproxy、快照 |
| 08 | 硬件虚拟化与精简 VMM | VT-x/AMD-V/ARM EL2、EPT/NPT、VM-Entry/Exit、KVM API、VirtIO、rust-vmm |
| 09 | MicroVM 三巨头与快照 | Firecracker 全解、jailer、Cloud Hypervisor、libkrun、Kata、快照/恢复、userfaultfd 按需分页、快照安全陷阱 |
| 10 | 机密计算 TEE | 信任边界倒置、SEV-SNP/TDX/CCA、机密 GPU、远程证明、CoCo |
| 11 | SFI 与 Chromium | SFI/MPK/MTE/PAC、Chromium 多进程/站点隔离/Mojo/V8 Sandbox、Computer-Use Agent 浏览器隔离 |
| 12 | V8 Isolates | 进程内隔离、Workers/Deno 分层、JIT 漏洞与 Spectre 博弈、计时器模糊化、选型边界 |
| 13 | Wasm / WASI / 组件模型 | 线性内存+护栏页、CFI、Fuel/Epoch、WASI 预打开目录、WIT/组件模型、Wasmtime/WasmEdge/wasmCloud |
| 14 | 文件系统与快照 | CoW 选型、virtio-fs/9P/FUSE 陷阱、镜像按需加载（eStargz/Nydus）、检查点树、Project Quota |
| 15 | 网络与凭证 | 出站即边界、veth/TAP/bridge/CNI、slirp4netns/gvproxy/pasta、eBPF/XDP、egress 白名单、MITM/SNI、占位符令牌零密钥 |
| 16 | 高密度调度 | 指标体系与基准方法论、暖池、气球/KSM 侧信道禁忌、Scale-to-Zero、RuntimeClass、agent-sandbox CRD |
| 17 | Agent 沙箱选型 | 五类负载拆解、决策树与五家族矩阵、混合隔离、托管平台解剖（E2B/Modal/Daytona 等） |
| 18 | 可观测性与证明 | 宿主机侧 eBPF 遥测、异常检测与熔断、审计取证、哈希链与执行收据 |
| 19 | Mini-Sandbox 综合实战 | 声明式策略、四模块引擎、SandboxDriver 可插拔后端、红队验收套件 |
| 20 | 攻防复盘 | 容器逃逸链、runc/内核漏洞、VMM/gVisor 漏洞、侧信道、AI 时代真实事件 |
| 21 | 未来 | CHERI/Morello、seL4/Hyperkernel/VeriWasm 形式化验证、Agent-Native OS 构想 |

## 全书衔接规则

- 第 1 章末尾预告第 2 章；此后每章小结带一行下一章预告，由下一章开篇自然承接（不要每章都重述全书结构）。
- 实验环境默认：Ubuntu 24.04 / Linux 6.8+（除章内特别说明），非特权可用为默认目标。
- 平台差异：默认 Linux x86_64；ARM64（Apple Silicon / Graviton）差异需时注明。
- 第 19 章是全书包收口：允许调用前面任何章的概念，用链接引用。

# 沙箱系统设计与实现：从操作系统原语到 AI Agent 安全执行环境

> 一部面向系统工程师、云原生与安全架构师、AI Agent 平台开发者的沙箱技术专著：
> 从 Linux 内核原语讲到 MicroVM 与机密计算，从 1975 年的最小权限原则讲到自主智能体的执行环境治理。
> 全书 21 章 + 5 附录，约 20 万中文字符，每章含可复现实验、真实 CVE 复盘与选型结论。

## 三条主线

1. **隔离光谱（Isolation Spectrum）**——共享内核程度、攻击面、冷启动、开销的四维权衡；
2. **权限范式转移**——从环境权限（Ambient Authority）到能力安全（Capability-Based Security）；
3. **遏制与可证明性（Containment vs. Proof）**——不破坏宿主机之外，还要可审计、可回放、可证明。

## 目录

### 第一篇 理论基石与安全模型
- [第 1 章 沙箱的本质——从莱斯定理到「遏制」与「可证明性」](chapters/ch01-nature-of-sandbox.md)
- [第 2 章 威胁模型与攻击面建模](chapters/ch02-threat-modeling.md)

### 第二篇 操作系统级沙箱原语
- [第 3 章 Linux 进程隔离基石——Namespaces、Cgroups 与 Capabilities](chapters/ch03-namespaces-cgroups-capabilities.md)
- [第 4 章 系统调用拦截与细粒度访问控制——seccomp、Landlock 与 LSM](chapters/ch04-seccomp-landlock-lsm.md)
- [第 5 章 跨平台本地进程沙箱——macOS、Windows 与轻量封装工具](chapters/ch05-cross-platform-local-sandbox.md)

### 第三篇 容器与用户态内核沙箱
- [第 6 章 OCI 容器的隔离真相与加固实践](chapters/ch06-oci-container-hardening.md)
- [第 7 章 用户态内核与系统调用拦截——gVisor 深度剖析](chapters/ch07-gvisor-userspace-kernel.md)

### 第四篇 硬件虚拟化与 MicroVM 沙箱
- [第 8 章 硬件虚拟化底层原理与精简 VMM 设计](chapters/ch08-hardware-virtualization-kvm.md)
- [第 9 章 MicroVM 架构与核心实现——Firecracker、Cloud Hypervisor 与 Kata Containers](chapters/ch09-microvm-firecracker-kata.md)
- [第 10 章 机密计算与硬件级可信沙箱（TEE & Confidential Computing）](chapters/ch10-tee-confidential-computing.md)

### 第五篇 语言运行时、浏览器与 WebAssembly 沙箱
- [第 11 章 软件故障隔离（SFI）与浏览器多进程沙箱架构](chapters/ch11-sfi-chromium-sandbox.md)
- [第 12 章 V8 Isolates 与边缘函数沙箱](chapters/ch12-v8-isolates-edge-sandbox.md)
- [第 13 章 WebAssembly（Wasm）、WASI 与基于能力的组件模型](chapters/ch13-wasm-wasi-component-model.md)

### 第六篇 沙箱核心子系统工程设计
- [第 14 章 文件系统、存储快照与状态持久化](chapters/ch14-filesystem-snapshots.md)
- [第 15 章 网络隔离、出站控制与零信任代理](chapters/ch15-network-egress-zero-trust.md)
- [第 16 章 性能、调度与高密度多租户编排](chapters/ch16-density-scheduling-k8s.md)

### 第七篇 AI Agent 时代的沙箱架构与实战
- [第 17 章 AI Agent 沙箱全景架构与选型决策框架](chapters/ch17-agent-sandbox-architecture.md)
- [第 18 章 沙箱可观测性、审计取证与行为证明](chapters/ch18-observability-audit-proof.md)
- [第 19 章 从零手写一个生产级 Mini-Sandbox（综合实战项目）](chapters/ch19-mini-sandbox.md)

### 第八篇 攻防对抗、经典逃逸复盘与未来演进
- [第 20 章 沙箱攻防红蓝对抗与经典逃逸案例全解析](chapters/ch20-offense-defense-escapes.md)
- [第 21 章 沙箱的未来——硬件演进、形式化验证与自主智能体安全](chapters/ch21-future-directions.md)

### 附录
- [附录 A 主流沙箱技术全景对比速查表](chapters/appendix-a-comparison.md)
- [附录 B Linux 沙箱开发核心系统调用与内核接口速查](chapters/appendix-b-syscall-reference.md)
- [附录 C 生产环境 AI Agent 沙箱安全检查清单](chapters/appendix-c-production-checklist.md)
- [附录 D 经典论文、规范与开源项目阅读路线图](chapters/appendix-d-reading-roadmap.md)
- [附录 E AI Agent 逐章补写工作流与质量验收指南](chapters/appendix-e-writing-workflow.md)

## 阅读路线

| 你是谁 | 路线 |
| :--- | :--- |
| 要解决手头选型 | 第 17 章 + 附录 C，再按选型回跳 |
| 系统打地基 | 第 1 章起顺序读，实验全跑 |
| 只做 AI Agent | 2 → 5 → 13 → 15 → 17 → 18 → 19 |
| 安全/红队视角 | 2 → 6 → 9 → 20 → 附录 C |

## 仓库结构

```
├── book.yaml               # 出版装配清单（篇/章顺序）
├── chapters/               # 全书 Markdown 源稿（前言 + 21 章 + 附录 A–E）
├── docs/                   # 写作契约：WRITING_GUIDE / GLOSSARY / BOOK_OVERVIEW
├── templates/              # Typst 模板 + Mermaid/Puppeteer 配置
├── scripts/                # build_book.py / verify_pdf.py / check_mermaid.py
├── fonts/                  # 霞鹜文楷（其余字体系统级安装）
├── assets/diagrams/        # Mermaid 渲染的矢量 SVG（构建产物）
└── dist/                   # 最终 PDF
```

## 构建 PDF

依赖：`typst`、`pandoc`、`@mermaid-js/mermaid-cli`（含 chrome-headless-shell）、`poppler`、Python3 + PyYAML；
字体：思源/Noto CJK Serif & Sans、JetBrains Mono、霞鹜文楷（或 `--font-path fonts`）。

```bash
python3 scripts/build_book.py          # 全量：清洗 -> Mermaid SVG -> Pandoc -> Typst -> dist/*.pdf
python3 scripts/check_mermaid.py       # 只校验全部 mermaid 块
python3 scripts/verify_pdf.py          # 字体嵌入/开本/残留源符/抽样渲染 10 项质检
```

## 写作方式说明

本书采用「大纲驱动 + 契约锁定 + 分章并行 + 独立审校」的 Agent 协作流水线生产，方法细节与诚实性约定见[附录 E](chapters/appendix-e-writing-workflow.md)与[前言](chapters/00-preface.md)。

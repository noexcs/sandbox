# 附录 A 主流沙箱技术全景对比速查表

> 本表是第 1 章隔离光谱与第 17 章选型矩阵的工程速查版。表中「典型」均为公开资料/官方文档口径的量级参考，**不是**严格基准测试结论；跨代硬件与内核版本可能改变一个数量级。除注明「端到端」者外，冷启动为内核/引擎口径（不含镜像拉取与解压）；端到端口径另见第 14/16 章。

## A.1 六大家族主表

| 技术家族 | 代表项目 | 隔离边界 | 典型冷启动 | 内存额外开销 | 任意 Linux 二进制 | GPU 支持 | 典型适用场景 |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| **OS 进程原语** | Linux：`bwrap`、Landlock；macOS：Seatbelt；Windows：Job Object/AppContainer | 共享内核（策略受限） | < 10 ms | 极低（KB 级） | 是（仅指 Linux 原语；Seatbelt 与 Job Object 只能跑各自平台的本地二进制） | 原生支持 | 本地 Coding Agent、CLI 工具受限执行 |
| **标准/加固容器** | Docker、`containerd`、Podman、Sysbox | 共享内核（配置加固） | 50–300 ms | 低（MB 级） | 是 | 成熟支持 | 内部半可信微服务、隔离性要求中等的 CI 任务 |
| **用户态内核** | gVisor（`runsc`） | 用户态内核拦截 syscall，宿主机内核仅暴露窄面 | ~100 ms 量级 | 中等（十 MB 级/Sentry） | 高兼容（部分特殊 syscall 受限） | 经 `nvproxy` 支持 | 无 KVM 的公有云/K8s 多租户、计算密集型 |
| **MicroVM** | Firecracker、Cloud Hypervisor、Kata Containers | 独立 Guest 内核 + 硬件虚拟化 | 100–250 ms（快照恢复 < 100 ms，Firecracker 论文口径 < 125 ms） | 较低（Firecracker 论文口径 < 5 MiB/VMM，Guest 内核另计） | 完整支持 | Cloud Hypervisor/Kata 支持 VFIO 直通 | 多租户 AI Agent 代码执行、Serverless 强隔离 |
| **进程内 Isolate** | V8 Isolates、Deno、Cloudflare Workers | 语言运行时堆边界（+外层 OS 兜底） | < 5 ms | 极低（单进程内多实例共享） | 否（JS/TS/Wasm） | 否 | 边缘函数、超低延迟轻量脚本与 API 转换 |
| **WebAssembly** | Wasmtime、WasmEdge、wasmCloud | 线性内存 + 护栏页 + WASI 能力模型 | 微秒–毫秒级（AOT + 实例池） | 极低 | 否（需编译至 Wasm） | 早期探索（`wasi:webgpu` 等提案） | 插件系统、MCP 工具沙箱、默认零权限函数组合 |

## A.2 第二维度：安全与运维属性

| 家族 | 内核攻击面暴露 | 逃逸历史难度（定性） | 冷启动分位数稳定性 | 状态快照/分叉 | 审计接入点 | 多租户敌意承受度 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| OS 进程原语 | 高（策略只是收窄） | 低——策略漏洞即逃逸 | 优 | 弱（依赖 CRIU，脆弱） | 宿主机 eBPF/LSM 日志 | 低：适合半可信或本地 |
| 加固容器 | 高 | 中低——配置错误占逃逸主因 | 良 | 中（OverlayFS 层） | 宿主机 eBPF + CRI 事件 | 中低：内部多租户 |
| gVisor | 中（Sentry seccomp 包裹宿主机面） | 中高——需突破 Sentry 的 syscall/文件系统实现（20.2.4 那条链的四个缺陷全在 Sentry/DirectFS），Gofer 是另一个独立面 | 良（平台 Systrap） | 好（checkpoint/restore 一等公民） | Sentry 内部全观测 | 中高：公网多租户先例充分 |
| MicroVM | 低（独立内核 + 精简 VMM） | 高——需穿 Guest 内核 + VMM seccomp 双层 | 快照路径极优；全冷启动良 | 优（内存快照 + UFFD 按需加载） | VMM 侧 + Guest agent | 高：云厂商多租户标配 |
| V8 Isolate | 共享宿主机内核 + 共享引擎地址空间 | 引擎漏洞 = 跨租户；靠缓解与分片 | 极优 | 无（无状态模型） | 运行时内埋点 | 中：公开互联网边缘，依赖引擎健康度 |
| Wasm | 低（默认无系统接口） | 取决于宿主机接线能力宽度 | 极优 | 弱（可序列化的只有预编译后的模块；运行实例状态默认没有内建快照，19.3 的 Wasmtime 直接报 `memory_snapshot: false`） | 宿主机侧全观测 | 高：能力最小化前提下 |

## A.3 一页决策要点（详版见第 17 章）

1. **先问负载能否编译到 Wasm/JS**——能则进入「语言运行时」家族，密度与确定性收益巨大。
2. **需要完整 Linux 工具链？** 是 → 容器 / gVisor / MicroVM 三选一。
3. **租户是否明确敌意？** 是 → MicroVM（KVM 可用）或 gVisor（KVM 不可用）；「加固容器」只配得上半可信内部负载。
4. **需要 GPU？** MicroVM 家族中 Cloud Hypervisor/Kata（VFIO），或 gVisor `nvproxy`；机密场景看 NVIDIA CC。
5. **本地开发机跑 Agent？** OS 原语（Linux `bwrap`/Landlock，macOS Seatbelt，Windows Job Object/AppContainer）+ 代理收口，见第 5 章。
6. **无论选哪层，出站网络与凭据方案独立设计**（第 15 章）：网络收口不随隔离强度自动解决。

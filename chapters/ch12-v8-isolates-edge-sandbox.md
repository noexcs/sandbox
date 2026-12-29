# 第 12 章 V8 Isolates 与边缘函数沙箱

> **本章学习目标**：
> 1. 讲清 V8 隔离堆（V8 Isolate）的内存隔离机制与毫秒/亚毫秒级冷启动的四根支柱，并准确说出这条隔离边界画在引擎内部而非内核边界的代价。
> 2. 推演「共享进程地址空间」的爆炸半径：JIT 引擎漏洞与 Spectre 类侧信道，以及计时器冻结、动态进程隔离、信任分片这一整套缓解体系的设计逻辑。
> 3. 复现 Node.js `vm` 模块的逃逸链，并用 `worker_threads` + 消息边界 + 权限白名单重写一个不可信代码宿主机。
> 4. 判断 isolate 家族沙箱对边缘函数与 AI Agent 负载的适用边界。

## 12.0 开篇：为什么不用容器

一个东京用户的 HTTP 请求到达边缘数据中心。平台要在离用户最近的这台机器上运行一段**别的租户写的** JavaScript：可能是改写一个响应头，可能是查一次键值存储，可能只是跑 200 微秒的 JWT 校验。如果按标准做法——为这个租户冷启动（Cold Start）一个容器里的 Node.js 进程——即使用上快照与镜像懒加载，从调度到首字节也要几十到几百毫秒（见第 6、9、14 章），而这段代码本身只值 0.2 毫秒。更要命的是密度：一台机器上躺着成千上万个租户，绝大多数每秒只有几个请求，绝大多数时候无事可做。为每个租户常驻一个进程，光页表、任务结构、运行时副本就把机器吃满了。

Cloudflare Workers 给出的答案是把隔离边界从操作系统再往上收：一台机器的一个进程里跑成百上千个租户，边界不是进程，而是 JavaScript 引擎里的一个 V8 隔离堆。官方文档给出的公开对比是：一个 isolate 的启动比在容器/虚拟机里冷启动一个 Node 进程快约百倍，启动内存占用低一个数量级；Workers 团队的公开复盘则补充了另一半——如果强制「每租户一进程」，同一台机器的 CPU 开销轻松膨胀 10 倍，边缘计算就只能卖给少数付得起的大客户了。

于是隔离光谱（Isolation Spectrum，见第 1 章）的最左端出现了一台工程奇迹：**亚毫秒级的租户切换、单进程数千租户、按请求计费的粒度**。但它的阿喀琉斯之踵同样醒目：所有租户的代码共享同一个进程地址空间，隔离它们的不是硬件页表、不是独立内核，而是 V8——一个数百万行 C++ 组成的解析器、解释器、JIT 编译器、垃圾回收器的集合体。它的正确性，就是成千上万租户彼此不见面的全部理由。本章把这台机器的引擎盖掀开：12.1 看它如何隔离与如何快，12.2 看共享地址空间欠下的安全账以及如何一笔笔还，12.3 划清它与生俱来的能力边界；Lab 用 Node.js 亲手复现「隔离但不安全」，案例复盘用真实的 CVE-2020-6418 回答一个问题——当引擎本身有漏洞时，进程内沙箱还剩什么。

## 12.1 进程内多租户隔离架构

### 12.1.1 Isolate 到底隔离了什么

V8 的对象模型里有两个粒度。粗的是 `v8::Isolate`：**一个独立的 VM 实例**——独立的新生代/老生代堆、独立的垃圾回收器、独立的句柄（handle）体系、独立的编译流水线与代码空间（code space）。多个 isolate 可以共存于同一操作系统进程，名字里的「隔离」指的就是堆：GC 不需要全局锁，一个 isolate 的堆破坏不会自然渗漏成另一个 isolate 的合法对象。细的是 `v8::Context`：一组全局对象加一套内建对象（intrinsics），相当于规范意义上的 realm——同一个 isolate 里可以开多个 context，各自看到各自的 `globalThis` 和 `Object`。

关键的限制要说到机制层面：isolate 保证的是 **JS 对象层的互达性为零**——不同 isolate 的堆对象之间不共享引用，跨界只能靠宿主机显式实现的序列化/克隆（结构化克隆算法，structured clone）；但 isolate **不保证任何虚拟内存层面的边界**。同一进程里所有 isolate 的堆内存同居一个地址空间，指针宽度内互相可达。所以引擎文档与嵌入方的口径始终是：isolate 是内存隔离域（memory isolation domain），**不是安全边界（security boundary）**。一旦引擎自身出了内存破坏型 bug（类型混淆、越界读写），「隔离堆」这堵墙对攻击者就是一层纸——这正是 Node.js 官方文档对同引擎 `vm` 模块那句警告的由来（12.4 节原文引用）。

与两个近亲对齐坐标系：

- **Web Worker（浏览器）**：Chromium 中一个 dedicated worker 通常独占一个线程和一个 isolate，它与页面是否共享进程由站点隔离（Site Isolation）策略决定——进程边界由安全需要画，isolate 边界由运行时需要画（见第 11 章）。
- **Node.js `worker_threads`**：每个 Worker 线程持有自己的 V8 isolate，与宿主机线程不共享 JS 堆，通信用消息端口 + 结构化克隆；`resourceLimits` 就是施加在这个独立堆上的上限。同一进程、同一 uid、同一 seccomp(2) 过滤器——线程给了你 isolate，不给你内核边界。

| 粒度 | 隔离了什么 | 仍然共享什么 | 失效域（单点 bug 波及） | 切换/启动成本 |
| :--- | :--- | :--- | :--- | :--- |
| V8 Context（realm） | 全局对象、内建对象一套 | **整个堆**、GC、进程 | 几乎无失效域（同堆对象互可达） | 微秒级 |
| V8 isolate | 堆、GC、句柄、代码空间 | **进程虚拟地址空间**、内核资源 | 引擎内存破坏漏洞 → 全进程 | 毫秒级（快照加速后亚毫秒） |
| `worker_threads` | isolate + 独立线程 + 栈 | 进程地址空间、uid、文件描述符 | 同上 + 原生层（libuv/V8 C++） | 毫秒级 |
| OS 进程 | 虚拟地址空间、页表 | 内核、CPU 缓存、（同容器时）其余一切 | 内核漏洞 | 亚毫秒—毫秒（fork/exec 与页表开销） |

这张表就是本章的核心张力：**从 `worker_threads` 行到 OS 进程行，换来的是地址空间边界，付出的是每事件数千倍的用户态/内核态往返**。边缘函数赌的是「引擎足够被千锤百炼」，MicroVM 赌的是「硬件页表不会写错」。

### 12.1.2 亚毫秒冷启动的四根支柱

「比容器冷启动快百倍」不是魔法，四根支柱每一根都在削减同一段启动路径：

1. **V8 启动快照（startup snapshot）**。V8 从源码引导自身要执行几十毫秒的自举——构建内建函数、内建对象、原型链。`mksnapshot` 在构建期把「引导完成时的堆」序列化成二进制 blob，运行期用 `v8::SnapshotCreator` 路径直接反序列化，把引导成本一次性摊进构建。
2. **用户代码字节码缓存**。租户脚本在部署期就被编译成 Ignition 字节码随代码分发，isolate 启动时反序列化而非重新解析编译；TurboFan 的机器码优化按 isolate 内的热度自行分层（tier-up），冷代码不付 JIT 的钱。
3. **isolate 热驻留与池化**。最后一次请求之后，isolate 会再驻留数秒，期间新请求直接落进「热」租户——绝大多数线上请求根本没有经历冷启动；运行时还会维护预建、预反序列化的 isolate 池，把偶发的冷启动压到毫秒内。
4. **请求级上下文切换**。事件到达一个已存在的工作进程后，宿主机只做「切到目标 isolate、投递事件」这样的用户态动作——没有 `fork(2)`/`execve(2)`，没有页表切换，没有运行时镜像加载。官方口径的单核每秒可在数千租户间往返，正是这种切换的量级。

顺带一提，同一套可抢占性（preemption）后面还会再救场：isolate 可以被宿主机随时挂起、驱逐、迁移到别的进程或别的机器——这是租户「自愿交出控制权」换来的机动性，容器与虚拟机做不到这么便宜。

### 12.1.3 workerd 与 Deno 的权限分层

只谈隔离会漏掉这个家族的另一半——它们对「能做什么」的设计与「看不见什么」同样激进。先看 Cloudflare 的公开架构（官方博客《Mitigating Spectre and Other Security Threats》与官方文档「Security model」页记述的是同一套设计）：

**API 即攻击面，减法即加固。** 托管版 Workers 没有文件系统 API——「没有 API 就意味着没有访问权」，租户代码从签名上就表达不出「读文件」这个意图。KV/R2/D1/Queues 这些存储与消息服务以 **bindings** 的形式注入：宿主机把一组能力对象（capability handle）挂进 `fetch(request, env, ctx)` 的 `env` 参数，租户对存储的每一次读写都是对一个不透明句柄的方法调用，底层走 Cap'n Proto RPC——一种原生以能力对象为一等公民的 RPC 协议——发往沙箱**进程之外**的服务进程。这是第 1 章能力安全主线的工业样本：能力从部署期精确接线，运行期无法枚举、无法伪造、无法提权。

**沙箱进程之外才有真相。** 一个 supervisor 进程按密钥供给代码与密钥：工作进程收到新 Worker 的请求时才拿到该 Worker 代码的解密密钥，凭钥取码；它不能枚举机器上还有哪些租户，更不能索取本租户 HTTPS 流量的 TLS 私钥——私钥在运行时之外的入站代理里完成终结，永不进入执行进程。出站同理：没有 socket API，HTTP 出网被交给本地出站代理，由它校验目标是公网或本租户自己的源站——内网与元数据服务（IMDS）在第一跳就被拦下（出站边界的完整讨论详见第 15 章）。

**外层再套 OS 兜底。** 工作进程启动、在**任何 isolate 加载之前**，用 Linux 命名空间与 seccomp(2) 把自己焊死：挂载命名空间是空的，文件系统相关系统调用被全部屏蔽，网络栈被禁止，只剩与同机进程通话的 UNIX 域套接字。官方特别指出这比容器引擎能做的更狠——容器不能禁光文件系统，因为 `exec()` 还得从磁盘加载程序；而这里的「客户机」不是原生二进制，运行时镜像早已加载完毕（原语细节见第 3、4 章）。在此之上还有信任分片（cordon）：同一台机器跑多组运行时实例，免费计划与企业的租户永不进同一进程——为「V8 出零日」这个假设留纵深。被调试器附加的 Worker 会被挪进独立进程加进程序沙箱，理由坦率得可爱：调试器协议历史上只面向浏览器自己，受的审计比 V8 其余部分少。

Deno 是同一条光谱上的另一台车：同样以 V8 isolate 为核，但它把「浏览器 + Node 级别」的完整系统 API 给了代码，于是权限层从「无 API」变成「有 API、默认拒绝（Default-Deny）」：

```bash
# 默认全拒;按能力逐项放行,可细到主机与路径
deno run --allow-net=api.example.com:443 --allow-read=/etc/hosts bot.ts

# 也可反向精确撤销
deno run --allow-read --deny-read=/etc/shadow tool.ts
```

机制上，权限检查**不在 JS 层**：`Deno.readFile` 这类调用跨 JS/Rust 边界进入嵌入层的 op，嵌入层先对照权限描述符（permission descriptor，形如 `{ name: "read", path: "/etc/hosts" }`）裁决，才执行真正的系统调用——JS 侧没有任何 `process`/`require` 可以「自己去检查」，自然也无从伪造。演进轨迹是清晰的权限范式转移（第 1 章主线二）：1.x 靠 CLI 显式 flag、粗粒度到细粒度参数；2.x 把 `Deno.permissions` 程序化 API（`query`/`request`/`revoke`/`check`）转正，权限描述符成为运行期可查询、可主动放弃的一等对象——库可以「自报所需、按需索要」，这正是 POLA 与防困惑的代理人（Confused Deputy）的实现形状。但要看清这层权限挡的是**越权意图**，挡不住**内核漏洞与进程内内存破坏**：Deno 进程仍运行在宿主机上，生产环境托管不可信代码，外层仍要 namespace/seccomp 或 gVisor 包一层（第 4、7 章）。

```mermaid
flowchart TB
    subgraph HOST["宿主机<br/>（第 3/4 章<br/>原语兜底）"]
        subgraph SANDBOX["运行时沙箱进程<br/>（启动后、加载<br/>isolate 前<br/>lockdown）"]
            direction LR
            L2["namespaces +<br/>seccomp(2)<br/>空 fs · 无网络<br/>仅 UNIX 套接字"]
            I1["隔离堆 #1<br/>（租户 A）<br/>env.bindings<br/>= 能力句柄"]
            I2["隔离堆 #2<br/>（租户 B）"]
            I3["隔离堆 #3<br/>（可疑租户→<br/>可被动态迁出）"]
            L2 --- I1
            L2 --- I2
            L2 --- I3
        end
        SUP["supervisor<br/>按密钥供码 ·<br/>永不见<br/>TLS 私钥"]
        EGP["出站代理<br/>默认拒绝 ·<br/>防 SSRF"]
        INP["入站代理<br/>TLS 终结 ·<br/>路由分派"]
        SANDBOX -- "Cap'n Proto<br/>RPC<br/>（能力对象）" --> SUP
        SANDBOX -- "HTTP/1.1<br/>over UDS" --> EGP
        INP -- "事件投递" --> SANDBOX
    end
```

一句话总结分层：**isolate 管「看不见」，权限与 bindings 管「做不到」，namespace/seccomp 管「做不到还硬做时死得难看」。**

## 12.2 极致密度下的安全博弈

### 12.2.1 共享地址空间：bug 即逃逸

把 12.1.1 的表格倒过来读就是威胁模型：隔离边界画在引擎内部，于是可信计算基（Trusted Computing Base, TCB）也画在引擎内部——解析器、正则引擎、解释器、两个 JIT、并发 GC，全部直接躺在攻击面后面。一个类型混淆就够了：伪造对象引用 → 任意读写 → 整个进程里所有租户的堆、宿主机注入的每一个能力句柄。没有内核替你兜底，进程内沙箱对内存破坏型漏洞的遏制力**严格为零**。

这个赌局的两面。好的一面：V8 大概是史上被模糊测试（fuzzing）最狠、赏金最重的「沙箱」——Chrome 安全团队与 Pwn2Own 级别的对抗常年打磨它，五位数美元的逃逸赏金让良性研究者比黑产先到场。坏的一面：漏洞总会被找到，于是安全性收敛成一场**补丁间隙（patch gap）竞速**——从公开修复到全部生产机器完成部署的时间。Chrome 近年把公开补丁到生产覆盖的间隙持续压缩（公开口径在两周量级）；Workers 因为直接控制全部机器、构建发布全自动化，公开口径压到 24 小时以内。注意这里的主语：安全控制不是某个机制，而是**发布流水线本身**——这也是「遏制 vs 证明」（主线三）在进程内世界的变形：既然遏制不了引擎 bug，就只能证明「我补得比你利用得快」。

平台同时留了弹性肌肉：isolate 可抢占，可疑租户——触发资源上限、被检测器盯上、或者只是行为异常——会被立即驱逐或迁进独立进程。这在 12.2.2 里会看到更体系化的用法。

### 12.2.2 Spectre：进程内邻居窃密

Spectre 类攻击让 CPU 在分支预测失败前「先斩后奏」地用敏感数据做投机计算，事回滚后痕迹（主要是缓存状态）仍留在微架构里，被定时侧信道读出来。对所有多租户平台这都是一笔账，但进程内 isolate 的处境最糟：跨租户数据**位于同一个进程虚拟地址空间（各自仍在独立的 isolate 堆里）**，攻击者要「够到」邻居的字节，只需要骗过引擎的边界检查——不，甚至不需要，投机执行可以越过边界检查本身去访问本就在射程内的地址。进程内没有页表边界，跨 isolate 堆的攻击才成为可能。页表保护、KPTI、微码补丁这些进程/虚拟机层面的解法在这里使不上劲，因为邻居根本不在对面。V8 团队的公开立场很干脆：引擎自身防不住 Spectre（v8.dev 的 Spectre 系列文章与 arXiv:1902.05178）。

Workers 的策略值得逐层抄下来，它是「级联减速（cascading slow-downs）」的教科书：**不求杀死攻击，只求把它减速到检测器来得及反应、反应手段来得及叠加**。

- **第 0 层：不收原生代码。** 只接受 JS 与 Wasm，由宿主机二重编译成机器码。这一层本身不防 Spectre，但它决定了后面的自由度：接受原生二进制，你就无法禁止 `CLFLUSH` 这类几乎只为侧信道而存在的指令，也无法关掉高精度计时器（会弄坏半个软件生态）。抽象中间格式 = 宿主机对执行过程保留最终解释权。
- **第 1 层：没收本地时钟。** `Date.now()` 返回的不是当前时间，而是**上一次 I/O 到达的时刻**，代码执行期间它冻结不动；不提供任何高精度单调计时器；禁止多线程与 `SharedArrayBuffer`——线程竞态可以被改造成「自制计时器」，那就不给线程。于是 12.4 里那种「跑一百万次投机读取然后掐表」的攻击在本机连秒表都没有。Cloudflare 强调这套设计落地于 2017 年中——早于 Spectre 公布，防的是泛指的时间侧信道。
- **第 2 层：远程计时 + 检测 + 动态进程隔离（DyPris）。** 本机没表，客户端还能掐响应时间，用统计放大噪声——慢，但理论上没死。于是当攻击被迫以小时、天为单位蠕动时，它反而暴露在行为特征里：Spectre 载荷会制造异常高的分支预测失败率，这类特征能被 CPU 性能计数器以极低成本采到。Workers 与 Spectre 联合发现者所在的 TU Graz 合作上线了动态进程隔离：性能计数器发现「长得像攻击」的 Worker（顺带也包括一切高 CPU 事件的重租户，隔离它们的边际成本本来就低），把它的 isolate 搬进专属进程——从此刻起，OS 级的 Spectre 缓解重新对它生效。误报无害：正常应用只是多付一点进程开销。
- **第 3 层：天级重排。** 每日重启整个运行时，让堆上所有对象——包括任何值得偷的密钥的位置——重新洗牌；周期性跨机器、跨 cordon 重排租户，把「与高价值邻居同住」的时间窗切成片段。攻击慢到以天计之后，这些廉价的日常动作本身就成了防御。

```mermaid
sequenceDiagram
    participant A as 恶意租户 isolate
    participant R as 运行时（同进程）
    participant O as 观测/调度层
    A->>A: 投机读取邻居内存, 缓存留痕
    A->>A: 本机掐表计时 → Date.now() 冻结在 I/O 时刻, 无单调时钟, 无线程
    A->>R: （退而求其次）请求出站, 试图从响应延迟提取比特
    O->>O: 远程计时统计放大: 每比特需海量次试验, 攻击拖入小时级
    O->>O: 性能计数器异常（分支预测失败率）→ 命中 DyPrIs 规则
    O->>R: 该 isolate 迁出共享进程 → 专属进程 + 进程级沙箱
    O->>O: 天级: 运行时重启/跨机重排, 密钥位置洗牌
```

2021 年 Cloudflare 依据对远程计时攻击的评估把 DyPrIs 推上生产；2026 年学术界提出「远程计时即服务」（Remote-Timer-as-a-Service，arXiv:2608.17043）重新测量了攻击者可借助第三方服务降低远程计时噪声的程度，Cloudflare 随即发布复盘文章检视现有防线的成色——攻防两边都在更新，没有「已修复」。对照第 11 章的浏览器：Chrome 无法没收高精度时钟（Web 兼容性包袱），只能走站点隔离 + 计时量化（clamp 到百微秒级）+ 引擎内屏障的另一条路；Workers 能把计时器从 API 面上整个拿掉，因为它是绿地平台。**能定义 API 面，就是进程内沙箱最大的结构性红利。**

### 12.2.3 Isolate 的内存硬上限：堆、堆外与线性内存三本账

12.1.1 说 isolate 隔离的是「堆」，但「堆上限」与「这个租户最多能占多少内存」是两个不同的问题。把账本摊开，至少有三本：

1. **V8 堆**。新生代、老生代、代码空间各有口径。`--max-old-space-size` 约束老生代（`--max-semi-space-size` 约束新生代半空间），嵌入层创建 isolate 时也有等价参数（如 `worker_threads` 的 `resourceLimits.maxOldGenerationSizeMb`）。这是三本账里唯一被引擎主动强制的一本。
2. **堆外内存（external memory）**。`ArrayBuffer`/`SharedArrayBuffer` 的 backing store、Wasm 线性内存、Node 的 `Buffer` 池、外部字符串、嵌入对象等，通常由 `ArrayBufferAllocator` 或 `mmap` 直接分配。引擎把它们计入「外部内存」用于启发式触发 GC（嵌入层可经 V8 的外部内存记账接口上报），但**默认不折算进堆上限，也不会在逼近上限时拒绝分配**。
3. **运行时元数据**。JIT 代码页（code range）、编译中间产物、类型反馈与内联缓存、句柄表、GC 元数据，以及每个 isolate 的固定基底。它们在进程 RSS 里真实存在，却不随 JS 对象数量线性可见。

Wasm 线性内存是最容易算错的一项。引擎为每个 memory 预留一大段（上限 GiB 量级）虚拟地址，用护栏页 + 边界检查保证越界即 trap，但只有被触碰的页才 commit 进 RSS；`memory.grow` 只是把更多页标记为可提交。于是「虚拟预留」与「实际占用」能差几个数量级，计费与限额必须看已提交页数或 `maximum` 参数，而不是看 JS 堆统计。同理，热点函数被 TurboFan 编译出的机器码落在代码空间（同样在堆外，有独立的 code range 上限）：一个「堆很小」的租户可以同时拥有一大批机器码与大批 ArrayBuffer，而堆指标看上去人畜无害。

**为什么堆上限不是容器内存上限**，一句话：`--max-old-space-size` 只数老生代。一个租户把几 GB 的 ArrayBuffer 挂在几十个 JS 对象上，堆占用只有 KB 级，进程 RSS 却涨了几 GB。同进程的邻居、宿主机内存压力与 cgroup 的 OOM killer 都看在眼里，唯独 V8 的堆限制看不见。cgroup 超限杀的是整个进程，不区分谁惹的祸——这是进程内多租户最典型的「连坐」。所以嵌入层必须自己给堆外内存记账（在分配器或 API 入口计数，为 `ArrayBuffer` 总字节、Wasm memory 最大页数、分配速率设限），再把 cgroup 级上限留作最后兜底。定性地说：堆内限额负责「让一个租户优雅失败」，进程/cgroup 限额负责「失败不外溢」，缺一不可。

**接近与越过上限时发生什么**：

- **逼近堆上限**：引擎抬高 GC 频率与强度（更频繁的增量标记、更积极的压缩）换空间，表现为租户吞吐骤降、尾延迟抖动——「吵闹邻居」不只抢 CPU，也抢 GC 与内存带宽。仍不够则堆 OOM。默认情况下单 isolate 的 OOM 是**致命错误**而非可捕获的 JS 异常；嵌入方若不设防，整个进程一起退出。工程做法是挂「近堆限」回调，或在创建 isolate 时设硬限：超限时终止该 isolate、释放堆、只让这一个租户失败。`worker_threads` 的 `resourceLimits` 超限时以 worker 的 `error` 事件（`ERR_WORKER_OUT_OF_MEMORY`）报告宿主机、主线程存活，就是这一模式在 Node 上的体现。
- **堆外超限**：引擎没有同步的硬信号可依赖，只能在分配入口由嵌入层拒绝（抛错/返回失败），否则要等到 cgroup OOM。这也是托管平台都在运行时里放一层自己的分配器记账、而不只信 `--max-old-space-size` 的原因。
- **回收与再利用**：驱逐 isolate 时销毁其堆、代码空间、外部 backing store 与 Wasm 映射——大块映射用 `munmap` 归还较快，小块分配器可能保留碎片；下一个租户从快照新建或从池里取。销毁成本随对象图增大（定性），所以平台宁愿设「单租户累计上限 + 驱逐后重建」，而不是频繁回收热 isolate。进程级残留（分配器碎片、泄漏的原生句柄、代码页）无法靠销毁 isolate 清除，这才需要 12.2.2 那种整进程定期重启与跨机重排。

给内存做围栏（fencing）至少四级：单事件临时缓冲上限 → 单租户累计（堆 + 外存）上限 → 进程 cgroup 上限 → 宿主机水位触发的驱逐/迁移。前两级决定「谁死」，后两级决定「死得控制得住」。越过前两级应当走背压（拒绝新事件、返回 503），而不是等 OOM 发生。

### 12.2.4 微任务队列与时间片：协作式抢占的边界

事件循环的调度单位是「任务」：一个宏任务（一次 I/O 回调、一个定时器、一个新请求）同步执行完，随后做一次微任务检查点——把当轮**整个**微任务队列排空（Promise reaction、`queueMicrotask`；Node 里 `process.nextTick` 的队列还排在 Promise 微任务之前），然后才取下一个任务。关键在「排空」二字：

```js
// 微任务自续期:队列永不排空,事件循环再也取不到下一个任务
function spin() {
  Promise.resolve().then(spin);   // 每次 then 都追加一个新微任务
}
spin();
setTimeout(() => console.log('永远不会打印'), 0);
```

这段代码没有 `while (true)`，看上去是「让出了」——它确实让出了同步栈，却没有让出**控制权**：没有 I/O 等待、没有新任务，同线程上的其他租户也在同一个循环后面排队。`await` 也不会自动解决它：`await` 一个已决的值同样只是把续体放进微任务队列，递归 `await` 一样饥饿。因此「异步」不等于「可抢占」。

这也解释了本章为什么反复说长 CPU 任务属于别处：这套隔离是**协作式**的，运行时只在让出点（任务边界、显式让出、中断检查点）拿回控制权。同步长循环、大正则回溯、巨型 `JSON.parse`、同步加密、Wasm 计算循环都不让出。V8 提供了跨线程请求终止执行的嵌入接口（`TerminateExecution` 一类），运行时在中断检查点响应；但中断异步到达，且原生代码或未到检查点的循环可能延迟响应（定性）。一旦超时被终止，isolate 无法「暂停后原地恢复」——堆状态可能在任意指令处被切断，安全的做法是丢弃并从快照重建，这也是平台在超时时销毁 isolate 而不是挂起它的原因。

于是「时间片」在进程内模型里的真实含义是**每个事件的 CPU 时间预算**，而不是线程级抢占式的时间片轮转。按 CPU 时间（而非墙钟）计费与限额是合理的：墙钟包含 `await` I/O 的等待，不该算在租户头上；watchdog 只累积 isolate 实际在执行时的 CPU 用量，超限就终止它。取舍是明确的（定性对比）：预算切得小，公平性与尾延迟好、单个坏租户影响小，但切换、GC 调度与批处理摊销的成本上升；预算给得大，吞吐与摊销好，却让同线程邻居跟着排队。缓解手段不在把预算压到极限，而在架构层：若多个租户共享同一事件循环/线程，就给它们更严的每事件预算并在超时时优先终止重租户；把持续吃 CPU 的重租户移出共享进程（与 12.2.2 的 DyPrIs 是同一套机制）；在语言层给租户显式让出点（流式分块、`await` 真实 I/O 的等待、可协作的调度 API）。但最终必须假设租户会玩赖——没有外部 watchdog，协作式隔离只是君子协定。

### 12.2.5 计时器降级的工程账单：兼容性、攻击成本与检测

12.2.2 已给出级联减速的层次，这里把「没收本地时钟」单独算账：它同时抬高了攻击成本、增强了可检测性，也把一批正常软件弄坏了。

**攻击侧收益（机制层）**。本地侧信道攻击的核心原语是「测量缓存命中与未命中的时间差、反复多轮取统计量」（Flush+Reload 一类）。高精度单调时钟，加上 `SharedArrayBuffer` 线程让人能把受害者代码与测量线程并发起来，使每比特只需毫秒级的本机采样。冻结 `Date.now()`、去掉 `performance.now()`、禁用线程与 `SharedArrayBuffer`，等于同时搬走了秒表和放大器：攻击者被迫退回全远程统计——一次请求的服务端处理时间要穿过网络抖动、调度与其它租户的噪声，单比特需要海量重复，攻击节奏从秒级拖到小时/天级。而慢下来的攻击恰好暴露在可检测的行为特征里（12.2.2 第 2 层），所以「计时降级」与「检测 + 动态隔离 + 重排」必须互相配合，任何单独一层都不够。

**兼容性账单**——下面每一条都是正常代码会真实踩到的：

- **日志与指标**：单次事件内 `Date.now()` 不动，同一请求的多条日志时间戳相同，按时间排序、去重、算耗时都会失真。
- **按时间分支的业务逻辑**：TTL/缓存过期、限流窗口、退避重试、JWT `exp` 新鲜度校验、租约续期——事件内时钟不动，轮询/退避循环可能永不退出或立刻判定过期。
- **可观测性与基准**：依赖 `performance.now()` 的性能库、APM、微基准无法测函数耗时；平台只能给 CPU 用量类指标作替代，而且最好保证 API「存在但粗粒度」，抛 `ReferenceError` 比返回粗粒度值更糟。
- **定时调度**：`setTimeout` 的精度与「事件内不推进」叠加，精确间隔的任务只能跨事件等待。
- **生态二值悬崖再现**：纯 JS 库若无条件调用高精度计时器，在 Workers 上要么走平台垫片、要么直接失败；库作者应把时钟做成可注入依赖。

浏览器为什么不能照抄：`performance.now()`、`Date.now()`、`SharedArrayBuffer` 有大量既有站点与第三方脚本依赖，删掉会破坏 Web 兼容性，浏览器不是绿地平台。于是 Chrome 的路子是**保留 API、量化精度**（计时分辨率钳到粗粒度，跨源隔离的文档才重新放开 `SharedArrayBuffer`），主防线放在站点隔离——不同站点的页面进不同进程，进程边界让页表与硬件缓解重新生效；计时量化只负责抬高攻击成本、缩小可用时间窗。Workers 能把计时器从 API 面上整个删掉，这正是「能定义 API 面」红利的另一面：自由来自你能承受生态断裂。

**折中表（定性比较，非实测数据）**：

| 措施 | 兼容性代价 | 攻击成本 | 可检测性 | 残余风险 |
| :--- | :--- | :--- | :--- | :--- |
| 冻结 `Date.now()`、移除高精度单调时钟 | 高：日志/缓存/JWT/性能库需改用平台时间源 | 高：失去本机计时，只能远程统计 | 中：远程放大后样本多，统计检测更容易 | 远程计时仍可用；跨请求时间仍推进 |
| 禁线程与 `SharedArrayBuffer` | 中：并发库、高吞吐计算需改分块/多 isolate | 高：失去并发放大器与竞态计时 | 低：直接不可用 | 单线程内缓存侧信道仍存在 |
| 远程计时放大（响应延迟统计） | 无（对租户透明） | 中：每比特成本取决于网络噪声 | 高：长时高频查询特征明显 | 第三方服务可降噪（远程计时即服务） |
| 性能计数器检测 + 迁出专属进程 | 低：正常租户仅多付进程开销 | 高：触发即失去共享地址空间邻居 | 很高：硬件特征直接可观测 | 误报；计数器虚拟化环境差异 |
| 天级重启 / 跨机重排 | 低：冷启动成本、缓存失效 | 中：密钥与对象位置的窗口被切碎 | 无 | 窗口内仍可完成少量泄露 |
| 浏览器式计时量化 + 站点隔离 | 低（向后兼容） | 中：抬高本地计时门槛 | 低 | 跨源隔离下 `SharedArrayBuffer` 恢复放大器 |
| 保留计时器、只依赖进程/内核边界 | 无 | 低（进程内攻击可行） | 依赖外部检测 | 对进程内 isolate 场景不适用 |

工程建议：安全相关的「现在」（过期、限流、租约）应由宿主机能力提供（与 12.1.3 的 bindings 同构），不要把判断压在租户进程内的 `Date.now()` 上；平台侧对时间 API 做「存在但粗粒度」的实现而非直接移除，除非明确接受生态断裂；把「本次请求的到达时间戳」作为请求上下文的一部分暴露给租户。最后别被「已降级」安慰：计时侧信道只是被抬高了成本，Spectre 的本机缓存通道仍在，跨租户数据仍在一个地址空间里——测量类缓解必须与进程隔离（第 11 章站点隔离 / 本节 DyPrIs）叠加，单靠计时器永远不是安全边界。

## 12.3 能力边界：能与不能

边界由机制直接推导，不需要背清单：

**适合**——短生命周期 JS/TS、请求级 API 胶水（鉴权、改写响应、A/B 路由、边缘渲染）、WebAssembly 计算单元、事件驱动的存储读写。理由：事件驱动模型与 isolate 的驻留/切换/驱逐机制同构；Web 标准 API 签名天然不表达文件系统/子进程/原始 socket，代码从源头就「无依赖可声明」；纯 JS 的依赖树冷启动时只是反序列化，不需要镜像层。

**不适合**——一切要碰原生代码的负载，以及一切长而重的东西：

- **原生扩展**：Node 的 `.node`（N-API/C++ addon，如图像、密码学加速、数据库驱动）是进程内的原生动态库，与「JS 与引擎之外没有第三方代码」的前提直接冲突，平台也不提供 `dlopen` 类 API。
- **长 CPU 任务**：平台对单事件 CPU 时间与墙钟设有硬上限（见官方 limits 页），设计前提就是「事件短暂、随时可抢占」；批处理属于第 9、16 章的世界。
- **系统依赖**：子进程、文件、非 HTTP 协议、任意 Linux 二进制——不是「受限」，是没有。

**JS 生态覆盖率**是这个家族被低估的选型维度，值得单列：npm 的纯 JS 包（同构工具库、框架、厂商 SDK）迁移成本近似为零，兼容层（如 Workers 的 `nodejs_compat`）还补齐了大量 Node 惯用 API 的垫片；但一旦依赖树触到原生 addon——在图像/视频、原生加密、系统调用绑定这几类里并不罕见——覆盖率立刻从「几乎全部」跌到「零」，没有任何中间地带。这是「二值悬崖」型的覆盖率；相比之下 Wasm 家族对「愿意编译到目标格式的 Rust/C/C++」覆盖良好、对「现成的 Linux 二进制」为零（第 13 章），容器/虚拟机家族则是另一种零成本全覆盖。完整对比表放在下一节与附录 A 对齐口径。

## 12.4 动手实验：隔离但不安全的阶梯

环境：Node.js ≥ 22.13（`--permission` 在此转正；更早版本只有 `--experimental-permission`。本章输出采自 v26，macOS/Linux 均可，无需 root）。三个实验逐级搭建隔离强度：`vm` 上下文 → `worker_threads` 独立 isolate → `--permission` 运行期默认拒绝。

### 12.4.1 vm：隔离是真的，安全是假的

Node 官方文档在 `vm` 模块开篇的原话：**“The `node:vm` module is not a security mechanism. Do not use it to run untrusted code.”** 下面复现为什么——不是背书，是拿到证据。

```js
// lab1_vm_escape.js —— Node vm 模块:隔离是真的,安全是假的
'use strict';
const vm = require('node:vm');

// 主进程里放一个“沙箱不该看到的”机密
process.env.LAB_SECRET = 'db-password-123456';

// [1] 朴素认知:新上下文里没有 process
console.log('[1] 沙箱内 typeof process =', vm.runInNewContext('typeof process'));

// [2] 经典逃逸:sandbox 是个宿主机 realm 的普通对象字面量
//     this.constructor → 宿主机 realm 的 Object → .constructor → 宿主机 Function
//     Function("return process") 在宿主机 realm 编译,作用域链直达 process
const escaped = vm.runInNewContext(
  'this.constructor.constructor("return process")().env.LAB_SECRET',
  { /* 你以为的“空房间” */ });
console.log('[2] 逃逸后读到的机密 =', escaped);

// [3] 换 null 原型沙箱,这条链断了……
const nullBox = Object.create(null);
vm.createContext(nullBox);
try {
  vm.runInContext('this.constructor.constructor("return process")()', nullBox);
  console.log('[3] 仍然逃逸');
} catch (e) { console.log('[3] 此链被阻断:', e.message); }

// [4] ……但只要任何宿主机函数(连一个 console.log)漏进去,门就重新打开
nullBox.log = console.log; // contextify 后的属性直接成为沙箱全局
try {
  const secret = vm.runInContext(
    'log.constructor.constructor("return process")().env.LAB_SECRET', nullBox);
  console.log('[4] 经宿主机函数逃逸,读到机密 =', secret);
} catch (e) { console.log('[4] threw:', e.message); }
```

```bash
$ node lab1_vm_escape.js
[1] 沙箱内 typeof process = undefined
[2] 逃逸后读到的机密 = db-password-123456
[3] 此链被阻断: process is not defined
[4] 经宿主机函数逃逸,读到机密 = db-password-123456
```

机制逐条对质：`[1]` 说明上下文确实换掉了全局——沙箱里 `process` 不存在；`[2]` 说明换个门把手就够了——`vm.runInNewContext` 的 sandbox 默认是**宿主机 realm 创建的 `{}`**，contextify 只是加了一面镜子，全局属性查找会经由这个对象的原型链走到**宿主机 realm** 的 `Object.prototype`，于是 `constructor.constructor(...)` 拿到的 `Function` 在宿主机 realm 编译执行，作用域链上 `process` 赫然在目；`[3]` 换 `Object.create(null)` 原型链就断了——注意这只堵住了**这一条**链；`[4]` 把任何宿主机函数（示例里只是一个 `console.log`）放进沙箱，realm 边界瞬间重新透明——函数对象自带其出生 realm 的一切。历史上还有更省事的门：旧版 Node 直接把 C++ 内建模块入口 `process.binding()` 挂在对象图上（现已弃用，实验所在的 v26 仍可调用，见 Node 弃用清单 DEP0111）。结论与文档一致：`vm` 给你的是**执行上下文管理**，不是沙箱；逃逸链不需要内存破坏，一条属性查找就够——这比 12.5 的引擎漏洞廉价一万倍。

### 12.4.2 worker_threads + 消息边界

比 `vm` 高一级的姿势是「不给共享堆，只给消息」，并把出站裁决收到沙箱外的宿主机——但下面 `[C]` 会立刻打脸：这仍只是**减少攻击面**，给不了**最小权限**。

```js
// lab2_worker_host.js —— 宿主机:worker_threads + 显式消息边界 + 出站白名单
'use strict';
const path = require('node:path');
const { Worker } = require('node:worker_threads');

process.env.LAB_SECRET = 'db-password-123456';        // 宿主机侧机密:下面 [C] 看它能否泄漏
const ALLOWED_HOSTS = new Set(['example.com']);       // 部署时注入的出站白名单

function runUntrusted(code) {
  return new Promise((resolve, reject) => {
    const w = new Worker(path.join(__dirname, 'lab2_worker_sandbox.js'), {
      // 堆上限:只压 V8 堆,管不住 ArrayBuffer/原生资源,更不是权限边界
      resourceLimits: { maxOldGenerationSizeMb: 32 },
      workerData: { code },
      stdout: true, stderr: true,
    });
    const timer = setTimeout(() => { w.terminate(); reject(new Error('超时,已强制回收')); }, 2000);
    w.on('message', (msg) => {
      if (msg.type === 'fetch') {                     // 仅约束“经 host 申请”的出站
        if (!ALLOWED_HOSTS.has(msg.host)) {
          w.postMessage({ type: 'fetch-result', error: `出站被拒:${msg.host} 不在白名单` });
        } else {
          w.postMessage({ type: 'fetch-result', body: `【模拟】从 ${msg.host} 取回的数据` });
        }
        return;
      }
      clearTimeout(timer); w.terminate(); resolve(msg);
    });
    w.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

(async () => {
  // 被托管的“租户代码”。消息边界只挡得住“经 host 申请”这条路,
  // 租户代码仍在 Worker 自己的全局作用域里跑——process 触手可及。
  const evil = `const r = await host.fetch('internal-admin.corp'); return r;`;
  console.log('[A] 经 host 申请恶意域名:', JSON.stringify(await runUntrusted(evil)));
  const good = `const r = await host.fetch('example.com'); return r;`;
  console.log('[B] 经 host 申请白名单域名:', JSON.stringify(await runUntrusted(good)));

  // [C] 租户不理会 host,直接伸手拿 Worker 全局里的 process:白名单形同虚设
  const bypass = `return {
    envSecret: process.env.LAB_SECRET,
    fsReachable: !!process.getBuiltinModule('node:fs').existsSync('/etc/hosts'),
  };`;
  console.log('[C] 绕过 host 直取 process =', JSON.stringify(await runUntrusted(bypass)));
})();
```

```js
// lab2_worker_sandbox.js —— 沙箱侧:独立 V8 isolate,与宿主机无共享 JS 堆
'use strict';
const { workerData, parentPort } = require('node:worker_threads');

const host = {
  fetch(hostName) {                                   // 能力句柄:只是一次消息投递
    return new Promise((resolve) => {
      parentPort.postMessage({ type: 'fetch', host: hostName });
      parentPort.once('message', (m) => resolve(m));  // 等宿主机代回
    });
  },
};

(async () => {
  // 租户代码包进严格模式异步函数。诚实:new Function 的函数体在 Worker 自己的
  // 全局作用域求值,作用域链不会被 host 参数截断——Worker 全局里有 process,
  // 于是租户能绕开 host,直接 process.getBuiltinModule('node:fs')。
  const fn = new Function('host', `"use strict"; return (async () => { ${workerData.code} })();`);
  try {
    parentPort.postMessage({ type: 'result', ok: true, result: await fn(host) });
  } catch (e) {
    parentPort.postMessage({ type: 'result', ok: false, error: e.message });
  }
})();
```

```bash
$ node lab2_worker_host.js
[A] 经 host 申请恶意域名: {"type":"result","ok":true,"result":{"type":"fetch-result","error":"出站被拒:internal-admin.corp 不在白名单"}}
[B] 经 host 申请白名单域名: {"type":"result","ok":true,"result":{"type":"fetch-result","body":"【模拟】从 example.com 取回的数据"}}
[C] 绕过 host 直取 process = {"type":"result","ok":true,"result":{"envSecret":"db-password-123456","fsReachable":true}}
```

对照 12.1.3，`[A]`/`[B]` 里消息边界确实挡住了 12.4.1 那条「属性链」：`fetch` 只是消息投递、出站裁决在沙箱外、`resourceLimits` 与超时对应平台的 CPU/内存硬限，结构化克隆只搬**值**、不把宿主机函数或对象递进去，所以租户拿不到**宿主机 realm** 的 `Object`/`Function`，那条构造器链无从搭起。但 `[C]` 立刻戳破了「能力沙箱」的幻觉——租户代码运行在 Worker 自己的全局作用域里，那里有自己的 `process`：`process.env` 是宿主机环境的副本（直接读到 `LAB_SECRET`），`process.getBuiltinModule('node:fs')` 返回的是真正的 `fs`，uid 与 seccomp 域和宿主机完全一致。白名单只挡得住「经 host 申请」的流量，租户一伸手就把它绕过去了。**这正是 Node 官方从不把 `worker_threads` 列为安全机制的原因：它消除的是 realm 级的属性链逃逸，给不了资源级的最小权限。** 要真正托管不可信代码，必须在它之外再叠 12.4.3 的 `--permission`——实测叠上后 `[C]` 里的 `fs` 调用会抛 `ERR_ACCESS_DENIED`（注意 `--permission` 也管不住 `process.env`，它没有 env 权限项），或者更彻底地直接上进程/OS 边界。libuv 与原生层的 bug 依旧共享地址空间这一层，从 `[C]` 起就无需假设引擎有漏洞：一条 `getBuiltinModule` 就够了。

### 12.4.3 再进一步：运行期默认拒绝

Node 自 v18.17/v20 起以 `--experimental-permission` 提供权限模型，在 v22.13/v23.5 转正为 `--permission`；本书写作所用 v26 上带前缀的旧参数已移除，读者在更早版本（< 22.13）需把下面示例里的 `--permission` 换成 `--experimental-permission`。它把 Deno 的默认拒绝语义搬进运行时——检查点在 C++/内建模块层，不在 JS 层：

```bash
$ echo 'TOP-SECRET' > secret.txt
$ node --permission -e "try{require('node:fs').readFileSync('secret.txt','utf8')}catch(e){console.log('默认拒绝:',e.code,'->',e.resource)}"
默认拒绝: ERR_ACCESS_DENIED -> /private/tmp/booklab/secret.txt
$ node --permission --allow-fs-read=$(pwd -P)/secret.txt -e "console.log('白名单文件:', require('node:fs').readFileSync('$(pwd -P)/secret.txt','utf8').trim()); try{require('node:fs').readFileSync('/etc/hosts','utf8')}catch(e){console.log('其余仍拒:',e.code,'->',e.resource)}"
白名单文件: TOP-SECRET
其余仍拒: ERR_ACCESS_DENIED -> /etc/hosts
```

三级阶梯走完：realm 隔离（可逃逸）→ isolate + 消息边界（堵属性链，仍共享进程）→ 运行期权限语义（默认拒绝，挡越权不挡内存破坏）。**真要托管不可信代码，要么换权限语义完备的运行时并在进程外再套 OS 边界，要么直接上 namespace/seccomp/gVisor/MicroVM**——Cloudflare 的托管架构正是「本节的最终形态 + 第 3/4 章外层兜底」的产品化。

## 12.5 案例复盘：CVE-2020-6418

| 时间 | 事件 |
| :--- | :--- |
| 2017 年（Chrome 60 时代） | 引入缺陷的改动合入 TurboFan（Project Zero 公布的 Bug-Introducing CL） |
| 2020-02-24 | Chrome 80.0.3987.122 修复；Project Zero 定性为 TurboFan 副作用建模错误（incorrect side-effect modelling） |
| 2020-02~03 | Google TAG 的 Clément Lecigne 确认**在野利用**：与 Windows 零日、Android n-day 串联，用于钓鱼站点（watering hole）攻击 |
| 2020-08-05 / 2021-01 | Samuel Groß 与 Sergei Glazunov 先后发布 RCA 与 In-the-Wild 系列分析 |

**根因（机制层）**。TurboFan 做类型推断时，`NodeProperties::InferReceiverMapsUnsafe` 沿副作用链（effect chain）回溯对象出生点，推断它的 Map——V8 的隐藏类（hidden class），决定对象字段布局与数组元素种类（elements kind）。推断结论分两档：「可靠」（运行时必然还是这个 Map）与「不可靠」（曾经是这个 Map，调用方必须插 `CheckMap` 或走 CodeDependencies 复查）。推断规则一路走一路检查节点的 `kNoWrite` 标志：遇到可写副作用的节点就降级为「不可靠」。唯独对 `kJSCreate` 节点——创建对象的操作——处理写岔了：当被推断的对象不是这个 JSCreate 的产物时，循环直接越过它继续走，**忘了降级**。可 `JSCreate` 是有副作用的：构造器或 `Reflect.construct` 的 `new.target`/handler 可以跑任意 JS——比如一个 Proxy 钩子，在编译期无法预见的时机把目标数组的元素种类从 SMI（小整数编码）改成 Double（浮点数组），即一次 Map 转换。于是已生成的机器码拿着过期的 Map 假设继续写元素：按 SMI 的宽度和编码往一个已经变成 Double 布局的堆缓冲区里写——**SMI/Double 类型混淆**。

**利用链**。类型混淆给出 `fakeobj`（让引擎把一个任意数值当作对象指针解引用）；用它在堆上伪造一个 TypedArray 对象，`buffer` 指向攻击者选的地址——任意读写达成；最后一步，覆写一段 **JIT 编译出的 WebAssembly 函数的机器码**为 shellcode。注意这一跳：平台「只允许 JS 和 Wasm」并没有把攻击留在语言沙箱里——引擎把 Wasm 编译成真正的本机代码，而那段本机代码就在同进程、同地址空间里，是现成的 RWX 落点。

**修复与纵深**。补丁把 JSCreate 的推断按规则降级（JSCreate 早被正确标注了副作用，是**消费推断结果的代码**给它开了后门）。Project Zero 在 RCA 里点出两件让防御者睡不着的事：其一，这类 JIT 副作用 bug 通常**不产生可观察的运行时错误**，通用模糊测试很难撞见，该漏洞更可能出自对安全关键函数的人工审计；其二，副作用建模类缺陷「在所有主流引擎中都曾被发现和利用」——这是一个 bug 类，不是孤例。此后 Chromium 的应对是结构性的：堆内指针破坏圈进 V8 堆沙箱（V8 Sandbox）、JIT/Wasm 代码页用 MPK/PKU 管理读写权限、隔间化编译流水线——全部是第 11 章的主责，此处只需记住一句：这些加固是在**补进程内模型的债**。

**对进程内沙箱的四条启示**：

1. **引擎 bug 即逃逸**。对 isolate 型沙箱，JIT 编译器的正确性就是内核的级别；TCB 不是「V8 的核心解释器」，是「V8 的全部优化假设」。
2. **逻辑 bug 不崩溃，fuzzer 失明**。类型推断错误只在「恰好按错的假设算下去」时显形，这决定了引擎类漏洞的供给曲线比内存安全语言更陡——密度型平台必须假设漏洞持续存在（12.2.1 的补丁间隙竞速因此是刚需而非锦上添花）。
3. **exploit 链的最后一段总是机器码页**。现代 V8 利用几乎都经 `fakeobj` → 伪造 TypedArray → 改写 JIT 代码页这条公路；Wasm 为它多铺了一条车道（第 13 章从格式一侧再看这个问题）。
4. **发布流水线是安全控制**。CVE-2020-6418 被在野利用时，它已在受支持版本修复——没打补丁的终端就是靶子。对 Workers 这类平台，「24 小时内全机器换 runtime」与「装 seccomp」同级。

## 架构权衡与选型建议

口径与附录 A 对齐，按本章主线补三列：

| 维度 | 进程内 Isolate（workerd/Deno） | WebAssembly（Wasmtime 等） | 容器/加固容器 | gVisor | MicroVM |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 隔离边界 | 引擎内存域（语言运行时） | 线性内存 + 边界检查 + 能力导入 | 共享内核（策略受限） | 用户态内核 | 硬件虚拟化 + 独立内核 |
| 冷启动 | 亚毫秒—毫秒（快照+热驻留） | 微秒—毫秒 | 50–300 ms | ~100 ms | 100–250 ms（快照恢复更低） |
| 单租户内存 | MB 级，单进程数千租户 | 极低 | MB 级 | 10–30 MB | 5–20 MB |
| 任意 Linux 二进制 | 否（JS/TS/Wasm） | 否（需编译到 Wasm） | 是 | 高兼容 | 是 |
| **JS 生态覆盖率** | 纯 JS ≈100%（含兼容层）；**原生 addon = 0**，悬崖式 | 纯 JS 无关；JS 引擎本身可编译为 Wasm 间接跑 | 100%（含原生 addon） | 近 100% | 100% |
| **单引擎漏洞的爆炸半径** | 全进程全部租户 | 宿主进程内全部实例（引擎实现/宿主函数缺陷，13.6）；仅每实例独立进程/VM 时为单实例 | 全节点（共享内核） | Sentry 内全租户 | 单 VM |
| **可抢占/动态迁移** | 极强：isolate 随时驱逐/迁进程/迁机 | 可缓存编译产物、快速重建、可抢占；运行态无通用序列化 | 中 | 中 | 弱（迁移重） |
| 典型场景 | 边缘函数、请求级 API 胶水、插件热路径 | 插件/MCP 工具、零权限函数组合 | 内部微服务、CI | 无 KVM 的多租户 K8s | 不可信代码默认层 |

结论：

- **用**：负载是纯 JS/TS、生命周期以毫秒计、租户密度是核心成本、且你能像 Cloudflare 一样把「API 减法 + 能力注入 + 外层 OS 兜底」三件套做全。三件套缺一件就不算这套架构，只是「碰巧没人攻击的共享进程」。
- **不用**：代码要碰原生扩展或任意二进制；单任务 CPU 以分钟计；安全评审不肯接受「V8 的 TCB + 24 小时补丁竞速」这个假设；以及——最常见的错误——只是想「比容器轻一点」却拿它当多租户安全边界。
- 面向 Agent 负载：LLM 生成代码的默认层仍是 MicroVM/gVisor（第 17 章决策树）；isolate 家族的用武之地是 Agent 工具面里那层「高频、轻、纯 JS」的胶水执行，或以 Wasm 形态与下一站汇合。

## 本章小结

- isolate 隔离的是堆、GC 与代码空间，不是虚拟地址空间：它是内存隔离域，不是安全边界——这是本章一切安全推理的公理。
- 亚毫秒冷启动靠快照、字节码缓存、热驻留与请求级上下文切换四根支柱；换来的密度（单进程数千租户、约百倍于容器的启动速度、10 倍级的进程隔离开销差）是这台机器的全部商业理由。
- 权限层是另一半设计：Workers 用「无 API 即无访问」+ bindings 能力注入 + supervisor/代理进程 + 启动后即焊死的 namespace/seccomp；Deno 用默认拒绝 + 权限描述符 + 嵌入层检查。两者都是主线二（Ambient → Capability）的机制例证。
- 共享地址空间欠两笔账：引擎漏洞（爆炸半径 = 全进程，补丁间隙竞速是唯一解）与 Spectre（没收本地时钟、级联减速、DyPrIs 动态迁移、天级重排）。Lab 与案例从两端夹击同一命题：`vm` 的一条属性链能逃逸，TurboFan 的一个建模错误也能逃逸——**引擎 bug 即逃逸**。
- 下一章预告：既然进程内模型的安全终究要押注引擎正确性，能不能把「信任对象」从庞大的引擎换成一份**可静态验证的字节码格式**？第 13 章进入 WebAssembly——线性内存与护栏页、结构化控制流带来的先天 CFI、Fuel 计量与 WASI 的能力导入，看看「格式即沙箱」的赌注能走多远。

## 延伸阅读

- Samuel Groß & Sergei Glazunov，*CVE-2020-6418: Chrome incorrect side-effect modelling issue in Turbofan leading to type confusions*，Project Zero，2020-08。一个 JIT 逻辑漏洞的完整因果链与在野利用路径，读「推断可靠/不可靠」的契约如何被违反。
- Sergei Glazunov，*In-the-Wild Series: Chrome Exploits*，Project Zero，2021-01。本案例的实战语境：与 Windows/Android 漏洞的串联方式与攻击场景。
- Samuel Groß，*Exploiting Logic Bugs in JavaScript JIT Engines*，Phrack #70，2021。JIT 逻辑漏洞利用方法论的权威综述，理解为何类型混淆是引擎逃逸的「万能钥匙」。
- Kenton Varda，*Mitigating Spectre and Other Security Threats: The Cloudflare Workers Security Model*，Cloudflare Blog，2020。两层沙箱、能力 RPC、级联减速的第一手设计陈述；官方文档「Security model」页是其文档化版本。
- Cloudflare × TU Graz，*Dynamic Process Isolation*（2021）与 *A revisit of remote Spectre attacks on Cloudflare Workers*（2026）。前者是性能计数器检测与动态进程隔离上线记，后者是对远程计时攻击的再测量——攻防均未结束的活教材。
- 浏览器引擎侧的对照：*A year with Spectre*（v8.dev/blog/spectre）与 arXiv:1902.05178。读引擎能做什么、做不到什么。
- Cloudflare Workers 文档 *How Workers works* 与 *Security model* 页。isolate 生命周期、驱逐条件、cordon、supervisor、补丁间隙的当前口径。
- Deno 文档 *Security and permissions* 与 Node.js 文档 *vm* 模块警告节。两代运行时对「默认拒绝」与「什么不是安全机制」的表述。
- workerd 源码仓库（`github.com/cloudflare/workerd`）。读 `src/workerd/` 下的 Cap'n Proto 接口定义，能力注入不是比喻，是 `.capnp` 文件。

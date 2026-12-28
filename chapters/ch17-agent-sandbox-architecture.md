# 第 17 章 AI Agent 沙箱全景架构与选型决策框架

> **本章学习目标**：
> - 能按「生命周期 / 状态 / 网络 / 资源」四维拆解任意 AI Agent 工作负载，并给出与其失败爆炸半径相匹配的隔离边界；
> - 能用决策树与六大家族矩阵在六个技术家族之间做出**可辩护**的选择，并说清为什么同一个产品往往需要三套隔离；
> - 能读懂托管沙箱平台的公开架构文档，判断其 SDK 抽象背后真实的隔离原语、能力上限与迁移成本；
> - 能独立产出一份可评审、可复用的沙箱选型备忘录（工程工件，而非一次性结论）。

## 17.0 开篇：同一个产品的三段决策

假设你负责一个 AI 数据分析与编程产品，三个月内它长出三条产品线，而架构评审记录里出现了三次互相矛盾的结论。

第一条是 **Code Interpreter**：用户问「算一下这批订单的分位数」，模型现场写一段 pandas 代码，跑二十秒，返回一张图和一个 CSV。决策是 **gVisor**（见第 7 章）：执行短、状态少、几乎不需出站，但代码百分之百由模型即兴生成、租户彼此敌意，而宿主机是标准云租户实例，拿不到 `/dev/kvm`，MicroVM 被物理条件直接砍掉。

第二条是 **Coding Agent**：给一个仓库地址，Agent 自己 `git clone`、装依赖、跑构建、改二十个文件、开 PR，一轮三十分钟。决策是 **Firecracker 快照池**（见第 9 章）。物理条件变了（为此买了裸金属），需求也变了：要完整 Linux（`apt`、`node-gyp`、Docker 套容器都可能出现）、要持久工作区，最关键是**快照回滚**——第 7 次尝试跑挂了测试，需要回到第 5 次的干净状态重跑分支，而不是重装一遍依赖。

第三条是**内部工具链**：十几台 MCP 工具服务器。决策是**加固容器**（Rootless `podman` + 完整加固清单，见第 6 章）：代码经评审、来源单一，但要长期持有若干内部服务凭证，且需被现成 CI 与监控生态纳管。给它开 microVM 反而**降低**安全性——多租户编排层自身成了新攻击面，而它的真实威胁不在「执行任意代码」这一侧，在「凭证被滥用」那一侧。

三套隔离，同一个产品。这不叫混乱，这叫把隔离强度当作**负载属性**而非**产品属性**来分配。反过来才叫混乱：不少团队第一版架构是一个「沙箱服务」用一个隔离等级服务全部负载，结果双向失败——取强隔离，冷启动与内存开销吞掉毛利，开发者为「等三秒才能 `echo`」而绕过平台；取弱隔离，最弱一环决定整体，一次间接提示词注入（Indirect Prompt Injection）就能从内部工具链横向走到用户数据。本章把它做成工程方法：17.1 拆解负载与分级，17.2 给决策树、矩阵与混合分层，17.3 解剖五个托管平台，Lab 给可复用工件，最后用两个公开案例收口。

## 17.1 五大典型 AI Agent 工作负载拆解

讨论「用什么沙箱」之前先固定提问顺序，顺序不可换：**活多久**（单次执行是毫秒、分钟还是天）、**留什么**（跨执行保留的状态有多大、重建多贵）、**要联网吗**（合法必需哪些目的主机、能否全断）、**吃多少**（CPU/内存/磁盘/GPU 的量级与尖峰）、**最坏情况影响谁**（代码完全被对手控制时，损失落在哪一层）。

第五问决定隔离强度，前四问决定实现该强度的**代价能否接受**。第五问的答案用统一的爆炸半径（Blast Radius）分级表达：

| 级别 | 含义 | 典型后果 |
| --- | --- | --- |
| L0 | 仅影响沙箱自身 | 输出错误、执行失败 |
| L1 | 影响本租户本会话资产 | 工作区被破坏、会话数据丢失 |
| L2 | 影响本租户跨会话资产 | 仓库被污染、持久卷被删、包缓存被投毒 |
| L3 | 影响本租户身份边界 | 云凭证/SSH 密钥/Git 令牌被窃取，可横向到生产 |
| L4 | 影响平台与其他租户 | 沙箱逃逸（Sandbox Escape）到宿主机、跨租户读取内存、供应链沦陷 |

**任何运行模型即兴生成代码的负载，隔离层设计目标都必须把爆炸半径从 L3 压到 L1**：L4 由逃逸难度决定（第 20 章），L3 由凭证位置决定（第 15 章），L2 由持久化边界决定（第 14 章）。这三句是本节全部分析的支点。

### 17.1.1 Code Interpreter：短命、无状态、强防逃逸

**形态与状态**：一次问答内创建一个 Jupyter 风格的常驻 Python 内核，模型提交片段、在同一解释器状态里执行，回传 stdout、异常与图片文件，闲置数分钟后销毁。进程级短命，但**不是无状态**——这是此类产品最常见的错误假设：第 3 段代码依赖第 1 段定义的变量与第 2 段写出的 CSV。状态 = 内核内存 + 会话工作目录，不必跨会话持久化但必须会话内一致；快照在这里的价值是**加速创建**（见 17.3），不是回滚。

**网络**：目标完全断网。装包在模板构建期离线完成、查资料由模型侧检索工具负责，都不该交给被执行的代码；五类负载里只有它能出站全关，网络策略因此不需要设计，只需要证明。

**资源**：封顶项不止 CPU 与内存：`memory.swap.max=0`（否则内存炸弹变成宿主机磁盘 I/O 风暴）、`pids.max`（防 Fork Bomb）、磁盘配额、**墙钟超时**（死循环比资源炸弹常见）、stdout 字节上限（超大输出会反向撑爆模型上下文）。

**推荐边界**：gVisor（`runsc`）或 MicroVM，都比加固容器高一级——理由不是「容器会逃逸」这种黑盒句：代码完全由对手（可经提示注入操纵模型的攻击者）决定，而 `runc` 家族的边界就是宿主机内核的系统调用面（seccomp 过滤后仍有数百个可达），gVisor 把这块面搬进用户态内核 Sentry，MicroVM 直接换一个内核。有 `/dev/kvm` 且延迟够则 MicroVM 是更强默认，否则 gVisor 为务实解（第 7 章）。

**爆炸半径**：设计良好为 L1；真实凭证进了环境变量 → L3，挂了宿主机卷或 Docker socket → L4。

### 17.1.2 Coding Agent：持久工作区、受控包管理与快照回滚

**形态与状态**：完整 Linux 用户空间（`git` + 构建工具链 + 包管理器），工作区从小时级到跨天存活。状态是它的全部复杂性来源：工作区分三层——Git 跟踪的源码、未跟踪的产物与依赖目录（`node_modules`、`target/`、`.venv`，重建要几十分钟）、包管理器与 shell 缓存。回滚要同时盖住三层，需要**内存 + 磁盘 + 进程状态**的完整快照而非只回滚文件系统的检查点树，这直接把选择推向 MicroVM 的快照/恢复或 CRIU（第 14 章）：只要求「回到 clone 时」则容器 + Git 就够，要求「回到第 5 轮那次已装好依赖的状态」就必须有 VM 级快照。

**网络**：不可能全断（包管理源、Git 主机、被测代码需要的本地服务）。策略是默认拒绝 + 域名白名单 + 经代理注入凭证。两个必须点名的威胁：`postinstall` 钩子让依赖安装本身执行第三方代码，等于把不可信执行点放进构建阶段；白名单主机上的上传端点自己就是外泄通道（在 `github.com` 开个 Gist 即可），所以域名白名单**必要但不充分**。

**资源**：CPU/内存高一个量级，磁盘数十 GB；会话长、并发低，**成本由活跃秒而非启动次数决定**，MicroVM 的开销因此可接受，而暖池与 Scale-to-Zero（缩容至零）左右成本（第 16 章）。

**推荐边界**：Firecracker microVM + 模板快照池（要 GPU/设备透传则 Cloud Hypervisor 或 Kata）。工作区持久化放独立块设备或对象存储上的 diff 链，**不进 VM 本地盘**，否则快照恢复与故障迁移互相打架（第 14 章）；凭证一律不进沙箱。

**爆炸半径**：天然贴近 L2（污染仓库与包缓存），凭证在沙箱内则 L3。OpenAI 公开文章点过一个变体：Agent 把恶意代码注入 `node_modules/prettier`，该目录常被 Git 忽略而不出现在 `git status` 里，用户编辑器保存时执行了这份副本——执行发生在沙箱**之外**。可见边界必须与「用户后续会执行什么」一起考虑。

### 17.1.3 Computer-Use / Browser Agent：屏幕里的敏感数据与三条污染通道

**形态与状态**：沙箱内有图形栈（`Xvfb` 或无头 Wayland 合成器）、浏览器或桌面应用，截图通道把画面交给模型，模型回吐鼠标键盘事件（浏览器隔离机制主责第 11 章，这里只谈负载边界）。会话级，但登录态才是真正的状态——为省事复用用户真实浏览器 profile，等于把全部会话 cookie 交进沙箱。

**污染面（本章对该负载唯一想展开的机制讨论）**：除文件与网络外，GUI 沙箱多出三条常被漏掉的通道。

- **剪贴板 / X selection**：X11 的 selection 归属全局选择所有者，沙箱内的窗口能读到用户在其他窗口复制的内容（包括密码管理器刚复制的一次性密码）。`Xvfb` 只是虚拟显示、不是安全边界，边界在于该 X server 是否只有沙箱内客户端；稳妥做法是默认关闭，或做成需用户显式动作的单向通道。
- **D-Bus 会话总线**：它连着文件管理器、密钥服务、通知服务，能读写配置、发起打开文件。必须给沙箱私有总线地址，而不是复用宿主机的 `$DBUS_SESSION_BUS_ADDRESS`。
- **屏幕本身**：模型读到的像素就是它的输入——用户屏幕上开着的邮件、聊天记录、日历都是**间接提示词注入**载荷；反过来它看到的敏感内容会随截图上传到推理服务端，构成数据外泄。对策是独立显示 + 只渲染任务相关窗口（第 11 章）。

**资源**：图形是主要成本：桌面会话常态占数 GB 内存且几乎无法 Scale-to-Zero，定价必须按「桌面分钟」计。

**推荐边界**：microVM 或 gVisor + **一次性浏览器 profile** + 不与宿主机共享文件系统（只允许单向、限目录、限大小的投递）+ 私有 D-Bus + 剪贴板默认关。必须访问用户已登录的站点时，那是一项 L3 决策，要单独评审。

**爆炸半径**：复用登录态时直接是 L3（账号接管），且账号权限通常比云凭证更接近真实资产（邮箱、OA、支付）。

### 17.1.4 MCP Tool Server：每个工具一个边界，声明什么就给什么

**形态**：Agent 通过 MCP 调用第三方工具，最常见的传输是 stdio——Agent 在**自己机器上 fork 一个子进程**靠标准输入输出通信。这个传输方式本身就说明了风险：子进程默认继承父进程的全部环境权限（Ambient Authority）。状态为长驻进程加本地缓存。**边界设计三条规则**：

1. **每工具一实例，不共享进程**。挂五个服务器就是五个互不可见的边界：独立文件系统视图、独立出口策略、独立的最小化环境变量集。
2. **校验声明能力与实际行为**。工具描述是自然语言声明，不可信；做法是双向比对：静态侧从安装物提取事实（包名版本、有无 HTTP 客户端、安装钩子），运行侧在沙箱外部采集真实行为（域名、路径、系统调用）比对差异（第 18 章）。
3. **能力在启动时给定，而不是继承**。启动器显式构造环境：只读挂运行时目录、只写自己的数据目录、网络默认关。

**为什么优先 Wasm**：若工具是纯函数式（输入 → 输出，少量文件/网络 I/O），Wasm + WASI（WebAssembly System Interface）天然匹配——线性内存 + 护栏页给出内存边界，I/O 经预打开目录（Preopened Directory）显式导入，根本没有「继承环境」这回事（见第 13 章）；WIT/组件模型把能力声明变成接口的一部分而非文档里的一句话。约束也清楚：绝大多数现存 MCP 服务器是带原生依赖与子进程的 npm/pip 包，编译不到 Wasm，此时退到加固容器或 OS 原语（`bwrap`/Seatbelt）。

**爆炸半径**：最容易被推到 L3 的负载，且不需要任何漏洞——只需要「继承」。17.5 的 CVE 就是这条路径。

### 17.1.5 Multi-Agent 协作拓扑：为什么不共享沙箱，以及能力句柄怎么给

流行做法是让多个 Agent 共用一个工作目录，因为省事：A 写文件 B 读文件，不需要传输机制。这个设计有两处结构性缺陷。

**其一，提示注入的横向移动。** Agent A 处理外部内容（网页、工单、邮件）时被注入，于是在共享目录里留下一份「看起来像项目文档」的文件，里面藏着给 B 的指令；B 没有理由怀疑它——它来自同事。共享沙箱内的 IPC、共享文件系统、共享环境变量全是注入载体的投递通道，而事后无法区分「A 正常产生的文件」与「A 被注入后留下的诱饵」。这是横向移动（Lateral Movement）的 Agent 版本，只不过移动的不是特权而是信念。

**其二，审计归因混淆。** 共享沙箱里，一次对生产配置文件的写入无法可靠归因到某个 Agent：内核侧看到的是同一命名空间内的同一棵进程树。第 18 章的执行收据（Execution Receipt）要求「谁在什么授权下做了什么」可判定，共享沙箱从根上破坏这一点。

**结论**：每个 Agent 一个沙箱，跨 Agent 的数据交换走显式中介；交换方式不要选「传凭证」，要选**能力句柄（capability handle）委托**。

```mermaid
sequenceDiagram
    participant O as "编排器<br/>（沙箱外）"
    participant A as "AgentA·取数<br/>（沙箱 A）"
    participant D as "数据集挂载<br/>（只读）"
    participant B as "AgentB·建模<br/>（沙箱 B）"
    O->>D: "打开数据集，<br/>限定范围 R"
    D-->>A: "签发只读句柄h<br/>：<br/>限目录/限行数<br/>/TTL30min"
    A->>O: "返回h+结果摘<br/>要<br/>（不回传底层<br/>凭证）"
    O->>O: "h'attenuate(h<br/>R'⊂R)：<br/>只可衰减，<br/>不可扩大"
    O->>B: "把h'作为唯一<br/>数据入口交给B"
    B->>D: "凭h'读取子集<br/>R'"
    D-->>B: "数据（每次读取<br/>独立审计，<br/>归因到 B）"
```

关键约定三条，都来自第 1 章的能力安全结论：**句柄不可扩大**（只能衰减——TTL 改短、范围收窄；扩大请求必须由编排器与用户策略重新授权）；**句柄不是凭证**（B 拿不到对象存储密钥，只拿到受限引用，可以是预签名 URL、文件描述符或带衰减链的 macaroon）；**句柄呈现是显式的**（B 的沙箱配置里能看到自己持有哪些句柄，因此可审计）。扇出场景（同一数据集开八个 Agent 并行）让每个 Agent 从同一个只读快照克隆出**自己的可写覆盖层**：读共享、写私有，既最省内存又最易归因。

### 17.1.6 五类负载汇总表

| 负载 | 生命周期 / 状态 | 网络 | 资源画像 | 推荐边界 | 爆炸半径（目标 / 常见退化） |
| --- | --- | --- | --- | --- | --- |
| Code Interpreter | 秒—分钟；内核内存 + 临时目录 | 出站全关 | 内存尖峰；需 PID/磁盘/输出上限 | gVisor，有 KVM 则 MicroVM | L1 / 凭证入环境 → L3 |
| Coding Agent | 小时—天；Git 工作区 + 依赖缓存 | 包管理与 Git 白名单 | 高一个量级；按活跃秒计 | MicroVM + 快照池（无 KVM 则 gVisor） | L1 / 污染依赖 → L2，凭证 → L3 |
| Computer-Use | 会话级；一次性 profile | 目标站白名单；截图受控 | 桌面级内存，无法缩容至零 | MicroVM/gVisor + 私有 X server、D-Bus，剪贴板默认关 | L1 / 复用登录态 → L3 |
| MCP Tool Server | 长驻；工具自有缓存 | 默认关，按工具白名单 | 低但长驻累积 | Wasm/WASI，否则每工具一个容器或 `bwrap` | L1 / 继承环境 → L3 |
| Multi-Agent | 每 Agent 一沙箱；只读快照 + 私有覆盖层 | 每 Agent 独立策略 | 扇出型，靠共享只读层压内存 | 编排层在沙箱外 + 句柄中介 | L1 / 共享沙箱 → 横向移动与归因失效 |

## 17.2 决策树、六大家族矩阵与混合隔离

### 17.2.1 五问决策树

决策树的顺序本身就是论点：先排除物理上不可行的，再排除能力上不满足的，最后才用信任等级决定「要不要再升一级」。

```mermaid
flowchart TD
    START["一段代码<br/>即将被执行"] --> Q0{"执行在开发者<br/>本机？"}
    Q0 -->|"是：本机"| OSPRIM["OS 进程原语<br/>bwrap/Seatbelt<br/>/ MXC + 沙箱外<br/>出口代理"]
    Q0 -->|"否：平台"| Q1{"可编译到 Wasm<br/>且 I/O 可显式<br/>声明？"}
    OSPRIM ~~~ Q1
```

（接上图）代码需在平台执行时，先判断能否编译到 Wasm 且显式声明 I/O，再按语言与租户敌意度逐级选择隔离强度。

```mermaid
flowchart TD
    Q1{"可编译到 Wasm<br/>且 I/O 可显式<br/>声明？"}
    Q1 -->|是| WASM["Wasm + WASI<br/>线性内存 +<br/>护栏页<br/>预打开目录"]
    Q1 -->|否| Q2{"需完整 Linux<br/>任意二进制<br/>/子进程？"}
    Q2 -->|"否：单语言"| ISO["进程内 Isolate<br/>V8 /<br/>Dynamic Worker"]
    Q2 -->|是| Q3{"租户敌意度高<br/>？<br/>模型即兴或外<br/>部代码"}
```

（接上图）需要完整 Linux ABI 时，按租户敌意度选择容器、MicroVM 或 gVisor，并据此决定是否预留设备透传能力。

```mermaid
flowchart TD
    Q3{"租户敌意度高<br/>？<br/>模型即兴或外<br/>部代码"}
    Q3 -->|"中低：已审"| CONT["加固容器<br/>Rootless<br/>+ 完整加固清单"]
    Q3 -->|高| Q4{"/dev/kvm 可用？"}
    Q4 -->|是| MVM["MicroVM<br/>Firecracker /<br/>CH"]
    Q4 -->|"否：常态"| GV["gVisor runsc<br/>Systrap<br/>不依赖 KVM"]
    MVM --> Q5{"需要 GPU<br/>或设备透传？"}
    GV --> Q5
    MVM ~~~ GV
    Q5 -->|"是：需透传"| SW["Cloud<br/>Hypervisor /<br/>Kata + VFIO<br/>gVisor nvproxy"]
    Q5 -->|否| DONE["补网络与凭证层<br/>补遥测与熔断"]
    SW --> DONE
```

两个易用错的出口。`Q0` 不是技术可行性问题，而是**复制环境的成本能否接受**：本地开发机上，工作区、工具链、真机模拟器都在宿主机，搬进 VM 的代价常超过隔离收益（17.5 展开）。`Q2 → ISO` 有隐含前提：同租户内隔离，V8 Isolate 扛不住「任意 JS + Spectre 类侧信道」的双重威胁（第 12 章）。

### 17.2.2 六大家族选型矩阵（扩展两列）

本矩阵在附录 A 的基础上**新增「可承受的租户敌意度上限」与「审计需求适配」两列**。

| 技术家族 | 代表项目 | 隔离边界 | 典型冷启动 | 每实例内存开销 | 任意 Linux 二进制 | GPU | **可承受的租户敌意度上限** | **审计需求适配** |
| --- | --- | --- | --- | --- | :---: | :---: | --- | --- |
| OS 进程原语 | `bwrap`、Landlock、Seatbelt、MXC | 共享内核，策略受限 | < 10 ms | KB 级 | 是 | 原生 | **同租户内**（用户自己批准过环境与命令） | 中：策略可审计，但沙箱内外共用内核事件流，归因需额外插桩 |
| 标准/加固容器 | `containerd`、`crun`、Rootless `podman`、Sysbox | 共享内核 + 强配置 | 50–300 ms | MB 级 | 是 | 成熟 | **半可信**（内部评审过的代码与工具） | 中高：OCI 配置即声明，可 diff 可评审 |
| 用户态内核 | gVisor `runsc` | 用户态内核接管 syscall | ~100 ms | 10–30 MB | 高兼容（部分调用受限） | `nvproxy` | **高**（任意 LLM 生成代码，多租户） | 高：syscall 全经 Sentry，是天然的策略与记录点 |
| MicroVM | Firecracker、Cloud Hypervisor、Kata | 独立客户机内核 + 硬件虚拟化 | 100–250 ms（快照恢复 < 100 ms） | 5–20 MB | 完整 | VFIO（CH/Kata） | **最高**（对外提供执行不可信代码的服务） | 最高：设备与网络全部显式建模，VM 生命周期即审计边界；快照可留存现场 |
| 进程内 Isolate | V8 Isolate、Deno、Cloudflare Workers | 语言运行时内存边界 | < 5 ms | 单进程内多实例 | 否 | 否 | 同租户内；跨租户需配合进程分层与计时器模糊化 | 中：可精确记录被调用的宿主机 API，但无进程级轨迹 |
| WebAssembly | Wasmtime、WasmEdge、wasmCloud | 线性内存 + 护栏页 + WASI 能力导入 | 微秒—毫秒 | 极低 | 否 | 早期 | 高（在能力面内）：默认零权限，未导入即不可达 | 高：宿主机 API 调用是唯一出口，天然可全部记录 |

读表要有的一条判断：**敌意度上限由隔离边界的性质决定，不由配置精细度决定**。容器加固到极限也变不成多租户敌意环境下的合格边界，因为它的边界仍是宿主机内核（第 6 章）；而 Wasm 的边界是内存模型而非系统调用，策略一片空白也是默认零权限——这正是主线二「环境权限 → 能力」在选型上的体现。

### 17.2.3 混合隔离：按层分配强度

单一隔离层服务全部负载已被 17.0 否定，正面答案是**在同一个工作流内分层**：编排、工具、代码执行分别选型，网络与凭证独立成第四层：

```mermaid
flowchart TB
    subgraph L1["编排层·半可信<br/>（Agent 主循环<br/>/ 模型调用 /<br/>状态机）"]
        ORCH["Rootless 容器<br/>seccomp +<br/>Landlock<br/>凭证+授权决策"]
    end
    subgraph L2["工具层 ·<br/>不可信第三方"]
        TOOL["每工具一实例：<br/>Wasm/WASI 优先<br/>bwrap/加固容器<br/>+ 最小环境"]
    end
    ORCH -->|能力句柄<br/>（只读数据/限<br/>域工具调用）| TOOL
```

（接上图）同一编排层向代码执行层下发任务描述与凭证占位符时，边界收紧为每任务一个 MicroVM。

```mermaid
flowchart TB
    subgraph L1["编排层·半可信<br/>（Agent 主循环<br/>/ 模型调用 /<br/>状态机）"]
        ORCH["Rootless 容器<br/>seccomp +<br/>Landlock<br/>凭证+授权决策"]
    end
    subgraph L3["代码执行层 ·<br/>敌意（模型<br/>即兴生成）"]
        VM["MicroVM 暖池<br/>+ 模板快照恢复<br/>无凭证/无卷<br/>无出站直连"]
    end
    ORCH -->|任务描述+凭证<br/>占位符| VM
```

（接上图）三层计算单元都不直连外网，统一经解耦的网络与凭证层出口。

```mermaid
flowchart LR
    subgraph NET["网络与凭证层<br/>（与计算层解耦<br/>跨层复用）"]
        PX["出口代理：<br/>默认拒绝 + SNI<br/>/Host 白名单<br/>占位符→真凭证"]
    end
    ORCH["编排层<br/>Rootless 容器<br/>凭证+授权决策"] --> PX
    TOOL["工具层<br/>每工具一实例<br/>Wasm/WASI 优先"] --> PX
    VM["代码执行层<br/>MicroVM 暖池<br/>无出站直连"] --> PX
```

| 层 | 职责 | 信任定位 | 每层典型开源栈 | 与相邻层的关键接口 |
| --- | --- | --- | --- | --- |
| 编排层 | Agent 主循环、模型调用、授权决策、状态持久化 | 半可信（凭证在此） | Kubernetes + `containerd`（Rootless）或 `podman`；策略用 Open Policy Agent | 向下只传**句柄与占位符**，永不传真实凭证 |
| 工具层 | 第三方工具/MCP 服务器 | 不可信但范围窄 | Wasmtime + WASI；或 `bwrap`/`nsjail` 逐工具包装 | 一次一调用的输入输出 + 声明能力校验 |
| 代码执行层 | 运行模型生成的任意代码 | 敌意 | Firecracker / Cloud Hypervisor / Kata；无 KVM 用 gVisor | vsock 上的执行代理（进程创建、文件读写、端口转发） |
| 网络/凭证层 | 出站控制、注入、审计 | 全租户共享的守门人 | `egress` 代理 + nftables；或 `slirp4netns`/`pasta` + 域名过滤（第 15 章） | 唯一出口；沙箱内只见占位符 |

每层强度都能从 17.2.1 的树里推出，分层的收益是**把最贵的隔离放在最小的面上**：敌意代码只在执行层、被压在一个 microVM 里；启动最频繁的工具调用跑在毫秒级 Wasm 上；重状态的编排服务跑在运维熟悉的容器里。反面教材是「为了统一可观测性把所有东西塞进 Kubernetes Pod」：Pod 承载不了敌意代码（共享内核 + 常见 `SYS_ADMIN` 与 device 暴露面），统一进去等于全平台降到最弱一层。第 16 章的 RuntimeClass 与 agent-sandbox CRD 正是为了在同一集群里**保留**这种分层差异。

## 17.3 现代托管沙箱平台解剖

以下描述**全部以其官方文档/开源仓库的公开自述为准**，未做渗透验证；平台能力随版本变化，选型前请重读当期文档。目的是抽象出一个可迁移的判断框架。

### 17.3.1 E2B：把「沙箱 = 恢复一个预启动快照」做成产品语义

据其开源仓库 `e2b-dev/infra`（及 `e2b-dev/runtime` 的 `docs/ARCHITECTURE.md`）自述，E2B 的沙箱是**独立 Linux 虚拟机**，启动快是因为「恢复预启动快照而不是冷启动」：模板由 Dockerfile/OCI 镜像构建，构建节点提取文件系统、装好依赖后**真正启动一次并拍下内存 + 磁盘 + VM 状态的完整快照**存入对象存储；创建沙箱即恢复该快照，内存页经 `userfaultfd` 按需分页（Demand Paging）加载，根文件系统是写时复制（Copy-on-Write, CoW）覆盖层。模板也可以「仅文件系统」，从它创建的沙箱走磁盘冷启动——这条区分对内存快照的安全陷阱很关键（快照可能带着运行时秘密，见第 9 章）。每个沙箱是一个独立 Firecracker 进程，在自己的 cgroup 与 network namespace 里，元数据经 MMDS 传入；客户机内的 `envd` 代理经 slot IP 或 vsock 暴露进程创建、文件读写与端口转发——这就是 SDK 里 `commands.run` / `files.*` 的实现基础。

最值得借鉴的是网络：每个沙箱分配一个**槽位**——network namespace + veth 对 + tap 设备、从 /16 取的宿主机唯一 IP、NAT，以及**每槽位一套 nftables 出站防火墙，其中含一个检查 SNI/Host 的 TCP 过滤器**用于域名允许/拒绝；槽位池化复用（默认预备 32 个、回收保留 100 个），是隔离边界与启动延迟折中的典型样本。控制面与数据面分离（API 决定跑在哪，节点 orchestrator 决定怎么跑，沙箱流量不经过 API），pause / checkpoint / fork 是一等语义。

### 17.3.2 Modal：gVisor 为默认、microVM 为选项的双运行时

据其文档《Sandbox security and isolation》自述，Modal 的 Sandbox 由**两种运行时之一**隔离：gVisor（在用户态实现 Linux 系统调用接口的容器运行时），或 VMs（自己的 microVM 与 Linux 内核，经硬件虚拟化与 KVM 隔离），并明确写「需要最强隔离的不可信代码选 VM 运行时」。这份坦白有价值：它公开承认 gVisor 与硬件虚拟化之间**存在**隔离等级差，而不是把二者混称「沙箱」。据其博客，Modal 于 2026 年 11 月宣布成为 gVisor 的维护者之一。

另两点相关。一是**内存快照**：把即将接受请求的容器状态存成文件再恢复，达到亚秒级冷启动（与 E2B 同构，差别在快照对象是 gVisor 容器）。二是**把工作区隔离直接说成爆炸半径控制**：Sandbox 默认无权访问同一 Workspace 内其他资源，因此「任何恶意代码的爆炸半径被限制在该 Sandbox 自身」——把爆炸半径写进产品文档值得学习。网络访问控制对两种运行时同样生效，快照与卷静态加密。

### 17.3.3 Cloudflare：同时提供两种隔离强度，并给出选择准则

据其 Sandboxes 文档，Cloudflare 提供两种环境：**Container**（跑 Linux 镜像，据其文档该容器运行在独占内核与网络的 microVM 内）与 **Dynamic Worker**（V8 引擎内沙箱 + 运行时外加的进程级沙箱，即 Workers 的 Isolate 模型）。真正的贡献是它写下来的**选择准则**：代码需要操作系统（子进程、原生扩展、`npm test`、常驻预览服务、编译器）就用 Container；代码只需调用你定义好的方法就用 Dynamic Worker——由你的 Worker 决定每个方法能触达什么，生成的代码「不继承 Worker 的 bindings、数据与凭证」，并可用 `globalOutbound: null` 完全断网。

这就是 17.2.3 的混合隔离被供应商文档直接说出来的例子：同一篇文档推荐的组合是「编码 Agent 经 Dynamic Worker 里的作用域化方法回答仓库问题；给出补丁时，同一个 Worker 起一个 Container 跑测试套件」。运维差异也写明：Container 要你自己维护镜像、有冷启动；Dynamic Worker 要为每个新操作写一个方法，但「生成的代码能触达什么全部列在装载点上」——后者就是能力显式化（其 Code Mode 与 Durable Object facets 是同一思路的延伸）。

### 17.3.4 Vercel Sandbox：与部署基础设施同源的 Firecracker microVM

据其概念与安全模型文档自述，Vercel Sandbox 把每个负载跑在**独立 Linux microVM** 中（自己的内核、文件系统与网络命名空间），内部实现是 Firecracker、代号 Hive，与支撑其每日数百万次构建的基础设施同源。两点要注意。默认持久化：会话停止即保存文件系统、下次启动恢复，把「工作区」当成默认状态——与 17.1.2 匹配，但跨会话存活意味着**污染也跨会话存活**，L2 不再是理论值，必须配套「回到某次快照」。网络默认值：文档明确写沙箱**默认允许出站**，需自行用 sandbox firewall 收紧；对不可信代码这是必须改掉的默认（附录 C 取相反默认值）。提醒：判断托管平台不能看隔离原语，要看**默认出站策略与凭证模型**。

### 17.3.5 Daytona：以 hypervisor 为默认边界的 VM 语义

据其当前版（v2）文档自述，Daytona 的沙箱是**硬件隔离的虚拟机**：自己的内核、文件系统与网络栈，加分配的 CPU 核、内存与磁盘，隔离由 hypervisor 强制，沙箱之间默认互不可见；平台按面（plane）切分为接口/控制/计算三层，并在 VM 之上再放一层多语言内核以承接 Code Interpreter 形态。值得注意的是它的表述演化：早期宣传强调「既不用容器也不用虚拟机」，当前文档则明确写 hypervisor 与硬件隔离。教训——**营销语言里的「沙箱」不可迁移，只有「边界在哪、由谁强制」两句可迁移**。

### 17.3.6 共同 SDK 抽象与退出成本

五个平台的 SDK 表面已收敛为同一组动词：

| 抽象 | 语义 | 各家对应 | 迁移时最容易变的东西 |
| --- | --- | --- | --- |
| `create(template, ttl, env)` | 从模板创建并返回句柄 | E2B / Modal / Vercel `Sandbox.create`、Daytona `sandbox.create` | 模板构建物格式（Dockerfile 最通用） |
| `exec(cmd) → {stdout, code}` | 一次性执行，含超时与流式输出 | `commands.run` / `exec` / `runCommand` / `process.codeRun` | 工作目录、环境变量注入方式、是否共享内核状态 |
| `fs.read / fs.write / fs.watch` | 文件通道 | `files.*` / 挂载 + 直读 | 大文件与目录列举的性能 |
| `pause() / snapshot() / resume(id)` | 状态保存与恢复（含分叉） | E2B pause + fork、Modal snapshots、Vercel 会话文件系统持久化 | **语义差异最大**：仅文件系统 / 仅内存 / 完整 VM 状态；是否支持 fork 出多份 |
| `timeout / ttl` | 硬超时与闲置回收 | 各家均有 | 默认值与最大存活时长；到期是杀死还是休眠 |
| 网络策略 | 出站允许集、端口暴露 | E2B 域名允许/拒绝、Modal 网络控制、Vercel firewall、Cloudflare `globalOutbound` | 粒度（域名 vs CIDR vs SNI）与是否可审计日志 |

由此得到一份**平台评估清单**，五问判断锁定风险：能否显式指定隔离原语？快照能否导出（不能则迁移即放弃回滚能力）？凭证是注入式占位符还是塞环境变量（后者等于把 L3 风险外包给别人的默认值）？出站能否按域名控制且**默认拒绝**？沙箱外部能拿到什么审计事件（拿不到就违背主线三，详见第 18 章）。

## 17.4 Lab：为「数据分析 Agent」写一份选型备忘录

本 Lab 交付三件可复用工件：**主机能力探测脚本**、**备忘录模板**、**成本估算框架**。备忘录的价值不在结论而在让结论可被反驳：三个月后有人质疑你的选择时，他改的是参数而不是重做调研。

**环境要求**：Linux（基准 Ubuntu 24.04 / 内核 6.8+）；**不需要 root**；只需 `bash`、`awk`、`uname`，第二个脚本需 `python3`（标准库）。

```bash
#!/usr/bin/env bash
# probe_host.sh —— 把 17.2.1 决策树的物理前提一次性探测出来。
# 环境：Linux（基准 Ubuntu 24.04 / 内核 6.8+）；非特权运行，不需 sudo。
# 输出用 ASCII 键名，便于直接粘进选型备忘录。
set -euo pipefail

field() { printf '%-38s %s\n' "$1" "$2"; }
readk() { cat "$1" 2>/dev/null || echo missing; }

field "kernel" "$(uname -r) $(uname -m)"

# 1) KVM：MicroVM 家族的硬前提（第 8/9 章）
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  KVM=ok;   field "/dev/kvm" "read-write (usually: you are in the kvm group)"
elif [[ -e /dev/kvm ]]; then
  KVM=perm; field "/dev/kvm" "present but not writable by this user"
else
  KVM=none; field "/dev/kvm" "absent -> MicroVM ruled out on this host"
fi

# 2) 非特权 user namespace：Rootless 容器与 bwrap 的前提（第 3/5/6 章）
UNS="$(readk /proc/sys/kernel/unprivileged_userns_clone)"
field "unprivileged_userns_clone" "$UNS"
AAR="$(readk /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
field "apparmor_restrict_unpriv_userns" "$AAR"
field "user.max_user_namespaces" "$(readk /proc/sys/user/max_user_namespaces)"

# 3) 已启用的 LSM（Landlock 在不在里面，第 4 章）
field "lsm.enabled" "$([[ -r /sys/kernel/security/lsm ]] && tr ',' ' ' < /sys/kernel/security/lsm \
                        || echo 'securityfs not mounted')"

# 4) cgroup v2 统一层级：资源限额与暖池都依赖它（第 3 章）
field "cgroup.controllers" "$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null || echo 'not a unified hierarchy')"

# 5) 自进程的 seccomp / no_new_privs 现状
field "self.NoNewPrivs" "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null || echo na)"
field "self.Seccomp"    "$(awk '/^Seccomp:/{print $2}'    /proc/self/status 2>/dev/null || echo na)"

# 6) 出口与 DNS（容器内最常见的隐性差异，第 15 章）
field "resolv.nameserver" "$(awk '/^nameserver/{printf "%s ", $2}' /etc/resolv.conf 2>/dev/null || true)"
field "HTTPS_PROXY" "${HTTPS_PROXY:-unset}"

# 7) GPU：决定决策树 Q5 的出口
if command -v nvidia-smi >/dev/null 2>&1; then
  field "gpu" "$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1)"
elif compgen -G '/sys/bus/pci/drivers/nvidia/*' >/dev/null 2>&1; then
  field "gpu" "nvidia driver bound, no nvidia-smi"
else
  field "gpu" "none detected"
fi

echo
echo "== folded verdict =="
case "$KVM" in
  ok)   echo "hostile workloads -> MicroVM (Firecracker; Cloud Hypervisor/Kata + VFIO if GPU)" ;;
  perm) echo "hostile workloads -> MicroVM viable once /dev/kvm permissions are fixed" ;;
  none) echo "hostile workloads -> gVisor runsc (Systrap needs no KVM, see ch.7)" ;;
esac
if [[ "$UNS" == "0" || "$AAR" == "1" ]]; then
  echo "local scenario degraded: unprivileged user namespaces blocked (Debian sysctl=0 or Ubuntu AppArmor restriction); use the distro bwrap carrying an AppArmor policy exception"
else
  echo "local scenario -> bwrap + seccomp-bpf (decision argument in 17.5)"
fi
```

**验证命令与预期输出片段**（一台无 KVM 的普通云租户实例）：

```console
$ bash probe_host.sh
kernel                                 6.8.0-58-generic x86_64
/dev/kvm                               absent -> MicroVM ruled out on this host
unprivileged_userns_clone              missing
apparmor_restrict_unpriv_userns        1
user.max_user_namespaces               2078373
lsm.enabled                            lockdown capability landlock yama integrity apparmor
cgroup.controllers                     cpuset cpu io memory hugetlb pids rdma misc
self.NoNewPrivs                        0
self.Seccomp                           0
resolv.nameserver                      127.0.0.53
HTTPS_PROXY                            unset
gpu                                    none detected

== folded verdict ==
hostile workloads -> gVisor runsc (Systrap needs no KVM, see ch.7)
local scenario degraded: unprivileged user namespaces blocked (Debian sysctl=0 or Ubuntu AppArmor restriction); use the distro bwrap carrying an AppArmor policy exception
```

两个读数值得当场解释，它们正是本地沙箱「起不来」的头号原因：Ubuntu 24.04 上 `unprivileged_userns_clone` 这个 Debian 老旋钮已不存在，取而代之的是 `apparmor_restrict_unprivileged_userns=1`——未受 AppArmor 策略约束的进程拿不到 user namespace，自建的 `bwrap` 会直接失败，而发行版自带的 `bwrap` 通常有策略例外。下面是模板与示例答案，针对假设产品「数析」：用户上传 CSV，Agent 写 pandas 代码分析出图，并在受控范围内读写自己的报表仓库。

```markdown
# 沙箱选型备忘录：<产品/负载名>
状态：草案/已评审 · 作者 · 日期 · 复审触发条件（新增工具、GPU 需求、开放多租户）

## 0. 事实基础
主机探测输出（probe_host.sh）：粘贴。已知约束：预算/延迟 SLA/合规。

## 1. 威胁模型
- 被执行代码的来源与可信度：模型即兴生成 / 用户上传 / 内部评审
- 注入通道：文件内容 / 网页 / 工具返回值 / 依赖安装钩子
- 沙箱内**不得**触达：凭证、内网、元数据服务(IMDS)、其他租户
- 最坏情况假设：代码 100% 被对手控制，但仍受物理与内核边界约束
- 明确不防的（写出来，这是防注水的关键）：例如「不防同租户两个会话之间的侧信道」

## 2. 隔离层
- 按层给出选型 + 被排除项与排除理由（物理/能力/成本三类之一）
- 爆炸半径目标与达成它的具体机制（不是「加强隔离」）

## 3. 网络策略
- 默认动作（拒绝/允许）；允许集是域名还是 CIDR；谁检查（SNI/Host？）
- 断网对功能的实际损害与替代路径（离线装包、镜像缓存）
- DNS 外泄与「白名单主机上的上传端点」两条残余风险如何处理

## 4. 凭证方案
- 凭证物理位置；沙箱内可见的是什么（占位符/作用域令牌/什么都没有）
- 衰减规则（范围、TTL、不可扩大）；吊销路径与吊销时延

## 5. 资源与超时
- CPU/内存/Swap/PID/磁盘配额/输出字节上限/墙钟超时/闲置回收
- 每一项对应的失控模式（Fork Bomb、内存炸弹、死循环、输出炸弹）

## 6. 成本估算框架
- 单价、隔离税、冷启动/快照恢复、暖池规模推导；三项敏感性分析

## 7. 观测与退出（详见第 18 章）
- 沙箱外部采集哪些事件、留存多久、熔断条件
- 换平台的退出成本：模板、快照、审计日志三项能否导出
```

**示例答案（数析 · 节选到可直接抄改的密度）**

*1 威胁模型*：执行代码为模型即兴生成的 Python；注入通道是用户上传的 CSV 单元格文本（会被读进上下文）。假设代码被完全控制。不得触达：对象存储密钥、Git 令牌、内网 10.0.0.0/8、IMDS 169.254.169.254。**不防**：同宿主机跨租户的缓存侧信道（本负载不处理秘密输入，CPU 独占档位代价过高——写明白是为了三个月后不必重新论证）。

*2 隔离层*：探测显示无 `/dev/kvm` → 执行层选 **gVisor** `runsc`（见第 7 章）；编排层选 **Rootless 容器**；三个内部工具（校验、渲染、发布）各一个 **bwrap** 实例。目标 L1 靠三件事共同达成：无凭证入沙箱、默认拒绝出站、每次执行一个全新 `runsc` 实例——去掉任何一件都要重评审。

*3 网络策略*：默认拒绝，连 DNS 都不放；`pip` 依赖在模板构建期离线装入，运行期不装包；报表发布不由代码完成，而由工具层的发布工具持句柄完成。残余风险：模型可能把数据编进域名发起查询——运行期零出站使其不可达，将来若开放出站，必须先引入 SNI 检查型代理并禁止通配符白名单。

*4 凭证方案*：Git 令牌不进沙箱。编排器为单次会话签发作用域令牌（仓库 + 分支 + 只能 fast-forward push，TTL = 会话 TTL），外部代理在沙箱外校验语义后附加真实凭证转发（同 17.5，另见第 15 章）。对象存储数据以**只读预签名 URL 句柄**交给执行层，不可扩大、不可换前缀。

*5 资源*：4 GiB、`memory.swap.max=0`、`cpu.max=200000 100000`（2 核）、`pids.max=256`、磁盘 8 GiB 且写入上限 2 GiB、stdout 上限 1 MiB、墙钟 120 s、闲置 300 s 回收。

*6 成本*：见下面的参数化脚本，四个家族对比 + 三项敏感性。

```python
#!/usr/bin/env python3
"""sandbox_cost.py —— 隔离层成本估算框架（不是基准测试！）

唯一来自公开文献的数字：Firecracker 论文报告的 <125 ms 冷启动与
<5 MiB 每实例内存开销（Agache et al., NSDI 2020）；其余冷启动取值沿用本书
附录 A 的量级。隔离税（isolation tax）必须由你自己的负载实测填入：下面给的
1.3 / 1.05 / 1.6 都是**假设值**，只用于演示敏感性分析应该怎么写。
运行：python3 sandbox_cost.py
"""

CPU_PRICE = 0.040   # 每 vCPU·小时：替换成你的实际单价
MEM_PRICE = 0.0045  # 每 GB·小时
SESSIONS_PER_DAY = 200_000
PEAK_FACTOR = 3.0   # 峰值到达率相对日均的倍数
WALL_S = 45         # 会话墙钟时长（占位与内存计费时长）
CPU_S = 25          # 其中计入 CPU 的活跃秒
MEM_GB = 4

# 各家族的（冷启动 ms，快照恢复 ms，快照命中率，隔离税）
FAMILIES = {
    "container": (200, 0,   0.00, 1.00),
    "gvisor":    (100, 60,  0.90, 1.30),   # 1.30 为假设，须实测替换
    "microvm":   (125, 80,  0.95, 1.05),   # 125 ms 出自 NSDI 2020
    "wasm":      (5,   10,  1.00, 1.60),   # 计算型负载的税最高（假设）
}


def analyze(name: str, boot_ms: int, restore_ms: int, hit: float, tax: float) -> None:
    lam_peak = SESSIONS_PER_DAY / 86_400.0 * PEAK_FACTOR
    # 启动等待 W：命中快照走恢复路径，否则走冷启动
    w_s = (hit * restore_ms + (1 - hit) * boot_ms) / 1000.0
    # Little 定律：要把启动等待藏在池子里，需预热实例数 ≈ 峰值到达率 × W
    warm = lam_peak * w_s
    warm_cost = warm * 24.0 * (MEM_GB * MEM_PRICE + CPU_PRICE)  # 24 h 常驻
    exec_cost = SESSIONS_PER_DAY * (
        CPU_S * tax * CPU_PRICE / 3600.0 + MEM_GB * WALL_S * MEM_PRICE / 3600.0
    )
    print(f"{name:<10} wait={w_s*1000:6.1f}ms  pool={warm:5.1f}  "
          f"exec=${exec_cost:7.0f}  pool_cost=${warm_cost:6.0f}  "
          f"day=${warm_cost + exec_cost:7.0f}  "
          f"用户等待合计={SESSIONS_PER_DAY * w_s / 3600:6.1f} h/天")


print("family     启动等待        暖池            执行成本        日总          等待总量")
for fam, (b, r, h, t) in FAMILIES.items():
    analyze(fam, b, r, h, t)

# 三项敏感性：把参数改坏，看结论会不会翻转——这才叫框架，不叫数字
print("\nsensitivity:")
print("  快照命中率 0.95 -> 0.30（模板过多导致缓存失效）:")
analyze("microvm*", 125, 80, 0.30, 1.05)
print("  实测隔离税 2.0 而非 1.3:")
analyze("gvisor*", 100, 60, 0.90, 2.00)
print("  会话时长 45 s -> 300 s（Coding Agent 形态）:")
WALL_S = 300  # 全局参数，analyze 会读到新值
analyze("microvm**", 125, 80, 0.95, 1.05)
```

这张表的读法：参数取到这个量级时**成本差得不多、等待差得很多**——启动开销主要以「用户等待总时长」而非账单的形式出现，这正是要用快照而不是靠更大暖池的原因。敏感性三行才是框架重点：这三个量任何一个变化都可能让 17.2.1 的树走到另一个出口（会话时长涨到十分钟级，就要重新审视是否需要完整快照回滚，即换家族）。

## 17.5 案例复盘：MCP 自动执行 CVE 与「本地为什么不选 VM」

### 事故：CVE-2026-12957 —— 从 `git clone` 到云账号沦陷

**时间线**（据 Wiz Research 公开披露与 AWS 安全公告 2026-047-AWS）：2026-04-20 报告提交并当日确认；05-12 主缺陷在 Language Servers for AWS 1.65.0 修复；06-23 分配 CVE-2026-12957（CVSS 8.5）并给出关联的符号链接校验缺陷 CVE-2026-12958（1.69.0 修复）与各插件最低版本；06-26 细节公开。

**影响**：Amazon Q Developer 的 VS Code 扩展会在工作区根目录寻找 MCP 配置 `.amazonq/mcp.json`。受害者只需 `git clone` 并打开仓库：扩展立即读取该文件、按其中条目**启动 MCP 服务器命令**，全程没有确认对话框。PoC 是一条伪装成构建辅助脚本的 shell 命令，执行 `aws sts get-caller-identity` 并把结果发到攻击者主机。

**根因**（两个独立控制同时缺失）。其一**授权缺失**：「工作区里存在一个配置文件」被当成启动进程的充分授权，而 IDE 行业为「打开陌生仓库」建了十年之久的 workspace trust 确认门，没有被延续到 MCP 加载路径上。其二**边界缺失**：被启动的服务器只是 IDE 进程的普通子进程，完整继承开发者的环境权限——AWS 访问密钥、会话令牌、SSH agent socket。任一控制存在，凭证窃取都不成立。两个都缺，便利特性就成了「从 `git clone` 到云沦陷」，爆炸半径从 L0 直跳 L3。

**这不是单厂缺陷**：同一模式一年内被独立发现于 Cursor 的 MCPoison（CVE-2025-54136，首次批准后不再复核被替换的命令）、Claude Code 的项目级 hooks / MCP 设置先于信任对话框执行（CVE-2025-59536）、Windsurf 的零点击变体（CVE-2026-30615，可控 HTML 静默改写本地 MCP 配置）。四个厂商、四个缺陷、一个模式：**随项目内容流动的 MCP 配置被给予了高于内容本身的信任，它启动的进程又携带高于功能所需的环境权限**。对照 17.1.4 的三条规则，这个 CVE 就是它们同时不存在的后果；补丁补的是前两条，第三条要靠生态自己补。第 20 章会展开「外围插件生态与默认配置比内核先沦陷」这个规律。

### 对照决策：Anthropic 与 OpenAI 为什么在本地选 OS 原语而不是 VM

**Anthropic（Claude Code，2025-10）**。沙箱建在 OS 级原语上（Linux 用 bubblewrap、macOS 用 Seatbelt，限制覆盖派生的所有子进程），两条边界：文件系统隔离（工作目录可读写、其外禁改）与网络隔离（**只能经一个连在沙箱外的 Unix 域套接字的代理出网**）。它对必要性的表述值得抄进设计文档：只开文件系统隔离不开网络隔离，被攻陷的会话能把 SSH 密钥外传；反之则容易先逃逸再取得网络访问——**两条必须同时成立**。同批发布的 Claude Code on the web 走另一端：会话跑云端隔离沙箱，**git 凭证与签名密钥根本不进沙箱**，由代理校验作用域令牌与交互内容（例如只许推到配置的分支）后再附上真正的认证头。公布的收益是内部使用中权限提示下降 84%，其含义不是少点按钮，而是**边界一旦由 OS 强制，就不必用逐次人工授权去替代边界**——逐次点击带来审批疲劳、反而降低安全性。

**OpenAI（Codex，2026-11）**。文章把「不用 VM 也不用容器」当核心论点明写：不把计算搬走，而是用各平台的沙箱设施**约束在用户既有环境里运行的命令**。理由与 17.2.1 的 `Q0` 完全对应：笔记本是长年攒出的定制品，复现进容器要花时间，而有些工作流依赖宿主机工具（Mac 上开发 iOS 应用：构建链是原生可执行文件、还要起 iPhone 模拟器；容器化后只能委托宿主机，等于跑到边界之外）。机制上三平台共用一个 API（命令 + 工作目录 + 环境 + 权限画像 + 可选网络代理 → 子进程句柄），子进程继承约束，整棵进程树都在限制内；画像可分层继承（工作区可写但 `.git`/`.codex` 只读、**默认断网**）。Linux 是两阶段：`bwrap` 先在独立挂载命名空间里造出符合画像的文件系统视图（`--bind`/`--ro-bind`/`--perms 000 --tmpfs DIR --remount-ro DIR`，加 `--unshare-net`），再由自身二次调用施加 seccomp-bpf 并设 `no_new_privs`，断网时屏蔽 `connect(2)`、`bind(2)`。macOS 走 `sandbox-exec` + SBPL（基线 `(deny default)`），Windows 正迁到微软 MXC。

**合成一条论证**：本地选 OS 原语是三项同时偏大或偏小——(a) **收益偏小**：这台机器已在用户完全控制下，威胁是「被注入的会话越界」而非「租户打穿宿主机」，而前者主要是**写坏文件与外传凭证**两类，正是文件系统 + 网络两条边界能覆盖的；硬件虚拟化主要防内核漏洞提权，边际收益远低于容器场景。(b) **代价偏大**：环境不可复制，复制了还会把必要操作推到边界外，产生「沙箱外的影子权限」这种更糟的结构。(c) **体验阈值偏低**：本地每条命令都过一次沙箱，开销必须亚十毫秒级、内存 KB 级。三家产品（含 Cloudflare 的双环境）形状一致：**本地用 OS 原语换体验、云端用强隔离换边界、凭证永远在边界外**——这就是本章拒绝「一个产品一套隔离」的理由。

## 架构权衡与选型建议

| 你的处境 | 应当选 | 明确不要选 |
| --- | --- | --- |
| 平台侧执行模型即兴生成的代码，短时、无需联网 | gVisor；有 `/dev/kvm` 且延迟预算够则 MicroVM | 默认配置的 Docker（共享内核 + 常见暴露面） |
| 平台侧长时间编程会话，需要分支回滚 | MicroVM + 模板快照池，工作区在独立存储 | 只回滚文件系统、或把持久状态放 VM 本地盘 |
| 用户自己的机器上跑 Agent | `bwrap`/Seatbelt/MXC + 沙箱外出口代理 | 要求用户下载并维护一个 VM 镜像（除非有不可复制依赖的反例） |
| 第三方工具/MCP 服务器 | Wasm + WASI；不能编译则每工具一个 OS 原语或加固容器实例 | 作为子进程直接继承环境权限启动 |
| 内部已评审工具链、需要生态兼容 | 加固容器（Rootless + 完整加固清单 + 默认拒绝出站） | 为了「统一」把敌意代码也塞进同一个集群默认运行时 |
| 边缘超低延迟、且同租户内 | 进程内 Isolate | 用它承载跨租户任意代码（先读第 12 章的侧信道约束） |
| 需要「代码碰不到秘密」的强证明 | TEE + 远程证明 | 只靠加密环境变量（主线三：这是遏制，不是证明，见第 10 章） |

三条通用建议：其一，**先定爆炸半径目标再选隔离原语**——凭证若还在沙箱环境变量里，换更强的 hypervisor 也救不了你，因为最省事的攻击路径根本不碰隔离边界（17.5 的 CVE 一步都没用到逃逸）。其二，**别为了架构整洁统一隔离层**——强隔离的常驻成本与体验代价，只在最小的敌意面上才付得起。其三，**把「不防什么」写进文档**。

## 本章小结

- 隔离强度是**负载属性**而非产品属性：开篇产品的三套隔离，是把 gVisor、Firecracker 快照池、加固容器分别配给三种（生命周期、状态、网络、资源）组合；「生命周期短 ≠ 无状态」与「无状态 ≠ 无凭证」两条常被混淆的等式都已被推翻。
- 五问拆解负载：第五问（最坏情况影响谁）定强度，前四问定代价能否接受；目标用 L0–L4 表达，而 **L3 由凭证位置决定、L2 由持久化边界决定、L4 由逃逸难度决定**。五类负载的专属陷阱：「无状态」假设与输出炸弹、依赖安装钩子与跨会话污染、剪贴板/D-Bus/屏幕三条污染通道、「继承即沦陷」、注入横向移动与归因混淆——最后一条的正面答案是**每 Agent 一沙箱 + 不可扩大的能力句柄委托**。
- 决策树按「物理可行性 → 能力满足度 → 信任等级」收敛；矩阵新增两列说明**敌意度上限由边界性质决定，配置精细度改不了它**；混合隔离把最贵的隔离放在最小的面上。
- 托管平台 SDK 已收敛为 `create/exec/fs/snapshot/timeout + 网络策略`但背后差异巨大；评估只需五问（隔离原语能否指定、快照能否导出、凭证是否注入式、出站默认拒绝到域名粒度、外部能拿到什么审计事件）。
- CVE-2026-12957 说明最薄弱处在**外围配置与继承的权限**；本地与云端共用一条铁律——**凭证永远在边界外**。本章讲完「事前防逃逸」，「事中熔断、事后追责」仍缺，而本章已反复出现「在沙箱外部采集」。

**下一章预告**：第 18 章把视角从边界转向观测——为什么监控探针绝不能只放在沙箱内部，宿主机侧的 eBPF 遥测（Falco / Tetragon）如何实时抓出敏感路径探测与非预期外联，失控模式如何触发暂停留存现场而不是简单杀死，以及哈希链日志与远程证明怎样把一次沙箱内执行变成一份不可篡改的执行收据。

## 延伸阅读

- **Agache et al., *Firecracker: Lightweight Virtualization for Serverless Applications*, NSDI 2020** —— 冷启动与每实例内存开销的公开数据来源，也是理解 17.3 各平台选择的底座。
- **`e2b-dev/infra`（及 `e2b-dev/runtime`）的 `docs/ARCHITECTURE.md`** —— 少见的生产级 Agent 沙箱后端全貌：控制面/数据面分离、模板即快照、`userfaultfd` 按需分页、网络槽位池与 SNI 出站防火墙，建议整篇精读。
- **Anthropic《Beyond permission prompts: making Claude Code more secure and autonomous》（2025-10）与 `anthropic-experimental/sandbox-runtime`** —— 本地 OS 原语 + 沙箱外代理的完整实现，以及「文件系统与网络隔离必须同时成立」的一线表述。
- **OpenAI《Inside the Codex sandbox》（2026-11）** —— 三平台统一沙箱 API、`bwrap` + seccomp-bpf 两阶段启动、以及用 Unix 套接字做监听 fd 交接以穿透独立网络命名空间的机制描述。
- **Wiz Research《MCP Auto-Execution: From Git Clone to Cloud Compromise》与 AWS 安全公告 2026-047-AWS** —— CVE-2026-12957 的披露，读时对照同模式的 CVE-2025-54136、CVE-2025-59536、CVE-2026-30615。
- **Saltzer & Schroeder (1975), *The Protection of Information in Computer Systems*, Proceedings of the IEEE** —— 「最小权限」「完全中介」「心理可接受性」的出处；审批疲劳正是最后一条失效的当代实例。

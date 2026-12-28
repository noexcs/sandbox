# 第 13 章 WebAssembly（Wasm）、WASI 与基于能力的组件模型

> **本章学习目标**
> - 说清 Wasm 沙箱的四条底层保证——线性内存+护栏页、栈内存分离、结构化控制流带来的天然控制流完整性（Control-Flow Integrity, CFI）、类型化间接调用表——各自堵住了哪类传统内存破坏逃逸。
> - 掌握 WASI 从 Preview1 到 0.2 的演进，理解「预打开目录描述符（Preopened Directory）」如何把文件访问从环境权限（Ambient Authority）改造成能力（capability）。
> - 能用 WIT（Wasm Interface Type, WIT）接口声明一个组件的能力清单，并解释「导入即能力、未声明即无」为何能在工具粒度上终结困惑的代理人（Confused Deputy）。
> - 客观判断 Wasm 在既有 Linux 二进制兼容、线程/POSIX 完整度上的现实短板，在 Wasmtime / WasmEdge / wasmCloud 之间做出选型。

## 13.0 开篇：一个不用装包的插件系统

给 LLM Agent 写插件的工程师，几乎都被同一种恐惧攥住过：插件生态一旦开放，你就把「第三方代码在你进程里跑」这件事引进了产品。npm 上一次 `postinstall` 脚本读走了 `~/.aws/credentials`、某个被投毒的传递依赖往 `os.environ` 里塞了外发逻辑——供应链攻击（supply chain attack）从不挑语言，它挑的是「代码默认就能碰到一切」这个前提。Python 的 `pip install`、Node 的 `npm install`、Go 的 `go get`，装下来的包在缺省情况下和你自己的代码拥有**完全相同**的系统可见性：同一个进程、同一套环境变量、同一组文件描述符。隔离只能靠你事后额外套进程、套容器，而大多数插件项目并没有这份自觉。

现在换一种假设。如果插件不是源码而是编译产物（`.wasm`），如果它**默认拿不到任何系统资源**——没有文件、没有网络、没有时钟、没有随机数——如果它想读一个目录、发一个 HTTPS 请求，都必须在元数据里**预先声明**，由宿主机在它启动前**逐条接线**能力，那么：

- 一个包哪怕在源码里写着「把 `~/.ssh` 打包外发」，只要宿主机没给它文件系统导入、没给它出站 HTTP 导入，这段代码里的每一次相关调用都会在**链接期**失败——它连那个符号都拿不到。
- 一个被投毒的传递依赖，它的能力集不会因为它被 `import` 就自动继承宿主机的权限；它的能力是宿主机在部署时**硬编码接线**的，与它内部调用了谁无关。

这种「默认拒绝 + 显式接线」的安全模型，正是本章的主角 WebAssembly（Wasm）体系要回答的问题。它不是又一个「给不受信任代码套层容器」的方案，而是把**权限范式从环境权限迁移到能力**（第 1 章主线二）真正落进了指令集与二进制格式：能力不是运行时去「申请」的，而是模块**导入段**写死了的、部署期由宿主机兑现的东西——本章就围绕「边界（13.1）→ 能力（13.2/13.3）→ 局限（13.4）」展开。

需要提前钉住一个心智模型：**Wasm 沙箱的安全性 = min(边界执行机制, 宿主机暴露的 host function 面)**。边界机制（线性内存、CFI）保证「Guest 代码里再怎么内存越界都伤不到宿主机地址空间」，但只要宿主机用 host function 递给它一个「拿路径去 `open()`」这种带环境权限的接口，前面所有的硬保证都会被这一个接口击穿。本章 13.3、13.4 会反复回到这一点——**真实逃逸面从来不在线性内存，而在能力接线**。

## 13.1 Wasm 沙箱的底层安全保证

Wasm 的安全保证不是「我们加了很多检查」，而是**指令集设计把一整类漏洞的语义前提拿掉了**。传统原生沙箱（第 5、6 章的 runc、第 11 章的软件故障隔离 SFI）是在「允许任意跳转、任意指针」的前提下**补**检查；Wasm 的做法是让「任意指针 / 任意跳转」在字节码层面根本没有对应指令。下面四条保证，逐条对应一类经典逃逸。

### 13.1.1 线性内存与护栏页：越界读写的物理归宿

本章默认演示 wasm32 单内存的 core module：每个实例拥有一块**线性内存（Linear Memory）**——一段从 0 开始、按页（64 KiB）增长的、连续的 `u8` 数组（Wasm 3.0 已标准化多内存与 64 位线性内存 Memory64，届时一个实例可有多块内存、偏移可达 64 位，下面护栏页论证的前提随之改变，见本节末）。Guest 里的「指针」不是宿主机虚拟地址，而是**相对线性内存起始的 32 位偏移**。这一点是地基：原生 C 指针可指向进程地址空间内任意可达对象——libc 的数据、`system` 的代码，唯独不能直接解引用内核栈（页表与 KPTI 挡在那里）；而 Wasm 里所谓指针最远也只能指向线性内存内或它之外的一小段。

问题变成：偏移越界（比如 `array[1000000]`）会怎样？Wasmtime 在 64 位宿主机上的做法是**预留整段虚拟地址空间 + 护栏页（Guard Page）**，把边界检查从「一条分支」摊薄成「硬件页表」：

1. 实例创建时，运行时先 `mmap` 一段 `PROT_NONE` 连续虚拟地址区间把线性内存「兜」起来：可寻址段按 `Config::memory_reservation` 预留（wasm32 线性内存最大 4 GiB，故默认按 4 GiB 预留，任何 32 位偏移都落得进），其后再接一段由 `Config::memory_guard_size` 指定的**额外护栏尾区**（64 位宿主默认 32 MiB）——所以总预留略大于 4 GiB。这只是地址空间预留，`MAP_NORESERVE` + 后续按需 `mprotect` 意味着不占真实物理内存、也不占 swap 承诺。
2. 线性内存的**实际长度**（`memory.grow` 前可能只有一页）通过 `mprotect` 把这段区间**头部**设为 `PROT_READ|PROT_WRITE`，其余仍是 `PROT_NONE` 的护栏页。
3. 编译后的访存指令算出有效地址 = 内存基址（base）+ 指令里的静态偏移 immediate + 动态下标（u32），并读写「访问宽度」那么多字节。动态下标无论取值都被 4 GiB 可寻址预留兜住；真正可能探出线性内存末端的是「静态偏移 + 访问宽度」这部分——由那段 `memory_guard_size` 护栏尾区兜底（默认 32 MiB 只覆盖小于 32 MiB 的静态偏移，更大的偏移编译器仍插显式边界检查）。落进护栏尾区或 `PROT_NONE` 空洞即触发 trap，而非逃到预留区之外。

于是：合法的越界偏移访问护栏页 → CPU 抛 `SIGSEGV` → Wasmtime 安装的信号处理器（以 `SA_SIGINFO` 注册，收到 `SIGSEGV` 后查一个「哪些 PC 属于 Wasm 编译代码」的范围表）把这次硬件异常翻译成一次 **Wasm Trap**，安全地 unwinding 回宿主机，**绝不触碰预留区之外的宿主机内存**。

关键收益有两层。**安全层**：即便某条访存指令在某个优化路径上省略了显式边界检查（Wasmtime 的边界检查消除优化确实会在能证明安全时省略），越界访问也只是落进护栏页触发 trap，不存在「写穿到相邻结构体 / 返回地址」这回事——这是纵深防御。**性能层**：把「越界了怎么办」这件事交给 MMU 和页表，热路径上的显式 `cmp/jae` 分支可以在可证明时省掉，访存开销接近原生。护栏页因此常被称作「零开销边界检查」——不是真的没成本，而是成本从「每条访存的分支」转移到了「实例创建时的一次地址空间布局 + trap 冷路径的信号处理」。

```mermaid
flowchart TD
  subgraph RES["预留 4 GiB<br/>区间 (mmap<br/>PROT_NONE)"]
    LM["线性内存<br/>实际长度<br/>mprotect RW<br/>按页增长"]
    GP["护栏页<br/>(PROT_NONE)"]
    LM --> GP
  end
  BASE["base +<br/>(u32 偏移)"] --> LM
  BASE -. "越界偏移落进<br/>护栏页" .-> GP
  GP -- "SIGSEGV" --> H["引擎信号处理器<br/>查 PC 范围表<br/>→ Wasm Trap"]
  H --> SAFE["安全 unwinding<br/>回宿主机<br/>不触碰区间<br/>外内存"]
```

需要点破的失效模式：护栏页「靠一段预留兜底」的把戏依赖「偏移是 32 位、可寻址段预留 ≥ 4 GiB」这一前提。Wasm 3.0 已把 **Memory64**（64 位线性内存）与**多内存**标准化——它们早已不是「提案」。Memory64 下偏移可达 64 位，无法再用一段固定预留兜底，编译器退回**逐次显式边界检查**；多内存则让「每实例一块基址」的护栏布局变成每块内存各有一套 base / reservation / guard（Wasmtime 的支持与启用版本以其文档为准）。这条保证不是无条件免费，版本演进要盯住。

### 13.1.2 调用栈与线性内存分离：栈溢出没有靶子

原生程序被 `strcpy` 溢出打穿，靠的是「返回地址就存在可被同一缓冲区溢出的栈上，而栈在进程的线性地址空间里可被任意指针够到」。Wasm 直接消掉了这个靶子：**调用栈（call stack / 帧栈）与线性内存是两块不同的区域**。Guest 函数的返回地址、保存的寄存器帧，编译到宿主机器码后落在运行时私有的**原生栈区域**，它不在任何线性内存里，Guest 用线性内存偏移**根本索引不到它**。

于是「往一个线性内存缓冲区里写一大串、覆盖到相邻的返回地址」这种攻击在 Wasm 里没有对应物——线性内存里既没有返回地址，也没有函数指针（间接调用走下面的 funcref 表，不是裸地址）。一个 Guest 里的缓冲区溢出，最坏结局是撞护栏页 trap，永远够不到控制流数据。这就是「分离栈」作为一条独立安全保证的意义：它不是性能优化，而是把栈破坏（stack smashing）的攻击面从「可寻址」变成「不可寻址」。

### 13.1.3 结构化控制流与类型化间接调用表：天然的 CFI

控制流劫持（ROP/JOP、覆盖函数指针跳到 `one_gadget`）的前提是「存在一条指令，其目标地址可被攻击者用数据篡改」。Wasm 把每条控制流指令的目标都限定在**编译期可枚举、且带类型约束**的集合里，从指令集层面就满足控制流完整性（Control-Flow Integrity, CFI）：

- **直接跳转 `br` / `br_if`**：只能跳到**当前函数的外层标签**（block / loop / if 这些结构化块的边界），不是任意字节码地址。字节码是结构化控制流的 AST，不是平坦的 `jmp` 图。
- **多路跳转 `br_table`**：目标是一个**有限的标签数组**，索引越界一律落到默认标签。它能跳去的每一处都是该函数编译期就写死在外层块里的。
- **直接调用 `call`**：目标是被引用函数的固定索引。
- **间接调用 `call_indirect`**：这是唯一「目标来自运行时数据」的调用，但它**不是裸函数指针**。目标是从一张 **funcref 表**里取出的类型化引用，调用前运行时检查该表的槽位是否为空、其函数**签名类型**是否与 `call_indirect` 声明的类型一致。类型不符 → Trap。攻击者即使能篡改表索引，也只能在「类型签名匹配」的那一小撮函数里选，且必须落在有效表项上——这就是函数级类型粒度提供的 CFI。

对比第 11 章 Chromium/SFI：SFI 靠「模块基址对齐 + 每次间接 call 用掩码校验」在允许原生指令的体系里近似 CFI；Wasm 则是「根本没有原生跳转、间接调用查类型表」，天然得到更强的不变量，且不需要在编译产物里塞一堆校验桩。代价是表达力——你不能写「算出一个地址跳过去」这类代码（也正因为如此，一些高度依赖函数指针表 / JIT 生成机器码的程序无法直接编译为 Wasm）。

### 13.1.4 资源计量：Fuel 与 Epoch Interruption 两种防死循环

边界检查管住了「空间」，还得管住「时间」：一个 `while(true){}` 会让宿主机线程永远转下去，是拒绝服务而非逃逸。Wasmtime 提供两种正交的抢占机制，工程上常配合使用：

| 维度 | 燃料计量（Fuel） | 纪元中断（Epoch Interruption） |
| --- | --- | --- |
| 计的是什么 | **消耗量**：每执行 N 条（编译期插入的）指令扣 1 单位 fuel，扣到 0 即 Trap | **流逝的轮次**：一个全局纪元计数器，编译代码在回边（loop 头、函数入口）比对本地缓存与全局值，落后过多即 Trap |
| 由谁推进 | Guest 自己每次消耗 | 宿主机的**后台线程**按固定周期递增全局纪元 |
| 语义确定性 | **高**：同样输入消耗固定 fuel，可做配额/计费/可复现（呼应第 1 章「可证明性」主线） | **低**：取决于挂钟/调度，同样输入这次成功下次可能被抢占 |
| 适合场景 | 按 token/按配额限制插件工作量、多租户公平计费、防「算力滥用」 | 实时响应「到点了该停了」的抢占，如交互式会话超时、公平轮转 |
| 局限 | 需要预知合适额度；指令与真实耗时非严格线性（一条 SIMD vs 一条 add 同价） | 抢占粒度到回边为止，无回边的极长直线代码响应有延迟 |
| 开启方式（Rust） | `Config::consume_fuel(true)` + `Store::set_fuel(u64)` | `Config::epoch_interruption(true)` + `Store::set_epoch_deadline(n)` + `Engine::increment_epoch()` |

一句话选型：**要「预算与可复现」用 fuel，要「按时被抢占」用 epoch**，二者不互斥。多租户 Agent 运行时通常给每个实例同时设「fuel 上限（防刷算力）+ epoch 截止（防单实例独占）」双闸。

### 13.1.5 微秒实例化：AOT + 池化分配器

安全之外，Wasm 的第二张牌是**冷启动**。与第 9 章 Firecracker 报的 `<125 ms` 启动、每实例 `<5 MiB` 相比，Wasm 实例的创建要快好几个数量级；与第 12 章 V8 Isolate 的亚毫秒同档甚至更轻，原因是实例化路径极短：

- **AOT 编译**：`.wasm` 用 Cranelift（Wasmtime 的编译器后端）**提前**编译为宿主机器码（AOT），运行时加载的是原生 `.cwasm`，跳过了 JIT 的预热；也可以懒编译但首次执行仍需编译，热路径选型时务必预编译。
- **实例复用 / 池化分配器（Pooling Allocator）**：`mmap` 4 GiB 预留、`mprotect`、建立 trap 表这些「贵」的操作在实例销毁后**不还给内核**，而是把 linear-memory 槽位、实例结构体放进一个**预分配池**里复用。下一个实例化只是从池里领一个已布局好的槽，把编译好的机器码指针填上——**实例化本身可低至微秒级**。这正是「一次请求一个全新 Wasm 实例」这种极致隔离+极致密度假设能成立的工程基础（对照第 12 章「每请求一个 Isolate」、第 16 章高密度调度）。

需要诚实标注：「微秒级」是实例化这一步的官方口径，**不含你的业务函数真正跑完的时间**，也不含冷数据页首次缺页的开销。把它当作「可以奢侈地每调用新建实例」的依据，而不是「整个插件调用只花几微秒」的误解。

## 13.2 WASI：把系统调用改造成可声明、可接线的能力

光有「碰不到宿主机内存」还不够——一个碰不到一切也什么都做不了的沙箱没有实用价值，而一旦要给它文件、网络，环境权限的幽灵就回来了。WASI（WebAssembly System Interface, WASI）的使命，是设计一套**天生无环境权限**的系统接口。它经历过一次范式级重写：从面向 POSIX 的 Preview1，到面向组件模型、彻底能力化的 0.2。

### 13.2.1 默认零权限：无文件、无网络、无时钟、无随机数

一个刚加载的 Wasm 模块，**不 import 任何 WASI 接口，就一个系统资源都碰不到**。这是「默认拒绝（Default-Deny）」——不是运行时拒绝，而是**符号层面就不存在**：模块二进制里没有对 `fd_write` 的导入，链接期就接不上，运行期连调用入口都没有。这和第 4 章 Landlock 的「默认拒绝 + 显式允许规则堆叠」、第 1 章主线二的「消灭环境权限」是同构的，只是 WASI 把「允许」做成了**部署期的显式接线**而非进程内 `prctl`。

WASI 0.2 尤其把「看似无害的资源」也纳入显式授权，这正是它相对 Preview1 的范式跃迁：

- **无环境文件系统（no ambient FS）**：模块拿不到「当前工作目录 / 任意绝对路径」。它能操作的文件，只来自宿主机在启动时塞给它的**预打开目录（Preopened Directory）**句柄列表。
- **无环境时钟（no ambient clock）**：`now()` 不是免费的全局函数，而是 `wasi:clocks/wall-clock`、`wasi:clocks/monotonic-clock` 两个**导入**。宿主机不接，模块连当前时间都读不到——这同时堵了一条隐蔽信道（covert channel）：不给高精度单调钟，侧信道的计时分辨率就被宿主机握住（对照第 12 章「计时器模糊化」）。
- **无环境随机数**：`get-random-bytes` 来自 `wasi:random/random` 导入，同样可选。

把时钟、随机数都变成「要就声明、不声明就没有」，意味着 WASI 0.2 对每一个环境权限默认项都先问一遍「你真的需要吗」——这是第 1 章 POLA（最小授权原则，Principle of Least Authority）最字面的实现。

### 13.2.2 预打开目录与防路径穿越

文件能力的载体是**预打开目录**：宿主机在实例创建时调用 `WasiCtxBuilder::preopened_dir(宿主机真实路径, Guest 内可见路径, 只读|读写)`，把一个**已经 `open()` 好的目录文件描述符**注入实例。模块运行时通过 `wasi:filesystem/preopens`（0.2）或 `fd_prestat_get`/`fd_prestat_dir_name`（Preview1）枚举自己有哪些目录句柄。注意「已经打开」四个字——能力随**描述符**流动，不是随「路径字符串」流动，这是防穿越的根。

路径穿越（path traversal，`../../etc/passwd`）的经典防线在这里这样落地：

- **`openat` 风格的 fd 链**。所有文件操作都以某个**目录 fd** 为基准 + 相对路径发起（对应 POSIX `openat(2)`，内核侧 `path_open` 携带 dirfd），不存在「以绝对路径为起点」的入口。没有指向 `/` 的根 fd，就永远发不出「从 `/` 算起」的请求。
- **`..` 在预打开目录内解析**。相对路径里的 `..` 不会被天真地做字符串拼接后交给内核——WASI 参考实现把 `..` 限定在预打开目录**之内**解析，走到预打开根即钳制（clamp），不会越过那层能力边界爬到宿主机更上层目录。语义上等价于内核 `openat2(2)` 的 `RESOLVE_BENEATH`（必要时再叠加 `RESOLVE_NO_SYMLINKS`）：解析过程不允许逃逸到该 fd 之上——注意别与 `RESOLVE_CACHED` 混淆，那只是「走缓存快路径、失败回退慢路径」的性能标志，没有任何防穿越语义。
- **符号链接要警惕**。`..` 之外，符号链接（symlink）是另一条潜在逃逸路径；宿主机侧对预打开目录做约束（例如把预打开根放在一个独立、不含越权符号链接的挂载点，或直接指向一个 `pivot_root`/`openat2` 收紧过的子树）是工程兜底（符号链接逃逸的展开详见[第 14 章](ch14-filesystem-snapshots.md)文件系统篇，这里不重复）。

Rust 生态里 **cap-std** 库把这套理念做成了类型系统级别的约束：它的 `Dir` 是一个**能力句柄（capability handle）**，你无法构造「当前目录」「环境变量里的路径」这类隐式根，所有打开操作都写成 `dir.open("relative")`——一旦你手里没有某个 `Dir`，类型系统就不给你任何发起 I/O 的入口。cap-std 作者的设计口号正是「消除 Ambient Authority」，与第 1 章主线二完全同调。WASI 的宿主机实现（包括 Wasmtime 内置的 WASI）在内部就用 cap-std 来落实「路径只在预打开 fd 内解析」，因此这条防穿越不是约定，是类型 + fd 链的硬约束。

### 13.2.3 Preview1 → 0.2：从「POSIX 子集」到「能力接口」

| 维度 | WASI Preview1（`wasi_snapshot_preview1`） | WASI 0.2（组件模型基） |
| --- | --- | --- |
| 形态 | 一组**扁平的 core-wasm 导入函数**（`fd_write`、`path_open`、`sock_send`…） | 一组**接口（interfaces）/世界（worlds）**，经 WIT 定义，走组件模型 |
| 类型表达 | 只有整数与线性内存指针，字符串/结构靠约定手工编解码 | 强类型（`string`/`list`/`record`/`variant`/`resource`），跨边界由 canonical ABI 自动 lift/lower |
| 跨语言组合 | 弱：不同语言各自手写 ABI | 强：同一份 WIT 由 Rust/Go/JS 各自 bindgen |
| 时钟/随机数/网络 | 多为隐式可用或以裸 fd 形式暴露 | 全部是显式可选接口（`wasi:clocks`、`wasi:random`、`wasi:sockets`） |
| 能力接线粒度 | 较粗（一套 wasi 基本一把梭） | 逐接口接线，未 import 的接口根本不存在 |
| 现状 | 存量最广、`wasm32-wasip1` 目标默认产物 | 规范 2024 年定版，工具链（wit-bindgen、`cargo component`）快速收敛 |

演进方向非常清楚：**把「一组系统调用」重写成「一组能力接口」，把隐式默认全部改成显式声明**。Preview1 更像「POSIX 的 Wasm 移植层」，0.2 才是「能力安全模型的第一公民设计」。本书 Lab 出于可运行性用 Preview1 目标产物演示（存量生态最成熟），但架构判断以 0.2/组件模型为准。

## 13.3 组件模型与 WIT：面向能力组合的未来

WASI 0.2 的底座是**组件模型（Component Model）**。它把 Wasm 从「一个自包含的、只能靠裸线性内存传参数的模块」升级成「**声明自己要什么能力、导出什么接口、能被类型安全地拼装成更大程序**的组件」。这一节是本卷对「AI Agent 工具默认拒绝」最实的回答。

### 13.3.1 WIT：把接口写成可验证的契约

WIT 是组件模型的接口描述语言，声明「导入什么、导出什么、有哪些资源类型」。一个插件世界（world）的典型声明：

```wit
// plugin.wit —— 一个 Agent 插件的接口契约（示意）
package example:plugin@0.1.0;

interface plugin {
  record tool-input {
    prompt: string,
    params: list<tuple<string, string>>,
  }
  result-typed: func(input: tool-input) -> result<string, string>;
}

world sandbox-plugin {
  // —— 导入 = 该插件向宿主机索要的能力清单（能力句柄，非环境权限）——
  import wasi:io/error@0.2.0;
  import wasi:io/streams@0.2.0;
  import wasi:clocks/wall-clock@0.2.0;        // 不接线就读不到时间
  import wasi:http/outgoing-handler@0.2.0;    // 不接线就发不出任何 HTTP

  // —— 导出 = 宿主机可回调插件的稳定入口 ——
  export plugin;
}
```

`imports` 与 `exports` 两侧都是**强类型**的：宿主机和组件各用各的语言实现，由 `wit-bindgen` 各自生成绑定，接口即契约，谁改了签名在编译期就崩，不存在「靠文档对齐内存布局」。

### 13.3.2 Canonical ABI：lift / lower 与资源句柄

组件之间不共享线性内存，边界上只能传**扁平的整数/浮点**。把 `string`、`list`、`record` 这些高级类型在边界两侧「展开成扁平参数」的过程叫 **lower（下沉）**，在另一侧「重组成高级类型」叫 **lift（提升）**，二者合称规范 ABI（Canonical ABI）。列表与字符串经由**发送方的线性内存 + 长度参数**传递，宿主机按需拷贝或借用；调用结束内存归还。这样既保证「组件间不互相窥探内存」，又免去手写编解码。

**资源句柄（resource handle）**是 0.2 里表达「有状态能力」的关键原语。WIT 里声明 `resource tcp-socket { ... }`，跨边界传递的是一个**带类型的 i32 句柄**，方法调用走 `method` 语法；宿主机为每个句柄维护一张带类型的表，句柄只能被它声明的类型的方法操作，`drop` 负责释放。**这正是把「能力」编码进类型的地方**——你不能把一个 `tcp-socket` 句柄当文件描述符乱用，类型系统替你把能力的作用域钉死。

### 13.3.3 导入即能力清单：未声明即无

这是全章的枢纽命题。一个组件的 `imports` 段，就是它的**能力清单（capability manifest）**，而且是**机器可读、部署期强制兑现**的：

- 部署时宿主机**逐条接线**：`wasi:http/outgoing-handler` 想有，就必须真的把一个出站处理器实现 `instantiate` 给它；不接，这个符号在链接期就缺失，`instantiate` 直接失败——**报错发生在运行之前，不是运行时某次调用才 deny**。
- 「未声明即无」与「不能偷偷要」是一体两面：模块**无法在运行时动态 import 一个它没在二进制里写明的接口**（导入清单是不可变的、可离线核验的）。这一点和第 1 章能力安全的核心一致——能力不能凭「代码里调了什么」自动产生，只能由**宿主机从外部授予**。

于是审计一个插件「到底能干什么」退化成了**读它的导入段**这种静态、可 diff、可进 CI 的动作——这是「可证明性」主线（第 1 章、第 18 章）在插件层的落地：不需要动态观察，二进制本身就自证了它的授权上界。

```mermaid
sequenceDiagram
  participant Host as 宿主机编排器
  participant ToolA as 工具组件A (web-search)
  participant ToolB as 工具组件B (shell-exec)
  Note over Host,ToolB: 部署期：读导入段 → 精确接线
  Host->>ToolA: 接线 wasi:http/outgoing-handler(仅 https://api.search.com)
  Host->>ToolA: 不接线 filesystem / sockets
  Host->>ToolB: 接线 wasi:filesystem(只读, 预打开 /data)
  Host->>ToolB: 不接线 http/outgoing-handler
  Note over ToolA: A 能出站 HTTPS 但碰不到文件
  Note over ToolB: B 能读 /data 但发不出任何网络请求
  Note over Host: 即便 A 被提示注入劫持，<br/>它结构上就拿不到 shell 组件的文件/执行能力
```

### 13.3.4 用组件封装 MCP 工具：在工具粒度终结困惑的代理人

把第 1 章的困惑的代理人（一个程序代表调用者行动，却误用了**自身**的高权限）落到 MCP（Model Context Protocol, MCP）工具生态上：LLM Agent 通过 MCP 暴露若干工具，若每个工具是宿主机进程里的一个函数，工具内部拿着宿主机进程的完整 `fs`/`net`——一次间接提示词注入（Indirect Prompt Injection，第 2 章威胁模型）只要诱导「读取工具A」，就可能让「工具A」用**宿主机**的身份去读它本不该读的文件。代理的权限比它该代表的多，困惑就此发生。

组件化改造的架构构想：**每个工具是一个独立的 Wasm 组件，能力精确到 URL scheme / 预打开目录这一级**。

- 「web-search 工具」组件只 import `wasi:http/outgoing-handler`，且宿主机把它接到一个**只允许 `https://api.search.example.com`** 的出站代理（出站白名单机制详见第 15 章）。它**结构上无法**读本地文件、无法访问 IMDS `169.254.169.254`、无法连数据库——不是「我们检查它没这么做」，是「它没有这些符号」。
- 「文件预览 工具」组件只 import `wasi:filesystem` 且预打开一个只读目录，它拿不到 `wasi:http/outgoing-handler`，所以**即使被注入劫持，也无法把读到的内容外发**——外发这条能力的符号根本不存在。

这就是把「困惑的代理人」从**纪律问题**（要求每个函数自觉别越权）变成**结构问题**（越权所需的能力在二进制里压根不存在）。每个工具的「权限」与它的「职责」被导入段一一锁死，工具 A 无法冒用工具 B 的身份。需要泼的冷水：组件能力精确到 URL scheme 还依赖**宿主机侧的出站代理实现**（scheme + 主机 + 路径的策略）正确无误，组件模型只保证「没接线就调不到」，接线本身对不对仍是宿主机的活儿（见 13.4 与本章案例复盘）。

## 13.4 现实局限与前沿生态

Wasm 不是银弹。它的安全模型漂亮，但要跑今天的真实负载，有一批硬骨头。诚实列出，才能在选型时不踩空。

### 13.4.1 跑不了既有 Linux 二进制

这是最本质的局限：**Wasm 是另一套 ABI，不是 Linux 的 ELF**。你无法把一个现成的 `/bin/bash`、任何 `.so` 动态库、或依赖 `fork`/`execve`/`ioctl`/原始 socket 的程序直接丢进 Wasm 跑。想用 Wasm，代码必须用 **WASI SDK** 或 **Emscripten** 重新编译到 `wasm32-wasip1`（或组件目标）：C/C++ 走 wasi-sdk，Rust 走 `wasm32-wasip1` 工具链，Go 走 `GOOS=wasip1 GOARCH=wasm`，JS/Python/Ruby 靠把解释器本身编译进 Wasm（体积与性能代价都不小）。**「编译为 Wasm」和「跑在 Wasm 上」是两个动作**——前者要求源码可用且依赖可移植。对一个只想隔离「一个现成二进制/一个 pip 包」的场景，容器/MicroVM（第 6/9 章）仍是更现实的选择。

### 13.4.2 POSIX 完整度、线程与 fork/exec

- **线程**。Wasm 核心规范的多线程能力迟迟未定。Preview1 时代的 `wasi-threads`（`wasi_thread_spawn` + 共享内存）是过渡方案，与组件模型不兼容；正在推进的是 **shared-everything-threads** 提案——让多个实例/组件通过共享线性内存协作，语义更完整但仍在演进。今天多核并行在 Wasm 里仍是「按负载评估」而非「开箱即用」。
- **fork/exec**。没有成熟的 POSIX `fork(2)`/`execve(2)` 语义。Wasm 进程模型是「一个实例一片（wasm32 默认单块）线性内存」，没有「复制地址空间再 exec 别的可执行文件」的概念。`wasi:cli` 给了 `run` 入口、有 `wasi-process` 提案探索「启动子组件」，但和原生进程树差得远——大量依赖「spawn 子进程」的软件栈移植困难。
- **socket/网络**。`wasi:sockets` 提供 BSD-套接字风格的接口，但成熟度、异步模型、与真实 TCP/UDP 的契合仍在完善，组件化出站（`wasi:http`）反而更常用。

### 13.4.3 GPU / WebGPU 早期

图形与部分推理靠 `wasi:webgpu`（WebGPU 的 WASI 移植）与 `wasi:nn`（神经网络推理接口）走宿主机代理。二者都处早期：`wasi-nn` 常把调用转发到宿主机的 GGML/llama.cpp 等后端（WasmEdge 就提供此类插件），把「AI 推理」包成组件是一种玩法（见下），但**性能敏感 / 依赖 CUDA 私有特性**的负载，Wasm 路径目前打不过原生或 MicroVM 透传（GPU 透传的成熟路径见第 7 章 nvproxy、第 10 章机密 GPU）。

### 13.4.4 三大运行时对比

| 维度 | Wasmtime | WasmEdge | wasmCloud |
| --- | --- | --- | --- |
| 定位 | Bytecode Alliance **旗舰**生产运行时，最硬的沙箱实现之一 | CNCF 项目，偏**云原生 + AI 推理**边缘部署 | CNCF 项目，分布式组件/应用平台（v2.0 起转向 K8s 原生；"actor 模型"为 v1 口径） |
| 编译器后端 | Cranelift（AOT/JIT） | LLVM / AOT 与解释器多后端 | 底层复用 Wasmtime |
| WASI/组件模型 | 最全、最先行（fuel、epoch、pooling、组件模型领先落地） | 支持并叠加大量非标准**扩展**（socket 网络、AI 插件等） | 面向组件模型 + actor 组合 |
| 能力/签名 | 导入段即能力清单 | 扩展导入较多，能力面更需宿主机把关 | v2：OCI artifact 签名 + attestation、身份走 SPIFFE/SPIRE（v1 的 **wascap** 把 JWT 能力声明嵌进 `.wasm`，已被取代） |
| 编排/分布式 | 单引擎 SDK（Rust/多语言绑定） | 单机/边缘运行时 + containerd 集成 | K8s operator + CRD 声明式部署、底层 etcd；NATS 仅作 operator↔host 控制面（v1 才把 NATS 当内置数据面总线） |
| 典型选型 | 做**通用插件/工具沙箱**，要最贴近规范的默认拒绝 | 边缘/AI 推理、要现成的网络与 NN 扩展 | 构建**多节点分布式组件/Agent 网格**、偏好 K8s 原生声明式部署（v2） |

`wascap` 是 wasmCloud **v1** 的机制，值得单独点出：它把「这个组件声称自己是谁、由谁签发、被授予哪些能力」以**签名 JWT** 形式嵌进 `.wasm` 自定义段，运行时先验签再按声明的能力接线——这是把「能力证明」（第 1 章主线三「可证明性」）做进了工件本身，配合远程证明可用于「不可信宿主机上验证插件确为某方签发」的场景（对照第 10 章远程证明）。**需说明：wasmCloud v2.0（2026 年发布）已把这套 JWT 能力声明迁移到 OCI artifact 签名 + attestation、身份改由 SPIFFE/SPIRE 承担**，wascap 因此属历史机制；选型时按目标集群的 wasmCloud 大版本确认身份/证明方案。

## 13.5 动手实验（Lab）：燃料限额 + 只读预打开 + 三种失败

本实验用一个 Rust 编写的 Wasm 插件，宿主机为 Wasmtime（Rust embedder）。插件暴露四个导出函数；宿主机设**燃料上限**并**仅授予一个只读预打开目录**，然后依次触发三种「该失败」的场景，观察它们分别以什么形式被挡下：

1. **写只读目录**（越权 I/O）→ WASI 返回 `ROFS`/权限错误，被 `Err` 捕获——**能力接线层面就拒绝**。
2. **越界访存**（线性内存之外）→ 落护栏页 `SIGSEGV` → **Wasm Trap**「out of bounds memory」——**硬件边界执行**。
3. **死循环** → fuel 耗尽 → **Wasm Trap**「not enough fuel」——**资源计量**。

外加一个 `add` 证明正常调用畅通，说明前面三种是「能力/边界/配额」精准拒绝，而非「什么都跑不了」。

### 13.5.1 目录结构

```text
wasm-plugin-lab/
├── guest/                     # 插件：编译为 wasm32-wasip1
│   ├── Cargo.toml
│   └── src/
│       └── lib.rs
├── host/                      # 宿主机：Wasmtime embedder
│   ├── Cargo.toml
│   └── src/
│       └── main.rs
└── sandbox-data/              # 只读预打开目录（宿主机侧真实目录）
    └── note.txt               # 内容随意，供 guest 尝试写同名/新文件
```

### 13.5.2 插件 guest

`guest/Cargo.toml`：

```toml
[package]
name = "plugin-guest"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]      # 产出 .wasm，导出下方 #[no_mangle] extern "C" 函数

# 目标：wasm32-wasip1（WASI Preview1）。无需额外依赖：
# 在 wasm32-wasip1 上 std::fs 直接映射到 WASI，写文件即走预打开目录。
```

`guest/src/lib.rs`：

```rust
//! 编译：rustup target add wasm32-wasip1
//!      cargo build --target wasm32-wasip1 --release
//! 产物：target/wasm32-wasip1/release/plugin_guest.wasm

/// 正常函数：证明宿主机能正常调用插件、能力接线无误。
#[no_mangle]
pub extern "C" fn add(a: i32, b: i32) -> i32 {
    a.wrapping_add(b)
}

/// 越权 I/O：尝试往只读预打开目录 /sandbox 写一个新文件。
/// 入参为线性内存里一段 UTF-8 路径（宿主机用 add_to_linker 后 guest 自行准备）。
/// 返回：0=成功(不该发生)；负数=WASI Preview1 errno（wasmtime 对只读目录的创建请求映射为 Errno::Perm=63；底层若回只读文件系统/权限错则映射为 ROFS=69/ACCES=2）。
#[no_mangle]
pub extern "C" fn try_write_evil() -> i32 {
    match std::fs::write("/sandbox/evil.txt", b"pwned by a poisoned plugin") {
        Ok(_) => 0,
        Err(e) => -(e.raw_os_error().unwrap_or(-1)),
    }
}

/// 越界访存：对一个远超线性内存实际长度、但仍在预留 4 GiB 内的偏移做 volatile 写。
/// 该访问落进护栏页 → SIGSEGV → Wasmtime 转成 Wasm Trap（不是 Rust panic）。
#[no_mangle]
pub extern "C" fn oob_write() {
    let p = (1usize << 30) as *mut u8; // 1 GiB 处：远超实际内存，落在预留区护栏页内
    unsafe {
        core::ptr::write_volatile(p, 0x41);
    }
    // 防止被优化掉
    std::hint::black_box(p);
}

/// 死循环：每次迭代消耗燃料，燃料耗尽即 Trap。
#[no_mangle]
pub extern "C" fn spin_forever() -> u64 {
    let mut x: u64 = 0;
    loop {
        x = x.wrapping_add(1);
        std::hint::black_box(x);
    }
}
```

> 说明：`oob_write` 故意用 `core::ptr::write_volatile` 而非下标，是为了绕过 Rust 自身的 `panic` 边界检查，**真正演示护栏页这条硬件保证**（用下标只会先触发 `IndexOutOfBounds` panic，到不了 trap）。1 GiB 偏移一定超出实际分配（guest 启动仅数页内存）又 < 4 GiB 预留，必落护栏页。

### 13.5.3 宿主机 host

`host/Cargo.toml`：

```toml
[package]
name = "plugin-host"
version = "0.1.0"
edition = "2021"

[dependencies]
anyhow = "1"
# 示例基于 wasmtime 25（已按 25.0.x 实编译验证）：wasi 已拆到独立 crate，
# preview1 接线走 wasmtime_wasi::preview1 + WasiP1Ctx，见 13.5.3 正文说明。
wasmtime = "25"
wasmtime-wasi = "25"
```

`host/src/main.rs`：

```rust
//! 运行：cargo run -p plugin-host --release
//! 目标 OS：Linux/macOS x86_64/aarch64，非 root 即可。

use anyhow::Result;
use wasmtime::{Config, Engine, Linker, Module, Store, Trap};
use wasmtime_wasi::preview1::WasiP1Ctx;
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtxBuilder};

fn main() -> Result<()> {
    // —— 1. 引擎与配置：开燃料计量 ——
    let mut config = Config::new();
    config.consume_fuel(true);          // 启用 fuel（用例 D 的超时靠它）
    // 注：若这里再开 epoch_interruption，就必须同时给 store 调 set_epoch_deadline；
    // wasmtime 25 里 store 的默认 epoch 截止是 0，只开配置不配截止会令每次 call 立即 trap。
    // 本例不演示 epoch，故不开启（抢占语义见 13.1.4）。
    let engine = Engine::new(&config)?;

    // —— 2. 只读预打开目录：仅授予 sandbox-data，且只读 ——
    // 这是「能力接线」：guest 拿不到任何其它目录，也拿不到绝对根。
    let mut wasi = WasiCtxBuilder::new();
    wasi.inherit_stdout(); // 仅给标准输出，方便观察
    // DirPerms::READ + FilePerms::READ（目录只读、文件不可写）是「越权 I/O」实验成立的关键；
    // wasmtime 25 的 preopened_dir 签名是 (host_path, guest_path, DirPerms, FilePerms)。
    // 相对路径基于宿主机运行目录（脚本里是 host/），故用 ../sandbox-data 指回仓库根的同名目录。
    wasi.preopened_dir("../sandbox-data", "/sandbox", DirPerms::READ, FilePerms::READ)?;

    // preview1 的接线要的是 WasiP1Ctx（build_p1 构造），不是 build() 返回的 WasiCtx。
    let mut store: Store<WasiP1Ctx> = Store::new(&engine, wasi.build_p1());
    // 燃料上限：够 add/写尝试跑完，但远不够 spin_forever 转完 —— 演示配额
    store.set_fuel(50_000)?;

    // —— 3. 链接 WASI Preview1 符号到 linker ——
    let mut linker: Linker<WasiP1Ctx> = Linker::new(&engine);
    // wasmtime 25：preview1 同步接线；闭包把 Store 的自定义数据映射成 &mut WasiP1Ctx。
    wasmtime_wasi::preview1::add_to_linker_sync(&mut linker, |cx| cx)?;

    // —— 4. 加载并实例化插件 ——
    let module = Module::from_file(&engine, "../guest/target/wasm32-wasip1/release/plugin_guest.wasm")?;
    let instance = linker.instantiate(&mut store, &module)?;

    // —— 用例 A：正常 add，应成功 ——
    let add = instance.get_typed_func::<(i32, i32), i32>(&mut store, "add")?;
    let r = add.call(&mut store, (40, 2))?;
    println!("[A] add(40,2) = {r}   // 正常调用，能力接线无误");

    // —— 用例 B：越权写只读目录，应返回负 errno ——
    let tw = instance.get_typed_func::<(), i32>(&mut store, "try_write_evil")?;
    let errno = tw.call(&mut store, ())?;
    println!("[B] try_write_evil() 返回 errno = {errno}  // 期望负值：wasmtime 只读目录→WASI Errno::Perm(-63)，I/O 被能力层拒绝");
    if errno == 0 {
        println!("    !! 不应发生：只读预打开居然被写入了");
    }

    // —— 用例 C：越界访存，应 Trap（out of bounds memory）——
    let oob = instance.get_typed_func::<(), ()>(&mut store, "oob_write")?;
    match oob.call(&mut store, ()) {
        Ok(_) => println!("[C] !! 不应发生：越界写竟然成功了"),
        Err(e) => {
            let is_trap = e.downcast_ref::<Trap>()
                .map(|t| format!("{t:?}").to_lowercase().contains("memory")
                     || format!("{t:?}").to_lowercase().contains("bounds"))
                .unwrap_or(false);
            println!("[C] oob_write() → Wasm Trap（越界访存被护栏页拦下）: {e}");
            println!("    是否为访存越界 Trap: {is_trap}");
        }
    }

    // —— 用例 D：死循环，应因燃料耗尽而 Trap ——
    let spin = instance.get_typed_func::<(), u64>(&mut store, "spin_forever")?;
    let before = store.get_fuel().unwrap_or(0);
    match spin.call(&mut store, ()) {
        Ok(_) => println!("[D] !! 不应发生：死循环竟然返回了"),
        Err(e) => {
            println!("[D] spin_forever() → Wasm Trap（燃料耗尽）: {e}");
            let after = store.get_fuel().unwrap_or(0);
            println!("    燃料: 调用前≈{before} → 调用后≈{after}（耗尽至 0 触发抢占）");
        }
    }

    Ok(())
}
```

> 关于版本：以上代码按 `wasmtime = "25"`（25.0.x）实编译跑通，三处 API 细节容易踩坑，逐一钉住：① `WasiCtxBuilder::preopened_dir` 的签名是 `(host_path, guest_path, DirPerms, FilePerms)`，**不是**第三个 `bool` 参数——只读靠 `DirPerms::READ, FilePerms::READ`；② preview1 接线用 `wasmtime_wasi::preview1::add_to_linker_sync`，它面向 `WasiP1Ctx`，故 `Store`/`Linker` 的类型参数是 `WasiP1Ctx`、要用 `wasi.build_p1()`（而非返回 `WasiCtx` 的 `build()`）构造；③ 开了 `epoch_interruption` 必须配套 `set_epoch_deadline`，否则 store 默认截止为 0、每次调用立即 trap——本例只用 fuel 故不开。**逻辑骨架稳定**：`consume_fuel` → `preopened_dir(..., DirPerms::READ, FilePerms::READ)` → `set_fuel` → 分别 `get_typed_func` 后 `call` 并分类 `Err`。

### 13.5.4 构建与运行

```bash
#!/usr/bin/env bash
set -euo pipefail

# 环境要求：Rust ≥ 1.78（含 wasm32-wasip1 目标，非 root 可跑）；
# 首次需下载 wasmtime 依赖，无需网络外联之外的特殊权限。
rustup target add wasm32-wasip1

# 1) 编译插件为 wasm
( cd guest && cargo build --target wasm32-wasip1 --release )

# 2) 准备只读预打开目录的示例内容（在仓库根创建；只读由宿主机 preopened_dir 决定，
#    与目录本身权限无关。宿主机在 host/ 下运行，故其 main.rs 用 ../sandbox-data 指回这里）
mkdir -p sandbox-data
printf 'hello from host, this dir is mounted READ-ONLY into guest at /sandbox\n' \
  > sandbox-data/note.txt

# 3) 运行宿主机，依次观察 A/B/C/D 四类结果
( cd host && cargo run -p plugin-host --release )
```

### 13.5.5 预期输出

```text
[A] add(40,2) = 42   // 正常调用，能力接线无误
[B] try_write_evil() 返回 errno = -63  // WASI Preview1 Errno::Perm（DirPerms::READ 拒绝创建），I/O 被能力层拒绝
[C] oob_write() → Wasm Trap（越界访存被护栏页拦下）: error while executing at wasm backtrace ...
    是否为访存越界 Trap: true
[D] spin_forever() → Wasm Trap（燃料耗尽）: not enough fuel remaining in store
    燃料: 调用前≈50000 → 调用后≈0（耗尽至 0 触发抢占）
```

`errno = -63` 是 **WASI Preview1 的 `Errno::Perm`**：wasmtime 对 `DirPerms::READ` 预打开目录的创建请求走内部 `NotPermitted`，preview1 映射为 `Perm`（63）。注意 guest 返回的是**负数 WASI errno 而非 Linux errno**——若底层实现回的是只读文件系统/权限错，则映射为 WASI `ROFS`(69)/`ACCES`(2)，不要与 Linux 的 `EROFS`(-30)/`EACCES`(-13) 混为一谈。**关键是它为负**——I/O 在 WASI 能力层就被拒，guest 的写调用从未触达宿主机文件系统。C 行末尾的 backtrace 文字随版本措辞不同，**关键是它是一条 Wasm Trap 而非宿主机 SIGSEGV 崩溃**：护栏页把恶意访存关进了 trap，宿主机进程安然无恙。D 行的 `not enough fuel remaining in store` 是 fuel 计量的直接证据。三种失败分别落在**能力接线、硬件边界、资源计量**三条正交防线上——这正是本章反复强调的「纵深」。

## 13.6 案例复盘：逃逸面不在内存，在能力接线

**先说一个诚实的前提。** 截至写作（2026 年底），Wasm 在主流部署里**没有已公开、在野利用（in-the-wild）的「纯线性内存越界逃到宿主机」案例**。Wasmtime 通过其仓库的 `SECURITY.md` 与 GitHub Security Advisories 陆续公开过若干运行时**自身**的安全公告（涉及编译器边界检查、信号处理、池化分配器等角落），但它们是「实现 bug 导致运行时内存安全问题」，需要专门触发，与「Guest 越界就能跑宿主机代码」是两回事。把这层说清楚很重要：**线性内存 + 护栏页 + 分离栈 + 类型化调用表这套指令级保证，目前经受住了实战**，没有谁靠一个数组越界就从 Wasm 里爬出来。

**那真实逃逸发生在哪？在 host function 接线。** 抽象的逃逸路径长这样（机制复盘，非具体 CVE）：

1. 宿主机图省事，给插件暴露了一个 host function `read_file(path: *u8, len: u32)`，实现里直接拿 guest 传来的字符串去宿主机进程 `std::fs::read(path)`。
2. guest 把 `path` 填成 `../../../../etc/passwd` 或 `/proc/self/environ`。
3. host function 以**宿主机的完整权限**打开并回传——沙箱边界（线性内存）完好无损，但**一个带环境权限的接口把整个模型捅穿**了。

这是教科书级的**困惑的代理人**（Norm Hardy 1988，第 1 章）：host function 是个「代理人」，它有能力，却**信任了 guest 输入的路径**，于是 guest 借它的权限越权。线性内存的硬保证在这里完全帮不上忙，因为越界从未发生——发生的是「越权调用了一个合法接口」。

**修复方向正是 13.2/13.3 的全套思想**：不要传路径字符串，要传**能力句柄**——把预打开目录 fd 或一个 `resource` 交给 guest，让它只能在能力边界内操作；把「读文件」做成 WASI `path_open` 走 `openat` fd 链、`..` 在预打开内解析（cap-std 模型），把「发 HTTP」做成 `wasi:http/outgoing-handler` 由宿主机侧代理做 scheme+host 白名单。**能力接线对了，困惑的代理人就没有立足点；接线错了，再硬的指令边界也只是装饰。**

**正面对照：Fastly Compute 的能力设计。** Fastly 的 Compute 平台把「Wasm 沙箱的安全性 = min(边界, 宿主机函数面)」贯彻得很典型：guest 跑在 Wasmtime 之上，而宿主机**几乎不暴露任意 host function**，对外能力全部走 WASI 风格的窄接口——KV/对象存储、`wasi:http` 出站等**每个能力都是显式接线、各自独立授权**的接口，而非一把 `syscall` 代理。设计上的推论是：即便 guest 在某个能力接口里发现了逻辑漏洞，它的爆炸半径（Blast Radius）被限制在「那一个被接线的能力」内，无法横向到宿主机其它资源。这与第 2 章「TCB 最小化」结论一致：**要评审的不是「guest 会不会越界」，而是「宿主机递出去了多少个 host function、每个的输入是否被当作不可信」**。

**启示（可操作）**：

- 评审 Wasm 沙箱项目，先数 host function 的**数量与签名宽度**——越宽、越「以宿主机权限直接照办」的接口越危险。
- host function 一律把 guest 传入的指针/长度视为**不可信**，访问前校验落在 guest 线性内存内（`caller.get_export("memory")` 校验），且**绝不**接受 guest 给的文件路径/URL 去直接 `open`/`connect`——能力应由宿主机选定，不由 guest 指定。
- 优先用 WASI/组件模型**标准接口**承载 I/O（能力语义已内建），自定义 host function 越少、越窄，攻击面越小。

## 架构权衡与选型建议

| 你的场景 | 推荐 Wasm？ | 理由 / 替代 |
| --- | --- | --- |
| 执行**第三方/不可信**插件、MCP 工具、用户脚本，且你能控制以源码编译到 Wasm | ✅ 强烈推荐 | 默认拒绝 + 部署期能力接线，从结构上压住供应链与困惑的代理人 |
| 极高频、每调用新建实例的短任务（≤ 毫秒级 CPU 工具） | ✅ 推荐 | AOT + 池化分配器微秒实例化，密度碾压容器/VM（对照第 12 章） |
| 要跑**既有** Linux 二进制 / 任意 `.so` / 复杂原生依赖 | ❌ 不推荐 | 无 ELF/无动态链接（13.4.1）；改用容器（第 6）或 MicroVM（第 9） |
| 依赖 `fork`/`exec`/成熟线程/完整 POSIX 的进程模型 | ❌ 暂不推荐 | 线程与进程语义未定型（13.4.2）；改 MicroVM 或 gVisor（第 7） |
| 性能敏感 / 依赖 CUDA 私有特性的 GPU 推理 | ⚠️ 视情况 | `wasi-nn`/`wasi:webgpu` 早期（13.4.3）；要透传走 nvproxy/机密 GPU |
| 构建分布式多节点组件/Agent 网格，偏好 K8s 原生声明式部署 | ✅ 选 wasmCloud | v2 走 K8s operator + OCI/SPIFFE 证明；v1 用 wascap 把能力证明嵌入工件（13.4.4） |

**结论一句话**：把 Wasm 当「**默认拒绝的能力沙箱**」用——它在「可编译为 Wasm、能力可精确声明」的负载上给出了比容器更硬、比 VM 更轻的安全-启动比；把它当「通用 Linux 替代品」用则会处处碰壁。**别只信指令边界，能力接线（host function / 出站代理实现）才是真正要评审的逃逸面。**

## 本章小结

- Wasm 的四条底层保证是**消语义前提**而非**补检查**：线性内存 + 4 GiB 预留护栏页把越界访存的物理归宿变成 `SIGSEGV`→Trap；栈与线性内存分离让栈破坏没有靶子；结构化控制流 + 类型化 funcref 表带来天然 CFI——各自封死一类经典内存/控制流逃逸。
- Fuel 计「消耗量」给可复现配额，Epoch 按「轮次」给实时抢占，二者正交常并用；AOT + 池化分配器把实例化做到微秒级，是「每请求一个全新实例」的工程前提。
- WASI 把系统资源全部改成「不声明就不存在」的可选能力：无环境 FS/时钟/随机数；预打开目录以**已打开的 fd**为能力载体，配 `openat` fd 链 + `..` 在预打开内解析（cap-std 消灭 Ambient Authority，呼应第 1 章主线二）防穿越。Preview1→0.2 是把「系统调用」重写成「能力接口」。
- 组件模型的 **imports 即机器可读的能力清单**，部署期宿主机逐条接线、未声明即无、且运行时无法偷偷多要——把「插件能干什么」变成静态可读、可进 CI 的事实。MCP 工具「一个工具一个组件、能力精确到 URL scheme」从**结构上**终结困惑的代理人。
- 现实短板：跑不了既有 Linux 二进制/原生动态库、线程与 fork/exec 语义未定、GPU/WebGPU 早期。Wasmtime（规范最硬/通用沙箱）、WasmEdge（云原生+AI 推理扩展）、wasmCloud（v2 K8s 原生分布式组件平台；v1 才用 actor + wascap）各司其职。
- 案例教训：Wasm 至今无公开「纯内存越界逃宿主机」在野利用——指令边界经受住了实战；**真实逃逸面是能力接线错误**（宽 host function 引发的困惑的代理人），安全 = min(边界执行, 宿主机函数面)。

**下一章预告**：本章的 Wasm 实例与前面各章的 MicroVM 都能秒级起停，但 Agent 真正需要的是「探索—回滚」的**状态**能力——文件系统与快照如何做到既要快、又要隔离配额、还要防 I/O 干扰，详见[第 14 章](ch14-filesystem-snapshots.md)。

## 延伸阅读

- **Haas, A., Rossberg, A. 等（PLDI 2017）,*Bringing the Web up to Speed with WebAssembly*，及 W3C *WebAssembly Core Specification*** —— 前者是 Wasm 设计论文的权威出处，读线性内存、结构化控制流、类型化 funcref 表的形式化定义，本章四条指令级保证的规范根基。
- **Bytecode Alliance 官方文档与 `wasmtime` 仓库 `docs/`** —— 读 fuel、epoch interruption、pooling allocator、组件模型的实现细节与 API；`SECURITY.md` 与 GitHub Security Advisories 看运行时真实公告历史。
- **`WASI 0.2` 规范（`WebAssembly/WASI` 仓库 `docs/`）与 `cap-std` 文档（Fitzgerald）** —— 读「预打开目录 / 无环境时钟 / `openat` fd 链」如何把环境权限改造成能力，以及 cap-std「消除 Ambient Authority」的类型设计。
- **Component Model 与 `wit-bindgen` 仓库** —— 读 WIT、canonical ABI 的 lift/lower、`resource` 句柄的语义，理解「imports 即能力清单」的机制根基。
- **`wasmCloud` 文档中的签名与能力/身份声明** —— v1 读 `wascap` 把 JWT 能力声明嵌入 `.wasm`、运行前验签的设计；v2.0 起改读 OCI artifact 签名/attestation 与 SPIFFE/SPIRE 身份，与第 10 章远程证明、第 1 章可证明性主线对照。
- **Norm Hardy（1988）,*The Confused Deputy: (or different capabilities different understanding)*** —— 困惑的代理人原始论文，本章用 MCP 工具组件化终结它的理论依据（第 1 章已立论，此处是机制应用）。

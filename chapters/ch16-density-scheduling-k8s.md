# 第 16 章 性能、调度与高密度多租户编排

> **本章学习目标**：
> - 为沙箱平台定义可验收的 SLI/SLO 体系，把冷启动延迟拆解到能落到具体责任模块的分段；
> - 掌握暖池（Warm Pool）、快照模板、内存超卖、缩容至零（Scale-to-Zero）四类高密度手段的适用边界与副作用；
> - 能在 Kubernetes 上用 `RuntimeClass` 组织异构隔离池，并用 `kubernetes-sigs/agent-sandbox` 的 CRD 声明沙箱生命周期；
> - 判断哪些省内存手段（尤其内核同页合并（Kernel Same-page Merging, KSM））在多租户场景属于安全禁忌。

## 16.0 开篇：200 个/秒、90 秒寿命、300 台/宿主机

假设你在运营一个给 AI Agent 提供代码执行能力的平台，运营面板上是四个真实到令人难受的数字：

- 创建请求到达率 200 个/秒（峰值更高）；
- 单个沙箱平均存活 90 秒；
- 冷启动 P99 必须小于 800 ms，因为调用方是同步等待的 Agent 工具循环；
- 单台宿主机要跑 300 个 Firecracker 微型虚拟机（MicroVM），否则单位成本交不出利润。

先把这四个数放在一起算一遍。按 Little 定律 $L = \lambda W$，稳定态并发是 $200 \times 90 = 18{,}000$ 个活沙箱；按每宿主机 300 个，需要 60 台宿主机。若每个沙箱对外销售 1 vCPU / 2 GiB，则每台宿主机要承载 600 GiB 的**标称**内存——而一台典型高密度宿主机的可售内存在 512 GiB 量级。也就是说，512 GiB 最多放下 256 个，第 257 个就放不进去——300 个的目标本身已超出单机可售内存；要做复用，就必须让宿主机具备"看清客户机哪些页没用"的能力。

再看延迟。800 ms 的预算里，一次完整的冷启动路径（控制面准入 → 调度打分 → 拉镜像 → 建虚拟网卡 → 起内核 → Guest 内服务监听端口 → 注入凭证）在任何已知的实现里都超过这个预算一个量级：Kubernetes 生态里"从零拉起一个 Pod"的口径普遍是 10–30 秒（agent-sandbox 项目文档给出的对比数字）。所以 800 ms 不是"把冷启动做快"，而是**冷启动几乎不允许出现在请求关键路径上**：路径上必须只有"从池里取一个已经活着的实例"或者"从快照恢复一个进程镜像"。

于是本章的核心矛盾浮现了：

> **延迟靠"提前做"来买，密度靠"事后收"来买，而这两件事抢的是同一份宿主机内存。**

暖池里每个待命实例都在替你支付 SLO，同时也在直接吃掉密度；快照把 90 秒寿命的实例压缩成磁盘对象，但恢复时又要一次性把内存要回来；气球驱动和同页合并能把密度推到 1.3× 以上，代价是把回收的不确定性转嫁给 P99，甚至（在 KSM 的情况下）直接把"两个租户的内存内容是否相同"变成一条侧信道。高密度编排的全部工程含量，就是在这条矛盾上做出**可度量、可回滚、可解释**的取舍。本章先把度量做扎实（16.1），再逐个拆解四类手段（16.2），最后落到 Kubernetes 的声明式编排（16.3）。

## 16.1 沙箱性能指标体系与基准测试方法论

### 16.1.1 SLI 定义：先定义"从哪一刻到哪一刻"

沙箱平台的指标之所以容易骗人，是因为"启动完成"这四个字没有统一口径。下表是本领域一个可落地的 SLI 定义集；"目标"列是示例设计目标（用于说明量级关系），不是任何厂商的实测数据。

| SLI | 定义与测量点 | 口径陷阱 | 示例设计目标 |
| --- | --- | --- | --- |
| 冷启动延迟 | 平台收到创建请求 → 沙箱内环境守护进程（envd）的端口完成首次成功往返 | 只测到 "VM 起租/容器 Running" 就交差，漏掉运行时就绪与凭证注入 | P50 ≤ 250 ms，P99 ≤ 800 ms |
| 热恢复延迟 | 恢复请求（或首个被路由进来的请求）→ 同一端口首次成功往返 | 把快照读取计入"冷启动"从而掩盖真实恢复性能 | P99 ≤ 200 ms |
| 暖池命中率 | `pool_hit / (pool_hit + cold)`，必须逐请求打标签 | 全局一个百分比，冷热混在一起，均值骗人 | ≥ 97% |
| 交付成功率 | 在超时预算内交付且未被降级（未落到兜底运行时）的比例 | 把"降级到 `runc`"也算成功 | ≥ 99.9% |
| 密度 | 每 GiB 宿主机内存可承载的沙箱数（分别统计"标称"与"实测 RSS"） | 只看标称配额，不看 VMM 与内核记账 | 目标 1.2–1.5× 超卖 |
| 元数据开销 | 每实例的宿主机侧固定成本：VMM 进程 RSS、KVM/虚拟队列（virtqueue）结构、页表、`cgroup`/slab、TAP 设备 | 只报 VMM 数字，漏掉内核侧记账 | ≤ 5 MiB/实例（MicroVM） |
| 衰减率 | 同一负载在沙箱内与在裸金属上的 syscall/网络/磁盘吞吐比 | 换工具、换线程数后两个数不可比 | 按家族给出矩阵，不设单一门槛 |
| 误驱逐率 | 被空闲驱逐后 $N$ 分钟内又被唤醒（即"驱逐错了"）的比例 | 只看驱逐数量，不看返工 | ≤ 2% |
| 宿主机 OOM 次数/万次创建 | 超卖带来的最坏后果，按宿主机打点 | 只在压测里看，不在生产看 | 0（硬约束） |

两条纪律值得单独强调。第一，**元数据开销**要分开测：Firecracker 论文（NSDI'20）与仓库 `SPECIFICATION.md` 的公开口径是——1 vCPU / 128 MiB 规格、用其调优后的 Guest 内核时，VMM 线程内存开销小于 5 MiB、启动小于 125 ms（论文口径为到应用代码，`SPECIFICATION.md` 口径为到 Guest `/sbin/init`）、单宿主机每秒最多创建 150 个 MicroVM。这三个数是"VMM 侧"的下界，不含 Guest 内核、页表与你为网络策略挂上的 eBPF 程序。第二，**衰减率不设单一门槛**：不同隔离家族的衰减来源根本不同，必须分家族、分维度报矩阵（见 16.1.4）。

### 16.1.2 冷启动分段拆解：把 800 ms 切成可归责的五刀

一次交付的时间线如下：

```mermaid
sequenceDiagram
    autonumber
    participant C as 调用方 Agent
    participant G as 接入层与准入
    participant S as 调度器
    participant H as 宿主机 Agent
    participant V as VMM 或 Runtime
    participant E as Guest 内 envd
    C->>G: 创建请求（模板、租户、资源规格）
    G->>G: 配额与并发准入（限流、降级判定）
    G->>S: 选择宿主机（本地暖池优先）
    S->>H: 绑定，从池中取实例或新建
    alt 命中暖池
        H->>E: 打租户标签，注入网络策略与凭证占位符
    else 未命中，走冷路径
        H->>V: 镜像与快照页就位（懒加载）
        V->>V: 建 TAP 与 vsock、起内核或从快照恢复
        V->>E: Guest 内服务监听端口
        E-->>H: 就绪探针通过
    end
    H-->>C: 返回端点，开始首次往返
```

分段与责任模块：

| 分段 | 起止事件 | 主要耗时来源 | 压缩手段 |
| --- | --- | --- | --- |
| ① 准入与调度 | 请求到达 → 宿主机 Agent 接受 | 控制面排队与限流、打分计算、二次调度 | 本地预留 + 一次性决策（不做"先选宿主机再选节点"的两跳）；控制面与数据面分离 |
| ② 镜像与内存页就位 | 接受 → rootfs/内存后端可读 | 镜像拉取、解包、快照页缺失 | 按需加载（eStargz/Nydus，见第 14 章）；快照页用用户态缺页处理（userfaultfd）懒恢复（见第 9 章） |
| ③ 内核启动/快照恢复 | VMM 启动 → Guest init 或恢复完成 | VM-Entry 建立、内核初始化、设备模拟 | 从黄金快照恢复（golden snapshot）替代冷启动内核 |
| ④ 运行时就绪 | init → envd/Jupyter 内核端口可服务 | 解释器导入、内核注册表、语言包 import | 快照里已经跑完 import（Modal 的内存快照正是以此为主要收益，见 16.2.5） |
| ⑤ 外部性注入 | 就绪 → 可安全对外 | 出站白名单下发、凭证占位符绑定 | 策略预编译 + 边带下发（见第 15 章） |

一个可用的预算分配（示例设计目标，非实测）：① 50 ms、② 150 ms、③ 100 ms、④ 300 ms、⑤ 100 ms、余量 100 ms。注意 ④ 竟然是最大的一块——这正是"VM 起得快 ≠ 可服务"的直接后果：Firecracker 官方的 <125 ms 口径是到 Guest `/sbin/init`，Python 解释器把 numpy 导进来可能要另花一秒。工程上最常见的错误是把 ③ 的优化当成 ④ 的优化，投了虚拟化团队两周，P99 只降 60 ms。

### 16.1.3 密度指标：每 GiB 能塞多少 VM，以及"固定税"从哪来

把每宿主机可售内存记为 $M$，实例规格为 $g$，实例固定开销为 $t$，则标称密度 $\approx M / \big(u\,(g+t)\big)$，其中 $u$ 是实际内存利用率（超卖的本质就是把 $u$ 压到 1 以下）。$t$ 是无论怎么超卖都省不掉的"固定税"，来源清单：

- **VMM 侧**：进程镜像与堆、虚拟队列（virtqueue）环形缓冲区、KVM 内存槽（memory slot）注册。
- **二级页表**——x86 的扩展页表（Extended Page Tables, EPT）/嵌套页表（Nested Page Tables, NPT），ARM 的二级地址翻译（Second Level Translation, S2）：4 KiB 映射时，每 2 MiB 客户机内存要一页 4 KiB 页表，即约 $0.2\%$；改用 2 MiB 大页映射后降到每 1 GiB 一页（约 $4\times10^{-6}$）。300 个 2 GiB 实例用 4 KiB 映射就是约 1.2 GiB 纯页表，这不是可以忽略的数。
- **内核记账**：`cgroup` 结构、task 结构、slab；每实例一个 TAP 设备与网络策略规则。
- **Guest 内核自身**：它记在 Guest 内存里，但在超卖下它正是被气球回收的头号目标——这也是"最小规格 128 MiB"的实例往往超卖收益最差的原因：Guest 内核不可回收部分占了大比重。

密度指标必须分开上报，别把占用率当成密度：`标称密度`（对外销售口径，每 GiB 可售内存标称可承载的实例数 $\approx 1/\big(u\,(g+t)\big)$）与 `实测密度`（当前实际可稳定承载的实例数除以可售内存，即 $N/M$）。另有两个 0–1 的比率要单列，它们是反推实测密度与 $u$ 的输入、本身不是密度：内存占用率（宿主 RSS / 可售内存）与单实例利用率（实例 RSS / $(g+t)$）。后者就是 $u$——单实例实际用量与规格之比，是超卖策略的真实健康度，也是 OOM 风险的先行指标。

### 16.1.4 衰减率：把"隔离有多贵"按维度拆开

衰减率的正确姿势是"同一负载、同一工具、两种环境、只换隔离层"，禁止跨工具比较。测量配方与衰减来源：

| 维度 | 采集方式 | 衰减的主要机制来源 | 何时变得严重 |
| --- | --- | --- | --- |
| 系统调用 | 固定次数 `getpid`/`fstat`/`epoll_wait` 循环（lmbench `lat_syscall` 或自写微基准） | VM-Entry/VM-Exit 与 KVM 处理；gVisor 的用户态内核（User-Space Kernel）拦截与上下文切换（见第 7 章） | 高频小调用：大量 `stat`、事件循环、`io_uring` 之外的轮询 |
| 网络 | `iperf3`（吞吐）+ 小包请求-响应测试（PPS/RTT） | virtio 队列唤醒与中断合并、vhost 线程调度、用户态网络栈（netstack）多一次拷贝 | 小包高 PPS：Agent 与工具网关之间的 RPC |
| 磁盘 | `fio` 4 KiB 随机读写 + 冷启动读风暴回放 | virtio-blk 通知路径、写时复制（Copy-on-Write, CoW）上层写放大、页缓存双份 | 批量并发冷启动同时读同一份 rootfs |
| 内存 | `stress-ng --vm`（带宽）、缺页密集负载 | 气球回收抖动、合并页的写时复制、按需分页恢复 | 超卖率高 + 快照懒恢复期 |
| CPU | 固定绑核的定点运算 | 同步多线程（Simultaneous Multithreading, SMT）邻居争抢、NUMA 远端访存 | 单宿主机 300 实例、核超卖 |

数字必须自测：不同内核版本、不同 `cgroup` 层级深度、不同设备模型下差异可达数倍，任何"引用来的衰减率"都没有跨环境效力（家族之间"选谁"属于第 17 章的选型矩阵，本章只处理"怎么量"）。

### 16.1.5 基准测试方法论：四条不可违反的纪律

1. **百分位不能平均。** P99 是不可加统计量：对 60 台宿主机的 P99 取算术平均得到的数没有任何分布意义，它会系统性地低估尾部（因为尾部常常集中在少数几台热宿主机上）。正确做法是把所有样本合并成一份直方图再取分位——生产上落地为 HDR Histogram / t-digest 之类的可合并草图，或按请求数加权的分位数近似。同理，"冷热混合的 P99"应拆成两条曲线分别上报。
2. **warm/cold 分层。** 每个请求必须带一个 `pool_hit` 标签（或 `restore` / `cold` 三态），所有延迟指标按标签分层上报。没有这个标签，任何一次暖池调参都无法归因。
3. **控制变量。** 至少固定：宿主机负载水平（同租户数量分布）、NUMA 拓扑与绑核策略、SMT 开关、CPU 频率调度器（performance governor）、透明大页、内核版本、Guest 内核与 rootfs 摘要。基准环境里任何一项漂移，报告数字即作废。跨 NUMA 的访存差异和 SMT 邻居足以制造出一个"看起来是隔离层造成的"回归。
4. **开环负载与协调遗漏（coordinated omission）。** 用闭环压测（发一个等一个）时，被测系统变慢会让客户端自动放慢发送速度，尾部延迟被系统性藏起来。高密度沙箱必须用开环模型：按目标到达率 $\lambda$ 定时发压，客户端不因等待而歇手，延迟从"计划发出时刻"起算。

此外，尾部统计需要样本量：要稳定估计 P99，单格至少 $10^3$ 以上样本，P99.9 需要 $10^4$ 以上；样本不足时上报分位数比上报"最大值 + 样本数"更危险，因为它看起来很客观。最后，把基准跑在影子宿主机（与生产同配置、不承载真实租户）上，并把脚本连同内核/宿主机指纹一起入库——否则三个月后没人能复现那次"回归"。

## 16.2 高密度与低延迟优化术

### 16.2.1 暖池（Warm Pool）动态水位

暖池的本质是库存管理：实例是库存，到达是需求，补齐时间（refill）是提前期。关键洞见是——**水位只需要覆盖"补齐窗口内的到达量"**，而不是"并发总量"。因为只要池里还有一个实例，请求就不必等冷启动；池子的职责是把冷启动概率压到目标未命中率以下，不是消除冷启动。

设 EWMA 平滑后的到达率为 $\lambda$，补齐一个实例耗时 $R$，则补齐期需求期望为 $\lambda R$；到达近似泊松，故加平方根安全垫，安全系数 $z$ 由目标未命中率决定（未命中率 0.1% 对应 $z \approx 3.1$）：

$$n^{*} = \left\lceil \lambda R + z\sqrt{\lambda R} \right\rceil$$

再看它的两个副作用。（1）$R$ 由镜像就位与运行时启动决定，把 $R$ 从 5 s 压到 1 s，水位需求直接降 5 倍——这解释了为什么"补齐速度"比"池子大小"更值得投资。（2）水位主项与 $\lambda$ 线性、安全边际与 $\sqrt{\lambda}$ 成正比，所以流量翻倍时水位需求不足 2 倍（主项翻倍、边际只增 $\sqrt{2}$ 倍）：高峰期的相对成本是下降的，这正是平台化多租户的经济学基础。

```python
#!/usr/bin/env python3
"""暖池水位：EWMA 到达率预测 + 平方根安全垫 + 迟滞控制（示意模型，非生产实现）。"""
import math


class WarmPool:
    def __init__(self, refill_s: float, z: float = 3.0, floor: int = 2,
                 cap: int = 400, alpha: float = 0.3, hysteresis: float = 0.25):
        self.refill_s = refill_s   # 补齐一个实例的耗时（秒）
        self.z = z                 # 安全垫系数：目标未命中率的标准正态分位
        self.alpha = alpha         # EWMA 平滑系数
        self.hyst = hysteresis     # 迟滞带宽，防止水位抖动导致建/杀震荡
        self.floor, self.cap = floor, cap
        self.rate = 0.0

    def observe(self, arrivals: int, dt: float = 1.0) -> None:
        inst = arrivals / dt
        self.rate = self.alpha * inst + (1 - self.alpha) * self.rate

    def target(self) -> int:
        # 需求 = 补齐期期望需求 + 平方根安全垫（到达近似泊松）
        m = max(self.rate, 1e-9) * self.refill_s
        need = m + self.z * math.sqrt(m)
        return int(min(self.cap, max(self.floor, math.ceil(need))))

    def decide(self, current: int) -> int:
        """当前水位偏离目标超过迟滞带宽时才调整，返回调整后的目标。"""
        t = self.target()
        if current > t * (1 + self.hyst) or current < t * (1 - self.hyst):
            return t
        return current


if __name__ == "__main__":
    p = WarmPool(refill_s=1.2, z=3.0)
    print("到达率(个/秒)  EWMA估计  目标水位")
    for lam in (1, 5, 20, 50, 200):
        for _ in range(60):        # 让 EWMA 收敛到该到达率
            p.observe(lam)
        print(f"{lam:>10}  {p.rate:>8.1f}  {p.target():>7}")
```

在 Linux 上运行的实际输出：

```text
到达率(个/秒)  EWMA估计  目标水位
         1       1.0        5
         5       5.0       14
        20      20.0       39
        50      50.0       84
       200     200.0      287
```

EWMA 对突刺友好但对**周期性**负载迟钝（早高峰到来后 30 秒你才看到流量上升）。生产上通常叠加一个按小时/星期的分位数预测（每个模板一张表），EWMA 只做残差修正；预测错了的兜底是"允许一部分请求走冷路径，但冷路径本身有独立的加速通道"（见 16.2.2）。

**空闲驱逐（LRU + TTL）**。暖池里的实例被取走后就变成租户资产，不再归池管；这里说的驱逐针对两类对象：池中长期无人认领的实例，以及租户侧空闲的会话型沙箱。空闲判定**不能只看墙上时钟**，否则跑长编译的会话（CPU 忙但无请求）会被误杀，挂着 shell 的僵尸会话反而留下。可用的信号：

- `cgroup` 的 CPU 使用增量：读实例 `cgroup` 目录下 `cpu.stat` 里 `usage_usec` 的差分（见 16.4 Lab），比采样平均值可靠；
- 文件/IO 增量：`io.stat` 与关键工作目录的 mtime 摘要；
- 连接活动：出站字节数、活跃 socket 数（vsock/HTTP 会话是否仍在）；
- 压力失速信息（Pressure Stall Information, PSI）：cgroup 的 `memory.pressure` 描述的是**该沙箱内任务**因内存回收/缺页而停滞的程度，`some` 上升说明它自身正在内存压力下抖动——这是把它排到**优先驱逐/限流**队列的理由（与 16.4 把 `memory.pressure` 当驱逐触发器一致）；但要判断它是否在"压迫邻居"，看的是宿主级或兄弟 cgroup 的 PSI 与宿主负载，而不是它自己这块 `memory.pressure`。

策略写成 `LRU(最久无活动先驱逐) + TTL(硬上限，防信号失效导致的泄漏) + 迟滞(不要驱逐刚被唤醒的)`，并把 16.1.1 定义的"误驱逐率"作为该策略唯一的验收指标。最后一条经常被忽略：**补齐要限速**。一次性补 300 个实例会在同一秒内向镜像仓库和 API 服务发起 300 次请求，把自己的控制面打死——agent-sandbox 项目的性能调优文档专门为此提供了暖池补齐整形（refill shaping）与 API 优先级与公平性（API Priority and Fairness, APF）隔离配置，这是同类平台都会撞上的墙。

### 16.2.2 快照模板：黄金快照 + 差分

冷启动路径可以被"快照 + 恢复"整体替换：先跑一次到"运行时就绪"（分段 ④ 结束），把内存镜像与设备状态冻结成**黄金快照**，之后每次交付从快照恢复。恢复的关键路径是一次地址空间建立加按需缺页，故热恢复延迟的量级由"页就位"而非"内核初始化"决定（快照/恢复机制与客户机内存模型主责第 9 章，此处只谈编排）。

多租户下的正确结构是**分层模板**：

- **基础层（golden base）**：内核 + rootfs + 已导入依赖的运行时。宿主机上以 `memfd`/页缓存形式存在一份，所有实例的未写页共享它；写操作通过 CoW 分裂出去。
- **差分层（diff snapshot）**：只保存相对基础层的脏页。Firecracker 的差分快照依赖 KVM 的脏页跟踪位图（dirty log），恢复时可只取回"这一层"的页。
- **租户数据层**：工作区磁盘，用第 14 章的 CoW 文件系统单独承载。

这样"新开一个同租户会话"的成本 = 映射共享基础层 + 应用小差分，与规格大小近乎解耦。两个陷阱必须写进设计文档：（1）**快照复用会把随机性、会话票据、时间状态一起复制**，同一黄金快照恢复出的 N 个实例若共享同一份初始化熵或同一 token，就是一次跨租户事故（快照安全陷阱主责第 9 章）；（2）**差分层不能跨租户模板链**，否则一个租户的写路径可能落到另一个租户的映射里。

### 16.2.3 内存超卖：气球、热插拔与"要回来的内存"

超卖的前提是宿主机能收回已经分给 Guest 的物理页。三条路线：

| 机制 | 粒度与方向 | 依赖 | 主要失效模式 |
| --- | --- | --- | --- |
| `virtio-balloon` 气球驱动 | 页粒度，双向（充气/放气） | Guest 内 `virtio_balloon` 驱动配合 | Guest 不配合/驱动被禁用则完全无效；回收滞后，突发写导致 Guest 内 OOM 抖动 |
| `virtio-balloon` 空闲页上报（free page reporting） | Guest 主动上报空闲区段，宿主机 `madvise(MADV_DONTNEED)`（共享 memfd 后端用 `MADV_REMOVE`）丢弃 | 内核 `CONFIG_PAGE_REPORTING`；Linux Guest 只上报 ≥ 2 MiB 的空闲块，大页只能整页释放 | 需要 Guest 持续把内存还给分配器；碎片化时上报不到 2 MiB 块 |
| `virtio-mem` 内存热插拔 | 块粒度（Firecracker 默认 `block_size_mib=2`，`slot_size_mib=128`），双向 | Guest `CONFIG_VIRTIO_MEM`；x86_64 需内核 ≥ 5.16、aarch64 ≥ 5.18 | 拔出（unplug）要求 Guest 能把块内页面搬空，内存碎片直接决定成功率 |
| KSM 同页合并 | 内容相同的匿名页合并为一页写保护页 | `madvise(MADV_MERGEABLE)` 登记 + ksmd 扫描 | 跨租户即侧信道（见 16.2.4）；扫描吃 CPU |

几条选型判断：

- **优先空闲页上报，而不是传统气球**。气球要 Guest"让出"内存，Guest 的分配器未必愿意；空闲页上报只是把 Guest 已归还的页在宿主机侧 `madvise` 掉，不改变 Guest 的分配决策，抖动小得多。Firecracker 自 v1.14.0 起提供 `free_page_reporting`（该版本同时以 `virtio-mem` 提供内存热插拔，PR #5491/#5534；官方标注 free page reporting 为开发者预览，上生产要自己压测）。
- **`virtio-mem` 的价值在于"把上限留给客户机，把基线留在宿主机"**：开机只给基线内存，突发时插、闲下来时拔，天然适配"90 秒寿命但峰值内存尖"的负载。它的保护模型也更严：Firecracker 把可热插区域切成 slot，未插区域可完全拒绝 Guest 访问（依赖 `VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE`），避免恶意客户机去摸未授权内存。Kata Containers 里对应的开关是 `enable_virtio_mem`（默认关闭，模板注释明确要求配合 `vm.overcommit_memory=1`）。
- **不要指望 `virtio-balloon` 替你保证不 OOM**。气球回收是异步且滞后的；OOM 的最后一道防线必须是宿主机侧的 `cgroup` 硬限（`memory.max`）+ 宿主机 OOM 计数告警（16.1.1 的硬约束 SLI），外加 admission：内存水位低于安全线就拒绝新实例，而不是收下再说。
- **大页与超卖是互相拆台的**。2 MiB 大页能把页表元数据降一个量级、减少缺页开销，但会让"回收 4 KiB"变成"必须回收 2 MiB"，直接压低可达超卖率。高隔离、强复用的模板负载（黄金快照）通常更配大页；强超卖的混合负载通常更配 4 KiB + 空闲页上报。

### 16.2.4 KSM 在多租户下的侧信道禁忌

KSM 自 Linux 2.6.32 进入主线，工作方式是：应用用 `madvise(2)` 打上 `MADV_MERGEABLE`，ksmd 周期性扫描登记区域（`/sys/kernel/mm/ksm/{run,pages_to_scan,sleep_millisecs}`），把内容相同的匿名页替换为一个写保护共享页，写时复制分叉。内核文档明确 `run` 默认为 0（必须显式开启），并给出 `pages_shared`/`pages_sharing`/`pages_unshared`/`full_scans` 与 `/proc/<pid>/ksm_stat` 用于核算收益。

它的收益来自"内容可寻址的共享"，而**"是否相同"本身就是可测量的**：

- **写计时探测**。对候选页发起写：若它已经与别人的页合并，会触发 CoW，明显更慢；若没合并则是一次普通写。于是"我的猜测字节序列是否出现在他人内存里"变成一次计时器读数。
- **内存抽取（memory scraping）与推断（memory inference）**。Suzaki 等人（EuroSec'11，*Memory Deduplication as a Threat to the Guest OS*）演示了跨虚拟机攻击：攻击者先填充候选内容，等 ksmd 合并，再解除映射并观察可用物理页变化，从而读出他人内存；也演示了把他人页内容"吸"到自己地址空间的推断攻击。
- **共驻检测**。Ristenpart 等人（ACM CCS 2009）用去重（内存/磁盘）作为共驻预言机，判定目标是否与自己在同一物理机；Zhang 等人（ACM CCS 2012）进一步在共驻成立后实施跨虚拟机侧信道，提取到对方的 TLS 私钥。
- **利用原语化**。Bosman 等人（IEEE S&P 2016，*Dedup Est Machina*）把去重抽象成可组合的读写原语，与 Rowhammer 组合，在全防护开启的 Windows 10 上完整拿下 Microsoft Edge 进程——去重由此从"信息泄漏"升级为"可控写入"。
- **一个至今没修的 CVE**。CVE-2024-0564（2024-01-30 披露）说明这不是纯学术问题：攻击者把 `max_page_sharing` 份候选页映射进自己的地址空间，等 ksmd 合并，再解除映射并计时——是否与受害者的页合并、是否因此额外产生普通物理页，会让解除映射的耗时出现可复现的差异，受害者页的内容就这样被逐次推断出来。它**没有上游代码修复**：Red Hat 评为低危并在 Bugzilla 里 WONTFIX，Debian 安全跟踪表直到 sid 仍标着 unfixed，备注写的是"设计固有局限，不用 KSM 即可规避"（详见 16.5 复盘）。

平台侧结论是一句硬规则：

> **跨租户的 KSM 等于给每个租户一个"他人内存内容包含判定"预言机——禁止。只允许在同一租户、同一模板派生的实例之间合并，或直接关闭。**

落地检查两件事：（1）宿主机 `/sys/kernel/mm/ksm/run` 是否为 1、`ksmtuned` 类服务是否自启；（2）VMM 的内存后端是否悄悄开了合并——QEMU/KVM 的 `memory-backend-*,merge=on` 就是替客户机调用 `MADV_MERGEABLE`。二者任一为真，你的多租户隔离声明就不成立。

不共享内容也能省内存，而且更安全：

| 手段 | 共享的是什么 | 是否需要"内容相同" | 跨租户安全性 |
| --- | --- | --- | --- |
| 页缓存共享（同一镜像文件页） | 只读文件页 | 否（按文件页共享，本就是内核默认） | 安全，首选 |
| virtio-fs 直接访问（DAX） | 后端文件页直接映射进 Guest | 否 | 安全，见第 14 章 |
| 黄金快照 + CoW | 快照基础层 | 否 | 安全（模板链不得跨租户） |
| KSM | 任意匿名页内容 | 是 | **跨租户禁忌** |

### 16.2.5 缩容至零（Scale-to-Zero）：把 90 秒寿命变成 90 秒活跃 + 零占用

平均存活 90 秒意味着绝大多数实例正在等待下一个请求，而等待期它是纯成本。缩容至零就是把"等待期"从计算资源变成存储对象：

```mermaid
stateDiagram-v2
    state "Running 运行中" as R
    state "Idle 空闲确认" as I
    state "Snapshotting<br/>冻结中" as S
    state "Dormant 休眠中<br/>只剩快照与<br/>路由记录" as D
    R --> I: 空闲判定，CPU 与 IO 增量加会话活动
    I --> S: 暂停 vCPU，写脏页差分
    S --> D: 销毁 VMM，保留快照位置与租户路由记录
```

（接上图）休眠态收到命中请求后恢复运行，或在 TTL 与计费策略到期时彻底回收。

```mermaid
stateDiagram-v2
    state "Dormant 休眠中<br/>只剩快照与<br/>路由记录" as D
    state "Restoring<br/>恢复中" as P
    state "Running 运行中" as R
    state "Reaped 彻底回收" as X
    D --> P: 请求路由命中，查回快照所在宿主机或对象存储
    P --> R: envd 就绪，会话重建
    D --> X: TTL 到期或计费策略决定
```

这条链上有四个工程要点：

1. **路由必须比实例活得久**。请求进来时实例不存在，接入层需要一个 `sandbox_id → 快照位置` 的目录，以及"唤醒中"的缓冲语义（请求排队几秒，而不是 502）。
2. **恢复后的世界是跳跃的**。挂钟时间前跳、TCP 会话全部作废、文件描述符仍在但内核定时器已跑过、凭证可能已过期。任何依赖"墙钟连续"的逻辑（签名窗口、租约续期、心跳判活）都要重做，凭证必须走占位符令牌重新签发（见第 15 章）。
3. **快照的存储与生命周期是真成本**。休眠实例在对象存储里既是收益也是合规负担：谁的数据、留多久、删得掉吗。
4. **唤醒风暴**。一次定时任务把 5,000 个休眠实例同时叫回来，比 5,000 次冷启动更危险（同一份基础层页会同时被读进来），必须限速并优先唤醒最近活跃者。

这不是理论设计，而是当前托管平台的公开行为形态（以下均为各平台文档公开描述，具体数字以官方文档为准）：E2B 提供沙箱 pause/resume 与快照，并支持"访问已休眠沙箱时自动唤醒"（`lifecycle` 配置里含 `auto-resume` 与 TTL 语义）；Modal 以内存快照（Memory Snapshots）跳过初始化工作来压缩冷启动，其 Persistent Sandbox 提供毫秒级的暂停/恢复；AWS Lambda SnapStart 则是同一思路在函数计算上的形态——对初始化完成后的执行环境做 Firecracker MicroVM 快照，后续调用从快照恢复。三者的差异主要在"谁触发休眠"和"恢复的粒度是函数还是沙箱"，机制骨架与上图一致。

至于**状态热迁移**（同一 VM 不停机换宿主机）：KVM 侧具备预拷贝/后拷贝（Post-copy Migration）所需的脏页位图接口，但整条链路（设备状态、网络重绑定、内存收敛）远比按需恢复复杂；对 90 秒平均寿命的 Agent 沙箱而言投入产出为负——生命周期本身就是一次天然的重定位点，用它，别打补丁。

## 16.3 云原生与 Kubernetes 沙箱编排

### 16.3.1 RuntimeClass：让调度器"知道"你要哪种隔离

`RuntimeClass`（`node.k8s.io/v1`）本身只是一个映射：Pod 通过 `spec.runtimeClassName` 指定一个类，类里的 `handler` 字段告诉 kubelet 使用哪个已注册的容器运行时，`scheduling` 字段则把节点选择约束绑进调度器。

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc              # 必须与节点 containerd 配置里的 runtime 名一致
scheduling:
  nodeSelector:
    kubernetes.io/arch: amd64
    sandbox/runtime: gvisor
  tolerations:
  - key: sandbox/runtime
    operator: Equal
    value: gvisor
    effect: NoSchedule
```

机制上要注意三点。第一，`handler` 的名字必须能在节点上解析：containerd 的 CRI 配置里存在对应的 `runtimes.<handler>` 段（gVisor 是 `runtime_type = "io.containerd.runsc.v1"`，Kata 是 `io.containerd.kata.v2` 之类），否则 Pod 直接以 `FailedCreatePodSandBox` / "runtime not found" 失败。第二，**kubelet 不知道节点上有没有 KVM、有没有 `runsc`**：这是 K8s 在沙箱场景下最容易被误用的一点——调度器看到的只是普通节点。异构隔离池必须自己用节点标签 + `RuntimeClass.scheduling`（或显式 `nodeSelector` + taint）表达："有 `/dev/kvm`"、"装了 `runsc`"、"支持嵌套虚拟化或这是裸金属实例"。第三，`runtimeClassName` 在 Pod 创建后不可变，运行时不可能热切换；一个已绑定到 `runc` 的沙箱不会因为你想加强隔离而变成 gVisor。

三类节点池的混部组织：

| 池 | 节点标签 / taint | RuntimeClass → handler | 适合什么 | 密度与延迟特征 |
| --- | --- | --- | --- | --- |
| 通用容器池 | `sandbox/runtime=runc` | `runc`（默认运行时） | 自家可信构建、内部工具 | 启动最快、开销最低，隔离最弱（见第 6 章） |
| 用户态内核池 | `sandbox/runtime=gvisor` | `gvisor` → `runsc` | 多租户代码片段、数据探索 | 高密度；syscall 密集型负载衰减明显（见第 7 章） |
| MicroVM 池 | `sandbox/runtime=kata` + `/dev/kvm` | `kata-qemu` 等 | 不可信代码、完整 Linux 工具链 | 需 KVM/裸金属；快照恢复决定 P99（见第 9 章） |

"混部"的真实含义是**一台集群、三套成本、三种安全声明**，并且必须让选择成为调用方无法绕过的事：用准入策略（ValidatingAdmissionPolicy / OPA）强制"来自不可信命名空间的 Pod 必须声明非 `runc` 的 runtimeClass"，否则总有人为了少等 300 ms 把不可信代码扔进通用池。选型判断本身属于第 17 章的决策树，本节只负责让它可编排。

### 16.3.2 节点池隔离与 taint

```bash
# 给 MicroVM 池打标签并驱逐非沙箱负载
kubectl label node kvmmeta-01 sandbox/runtime=kata
kubectl taint node kvmmeta-01 sandbox/runtime=kata:NoSchedule
# 只有带对应 toleration 的 Pod（通常由 RuntimeClass.scheduling 注入）才能进
kubectl get nodes -l sandbox/runtime=kata
```

池级别还要隔离三件事：内核与重启周期（MicroVM 池的宿主机内核是逃逸面的一部分，版本要统一、可灰度）、控制面可见性（把不同池放在不同节点组，便于 PDB/驱逐策略差异化）、以及**邻居假设**（MicroVM 池可以假设邻居是虚拟机，通用池不能）。

### 16.3.3 agent-sandbox：把沙箱生命周期做成 CRD

`kubernetes-sigs/agent-sandbox`（SIG Apps 下的项目）针对的正是本章这种负载：单个、有状态、单例（singleton）的沙箱 Pod，既不像 Deployment 那样无状态复制，也不需要 StatefulSet 的编号语义。它自我定位为**沙箱编排器**：底层隔离交给 `RuntimeClass` 指定的安全运行时，自己只管生命周期。CRD 家族：

| CRD | 组 / 版本 | 职责 |
| --- | --- | --- |
| `Sandbox` | `agents.x-k8s.io/v1beta1` | 单个有状态沙箱：稳定身份、可选持久卷、生命周期（运行/挂起/到期） |
| `SandboxTemplate` | `extensions.agents.x-k8s.io/v1beta1` | 可复用蓝图（Pod 模板、卷模板、网络策略、注入策略） |
| `SandboxWarmPool` | `extensions.agents.x-k8s.io/v1beta1` | 暖池：`replicas`（可被 HPA 接管）、补齐与就绪宽限 |
| `SandboxClaim` | `extensions.agents.x-k8s.io/v1beta1` | 申领：从暖池绑定一个现成沙箱，带 TTL 与回收策略 |

生命周期与本章语言一一对应：`SandboxWarmPool.spec.replicas` 是暖池水位（对应 16.2.1 的 $n^{*}$，可由 HPA 驱动）；`SandboxClaim` 的"绑定"就是 16.2.1 的"从池里取一个已经活着的实例"，官方文档的口径是命中暖池亚秒级交付、未命中 10–30 秒；TTL 由 `shutdownTime`（绝对到期时刻）与 `shutdownPolicy`（`Delete`/`Retain`）表达，Claim 侧还有 `ttlSecondsAfterFinished`；回收是"到期先拆 Pod 与 Service，再按策略处理对象本身"；缩容至零的骨架则由 `operatingMode: Suspended` 提供（终止 Pod 但保留 `Sandbox` 对象与卷，恢复时用当前 `podTemplate` 新建 Pod 并重新挂载卷）。

两个字段体现了暖池的真实约束，值得抄进设计笔记：

- `SandboxWarmPool.spec.readinessGracePeriodSeconds`（默认 300 秒）：暖池成员超时未就绪就判为卡死并替换。慢启动运行时（完整 MicroVM + 大镜像）必须放宽，否则池会陷入"建了杀、杀了建"。
- `SandboxClaim.spec.env` 与 `SandboxClaim.spec.volumeClaimTemplates`：**一旦设置就强制冷启动**，因为暖池 Pod 是在模板下先建好的，事后注入环境变量或加卷都只能重建 Pod。`SandboxTemplate.spec.envVarsInjectionPolicy`（默认 `Disallowed`）就是用来把这条约束表达成策略而不是事后惊讶。这类"为了命中暖池必须放弃的灵活性"，正是暖池设计的隐性成本。

网络默认值也值得一提：`SandboxTemplate.spec.networkPolicy` 在 `Managed`（默认）且未提供规则时，控制器施加一套严格默认策略——入站只允许沙箱路由器（Sandbox Router），出站只允许公网并阻断 RFC1918 内部地址与实例元数据服务（Instance Metadata Service, IMDS）。这是一份把第 15 章"出站即边界"落到 CRD 默认值的现成样本。

一个完整的 `SandboxTemplate` 示例（结构参考该仓库 README 与 `clients/python/agentic-sandbox-client/python-sandbox-template.yaml`）：

```yaml
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata:
  name: python-runtime-template
  namespace: agent-sandbox-demo
spec:
  podTemplate:
    spec:
      runtimeClassName: gvisor          # 换成 kata-qemu 即切到 MicroVM 池
      automountServiceAccountToken: false   # 经模板创建时控制器默认置 false
      nodeSelector:
        sandbox/runtime: gvisor
      tolerations:
      - key: sandbox/runtime
        operator: Equal
        value: gvisor
        effect: NoSchedule
      containers:
      - name: python-runtime
        image: registry.example.com/agent/python-runtime:2026-11
        ports:
        - containerPort: 8888
        readinessProbe:                 # 分段 ④「运行时就绪」的探针即于此落地
          httpGet: { path: "/", port: 8888 }
          periodSeconds: 1
        resources:
          requests: { cpu: "250m", memory: "512Mi", ephemeral-storage: "512Mi" }
          limits:   { cpu: "1",     memory: "1Gi" }
      restartPolicy: OnFailure
  volumeClaimTemplates:
  - metadata: { name: workspace }
    spec:
      accessModes: [ReadWriteOnce]
      resources: { requests: { storage: 1Gi } }
  envVarsInjectionPolicy: Allowed       # 注入即冷启动（见上文约束）
  networkPolicyManagement: Managed      # 默认：入站仅 Router，出站仅公网且阻断元数据服务
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxWarmPool
metadata:
  name: python-warmpool
  namespace: agent-sandbox-demo
spec:
  replicas: 2                            # 生产上由 HPA 按 16.2.1 的水位驱动
  sandboxTemplateRef:
    name: python-runtime-template
  readinessGracePeriodSeconds: 120
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata:
  name: session-42
  namespace: agent-sandbox-demo
spec:
  warmPoolRef:
    name: python-warmpool
  lifecycle:
    shutdownTime: "2026-12-28T12:30:00Z" # TTL：到期即回收 Pod 与 Service
    shutdownPolicy: Delete
```

与相邻项目的关系各一句：KubeVirt 用 CRD 把**完整虚拟机**（`VirtualMachine`/`VirtualMachineInstance`）纳入 K8s 编排，面向长生命周期 VM 与 VM 镜像生态，比"单容器沙箱"重得多；Project Capsule（CNCF 的多租户 operator）管的是租户在 API 层的边界（命名空间归属、配额、策略下发），与本章讨论的执行边界正交，二者是互补而非替代。

最后一句泼冷水的实话：把 200 个/秒的**沙箱实例创建**直接压到 API 服务器上是错的，etcd 写入与 watch 风暴会让控制面自己成为 P99 瓶颈。可行的分工是——K8s 管"宿主机池 + 暖池 + 模板"这类低频对象，逐请求的绑定/回收走自建数据面（或把暖池做得足够大，使逐请求路径基本不产生新的 API 对象）。agent-sandbox 为此提供了控制器吞吐基准、批量与持续两种压测档位、多池分片以及 APF 隔离清单（见仓库 `docs/performance-tuning.md` 与 `docs/apf-insulation.md`），这个文档结构本身就说明了瓶颈在哪里。

## 16.4 动手实验（Lab）

### Lab A：`systemd-run` 造一个 cgroup 沙箱，并观察 PSI 与 CPU 限流

**环境**：Ubuntu 24.04 / Linux 6.8+，cgroup v2 统一层级（`stat -fc %T /sys/fs/cgroup` 输出 `cgroup2fs`），systemd ≥ 250，需要 root；`stress-ng` 用 `apt install stress-ng` 安装。

`systemd-run --unit` 创建的是一个**瞬态服务**（异步、可观测）；若想要前台随命令退出的作用域，用 `--scope`。

```bash
#!/usr/bin/env bash
# cgroup_psi_demo.sh —— 资源限额 + PSI/限流观测
set -euo pipefail
UNIT=sbx-load.service
sudo systemctl reset-failed "${UNIT}" 2>/dev/null || true

# 1) 施加限额：内存 256 MiB、CPU 50%（0.5 核）、任务数 64、IO 权重下调
sudo systemd-run --unit="${UNIT}" \
  -p MemoryMax=256M -p MemorySwapMax=0 \
  -p CPUQuota=50% -p TasksMax=64 -p IOWeight=10 \
  stress-ng --cpu 4 --timeout 20s

# 2) 找到它真实的 cgroup 路径（不要硬编码前缀）
CG=$(systemctl show "${UNIT}" --property=ControlGroup --value)
echo "cgroup: /sys/fs/cgroup${CG}"

# 3) 观测：CPU 限流计数、内存事件、cgroup 级 PSI
cat "/sys/fs/cgroup${CG}/cpu.stat"
cat "/sys/fs/cgroup${CG}/memory.events"
cat "/sys/fs/cgroup${CG}/cpu.pressure"
cat "/sys/fs/cgroup${CG}/memory.pressure"

# 4) 内存炸弹：512 MiB 打进 256 MiB 限额，验证被硬限杀死
set +e
sudo systemd-run --scope -p MemoryMax=128M -p MemorySwapMax=0 \
  stress-ng --vm 1 --vm-bytes 512M --vm-keep --timeout 10s
echo "oom demo exit=$?"
set -e
sudo dmesg | tail -n 5 || true   # 应能看到 oom-kill 记录
```

`cpu.stat` 与 `memory.events` 的关键字段：`nr_periods` / `nr_throttled` / `throttled_usec`（CPU 配额被掐的次数与累计时长）、`max` / `oom` / `oom_kill`（触达 `memory.max` 与真被杀的次数）。预期输出形态如下——**数值为示意，随宿主机核数与负载变化；格式与字段名是内核 cgroup v2 的真实接口**：

```text
cgroup: /sys/fs/cgroup/system.slice/sbx-load.service
usage_usec 9834127
user_usec 9610322
system_usec 223805
nr_periods 200
nr_throttled 194
throttled_usec 14208934
low 0
high 0
max 0
oom 0
oom_kill 0
some avg10=63.21 avg60=41.02 avg300=14.88 total=8213004
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
some avg10=0.00 avg60=0.00 avg300=0.00 total=0
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
```

读法与 16.2.1 的空闲判定直接相关：`CPUQuota=50%` 加 `--cpu 4` 造成 `nr_throttled` 几乎每周期都为真（`throttled_usec` 在涨），这就是"CPU 被压"的确证，而不是"load average 很高"这种含糊信号；内存限额未破时 `memory.pressure` 的 `full` 为 0，一旦工作集逼近 `memory.max`，`memory.pressure` 的 `some`/`full` 会先于 OOM 上升——这正是把它做成驱逐触发器的原因（PSI 机制主责第 3 章）。顺带确认这台宿主机有没有偷偷开 KSM：

```bash
cat /sys/kernel/mm/ksm/run            # 0 = 未运行（多租户宿主机的正确答案）
cat /sys/kernel/mm/ksm/pages_shared /sys/kernel/mm/ksm/pages_sharing
```

### Lab B：kind 集群上的 gVisor `RuntimeClass`

**环境**：Linux 宿主机（gVisor 需要 Linux；kind 跑在 Docker 里，因此 macOS 上需一台 Linux 机器）。先在**宿主机**安装 `runsc` 与 `containerd-shim-runsc-v1`（官方安装脚本），再创建集群：

```yaml
# kind-config.yaml —— 把宿主机上的 runsc 二进制挂进节点，并注册 CRI runtime
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]
    runtime_type = "io.containerd.runsc.v1"
nodes:
- role: control-plane
  extraMounts:
  - hostPath: /usr/local/bin/runsc
    containerPath: /usr/local/bin/runsc
  - hostPath: /usr/local/bin/containerd-shim-runsc-v1
    containerPath: /usr/local/bin/containerd-shim-runsc-v1
```

```bash
set -euo pipefail
kind create cluster --name sbx-demo --config kind-config.yaml
kubectl apply -f - <<'EOF'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
EOF

# 验证：Pod 落在 runsc 上
kubectl run sbx --image=alpine:3 --overrides='{"spec":{"runtimeClassName":"gvisor"}}' \
  --command -- sleep 3600
kubectl wait --for=condition=Ready pod/sbx --timeout=60s
kubectl get pod sbx -o jsonpath='{.spec.runtimeClassName}'; echo
kubectl exec sbx -- dmesg | head -3      # 出现 gVisor 的启动横幅，而不是宿主机内核版本
kubectl exec sbx -- sh -c 'ls /dev | wc -l'   # 设备节点数量显著少于普通容器
```

预期：`runtimeClassName` 回显 `gvisor`；`dmesg` 首部是 gVisor Sentry 的横幅信息；`/dev` 条目数量远少于 runc 容器（gVisor 只暴露受控设备集，见第 7 章）。若精简镜像里没有 `dmesg`，可在宿主机上执行 `pgrep -af runsc`，能看到该 Pod 对应的 Sentry 进程。把 `runtimeClassName` 换成一个未注册的 handler，则会看到 `FailedCreatePodSandBox` 里 "runtime not found" 之类的报错——这正是 16.3.1 强调"调度器不知道节点运行时能力"时提到的第一类失效模式。若要在同一集群验证 Kata 池，需要 `/dev/kvm`：裸金属宿主机，或确认云实例支持嵌套虚拟化，然后按 Kata 文档把 `kata-qemu` handler 与 taint 一并加上。

## 16.5 事故复盘：KSM 侧信道的十五年与 CVE-2024-0564

**背景**。KSM 是虚拟化时代最"温柔"的省内存手段：不改应用、不动 Guest，扫一扫就多出 20% 内存。也正因如此，它长期以"运维默认开启的后台优化"存在，而不是作为一个安全决策被对待。

**时间线**。

- 2009 年，Ristenpart 等在 ACM CCS 发表共驻预言机工作：用去重机制（含内存去重）判定"目标是否与我同机"；2012 年 Zhang 等在同一会议展示了共驻成立后的跨虚拟机侧信道——提取对方 TLS 私钥。
- 2011 年，Suzaki 等（EuroSec'11）针对 Linux KSM 给出具体攻击：内存抽取（填充候选页 → 等 ksmd 合并 → 解除映射 → 观察物理页归还）与内存推断，证明**同一宿主机上的客户机可以读出彼此内存**。
- 2016 年，Bosman 等（IEEE S&P'16 *Dedup Est Machina*）把去重效应抽象成可组合的读写原语，并与 Rowhammer 组合，在全防护的 Windows 10 上端到端拿下 Edge——去重从"泄漏"升级为"可控写"。
- 2024-01-30，CVE-2024-0564 公开。Red Hat 与 NVD 的描述指向同一条利用路径：攻击者映射 `max_page_sharing` 份候选页、等 ksmd 合并，再凭解除映射的耗时差异判断自己的页有没有与受害者页合并（合并与否决定了要拆掉多少条共享关系、是否额外产生普通物理页），据此逐次推断受害者的页内容。它是这个侧信道家族里第一个拿到 CVE 编号的成员，而不是内核里新引入的 bug——上游没有为它合入任何代码改动（见下文「修复」）。

**根因**。两层。机制层：内容可寻址共享把"两段内存是否相同"变成了一个**可计时、可观测的信号**，这个信号无法在提供合并收益的同时被关闭——共享即预言机。工程层：`max_page_sharing` 是为限制反向映射遍历长度而设的性能旋钮（避免交换/迁移/NUMA 平衡时的长尾延迟），它按"某页已被共享多少次"决定还让不让继续合并，于是"到达上限之后行为改变"本身成了攻击者标定合并是否发生的刻度——性能旋钮就这样变成了一支可计时的探针。一个只按性能评审的内核参数，就是一次隔离边界的移动。

**修复**。这一条没有「打个补丁」的选项：上游从未合入任何代码改动。2024 年 1 月社区讨论过把「已经完全共享的页」也计入 `max_page_sharing`，但那只会挪动计时差异出现的位置，消不掉信号本身。发行版的处置也印证了这一点——Red Hat 把它评为低危并在 Bugzilla（#2258514）里 WONTFIX，Debian 跟踪表至 sid 仍标 unfixed，备注是 "Inherent design limitation, can be avoided by not using KSM"。**也就是说本 CVE 至今未修，也无法在 KSM 内部修好**：共享度上限限制的是合并扇入，攻击者要的判别信号来自合并与回收的时序，只要跨信任域合并还在，信号就在。可靠的缓解只有两条——`/sys/kernel/mm/ksm/run` 置 0（并让 VMM 内存后端不开 `merge=on`），或把合并域收缩到同一租户、同一模板派生的实例之间；调 `max_page_sharing` 之类参数只能降低可利用性，关不掉信道。漏洞台账里要如实标注「已缓解，未修复」。

**启示**（可直接进 checklist）：

1. 任何"按内容寻址"的共享（内存/磁盘/压缩去重、边缘缓存判定）都必须显式声明其**共享域**；跨信任域共享要的是不可链接性，而不是"概率上很难遇到"。
2. 平台侧要能**证明配置**，而不是记忆配置：宿主机上 `/sys/kernel/mm/ksm/run == 0`、无 `ksmtuned` 自启、VMM 内存后端未开 `merge=on`，三项都要进遥测与合规检查（详见第 18 章的宿主机侧 eBPF 遥测）。
3. 性能旋钮要有"隔离影响"这一栏。`max_page_sharing`、SMT 开关、大页、CPU 配额周期，都可能在关掉某个长尾的同时打开另一条信道（SMT/绑核的取舍详见第 20 章）。
4. 省内存的收益要按"每 GiB 单价 × 复用率"折算成钱，再和跨租户风险比较。多数情况下，页缓存共享 + 黄金快照 CoW（16.2.4 表）已经能拿到 KSM 大部分收益，且完全不引入内容信道——这才是正确答案。

## 架构权衡与选型建议

| 目标 | 首选手段 | 次选 | 不要做 |
| --- | --- | --- | --- |
| 冷启动 P99 < 800 ms | 暖池（水位按 $\lambda R$ 设） | 黄金快照恢复 | 靠换更快的 VMM/内核去"加速冷启动"，却不去掉分段 ④ |
| 冷启动 P99 < 2 s，规格差异大 | 黄金快照 + 差分 + 懒恢复 | 暖池按模板分片 | 一个全局暖池服务所有模板（命中率被稀释） |
| 单宿主机密度（成本） | 空闲页上报 + `virtio-mem` | 气球（仅做兜底） | 依赖气球保证不 OOM；跨租户 KSM |
| 平均寿命 ≪ 会话跨度 | 缩容至零 + 唤醒路由 | 会话内保活（简单） | 只靠 TTL 硬杀，不做唤醒（体验断崖） |
| 强隔离 + 高密度 | 用户态内核池 + 只读基础层共享 | MicroVM + 快照 | 用 KSM/去重换密度 |
| 可编排性 | K8s + `RuntimeClass` + agent-sandbox CRD | 自建调度器 | 每请求直写 API 对象（控制面先于宿主机饱和） |

几条明确结论：

- **该上暖池**：只要 $\lambda R$ 不为零，暖池就是唯一能把 P99 拉进亚秒的手段；但水位必须按公式与预测算，不能拍一个常数，且必须配限速补齐与误驱逐率监控。
- **该做缩容至零**：当平均活跃时间只占会话跨度的 10–20% 时，它是收益最大的一项；但先把"唤醒后的世界是跳跃的"这条写进 SDK 契约，否则第一周就会收到凭证过期与心跳误判的故障单。
- **不该用 KSM 换密度**：跨租户合并是明确禁忌；同租户内的收益也通常能被"只读基础层页缓存共享 + 快照 CoW"覆盖，且后者对回收行为可控得多。
- **不该把沙箱编排全压进 Kubernetes**：K8s 适合管模板、暖池与节点池；逐请求的高频路径要么走池、要么走自建数据面。异构隔离用 `RuntimeClass` + 标签/taint 表达，并用准入策略封死"不可信负载落到 `runc`"。
- **没有指标就别优化**：冷热不分层、百分位取平均、闭环压测三者任一成立，你的"优化收益"就不可信。

## 本章小结

- 高密度平台的核心矛盾是"延迟靠提前做、密度靠事后收、两者抢同一份内存"，所有手段都是在这条线上重分配风险。
- 指标先行：冷启动必须按 准入调度 / 镜像与页就位 / 内核或快照恢复 / 运行时就绪 / 外部性注入 五段拆解并各自归责；元数据开销（VMM <5 MiB 是公开口径，页表与 `cgroup` 记账另算）与实测密度成对上报；衰减率按维度与家族测量，不自测的数字没有效力。
- 方法论四条：百分位不可合并取平均、warm/cold 分层打标、控制变量（NUMA/SMT/governor/内核版本）、开环负载防协调遗漏。
- 暖池水位是库存问题：$n^{*}=\lceil \lambda R + z\sqrt{\lambda R}\rceil$，压 $R$ 比加 $n$ 划算；驱逐用 CPU/IO 增量 + PSI + 会话活动，验收指标是误驱逐率。
- 内存超卖优先"空闲页上报/`virtio-mem`"，气球只做兜底；大页与超卖互相拆台；OOM 的兜底是宿主机 `cgroup` 硬限 + admission，不是气球。
- KSM 在多租户下是禁忌：十五年研究谱系（CCS'09 → EuroSec'11 → S&P'16）与 CVE-2024-0564 说明"共享即预言机"，且性能旋钮能悄悄移动隔离边界；替代方案是页缓存共享与快照 CoW。
- 缩容至零的骨架是 空闲判定 → 快照 → 销毁 → 路由唤醒，公开平台（E2B、Modal、Lambda SnapStart）都是这一形态；跨宿主机热迁移对短寿命沙箱 ROI 为负。
- Kubernetes 侧：`RuntimeClass` 只解决"用哪个运行时"，节点能力必须自己用标签与 taint 表达；agent-sandbox 的 `Sandbox`/`SandboxTemplate`/`SandboxWarmPool`/`SandboxClaim` 把水位、绑定、TTL、挂起做成了声明式 API，而"注入 env/卷即冷启动"这类字段恰好标出了暖池的约束边界。

**下一章预告**：机制与手段都齐了，但真实项目要回答的是一个问题的合取——这段代码能不能编到 Wasm、要不要完整 Linux 工具链、宿主机有没有 KVM、要不要 GPU。第 17 章把本章的指标口径当作输入，给出五类 AI Agent 负载的拆解、选型决策树、五大家族矩阵，以及主流托管平台的架构解剖。

## 延伸阅读

- Agache et al., *Firecracker: Lightweight Virtualization for Serverless Applications*, NSDI 2020 —— 密度与启动指标的原始口径（<5 MiB、<125 ms、150 microVM/s/宿主机）及其测量条件。
- `firecracker-microvm/firecracker` 仓库的 `SPECIFICATION.md`、`docs/ballooning.md`、`docs/memory-hotplug.md`、`docs/snapshotting/` —— 气球与空闲页上报的真实语义、`virtio-mem` 的 block/slot 粒度与客户机内核要求、快照/恢复的限制清单。
- Linux 内核文档 `admin-guide/mm/ksm.html` —— `madvise(MADV_MERGEABLE)` 模型、`run`/`pages_to_scan`/`max_page_sharing` 与收益核算公式（`general_profit`），顺带理解 ksmd 为什么吃 CPU。
- Ristenpart, Tromer, Shacham, Savage, *Hey, You, Get Off of My Cloud: Exploring Information Leakage in Third-party Compute Clouds*, ACM CCS 2009 —— 去重作为共驻预言机的开山之作，多租户隔离评审的必读书。
- Zhang, Juels, Reiter, Ristenpart, *Cross-VM Side Channels and Their Use to Extract Private Keys*, ACM CCS 2012 —— 共驻成立后跨虚拟机提取 TLS 私钥，把共驻预言机升级为实际攻击。
- Suzaki, Iijima, Yagi, Artho, *Memory Deduplication as a Threat to the Guest OS*, EuroSec 2011 —— KSM 内存抽取与推断攻击的最小可复现描述。
- Bosman, Razavi, Bos, Giuffrida, *Dedup Est Machina*, IEEE S&P 2016 —— 把去重效应原语化并与 Rowhammer 组合成完整利用链；理解"泄漏"如何升级成"可控写"。
- Gil Tene, *How NOT to Measure Latency*（公开演讲）—— 协调遗漏与"百分位不可平均"的最佳单一来源，16.1.5 的方法论几乎全部可追溯到它。
- `kubernetes-sigs/agent-sandbox` 仓库 `docs/api.md`、`docs/performance-tuning.md`、`docs/apf-insulation.md` 与 `examples/quickstart/` —— CRD 字段语义、控制器吞吐与暖池补齐整形、API 优先级隔离的现成工程样本。
- gVisor 文档 `user_guide/install`、`user_guide/platforms` 与 agent-sandbox 的 `examples/quickstart/gvisor.md` —— 把 `runsc` 注册进 containerd 与 `RuntimeClass` 的最短路径（平台差异见第 7 章）。

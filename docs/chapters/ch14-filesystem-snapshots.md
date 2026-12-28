# 第 14 章 文件系统、存储快照与状态持久化

> **本章学习目标**：
> 1. 能在目录级、块级、文件级三种写时复制（Copy-on-Write, CoW）粒度之间，为沙箱根文件系统与磁盘镜像做出可辩护的选型。
> 2. 能解释 `virtio-fs`、9P 与 FUSE 跨 VM 共享的性能来源与安全陷阱，并复现一次符号链接（symlink）越权解析。
> 3. 能用 eStargz/Nydus 把「镜像全量解压」从冷启动关键路径上摘下来，说清 OCI Snapshotter 插件的挂载点。
> 4. 能为 Agent 探索式执行搭建「时间旅行」式检查点树，并用 Project Quota 与 `io.max` 阻断磁盘与 I/O 上的 noisy neighbor。

## 14.0 开篇：一次「回滚到三分钟前」与一个 2GB 的真问题

凌晨两点，一个负责「跑通这段 Python 数据处理脚本」的 Agent 在它的沙箱里连续执行了四十多次工具调用。它 `pip install` 了三个包、改写了仓库里两个文件、又不小心 `rm -rf` 掉了缓存目录，最后卡在一个 `ImportError` 上。人类审查者看着轨迹说了一句话：「回到它第一次改 `parser.py` 之前。」

这句话在计算上意味着什么？沙箱要能在任意历史时刻之间来回跳转，代价还不能随历史长度线性增长。这就是本章第一个矛盾：**探索式执行需要可分叉的时间线，而存储介质的天性是只往前走一格的**。一条轨迹有 N 个检查点，朴素做法是 N 份完整拷贝——磁盘与时间都不可承受。真正可用的方案必须让「快照」和「克隆」退化成元数据操作，让被多个分叉共享的数据只存一份。

第二个矛盾来得更隐蔽，却更常压垮生产。很多人以为 MicroVM 冷启动慢在虚拟化——Firecracker 官方报告的启动时间不到 125 ms、每实例内存开销不到 5 MiB，这个数字太漂亮了，以至于团队把优化精力全砸在 VM 拉起链路上。然后他们发现端到端冷启动仍是好几秒：真正的瓶颈是那 2GB 根镜像在本地根本还没落盘，或者落盘了还得把每一层 `tar` 解开合并进 OverlayFS。**解压 2GB 镜像的时间，比 VM 启动、内核初始化、Agent 进程 exec 加起来还长一个数量级。**

于是本章要同时回答两个问题：**存储层如何支撑「时间旅行」而不爆炸，以及如何在镜像一个字节都没下载完的时候就让它「已经就绪」**。两者背后其实是同一件事——把「数据必须完整物理存在才能被访问」这个假设拆掉。前者用 CoW 拆掉「每个快照都要一份完整拷贝」，后者用按需加载拆掉「访问前必须全量落盘」。

## 14.1 写时复制与虚拟文件系统选型

### 14.1.1 CoW 的三种粒度

「写时复制」描述的是同一件事：不在创建副本时拷贝数据，而在第一次写入共享数据时才把它复制一份、让写入方指向新副本。区别只在于**被共享和被复制的最小单位**，这决定了快照开销、碎片行为和运维成本。

**块级 CoW（dm-thin）**。设备映射精简配置（Device Mapper Thin Provisioning, dm-thin）工作在块设备层：一个 thin pool 由一个数据设备加一个元数据设备组成，薄卷（thin volume）是对池中某个逻辑设备的映射，把区间重定向到数据设备上的块。快照（snapshot）就是**再建一个指向同一批数据块的薄卷**，此后任何对原卷或快照卷某块的写入，都先把旧块复制到一个新的空闲块再改。这与早期 dm-snapshot 的差别在于：dm-snapshot 要为每个快照单独预留 COW 存储、空间用尽该快照即失效，而 dm-thin 的所有快照共用 pool 的空闲块，写前先分配（pre-write）再落新数据。元数据以事务组（transaction group）为单位批量落盘，`dmsetup message ... create_thin/create_snap` 只在元数据里增删一条设备记录，所以建卷与打快照都近乎瞬时，与池内已用数据量无关。它的优点是粒度与文件系统无关，Guest 里跑 ext4、XFS、裸 LVM 都不影响宿主机快照；缺点是所有写都多一次复制，且元数据设备一旦满，整个 pool 进入只读甚至 error 模式（`dmsetup status` 出现 `Must resize metadata dev`），这是运维上必须盯死的红线。元数据开销与 pool 内薄卷、快照的数量和写入散乱程度相关，工程上没有固定公式，应按池规模给元数据设备留足余量并持续监控 `data_blocks_used` 与 `metadata_blocks_used` 两个水位，逼近上限就及早把底层设备（loop/LV）扩容，再用更大的元数据设备重载 pool 表。

**目录级 CoW（OverlayFS）**。联合文件系统（Overlay Filesystem, OverlayFS）把多个只读 lower 层叠在一个可写 upper 层之上。它不是通用的 CoW 文件系统，而是**在层之间做按需 copy-up**：第一次写一个 lower 层的文件时，把它整份复制到 upper 再改。删除用一个字符设备 0:0 的白出文件（Whiteout file）标记；目录的删除或「遮盖下层同名目录」靠给目录打 `trusted.overlay.opaque = "y"` 扩展属性（xattr），使下层同名内容整体不可见。第 6 章已把 OverlayFS 的层与白出文件作为容器隔离边界讲透，这里只补充与本章主题相关的两个性能事实：

- **跨层目录 rename 的隐藏代价**：`rename(2)` 一个只存在于 lower 层（尚未 copy-up）的目录，默认直接返回 `EXDEV`——OverlayFS 不肯悄悄改写下层目录的位置语义。此时 `mv` 退化成用户态的「递归复制 + 删源」，整棵子树被重新写一遍进 upper：一次 `mv node_modules/ node_modules.bak/` 就能把 upper 撑爆。要分清代价的出处——撑爆 upper 的是 `mv` 的用户态回退，不是内核的 copy-up。内核文档里的 `redirect_dir=on` 才是正解：rename 得以成功，内核只 copy-up 目录本身，并在 upper 打一个 `trusted.overlay.redirect` xattr 记下原路径，**目录下的内容一个字节都不复制**；代价是旧路径不再可见、依赖 xattr 支持，且老内核与部分备份/镜像工具不认这个 xattr，启用前要评估兼容与安全取舍。
- **单写者模型**：多个 upper 并发写同一 lower 文件各自 copy-up 会互相覆盖；OverlayFS 要求单个 upper/lower 组合只能被一个实例可写挂载，这是容器运行时每个容器独立 upper 的根因。

**文件级 CoW（ZFS / Btrfs）**。这两者是真正的 CoW 文件系统：任何写操作都不原地覆盖，而是写新块、更新事务化元数据里的指针、旧块在最后一个引用释放前保持有效。快照因此天然近乎零成本——它只是把当前元数据的引用钉住。Btrfs 的 `btrfs subvolume snapshot` 与 ZFS 的 `zfs snapshot` 都是 O(元数据) 秒级操作；克隆（clone / ZFS `zfs clone`）则创建一个可独立写入的快照副本，同样 O(元数据)。代价是：CoW 文件的物理块散落，随机读与数据库类负载性能劣化；ZFS 的 ARC 缓存与 Btrfs 的碎片整理（`balance`）各有一套运维心智；配额方面 ZFS 用 `refquota`/`quota` 干净利落，Btrfs 的 qgroup 配额则出了名的偏慢。

三者对比：

| 维度 | OverlayFS | dm-thin | ZFS / Btrfs |
| --- | --- | --- | --- |
| CoW 粒度 | 文件/目录（层间 copy-up） | 数据块 | 文件/块（事务内） |
| 快照创建成本 | 需自建（打 tar 或新 upper） | O(元数据) | O(元数据) |
| 克隆/分叉成本 | 新建 upper 层，共享 lower | 新薄卷指向同块 | `clone`/`snap` O(元数据) |
| 与文件系统无关 | 是（只管目录） | 是（Guest 内任意 fs） | 否（要求本 fs） |
| 随机写 / 数据库负载 | 好（upper 原地写） | 每次写多一次拷贝 | 差（CoW 放大） |
| 主要失效模式 | 未开 `redirect_dir` 时跨层 mv 退化为递归复制、撑爆 upper | 元数据设备满→pool 只读 | qgroup 慢 / 碎片整理卡顿 |
| 典型沙箱用途 | 容器 rootfs 分层 | VM 磁盘快照/克隆 | 备份、检查点存储池 |

结论：容器 rootfs 用 OverlayFS（快、与镜像层模型同构）；MicroVM 磁盘快照与分叉用 dm-thin 或 qcow2 backing chain（粒度与 fs 无关）；作为「检查点归档池」长期保留历史时 ZFS/Btrfs 的低快照开销最舒服。三者常叠加使用——OverlayFS 负责镜像分层，dm-thin 负责 VM 磁盘的时间旅行。

### 14.1.2 跨 VM 边界共享：virtio-fs、9P 与 FUSE

MicroVM 沙箱要在客户机（Guest）里读写宿主机（Host）准备的目录（代码仓库、上传文件、Agent 输出）。共享文件系统方案主要有三：

**9P（Plan 9 Filesystem Protocol）**是最老的通用方案，QEMU 用 `virtio-9p` 暴露。它设计目标是跨网络跨架构，协议报文冗长，一个 `readdir` 要多次往返，元数据密集操作（`stat` 风暴、`git status`）性能极差。现代虚拟化共享里它基本沦为「能用就行」的兜底。

**virtio-fs** 是为「本地 VM 共享目录」专门设计的：它把 FUSE 报文直接跑在 VirtIO 虚拟队列（virtqueue）上，跳过 TCP 与内核 FUSE 挂载点的多余拷贝，大幅削减每次请求的固定开销。更关键的是它有一个可选的 **直接访问（Direct Access, DAX）窗口**：一段宿主机 Host 与客户机共享的内存窗口（在 Guest 内暴露为 DAX 字符设备，形如 `/dev/dax0.0`，注意不是块设备 `/dev/vda`），Guest 内核可把文件页直接映射到进程地址空间、由 Guest 页表指向宿主机物理页，读密集文件（如只读 rootfs 里的动态库）几乎零 I/O 开销。FUSE 窗口负责所有元数据与写请求走 virtqueue，DAX 窗口负责热数据零拷贝映射——两个窗口配合是 virtio-fs 性能的核心。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch14-filesystem-snapshots-00-cb0889a87083.light.svg" alt="架构示意图" width="294" height="523" />
  <img class="dark-only zoomable" src="/diagrams/ch14-filesystem-snapshots-00-cb0889a87083.dark.svg" alt="架构示意图" width="294" height="523" />
</figure>


（接上图）Guest 侧的请求经 virtqueue 交给 Host 侧 VMM 后，走普通文件系统路径与 DAX 共享内存路径。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch14-filesystem-snapshots-01-5667c2c9240b.light.svg" alt="架构示意图" width="489" height="666" />
  <img class="dark-only zoomable" src="/diagrams/ch14-filesystem-snapshots-01-5667c2c9240b.dark.svg" alt="架构示意图" width="489" height="666" />
</figure>


**FUSE-in-FUSE 陷阱**。virtiofsd 本身常以 FUSE 服务端形式挂在宿主机上，而宿主机下层可能又是另一个 FUSE（比如把镜像挂成 FUSE）。FUSE 默认禁止一个 FUSE 挂载点作为另一个 FUSE 挂载的底层，会报「too many levels of symbolic links」或 `ELOOP`。工程上要么下层用非 FUSE 文件系统，要么显式开 `-o allow_other` 并把嵌套层对齐到不同挂载命名空间——但后者打开了新的权限面，见下。

**符号链接攻击：一个必须亲手复现的问题。** 当宿主机把一个 Guest 可写目录 bind mount 进沙箱、又在宿主机侧以 root 读这个目录下的文件时，Guest 里创建一个指向宿主机敏感路径的符号链接，宿主机进程一旦不假思索地 `open()` 这个「用户提供的路径」，路径解析就会在**宿主机的挂载视图**里把符号链接展开，读到 `/etc/shadow`。这是典型的困惑的代理人（Confused Deputy）：宿主机进程有权限，Guest 进程没权限，宿主机替 Guest 打开了它不该打开的东西。

```bash
# 目标内核/OS：Ubuntu 24.04 / Linux 6.8；需要两个终端或 root
# 场景：宿主机把 /srv/agent-work 绑定进沙箱，并以 root 读取其中的 config.json
set -euo pipefail

# —— 终端 A（宿主机）：准备共享目录并以 root「善意地」读取用户配置 ——
sudo mkdir -p /srv/agent-work
sudo chown "$USER" /srv/agent-work          # 沙箱用户对宿主机目录可写（模拟 bind mount 同一 inode）

# —— 终端 B（模拟沙箱内不可信代码，实际写入的是同一个 inode）——
cd /srv/agent-work
ln -sf /etc/shadow config.json               # 用符号链接顶替预期里的普通文件

# —— 回到终端 A（宿主机特权进程）——
# 危险写法：信任路径本身，未校验是否为符号链接就 open
sudo cat /srv/agent-work/config.json         # 读取的是宿主机 /etc/shadow，越权发生
# 安全写法：拒绝符号链接（O_NOFOLLOW），或解析后校验 realpath 落在共享目录内
python3 - <<'PY'
import os
fd = os.open("/srv/agent-work/config.json", os.O_RDONLY | os.O_NOFOLLOW)
# 命中 ELOOP：os.open 抛 OSError [Errno 40] Too many levels of symbolic links
PY
```

复现要点：`cat` 那一行**确实**打印了 `/etc/shadow` 内容（前提宿主机 `/etc/shadow` 允许 root 读），这证明路径解析发生在宿主机的挂载命名空间而非 Guest 视图。修复手段有三层：宿主机读取用户路径时一律 `O_NOFOLLOW` 打开、或用 `openat2(2)` 配 `RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS` 把解析锁死在目录树内；共享目录单独放一个文件系统并加 `nosuid`/`noexec`；根因层面——**永远不要在宿主机用特权进程直接 `open()` Guest 可控路径**。

**路径遍历与 TOCTOU**：即使不玩符号链接，`../../etc/passwd` 这类字符串遍历也在提醒你不能靠拼字符串拼出安全路径，要靠 `openat` 系列在文件描述符（fd）层面锚定目录。更隐蔽的是检查时刻与使用时刻竞争（Time-of-Check to Time-of-Use, TOCTOU）：宿主机先 `stat` 确认「是普通文件」，紧接着 `open`——攻击者在两步之间把文件替换成符号链接。正确姿势是先用 `O_NOFOLLOW`/`openat2` 拿到 fd，再对 fd 做 `fstat`，把「打开」作为信任边界，而不是「打开前的 stat」。

**FUSE `allow_other` 与 UID 映射**。默认只有挂载 FUSE 的用户能访问挂载点。沙箱要跨用户暴露文件就必须加 `-o allow_other`，于是宿主机上其他 UID 也能访问。要先厘清各选项的真实语义：`allow_other` 只是**扩大可访问主体**（允许非挂载者访问），它并不改写文件的属主；`user_id`/`group_id` 是 FUSE 挂载选项里的**挂载者（mount owner）**数字 UID/GID，供内核做权限判断用，**不是**把 Guest 传来的 uid/gid 翻译成宿主机某个身份的映射开关。Guest uid/gid 真正落到宿主机显示成谁，取决于**用户命名空间 / idmapped mount**，或由具体 FUSE 守护进程自己的映射配置决定（例如 virtiofsd 的 uid/map 参数）；通用 FUSE 根本没有 `-o uid=1000` 这种挂载选项——那是 sshfs 等具体文件系统各自定义的私有选项，不能照搬到 virtiofsd 之类。要控制属主映射，正确手段是 idmapped mount 或命名空间映射，再配合 `default_permissions` 让内核按属主做权限校验；指望 `allow_other` 顺带解决映射，只会把"每用户隔离"塌缩成"共享一个身份"。Rootless Podman 之所以默认不加 `allow_other`，正是因为多用户宿主机上这条捷径不安全。共享目录的安全默认值应是：`allow_other` 关闭、或配合独立用户命名空间把映射收进沙箱自己的 UID 段。

## 14.2 镜像极速分发与按需加载

### 14.2.1 全量解压为什么是冷启动真瓶颈

`docker pull` 一条镜像的时间线大致是：**fetch（网络下载各层 blob）→ 解层（每层是 `tar` 或 `tar.gz`，解成目录树）→ 合并（作为 OverlayFS 的 lower 层挂上）**。传统流程强制「全部三层都完成」才让容器可用。对一个 2GB、压缩后 800MB 的 ML 镜像，网络 fetch 几秒到几十秒，解层还要 CPU 单线程把所有文件从 gzip 流里吐出并逐个 `write` 到磁盘，往往比 fetch 还慢。可容器真正需要的可能只是 `/usr/bin/python` 和几个 `.so`——我们为了 5% 的文件下载并解压了 100% 的数据。

这就是**按需加载（Lazy Pulling）**的动机：让镜像「在 registry 里」却「在本地已就绪」，容器立刻可 `exec`，被真正 `read()` 到的那些字节才按需拉取。衡量它有一个反直觉的指标：冷启动里真正致命的往往不是总字节数，而是**从 `exec` 到第一条有意义输出之间被同步阻塞的那几个文件的读取延迟**——一个 Python 镜像启动只要 `/usr/bin/python`、`ld.so.cache` 和几个 `.so` 到位就能跑起来，剩下的几万个 site-packages 文件可以等到真的 `import` 时再说。所以按需加载的收益大小，强相关于「工作集」与「镜像全量」的比例：解释器/编译器类镜像工作集小、收益大；一上来就 `import torch` 加载几 GB 权重的镜像工作集接近全量、按需加载反而不如顺序预取。

### 14.2.2 OCI Snapshotter 插件模型：挂载点在哪

containerd 把「怎么准备容器的根文件系统」抽象成一个接口叫 snapshotter，实现者提供 `Prepare`/`View`/`Mounts` 等方法，返回一组要挂到容器 rootfs 的 mount。**这个抽象正是按需加载能插进来的缝隙**：一个按需 snapshotter 的 `Mounts` 不返回 OverlayFS，而返回一个 FUSE 挂载点或 virtio-fs/EROFS 后端，指向「数据还在远端、按需拉取」的视图。你不需要改 containerd 一行代码，只在 `config.toml` 注册一个代理插件（proxy plugin）。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch14-filesystem-snapshots-02-1736b3be7ab9.light.svg" alt="架构示意图" width="502" height="731" />
  <img class="dark-only zoomable" src="/diagrams/ch14-filesystem-snapshots-02-1736b3be7ab9.dark.svg" alt="架构示意图" width="502" height="731" />
</figure>


**eStargz** 改的是镜像格式本身：标准 `tar.gz` 只能顺序流式解，无法随机访问单个文件。eStargz 在 gzipped tar 里内嵌一份 TOC（Table Of Contents）索引，记录每个文件内容在压缩流中的偏移，配合一个解压Seekable gzip（如 `stargz-snapshotter` 的 lazystargz）就能**按文件随机读**，实现懒拉取；TOC 的「fs-verity / 预取信息」还让它能在启动时预测性预热常用文件。它兼容 OCI 分发，可在 push 后由 stargz-snapshotter 自带的 `ctr-remote` 从既有镜像离线转换：`ctr-remote image optimize <源镜像> <目标镜像>` 按访问模式分析并生成 TOC、配合优先级拉取 priority pulling 把高频文件的元数据排到镜像前部，`ctr-remote image convert <源镜像> <目标镜像>` 则做不优化的直接格式转换。

**Nydus** 走得更远：不保留 tar 结构，而是把文件切成内容寻址（content-addressed）的 chunk，组织成一个只读的、为顺序读优化的自定义格式（RAFS）。好处是相同 chunk 跨镜像去重、按 chunk 精确拉取。Nydus 的数据面有两条后端：一条是 FUSE（`nydusd` 直接做 FUSE 服务端），一条是把镜像做成 **EROFS（Enhanced Read-Only File System）经 fscache 的 on-demand 读**——把 Nydus blob 呈现为一个只读块设备，缺的块由守护进程按需填充，完全在内核 EROFS + cachefiles 里闭环，省掉 FUSE 上下文切换。EROFS 的 fscache 按需读模式自 Linux 5.19 起进入主线。对追求极致冷启动与安全边界的 MicroVM，EROFS-over-virtio-fs 是当下最激进的一条路：Guest 挂 virtio-fs 后端，缺页时触发宿主机侧 Nydus 拉 chunk。

### 14.2.3 切换到 stargz-snapshotter：配置片段

```toml
# /etc/containerd/config.toml —— 在保留默认 overlay snapshotter 的同时注册 stargz 代理插件
version = 2

[proxy_plugins]
  [proxy_plugins.stargz]
    type = "snapshot"
    address = "/run/containerd-stargz-grpc/containerd-stargz-grpc.sock"

# 若要设为默认快照器（谨慎：影响所有工作负载）——CRI 的 snapshotter 字段在 .containerd 子表下：
# [plugins."io.containerd.grpc.v1.cri".containerd]
#   snapshotter = "stargz"
```

```bash
# 前置：stargz-snapshotter 守护进程已运行并监听上述 socket（非 root 需 rootless 变体）
# 验证「先跑起来、数据后拉」：用 stargz 镜像 + stargz snapshotter 启动，观察首次读文件才产生网络流量
ctr run --snapshotter stargz --rm \
  ghcr.io/stargz-containers/golang:1.20-org-esgz \
  lazy-demo sh -c 'ls /usr/local/go/bin >/dev/null; echo ready'
# 预期：命令几乎瞬时返回 "ready"；在此之前本地磁盘上并无完整镜像层，
# 宿主机 netstat/流量曲线显示 go 二进制是容器 exec 之后才被按需拉取的。
```

运维上的现实取舍：按需加载把「下载延迟」换成了「首次访问延迟 + 对 registry 的强依赖」。registry 抖动时正在运行的容器会卡在读上，所以生产要么配 `prefetch` + 本地缓存（Nydus 的 cache 目录 / stargz 的 local mode），要么对高优先级镜像仍做后台预热。它优化的是冷启动 P50/P99 的首字节时间，不是稳态吞吐。

## 14.3 沙箱状态分支、回滚与磁盘配额

### 14.3.1 给探索式执行一棵「检查点树」

把一次 Agent 会话的沙箱文件系统看成 git 提交树：每个检查点（checkpoint）是一个不可变节点，从任一节点继续执行会长出子节点，`回滚到三分钟前` = 回到某个祖先节点，`我想同时试两个方案` = 从同一节点分叉（fork）。三种实现对应三种 CoW：

- **tar + overlay 链**（文件级，纯用户态）：每到一个检查点，把当前 upper 层打成一个 tar 归档、封存为新的只读 lower，然后开一个空的新 upper 继续写。回滚 = 重新组装到某个 lower 深度的挂载。优点是无需内核特性、跨主机可搬运、tar 本身可哈希（呼应第 18 章执行收据）。缺点是打 tar 的成本随 upper 增量增长，跨层 rename 会 copy-up 污染增量。
- **块级快照链**（dm-thin / qcow2）：检查点 = 对 VM 磁盘薄卷打 `create_snap`；回滚 = 挂回某个快照卷；fork = 从快照再克隆两个薄卷并行跑。成本 O(元数据)，秒级，是 MicroVM 检查点的主力。
- **ZFS clone**：检查点 = `zfs snapshot pool/vol@cp42`，fork = `zfs clone pool/vol@cp42 pool/branch-a`。同样 O(元数据)，且克隆与源之间自动共享数据块。

**fork 语义的关键性质是「写时共享」**：从同一检查点分叉出 100 个并行候选方案，物理磁盘上并没有 100 份数据——只有被各自写入的那部分才分裂。这就是为什么 `克隆成本 = O(元数据)` 而非 `O(数据量)`：Agent 可以廉价地「广撒网试多种改法」再挑最好的合并，这正是探索式编程（agentic tree search）对存储层的核心诉求。但写时共享不是免费的午餐：分叉越多、各自写入越散乱，共享块的引用计数管理越碎，dm-thin 的元数据压力和 ZFS 的碎片率都随分叉数上升。因此一棵检查点树需要**保留策略**：合并或淘汰的分支要真正销毁（dm-thin `delete`、`zfs destroy`、OverlayFS 删 tar），否则死节点仍钉住数据块，池子只增不减。树越深、被引用的历史越多，「回滚」越便宜而「回收」越贵，这是任何 CoW 系统的固有张力。


<figure class="diagram-card">
  <img class="light-only zoomable" src="/diagrams/ch14-filesystem-snapshots-03-1370899b2e43.light.svg" alt="架构示意图" width="435" height="714" />
  <img class="dark-only zoomable" src="/diagrams/ch14-filesystem-snapshots-03-1370899b2e43.dark.svg" alt="架构示意图" width="435" height="714" />
</figure>


### 14.3.2 配额与 I/O 干扰：让邻居互不打扰

高密度沙箱里，一个失控 Agent `while true; do dd ...; done` 能同时**填满磁盘**和**吃光 I/O 带宽**。两类资源要分开治理。

**磁盘/inode 配额：XFS Project Quota。** 传统做法给每个沙箱一个用户配额，但沙箱进程往往都跑在同一 UID 下，用户配额区分不开。XFS 的 Project Quota 把配额挂在「项目 ID」上而非 UID，正好映射「每个沙箱一个项目」。`-p <id>` 把一个目录钉到项目 ID、`+P` 让其下**新建**的子项继承该项目 ID，此后该子树的用量计入该项目。

```bash
# 环境：Ubuntu 24.04，XFS 文件系统，root；验证 Project Quota 隔离两个沙箱
set -euo pipefail
# 1) 挂载 XFS 时启用项目配额（示例设备 /dev/nvme1n1）
sudo mkfs.xfs -f /dev/nvme1n1
sudo mount -o pquota /dev/nvme1n1 /srv/sandboxes
# 2) 两个沙箱各占一个目录，绑定不同 project id
sudo mkdir -p /srv/sandboxes/{a,b}
sudo chattr +P -p 101 /srv/sandboxes/a
sudo chattr +P -p 102 /srv/sandboxes/b
# 3) 各项目限额：软限 500M / 硬限 1G，inode 上限 200k
sudo xfs_quota -x -c 'limit -p bhard=1g bsoft=500m isoft=200k ihard=250k 101' /srv/sandboxes
sudo xfs_quota -x -c 'limit -p bhard=1g bsoft=500m isoft=200k ihard=250k 102' /srv/sandboxes
# 4) 在 a 里写到超过 1G，第二次写入应报 EDQUOT「Disk quota exceeded」
sudo fallocate -l 1500M /srv/sandboxes/a/blob   # 预期：fallocate failed: Disk quota exceeded
# 5) 查看各项目用量
sudo repquota -P /srv/sandboxes
```

`repquota -P` 输出会按 project id（101/102）分别列出已用块数、inode 数与软硬限，确认两个沙箱互不见顶。ext4 也支持 project quota（`mkfs.ext4 -O project,quota`，挂载 `prjquota`），机制同构，只是工具链略不同。

**稀疏文件与 backing chain。** VM 磁盘镜像往往是「声明 20G、实际用 2G」。`cp --sparse=always` 在复制 qcow2/raw 时把全零块还原成文件系统的空洞（hole），只占实际写入的字节——但要警惕：稀疏化只省磁盘，不省「被读到时按零填充」的开销，且部分工具（某些备份/传输程序）会把空洞展开成真实零，反而撑爆目标盘，传输前要确认链路全程支持稀疏。qcow2 的 backing chain（`qemu-img create -f qcow2 -b base.qcow2 -F qcow2 diff.qcow2`）让每个沙箱的写层只记录相对底座的差异，N 个沙箱共享一个只读 base，物理占用接近「base + Σ 各自增量」。这与 OverlayFS 的 lower/upper 思路在块层重现——「共享底座 + 各自写层」。代价是 backing chain 的读放大：客户机读一个未改动的块，要沿链一直回溯到 base 才命中，链越深首读越慢；`qemu-img rebase` 改错 base 会直接损坏镜像，生产上宁可保持「一层 diff + 只读 base」的浅链，用 `commit` 定期把增量压回底座。

**独立设备 `io.max` 限流防 noisy neighbor。** 配额只挡「总量」，挡不住「瞬时带宽被一个沙箱抢光」。cgroup v2 的 blk-throttle 用 `io.max` 给每个沙箱所在的 cgroup 设定对某个块设备的读写字节率与 IOPS 上限，格式是 `major:minor rbps=... wbps=... riops=... wiops=...`：

```bash
# 环境：cgroup v2，root；把沙箱 A 限制在 /dev/vdb（假设 253:16）上 ≤ 20 MiB/s 读写
set -euo pipefail
DEV="253:16"                                  # ls -l /dev/vdb 取 major:minor
CG=/sys/fs/cgroup/sandbox-a
sudo mkdir -p "$CG"
echo "$DEV rbps=20971520 wbps=20971520 riops=512 wiops=512" | sudo tee "$CG/io.max"
# 把沙箱 A 的进程放进去受限
echo $AGENT_PID | sudo tee "$CG/cgroup.procs"
# 观察实际吞吐与排队延迟
sudo cat "$CG/io.stat"
# 预期 io.stat: rbytes/wbytes 增速被压在 ~20MiB/s 附近，rios/wios 增长同步受限
```

这样任一沙箱都无法用 I/O 洪泛拖慢同宿主机的其他沙箱——与第 16 章的高密度调度配套：调度器决定谁在哪跑，配额与 `io.max` 决定它们彼此能否真正互不干扰。

## 14.4 动手实验：dm-thin 时间旅行与 OverlayFS 回滚

### Lab A：dm-thin 快照 + 克隆，验证两个快照彼此独立

环境：Ubuntu 24.04 / Linux 6.8+，需要 root 与 `device-mapper`、`e2fsprogs`。

```bash
#!/usr/bin/env bash
# dm-thin 完整实操：loop -> thin pool -> 薄卷 -> 快照 -> clone -> 验证独立性
set -euo pipefail
POOL_BYTES=$((1<<30))            # 数据 1 GiB
META_BYTES=$((256<<20))          # 元数据 256 MiB（起步值）
WORK=$(mktemp -d)
# 清理只针对本实验的对象：dmsetup remove_all 会连宿主上的 LVM/LUKS 一并拆掉，losetup -D 会 detach 全部 loop 设备
trap 'umount /mnt/v0 /mnt/v1 /mnt/v2 2>/dev/null || true
      dmsetup remove snap1 2>/dev/null || true; dmsetup remove vol0 2>/dev/null || true; dmsetup remove pool 2>/dev/null || true
      losetup -d "${D:-}" "${M:-}" 2>/dev/null || true
      rm -rf "$WORK"' EXIT
mkdir -p /mnt/v0 /mnt/v1 /mnt/v2

truncate -s "$POOL_BYTES" "$WORK/data.img"
truncate -s "$META_BYTES" "$WORK/meta.img"
D=$(losetup -f --show "$WORK/data.img")
M=$(losetup -f --show "$WORK/meta.img")

# 1) 建 thin pool：表 = "0 <size> thin-pool <meta_dev> <data_dev> <block> <low_water>"
# blockdev --getsz 返回的已经是 512 字节扇区数，直接用；再除一次 512 会建出 2 MiB 的小卷
TOTAL=$(blockdev --getsz "$D")
[ "$TOTAL" -eq $((POOL_BYTES / 512)) ] || { echo "扇区数与预期不符: $TOTAL"; exit 1; }
echo "0 $TOTAL thin-pool $M $D 128 1024" | dmsetup create pool
# 2) 建第一个薄卷（dev_id 0）：先 message 分配，再 create 线性映射
dmsetup message /dev/mapper/pool 0 "create_thin 0"
dmsetup create vol0 --table "0 $TOTAL thin /dev/mapper/pool 0"
mkfs.ext4 -q /dev/mapper/vol0
mount /dev/mapper/vol0 /mnt/v1
echo "ORIGINAL" > /mnt/v1/marker.txt
sync; umount /mnt/v1

# 3) 打快照：dev_id 1，origin 是 dev_id 0 —— 这一步只写元数据，瞬间完成
dmsetup message /dev/mapper/pool 0 "create_snap 1 0"
dmsetup create snap1 --table "0 $TOTAL thin /dev/mapper/pool 1"
mount /dev/mapper/snap1 /mnt/v2
grep -q ORIGINAL /mnt/v2/marker.txt && echo "[OK] 快照初始内容与卷一致"

# 4) 分叉验证：snap1 上改文件，vol0 不受影响（写时复制已分裂）
echo "MODIFIED_IN_SNAP" > /mnt/v2/marker.txt
sync
mount /dev/mapper/vol0 /mnt/v0          # 重新挂回原卷（dev_id 0）
echo "vol0 看到:  $(cat /mnt/v0/marker.txt)"
echo "snap1 看到: $(cat /mnt/v2/marker.txt)"
# 预期输出：
#   [OK] 快照初始内容与卷一致
#   vol0 看到:  ORIGINAL
#   snap1 看到: MODIFIED_IN_SNAP
# 两行不同 => 快照与原卷写时复制互不污染；克隆成本仅为元数据，无数据拷贝。
```

预期输出关键在最后两行不同，证明 pre-write 复制把两个卷的数据块分裂开了；而 `create_snap` 那步耗时几乎为零，证明分叉是 O(元数据)。

### Lab B：OverlayFS 版「时间旅行」最小实现

环境：Ubuntu 24.04，需要 root 或可用的 `user.map`（演示用 root 更直观）。

```bash
#!/usr/bin/env bash
# overlayfs 时间旅行：打 tar 检查点 -> 新 upper -> 回滚到历史 lower
set -euo pipefail
B=$(mktemp -d); trap 'umount "$B/mnt" 2>/dev/null||true; rm -rf "$B"' EXIT
mkdir -p "$B"/{base,work,upper,lower,cp,mnt}
echo "v1 baseline" > "$B/base/hello.txt"
do_mount() { umount "$B/mnt" 2>/dev/null||true; mount -t overlay overlay -o "lowerdir=$1,upperdir=$B/upper,workdir=$B/work" "$B/mnt"; }

# CP1：初始挂载，写一次改动
do_mount "$B/base"
echo "v2 edited" > "$B/mnt/hello.txt"
# 打检查点：把 upper 打成 tar 归档（= git 提交，不可变、可哈希）
tar -C "$B/upper" -czf "$B/cp/cp1.tar.gz" .
# 回滚：清 upper，重新挂到只读 base（= 回到 CP0 之前）
umount "$B/mnt"; rm -rf "$B/upper"; mkdir "$B/upper"
do_mount "$B/base"
echo "回滚后: $(cat "$B/mnt/hello.txt")"           # 预期: v1 baseline
# 前滚到 CP1：把 cp1.tar.gz 解到一个 lower 层，叠加在 base 之上
mkdir -p "$B/l1"; tar -C "$B/l1" -xzf "$B/cp/cp1.tar.gz"
umount "$B/mnt"; rm -rf "$B/upper"; mkdir "$B/upper"
do_mount "$B/l1:$B/base"                          # lowerdir 顺序：新层在前
echo "前滚到CP1: $(cat "$B/mnt/hello.txt")"        # 预期: v2 edited
# 预期输出：
#   回滚后: v1 baseline
#   前滚到CP1: v2 edited
```

两个 Lab 分别演示了**块级**与**文件级**两套时间旅行，前者秒级分叉、后者检查点可搬运可哈希，正是 14.3.1 讲的取舍。

## 14.5 事故复盘：`/proc` 也是文件系统——runc CVE-2019-5736 的权限混淆

第 6 章从「文件描述符泄漏」角度剖析了 CVE-2024-21626；本节换一个纯**文件系统视角**的经典案例，看 procfs 如何把「路径」变成攻击面。

**时间线**：2019 年 2 月 11 日，runc 披露 CVE-2019-5736，评级高危，几乎所有用 `runc` 跑容器的云和 CI 都在影响范围内，Docker、Kubernetes、containerd、CRI-O 无一幸免。

**根因（文件系统视角）**。`docker exec`/`runc exec` 进入一个已运行容器时，runc 派生的辅助进程先 `setns` 进入容器的各个命名空间，然后**重新执行宿主机上的 runc 自身**（`runc init`），由后者在容器里拉起目标命令。runc 用来回答「我的可执行文件在哪」的正是 `/proc/self/exe`——一个由内核维护、指向当前进程可执行文件的**符号链接**，而此刻它已经站在容器的挂载视图里。攻击者据此分三步：

1. **让 runc 执行到 `/proc/self/exe`**。把容器里即将被 `runc exec` 拉起的那个二进制（默认就是 `/bin/sh`）换成一个脚本，首行写 `#!/proc/self/exe`。内核处理 shebang 时按「当前进程」解析这条路径，于是被 exec 的仍是 runc 自己：人已经进了容器，权限还留在宿主机上。
2. **拿到指向宿主机 runc 的文件描述符**。容器内进程打开 `/proc/<runc_pid>/exe`。runc 那时早已设置 `PR_SET_DUMPABLE=0`（CVE-2016-9962 之后的既有防护），但默认配置下容器内进程与 runc 同为 uid 0，这条符号链接照样读得动，`open()` 回来的 fd 直接指向宿主机磁盘上的 runc 二进制。
3. **等 runc 退出之后再写**。运行中的可执行文件受 `ETXTBSY` 保护，直接以写模式打开再 `truncate` 通常只会失败；而第 2 步那个 fd 在 runc 退出后依然有效，攻击者随后经它写入（例如打开 `/proc/self/fd/<n>` 的写模式），把宿主机上的 runc 换成攻击者代码。下一次任何容器执行 `runc`，载荷就在**宿主机**上下文运行。

关键在于：`/proc/self/exe` 看起来只是个文件，但它跨过了命名空间边界把「容器内的一次 open」变成了「对宿主机二进制的 open」——又一次困惑的代理人（Confused Deputy），宿主机内核替容器解析了一个它本不该解析到的符号链接目标。这与 14.1.2 的符号链接攻击是**同一个病根的两个实例**：路径解析发生在特权方的挂载视图里，不可信方却控制了路径末端的符号链接。

**修复**。主线只有一条：**执行不再经由宿主机上那块可被覆盖的具名二进制**。runc 在进入容器命名空间之前先用 `memfd_create(2)` 把自身镜像拷进一个匿名内存文件，再用 `fcntl(fd, F_ADD_SEALS, ...)` 打上 `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` 封存，最后从这个 fd 重新执行。此后容器上下文里出现的任何 `/proc/<pid>/exe` 指向的都是那块「读得到、改不了」的内存，宿主机的真身不再参与执行。需要澄清一点：`PR_SET_DUMPABLE=0` 并不是本 CVE 的补丁——它在 CVE-2016-9962 之后就已在 runc init 里，而且挡不住以 root 运行的容器进程读这条符号链接。核心思想仍是**把信任从「路径」迁移到「已打开且已封存的文件描述符」**——这正是 14.1.2 给出的通用处方。

**启示**。procfs、sysfs 这些伪文件系统同样有「权限」与「跨边界引用」，不能因为它们是「内核给的元数据」就豁免威胁建模。任何特权进程在容器上下文附近触碰符号链接、或经由 `/proc/<pid>/` 间接引用宿主机对象，都要按符号链接逃逸来审计。

## 架构权衡与选型建议

| 场景 | 推荐组合 | 不要用 / 注意 |
| --- | --- | --- |
| 容器 rootfs 分层 | OverlayFS | 别在可写层做跨层大目录 rename；每容器独立 upper |
| MicroVM 磁盘快照/分叉 | dm-thin 或 qcow2 backing chain | 监控 thin pool 元数据设备，满了全 pool 只读 |
| 检查点长期归档池 | ZFS/Btrfs 快照+clone | 数据库类随机写负载别放 CoW fs 上 |
| 跨 VM 共享只读目录 | virtio-fs + DAX 窗口 | 9P 只作兜底；DAX 窗口注意内存共享面 |
| 宿主机读 Guest 可控路径 | `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` | 绝不在宿主机用特权 `open()` 未校验路径 |
| 冷启动优先的大镜像 | eStargz/Nydus 按需加载 | 别裸依赖 registry，配缓存/预热 |
| 多沙箱磁盘/inode 配额 | XFS Project Quota（+P） | 同 UID 多沙箱别指望用户配额 |
| 防 I/O 洪泛 | cgroup v2 `io.max` | 配额挡总量不挡带宽，两者要同开 |

一句话总纲：**文件系统的选型是「粒度 × 隔离边界 × 延迟位置」三者的联合决策**。CoW 粒度决定快照与克隆成本；共享边界（OverlayFS 在宿主机 fs 内、dm-thin 在块层、virtio-fs 跨 VM）决定安全面大小；按需加载决定延迟从「启动前」挪到了「首次访问」。

## 本章小结

- 开篇的「回滚到三分钟前」要求快照/克隆是 O(元数据)：dm-thin、ZFS/Btrfs 与 tar+overlay 链都能做到，区别在粒度与是否可搬运。
- 「2GB 解压才是冷启动真瓶颈」由 eStargz（gz tar 内嵌 TOC、随机访问）与 Nydus（内容寻址 chunk + fscache/EROFS）把数据拉取从启动关键路径移到首次访问，落点是 OCI Snapshotter 插件模型。
- 跨边界共享（virtio-fs/9P/FUSE）的性能来自 virtqueue 与 DAX 窗口，安全面来自符号链接解析、路径遍历与 TOCTOU，处方统一是**信任 fd 而非路径**。
- 高密度下磁盘与 I/O 要分治：Project Quota 挡总量、`io.max` 挡带宽。
- 主线呼应：符号链接攻击与 CVE-2019-5736 都是权限范式转移主线（把信任从 Ambient 路径迁移到显式能力/fd）的机制例证。
- **下一章预告**：文件系统把数据关在了沙箱内，但一条出站 TCP 连接就能把源码、环境变量和云内网 IMDS 全泄出去。第 15 章把「出站」当作沙箱真正的边界，构建默认拒绝的 egress 代理与「占位符令牌 + 可信替换」的无密钥（Secret-less）架构，堵住这条从存储层之外重新打开的缺口。

## 延伸阅读

- OverlayFS 内核文档 `Documentation/filesystems/overlayfs.rst` —— 白出文件、opaque 目录与 copy-up 规则的权威定义，含 rename 语义。
- `device-mapper thin provisioning` 文档与 `dmthin` man page —— thin pool 表格式、元数据设备 sizing 与 pre-write 复制语义。
- eStargz 论文/仓库（containerd/stargz-snapshotter）—— TOC 布局、Seekable gzip、懒拉取与预取的工程实现。
- Nydus（goharbor/nydus 与 EROFS+fscache on-demand）文档 —— 内容寻址 chunk 格式与 EROFS-over-virtio-fs 后端。
- virtio-fs 设计文档（Red Hat / virtio-fs.org）与 DAX window 说明 —— FUSE 窗口与 DAX 窗口分工。
- openat2(2) man page 与 `RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS` —— 把路径解析锁死在目录树内的现代 API。
- CVE-2019-5736 runc 安全公告与 cyphar 的 `/proc/self/exe` memfd 克隆修复 commit —— procfs 符号链接跨命名空间解析的完整成因与修复。
- XFS Project Quota 文档（`xfs_quota(8)`、`xfs(5)`）—— `+P` 项目 ID 绑定与软硬限、inode 配额。

# 第 3 章 Linux 进程隔离基石——Namespaces、Cgroups 与 Capabilities

> **本章学习目标**：
> 1. 掌握八大 Namespace 的隔离对象、创建标志与内核数据结构视图，能手写 `clone3(2)`/`unshare(2)`/`setns(2)` 组装隔离环境。
> 2. 理解 `chroot` 为什么不是安全边界，掌握 `pivot_root(2)` 与挂载传播的正确姿势，能手动屏蔽敏感路径。
> 3. 能在 Cgroups v2 统一层级上施加 CPU、内存、PID、I/O 硬限，并用压力失速信息（PSI）检测拥塞。
> 4. 理解五大能力集合的流转规则与 `PR_SET_NO_NEW_PRIVS` 的"前置锁"语义，能把手电筒式的 `root` 收窄成几枚能力位。

## 3.0 开篇：一行命令关进"假"沙箱，然后追问它差在哪

假设你接到一个任务：把一段来历不明的脚本关进一个隔离环境里跑，但不许装 Docker——既要轻，又要能在用户自己的机器上不依赖守护进程。你想起内核早就提供了命名空间（Namespace），于是打开终端敲下一行：

```bash
# 非特权用户即可执行（user namespace 需发行版允许 unprivileged_userns_clone）
# --mount-proc：在新 mount namespace 里按新 PID namespace 重挂 /proc，否则 ps 仍看到宿主进程
unshare --user --map-root-user --mount --uts --ipc --net --pid --fork --mount-proc -- bash
```

回车之后，一个全新的 shell 出现在眼前。执行 `id -u` 打印 `0`，`hostname sandbox && hostname` 打印你刚改的名字，`ps aux` 里只剩寥寥几个进程，`cat /proc/1/cmdline` 看到的就是你自己的 shell——你确实"成了 root"，PID 重新从 1 开始编号，主机名、网络栈、System V IPC 都和宿主机主机（host）隔离开了。注意命令末尾的 `--mount-proc`：`--pid` 只是新建了编号空间，已挂载的 `/proc` 仍绑在宿主机的 PID namespace 上，`ps` 照旧读宿主进程表；必须在新 mount namespace 里按新 PID namespace 重挂一份 procfs，上面"只剩寥寥几个进程"的景象才会真实出现。这一刻看起来非常像一个容器。

但请冷静下来追问四个问题，它们正是本章要拆解的根本矛盾：

1. **它没有限制资源。** 在这个 shell 里跑一个 `:(){ :|:& };:` fork 炸弹，或者一个不断 `malloc` 的进程，耗尽的是宿主机主机的 PID 与内存——命名空间只隔离了"看得见什么"，不隔离"能用多少"。这就是 Cgroups 要补的洞。
2. **它的文件系统根还是宿主机主机的根。** `unshare --mount` 给了你一张独立的挂载点清单，但 `/` 仍然指向宿主机那块真实磁盘。你的进程仍能读取宿主机上本用户本就能读的文件（如 `~/.ssh/id_rsa`）——但别指望 `cat /etc/shadow`：非特权 user namespace 里的"假 root"并不持有 `init_user_ns` 的 `CAP_DAC_OVERRIDE`，DAC 检查仍按你映射前的真实 uid 判定，本来读不到的文件依旧读不到。没有 `pivot_root` 把根真正切走、没有屏蔽敏感路径，文件系统的隔离就是空的。
3. **它的权限仍然是全能的 root。** 在新 user namespace 里你拿到了 41 个能力位（Capabilities）的满配，但这些位只在该 namespace 及其拥有的资源上生效——像 `CAP_SYS_MODULE`（加载内核模块）这类针对 `init_user_ns` 的检查，在这里并不会让你真的能装模块（见 3.1.4"内部全能、外部受限"）。把"全能 root"收窄成"只给这一两枚能力位"，是 Capabilities 的活。
4. **它的系统调用没有任何拦截。** 满配 root + 完整 syscall 表 = 内核漏洞的最佳试验田。`seccomp`、Landlock 不在本章主责范围，详见第 4 章。

把这四个"差在哪"补齐，就得到了 Linux 进程级沙箱的三件套：**Namespace 管"视野"、Cgroups 管"用量"、Capabilities 管"身份"**。第 1 章的隔离光谱告诉我们，进程级原语位于光谱最"共享内核"的一端——启动快、开销小，但攻击面也最大；本章就是把这一端的三块地基逐字摸透，后面 `bwrap`、runc、gVisor、Firecracker 都是在不同高度上重新组合它们。

## 3.1 Linux Namespaces 深度剖析

### 3.1.1 八大命名空间一览表

命名空间的本质是**给某一类内核全局资源做一份可独立演进的副本**。每个进程通过 `task_struct` 持有一组指向这些副本的指针，于是同一份内核数据结构在不同进程眼里呈现出不同的世界。下表汇总八大命名空间（截至 Linux 6.x）：

| 名称 | `clone` 创建标志 | `/proc/<pid>/ns/` 链接 | 隔离对象 | 进入主线 | 典型用途 |
| --- | --- | --- | --- | --- | --- |
| Mount | `CLONE_NEWNS` | `mnt` | 挂载点列表（mount tree） | 2.4.19（2002，第一个 NS） | 文件系统视图隔离 |
| UTS | `CLONE_NEWUTS` | `uts` | `nodename`/`domainname` | 2.6.19 | 容器主机名 |
| IPC | `CLONE_NEWIPC` | `ipc` | System V IPC、POSIX 消息队列 | 2.6.19 | 信号量/共享内存隔离 |
| PID | `CLONE_NEWPID` | `pid` | 进程 ID 编号空间 | 2.6.24 | PID 从 1 重新编号 |
| Network | `CLONE_NEWNET` | `net` | 网络设备、协议栈、端口、路由表、iptables | 2.6.29 | 独立网络栈 |
| User | `CLONE_NEWUSER` | `user` | UID/GID 映射、能力位、keyring | 3.8（2013，完整可用） | Rootless 容器 |
| Cgroup | `CLONE_NEWCGROUP` | `cgroup` | `/sys/fs/cgroup` 根视图 | 4.6 | 隐藏宿主机 cgroup 树 |
| Time | `CLONE_NEWTIME` | `time` | `CLOCK_MONOTONIC`/`CLOCK_BOOTTIME` 偏移 | 5.6（须经 `clone3(2)`） | 时间欺骗 / 隔离计时 |

几个容易踩坑的细节值得点破：

- **`CLONE_NEWNS` 是历史遗留的命名事故。** 它比 `CLONE_NEWUSER` 早十年出现，名字里的"NS"其实指 Mount，导致后来所有"新建命名空间"的标志都只能另起名字。
- **PID 命名空间只影响新成员，且 `clone` 与 `unshare` 语义不同。** `clone(CLONE_NEWPID)` 时，**新建的那个子进程**直接进入新空间并成为其中的 PID 1；`unshare(CLONE_NEWPID)` 时，调用者自身的 PID 不变、也不迁入新空间，只有它此后创建的子进程才进入新空间。两种情形下，新空间里的第一个进程都必须自己充当 init（PID 1），它要是死了，整个 PID 命名空间连同其中进程都会被内核回收。
- **Time 命名空间只平移相对时钟。** 它给 `CLOCK_MONOTONIC` 与 `CLOCK_BOOTTIME`（以及由此派生的 `CLOCK_MONOTONIC_COARSE/RAW`、`CLOCK_BOOTTIME_ALARM`）设置偏移，但**不碰 `CLOCK_REALTIME`**——墙钟一旦可被随意改写，TLS 证书校验、日志时序、cron 都会失序，内核刻意留了这一道口子。
- **`CLONE_NEWTIME` 用不了 `clone(2)`，只能用 `clone3(2)`。** 原因是 `clone(2)` 把 `flags` 参数的低字节当作 `exit_signal`（信号号），而 `CLONE_NEWTIME` 的位值恰好落在低字节里，二者冲突。`clone3(2)`（Linux 5.3 引入）把 `flags` 与 `exit_signal` 拆成两个独立的 64 位字段（`struct clone_args` 所有字段均为 `__aligned_u64`，不再共用低字节），才腾出空间表达它。

### 3.1.2 内核数据结构视图：`task_struct → nsproxy`

隔离不是魔法，落到内核里就是每个进程的任务结构体 `task_struct` 里挂着一个 `nsproxy` 指针，它是该进程"此刻所处世界"的唯一真相来源：

```c
// 简化自 include/linux/nsproxy.h
struct nsproxy {
    atomic_t count;                         // 引用计数，多个 task 可共享同一 nsproxy
    struct uts_namespace   *uts_ns;
    struct ipc_namespace   *ipc_ns;
    struct mnt_namespace   *mnt_ns;
    struct pid_namespace   *pid_ns_for_children;
    struct net             *net_ns;
    struct time_namespace  *time_ns;
    struct time_namespace  *time_ns_for_children;
    struct cgroup_namespace *cgroup_ns;
};
```

要点有三：

1. **`user_namespace` 并不在 `nsproxy` 里**——它挂在 `task_struct->cred->user_ns` 上，而每个命名空间对象（`struct xxx_namespace`）又各自持有自己"归属"的 `ns->user_ns`；所以别去 `nsproxy` 结构体里找 `user_ns` 字段。这条归属链是权限检查的根：内核判断你能不能 `setns` 加入某个 netns、能不能在其中 `mount`，问的是"你在**目标命名空间所属的那个 user namespace** 里有没有 `CAP_SYS_ADMIN`"，而不是问你在当前世界里是不是 root。理解它，才能理解 Rootless 的安全边界到底划在哪。
2. **`nsproxy` 被引用计数保护，且 `mnt_ns`/`pid_ns` 的切换是"换指针"而非"拷贝数据"。** `unshare(2)` 把某个字段替换为新对象，`setns(2)` 把字段指向已有对象，代价极低，这也是命名空间能做到亚毫秒级启动的原因。
3. **PID 命名空间是链表嵌套的。** `pid_namespace->parent` 指向上层，`level` 记录深度，因此一个进程在宿主机主机看是 PID `40012`，在容器里看是 `1`——同一 `struct pid` 在不同 level 上有多套编号。

### 3.1.3 四个系统调用：`clone(2)`、`unshare(2)`、`setns(2)`、`clone3(2)`

| 调用 | 语义 | 典型场景 |
| --- | --- | --- |
| `clone(2)` | 创建子进程**并同时**新建若干命名空间 | 容器 runtime 拉起 init 进程 |
| `unshare(2)` | **不** fork，让当前进程脱离旧命名空间、换上新副本 | `unshare` 命令、`bwrap` |
| `setns(2)` | 把当前线程**加入**一个已存在的命名空间 | 加入 pause 容器的 netns、CRI 接管 |
| `clone3(2)` | `clone(2)` 的结构体化扩展，支持 `CLONE_NEWTIME`/`CLONE_INTO_CGROUP`/`set_tid` | 需要时间隔离或一步落入指定 cgroup |

`setns(2)` 的标准流程是：打开目标进程 `/proc/<pid>/ns/<type>` 拿到文件描述符，再 `setns(fd, nstype)` 把自己接上去。这里有一条**加入顺序的铁律**：如果要一次性加入多个同属某个非 root user namespace 的命名空间，必须先 `setns` 那个 user namespace，再 `setns` 其余的——因为每一次 `setns` 都要在目标命名空间的属主 user namespace 里校验 `CAP_SYS_ADMIN`，先把自己搬进对的 user 世界，后面才拿得到相应权限。

```mermaid
flowchart TD
    A["服务进程启动<br/>（例如 CRI<br/>shim 接管已有<br/>netns）"] --> B["open(<br/>'/proc/12345/<br/>ns/net',<br/>O_RDONLY)"]
    B --> C["得到命名空间<br/>文件描述符 fd"]
    C --> D["setns(fd,<br/>CLONE_NEWNET)"]
    D --> E{"内核校验：<br/>调用者是否在<br/>目标netns属主<br/>userns中持有<br/>CAP_SYS_ADMIN<br/>？"}
    E -- 否 --> F["返回 EINVAL /<br/>EPERM，<br/>加入失败"]
    E -- 是 --> G["当前 task 的<br/>nsproxy->net<br/>改为指向目标<br/>网络命名空间"]
    G --> H["exec 业务进程<br/>与宿主机 pause<br/>容器共享<br/>网卡/端口/路由"]
    H --> I["后续 socket<br/>bind/listen<br/>全部落在共享<br/>netns 内"]
```

### 3.1.4 User Namespace：Rootless 的引擎，也是攻击面的放大器

User namespace 是最微妙的一块。它做的事情很简单：维护一张 UID/GID 映射表，把容器内的编号翻译到宿主机主机的编号。`uid_map` 每行三个数 `inside outside count`，意思是"容器内从 `inside` 起的 `count` 个 UID，映射到宿主机的 `outside` 起"。手动建立映射的完整过程如下（**需要 root**，因为 `nsenter` 加入他者 user ns 要求特权）：

```bash
#!/usr/bin/env bash
set -euo pipefail

# 1) 创建一个空的 user namespace，让 sleep 把命名空间"吊住"
unshare --user sleep 300 &
PID=$!
sleep 0.3   # 等它进入命名空间

# 2) 非特权写 gid_map 前须先禁 setgroups(2)，否则会被拒绝；本脚本以 root 运行（持 CAP_SETGID）可直接写，
#    这里写 deny 属良好实践、并非强制
echo deny > /proc/$PID/setgroups

# 3) 写映射：容器内 UID 0 映射到宿主机 UID 1000，仅这一个
echo "0 1000 1" > /proc/$PID/uid_map
echo "0 1000 1" > /proc/$PID/gid_map

# 4) 加入该 user namespace（root 才有权限加入他者 user ns）
nsenter --target "$PID" --user -- bash -c 'id; echo "容器内 id=$UID 即宿主机 uid 1000"'

wait "$PID" 2>/dev/null || true
```

进入后你 `id` 打印的是 `uid=0(root)`，但内核记账上你只是宿主机的 `1000`。这种"内部全能、外部受限"的双重身份，正是 **Rootless 容器**（详见第 6 章）的基石：普通用户能在自己的机器上创建 `mnt`/`pid`/`net` 等命名空间并在其中 `mount`、改路由，因为他在**这个** user namespace 里拥有 `CAP_SYS_ADMIN`。

而 `CAP_CHECKPOINT_RESTORE`（Linux 5.9 引入）是 user namespace 生态里一个值得点名的能力位。在此之前，检查点/恢复（CRIU）这类操作需要完整的 `CAP_SYS_ADMIN`，权限过重；内核专门拆出 `CAP_CHECKPOINT_RESTORE`，让需要读他进程 `/proc/<pid>/map_files`、改 `ns_last_pid` 的工具只拿这一枚位即可，是"能力位越拆越细"趋势的又一例证。

**双刃剑的一面在于：user namespace 把原本只有 root 才能触及的许多内核代码路径，对非特权用户打开了。** 任何一处 `mount`、文件系统解析、cgroup 处理的越界漏洞，过去要拿到 root 才能触发，现在只要允许非特权 user namespace，攻击者就能在自己的 namespace 里 `unshare -Urm` 拿到"假 root"，进而利用这些路径把"假 root"变成"真 root"。两枚真实的 CVE 就是这条风险链的注脚（第 3 节末尾会完整复盘 CVE-2022-0492）：

- **CVE-2022-0185（`legacy_parse_param` 堆溢出）。** 新挂载 API 的 `fsconfig(2)` 在处理 legacy 文件系统参数时，`fs/fs_context.c` 里的 `legacy_parse_param()` 用了一段**无符号**的边界判断 `PAGE_SIZE - 2 - size`。当累积参数长度 `size` 超过 `PAGE_SIZE - 2`，这个减法在无符号算术下**回绕成一个天文数字**，于是检查形同虚设，内核向 4 KiB 的 slab 对象越界写数据。攻击者只需 `unshare -Urm`（非特权 user ns + map root）拿到 `CAP_SYS_ADMIN`，循环调用 `fsconfig(2)` 即可触发，影响 Linux 5.1 至 5.16，修复在 5.15.16/5.16.2。它把"容器内非 root"直接升级成"宿主机主机 root"。
- **CVE-2022-0492（cgroup v1 `release_agent` 提权）。** 详见本章 CVE 复盘。

正因为这条链反复被利用，Debian 长期用 `kernel.unprivileged_userns_clone` sysctl 控制非特权用户能否创建 user namespace，Ubuntu 24.04 起则默认启用 AppArmor 的 `kernel.apparmor_restrict_unprivileged_userns`，对未授权程序收紧非特权 user namespace 的创建。代价是 Rootless Docker/Podman/Flatpak 等需要管理员显式放行。这是一个典型的"安全默认 vs 功能默认"权衡：内核把"是否把这条放大攻击面暴露给本地任意用户"的决定权交给了发行版策略，而非硬编码。

## 3.2 文件系统根切换：从 `chroot` 到 `pivot_root`

### 3.2.1 `chroot` 从设计之初就不是安全边界

1979 年的 `chroot(2)` 只做一件事：把进程的"根目录指针"换掉，于是路径解析里的 `/` 改指向新根。但它**不改当前工作目录、不关文件描述符、不切挂载、不降权限**。`chroot(2)` 的 man page 明确写着它不是安全防御手段。三类经典逃逸全部因此而来（以下均**需要 root**——逃逸一/二需 `CAP_SYS_CHROOT`，逃逸三靠 `CAP_MKNOD` 等而非 `CAP_SYS_CHROOT`；仅供加固后理解风险，请勿用于未授权系统）。

**逃逸一：`chdir("..")` 循环。** `chroot` 换了根却没动 `cwd`。只要进程的 `cwd` 还留在旧根之上一处目录，内核解析 `..` 用的是真实目录树的父子关系，而不是新根，于是反复向上就能爬到宿主机主机的真实 `/`：

```bash
# 在 root 环境或容器内演示（需 CAP_SYS_CHROOT）
chroot /srv/jail /bin/bash
# --- 进入 jail 后 ---
for i in $(seq 1 64); do cd ..; done   # 顺着 .. 爬到真实根
pwd                                     # 输出 /
chroot .                                # 把根重新设到真实 / —— 逃逸完成
ls /etc/shadow                          # 看见宿主机主机文件
```

**逃逸二：文件描述符逃逸。** `chroot` 不影响已经打开的目录 fd。进入 jail 之前先 `open` 一个 jail 之外的目录 fd，进入之后用 `fchdir(fd)` 跳回去，再 `chroot .` 把根挪过去：

```python
# 需 root；演示 chroot 的 fd 逃逸
import os
jail_fd = os.open('/srv/jail', os.O_RDONLY)
root_fd = os.open('/', os.O_RDONLY)          # 进入 jail 前先攥住真实根的 fd
os.fchdir(jail_fd)
os.chroot('.')                                 # 现在根是 jail
os.fchdir(root_fd)                             # 用旧 fd 跳回真实根目录
os.chroot('.')                                 # 把根重新设成真实根 -> 逃逸
os.chdir('/')
print(os.listdir('/'))                         # 宿主机主机根目录一览无余
```

**逃逸三：`mknod` 直接读磁盘。** 只要进程还保有 `CAP_MKNOD`，jail 拦不住设备节点。攻击者手工造一个块设备节点，直接 `dd` 出整块盘，在镜像里 grep 出 jail 外的敏感文件：

```bash
# 需 root（CAP_MKNOD + 对 /dev 的写权限）
mknod /tmp/sda b 8 0            # 8:0 = 第一个 SCSI/ATA 磁盘
dd if=/tmp/sda of=/tmp/dump.bin bs=1M count=64
grep -a "PRIVATE KEY" /tmp/dump.bin    # 磁盘上的明文密钥被捞出
```

这三条的根因是同一句话：**`chroot` 只改了一个指针**。它没有 `pivot_root` 换根、没有 `MS_PRIVATE` 隔离挂载传播、没有 `mknod` 拦截、没有能力收窄，所以它从来只是"目录可见性"工具，而非沙箱。

### 3.2.2 `pivot_root` 的正确姿势与挂载传播

真正切根要用 `pivot_root(2)`：它把新根提升为系统根，把旧根移动到指定子目录后整体卸载，从而让旧根从挂载树里彻底消失。`runc` 等 runtime 的标准三步是：

```bash
#!/usr/bin/env bash
# 在一个全新的 mount namespace 内执行（容器根 newroot 已就位，例如 overlayfs 合并视图）
set -euo pipefail
mount --make-rprivate /                    # 关键前置：见下文
mkdir -p /newroot/.oldroot
pivot_root /newroot /newroot/.oldroot      # 新根= /newroot；旧根挂到新根之下，即 /.oldroot
cd /
umount -l /.oldroot                        # pivot 后路径相对新根：/newroot/.oldroot 此时已不存在
rmdir /.oldroot                            # 延迟卸载后该目录已空，可直接删除
```

为什么第一步非 `mount --make-rprivate /` 不可？这要从**挂载传播（Mount Propagation）**说起。一个挂载点可以是 `shared`（默认）：在它上面挂载/卸载会**自动传播**给同一传播组（peer group）的其他挂载。新建 mount namespace 时，内核只是复制了挂载清单，但**复制出来的挂载往往仍留在原来的 shared 传播组里**。后果有二：其一，`pivot_root(2)` 规定当新根或旧根处于 shared 挂载上时返回 `EINVAL`，所以不先变私有，`pivot_root` 直接失败；其二，就算切了根，你在容器里 `umount` 某目录，事件会传播回宿主机主机，把宿主机主机的挂载给卸了——隔离瞬间反噬。`--make-rprivate`（`MS_PRIVATE | MS_REC`）递归地把整棵挂载树改成 `private`，断开传播，才让切根既成功又安全。

四种传播类型一览：

| 传播类型 | 行为 | 设置命令 |
| --- | --- | --- |
| `shared` | 挂载/卸载在传播组内双向传播（默认） | `mount --make-shared` |
| `slave` | 接收来自主的传播，但自身变化不回传 | `mount --make-slave` |
| `private` | 完全不传播 | `mount --make-private` |
| `unbindable` | 私有，且不允许再被 bind | `mount --make-unbindable` |

### 3.2.3 屏蔽路径（Masked Paths）与只读保护

切了根不等于安全——`/proc/kcore`（内存镜像）、`/proc/sysrq-trigger`、`/sys/kernel/debug` 这些路径即便在新根下也可能因为 bind mount 或 proc 暴露而可读可写，读 `kcore` 能捞内核内存，写 `sysrq-trigger` 能直接让机器重启。`runc` 的做法是 **Masked Paths**：用一个空 tmpfs 或 `/dev/null` 把该路径盖住——文件被 `/dev/null` 覆盖后读出来是空内容（立即 EOF），目录被空 tmpfs 覆盖后其下的路径不再可见（访问得到 `ENOENT`），且**对目录必须盖一个空目录**（盖 `/dev/null` 只挡文件）。

```bash
# 屏蔽单个文件：bind 一个 /dev/null 上去，读它立即得到 EOF（空内容）
# 不要对 bind 上去的 /dev/null 做 chmod——改的是同一个 inode，会把全系统的 /dev/null 都变成 000
mount -o bind /dev/null /proc/kcore

# 屏蔽整个目录：bind 一个空 tmpfs（对目录必须用空目录，不能用 /dev/null）
mount -t tmpfs -o size=0 tmpfs /sys/kernel/debug

# 把整棵 /proc 以只读方式重挂，作为写保护（read-only bind）
mount -o remount,bind,ro /proc
```

下表对比三档文件系统加固强度（这正对应 `runc` 的 `maskedPaths` / `readonlyPaths` / `readonly` 三类配置）：

| 手段 | 机制 | 挡得住什么 | 挡不住什么 |
| --- | --- | --- | --- |
| `chmod` 改权限 | DAC | 同命名空间内低权限进程 | 同 namespace 的"假 root"、`/dev` 设备 |
| 只读 bind | `mount --bind -o ro` | 写篡改 | 读取敏感内容 |
| Masked Paths | 空 tmpfs / `/dev/null` 覆盖 | 读取与写入（内容不可见） | 需正确选文件/目录覆盖物 |

## 3.3 Cgroups v2 资源治理与防 DoS 攻击

### 3.3.1 从 v1 多棵层级到 v2 统一层级

命名空间隔离了"用量"的可见性，却不禁用量的消耗。控制组（Control Group, cgroup）补上这一刀：它是一棵进程树，每个节点对若干资源设限、记账。**v1 的痛点**是"一个控制器一棵层级"——`cpu`、`memory`、`pids` 各自独立成树，一个进程可同时属于多棵树的、互不对齐的节点，导致记账口径冲突、无法表达"CPU+内存+IO 联合配额"，且实现分散难以维护。

**v2 的核心设计是统一层级（unified hierarchy）**：整台机器只有一棵 cgroup 树，所有启用的控制器挂在同一批节点上。代价是引入两条约束：

- **`cgroup.controllers` / `cgroup.subtree_control`**：节点先在其父节点 `subtree_control` 里被 `+` 启用某控制器，自身才会出现该控制器的接口文件。这是"显式授权向下分发"的机制。
- **无内部进程约束（no internal process constraint）**：一旦某节点通过 `subtree_control` 把控制器下放给子节点，它自己就**不能再直接挂进程**（root 节点除外），进程必须住在叶子，从而让记账口径在父子间唯一确定。

```bash
# 查看可用控制器与当前下放情况
cat /sys/fs/cgroup/cgroup.controllers        # cpu cpuset io memory pids ...
cat /sys/fs/cgroup/cgroup.subtree_control

# 创建一个 cgroup 并启用 pids + memory + cpu
mkdir /sys/fs/cgroup/sbx42
echo "+pids +memory +cpu" > /sys/fs/cgroup/sbx42/cgroup.subtree_control
```

### 3.3.2 四类硬限的写入

下面是完整的 cgroupfs 路径与可复现写入（**需要 root**，实验默认 `/sys/fs/cgroup` 为 v2；若机器还是 v1，需改内核启动参数（`systemd.unified_cgroup_hierarchy=1` 或 `cgroup_no_v1=all`）并重启，或换成默认统一层级的发行版——cgroup2 无法靠 `mount -o remount` 现切）。

```bash
set -euo pipefail
CG=/sys/fs/cgroup/sbx42
mkdir -p "$CG"
echo "+pids +memory +cpu +io" > /sys/fs/cgroup/cgroup.subtree_control

# CPU：每 100ms 周期最多用 50ms，即限制为 0.5 核
echo "50000 100000" > "$CG/cpu.max"

# 内存：硬上限 512 MiB；关掉 swap，让超限立刻暴露而非拖进换页
echo $((512 * 1024 * 1024)) > "$CG/memory.max"
echo 0 > "$CG/memory.swap.max"

# PID：最多 64 个任务/线程（含进程组内全部线程），防 fork 炸弹
echo 64 > "$CG/pids.max"

# 块 I/O：对设备 8:0 限制读带宽 1 MiB/s、读 IOPS 100
echo "8:0 rbps=1048576 wbps=max riops=100 wiops=max" > "$CG/io.max"

# 把当前 shell 移入该 cgroup，此后它的子进程一并受限
echo $$ > "$CG/cgroup.procs"
exec bash    # 在受限 cgroup 中重开一个交互 shell
```

各控制器接口语义要点：

| 控制器 | 文件 | 含义 | 越限行为 |
| --- | --- | --- | --- |
| cpu | `cpu.max`（`quota period`） | 周期内可用 CPU 时间 | 被节流（throttle），变慢不报错 |
| cpu | `cpu.weight`（1–10000） | 相对权重 | 仅影响竞争时的分配比例 |
| memory | `memory.max` | 硬上限 | 触发 cgroup 内 OOM kill |
| memory | `memory.high` | 软阈值 | 超了不杀，但被强回收 + 节流（见下） |
| pids | `pids.max` | 任务/线程数上限 | `fork` 返回 `EAGAIN` |
| io | `io.max` | 按设备限速 | I/O 排队变慢 |

### 3.3.3 `memory.high` vs `memory.max`，以及 OOM 行为

这两个文件是理解 v2 内存治理的关键分野：

- **`memory.max` 是硬天花板。** 触碰后内核先尽力在该 cgroup 内回收（reclaim），回收不出足够页就触发 **cgroup 级 OOM**——只在**本 cgroup 内**挑牺牲者杀掉（默认挑最"肥"的），**不影响其他 cgroup**。这正是沙箱最想要的隔离性：A 容器内存失控，被杀的是 A 自己的进程，宿主机主机和其他容器毫发无损。
- **`memory.high` 是软压力线。** 超了**不会杀进程**，而是把超出的页强制同步回收，并对该 cgroup 的分配做节流（throttle），表现为变慢。把它设在 `memory.max` 略低处，相当于在硬杀之前先"减速带"，给应用一个自救（释放缓存、优雅退出）的窗口。

OOM 的精细控制还看两个文件：`memory.oom.group=1` 让整个 cgroup 作为一组一起被杀（适合"要么全活要么全死"的一次性沙箱），`memory.events` 与 `memory.events.local` 里的 `oom`/`oom_kill` 计数器可被宿主机侧监听，用于事后归因（详见第 18 章）。

### 3.3.4 PSI：在拥塞击穿之前感知压力

压力失速信息（Pressure Stall Information, PSI）回答的不是"用了多少内存"，而是"**有多少时间任务因为等资源而停摆**"——这正是早期发现沙箱被打满、QoS 滑坡的领先信号。读取它：

```bash
# 全局压力
cat /proc/pressure/cpu       # 只有 some（cpu 没有"全员停摆"的概念）
cat /proc/pressure/memory
cat /proc/pressure/io

# 某个 cgroup 的压力（路径下文件）
cat /sys/fs/cgroup/sbx42/memory.pressure
```

每行输出 `some`/`full` 两个口径：

- `some`：至少有一个任务被该资源阻塞的时间占比；
- `full`：所有任务都同时被阻塞（谁也没法推进）的时间占比——比 `some` 更接近用户感知的"卡死"，仅 memory/io 有。

```text
some avg10=0.00 avg60=2.10 avg300=0.43 total=124803
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
```

容器内的"代理"（proxy）问题值得一提：被容器看到的 `/proc/pressure/*` 是宿主机主机的全局值（procfs 在容器里若 bind 自宿主机就是宿主机数字），会误导。按 cgroup 细分归因请读 cgroupfs 下各组的 `*.pressure`（如 `/sys/fs/cgroup/<组>/memory.pressure`），并不存在"per-cgroup 的 procfs"这一挂载形式——`/proc/pressure/*` 为全系统值、与 procfs 怎么挂载无关。更进阶的是 **PSI monitor**：往某个 `/proc/pressure/<res>` 写入形如 `full 150000 1000000`（格式为 `some|full <阈值µs> <窗口µs>`，阈值须小于窗口——此例即"1 秒窗口内停摆累计超过 150ms 才触发"）的阈值，然后 `poll()` 该文件，内核会在该资源停摆超过阈值时主动唤醒监听者——比轮询省 CPU，是自动扩缩容与熔断（第 18 章 Kill Switch）的现成探针。

## 3.4 POSIX Capabilities 与特权收窄

### 3.4.1 把全能 root 拆成能力位

传统 Unix 是二元世界：root 无所不能，普通用户处处受限。这种"全有或全无"催生了大量"只为办一件事却拿到全部权力"的 setuid 程序，是**环境权限（Ambient Authority）**弊病的极端体现（第 1 章主线二）。Linux Capabilities 把 root 的权力切成 40 余枚独立位（`CAP_CHOWN(0)` 一直到 `CAP_PERFMON(38)`、`CAP_BPF(39)`、`CAP_CHECKPOINT_RESTORE(40)`），让"只给办这件事所需的权力"成为可能。

并非所有位生而平等，**按爆炸半径给它们分级**是加固的第一步。`CAP_SYS_ADMIN`（编号 21）是事实上的"新 root"——它横跨 `mount`、`pivot_root`、`setns` 大半个内核，给它几乎等于给 root，能不碰就不碰。`CAP_SYS_MODULE`（加载内核模块 = 任意代码进内核态）、`CAP_SYS_PTRACE`、`CAP_DAC_OVERRIDE`（绕过 DAC 读任意文件）、`CAP_MKNOD` 同属高危；而 `CAP_NET_BIND_SERVICE`（绑定 1024 以下端口）、`CAP_NET_RAW`（造原始包/`ping`）这类窄能力则常被精确下放。

### 3.4.2 五大能力集合与转换规则

能力位不是一枚，而是按"用途阶段"分成五个集合，每个进程都各持一份：

| 集合 | 角色 | 一句话语义 |
| --- | --- | --- |
| Permitted | 能力库 | `execve` 后进程"够得着"的权力上限（不含 bounding 之外的） |
| Effective | 实际生效 | `capable()` 真正检查的就是它——决定"此刻能不能做" |
| Inheritable | 可继承 | 标记哪些位能在 `execve` 后转入新进程的 Permitted |
| Bounding | 天花板 | 全局上限，只能**缩小**不能放大，是永久丢弃能力的开关 |
| Ambient | 跨降权保命 | 即便 `execve` 非 root/无文件能力的程序，也把指定位带入 Permitted+Effective |

`execve` 执行文件 F 时，进程能力按下式流转（P = 旧进程，F = 文件，bset = bounding set）：

```text
P'(permitted)   = (P(inheritable) ∩ F(inheritable)) ∪ (F(permitted) ∩ P(bounding))
P'(inheritable) =  P(inheritable)
P'(effective)   =  F 设了 effective 位时取 P'(permitted)，否则清空
P'(bounding)    =  P(bounding)        # execve 不改变 Bounding，只能经 prctl(PR_CAPBSET_DROP) 单向收窄
若 F 非特权（既非 setuid/setgid、也无文件能力位）：P'(permitted/effective) 还会并入 P(ambient)（受 bset 约束）
```

```mermaid
flowchart TD
    P0["Permitted/<br/>Effective/<br/>Inheritable/<br/>Bounding/<br/>Ambient"] --> EX["execve(F)"]
    F0["F_permitted<br/>F_inheritable<br/>F_effective<br/>无 bounding 集"] --> EX
    EX --> R1["P'perm =<br/>(P_inh∩F_inh)∪<br/>(F_perm∩<br/>P_bset)"]
    EX --> R2["P'inh =<br/>P_inheritable"]
    EX --> R3["P'eff =<br/>P'perm 若 F<br/>置 exec 位<br/>否则清空"]
    EX --> R4["P'bset =<br/>P_bset<br/>execve 不变<br/>仅 prctl 收窄"]
    R1 --> P1["execve 后进程"]
    R2 --> P1
    R3 --> P1
    R4 --> P1
    R1 ~~~ R2 ~~~ R3 ~~~ R4
```

两个常被误解的点：**其一，Effective 清空意味着"有也等于没有"**——一个 Permitted 里有 `CAP_NET_BIND_SERVICE` 但 Effective 没有的程序，绑定 80 端口仍会 `EACCES`，必须显式把该位提进 Effective。**其二，Bounding 只能单向收窄**：`prctl(PR_CAPBSET_DROP)` 或 `capsh --bounding=` 能把某位永久从天花板抹掉，此后即使 `execve` 了一个 `setuid` 程序也无法再获得它——这正是"自我锁死、不可反悔"的安全范式，和 Landlock 策略不可撤销、`PR_SET_NO_NEW_PRIVS` 不可清除是同一条哲学主线。

`capsh` 是观察与操作五集合的瑞士军刀：

```bash
# 查看当前进程能力五集合
capsh --print

# 用 setcap 给一个二进制文件挂上"仅需的能力"：允许非 root 绑定 80 端口
sudo setcap cap_net_bind_service=ep ./server     # e=effective, p=permitted
./server &        # 以普通用户启动即可 bind :80

# 收窄运行：以 root 启动 setpriv，降到 nobody、只保留 NET_BIND_SERVICE（能 bind :80）
# 跨降权 + 跨 execve 留住 effective 必须靠 ambient 集合：位先进 inheritable+permitted，再设为 ambient
setpriv --reuid=nobody --regid=nogroup --clear-groups \
        --inh-caps=+net_bind_service --ambient-caps=+net_bind_service \
        ./server
# 反例：capsh --user=nobody 切 uid 后会清空 effective，单用 --caps/--drop 兜不住这枚位；
#       想跨降权留住 effective 就走 ambient（systemd 里对应 AmbientCapabilities=cap_net_bind_service）
```

Ambient 集合解决的痛点很具体：一个守护进程要**先以 root 绑定 80 端口，再把身份降到普通用户并 `execve` 子进程，同时保留 `CAP_NET_BIND_SERVICE`**。在没有 Ambient 的年代，一旦 `setuid` 到非 root，Effective 会被清空；而 Ambient 让指定的能力位"粘"在进程上，跨过这次降权与 `execve` 依然留在 Effective——这正是 systemd 的 `AmbientCapabilities=` 指令背后的内核支持，也是给服务"按需给一枚能力"的标准手段。

### 3.4.3 `PR_SET_NO_NEW_PRIVS`：切断提权的前置锁

`prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` 给进程及其全部后代设一个**单向、不可清除、跨 `fork`/`execve` 继承**的标志。设上之后：

- `setuid`/`setgid` 位被**忽略**，`execve` 一个 setuid-root 程序不再改变 uid；
- 文件的 capability 位被忽略，`execve` 不会因此获得任何新能力。

一句话：`execve` 从此不能再抬高权限。这听起来像一句普通的限制，但它其实是 seccomp 与 Landlock 能成立的**前置锁**：

- **对 seccomp（详见第 4 章）**：`seccomp(SECCOMP_SET_MODE_FILTER, ...)` 内核硬性要求调用者要么有 `CAP_SYS_ADMIN`，要么已设 `NO_NEW_PRIVS`。为什么？先纠正一个常见误解：seccomp 过滤器一旦装上就**不可卸载、不可放宽**（第 4 章 4.1.1），即便随后拿到 `CAP_SYS_ADMIN` 也清不掉它——所以 NNP 要防的不是"清空过滤器"，而是**权限跃迁**：若没有 NNP，装了过滤器的进程 `execve` 一个 setuid-root 程序就能获得新 uid 与新能力位，让过滤器原本"按普通用户假设放行"的调用在高权限上下文里造成更大破坏（比如它放行的 `mount` 从此能真正伤及宿主机）。**NNP 保证装过滤器之后权限只降不升**，使过滤器的约束不会被随后的 setuid/file-cap 提权架空。
- **对 Landlock（详见第 4 章）**：Landlock 的策略是"可堆叠、不可撤销"，但若进程还能靠 setuid 跳到一个不受 Landlock 约束的特权上下文，限制同样会被架空。NNP 把这条逃逸路径焊死，使策略一旦叠加就随进程生命单调生效。

所以 `NO_NEW_PRIVS` 是这套"进程自我降权"体系的地基：**先焊死向上爬的梯子，再谈往下削的能力位与规则**。三者的固定顺序是 NNP → seccomp/Landlock → drop capabilities → 执行不可信代码。

## 3.5 动手实验：百余行微型隔离运行器

下面用纯 C（百余行）实现一个最小隔离运行器 `miniso`：用 `clone3(2)` 一次性新建 **user + mount + pid + uts + ipc + net + cgroup + time** 八个命名空间，在其中做 `pivot_root` 真正切根、挂新的 `/proc`、由宿主机主机侧父进程写入 `pids.max`/`memory.max`、再用 `capset(2)` 把能力清空、设 `NO_NEW_PRIVS`，最后 `execvp` 目标命令。

**环境要求**：Linux x86_64/ARM64，内核 ≥ 5.6；**需要 root**（要在宿主机主机 `/sys/fs/cgroup` 建 cgroup 并写宿主机映射）。依赖 `gcc`。先准备一个可执行根：

```bash
# 一次性：下载 static busybox 做一个自包含的极小 rootfs（避免动态链接库缺失）。
# 关键：pivot_root(2) 要求 new_root 本身是挂载点，且不能与当前根是同一个挂载，否则返回 EINVAL。
# rootfs 放在 tmpfs 的 /dev/shm 并在其上做 bind mount（MS_BIND|MS_REMOUNT）形成独立挂载点，
# 正是为了满足"独立挂载点"这一条件（并非因为要"换文件系统"）。
mkdir -p /dev/shm/miniroot/{bin,proc,sys,etc}
# x86_64：
wget -qO /dev/shm/miniroot/bin/busybox https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox
# ARM64（Graviton/Apple Silicon VM）改用：.../1.35.0-aarch64-linux-musl/busybox
chmod +x /dev/shm/miniroot/bin/busybox
ln -sf busybox /dev/shm/miniroot/bin/sh
ln -sf busybox /dev/shm/miniroot/bin/ls
ln -sf busybox /dev/shm/miniroot/bin/cat
ln -sf busybox /dev/shm/miniroot/bin/ps
ln -sf busybox /dev/shm/miniroot/bin/tr
```

把以下代码存为 `miniso.c`：

```c
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdint.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <stddef.h>
#include <linux/capability.h>

/* 只填到 tls 字段即 VER0（64 字节），所有支持 clone3 的内核（5.3+）都接受该尺寸。
   clone3 允许传更大的 size：只要超出内核已知范围的尾随字节全为 0，旧内核照常接受；
   若尾随字节非 0（例如带上内核还不认识的 cgroup 字段值），才返回 E2BIG（不是 EINVAL）*/
#define CA_SIZE ((size_t)(offsetof(struct clone_args, tls) + sizeof(uint64_t)))

#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET 0x40000000
#endif
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif

struct clone_args {           // 手工对齐内核布局，避免依赖较新 glibc 头
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal;
    uint64_t stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};

#define STACK_SZ (1 << 20)
static struct {
    const char *rootfs;
    char **argv;
    int rd;                   // 握手：等父进程写完 uid/gid 映射再放行
} G;

static int write_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) { fprintf(stderr, "open %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}

static void drop_all_caps(void) {
    for (int c = 0; c <= CAP_LAST_CAP; c++)
        prctl(PR_CAPBSET_DROP, c, 0, 0, 0);          // 永久压窄 bounding set
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = {{0}, {0}}; // 其余集合全部清零
    if (syscall(SYS_capset, &h, d) < 0) perror("capset");
}

static int child_main(void) {                         // 子进程：等映射 -> 切根 -> 降权
    char c; read(G.rd, &c, 1);
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) { perror("private"); _exit(1); }
    if (mount(G.rootfs, G.rootfs, NULL, MS_BIND | MS_REC, NULL)) { perror("bind"); _exit(1); }
    /* 清掉 /dev/shm 上可能的 noexec，否则 pivot 后无法 exec busybox/hog。
       <sys/mount.h> 没有 MS_EXEC 这个标志；MS_BIND|MS_REMOUNT（2.6.26+）会用
       本次传入的标志替换挂载点的 per-mount 标志，不传 MS_NOEXEC 即清掉它 */
    if (mount(G.rootfs, G.rootfs, NULL, MS_BIND | MS_REMOUNT, NULL))
        perror("remount exec");                      // 清不掉时后续 exec 自会报 EACCES，告警不致命
    if (chdir(G.rootfs)) { perror("chdir"); _exit(1); }
    mkdir(".oldroot", 0700);
    if (syscall(SYS_pivot_root, ".", ".oldroot")) { perror("pivot_root"); _exit(1); }
    if (chroot(".") || chdir("/")) { perror("chroot"); _exit(1); }
    umount2("/.oldroot", MNT_DETACH);                 // 旧根从挂载树消失
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL))
        perror("mount proc");                          // 新根下挂干净 proc
    sethostname("sandbox", 7);
    struct rlimit rl = { 64, 64 }; setrlimit(RLIMIT_NPROC, &rl);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) perror("nnp");
    drop_all_caps();
    execvp(G.argv[0], G.argv);
    perror("execvp"); _exit(127);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "用法: %s <rootfs> -- cmd [args...]\n", argv[0]); return 2; }
    G.rootfs = argv[1];
    G.argv = argv + 3;
    char cg[256], path[512], buf[64];
    snprintf(cg, sizeof cg, "/sys/fs/cgroup/miniso-%d", (int)getpid());
    mkdir(cg, 0755);
    write_file("/sys/fs/cgroup/cgroup.subtree_control", "+pids +memory +cpu");
    snprintf(path, sizeof path, "%s/pids.max", cg);   write_file(path, "64");
    snprintf(path, sizeof path, "%s/memory.max", cg);  write_file(path, "536870912");

    int p[2]; if (pipe(p)) { perror("pipe"); return 1; } G.rd = p[0];
    void *stk = mmap(NULL, STACK_SZ, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stk == MAP_FAILED) { perror("mmap"); return 1; }
    struct clone_args a = {
        .flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS |
                 CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWCGROUP | CLONE_NEWTIME,
        .exit_signal = SIGCHLD,
        .stack = (uint64_t)(uintptr_t)stk + STACK_SZ,
        .stack_size = STACK_SZ,
    };
    pid_t pid = syscall(SYS_clone3, &a, CA_SIZE);
    if (pid < 0) { perror("clone3"); return 1; }
    if (pid == 0) return child_main();                // 子进程走另一条路径

    snprintf(path, sizeof path, "%s/cgroup.procs", cg);   // 父侧：放入受限 cgroup
    snprintf(buf, sizeof buf, "%d", pid); write_file(path, buf);
    snprintf(path, sizeof path, "/proc/%d/setgroups", pid); write_file(path, "deny");
    snprintf(path, sizeof path, "/proc/%d/gid_map", pid);
    snprintf(buf, sizeof buf, "0 %d 1\n", (int)getegid()); write_file(path, buf);
    snprintf(path, sizeof path, "/proc/%d/uid_map", pid);
    snprintf(buf, sizeof buf, "0 %d 1\n", (int)geteuid()); write_file(path, buf);
    close(p[0]); write(p[1], "go", 2);                // 放行子进程
    close(p[1]);

    int st; waitpid(pid, &st, 0);
    char rm[512]; snprintf(rm, sizeof rm, "rmdir %s", cg); if (system(rm)) {}
    if (WIFSIGNALED(st)) { fprintf(stderr, "子进程被信号 %d 杀死\n", WTERMSIG(st)); return 137; }
    return WEXITSTATUS(st);
}
```

编译：

```bash
gcc -O2 -Wall -o miniso miniso.c
```

运行：

```bash
sudo ./miniso /dev/shm/miniroot -- /bin/sh -c 'echo inside; id -u; ps aux'
```

预期输出片段（`ps` 只看到隔离后的小集合，PID 从 1 起）：

```text
inside
0
PID   USER     TIME  COMMAND
    1 root      0:00 /bin/sh -c echo inside; id -u; ps aux
    ...
```

#### 三个验证实验

**实验一：看不到宿主机主机 PID。** PID 命名空间生效——宿主机上的 `sshd`/你的终端等任何 PID 都不可见，进程编号从 1 重新开始：

```bash
# 先记下宿主机上一个稳定进程（如 sshd）的真实 PID
pgrep -x sshd | head -1        # 例如 1234
sudo ./miniso /dev/shm/miniroot -- /bin/sh -c 'cat /proc/1/cmdline | tr "\0" " "; echo; ls /proc | grep -E "^[0-9]+$"'
```

预期：`ls /proc` 只列出个位数 PID，**不含** `1234`；`/proc/1/cmdline` 是沙箱自己的 init（`/bin/sh ...`），而非宿主机主机的 `sshd`。

**实验二：内存被 `memory.max` 限住。** 编译一个静态分配器 `hog.c` 放进 rootfs，让它申请 1 GiB——远超 `memory.max` 的 512 MiB，被 cgroup 级 OOM 杀掉，宿主机主机无恙：

```bash
# hog.c：申请 n MiB 并逐页写入，确保真实占用物理内存
# gcc -static -O0 -o /dev/shm/miniroot/bin/hog hog.c
cat > hog.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv){
    long n = atol(argv[1]) * 1024 * 1024;
    char *p = malloc(n);
    if (!p){ perror("malloc"); return 1; }
    memset(p, 0xAB, n);                 // 触碰每一页，逼内核真正分配
    printf("allocated %ld MiB\n", n/1024/1024);
    return 0;
}
EOF
gcc -static -O0 -o /dev/shm/miniroot/bin/hog hog.c

sudo ./miniso /dev/shm/miniroot -- /bin/hog 1024
```

预期：不打印 `allocated`，miniso 退出码 137、提示"子进程被信号 9 杀死"（OOM）；`dmesg | tail` 里能看到一条 cgroup OOM 记录，牺牲者限定在 `miniso-<pid>` 之内，宿主机主机其他进程不受影响。

**实验三：fork 炸弹被 `pids.max` 拦下。** 64 的上限让 `:(){ :|:& };:` 在几十次分叉后立刻 `EAGAIN`，无法拖垮宿主机主机：

```bash
sudo ./miniso /dev/shm/miniroot -- /bin/sh -c ':(){ :|:& };: ; echo done'
# 运行中另开终端观察记账：
cat /sys/fs/cgroup/miniso-*/pids.current   # 顶到 64 即停
cat /sys/fs/cgroup/miniso-*/pids.events    # max <计数> 表明命中上限次数
```

预期：`pids.current` 卡在 64、`pids.events` 出现 `max N`，炸弹无法无限增殖，宿主机主机 `nproc`/负载平稳。这正是"命名空间给了视野、cgroup 兜住了 DoS"的最直观演示。

## 3.6 事故复盘：CVE-2022-0492，一个被遗忘的能力检查

**时间线**

| 时间 | 事件 |
| --- | --- |
| 2022-01-30 | 安全研究者向内核安全列表报告 cgroup v1 `release_agent` 缺失能力检查 |
| 2022-02-04 | oss-security 公开披露："missing capabilities check when setting release_agent" |
| 2022-02 | Linus Torvalds 合入修复补丁，新增对 `init_user_ns` 的 `CAP_SYS_ADMIN` 校验 |
| 2022-03-03 | CVE 记录公开发布（编号于 2022-02-04 预留）；修复进入 5.17-rc4 并回合至 5.16.x/5.15.x/5.10.x 稳定分支 |

**机制与逃逸链**。`release_agent` 是每个 cgroup v1 层级根目录下的内核核心文件（不属于 `devices` 子系统，任何 v1 层级/可写 cgroupfs 挂载都有），`notify_on_release` 则是各 v1 cgroup 通用的 per-cgroup 文件：当某 cgroup 的最后一个进程退出且 `notify_on_release=1` 时，内核会用 `call_usermodehelper` 在**宿主机的 init 上下文**里以 **root 身份**执行 `release_agent` 指向的程序。本意是让宿主机在某 cgroup 释放时回收资源，但它的两个属性合在一起极其危险——可写它意味着"在宿主机上 root 执行任意路径"。

漏洞在于内核的权限校验用错了"尺子"：`cgroup_release_agent_write()` 写 `release_agent` 时，只检查调用者是否在**该 cgroupfs 挂载所属的 user namespace** 里持有 `CAP_SYS_ADMIN`，而没有要求在**初始 user namespace（`init_user_ns`，即宿主机主机真正的特权）** 里持有它。于是一个**特权容器**（`docker run --privileged`，或把 `/sys/fs/cgroup` 以读写方式挂进容器）里的"root"，在它自己的 user namespace 视角里通过检查，写入了 `release_agent`，内核却把程序拿到宿主机主机上以真 root 执行——容器边界被一步击穿。可复现链条如下（**演示用，必须经授权**）：

```bash
# 容器内（特权，且 cgroup v1 + /sys/fs/cgroup 可写）
CG=/sys/fs/cgroup/ct-escape
mkdir -p $CG
echo 1 > $CG/notify_on_release                   # 1) 开启"最后一个进程退出即回调"
# 2) 把回调路径指向一个能在宿主机主机命名空间里找到的脚本（借助挂载视图）
echo "/tmp/escape.sh" > $CG/release_agent
# 3) 放一个进程进该 cgroup 再让它退出 -> 触发 release_agent
echo $$ > $CG/cgroup.procs; exec true              # 当前进程退出
# 内核此时在宿主机主机上以 root 运行 /tmp/escape.sh
```

**根因一句话**：写"会由内核在宿主机主机特权上下文执行"的文件，必须用宿主机主机尺子（`init_user_ns` 的 `CAP_SYS_ADMIN`）量权限，却误用了容器尺子。修复（`cgroup-v1: Require capabilities to set release_agent`）只在 `cgroup_release_agent_write()` 一处加严：基于打开者凭据用 `file_ns_capable(..., &init_user_ns, CAP_SYS_ADMIN)` 并判断 `ctx->ns->user_ns == &init_user_ns`，`notify_on_release` 的写入路径并未改动；容器内"假 root"再怎么写 `release_agent` 都 `EPERM`。

**启示**。第一，**默认加固常常比补丁更早救命**：`runc` 早已默认把 `/sys/fs/cgroup` 以只读方式挂进容器，且非特权容器默认拿不到 `CAP_SYS_ADMIN`，这两道使绝大多数普通容器即便打未打补丁也打不穿——CVE-2022-0492 主要威胁的是 `--privileged` 与历史遗留的 cgroup 可写配置，这也解释了为什么"别用特权容器"是第 6 章反复强调的红线。第二，**能力检查一定要问"在哪个 user namespace"**：本章 3.1.2 那条 `nsproxy` 的归属链在这里再次成为安全边界所在——问错命名空间，等于在隔离里开了后门。第三，**cgroup v1 本身就是历史包袱**：推动全栈迁移到 v2、并由宿主机主机侧统一管理 cgroup 视图（配合 `CLONE_NEWCGROUP` 隐藏宿主机树），能从根上缩小这类攻击面。

## 架构权衡与选型建议

本章三件套不是"全开就安全"的开关，每一块都有取舍。下表给出工程上的"什么时候用/不用"：

| 维度 | 用 / 启用 | 不用 / 慎用 | 理由 |
| --- | --- | --- | --- |
| 全部八大 Namespace | 需要独立文件/PID/网络视图的强隔离 | 极简工具只需个别隔离 | 每加一种 NS 多一次设置成本，按需最小化 |
| `CLONE_NEWTIME` | 防计时探测、沙箱间时间不可关联 | 依赖墙钟做调度/证书的逻辑 | 只偏移单调时钟，碰不到实时时间，且须 `clone3(2)` |
| 非特权 User NS | Rootless、本地无 root 沙箱 | 多租户宿主机主机未收紧时 | 反复扩大本地内核攻击面（见 3.1.4 两枚 CVE） |
| `pivot_root` vs `chroot` | 任何"以文件系统可见性为安全"的场景都用前者 | `chroot` 仅用于非安全目的 | `chroot` 三类逃逸均可破，非边界 |
| Cgroups v2 | 新内核、需联合配额与一致记账 | 仍跑 v1-only 老栈 | v2 统一层级，但须处理"无内部进程约束" |
| `memory.high` + `memory.max` 双设 | 生产级资源治理、防 OOM 误杀 | 一次性脚本只设 max | high 是硬杀前的节流缓冲带 |
| 只 drop `CAP_SYS_ADMIN` 等 | 服务按能力最小化 | 图省事 `--privileged` | `CAP_SYS_ADMIN` ≈ 新 root，是逃逸首要目标 |
| `NO_NEW_PRIVS` | 装 seccomp/Landlock 之前必设 | —— | 焊死 setuid/file-cap 提权，是前置锁 |

一条贯穿判断：**Namespace 决定"看不看得到"，Cgroups 决定"扛不扛得住"，Capabilities 决定"做不做得了"，三者正交且缺一不可**。只上 Namespace 是最危险的错觉——它给人"已隔离"的安心感，却没挡住 fork 炸弹、没切文件系统、没收窄权限。真正的进程级沙箱必须三件套齐上，再叠第 4 章的 seccomp/Landlock 收系统调用，才够到"容器"那一档的隔离强度。

## 本章小结

- **Namespace 隔离视野**：八大命名空间给内核全局资源各做一份副本，进程靠 `task_struct->nsproxy` 这组指针"活在哪个世界"；`clone3`/`unshare`/`setns` 三调用覆盖创建、脱离、加入，`setns` 加入须先 user 后其余，`CLONE_NEWTIME` 只能用 `clone3(2)`。
- **User NS 是 Rootless 引擎，也是攻击放大器**：`uid_map`/`gid_map` 把容器内 root 翻译为宿主机普通 uid，但 `CAP_SYS_ADMIN` 在 user ns 内可达，使 `legacy_parse_param`（CVE-2022-0185）这类内核越界漏洞对本地任意用户敞开——这正是 Debian 用 `kernel.unprivileged_userns_clone` 默认限制、Ubuntu 23.10+ 改用 AppArmor 的 `kernel.apparmor_restrict_unprivileged_userns` 限制非特权 user namespace 的缘由（见 3.1.4）。
- **`chroot` 不是边界，`pivot_root` + 挂载传播 + Masked Paths 才是切根正解**：`fd`、`mknod`、`chdir("..")` 三类逃逸都因 `chroot` 只改一个指针；`pivot_root` 前必须 `--make-rprivate /`，敏感路径用空 tmpfs/`/dev/null` 覆盖。
- **Cgroups v2 兜住用量**：统一层级靠 `subtree_control` 下放、靠"无内部进程约束"对齐记账；`cpu.max`/`memory.max`/`pids.max`/`io.max` 各挡一类 DoS，`memory.high` 是硬杀前的节流带，PSI 的 `some`/`full` 给拥塞提供领先信号。
- **Capabilities 收窄身份**：五集合以 `execve` 公式流转，Bounding 单调收窄、`PR_SET_NO_NEW_PRIVS` 切断 setuid/file-cap 提权；NNP 是 seccomp/Landlock 不可绕过的前置锁，落地顺序是 NNP → 拦截规则 → drop caps → 跑不可信代码。
- **CVE-2022-0492 的教训**：能力检查问错 user namespace，等于在隔离里开后门；"默认只读 cgroup、不给特权、不用 `--privileged`"往往比补丁更早救命。

回到开篇那行 `unshare`：补齐 Cgroups、`pivot_root`、能力收窄之后，那台"假"沙箱才第一次真正关得住——但视野、用量、身份都收紧了，还剩最后一块最大的攻击面没动：**只要进程还能向内核发起系统调用，300 多个内核入口就是潜在的逃逸通道**。

**下一章预告**：第 4 章将把刀伸向系统调用本身——`seccomp-bpf` 如何给内核入口建一道"防火墙"，`seccomp-unotify` 如何把高危调用转发到用户态代理并避开 TOCTOU 竞争，以及 Landlock 如何让普通进程无需 root 就对自己的文件与网络路径施加不可撤销的声明式策略。

## 延伸阅读

1. **`namespaces(7)`、`user_namespaces(7)`、`time_namespaces(7)`、`pid_namespaces(7)`**（Linux man-pages）——逐一给出八种命名空间的内核语义、与 user namespace 的归属关系及 time ns 偏移设置（util-linux `timens` 演示工具），是本章表格的权威出处。
2. **`capabilities(7)`**（man-pages）——五大集合的定义、`execve` 转换公式与 Ambient 引入背景，建议对照本章 3.4.2 公式逐条核对。
3. **`cgroup(7)` 与内核文档 `Documentation/admin-guide/cgroup-v2.rst`**——统一层级设计、`no internal process constraint`、各控制器接口的精确语义，3.3 的写入规范以此为据。
4. **`kernel/cgroup/cgroup-v1.c` 与 `fs/fs_context.c` 源码**——分别对应本章复盘的 CVE-2022-0492（`cgroup_release_agent_write` 能力检查）与 CVE-2022-0185（`legacy_parse_param` 长度回绕），读补丁 commit 能看清"一行校验"的安全重量。
5. **`pivot_root(2)`、`mount(2)` 与 LWN 文章 *"Mount propagation"* 系列（2006）**——理解 shared/slave/private/unbindable 传播与 `pivot_root` 的 `EINVAL` 触发条件。
6. **Christian Benvenuti, *Understanding Linux Network Architectures* / Robert Love, *Linux System Programming*, 2nd ed.**——`clone3(2)` 系统调用路径与进程/命名空间底层机制的系统性参考。

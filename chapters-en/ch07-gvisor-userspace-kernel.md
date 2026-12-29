# Chapter 7 User-Space Kernels and Syscall Interception — A Deep Dive into gVisor

> **Learning objectives**:
>
> 1. Explain how the user-space kernel paradigm cuts the host kernel's attack surface without any reliance on hardware virtualization.
> 2. Break down gVisor's division of labor among processes (runsc / Sentry / Gofer) and trace the complete path of a single syscall from application thread into the user-space kernel and back.
> 3. Compare the mechanisms, hardware prerequisites, and performance costs of the ptrace, KVM, and Systrap syscall-interception platforms, and explain why the default platform was migrated.
> 4. Assess the engineering boundaries of gVisor's applicability under GPU passthrough, snapshot/restore, and its real performance profile, and independently carry out a runsc deployment plus a syscall-visibility comparison experiment.

## 7.0 Untrusted Code Without KVM

Picture yourself as the kernel-team lead of a Serverless platform. Tenants submit arbitrary code — Python scripts, compiled artifacts, unaudited Agent-generated programs — and the platform must isolate them from one another and from the host, all on a fleet of shared, commodity virtual machines. Your options look like two, and neither is satisfying.

The first option is containers. Chapter 6 already delivered the verdict: a runc container has no kernel of its own, so tenant code faces the host kernel's complete syscall table directly, and one kernel vulnerability is one escape — in CVE-2024-21626 a single leaked file descriptor was enough for a container to turn around and enslave its host. Tightening seccomp filters can shrink the call surface, but at the price of compatibility collapsing in piece after piece, and the filters themselves become a maintenance tar pit.

The second option is micro-VMs (MicroVM). The Firecrackers of the world deliver a clean hardware boundary via KVM, yet in many environments they **simply cannot run**: ordinary public-cloud instances do not expose nested virtualization by default, and even when they do, running a VM inside a VM performs at the mercy of the host scheduler and the vendor's mood — unpredictable; support on ARM instances is even patchier. And the instances you bought may be exactly this kind — the early Cloud Run team was driven onto a third path precisely by the deadlock of "we must run untrusted multi-tenant code, but there is no dependable KVM on these machines."

That third path is this chapter's protagonist, gVisor: since the syscall table exposed by the host kernel is the attack surface, then **don't let the application touch it at all** — use a process running in user space to reimplement the Linux kernel's syscall semantics, so every `syscall` the application issues is hijacked into this "user-space kernel," and the host kernel permits its implementer only a tiny enumerated sliver of calls. It needs no virtualization extensions, its process model is as light as a container's, and yet it interposes an entire protocol stack between tenant and host kernel.

The fundamental contradiction of this path is thereby seeded: **the isolation strength comes from "reimplementing the kernel," and the performance risk comes from "reimplementing the kernel" just as much** — every system call must cross a real execution boundary, and every layer of the filesystem and network stack must be walked through user-space code all over again. This chapter first lays out the worldview of the paradigm (7.1), then disassembles gVisor's processes and data flows (7.2), tracks the evolution of three generations of interception platforms (7.3), and finally lands on features, performance, and security record (7.4), closing with hands-on labs and a postmortem of real vulnerabilities.

## 7.1 Core Ideas: User-Space Kernel

### Shared→Private Syscall Table

First, quantify the problem. Inside a runc container, the surface of host-kernel functionality reachable by tenant code is roughly all entries of the Linux syscall table — on the order of four to five hundred items (depending on kernel version and architecture) — plus the complexity of the whole kernel behind that table. Chapter 4 explained that subtracting with seccomp filters can shrink the table, but general-purpose workloads need so many calls that by the time you have cut enough without hurting compatibility, the remaining attack surface is still substantial.

The user-space-kernel solution is more radical: **stop subtracting from the host kernel's call table — swap in a different table**. gVisor's official security-model documentation (Architecture Guide → Security Model) condenses the design principles into two. First: the application's direct interaction with the host system API is severed by Sentry — Sentry is a kernel process running in user space that implements its own copy of the Linux syscall table, so the application's `read(2)` triggers gVisor's Go implementation of `read(2)`, and the host kernel never knows anything happened. Second: Sentry's own call surface against the host kernel is compressed into a small explicitly enumerated subset and welded shut with seccomp filters. The official enumeration of "what the sandbox can do to the host" lists only three capabilities:

1. Communicating with the Gofer process over an **already-connected socket** (Gofer is the file proxy, see 7.2);
2. Making "a minimal set of host syscalls" — not including creating new sockets (unless host-network mode is explicitly enabled), not including opening files (unless directfs is enabled, see 7.2); what remains is mainly duplicating and closing file descriptors, synchronization, timers, and signal management;
3. Reading and writing network packets on a virtual Ethernet device.

In other words, the kernel-level functionality that the host kernel exposes to user space has been translated into "sending and receiving bytes over a few already-open descriptors." By the counting methodology of the official security-track-record page (Security Track Record), of the high-impact Linux kernel vulnerabilities listed in GKE security advisories since 2016, roughly 96% are directly defended by gVisor, 4% fall into fixes synchronized into its own implementation (Patched), about 1% need external mitigation (Mitigatable), and 0% are exploitable — the sample is admittedly vendor-chosen, but the direction is unmistakable: **the attack surface shrinks from a syscall table of four hundred-odd entries to a few dozen calls plus a handful of pre-opened descriptors**.

### Memory-Safe Language Dividend

Replacing the entire syscall table means "moving" the attack surface from the host kernel into Sentry — and if Sentry were written in C, that would merely relocate the same species of vulnerability. gVisor's three engineering disciplines target exactly this (all from the official security-model documentation):

- **Sentry must be a pure-Go binary; CGo is forbidden.** Go's bounds checking, garbage collection, and concurrent memory model turn the two highest-frequency vulnerability classes of C kernels — out-of-bounds read/write and use-after-free — from "depends on manual auditing" into "rejected outright by types and runtime in most cases."
- **`unsafe` isolation.** All code that bypasses the type system may live only in files ending in `unsafe.go`; non-`unsafe` files are forbidden from importing the `unsafe` package, so auditors need only watch a small closed set of files.
- **Continuous fuzzing.** Sentry is bombarded without pause by tools such as syzkaller, and production crashes are recycled into graded test cases.

One more principle, easy to overlook, cuts the attack surface just the same: gVisor **does no passthrough** — no syscall is forwarded verbatim to the host kernel; every supported call has its own implementation. Paired with this, it deliberately **implements only general-purpose functionality**: filesystem-specific extensions, raw sockets, and the long tail of exotic ioctls are better left absent than half-done. Application compatibility is thus a deliberate sacrifice, traded for restraint in Sentry's own code size (echoing Chapter 1: the size of the attack surface is itself a security property).

### This is not a "ptrace sandbox"

The official FAQ takes pains to dispel the most common misconception. The model of a traditional ptrace sandbox (such as early syscall interceptors) is "inspect, then release": the sandbox observes the call, deems it legitimate, and hands it back to the host kernel to execute. That has two fatal flaws — a released call still executes inside the host kernel, so host vulnerabilities remain attackable; and between check and use there is a Time-of-Check to Time-of-Use (TOCTOU) race that cannot be eliminated in the presence of multiple threads. A gVisor traced thread (stub) **is never permitted to enter the host kernel to complete a call**: the syscall is intercepted, executed by Sentry itself, and the result is written back into the registers before user-space execution resumes. In lineage this is closer to User-Mode Linux — reimplementation, not inspection-and-release.

The table below sets this chapter's paradigm next to its neighboring chapters':

| Dimension | runc container (Ch. 6) | gVisor (this chapter) | MicroVM (Ch. 9) |
| --- | --- | --- | --- |
| Who implements syscall semantics | Host kernel | Sentry (user-space Go kernel) | Guest kernel (via hardware virtualization) |
| Can the app reach the host kernel directly | Yes (full call table) | No (Sentry takes over everything) | No (separated by VMX root mode) |
| Host-kernel surface exposed to the "untrusted side" | Full syscall table | A few dozen calls + pre-opened descriptors | Hypervisor ioctl (`/dev/kvm`) + emulated devices |
| Hardware prerequisite | None | None (except the KVM platform) | Virtualization extensions required |

## 7.2 gVisor Internal Architecture

### Four Processes, One Boundary

A gVisor deployment consists of processes with clearly divided duties. `runsc` is the command-line entry point of the OCI (Open Container Initiative) runtime specification; `docker`/`containerd` use it to `create`/`start` containers, and its role is equivalent to runc's (see Chapter 6), so integrating into Kubernetes is a matter of registering a RuntimeClass. The real isolation happens in the child processes it spawns:

- **Sentry**: the user-space kernel itself — a Go implementation of the Linux syscall table, a virtual filesystem (VFS), memory management, and a user-space network stack (netstack). All of the application's threads exist as "stubs" scheduled by Sentry, running in address spaces established independently per container.
- **Gofer**: a separate file-proxy process and **the sole host-side owner of the container's filesystem**. Sentry itself can do nothing against the host filesystem — its mount namespace is always empty. Historically Gofer and Sentry spoke 9P; the current default is gVisor's own lightweight protocol LISAFS, with the same RPC semantics: path resolution, opens, reads, and writes are all sent to Gofer for execution.
- **netgofer (experimental, optional)**: the network stack (netstack) always runs inside the Sentry process; the experimental switch `--netgofer` (values `off|proxy|proxy-loopback`, default `off`) brings up a sidecar network-proxy process to which Sentry's egress traffic is handed over a Unix socket for sending — what leaves the process is the channel that "opens onto the host network" itself, not netstack.
- The host kernel is always present, but it interacts only with the processes above through a minimal call surface, and each of those processes is wrapped in its own strict seccomp filter (the seccomp mechanism itself is covered in Chapter 4).

```d2
# gVisor sandbox architecture
direction: down

sandbox: gVisor sandbox {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  direction: down
  app: App threads
  sentry: Sentry\nuser-space kernel
  netd: netstack
  gofer: Gofer\nfile proxy
}

runsc: runsc\nOCI runtime
hostfs: Host kernel\nfilesystem
hostnet: Host kernel\nveth/TAP
nvidia: Host kernel\nKMD

runsc -> sandbox: creates & supervises
sandbox.app -> sandbox.sentry: syscall intercepted
sandbox.sentry -> sandbox.gofer: LISAFS/9P
sandbox.sentry <-> sandbox.netd: raw Ethernet frames
sandbox.gofer -> hostfs: openat etc.
sandbox.netd -> hostnet: I/O on pre-opened fds
sandbox.sentry -> nvidia: ioctl allowlist
```

Note that both "egress" channels in the diagram deliberately keep minimal semantics: path resolution always happens on the Gofer side, so the host kernel never sees the sandbox's directory names; on the networking side the host kernel merely sees frames "appearing on" some veth — its TCP/IP stack, netfilter, and conntrack know nothing of the connections inside the sandbox — not because they were filtered, but because those connections never existed in the host's terms of art to begin with.

### directfs: Speed vs. Boundary

Routing every single byte through "Sentry → RPC → Gofer → host call → back the same way" is obviously expensive. gVisor therefore enables directfs by default: at startup, Gofer "donates" the file descriptors of each mount point to Sentry, after which Sentry works the file tree directly using FD-based calls such as `openat(2)` and `fchownat(2)`. Safety rests on three guardrails: Sentry's seccomp filter **forces** every host `openat(2)` to carry `O_NOFOLLOW` (symlink resolution is welded shut at the filter's argument-checking layer, echoing Chapter 4's "filter by argument" capability); the usable roots are limited to the mount-point FDs donated by Gofer; and host file descriptors must not leak into the sandbox at startup. Setting `--directfs=false` reverts to the strict mode where "Gofer does everything," trading performance for a smaller Sentry capability surface. This structure — check first, then hand over a handle, and from then on honor only the handle — is the textbook transformation, from mainline two, of ambient authority into capability handles: what Sentry receives is not "the authority to access the host filesystem" but "the capability to access a designated subtree."

## 7.3 ptrace → KVM → Systrap

Everything a user-space kernel does rests on intercepting every syscall. gVisor abstracts this layer into a Platform interface (allocating address spaces, switching execution contexts, mapping memory, intercepting calls), and the three generations of implementations are three writings of that same interface.

### The ptrace Era: Cheap but Slow

The first-generation ptrace platform drives stub threads with `PTRACE_SYSEMU`: each time execution reaches a syscall instruction, the host kernel stops; the tracer Sentry wakes up, reads the registers, executes the call on the stub's behalf, and resumes with `PTRACE_SYSEMU` (or `PTRACE_SYSEMU_SINGLESTEP` while single-stepping) — the next syscall will stop again at its entry rather than being released into the host kernel. Its virtue is being **ubiquitous** — it runs anywhere ptrace works (including VMs without nested virtualization, and on ARM). Its vice is that every single syscall pays the full "trap — stop — wake the tracer — resume" round trip, with the scheduler present throughout and context-switch overhead extremely high; signal delivery likewise must be forwarded through ptrace, making latency worse still. The official platform guide's wording on this is unsparing: "the ptrace platform has high context-switch overhead; syscall-intensive applications pay a performance penalty... Systrap is almost always the better choice."

### KVM Platform: Borrowed Speed

The second-generation KVM platform (`--platform=kvm`) makes Sentry play both hypervisor (VMM) and guest: application threads run in Intel VT-x's non-root mode, the `syscall` instruction triggers a VM-Exit, and Sentry itself handles that exit in host user space and completes the call — interception becomes a "free" hardware mechanism, with no need for the host kernel scheduler at every system call. On bare metal this is the fastest path; the costs are, one, it needs `/dev/kvm`, and two, it runs straight back into the deadlock from the top of this chapter: under nested virtualization performance is unpredictable, and, as section 7.0 recounted, many environments do not provide KVM at all. (The hardware extensions themselves are covered in Chapter 8.) Another interesting corollary: under the KVM platform, Sentry's needs from the host kernel converge to a handful of control ioctls driving `/dev/kvm` plus memory-management calls, so its seccomp filter can be tightened to the most extreme degree of the three platforms — **the more sealed the interception path, the smaller Sentry's own host-facing surface**.

### Systrap: seccomp trap + shm

The third-generation Systrap platform — the default since mid-2023 — aims to "be fast inside a VM even without `/dev/kvm`." It assembles three existing weapons into one pipeline:

1. **seccomp trap.** Install a filter with the `SECCOMP_RET_TRAP` action on the stub thread: any syscall attempt is never actually executed; instead the host kernel delivers a `SIGSYS` to that thread (the semantics of the various seccomp return actions are in Chapter 4).
2. **Shared-memory bypass.** Sentry preallocates a memory region shared with the stub. The `SIGSYS` handler lifts the syscall number and arguments out of the signal context and writes them into a shared-memory ring, wakes Sentry to execute, and the result travels back through shared memory into the registers. Compared with ptrace, the host kernel scheduler no longer appears for each call.
3. **x86_64 hot-path self-rewriting.** The official Systrap release blog of April 2023 supplies the finishing touch: the signal handler recognizes the 7-byte instruction pattern `mov $nr, %eax; syscall` in application code and notifies Sentry to replace it with a `jmp *%gs:offset` trampoline — jumping straight into stub code equivalent to the signal handler, with the syscall number encoded in the trampoline's offset. The hot path thereafter skips seccomp filter evaluation and signal-stack construction; every rewritten syscall site corresponds to one offset, and no number is lost. ARM64 lacks this optimization but still benefits from the first two steps.

The complete sequence of one Systrap syscall:

```d2
# seccomp→SIGSYS→Sentry hot path (sequence → layered directed graph)
direction: down

A: App thread
K: Host kernel
S: Sentry

A -> K: "1 seccomp TRAP"
K -> A: "2 SIGSYS"
A -> S: "3 shared-memory notify"
S -> S: "4 execute syscall"
S -> A: "5 write back result"
```

Systrap uses ptrace to initialize threads, then seccomp and shared memory to run the hot path, combining the compatibility of both (no virtualization required) with an experience close to KVM on bare metal. The ptrace platform has accordingly been marked unsupported and slated for removal from the codebase.

| Dimension | ptrace | KVM | Systrap (default) |
| --- | --- | --- | --- |
| Interception mechanism | `PTRACE_SYSEMU` stop/resume | `syscall` triggers VM-Exit, Sentry acts as VMM | `SECCOMP_RET_TRAP` + SIGSYS + shared memory + jmp trampoline |
| Hardware prerequisite | None | Needs `/dev/kvm` (best on bare metal, degraded under nesting) | None |
| Host-kernel involvement per call | Full scheduling round trip | One VM-Entry/Exit | One signal delivery (further saved on the hot path) |
| Best fit | Legacy compatibility, being retired | Bare metal, extremely syscall-latency-sensitive workloads | Inside VMs, ARM, general production |
| Status | Deprecated, pending removal | Optional | Default since mid-2023 |

### Systrap Thread Initialization: ptrace Appears Only Once

Systrap's lifecycle can be summed up as "borrow ptrace at initialization, do without it entirely at runtime." According to `pkg/sentry/platform/systrap/README.md` in the gVisor repository and the April 2023 Systrap release blog, like the ptrace platform, Systrap initializes workload executor threads through the host's ptrace subsystem; these threads start as children of the main Sentry process. Initializing each stub thread does three things:

1. **Install a seccomp filter** that puts all user syscalls under a `SECCOMP_RET_TRAP` trap — the moment a worker thread attempts a syscall, the host kernel does not execute it, but delivers `SIGSYS`.
2. **Set up an alternate signal stack shared with Sentry** — not a thread-private ordinary stack, but memory both sides can access.
3. **Install the signal handlers provided by the `sysmsg` module**, covering six signals: `SIGSYS`, `SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGTRAP`, and `SIGILL`.

The third point is the easiest to skip over, yet it reveals Systrap's full scope: it does not merely intercept syscalls, it funnels every thread event that must be handed to Sentry into the signal channel. Page faults take `SIGSEGV`/`SIGBUS`, floating-point exceptions `SIGFPE`, illegal instructions `SIGILL`, breakpoints and single-stepping `SIGTRAP`, syscalls `SIGSYS`. So once the three-part initialization is complete, the worker thread enters the "execute user code normally" state: the host kernel no longer stops it per call, wakes the tracer, and resumes it; only when it hits a syscall or one of the exceptions above does the kernel, by ordinary signal-delivery rules, hand control to the `sysmsg` handler on the shared stack. ptrace disappears completely from the hot path, leaving only the one-time cost of thread creation.

This initialization also defines Systrap's real dependence on the host environment: it needs a kernel that supports seccomp filters with `SECCOMP_RET_TRAP`, supports alternate signal stacks and signal-delivery semantics, and permits ptrace at initialization; but it **does not need `/dev/kvm`**, nor does it rely on nested virtualization. It relies on the signal-delivery contract Linux exposes to user space, not some private interface — conversely, signal-frame layout and signal-stack semantics are the ABI surface where it must stay aligned with the kernel.

### Signal Frames on the Shared Stack: What One "Context Switch" Looks Like

The key to Systrap pushing the cost of "switching into the user-space kernel" far below ptrace is not that it skips signals, but that **the signal frame itself is memory shared by both sides**. The official README describes the mechanism: when the host kernel is about to run a signal handler, it creates a signal frame on the signal handler's stack holding process state — registers, FPU state, and so on; when the kernel later restores the process, it restores process state from that frame. Because this signal stack is shared with Sentry, Sentry can **directly read and modify the worker thread's state**.

Expanding that into one complete call:

1. The application thread executes a `syscall` instruction (or triggers a page fault); the seccomp filter hits `SECCOMP_RET_TRAP`, the kernel "swallows" the call, generates `SIGSYS` (or the corresponding exception signal) and prepares to enter the signal handler. The kernel now constructs the signal frame per signal-delivery rules, pushing user registers and FPU state onto the shared alternate signal stack.
2. The `sysmsg` signal handler runs on the shared stack. It writes the request — syscall number, arguments, thread identifier — into the memory region shared with Sentry (the request/response context), then wakes Sentry over shared memory via futex; the worker thread itself goes to wait.
3. Sentry wakes, reads the request from shared memory, looks up the syscall table in its own Go runtime, runs the user-space implementation (VFS, netstack, memory management), then writes the return value and any thread-state changes back to the shared context and modifies the registers in the signal frame (for example, putting the return value in the right register and adjusting the return address).
4. Sentry wakes the worker thread via futex on shared memory; the worker thread returns from waiting, the signal handler ends, and the kernel restores thread state from the signal frame — now the state already modified by Sentry — and the thread continues at the instruction after `syscall`.

Note what step 3 means: on the KVM platform Sentry needs VM-Exit and VM-Entry to read/write guest registers; on the ptrace platform reading/writing registers requires host calls such as `PTRACE_GETREGS`/`PTRACE_SETREGS` and a stop/resume round trip. Systrap turns all of that into ordinary reads and writes of one shared-memory block — **the "context switch" degrades to a memory handoff plus a wakeup**. On the hot path the host kernel bears only signal delivery (plus the scheduling involved in futex wakeups), no longer executing every step of the ptrace protocol. In Chapter 1's terms, this replaces "kernel-mediated register copying" with "state sharing over shared memory", at the price of having to maintain synchronization and ownership of that memory strictly on both sides.

### Hot-Path Rewriting: Seven Bytes Become a Trampoline Jump

Even with shared memory, the unrewritten path still evaluates the seccomp filter and has the kernel build a full signal frame before entering the signal handler on each call. The Systrap release blog calls seccomp filter overhead "not insubstantial" (and cites LWN's discussion of seccomp overhead), hence the second optimization: **since all the signal handler needs to do is notify Sentry over shared memory, why not have the worker thread jump straight to the corresponding code?**

The official blog's answer targets the most common instruction pattern on x86_64: `mov $nr, %eax; syscall`. The `mov` instruction is 5 bytes and `syscall` 2 bytes — 7 bytes in total, just enough for a `jmp *%gs:offset` trampoline jump. When the `sysmsg` signal handler first sees this instruction pattern, it notifies Sentry that the original two instructions can be replaced by a `jmp` into trampoline code; the trampoline runs the same logic as the ordinary `SIGSYS` handler — writing the request into shared memory and waking Sentry. The syscall number is not lost; it is encoded in the jump's offset — each rewritten call site therefore corresponds to a definite syscall number. The blog states explicitly that the optimization is implemented only on x86_64; at release ARM64 did not have it.

After rewriting, syscalls on the hot path no longer trigger seccomp filter evaluation or signal-frame construction; a user-space `jmp` enters the stub logic directly, leaving only shared-memory handoff and wakeup as crossing cost. Its boundaries are clear too:

- **Only this one instruction pattern is recognized**: canonical sequences emitted by compilers are recognized; hand-written assembly, dynamically generated code, or non-standard call sequences may miss, falling back to the `SIGSYS` path with semantics unaffected but without the optimization.
- **Platform-specific**: ARM64 relies on the first two steps (seccomp trap + shared memory) and is still cheaper than ptrace, but does not get the extra gain from trampoline self-rewriting.
- **Depends on writable code pages and instruction-cache coherence handling**: rewriting happens at runtime; Sentry must apply the patch under its own address-space management and ensure later execution sees the new instructions. This is a platform implementation constraint (qualitative) and does not affect application semantics.

### Systrap vs. ptrace: Switch Cost, Debuggability, Deployment Constraints

Putting the previous two subsections together lets us compare Systrap and ptrace item by item, and see why KVM still holds a place. The table below is a mechanism comparison only, with no performance numbers:

| Dimension | ptrace (`PTRACE_SYSEMU`) | Systrap (default) | KVM (reference) |
| --- | --- | --- | --- |
| Per-call interception | Host kernel stops the thread, wakes the tracer, resumes execution | seccomp trap + `SIGSYS` (cold path); hot path jumps straight into the user-space stub via the jmp trampoline | `syscall` triggers VM-Exit, Sentry handles it in user space |
| Composition of switch cost | Full ptrace stop/resume protocol + scheduling round trip; a host ptrace call on every syscall | Cold path: seccomp evaluation + kernel signal-frame construction + futex wakeup; hot path: memory handoff + futex wakeup | One VM-Exit/VM-Entry; carried by hardware on bare metal, degrades markedly under nested virtualization |
| Thread initialization | Depends on ptrace throughout | ptrace only at initialization; runtime relies on the seccomp filter and signal handling | Creates vCPUs, depends on `/dev/kvm` |
| Host-kernel visibility | Each call appears as a stop event, theoretically observable by an outer tracer, but the ptrace relationship is taken by Sentry | Signal delivery for the first call may be visible; after hot-path rewriting, the application's syscalls have **no corresponding syscall event** on the host | Host kernel sees no guest-internal syscalls, only `/dev/kvm` control |
| Debug semantics | Debugging relies on ptrace stop points; an external debugger competes with Sentry for the tracer relationship | In-application breakpoints/single-step produce `SIGTRAP`, which enters the `sysmsg` path like other exceptions and is handled by Sentry under sandbox semantics; a host `strace` attached to the worker thread sees no per-call trace | Handled by the guest kernel / Sentry's internal mechanisms |
| Deployment prerequisites | Needs ptrace; no virtualization | Needs seccomp (`SECCOMP_RET_TRAP`), an alternate signal stack, and ptrace at initialization; no virtualization, works in nested VMs and on ARM | Needs `/dev/kvm`; fastest on bare metal, unavailable or degraded under nested virtualization, in some cloud environments, and on ARM |

**Debugging and observability corollary.** The ptrace platform is slow, but its interception already manifests as visible stop events on the host, making it easier for outer tools to "see each call stopping". Systrap takes the opposite route: once on the hot path, the application's syscalls never pass through the host kernel's syscall entry at all, and the rewritten `jmp` is a thoroughly user-space instruction — on the host there is neither a syscall event nor a ptrace stop. Host-side `strace`/`perf` can only see Sentry's own host calls (futex wakeups, reads/writes on pre-opened descriptors, directfs's `openat`, etc.), not the syscall semantics of applications inside the sandbox; this is exactly the expected phenomenon of Lab 3. Debugging inside the sandbox relies on Sentry's handling of `SIGTRAP` and other signals and its simulation of the debugger interface, not on a direct connection to a host debugger.

**Deployment constraints.** The ptrace platform was historically the most "ubiquitous" — anywhere ptrace works, it runs. Systrap swaps the prerequisites for seccomp traps, a shared alternate signal stack, and signal handling — equally commonplace capabilities on modern Linux (covered by the 5.9+ minimum kernel requirement of this chapter's lab environment), and requiring no virtualization extensions. If host security policy restricts seccomp filters or signal-stack behavior, Systrap's initialization is affected; when layering seccomp on top of the container runtime, defer to official compatibility and distribution policy.

**When KVM still wins.** The official platform guide and the Systrap blog agree on the positioning: KVM on **bare metal with `/dev/kvm`** is the lowest-latency interception path, because VM-Exit/Entry is done by hardware and Sentry need not coordinate shared memory and wakeups as Systrap does; under nested virtualization KVM's VM-Exit cost rises markedly, and many cloud instances do not provide nested virtualization or `/dev/kvm` at all, making Systrap the officially recommended default. A further argument comes from section 7.3: the KVM platform's Sentry can squeeze its own host call surface to the narrowest (a handful of `/dev/kvm` control ioctls plus memory-management calls), which is better for defense in depth after "Sentry itself is compromised"; whereas Systrap's Sentry has to bear more host interactions such as signals, futexes, and directfs, so the host-side seccomp filter must be loosened slightly accordingly. When choosing a platform, weigh interception latency, available virtualization hardware, and Sentry's own host surface.

## 7.4 Features, Profile, Security

### netstack: Bypass Host Stack

netstack is gVisor's from-scratch Go implementation of the TCP/IP protocol family (TCP/UDP/ICMP, socket semantics, routing, and a usable substitute-subset of netfilter), and it always runs inside the Sentry process; the experimental netgofer sidecar merely proxies its egress channel onto the host (see 7.2). Sentry's networking demand on the host degrades to "exchanging raw Ethernet frames on one pre-opened veth/TAP descriptor," so the host kernel's network subsystem presents an essentially zero constructible surface to code inside the sandbox — an entire layer of Chapter 2's attack-surface stratification, the transport/network layer, has been carried out of the trusted base. The side effects are just as plain: all TCP state machines run in user-space Go code, and high-throughput scenarios pay in CPU and latency; the host's `ss`/conntrack/eBPF network-observability tools are blind to the sandbox's internal connections, so operational observability has to move to the sandbox side or the policy side (egress governance is covered in Chapter 15).

### nvproxy: GPU ioctl Proxy

AI-inference sandboxes cannot get around the GPU. gVisor's GPU passthrough proxy (nvproxy) is enabled with `--nvproxy`: Sentry virtualizes three kinds of device nodes inside the sandbox — `/dev/nvidiactl`, `/dev/nvidia-uvm`, and `/dev/nvidia#` — and the application's `ioctl(2)` calls on them, after their arguments are copied into Sentry's address space, are forwarded to the host's NVIDIA kernel-mode driver (KMD) — ioctls are passed through nearly verbatim, with no simulation of driver logic, which is why the official GPU documentation calls the extra overhead on GPU-bound workloads negligible.

The security cost, in exchange, is fine-grained allowlist engineering: the host seccomp filter enumerates the allowed syscall numbers and argument combinations per **driver version** supported by NVPROXY (one ABI per driver version; `runsc nvproxy list-supported-drivers` lists the current window), and any ioctl not on the list is refused by the filter outright. The official documentation unusually puts the boundary in bold: **vulnerabilities in the NVIDIA driver itself are not within nvproxy's protection** — the ioctls are, after all, forwarded verbatim into a kernel module; nor is there DMA-level validation inside the sandbox — what is passed through is the device, not hardware isolation. In other words, nvproxy preserves the shrinkage of the "tenant × host kernel" attack surface while leaving the "tenant × GPU driver" attack surface exactly where it was, **and the driver must still be updated within its security window as usual**. This also explains why nvproxy's support window is so restrained: only a few GPU microarchitecture generations, only certain driver versions, and only `compute`/`utility` capabilities granted by default.

### Snapshot & Restore: Cold Start

Because kernel state is a graph of user-space Go objects in the first place, gVisor makes **Checkpoint/Restore a first-class runtime citizen** (the mechanism is defined in the official Checkpoint/Restore documentation):

```bash
runsc checkpoint --image-path=/var/lib/gvisor/ckpt0 --leave-running <container id>
runsc create <new container id> && runsc restore --image-path=/var/lib/gvisor/ckpt0 <new container id>
```

Restore proceeds in the background by default: application execution begins as soon as the kernel state is ready, while the remaining memory pages and file data load asynchronously — whichever pages the application misses are fetched with priority (structurally the same idea as Firecracker's Demand Paging in Chapter 9), which the official documentation describes as driving down "time to first instruction." For large-model-style applications, checkpoint skips all-zero pages by default to cut snapshot size; GPU containers can automate the coordination with `cuda-checkpoint`. Clock semantics are strictly defined (`CLOCK_MONOTONIC` freezes, `CLOCK_BOOTTIME`/`CLOCK_REALTIME` jump forward), and CPU-feature differences are pinned down via the `dev.gvisor.internal.cpufeatures` annotation to guarantee restorability across machine types. For Serverless scenarios this means a process tree that has "installed dependencies, imported the model, warmed the caches" can be frozen into a file and woken in bulk per request on any node in the cluster — the cold start changes from "re-execute the initialization" to "read a snapshot file." gVisor even lets the sandboxed application **trigger a checkpoint on itself** when initialization completes (`/proc/gvisor/checkpoint` accepts writable annotations).

### Profile: Call Frequency

gVisor publishes no single overall score; the official Systrap blog gives a directional profile with four real workloads (with continuous regression in the repository's `test/benchmarks`): compile-style workloads (massive `open`/`stat`/small-file I/O) suffer both syscall and filesystem overhead and are the profile where gVisor fares worst; ffmpeg-style codec work are nearly all user-space compute and run close to native; TensorFlow CPU training sits in the middle; Redis-style high-frequency network round trips are amplified by syscall latency. The rule of thumb converges to: **CPU-bound runs near native, syscall/IO-bound slows markedly, and network throughput is traded for CPU**. For capacity planning, measure your own workload — never quote the pixel heights of anyone's blog bar chart.

### Anatomy of the High-I/O Bottleneck: Where the Time Goes

"Syscall-heavy is slow" is only the conclusion; engineering needs to answer which segment is slow and which can be cut. Along gVisor's call path, the cost of one application I/O operation consists of seven additive items (proportions vary by workload; all descriptions here are qualitative and contain no benchmark numbers):

1. **Interception and handoff**: under Systrap, the syscall is first caught by the seccomp filter; the cold path constructs a signal frame and enters the `sysmsg` handler, while the hot path is rewritten to a `jmp` trampoline leaving only shared-memory handoff and futex wakeup; either way it passes through the "worker thread → shared context → Sentry" handoff.
2. **Sentry's Go implementation**: argument validation, fd-table lookup and allocation, stepwise VFS path resolution, permission checks, netstack's TCP state machine and checksums, memory-management page-table operations — actions the host kernel used to finish in a very short path now run through Sentry's Go runtime, subject to the Go scheduler and GC.
3. **Gofer / directfs filesystem round trip**: with directfs on by default, Sentry holds the mount-point FDs donated by Gofer and can use FD-based calls such as `openat(2)` directly against the host filesystem, but each operation is still "a syscall Sentry issues to the host kernel"; with `--directfs=false` it falls back to full RPC: Sentry sends path resolution, open, read, and write requests to the Gofer in another process over LISAFS/9P, Gofer executes and serializes a reply, adding process scheduling, context switches, and data copies.
4. **Host syscall amplification**: one high-level operation inside the sandbox may correspond to several calls on the host (open→read→close, directory traversal, page mapping, futex wakeup, etc.). The host kernel bears these amplified calls and the real I/O behind them.
5. **Page faults and mapping setup**: first access to anonymous memory or a file mapping triggers a page fault; the worker thread enters the `sysmsg` path via `SIGSEGV`/`SIGBUS`, Sentry allocates and establishes the mapping, then execution resumes; in mmap-heavy, cold-start, or large-working-set scenarios this item dominates.
6. **Cross-process and cross-core scheduling**: Sentry and worker threads, Gofer and Sentry are distinct execution entities; a wakeup means the scheduler participates. Under high concurrency, multiple stubs requesting Sentry at once amplifies preemption, cache invalidation, and lock contention.
7. **The real I/O itself**: disk and network speed does not vanish; it merely moves from "the host kernel doing it for the application" to "Sentry's Go implementation issuing host calls to do it".

Laying the three typical high-I/O workloads against these cost items:

| Workload profile | Typical operation sequence | Main cost items (qualitative) | Common misjudgment |
| --- | --- | --- | --- |
| Small-file metadata-heavy (`git status`, builds, config scans) | Many `lstat`/`stat`/`openat`/`getdents`, deep paths, small files | Interception handoff + Sentry VFS path resolution and FD management; with non-directfs also Gofer RPC round trips; host-side amplification into strings of `openat`/`fstat`/`getdents` | Blaming all latency on "slow file reads", ignoring that metadata call count is the multiplier |
| High-concurrency short connections | Per request `connect`/`accept`/`read`/`write`/`close`, or a DNS resolution per request | CPU cost of netstack's user-space TCP state machine, timers, and checksums; extra handshake and TIME_WAIT for short connections; interception handoff grows with connection count; enabling experimental netgofer adds one inter-process forwarding hop on egress | Assuming replacing the host network stack means "no overhead", ignoring that the user-space stack is paid for in CPU |
| mmap-heavy / large-working-set startup | First touch page by page after `mmap`, JIT, model weights, shared-library loading | Page faults through the `sysmsg` channel + Sentry mapping setup; concurrent faults serialize inside Sentry; first-access latency stretched during background snapshot restore | Measuring only steady-state throughput, not cold start and first-access latency |

Take **small-file metadata-heavy** as an example: `git status` or a build-configuration scan walks the working tree, reading `getdents` per directory, taking `lstat` per entry, and `openat` to read contents where needed. In a native environment the host kernel completes these calls on a very short path; in gVisor every metadata call passes through item 1's interception handoff and item 2's Sentry VFS path resolution. directfs removes the Gofer round trip for "opening a file", but it cannot remove interception itself, nor Sentry's Go code that walks the path level by level, checks permissions, and allocates fd-table entries; falling back to `--directfs=false` adds one more cross-process RPC per operation. Metadata-heavy workloads are therefore extremely sensitive to call count — merging 100 `stat` calls into one directory enumeration plus one batch operation often pays off more than any parameter tuning.

Take **high-concurrency short connections** as an example: netstack always lives inside the Sentry process, and each connection's handshake, retransmission timers, flow control, and checksums all run in Go code; the host only sees Ethernet frames carried on veth/TAP (exactly what Lab 3 observes). The shorter the connection, the higher the fixed-cost share of handshake and connection setup/teardown, and this part of netstack costs more than the host kernel's stack; `--netgofer` (`off|proxy|proxy-loopback`, default `off`) only adds a sidecar boundary for "opening onto the host network" — egress traffic is handed to a proxy process over a Unix socket for sending. It does not move netstack out of Sentry; it instead adds one inter-process communication on the egress path, so it solves a boundary problem, not a performance problem, and enabling it should be based on isolation requirements and actual measurement.

Take **mmap-heavy** as an example: the mapping itself is cheap; what is expensive is touching each page for the first time. Every fault drives the worker thread into the `sysmsg` handling path; Sentry finds the corresponding VMA, allocates a physical page or fetches one from file/snapshot, updates the mapping, and modifies the signal frame so the thread retries the instruction. This is two sides of the same coin as the "demand paging" of the snapshot in section 7.4: background restore lowers "time to first instruction" but spreads the cost onto every subsequent first access. For latency-sensitive online services, a burst of first-touch faults on the read-request path is unacceptable; the working set must be warmed before serving traffic.

### Mechanism-Level Diagnostics: Breaking the Overhead into Observable Terms

When diagnosing, do not assume gVisor provides some "one-click profiling" switch; the safer approach is to generalize Lab 4's A/B method from section 7.5 to the three workload types, and observe the Sentry process itself with existing host-side tools. Concrete steps:

1. **Same workload, two runtimes in contrast.** Reuse Lab 4's statically compiled binary and `docker run --runtime=runc|runsc` comparison framework, replacing `getpid` with representative microbenchmarks: a metadata storm (looping `lstat` over the same directory tree), a short-connection loopback (repeatedly connecting and sending a small packet at fixed concurrency), and a loop that first-touches mmap pages. Record throughput and wall-clock time for each. Keep the comparison as close to real workloads as possible; it still yields only directional conclusions.
2. **Look at Sentry's host CPU instead of guessing.** Use `pidstat -p <Sentry PID> 1` or `top -p <Sentry PID>` to observe Sentry's `%usr`/`%sys`: high `%sys` means much time in host syscalls (directfs's `openat`, futex, reads/writes on pre-opened descriptors) and kernel mode; high `%usr` means time in Sentry's Go code (VFS, netstack, GC). Also watch the worker threads' CPU: if worker threads spend much time sleeping and waiting for Sentry, the bottleneck is Sentry-side; if Sentry is idle while the application is slow, turn to real I/O or the network peer.
3. **Use host `strace -c` to sample the composition of Sentry's host calls over a short window.** Sample the Sentry main process and Gofer separately for a few seconds, tallying counts and shares of `futex`, `read`/`write`, `openat`, `fstat`, `getdents`, and so on; this directly shows "amplification" and "handoff": a high `futex` share usually means frequent wakeups on both sides (syscall-heavy or concurrent contention), while high `openat`/`fstat` points at the filesystem path. Keep three caveats in mind: what it sees is **Sentry's host calls**, not the sandboxed application's syscalls; `strace` slows the traced process markedly, so it suits only short windows of relative comparison; attaching to a worker thread (stub) usually shows no per-call trace (see section 7.3's debug semantics) — the targets should be Sentry and Gofer.
4. **Use `perf stat -p <pid>` (where installed on the host) to see CPU breakdown and context switches**, distinguishing user-space compute, kernel time, and voluntary/involuntary switches; if the host has `perf top`, you can also get a rough look at Sentry's Go hot spots (Go symbol readability is limited; treat this as directional only).
5. **Measure "first access" separately.** For the same workload, compare the latency of three states: the first request in a brand-new container, the second request in the same container (pages and caches already warm), and the first request after restore from a snapshot followed by a second request. The differences roughly correspond to page-fault/cold-load cost and steady-state syscall cost. Look at snapshot restore's cold-start gain together with its first-access cost, not just "time to first instruction".
6. **Run directfs and platform on/off contrasts.** Run the same metadata workload with `--directfs=false` and default directfs; the difference is the cost of the Gofer RPC round trip. On a bare-metal machine with `/dev/kvm`, run the same syscall-heavy workload with `--platform=kvm` and `--platform=systrap`; the difference corresponds to the interception mechanisms themselves (the conclusion often reverses inside a nested VM, which is also worth recording separately).

None of these methods assumes any unverified `runsc` debug subcommand; they observe processes, CPU, and syscalls that really exist on the host, and their conclusions can cross-check one another. To confirm whether a given `runsc` version offers extra debugging/tracing entry points, check that version's `runsc --help` and the official documentation.

### Mitigating High-I/O Loads: Cut Calls First, Tune Later

Thinking in the order "reduce count → take a shorter path → use cheaper media → hide cold start" is usually more effective than merely adjusting runtime parameters:

- **Filesystem: keep directfs, cut metadata call counts.** Do not default to `--directfs=false` to "look stricter" unless the threat model truly requires that Sentry never touch the host file tree directly; its cost is one Gofer cross-process round trip per file operation. On the application side, prefer `openat(2)` with directory descriptors to avoid re-resolving paths, `fstat(2)` on an already-open descriptor instead of a path-based `stat`, caching file metadata on hot paths, avoiding repeated `stat` in loops, and merging small files or using archive formats to reduce file counts. Build systems can raise cache hit rates moderately so metadata traversal happens only on cache misses.
- **Put temporary and cache data on tmpfs.** Build intermediates, package caches, and temporary files need not persist, and should not go through the directfs/Gofer path on every read and write; tmpfs lives in memory, reducing real host filesystem operations and metadata round trips (it still goes through gVisor's interception and memory management, but without the real disk and complex filesystem paths). Note that tmpfs consumes sandbox memory, so size it against the working set.
- **Reduce mount points and path depth.** Each mount point corresponds to a Gofer/directfs boundary and a path-resolution context; deep directory trees make every path lookup re-walk multiple levels inside Sentry. Prefer shallow directories over deep nesting, and avoid repeatedly walking large directories on hot paths.
- **Batching and the real boundaries of io_uring.** Merging many small reads/writes into larger buffered ones and using vectored I/O to cut syscall counts are standard practice. But do not assume `io_uring` is a batching optimization under gVisor: this chapter's selection guidance already lists `io_uring` among the kernel features Sentry deliberately does not implement, and applications depending on it may simply be incompatible under runsc; check the corresponding release's official compatibility matrix before adopting it. Likewise, for zero-copy paths such as `splice`/`sendfile`, first confirm whether Sentry implements them, then replace "assuming kernel acceleration" with "cutting calls".
- **Network: reuse long connections, avoid short-connection storms.** For high-concurrency short-connection workloads, the most effective fix is usually to move the application to keep-alive long connections, connection pools, or HTTP/2/gRPC multiplexing, turning "a handshake, a connection setup, and a close per request" into "connect occasionally, reuse continuously". Also cache DNS results to avoid triggering resolution on every request, and merge or batch requests on the client side to amortize syscalls per request. Enable `--netgofer` only when a stricter egress boundary is needed, and include its extra cross-process forwarding in the latency budget.
- **Memory: warm the working set, bound fault concurrency.** Actively touch hot pages (read or write a page) before serving traffic so first-touch faults leave the request path; avoid triggering tens of thousands of first-touch faults at once during high concurrency, batching warmup with a fixed worker pool when necessary. For snapshot restore, let background loading pull the hot pages in before shifting traffic, or bake a "one-time warmup" into the snapshot build process (finish initialization and touch hot pages before checkpointing).
- **Concurrency and scheduling: do not run syscall-heavy work with unbounded concurrency.** Sentry is the user-space kernel shared by all stubs; too many concurrent small syscalls turn into contention on shared-memory rings, fd tables, netstack locks, and the Go scheduler. A fixed worker count and moderate backpressure on batch jobs usually raise throughput more than adding more concurrency.
- **Snapshots: shorten cold start, but do not offset the steady-state syscall tax.** checkpoint/restore skips initialization and dependency loading and is very valuable for Serverless cold start, but it does not change the fact that every steady-state syscall still passes through Sentry. For I/O-heavy long-running services, treat snapshots as a "cold-start optimization", not a "performance optimization", and keep doing the call reductions above.

A concise priority table:

| Workload type | First priority | Second priority | Avoid |
| --- | --- | --- | --- |
| Small-file metadata-heavy | Keep directfs; cut `stat`/`open` counts and path depth | tmpfs for build caches and temp files; application-level metadata caching | Default `--directfs=false`; repeated `stat` in hot loops |
| High-concurrency short connections | Long connections / connection pools / multiplexing; DNS caching | Batch requests; bound connection-setup concurrency | A new connection per request; needlessly enabling `--netgofer` |
| mmap-heavy / cold start | Warm the working set before serving; touch hot pages before snapshotting | Bound concurrent faults; warm up in batches | Treating snapshots as steady-state acceleration; ignoring first-access latency |
| Mixed I/O | Refactor to "cut calls" first, then localize via mechanism-level diagnostics | Compare runc/runsc and directfs/platform switches | Quoting public bar charts for capacity commitments |

These recommendations all follow one principle: gVisor's cost is roughly proportional to the **number of boundary crossings**, and the most valuable engineering work is to amortize each crossing over more useful work — precisely the "make isolation cost a measurable design constraint" from Chapter 1, and why selection should put a workload's syscall profile ahead of its average throughput score.

## 7.5 Lab: runsc, Who Executes

Environment requirements: Ubuntu 24.04, Linux 6.8+ (gVisor's minimum is 5.9), Docker CE; x86_64 or ARM64; the host needs no virtualization support at all. Root is required (for the installation and observation stages).

### Lab 1: Install + Docker

```bash
#!/usr/bin/env bash
# ch07_install_runsc.sh —— install runsc and wire it into Docker (official apt channel)
set -euo pipefail
sudo apt-get update
sudo apt-get install -y apt-transport-https ca-certificates curl gnupg
curl -fsSL https://gvisor.dev/archive.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
  | sudo tee /etc/apt/sources.list.d/gvisor.list > /dev/null
sudo apt-get update
sudo apt-get install -y runsc   # if Docker is already installed, the apt package writes the runtime configuration automatically
sudo systemctl restart docker
docker run --rm --runtime=runsc hello-world
```

The expected output is identical to runc's (including the `Hello from Docker!` line) — which is exactly gVisor's design goal: transparent to tenants. The deb package installed via apt places the runsc binary at `/usr/bin/runsc` and writes the Docker runtime configuration automatically; if the runtime does not appear, first run the official command `sudo runsc install`, and only if you truly must write the configuration by hand edit `/etc/docker/daemon.json` and restart (note: `/usr/local/bin/runsc` is the tarball installation path; an apt installation should point to `/usr/bin/runsc`):

```json
{
  "runtimes": {
    "runsc": {
      "path": "/usr/bin/runsc"
    }
  }
}
```

Production tip: **do not** make runsc the global default runtime; select it per need via `--runtime` or a Kubernetes RuntimeClass (details in Chapter 16).

### Lab 2: Kernel Strings, Topology

```bash
#!/usr/bin/env bash
set -euo pipefail
echo "== runc container =="
docker run --rm --runtime=runc alpine:latest uname -r
echo "== runsc container =="
docker run --rm --runtime=runsc alpine:latest uname -r
```

A runc container prints exactly the host kernel's version; a runsc container prints the compatibility version string served by Sentry (long fixed at `4.4.0` historically; the exact value varies with the runsc version). Now look at the process topology — a runc container runs `sh`/`node` itself, while on the gVisor host side:

```bash
docker run -d --name gv-demo --runtime=runsc alpine:latest sleep 600
docker top gv-demo          # the PID shown for the container is actually the Sentry process
pgrep -a 'runsc' | grep -v containerd   # you can see the division-of-labor processes such as sentry and gofer
```

### Lab 3: Syscall Visibility

```bash
#!/usr/bin/env bash
# keep making egress requests inside the runsc container while strace on the host observes that container's PID
set -euo pipefail
docker run -d --name gv-net --runtime=runsc alpine:latest \
  sh -c 'while true; do wget -qO- https://example.com >/dev/null 2>&1 || true; sleep 2; done'
PID=$(docker inspect -f '{{.State.Pid}}' gv-net)
timeout 8 sudo strace -f -p "$PID" -e trace=network,read,write -qq 2>&1 | head -n 30 || true
docker rm -f gv-net
```

Expected output: only `sendto`/`recvfrom`/`read`/`write` on **already existing** descriptors (frame shuffling on the veth device), and **no** `socket()`, no `connect()`, and no name query triggered by a `getaddrinfo` for `example.com` — the domain resolution and the TCP handshake happen entirely inside Sentry's user-space code, and the host kernel has no object in which to record them. (On some platform versions Sentry itself occupies the ptrace subsystem and the attach may fail; in that case switch to `sudo ls -l /proc/$PID/fd` and observe: Sentry holds a single-digit number of descriptors — the Gofer socket, the veth, the log — not a connection list.) Symmetrically, the syscall table that `strace` sees *inside* the sandbox is also a view implemented and fed to it by Sentry; you cannot use it to prove that the host kernel executed anything.

### Lab 4: `getpid(2)` Microbench

```c
/* getpid_bench.c —— measure getpid(2) syscall throughput; order-of-magnitude reference only, do not treat as a product benchmark
 * Note: glibc (>=2.25) caches the PID in user space, so getpid() no longer
 * traps into the kernel; you must issue the syscall directly with syscall(2),
 * otherwise both groups would only measure a user-space function
 * Build (on the host, needs gcc): gcc -O2 -static -o /tmp/getpid_bench getpid_bench.c
 * Statically linked, it runs directly inside a musl container */
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int main(void) {
    struct timespec t0, t1;
    long n = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) { perror("clock_gettime"); return 1; }
    do {
        for (int i = 0; i < 1000; i++) {
            if (syscall(SYS_getpid) == -1) { perror("syscall(SYS_getpid)"); return 1; }
        }
        n += 1000;
        if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) { perror("clock_gettime"); return 1; }
    } while (t1.tv_sec - t0.tv_sec < 3);
    double s = (double)(t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("%ld calls in %.2fs -> %.0f calls/s\n", n, s, n / s);
    return 0;
}
```

```bash
#!/usr/bin/env bash
set -euo pipefail
gcc -O2 -static -o /tmp/getpid_bench getpid_bench.c
for RT in runc runsc; do
  printf '%-6s ' "$RT"
  docker run --rm --runtime="$RT" -v /tmp/getpid_bench:/bench:ro alpine:latest /bench
done
```

Expected magnitude: the `runsc` group's calls/s is markedly below the `runc` group's (under runc, `getpid` is one cheap syscall of the host kernel; under runsc it walks the full interception path of section 7.3). The official Systrap blog's comparison shows: under the ptrace platform this kind of single-call round trip is slow enough to be unbearable for applications; Systrap narrows the gap dramatically but is still far from native — **use your own measured values for capacity planning**; this lab exists only so you can measure with your own hands what "each syscall pays one extra boundary crossing" means in numbers.

### Lab 5: Checkpoint/Restore

```bash
#!/usr/bin/env bash
# Docker integration path: checkpoint pauses and stops the container; restore resumes the same container
set -euo pipefail
docker run -d --name gv-ckpt --runtime=runsc busybox:latest \
  sh -c 'i=0; while true; do i=$((i+1)); echo "tick $i"; sleep 2; done'
sleep 9
docker checkpoint create gv-ckpt snap1
docker start --checkpoint snap1 gv-ckpt
sleep 5
docker logs --tail 5 gv-ckpt
docker rm -f gv-ckpt
```

Expected output (illustrative): the `tick` sequence **increments continuously across the snapshot** (e.g. `tick 4/5/6` followed by `tick 8/9/10`), neither rolling back nor resetting — the variable `i` is restored verbatim as application memory inside the Sentry snapshot; and the remaining duration of `sleep(2)` resumes under the frozen-`CLOCK_MONOTONIC` semantics. This is the minimal prototype of section 7.4's "warm up once, wake anywhere." Raw `runsc checkpoint/restore` additionally allows restoring into a new container; the Docker layer currently requires the same container (see the compatibility subsection of the official documentation).

## 7.6 CVE-2024-0132: Symlink

**Timeline** (from the NVIDIA security bulletin, GitHub Security Advisory `GHSA-mjjw-553x-87pq`, and the Wiz research article):

- 2024: the security firm Wiz disclosed a Time-of-Check to Time-of-Use (TOCTOU) vulnerability in NVIDIA Container Toolkit (NCT) versions 1.16.1 and earlier, numbered CVE-2024-0132, rated Critical.
- September–October 2024: NVIDIA published the security bulletin; the fix shipped with NCT 1.16.2 (fixed alongside it: CVE-2024-0133, where a crafted image could create empty files on the host filesystem — a data-integrity issue; users of the CDI path are unaffected; later, 1.17.0 fixed CVE-2024-0134, a residual of the same class in which a crafted image again created unauthorized files on the host).
- gVisor's official security-track-record page lists CVE-2024-0132 as Patched and explicitly notes that "the defect occurred outside the container sandbox boundary," affecting "open-source container stacks that use GPUs."

**Root-cause mechanism**. NCT's traditional mode of operation is a host-side prestart hook: running as root, it reads **directory contents from the untrusted container image** and mounts/copies NVIDIA driver libraries and device nodes onto paths specified in the container. The trouble sits between the "check" and the "use": a malicious image pre-places a symlink at the target path of a driver file; the hook checks the path, then — after the path has been swapped for a symlink within the race window — follows it while reading and writing. A root process on the host, directed by container contents, performs file operations on arbitrary host paths, yielding unauthorized access to host files and potentially further privilege escalation. In the language of Chapter 1, this is a textbook **Confused Deputy**: a hook wielding the host root's ambient authority accepted instructions from a low-privilege input (a path inside the image).

**Relationship to gVisor**. The vulnerability lives neither in Sentry's code nor in Gofer's code, but in the **assembly step** that "hands the GPU into the sandbox" — an environment using the nvidia-container-runtime shim + runsc is affected just the same: gVisor isolates the container's **runtime**, whereas the hook executes in the host's full-authority context **before startup**, at a time when the sandbox does not yet exist. The structural response from the gVisor camp is exactly the section-7.4 nvproxy + CDI route: device opens happen inside the sandbox (Sentry virtual device nodes + an ioctl allowlist), and symlink operations on library files are placed by runsc **inside the sandbox** via CDI's `createContainer` hook — the assembly steps that need host root keep getting shorter.

**Lessons**. First, when drawing the threat model, the boundary must not stop at the sandbox's process group: every assembly, cleanup, and log-collection process that "touches tenant-controlled data with host privileges" belongs in the trusted computing base (TCB) — in Chapter 2's attack-surface stratification this is the "surrounding runtime tooling" layer, the easiest one to miss. Second, the line of defense degrades from "the hook itself judges whether a path is trustworthy" to "host root never follows a symlink from the image / never acts on paths according to image contents" — yet another instance of the capability paradigm in practice (what does the work is a process explicitly granted a narrow capability, not a full-authority deputy).

**Recent developments**. The user-space kernel's own code volume is, in the end, a new attack surface, and between the second half of 2026 and year's end two independent incidents with different root causes emerged. **The first** concerns Gofer's device-passthrough surface: `CVE-2026-96812` / `GHSA-3chr-j932-q9pc`, recorded in the GitHub Advisory Database on September 25, 2026 — an attacker pre-places a `/dev/cuse` device node in the container image, Gofer passes that character device through to the container, a host device is registered via CUSE and its unrestricted ioctls rewrite the memory of a root-privileged udev helper process, yielding host root; the fix recorded in the GHSA is commit `573a9e73cf844f`. **The second** is a four-defect chained escape published on December 8, 2026 by the Xint team of Theori (researcher Taisic Yun); it does not involve `/dev/cuse` but chains a use-after-free in systrap shared memory (#18072), an unchecked `clone()` return value used as the new stub's PID (#18073), dual ownership of a seccomp listener FD (#18074), and DirectFS's "open first, check type later" leading to reuse of a host block-device FD (#15597); affected versions are `release-20261019.0`–`release-20261109.0`, with fixes landing in `release-20261116.0` (#15597) and `release-20261130.0` (#18072–18074), while a fifth defect report that bypasses #15597 remains in vendor coordination. The two incidents' root causes fall into two classes: the former is the **device-passthrough surface** (Gofer handed the sandbox a character device it should never have), the latter **shared-memory and file-descriptor lifetime assumptions** (UAF, unchecked return value, FD dual ownership and reuse). A complete exploitation-chain teardown belongs to the offense-defense postmortems of Chapter 20; the lesson taken here is only this: **"a smaller attack surface than the kernel" is not "zero attack surface" — only update discipline for Sentry/Gofer held to the same standard as for the host kernel earns the benefits it brings**.

## Trade-offs and Selection Guidance

| Decision factor | runc + seccomp hardening (Ch. 6) | gVisor (this chapter) | Firecracker-style MicroVM (Ch. 9) |
| --- | --- | --- | --- |
| Host-kernel exposure | Full call table (trimmable) | A few dozen calls + pre-opened FDs | `/dev/kvm` + minimal device model |
| Hardware dependency | None | None (Systrap by default) | KVM / nested virtualization required |
| Kernel compatibility (eBPF, io_uring, raw sockets, nested containers) | Complete | Deliberate subset, with much missing | Complete inside the guest |
| Syscall-intensive workloads | Fastest | Significant overhead | Near native, but with an extra VM layer |
| Snapshot/warm-start engineering | Needs CRIU; brittle | First-class runtime feature, incl. GPU / background loading | Mature solution, see Chapter 9 |
| GPU | NCT hook route (see the lesson in 7.6) | nvproxy allowlist proxy | Not natively supported; alternative routes in Chapter 9 |
| Extra per-instance footprint | Runtime is a transient process, negligible | One resident Sentry/Gofer per sandbox, growing with in-sandbox load | Official figure: <5 MiB per instance |
| Typical profile | Semi-trusted internal workloads | Multi-tenant untrusted code where KVM is unavailable, AI Agent/code execution, Serverless needing fast restore | Strong-isolation multi-tenancy where bare metal/KVM is available |

**When to use gVisor**: you run untrusted code and either (a) KVM is unavailable or nested-virtualization performance is uncontrollable, or (b) you refuse to give up the container ecosystem of networking/storage/orchestration (OCI, CNI, RuntimeClass reused directly) in exchange for strong isolation, or (c) snapshot-restore is your core business model. Google Cloud Run and GKE's gVisor RuntimeClass are the footnote to (a)+(b); the wide adoption across AI Agent code-execution sandboxes is (c). **When not to use it**: your workloads depend on kernel features Sentry does not implement (io_uring, `perf_event_open(2)`-class observability, nested containers, heavy custom ioctl) — check the official compatibility matrix before you commit; for CPU-bound workloads where KVM is available, the MicroVM boundary is cleaner; and for fully trusted internal workloads, hardened runc suffices — no need to pay the syscall tax for isolation (the selection decision tree converges in Chapter 17).

## Chapter Summary

- The essence of the user-space kernel is **swapping the table, not trimming it**: Sentry reimplements the Linux syscall table, VFS, and netstack in Go, so the application never reaches the host kernel; Sentry itself is welded by seccomp into the minimal surface of "byte shuffling on pre-opened descriptors" (echoing mainline one: on the isolation spectrum, a species of its own, between containers and MicroVMs).
- The trusted base is decomposed into the runsc / Sentry / Gofer process group (plus the optional experimental netgofer sidecar for the egress channel); Gofer holds sole host-side ownership of the container filesystem; directfs strikes the default compromise between performance and boundary with "FD donation + `O_NOFOLLOW` enforcement" — the confused deputy is converted into a capability handle (mainline two).
- The interception platform evolved from ptrace's full-length scheduling round trips, to KVM borrowing a hardware virtual machine (bare-metal only), to Systrap's seccomp trap + shared memory + x86_64 jmp trampoline — the last making strong isolation cheap, for the first time, in virtualization-free environments (ARM included).
- The performance profile collapses to one line: overhead ≈ syscall frequency × per-crossing cost; on features, nvproxy allowlist-proxies GPU ioctls and honestly marks its boundary, and checkpoint/restore is the runtime-level answer to reusing Serverless cold starts.
- CVE-2024-0132 reminds us that the weakest point of the isolation narrative often lies in the assembly toolchain **outside** the sandbox boundary; and the chained-vulnerability research of late 2026 reminds us that the user-space kernel itself demands strict update and shrinkage discipline.

Next chapter preview: Systrap showed we can run without virtualization, but the KVM platform's VM-Exit and Firecracker's entire product rest on hardware virtualization extensions — in Chapter 8 we cover VT-x/AMD-V root mode, EPT/NPT two-level page tables, and the KVM user-space API in one pass, laying the base map for the micro-VM chapters that follow.

## Further Reading

- **gVisor official security-model documentation** (gvisor.dev/docs/architecture_guide/security/): the primary source for the two design principles, the three-way enumeration of the sandbox's capabilities against the host, and the `unsafe.go` engineering discipline.
- **Systrap release blog** (Konstantin Bogomolov, gvisor.dev/blog/2023-04-28/systrap-release/): the original account of `SECCOMP_RET_TRAP`, shared memory, and the `jmp *%gs:offset` self-rewriting, with comparisons across compile/ffmpeg/TensorFlow/Redis workloads.
- **gVisor platform guide and performance guide** (gvisor.dev/docs/architecture_guide/platforms/, .../performance/): the `Platform` interface abstraction, the three-platform trade-off, and the official analytical framework for syscall overhead.
- **"Containing a Real Vulnerability" blog** (gvisor.dev/blog/2020-09-18/): the firsthand case of a real Sentry vulnerability being contained under seccomp defense-in-depth — the exemplar of mainline three, "containment."
- **Directfs blog** (gvisor.dev/blog/2023-06-27/directfs/): the design reasoning behind FD donation and `O_NOFOLLOW` enforcement; the full background for section 7.2.
- **NVIDIA Container Toolkit security bulletin and GHSA-mjjw-553x-87pq**, **Wiz's CVE-2024-0132 deep-dive article** (wiz.io/blog/nvidia-ai-vulnerability-deep-dive-cve-2024-0132): the complete exploitation mechanism of the assembly-toolchain TOCTOU and the fix version line.
- **User-Mode Linux** (Jeff Dike, 2001, USENIX 5th Annual Linux Showcase & Conference / Ottawa Linux Symposium): the historical source showing the user-space kernel is not a new species; read against the lineage argument in section 7.1.
- **gVisor Checkpoint/Restore documentation** (gvisor.dev/docs/user_guide/checkpoint_restore/): the authoritative definition of background restore, zero-page exclusion, CPU-feature pinning, and `cuda-checkpoint` coordination.

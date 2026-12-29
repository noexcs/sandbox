# Chapter 7 User-Space Kernels and Syscall Interception — A Deep Dive into gVisor

> **Learning objectives**:
>
> 1. Explain how the user-space kernel paradigm cuts the host kernel's attack surface without any reliance on hardware virtualization.
> 2. Break down gVisor's division of labor among processes (runsc / Sentry / Gofer) and trace the complete path of a single syscall from application thread into the user-space kernel and back.
> 3. Compare the mechanisms, hardware prerequisites, and performance costs of the ptrace, KVM, and Systrap syscall-interception platforms, and explain why the default platform was migrated.
> 4. Assess the engineering boundaries of gVisor's applicability under GPU passthrough, snapshot/restore, and its real performance profile, and independently carry out a runsc deployment plus a syscall-visibility comparison experiment.

## 7.0 Opening: Holding Untrusted Code on Public Clouds Without KVM

Picture yourself as the kernel-team lead of a Serverless platform. Tenants submit arbitrary code — Python scripts, compiled artifacts, unaudited Agent-generated programs — and the platform must isolate them from one another and from the host, all on a fleet of shared, commodity virtual machines. Your options look like two, and neither is satisfying.

The first option is containers. Chapter 6 already delivered the verdict: a runc container has no kernel of its own, so tenant code faces the host kernel's complete syscall table directly, and one kernel vulnerability is one escape — in CVE-2024-21626 a single leaked file descriptor was enough for a container to turn around and enslave its host. Tightening seccomp filters can shrink the call surface, but at the price of compatibility collapsing in piece after piece, and the filters themselves become a maintenance tar pit.

The second option is micro-VMs (MicroVM). The Firecrackers of the world deliver a clean hardware boundary via KVM, yet in many environments they **simply cannot run**: ordinary public-cloud instances do not expose nested virtualization by default, and even when they do, running a VM inside a VM performs at the mercy of the host scheduler and the vendor's mood — unpredictable; support on ARM instances is even patchier. And the instances you bought may be exactly this kind — the early Cloud Run team was driven onto a third path precisely by the deadlock of "we must run untrusted multi-tenant code, but there is no dependable KVM on these machines."

That third path is this chapter's protagonist, gVisor: since the syscall table exposed by the host kernel is the attack surface, then **don't let the application touch it at all** — use a process running in user space to reimplement the Linux kernel's syscall semantics, so every `syscall` the application issues is hijacked into this "user-space kernel," and the host kernel permits its implementer only a tiny enumerated sliver of calls. It needs no virtualization extensions, its process model is as light as a container's, and yet it interposes an entire protocol stack between tenant and host kernel.

The fundamental contradiction of this path is thereby seeded: **the isolation strength comes from "reimplementing the kernel," and the performance risk comes from "reimplementing the kernel" just as much** — every system call must cross a real execution boundary, and every layer of the filesystem and network stack must be walked through user-space code all over again. This chapter first lays out the worldview of the paradigm (7.1), then disassembles gVisor's processes and data flows (7.2), tracks the evolution of three generations of interception platforms (7.3), and finally lands on features, performance, and security record (7.4), closing with hands-on labs and a postmortem of real vulnerabilities.

## 7.1 The Core Ideas of User-Space Kernels

### Turning the syscall table from "shared" to "private"

First, quantify the problem. Inside a runc container, the surface of host-kernel functionality reachable by tenant code is roughly all entries of the Linux syscall table — on the order of four to five hundred items (depending on kernel version and architecture) — plus the complexity of the whole kernel behind that table. Chapter 4 explained that subtracting with seccomp filters can shrink the table, but general-purpose workloads need so many calls that by the time you have cut enough without hurting compatibility, the remaining attack surface is still substantial.

The user-space-kernel solution is more radical: **stop subtracting from the host kernel's call table — swap in a different table**. gVisor's official security-model documentation (Architecture Guide → Security Model) condenses the design principles into two. First: the application's direct interaction with the host system API is severed by Sentry — Sentry is a kernel process running in user space that implements its own copy of the Linux syscall table, so the application's `read(2)` triggers gVisor's Go implementation of `read(2)`, and the host kernel never knows anything happened. Second: Sentry's own call surface against the host kernel is compressed into a small explicitly enumerated subset and welded shut with seccomp filters. The official enumeration of "what the sandbox can do to the host" lists only three capabilities:

1. Communicating with the Gofer process over an **already-connected socket** (Gofer is the file proxy, see 7.2);
2. Making "a minimal set of host syscalls" — not including creating new sockets (unless host-network mode is explicitly enabled), not including opening files (unless directfs is enabled, see 7.2); what remains is mainly duplicating and closing file descriptors, synchronization, timers, and signal management;
3. Reading and writing network packets on a virtual Ethernet device.

In other words, the kernel-level functionality that the host kernel exposes to user space has been translated into "sending and receiving bytes over a few already-open descriptors." By the counting methodology of the official security-track-record page (Security Track Record), of the high-impact Linux kernel vulnerabilities listed in GKE security advisories since 2016, roughly 96% are directly defended by gVisor, 4% fall into fixes synchronized into its own implementation (Patched), about 1% need external mitigation (Mitigatable), and 0% are exploitable — the sample is admittedly vendor-chosen, but the direction is unmistakable: **the attack surface shrinks from a syscall table of four hundred-odd entries to a few dozen calls plus a handful of pre-opened descriptors**.

### The dividend of a memory-safe language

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

## 7.2 The Full Panorama of gVisor's Internal Architecture

### Four processes, each guarding one trust boundary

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

### directfs: the default compromise between performance and boundary

Routing every single byte through "Sentry → RPC → Gofer → host call → back the same way" is obviously expensive. gVisor therefore enables directfs by default: at startup, Gofer "donates" the file descriptors of each mount point to Sentry, after which Sentry works the file tree directly using FD-based calls such as `openat(2)` and `fchownat(2)`. Safety rests on three guardrails: Sentry's seccomp filter **forces** every host `openat(2)` to carry `O_NOFOLLOW` (symlink resolution is welded shut at the filter's argument-checking layer, echoing Chapter 4's "filter by argument" capability); the usable roots are limited to the mount-point FDs donated by Gofer; and host file descriptors must not leak into the sandbox at startup. Setting `--directfs=false` reverts to the strict mode where "Gofer does everything," trading performance for a smaller Sentry capability surface. This structure — check first, then hand over a handle, and from then on honor only the handle — is the textbook transformation, from mainline two, of ambient authority into capability handles: what Sentry receives is not "the authority to access the host filesystem" but "the capability to access a designated subtree."

## 7.3 The Evolution of Syscall Interception Platforms: ptrace → KVM → Systrap

Everything a user-space kernel does rests on intercepting every syscall. gVisor abstracts this layer into a Platform interface (allocating address spaces, switching execution contexts, mapping memory, intercepting calls), and the three generations of implementations are three writings of that same interface.

### The ptrace era: cheap to have, slow to run

The first-generation ptrace platform drives stub threads with `PTRACE_SYSEMU`: each time execution reaches a syscall instruction, the host kernel stops; the tracer Sentry wakes up, reads the registers, executes the call on the stub's behalf, and resumes with `PTRACE_SYSEMU` (or `PTRACE_SYSEMU_SINGLESTEP` while single-stepping) — the next syscall will stop again at its entry rather than being released into the host kernel. Its virtue is being **ubiquitous** — it runs anywhere ptrace works (including VMs without nested virtualization, and on ARM). Its vice is that every single syscall pays the full "trap — stop — wake the tracer — resume" round trip, with the scheduler present throughout and context-switch overhead extremely high; signal delivery likewise must be forwarded through ptrace, making latency worse still. The official platform guide's wording on this is unsparing: "the ptrace platform has high context-switch overhead; syscall-intensive applications pay a performance penalty... Systrap is almost always the better choice."

### The KVM platform: borrowing speed from hardware virtualization

The second-generation KVM platform (`--platform=kvm`) makes Sentry play both hypervisor (VMM) and guest: application threads run in Intel VT-x's non-root mode, the `syscall` instruction triggers a VM-Exit, and Sentry itself handles that exit in host user space and completes the call — interception becomes a "free" hardware mechanism, with no need for the host kernel scheduler at every system call. On bare metal this is the fastest path; the costs are, one, it needs `/dev/kvm`, and two, it runs straight back into the deadlock from the top of this chapter: under nested virtualization performance is unpredictable, and, as section 7.0 recounted, many environments do not provide KVM at all. (The hardware extensions themselves are covered in Chapter 8.) Another interesting corollary: under the KVM platform, Sentry's needs from the host kernel converge to a handful of control ioctls driving `/dev/kvm` plus memory-management calls, so its seccomp filter can be tightened to the most extreme degree of the three platforms — **the more sealed the interception path, the smaller Sentry's own host-facing surface**.

### Systrap: seccomp trap + shared memory + self-rewriting trampoline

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

## 7.4 Advanced Features, Performance Profile, and Security Record

### netstack: a complete bypass of the host network stack

netstack is gVisor's from-scratch Go implementation of the TCP/IP protocol family (TCP/UDP/ICMP, socket semantics, routing, and a usable substitute-subset of netfilter), and it always runs inside the Sentry process; the experimental netgofer sidecar merely proxies its egress channel onto the host (see 7.2). Sentry's networking demand on the host degrades to "exchanging raw Ethernet frames on one pre-opened veth/TAP descriptor," so the host kernel's network subsystem presents an essentially zero constructible surface to code inside the sandbox — an entire layer of Chapter 2's attack-surface stratification, the transport/network layer, has been carried out of the trusted base. The side effects are just as plain: all TCP state machines run in user-space Go code, and high-throughput scenarios pay in CPU and latency; the host's `ss`/conntrack/eBPF network-observability tools are blind to the sandbox's internal connections, so operational observability has to move to the sandbox side or the policy side (egress governance is covered in Chapter 15).

### nvproxy: GPU ioctl proxying and the boundary it states honestly

AI-inference sandboxes cannot get around the GPU. gVisor's GPU passthrough proxy (nvproxy) is enabled with `--nvproxy`: Sentry virtualizes three kinds of device nodes inside the sandbox — `/dev/nvidiactl`, `/dev/nvidia-uvm`, and `/dev/nvidia#` — and the application's `ioctl(2)` calls on them, after their arguments are copied into Sentry's address space, are forwarded to the host's NVIDIA kernel-mode driver (KMD) — ioctls are passed through nearly verbatim, with no simulation of driver logic, which is why the official GPU documentation calls the extra overhead on GPU-bound workloads negligible.

The security cost, in exchange, is fine-grained allowlist engineering: the host seccomp filter enumerates the allowed syscall numbers and argument combinations per **driver version** supported by NVPROXY (one ABI per driver version; `runsc nvproxy list-supported-drivers` lists the current window), and any ioctl not on the list is refused by the filter outright. The official documentation unusually puts the boundary in bold: **vulnerabilities in the NVIDIA driver itself are not within nvproxy's protection** — the ioctls are, after all, forwarded verbatim into a kernel module; nor is there DMA-level validation inside the sandbox — what is passed through is the device, not hardware isolation. In other words, nvproxy preserves the shrinkage of the "tenant × host kernel" attack surface while leaving the "tenant × GPU driver" attack surface exactly where it was, **and the driver must still be updated within its security window as usual**. This also explains why nvproxy's support window is so restrained: only a few GPU microarchitecture generations, only certain driver versions, and only `compute`/`utility` capabilities granted by default.

### Snapshot and restore: a multiplexer for Serverless cold starts

Because kernel state is a graph of user-space Go objects in the first place, gVisor makes **Checkpoint/Restore a first-class runtime citizen** (the mechanism is defined in the official Checkpoint/Restore documentation):

```bash
runsc checkpoint --image-path=/var/lib/gvisor/ckpt0 --leave-running <container id>
runsc create <new container id> && runsc restore --image-path=/var/lib/gvisor/ckpt0 <new container id>
```

Restore proceeds in the background by default: application execution begins as soon as the kernel state is ready, while the remaining memory pages and file data load asynchronously — whichever pages the application misses are fetched with priority (structurally the same idea as Firecracker's Demand Paging in Chapter 9), which the official documentation describes as driving down "time to first instruction." For large-model-style applications, checkpoint skips all-zero pages by default to cut snapshot size; GPU containers can automate the coordination with `cuda-checkpoint`. Clock semantics are strictly defined (`CLOCK_MONOTONIC` freezes, `CLOCK_BOOTTIME`/`CLOCK_REALTIME` jump forward), and CPU-feature differences are pinned down via the `dev.gvisor.internal.cpufeatures` annotation to guarantee restorability across machine types. For Serverless scenarios this means a process tree that has "installed dependencies, imported the model, warmed the caches" can be frozen into a file and woken in bulk per request on any node in the cluster — the cold start changes from "re-execute the initialization" to "read a snapshot file." gVisor even lets the sandboxed application **trigger a checkpoint on itself** when initialization completes (`/proc/gvisor/checkpoint` accepts writable annotations).

### Performance profile: in one line, "watch the call frequency"

gVisor publishes no single overall score; the official Systrap blog gives a directional profile with four real workloads (with continuous regression in the repository's `test/benchmarks`): compile-style workloads (massive `open`/`stat`/small-file I/O) suffer both syscall and filesystem overhead and are the profile where gVisor fares worst; ffmpeg-style codec work are nearly all user-space compute and run close to native; TensorFlow CPU training sits in the middle; Redis-style high-frequency network round trips are amplified by syscall latency. The rule of thumb converges to: **CPU-bound runs near native, syscall/IO-bound slows markedly, and network throughput is traded for CPU**. For capacity planning, measure your own workload — never quote the pixel heights of anyone's blog bar chart.

## 7.5 Hands-On Lab: Deploy runsc and See "Who Is Executing Syscalls"

Environment requirements: Ubuntu 24.04, Linux 6.8+ (gVisor's minimum is 5.9), Docker CE; x86_64 or ARM64; the host needs no virtualization support at all. Root is required (for the installation and observation stages).

### Lab 1: Installation and Docker integration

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

### Lab 2: Kernel version strings and process topology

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

### Lab 3: Syscall visibility — the host kernel really sees nothing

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

### Lab 4: A `getpid(2)` microbenchmark — turning overhead into a number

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

### Lab 5: checkpoint / restore — let a counter survive a snapshot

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

## 7.6 Incident Postmortem: A Symlink on the "Outside" of the Sandbox — CVE-2024-0132

**Timeline** (from the NVIDIA security bulletin, GitHub Security Advisory `GHSA-mjjw-553x-87pq`, and the Wiz research article):

- 2024: the security firm Wiz disclosed a Time-of-Check to Time-of-Use (TOCTOU) vulnerability in NVIDIA Container Toolkit (NCT) versions 1.16.1 and earlier, numbered CVE-2024-0132, rated Critical.
- September–October 2024: NVIDIA published the security bulletin; the fix shipped with NCT 1.16.2 (fixed alongside it: CVE-2024-0133, where a crafted image could create empty files on the host filesystem — a data-integrity issue; users of the CDI path are unaffected; later, 1.17.0 fixed CVE-2024-0134, a residual of the same class in which a crafted image again created unauthorized files on the host).
- gVisor's official security-track-record page lists CVE-2024-0132 as Patched and explicitly notes that "the defect occurred outside the container sandbox boundary," affecting "open-source container stacks that use GPUs."

**Root-cause mechanism**. NCT's traditional mode of operation is a host-side prestart hook: running as root, it reads **directory contents from the untrusted container image** and mounts/copies NVIDIA driver libraries and device nodes onto paths specified in the container. The trouble sits between the "check" and the "use": a malicious image pre-places a symlink at the target path of a driver file; the hook checks the path, then — after the path has been swapped for a symlink within the race window — follows it while reading and writing. A root process on the host, directed by container contents, performs file operations on arbitrary host paths, yielding unauthorized access to host files and potentially further privilege escalation. In the language of Chapter 1, this is a textbook **Confused Deputy**: a hook wielding the host root's ambient authority accepted instructions from a low-privilege input (a path inside the image).

**Relationship to gVisor**. The vulnerability lives neither in Sentry's code nor in Gofer's code, but in the **assembly step** that "hands the GPU into the sandbox" — an environment using the nvidia-container-runtime shim + runsc is affected just the same: gVisor isolates the container's **runtime**, whereas the hook executes in the host's full-authority context **before startup**, at a time when the sandbox does not yet exist. The structural response from the gVisor camp is exactly the section-7.4 nvproxy + CDI route: device opens happen inside the sandbox (Sentry virtual device nodes + an ioctl allowlist), and symlink operations on library files are placed by runsc **inside the sandbox** via CDI's `createContainer` hook — the assembly steps that need host root keep getting shorter.

**Lessons**. First, when drawing the threat model, the boundary must not stop at the sandbox's process group: every assembly, cleanup, and log-collection process that "touches tenant-controlled data with host privileges" belongs in the trusted computing base (TCB) — in Chapter 2's attack-surface stratification this is the "surrounding runtime tooling" layer, the easiest one to miss. Second, the line of defense degrades from "the hook itself judges whether a path is trustworthy" to "host root never follows a symlink from the image / never acts on paths according to image contents" — yet another instance of the capability paradigm in practice (what does the work is a process explicitly granted a narrow capability, not a full-authority deputy).

**Recent developments**. The user-space kernel's own code volume is, in the end, a new attack surface, and between the second half of 2026 and year's end two independent incidents with different root causes emerged. **The first** concerns Gofer's device-passthrough surface: `CVE-2026-96812` / `GHSA-3chr-j932-q9pc`, recorded in the GitHub Advisory Database on September 25, 2026 — an attacker pre-places a `/dev/cuse` device node in the container image, Gofer passes that character device through to the container, a host device is registered via CUSE and its unrestricted ioctls rewrite the memory of a root-privileged udev helper process, yielding host root; the fix recorded in the GHSA is commit `573a9e73cf844f`. **The second** is a four-defect chained escape published on December 8, 2026 by the Xint team of Theori (researcher Taisic Yun); it does not involve `/dev/cuse` but chains a use-after-free in systrap shared memory (#18072), an unchecked `clone()` return value used as the new stub's PID (#18073), dual ownership of a seccomp listener FD (#18074), and DirectFS's "open first, check type later" leading to reuse of a host block-device FD (#15597); affected versions are `release-20261019.0`–`release-20261109.0`, with fixes landing in `release-20261116.0` (#15597) and `release-20261130.0` (#18072–18074), while a fifth defect report that bypasses #15597 remains in vendor coordination. The two incidents' root causes fall into two classes: the former is the **device-passthrough surface** (Gofer handed the sandbox a character device it should never have), the latter **shared-memory and file-descriptor lifetime assumptions** (UAF, unchecked return value, FD dual ownership and reuse). A complete exploitation-chain teardown belongs to the offense-defense postmortems of Chapter 20; the lesson taken here is only this: **"a smaller attack surface than the kernel" is not "zero attack surface" — only update discipline for Sentry/Gofer held to the same standard as for the host kernel earns the benefits it brings**.

## Architecture Trade-offs and Selection Guidance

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

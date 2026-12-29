# Chapter 3: The Foundations of Linux Process Isolation — Namespaces, Cgroups, and Capabilities

> **Learning objectives for this chapter**:
> 1. Master the isolated object, creation flag, and kernel data-structure view of the eight namespaces, and hand-write `clone3(2)`/`unshare(2)`/`setns(2)` to assemble an isolated environment.
> 2. Understand why `chroot` is not a security boundary, master the correct use of `pivot_root(2)` and mount propagation, and mask sensitive paths by hand.
> 3. Apply CPU, memory, PID, and I/O hard limits on a Cgroups v2 unified hierarchy, and use Pressure Stall Information (PSI) to detect congestion.
> 4. Understand the transition rules of the five capability sets and the "prerequisite lock" semantics of `PR_SET_NO_NEW_PRIVS`, and narrow a flashlight-style `root` down to a handful of capability bits.

## 3.0 Opening: Locking a Script in a "Fake" Sandbox with One Command, Then Asking What It Lacks

Suppose you are handed a task: run an untrusted script in an isolated environment, but you are not allowed to install Docker — it has to be lightweight, and it has to run on the user's own machine without a daemon. You remember that the kernel has long provided namespaces, so you open a terminal and type a single line:

```bash
# Runs as an unprivileged user (the user namespace requires the distro to permit unprivileged_userns_clone)
# --mount-proc: remounts /proc in the new mount namespace against the new PID namespace; otherwise ps still shows the host's processes
unshare --user --map-root-user --mount --uts --ipc --net --pid --fork --mount-proc -- bash
```

After you hit Enter, a brand-new shell appears. `id -u` prints `0`, `hostname sandbox && hostname` prints the name you just set, `ps aux` shows only a handful of processes, and `cat /proc/1/cmdline` shows your own shell — you really have "become root," PIDs are renumbered starting from 1, and the hostname, network stack, and System V IPC are all isolated from the host. Note the `--mount-proc` at the end of the command: `--pid` only creates a new numbering space; the already-mounted `/proc` is still bound to the host's PID namespace, so `ps` reads the host process table as before. You must remount a fresh procfs in the new mount namespace against the new PID namespace before the "only a handful of processes" picture actually materializes. This moment looks a great deal like a container.

But calm down and ask four questions; they are precisely the core contradiction this chapter takes apart:

1. **It does not limit resources.** Run a `:(){ :|:& };:` fork bomb in this shell, or a process that keeps calling `malloc`, and what gets exhausted is the host's PIDs and memory — namespaces isolate only "what you can see," not "how much you can use." This is the hole Cgroups is meant to fill.
2. **Its filesystem root is still the host's root.** `unshare --mount` gives you an independent list of mount points, but `/` still points at the host's real disk. Your processes can still read files on the host that this user could already read (such as `~/.ssh/id_rsa`) — but do not expect to `cat /etc/shadow`: the "fake root" inside an unprivileged user namespace does not hold `CAP_DAC_OVERRIDE` in `init_user_ns`; DAC checks are still made against your real, pre-mapping uid, so files you could not read remain unreadable. Without `pivot_root` to actually switch the root and without masking sensitive paths, filesystem isolation is empty.
3. **Its privileges are still all-powerful root.** In the new user namespace you get the full complement of 41 capability bits, but those bits take effect only on that namespace and the resources it owns — checks aimed at `init_user_ns`, such as `CAP_SYS_MODULE` (loading kernel modules), do not actually let you install modules here (see 3.1.4, "all-powerful inside, restricted outside"). Narrowing "all-powerful root" down to "just these one or two capability bits" is Capabilities' job.
4. **It intercepts no system calls at all.** Full-complement root + the complete syscall table = the best testing ground for kernel vulnerabilities. `seccomp` and Landlock are outside this chapter's remit; see chapter 4.

Fill in those four "what's missing" gaps and you get the Linux process-level sandbox's three-piece set: **Namespaces govern "what you see," Cgroups govern "how much you use," and Capabilities govern "who you are."** Chapter 1's isolation spectrum told us that process-level primitives sit at the most "shared kernel" end of the spectrum — fast to start, low in overhead, but with the largest attack surface; this chapter feels out those three foundation stones one by one, and later `bwrap`, runc, gVisor, and Firecracker recombine them at different altitudes.

## 3.1 Namespaces in Depth

### 3.1.1 A Reference Table of the Eight Namespaces

The essence of a namespace is **to make an independently evolving copy of some category of kernel-wide global resource**. Each process holds, via `task_struct`, a set of pointers to these copies, so the same kernel data structure presents a different world to different processes. The table below summarizes the eight namespaces (as of Linux 6.x):

| Name | `clone` creation flag | `/proc/<pid>/ns/` link | Isolated object | Merged into mainline | Typical use |
| --- | --- | --- | --- | --- | --- |
| Mount | `CLONE_NEWNS` | `mnt` | Mount-point list (mount tree) | 2.4.19 (2002, the first NS) | Filesystem-view isolation |
| UTS | `CLONE_NEWUTS` | `uts` | `nodename`/`domainname` | 2.6.19 | Container hostname |
| IPC | `CLONE_NEWIPC` | `ipc` | System V IPC, POSIX message queues | 2.6.19 | Semaphore/shared-memory isolation |
| PID | `CLONE_NEWPID` | `pid` | Process-ID numbering space | 2.6.24 | Renumber PIDs from 1 |
| Network | `CLONE_NEWNET` | `net` | Network devices, protocol stack, ports, routing table, iptables | 2.6.29 | Independent network stack |
| User | `CLONE_NEWUSER` | `user` | UID/GID mappings, capability bits, keyring | 3.8 (2013, fully usable) | Rootless containers |
| Cgroup | `CLONE_NEWCGROUP` | `cgroup` | `/sys/fs/cgroup` root view | 4.6 | Hide the host cgroup tree |
| Time | `CLONE_NEWTIME` | `time` | `CLOCK_MONOTONIC`/`CLOCK_BOOTTIME` offsets | 5.6 (only via `clone3(2)`) | Time spoofing / timing isolation |

A few details that are easy to trip over are worth spelling out:

- **`CLONE_NEWNS` is a naming accident left over from history.** It appeared a decade before `CLONE_NEWUSER`; the "NS" in its name actually stands for Mount, which is why every later "new namespace" flag had to pick a different name.
- **The PID namespace affects only new members, and `clone` and `unshare` have different semantics.** With `clone(CLONE_NEWPID)`, **the newly created child process** enters the new space directly and becomes PID 1 in it; with `unshare(CLONE_NEWPID)`, the caller's own PID does not change and it does not move into the new space — only the child processes it creates thereafter enter it. In both cases, the first process in the new space must act as init (PID 1); if it dies, the entire PID namespace and every process inside it are reclaimed by the kernel.
- **The Time namespace only shifts relative clocks.** It sets offsets for `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` (and the `CLOCK_MONOTONIC_COARSE/RAW` and `CLOCK_BOOTTIME_ALARM` derived from them) but **does not touch `CLOCK_REALTIME`** — if the wall clock could be rewritten at will, TLS certificate validation, log ordering, and cron would all fall out of order, so the kernel deliberately left this one door shut.
- **`CLONE_NEWTIME` cannot be used with `clone(2)`, only with `clone3(2)`.** The reason is that `clone(2)` treats the low byte of its `flags` argument as `exit_signal` (the signal number), and `CLONE_NEWTIME`'s bit value falls exactly in that low byte, so the two collide. `clone3(2)` (introduced in Linux 5.3) split `flags` and `exit_signal` into two independent 64-bit fields (every field of `struct clone_args` is a `__aligned_u64` and they no longer share the low byte), finally freeing up room to express it.

### 3.1.2 The Kernel Data-Structure View: `task_struct → nsproxy`

Isolation is not magic; in the kernel it comes down to a `nsproxy` pointer hanging off each process's task structure `task_struct`, the single source of truth for the world that process "currently lives in":

```c
// Simplified from include/linux/nsproxy.h
struct nsproxy {
    atomic_t count;                         // Reference count; multiple tasks can share one nsproxy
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

There are three key points:

1. **`user_namespace` is not inside `nsproxy`** — it hangs off `task_struct->cred->user_ns`, and each namespace object (`struct xxx_namespace`) in turn holds its own owning `ns->user_ns`; so do not go looking for a `user_ns` field in the `nsproxy` structure. This ownership chain is the root of permission checks: when the kernel decides whether you may `setns` into a given netns, or `mount` within it, what it asks is "do you have `CAP_SYS_ADMIN` **in the user namespace that owns the target namespace**," not "are you root in the current world." Only by understanding this can you understand exactly where the Rootless security boundary is drawn.
2. **`nsproxy` is protected by a reference count, and switching `mnt_ns`/`pid_ns` is "swapping a pointer," not "copying data."** `unshare(2)` replaces a field with a new object, `setns(2)` points a field at an existing object, at negligible cost — which is precisely why namespaces can start in sub-millisecond time.
3. **PID namespaces are nested in a linked list.** `pid_namespace->parent` points to the level above and `level` records the depth, so a process the host sees as PID `40012` looks like `1` inside the container — the same `struct pid` carries multiple numbering schemes at different levels.

### 3.1.3 The Four System Calls: `clone(2)`, `unshare(2)`, `setns(2)`, `clone3(2)`

| Call | Semantics | Typical scenario |
| --- | --- | --- |
| `clone(2)` | Create a child process **and at the same time** create several new namespaces | A container runtime bringing up the init process |
| `unshare(2)` | **Without** forking, detach the current process from its old namespaces and swap in fresh copies | the `unshare` command, `bwrap` |
| `setns(2)` | **Join** the current thread to an existing namespace | Joining a pause container's netns, CRI takeover |
| `clone3(2)` | A structured extension of `clone(2)`, supporting `CLONE_NEWTIME`/`CLONE_INTO_CGROUP`/`set_tid` | When you need time isolation or want to land in a specific cgroup in one step |

The standard `setns(2)` flow is: open the target process's `/proc/<pid>/ns/<type>` to get a file descriptor, then `setns(fd, nstype)` to attach yourself. There is an **iron rule of join order**: if you are to join several namespaces that all belong to the same non-root user namespace in one go, you must `setns` that user namespace first and only then `setns` the rest — because every `setns` validates `CAP_SYS_ADMIN` in the owning user namespace of the target namespace, so you must first move yourself into the right user world before you can obtain the corresponding permission.

```d2
direction: down

A: Service process start

B: open\n/proc/pid/ns/net

C: Obtain fd

D: setns(fd, NEWNET)

E: Kernel check\nCAP_SYS_ADMIN? {
  shape: diamond
}

F: EINVAL/EPERM\njoin failed {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}

G: Repoint to target netns

H: exec workload process

I: socket shares netns

A -> B
B -> C
C -> D
D -> E
E -> F: No
E -> G: Yes
G -> H
H -> I
```

### 3.1.4 The User Namespace: The Rootless Engine and an Attack-Surface Amplifier

The user namespace is the subtlest piece. What it does is simple: it maintains a UID/GID mapping table that translates in-container numbers to host numbers. Each line of `uid_map` has three numbers, `inside outside count`, meaning "the `count` UIDs starting from `inside` inside the container map to those starting from `outside` on the host." The full process of establishing the mapping by hand is as follows (**requires root**, because `nsenter` into another's user namespace requires privilege):

```bash
#!/usr/bin/env bash
set -euo pipefail

# 1) Create an empty user namespace and let sleep keep it alive
unshare --user sleep 300 &
PID=$!
sleep 0.3   # wait for it to enter the namespace

# 2) Before an unprivileged write to gid_map, setgroups(2) must be disabled first, or the write is rejected; this script runs as root (holding CAP_SETGID) and can write directly,
#    so writing deny here is good practice, not a requirement
echo deny > /proc/$PID/setgroups

# 3) Write the mapping: container UID 0 maps to host UID 1000, just this one
echo "0 1000 1" > /proc/$PID/uid_map
echo "0 1000 1" > /proc/$PID/gid_map

# 4) Join that user namespace (only root may join another user's user ns)
nsenter --target "$PID" --user -- bash -c 'id; echo "id=$UID inside the container is host uid 1000"'

wait "$PID" 2>/dev/null || true
```

Once inside, your `id` prints `uid=0(root)`, but on the kernel's books you are only the host's `1000`. This dual identity — "all-powerful inside, restricted outside" — is the very cornerstone of **Rootless containers** (see chapter 6): an ordinary user can create `mnt`/`pid`/`net` and other namespaces on their own machine and `mount` within them and change routes, because inside **this** user namespace they hold `CAP_SYS_ADMIN`.

`CAP_CHECKPOINT_RESTORE` (introduced in Linux 5.9) is a capability bit in the user-namespace ecosystem worth naming. Before it, operations like checkpoint/restore (CRIU) required the full `CAP_SYS_ADMIN`, too heavy a grant; the kernel carved out `CAP_CHECKPOINT_RESTORE` specifically, so that tools which need to read other processes' `/proc/<pid>/map_files` or change `ns_last_pid` need only this one bit — yet another example of the "capability bits keep being split finer" trend.

**The double-edged side is this: the user namespace opens many kernel code paths that were once reachable only by root to unprivileged users.** Any out-of-bounds bug in `mount`, filesystem path resolution, or cgroup handling used to require root to trigger; now, as long as unprivileged user namespaces are permitted, an attacker can `unshare -Urm` inside their own namespace to get a "fake root," then exploit these paths to turn "fake root" into "real root." Two real CVEs are the footnotes on this risk chain (the end of section 3 revisits CVE-2022-0492 in full):

- **CVE-2022-0185 (the `legacy_parse_param` heap overflow).** While handling legacy filesystem parameters, the new mount API's `fsconfig(2)` used an **unsigned** bounds check `PAGE_SIZE - 2 - size` in `legacy_parse_param()` in `fs/fs_context.c`. Once the accumulated parameter length `size` exceeded `PAGE_SIZE - 2`, this subtraction **wrapped around into an astronomical number** under unsigned arithmetic, so the check became a formality and the kernel wrote data past the end of a 4 KiB slab object. An attacker need only `unshare -Urm` (unprivileged user ns + map root) to obtain `CAP_SYS_ADMIN`, then loop calls to `fsconfig(2)` to trigger it; it affects Linux 5.1 through 5.16, fixed in 5.15.16/5.16.2. It upgraded "non-root inside a container" directly into "host root."
- **CVE-2022-0492 (cgroup v1 `release_agent` privilege escalation).** See this chapter's CVE post-mortem.

Because this chain was exploited again and again, Debian has long used the `kernel.unprivileged_userns_clone` sysctl to control whether unprivileged users may create user namespaces, and since Ubuntu 24.04 the default has been AppArmor's `kernel.apparmor_restrict_unprivileged_userns`, tightening the creation of unprivileged user namespaces for unauthorized programs. The cost is that Rootless Docker/Podman/Flatpak and the like need an administrator to explicitly allow them. This is a classic "secure-by-default vs. functional-by-default" trade-off: rather than hard-code it, the kernel hands the decision of "whether to expose this attack-surface amplifier to any local user" to distro policy.

## 3.2 Switching the Filesystem Root: From `chroot` to `pivot_root`

### 3.2.1 `chroot` Was Never a Security Boundary by Design

The 1979 `chroot(2)` does exactly one thing: it swaps the process's "root directory pointer," so the `/` in path resolution now points at the new root. But it **does not change the current working directory, does not close file descriptors, does not switch mounts, and does not drop privileges.** The `chroot(2)` man page states plainly that it is not a security defense. All three classic escapes stem from this (all of the following **require root** — escapes one/two need `CAP_SYS_CHROOT`, and escape three relies on `CAP_MKNOD` and the like rather than `CAP_SYS_CHROOT`; shown only to understand the risk after hardening, never to be used against unauthorized systems).

**Escape one: the `chdir("..")` loop.** `chroot` changed the root but did not touch `cwd`. As long as the process's `cwd` still sits on some directory above the old root, the kernel resolves `..` using the real directory tree's parent-child relation, not the new root, so repeatedly going upward climbs to the host's real `/`:

```bash
# Demonstrate in a root environment or container (requires CAP_SYS_CHROOT)
chroot /srv/jail /bin/bash
# --- After entering the jail ---
for i in $(seq 1 64); do cd ..; done   # climb up through .. to the real root
pwd                                     # prints /
chroot .                                # reset the root to the real / — escape complete
ls /etc/shadow                          # the host's files are now visible
```

**Escape two: the file-descriptor escape.** `chroot` does not affect directory file descriptors that are already open. Before entering the jail, `open` a directory fd outside the jail; after entering, use `fchdir(fd)` to jump back, then `chroot .` to move the root over:

```python
# Requires root; demonstrates chroot's fd escape
import os
jail_fd = os.open('/srv/jail', os.O_RDONLY)
root_fd = os.open('/', os.O_RDONLY)          # grab the real root's fd before entering the jail
os.fchdir(jail_fd)
os.chroot('.')                                 # the root is now the jail
os.fchdir(root_fd)                             # jump back to the real root with the old fd
os.chroot('.')                                 # reset the root to the real root -> escape
os.chdir('/')
print(os.listdir('/'))                         # the full host root listing, in the open
```

**Escape three: read the disk directly with `mknod`.** As long as the process still holds `CAP_MKNOD`, the jail cannot stop device nodes. The attacker hand-crafts a block device node, `dd`s out the whole disk, and greps the image for sensitive files outside the jail:

```bash
# Requires root (CAP_MKNOD + write permission on /dev)
mknod /tmp/sda b 8 0            # 8:0 = the first SCSI/ATA disk
dd if=/tmp/sda of=/tmp/dump.bin bs=1M count=64
grep -a "PRIVATE KEY" /tmp/dump.bin    # plaintext keys on disk are pulled out
```

The root cause of all three is the same sentence: **`chroot` only changed one pointer.** It has no `pivot_root` to switch the root, no `MS_PRIVATE` to isolate mount propagation, no `mknod` interception, no capability narrowing — so it has always been nothing more than a "directory visibility" tool, not a sandbox.

### 3.2.2 The Correct Use of `pivot_root` and Mount Propagation

To really switch the root you use `pivot_root(2)`: it promotes the new root to the system root, moves the old root into a specified subdirectory, and then unmounts it wholesale, so the old root vanishes from the mount tree entirely. The standard three steps of runtimes like `runc` are:

```bash
#!/usr/bin/env bash
# Run inside a brand-new mount namespace (the container root newroot is already in place, e.g. an overlayfs merged view)
set -euo pipefail
mount --make-rprivate /                    # critical prerequisite: see below
mkdir -p /newroot/.oldroot
pivot_root /newroot /newroot/.oldroot      # new root = /newroot; the old root is mounted under the new root, i.e. /.oldroot
cd /
umount -l /.oldroot                        # after pivot, paths are relative to the new root: /newroot/.oldroot no longer exists
rmdir /.oldroot                            # after the lazy umount the directory is empty and can be removed directly
```

Why must the first step be `mount --make-rprivate /`? For this you have to start with **mount propagation**. A mount point can be `shared` (the default): mounting/unmounting on it **propagates automatically** to the other mounts in the same peer group. When a new mount namespace is created, the kernel merely copies the mount list, but **the copied mounts often remain in the original shared peer group.** The consequences are twofold: first, `pivot_root(2)` returns `EINVAL` when the new root or old root sits on a shared mount, so without making it private first, `pivot_root` fails outright; second, even after you switch the root, if you `umount` some directory in the container the event propagates back to the host and unmounts the host's mount — the isolation instantly backfires. `--make-rprivate` (`MS_PRIVATE | MS_REC`) recursively turns the whole mount tree `private`, breaking propagation, so that switching the root both succeeds and stays safe.

An overview of the four propagation types:

| Propagation type | Behavior | Setting command |
| --- | --- | --- |
| `shared` | Mount/unmount propagates bidirectionally within the peer group (default) | `mount --make-shared` |
| `slave` | Receives propagation from the master, but its own changes are not sent back | `mount --make-slave` |
| `private` | No propagation at all | `mount --make-private` |
| `unbindable` | Private, and may not be bind-mounted again | `mount --make-unbindable` |

### 3.2.3 Masked Paths and Read-Only Protection

Switching the root does not equal safety — paths like `/proc/kcore` (a memory image), `/proc/sysrq-trigger`, and `/sys/kernel/debug` may still be readable or writable under the new root because of a bind mount or proc exposure; reading `kcore` can pull out kernel memory, and writing `sysrq-trigger` can reboot the machine outright. `runc`'s approach is **Masked Paths**: cover the path with an empty tmpfs or `/dev/null` — a file covered by `/dev/null` reads back as empty (immediate EOF), and a directory covered by an empty tmpfs makes the paths beneath it no longer visible (accessing them yields `ENOENT`), and **for a directory you must cover it with an empty directory** (covering it with `/dev/null` only blocks a file).

```bash
# Mask a single file: bind a /dev/null over it; reading it returns EOF immediately (empty content)
# Do not chmod the bound /dev/null — that modifies the same inode, turning every /dev/null on the system into mode 000
mount -o bind /dev/null /proc/kcore

# Mask a whole directory: bind an empty tmpfs (for directories you must use an empty directory, not /dev/null)
mount -t tmpfs -o size=0 tmpfs /sys/kernel/debug

# Remount the whole /proc read-only as write protection (read-only bind)
mount -o remount,bind,ro /proc
```

The table below compares the three tiers of filesystem hardening (which correspond exactly to `runc`'s `maskedPaths` / `readonlyPaths` / `readonly` configuration categories):

| Means | Mechanism | Blocks | Does not block |
| --- | --- | --- | --- |
| `chmod` permission change | DAC | Lower-privileged processes in the same namespace | The same namespace's "fake root," `/dev` devices |
| Read-only bind | `mount --bind -o ro` | Write tampering | Reading sensitive content |
| Masked Paths | Empty tmpfs / `/dev/null` overwrite | Both reading and writing (content invisible) | Requires choosing the right file/directory cover |

## 3.3 Cgroups v2 Resource Governance and DoS Defense

### 3.3.1 From v1's Many Hierarchies to v2's Unified Hierarchy

Namespaces isolate the visibility of "usage" but do not stop its consumption. The control group (cgroup) delivers the next blow: it is a process tree in which each node sets limits and keeps accounts for several resources. **The pain of v1** was "one controller, one hierarchy" — `cpu`, `memory`, and `pids` each formed an independent tree, and a single process could belong at once to misaligned nodes of several trees, causing accounting conflicts, an inability to express a "combined CPU+memory+IO quota," and a scattered, hard-to-maintain implementation.

**The core of v2's design is the unified hierarchy:** the whole machine has only one cgroup tree, with all enabled controllers attached to the same set of nodes. The cost is two constraints:

- **`cgroup.controllers` / `cgroup.subtree_control`**: a node first has a controller enabled in its parent's `subtree_control` via `+`, and only then does that controller's interface file appear on itself. This is an "explicitly authorize distribution downward" mechanism.
- **The no internal process constraint**: once a node delegates controllers to its children via `subtree_control`, it **may no longer attach processes directly itself** (except the root node); processes must live at leaves, so that accounting is uniquely determined between parent and child.

```bash
# Show the available controllers and what is currently delegated
cat /sys/fs/cgroup/cgroup.controllers        # cpu cpuset io memory pids ...
cat /sys/fs/cgroup/cgroup.subtree_control

# Create a cgroup and enable pids + memory + cpu
mkdir /sys/fs/cgroup/sbx42
echo "+pids +memory +cpu" > /sys/fs/cgroup/sbx42/cgroup.subtree_control
```

### 3.3.2 Writing the Four Kinds of Hard Limit

Below are the complete cgroupfs paths and reproducible writes (**requires root**; the experiments assume `/sys/fs/cgroup` is v2 — if your machine is still v1, you must change a kernel boot parameter (`systemd.unified_cgroup_hierarchy=1` or `cgroup_no_v1=all`) and reboot, or switch to a distro that uses the unified hierarchy by default — cgroup2 cannot be switched on the fly with `mount -o remount`).

```bash
set -euo pipefail
CG=/sys/fs/cgroup/sbx42
mkdir -p "$CG"
echo "+pids +memory +cpu +io" > /sys/fs/cgroup/cgroup.subtree_control

# CPU: at most 50 ms per 100 ms period, i.e. limited to 0.5 cores
echo "50000 100000" > "$CG/cpu.max"

# Memory: a hard cap of 512 MiB; turn swap off so an overrun surfaces at once instead of being dragged into paging
echo $((512 * 1024 * 1024)) > "$CG/memory.max"
echo 0 > "$CG/memory.swap.max"

# PID: at most 64 tasks/threads (including all threads in the process group), to stop fork bombs
echo 64 > "$CG/pids.max"

# Block I/O: cap device 8:0 at 1 MiB/s read bandwidth and 100 read IOPS
echo "8:0 rbps=1048576 wbps=max riops=100 wiops=max" > "$CG/io.max"

# Move the current shell into this cgroup; thereafter its child processes are constrained too
echo $$ > "$CG/cgroup.procs"
exec bash    # reopen an interactive shell inside the constrained cgroup
```

The semantic highlights of each controller's interface:

| Controller | File | Meaning | Behavior on overrun |
| --- | --- | --- | --- |
| cpu | `cpu.max` (`quota period`) | CPU time available within a period | Throttled, slowed but no error |
| cpu | `cpu.weight` (1–10000) | Relative weight | Only affects the allocation ratio under contention |
| memory | `memory.max` | Hard cap | Triggers an OOM kill inside the cgroup |
| memory | `memory.high` | Soft threshold | Not killed when exceeded, but forced reclaim + throttled (see below) |
| pids | `pids.max` | Task/thread-count cap | `fork` returns `EAGAIN` |
| io | `io.max` | Per-device rate limiting | I/O queues and slows |

### 3.3.3 `memory.high` vs `memory.max`, and OOM Behavior

These two files are the key divide in understanding v2 memory governance:

- **`memory.max` is a hard ceiling.** Once touched, the kernel first tries its best to reclaim within that cgroup; if it cannot reclaim enough pages, it triggers a **cgroup-level OOM** — picking a victim to kill **only within this cgroup** (by default the "fattest"), **without affecting other cgroups**. This is exactly the isolation a sandbox most wants: if container A's memory runs wild, the processes killed are A's own; the host and every other container are unharmed.
- **`memory.high` is a soft pressure line.** Exceeding it **does not kill the process**; instead it forces the excess pages to be reclaimed synchronously and throttles the cgroup's allocations, which manifests as slowness. Setting it just below `memory.max` is like laying a "speed bump" before a hard kill, giving the application a window to save itself (release caches, exit gracefully).

Fine-grained OOM control also turns on two files: `memory.oom.group=1` kills the whole cgroup as a group (suited to one-shot sandboxes that "all live or all die"), and the `oom`/`oom_kill` counters in `memory.events` and `memory.events.local` can be watched from the host side for after-the-fact attribution (see chapter 18).

### 3.3.4 PSI: Sensing Pressure Before Congestion Breaks Through

Pressure Stall Information (PSI) answers not "how much memory is used" but "**how much time tasks were stalled waiting for a resource**" — precisely the leading signal for catching a sandbox being saturated and a QoS slide early. To read it:

```bash
# Global pressure
cat /proc/pressure/cpu       # only some (cpu has no notion of "all tasks stalled")
cat /proc/pressure/memory
cat /proc/pressure/io

# A given cgroup's pressure (a file under its path)
cat /sys/fs/cgroup/sbx42/memory.pressure
```

Each line of output has two measures, `some`/`full`:

- `some`: the fraction of time at least one task was blocked on that resource;
- `full`: the fraction of time all tasks were blocked simultaneously (nothing could make progress) — closer to the user's perceived "hang" than `some`, and present only for memory/io.

```text
some avg10=0.00 avg60=2.10 avg300=0.43 total=124803
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
```

The "proxy" problem inside a container is worth mentioning: the `/proc/pressure/*` seen by the container are the host's global values (if procfs inside the container is bind-mounted from the host, they are the host's numbers), which mislead. To attribute finely per cgroup, read each group's `*.pressure` under cgroupfs (e.g. `/sys/fs/cgroup/<group>/memory.pressure`); there is no such mount form as a "per-cgroup procfs" — `/proc/pressure/*` are system-wide values, independent of how procfs is mounted. More advanced still is the **PSI monitor**: write a threshold of the form `full 150000 1000000` to some `/proc/pressure/<res>` (the format is `some|full <threshold µs> <window µs>`, and the threshold must be smaller than the window — this example means "trigger only when stalls accumulate past 150 ms within a 1-second window"), then `poll()` the file, and the kernel proactively wakes the watcher when that resource's stall exceeds the threshold — cheaper in CPU than polling, a ready-made probe for autoscaling and circuit breaking (chapter 18's Kill Switch).

## 3.4 POSIX Capabilities and Narrowing Privilege

### 3.4.1 Splitting All-Powerful root into Capability Bits

Traditional Unix is a binary world: root can do anything, ordinary users are restricted everywhere. This "all or nothing" spawned a host of setuid programs that "get all power just to do one thing," an extreme manifestation of the ills of **ambient authority** (chapter 1, Theme 2). Linux Capabilities cut root's power into over 40 independent bits (from `CAP_CHOWN(0)` all the way to `CAP_PERFMON(38)`, `CAP_BPF(39)`, and `CAP_CHECKPOINT_RESTORE(40)`), making "grant only the power needed to do this one thing" possible.

Not all bits are born equal; **grading them by blast radius** is the first step of hardening. `CAP_SYS_ADMIN` (number 21) is the de facto "new root" — it spans `mount`, `pivot_root`, `setns` and much of the rest of the kernel; granting it is nearly the same as granting root, so avoid touching it if you can. `CAP_SYS_MODULE` (loading kernel modules = arbitrary code in kernel mode), `CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE` (bypass DAC to read any file), and `CAP_MKNOD` are likewise high-risk; while narrow capabilities like `CAP_NET_BIND_SERVICE` (bind ports below 1024) and `CAP_NET_RAW` (craft raw packets / `ping`) are often delegated precisely.

### 3.4.2 The Five Capability Sets and the Transition Rules

A capability is not one bit but is divided by "stage of use" into five sets, each of which every process holds a copy of:

| Set | Role | One-line semantics |
| --- | --- | --- |
| Permitted | Capability library | The upper bound of authority the process can reach after `execve` (nothing outside the bounding set) |
| Effective | Actually in force | It is what `capable()` actually checks — deciding "can it act right now" |
| Inheritable | Inheritable | Marks which bits can transfer into the new process's Permitted after `execve` |
| Bounding | Ceiling | A global upper bound; can only be **narrowed**, never widened; the switch for permanently dropping capabilities |
| Ambient | Survive the privilege drop | Even when `execve`ing a non-root/file-capability-free program, carry the designated bits into Permitted+Effective |

When `execve` runs a file F, the process's capabilities flow according to the following formula (P = old process, F = file, bset = bounding set):

```text
P'(permitted)   = (P(inheritable) ∩ F(inheritable)) ∪ (F(permitted) ∩ P(bounding))
P'(inheritable) =  P(inheritable)
P'(effective)   =  P'(permitted) if F sets the effective bit, otherwise cleared
P'(bounding)    =  P(bounding)        # execve does not change the bounding set; it can only be narrowed one-way via prctl(PR_CAPBSET_DROP)
If F is unprivileged (neither setuid/setgid nor any file capability bit): P'(permitted/effective) additionally unions in P(ambient) (constrained by bset)
```

```d2
direction: down

P0: Process five sets\nperm/eff/inh/bnd/amb

F0: File three sets\nperm/inh/eff

EX: execve(F)

R1: P'perm\ncompute rule

R2: P'inh\nunchanged

R3: P'eff\nper exec bit

R4: P'bset\nprctl-only narrowing

P1: Process after execve

P0 -> EX
F0 -> EX
EX -> R1
EX -> R2
EX -> R3
EX -> R4
R1 -> P1
R2 -> P1
R3 -> P1
R4 -> P1
```

Two commonly misunderstood points: **First, clearing Effective means "having it is the same as not."** A program with `CAP_NET_BIND_SERVICE` in its Permitted but not in its Effective still gets `EACCES` binding port 80; it must explicitly promote that bit into Effective. **Second, the Bounding set can only be narrowed one-way**: `prctl(PR_CAPBSET_DROP)` or `capsh --bounding=` can permanently erase a bit from the ceiling, after which even `execve`ing a `setuid` program can no longer obtain it — this is exactly the "lock yourself out, no going back" security paradigm, on the same philosophical main line as Landlock policies being irrevocable and `PR_SET_NO_NEW_PRIVS` being unclearable.

`capsh` is the Swiss Army knife for observing and manipulating the five sets:

```bash
# Show the current process's five capability sets
capsh --print

# Use setcap to attach "only the capability needed" to a binary: let a non-root bind port 80
sudo setcap cap_net_bind_service=ep ./server     # e=effective, p=permitted
./server &        # started as an ordinary user, it can bind :80

# Narrowed run: start setpriv as root, drop to nobody, keep only NET_BIND_SERVICE (can bind :80)
# To keep effective across the privilege drop and across execve you must use the ambient set: the bit goes into inheritable+permitted first, then is set ambient
setpriv --reuid=nobody --regid=nogroup --clear-groups \
        --inh-caps=+net_bind_service --ambient-caps=+net_bind_service \
        ./server
# Counterexample: capsh --user=nobody clears effective after switching uid; --caps/--drop alone won't hold this bit;
#       to keep effective across the privilege drop, go through ambient (in systemd, AmbientCapabilities=cap_net_bind_service)
```

The pain the Ambient set solves is concrete: a daemon must **first bind port 80 as root, then drop its identity to an ordinary user and `execve` a child process, while keeping `CAP_NET_BIND_SERVICE`.** In the pre-Ambient era, once you `setuid` to non-root, Effective was cleared; Ambient lets designated capability bits "stick" to the process, remaining in Effective even after this privilege drop and `execve` — this is exactly the kernel support behind systemd's `AmbientCapabilities=` directive, and the standard way to give a service "just one capability, on demand."

### 3.4.3 `PR_SET_NO_NEW_PRIVS`: The Prerequisite Lock That Severs Privilege Escalation

`prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` sets a **one-way, unclearable flag inherited across `fork`/`execve`** on the process and all its descendants. Once set:

- The `setuid`/`setgid` bits are **ignored**, and `execve`ing a setuid-root program no longer changes the uid;
- The file's capability bits are ignored, and `execve` gains no new capability as a result.

In one sentence: `execve` can never raise privilege again. This sounds like an ordinary restriction, but it is in fact the **prerequisite lock** that makes seccomp and Landlock possible:

- **For seccomp (see chapter 4):** `seccomp(SECCOMP_SET_MODE_FILTER, ...)` hard-requires that the caller either have `CAP_SYS_ADMIN` or have already set `NO_NEW_PRIVS`. Why? First, correct a common misconception: once a seccomp filter is installed it **cannot be unloaded or relaxed** (chapter 4, 4.1.1); even acquiring `CAP_SYS_ADMIN` afterward cannot clear it — so what NNP guards against is not "clearing the filter" but **privilege jumps**: without NNP, a process with a filter installed could `execve` a setuid-root program and gain a new uid and new capability bits, letting calls the filter had "allowed on the assumption of an ordinary user" cause greater damage in a high-privilege context (e.g. the `mount` it allowed could now really harm the host). **NNP guarantees that privileges after installing the filter only go down, never up**, so the filter's constraints cannot be hollowed out by a later setuid/file-cap escalation.
- **For Landlock (see chapter 4):** Landlock's policy is "stackable but not revocable," but if a process could still jump via setuid to a privileged context not bound by Landlock, the restriction would likewise be hollowed out. NNP welds this escape path shut, so that once the policy is stacked it takes effect monotonically over the process's life.

So `NO_NEW_PRIVS` is the foundation of this whole "process self-demotion" system: **weld the ladder up shut first, then talk about the capability bits and rules you shave down afterward.** The fixed order of the three is NNP → seccomp/Landlock → drop capabilities → execute untrusted code.

## 3.5 Hands-On Lab: A Tiny Isolation Runner in a Hundred-Plus Lines

Below, in pure C (a hundred-plus lines), we implement a minimal isolation runner `miniso`: it uses `clone3(2)` to create **user + mount + pid + uts + ipc + net + cgroup + time** — all eight namespaces — at once, does `pivot_root` inside to really switch the root, mounts a new `/proc`, has the host-side parent process write `pids.max`/`memory.max`, then uses `capset(2)` to clear capabilities, sets `NO_NEW_PRIVS`, and finally `execvp`s the target command.

**Environment requirements**: Linux x86_64/ARM64, kernel ≥ 5.6; **requires root** (to create a cgroup under the host's `/sys/fs/cgroup` and write the host mapping). Depends on `gcc`. First, prepare an executable root:

```bash
# One-time: download a static busybox to make a self-contained tiny rootfs (avoids missing dynamic libraries).
# Key: pivot_root(2) requires new_root itself to be a mount point, and not the same mount as the current root, or it returns EINVAL.
# Putting the rootfs in the /dev/shm tmpfs and bind-mounting over it (MS_BIND|MS_REMOUNT) to form an independent mount point
# is exactly to satisfy the "independent mount point" condition (not because we need to "switch filesystems").
mkdir -p /dev/shm/miniroot/{bin,proc,sys,etc}
# x86_64:
wget -qO /dev/shm/miniroot/bin/busybox https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox
# On ARM64 (Graviton / Apple Silicon VM), use instead: .../1.35.0-aarch64-linux-musl/busybox
chmod +x /dev/shm/miniroot/bin/busybox
ln -sf busybox /dev/shm/miniroot/bin/sh
ln -sf busybox /dev/shm/miniroot/bin/ls
ln -sf busybox /dev/shm/miniroot/bin/cat
ln -sf busybox /dev/shm/miniroot/bin/ps
ln -sf busybox /dev/shm/miniroot/bin/tr
```

Save the following code as `miniso.c`:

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

/* Filling only up to the tls field is VER0 (64 bytes), a size every clone3-capable kernel (5.3+) accepts.
   clone3 allows passing a larger size: as long as the trailing bytes beyond the kernel's known range are all 0, an older kernel accepts it as usual;
   only if a trailing byte is non-0 (e.g. carrying the value of a cgroup field the kernel does not yet recognize) does it return E2BIG (not EINVAL)*/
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

struct clone_args {           // manually match the kernel layout to avoid depending on a newer glibc header
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal;
    uint64_t stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};

#define STACK_SZ (1 << 20)
static struct {
    const char *rootfs;
    char **argv;
    int rd;                   // handshake: wait until the parent has written the uid/gid maps before releasing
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
        prctl(PR_CAPBSET_DROP, c, 0, 0, 0);          // permanently narrow the bounding set
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = {{0}, {0}}; // clear all the remaining sets
    if (syscall(SYS_capset, &h, d) < 0) perror("capset");
}

static int child_main(void) {                         // child: wait for the mapping -> switch root -> drop privileges
    char c; read(G.rd, &c, 1);
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) { perror("private"); _exit(1); }
    if (mount(G.rootfs, G.rootfs, NULL, MS_BIND | MS_REC, NULL)) { perror("bind"); _exit(1); }
    /* Clear any noexec on /dev/shm, or exec of busybox/hog will fail after pivot.
       <sys/mount.h> has no MS_EXEC flag; MS_BIND|MS_REMOUNT (2.6.26+) replaces the mount point's
       per-mount flags with the flags passed this time, so omitting MS_NOEXEC clears it */
    if (mount(G.rootfs, G.rootfs, NULL, MS_BIND | MS_REMOUNT, NULL))
        perror("remount exec");                      // if it can't be cleared, the later exec will itself report EACCES; a warning, not fatal
    if (chdir(G.rootfs)) { perror("chdir"); _exit(1); }
    mkdir(".oldroot", 0700);
    if (syscall(SYS_pivot_root, ".", ".oldroot")) { perror("pivot_root"); _exit(1); }
    if (chroot(".") || chdir("/")) { perror("chroot"); _exit(1); }
    umount2("/.oldroot", MNT_DETACH);                 // the old root vanishes from the mount tree
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL))
        perror("mount proc");                          // mount a clean proc under the new root
    sethostname("sandbox", 7);
    struct rlimit rl = { 64, 64 }; setrlimit(RLIMIT_NPROC, &rl);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) perror("nnp");
    drop_all_caps();
    execvp(G.argv[0], G.argv);
    perror("execvp"); _exit(127);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "Usage: %s <rootfs> -- cmd [args...]\n", argv[0]); return 2; }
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
    if (pid == 0) return child_main();                // the child takes a different path

    snprintf(path, sizeof path, "%s/cgroup.procs", cg);   // parent side: place it in the constrained cgroup
    snprintf(buf, sizeof buf, "%d", pid); write_file(path, buf);
    snprintf(path, sizeof path, "/proc/%d/setgroups", pid); write_file(path, "deny");
    snprintf(path, sizeof path, "/proc/%d/gid_map", pid);
    snprintf(buf, sizeof buf, "0 %d 1\n", (int)getegid()); write_file(path, buf);
    snprintf(path, sizeof path, "/proc/%d/uid_map", pid);
    snprintf(buf, sizeof buf, "0 %d 1\n", (int)geteuid()); write_file(path, buf);
    close(p[0]); write(p[1], "go", 2);                // release the child
    close(p[1]);

    int st; waitpid(pid, &st, 0);
    char rm[512]; snprintf(rm, sizeof rm, "rmdir %s", cg); if (system(rm)) {}
    if (WIFSIGNALED(st)) { fprintf(stderr, "child killed by signal %d\n", WTERMSIG(st)); return 137; }
    return WEXITSTATUS(st);
}
```

Compile:

```bash
gcc -O2 -Wall -o miniso miniso.c
```

Run:

```bash
sudo ./miniso /dev/shm/miniroot -- /bin/sh -c 'echo inside; id -u; ps aux'
```

Expected output fragment (`ps` sees only the small, isolated set, with PIDs starting from 1):

```text
inside
0
PID   USER     TIME  COMMAND
    1 root      0:00 /bin/sh -c echo inside; id -u; ps aux
    ...
```

#### Three Verification Experiments

**Experiment one: the host's PIDs are invisible.** The PID namespace is in force — no PID on the host, such as `sshd` or your terminal, is visible; process numbering restarts from 1:

```bash
# First note the real PID of a stable process on the host (e.g. sshd)
pgrep -x sshd | head -1        # e.g. 1234
sudo ./miniso /dev/shm/miniroot -- /bin/sh -c 'cat /proc/1/cmdline | tr "\0" " "; echo; ls /proc | grep -E "^[0-9]+$"'
```

Expected: `ls /proc` lists only single-digit PIDs, **not** `1234`; `/proc/1/cmdline` is the sandbox's own init (`/bin/sh ...`), not the host's `sshd`.

**Experiment two: memory is held down by `memory.max`.** Compile a static allocator `hog.c` into the rootfs and have it request 1 GiB — far above `memory.max`'s 512 MiB — so it is killed by a cgroup-level OOM while the host is unharmed:

```bash
# hog.c: allocate n MiB and write it page by page to guarantee real physical memory use
# gcc -static -O0 -o /dev/shm/miniroot/bin/hog hog.c
cat > hog.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv){
    long n = atol(argv[1]) * 1024 * 1024;
    char *p = malloc(n);
    if (!p){ perror("malloc"); return 1; }
    memset(p, 0xAB, n);                 // touch every page, forcing the kernel to really allocate
    printf("allocated %ld MiB\n", n/1024/1024);
    return 0;
}
EOF
gcc -static -O0 -o /dev/shm/miniroot/bin/hog hog.c

sudo ./miniso /dev/shm/miniroot -- /bin/hog 1024
```

Expected: it does not print `allocated`; miniso exits with code 137 and a "child killed by signal 9" message (OOM); `dmesg | tail` shows a cgroup OOM record whose victim is confined to within `miniso-<pid>`, with no other host process affected.

**Experiment three: the fork bomb is stopped by `pids.max`.** The cap of 64 makes `:(){ :|:& };:` return `EAGAIN` after only a few dozen forks, unable to drag down the host:

```bash
sudo ./miniso /dev/shm/miniroot -- /bin/sh -c ':(){ :|:& };: ; echo done'
# In another terminal while it runs, watch the accounting:
cat /sys/fs/cgroup/miniso-*/pids.current   # stops as soon as it hits 64
cat /sys/fs/cgroup/miniso-*/pids.events    # max <count> records how many times the limit was hit
```

Expected: `pids.current` pins at 64 and `pids.events` shows `max N`; the bomb cannot multiply without bound, and the host's `nproc`/load stay steady. This is the most direct demonstration of "namespaces gave the view, cgroups caught the DoS."

## 3.6 Incident Post-Mortem: CVE-2022-0492, a Forgotten Capability Check

**Timeline**

| Date | Event |
| --- | --- |
| 2022-01-30 | A security researcher reports to the kernel security list that cgroup v1 `release_agent` is missing a capability check |
| 2022-02-04 | Public disclosure on oss-security: "missing capabilities check when setting release_agent" |
| 2022-02 | Linus Torvalds merges the fix patch, adding validation of `CAP_SYS_ADMIN` against `init_user_ns` |
| 2022-03-03 | The CVE record is published (the number was reserved on 2022-02-04); the fix lands in 5.17-rc4 and is backported to the 5.16.x/5.15.x/5.10.x stable branches |

**Mechanism and escape chain.** `release_agent` is a kernel-core file at the root of every cgroup v1 hierarchy (it does not belong to the `devices` subsystem; any v1 hierarchy / writable cgroupfs mount has it), and `notify_on_release` is a per-cgroup file common to all v1 cgroups: when the last process of a cgroup exits and `notify_on_release=1`, the kernel uses `call_usermodehelper` to run the program pointed to by `release_agent` **in the host's init context** and **as root**. The intent was to let the host reclaim resources when some cgroup is released, but its two properties combined are extremely dangerous — being able to write it means "run an arbitrary path as root on the host."

The vulnerability lay in the kernel's permission check using the wrong "ruler": when `cgroup_release_agent_write()` writes `release_agent`, it only checks whether the caller holds `CAP_SYS_ADMIN` in **the user namespace to which that cgroupfs mount belongs**, without requiring it to hold it in **the initial user namespace (`init_user_ns`, i.e. the host's real privilege)**. So the "root" inside a **privileged container** (`docker run --privileged`, or `/sys/fs/cgroup` mounted into the container read-write) passed the check from its own user namespace's perspective and wrote `release_agent`, but the kernel then ran the program on the host as real root — the container boundary was breached in one step. The reproducible chain is as follows (**for demonstration only, must be authorized**):

```bash
# Inside the container (privileged, with cgroup v1 + a writable /sys/fs/cgroup)
CG=/sys/fs/cgroup/ct-escape
mkdir -p $CG
echo 1 > $CG/notify_on_release                   # 1) enable "call back when the last process exits"
# 2) point the callback path at a script findable in the host's namespace (via a mount view)
echo "/tmp/escape.sh" > $CG/release_agent
# 3) put a process into this cgroup, then let it exit -> trigger release_agent
echo $$ > $CG/cgroup.procs; exec true              # the current process exits
# the kernel now runs /tmp/escape.sh as root on the host
```

**The root cause in one sentence**: when writing a file that the kernel will execute in the host's privileged context, permission must be measured against the host's ruler (`CAP_SYS_ADMIN` in `init_user_ns`), but the container's ruler was mistakenly used instead. The fix (`cgroup-v1: Require capabilities to set release_agent`) tightens only the one place, `cgroup_release_agent_write()`: using the opener's credentials, it checks `file_ns_capable(..., &init_user_ns, CAP_SYS_ADMIN)` and judges `ctx->ns->user_ns == &init_user_ns`; the `notify_on_release` write path was left unchanged — a "fake root" inside a container now gets `EPERM` no matter how it writes `release_agent`.

**Lessons.** First, **default hardening often saves you before a patch does**: `runc` has long mounted `/sys/fs/cgroup` into the container read-only by default, and non-privileged containers by default cannot obtain `CAP_SYS_ADMIN`; these two measures mean most ordinary containers cannot break through even without the patch — CVE-2022-0492 mainly threatens `--privileged` and legacy writable-cgroup configurations, which also explains why "do not use privileged containers" is a red line repeated throughout chapter 6. Second, **a capability check must always ask "in which user namespace"**: the `nsproxy` ownership chain from 3.1.2 in this chapter is once again where the security boundary lies — ask the wrong namespace and you have opened a backdoor inside isolation. Third, **cgroup v1 is itself historical debt**: pushing a full-stack migration to v2, with the host side managing the cgroup view uniformly (together with `CLONE_NEWCGROUP` hiding the host tree), shrinks this class of attack surface at the root.

## Architecture Trade-offs and Selection Guidance

This chapter's three-piece set is not a "safe once fully switched on" toggle; each piece has its trade-offs. The table below gives the engineering "when to use / not use":

| Dimension | Use / enable | Do not use / use with care | Reason |
| --- | --- | --- | --- |
| All eight namespaces | Strong isolation needing independent file/PID/network views | A minimal tool needs only some isolation | Each additional NS adds one setup cost; minimize as needed |
| `CLONE_NEWTIME` | Defeating timing probes; making time uncorrelatable across sandboxes | Logic that relies on the wall clock for scheduling/certificates | It only offsets monotonic clocks, cannot touch realtime time, and requires `clone3(2)` |
| Unprivileged User NS | Rootless; a local sandbox with no root | A multi-tenant host that has not been hardened | It repeatedly enlarges the local kernel attack surface (see the two CVEs in 3.1.4) |
| `pivot_root` vs `chroot` | Use the former in any scenario where "filesystem visibility is treated as security" | `chroot` only for non-security purposes | All three `chroot` escapes are breakable; it is not a boundary |
| Cgroups v2 | New kernels; needing combined quotas and consistent accounting | Still running a v1-only legacy stack | v2 is a unified hierarchy, but you must handle the "no internal process constraint" |
| Both `memory.high` + `memory.max` set | Production-grade resource governance; preventing OOM mis-kills | A one-shot script sets only max | high is the throttle buffer before a hard kill |
| Dropping only `CAP_SYS_ADMIN` and the like | Services minimized by capability | Cutting corners with `--privileged` | `CAP_SYS_ADMIN` ≈ the new root, the foremost escape target |
| `NO_NEW_PRIVS` | Must be set before installing seccomp/Landlock | —— | Welds setuid/file-cap escalation shut; it is the prerequisite lock |

A single line of judgment runs through it all: **Namespaces decide "whether it can be seen," Cgroups decide "whether it can be endured," Capabilities decide "whether it can be done"; the three are orthogonal and none can be missing."** Applying only Namespaces is the most dangerous illusion — it gives a reassuring sense of "isolated" while failing to stop fork bombs, switch the filesystem, or narrow privileges. A real process-level sandbox must deploy all three pieces, then layer on chapter 4's seccomp/Landlock to rein in system calls, before it reaches the isolation strength of the "container" tier.

## Chapter Summary

- **Namespaces isolate the view**: the eight namespaces each make a copy of a kernel-wide global resource, and a process "lives in which world" by way of its `task_struct->nsproxy` pointer set; the three calls `clone3`/`unshare`/`setns` cover create, detach, and join, `setns` joins must go user-first-then-the-rest, and `CLONE_NEWTIME` works only with `clone3(2)`.
- **The User NS is the Rootless engine and also an attack amplifier**: `uid_map`/`gid_map` translate in-container root to an ordinary host uid, but `CAP_SYS_ADMIN` is reachable within a user ns, opening such out-of-bounds kernel vulnerabilities as `legacy_parse_param` (CVE-2022-0185) to any local user — this is precisely why Debian restricts it by default with `kernel.unprivileged_userns_clone` and Ubuntu 23.10+ switched to restricting unprivileged user namespaces via AppArmor's `kernel.apparmor_restrict_unprivileged_userns` (see 3.1.4).
- **`chroot` is not a boundary; `pivot_root` + mount propagation + Masked Paths are the correct root switch**: the `fd`, `mknod`, and `chdir("..")` escapes all arise because `chroot` changes only one pointer; before `pivot_root` you must run `--make-rprivate /`, and cover sensitive paths with an empty tmpfs/`/dev/null`.
- **Cgroups v2 holds down usage**: the unified hierarchy delegates via `subtree_control` and aligns accounting via the "no internal process constraint"; `cpu.max`/`memory.max`/`pids.max`/`io.max` each block a class of DoS, `memory.high` is the throttle buffer before a hard kill, and PSI's `some`/`full` provide a leading signal for congestion.
- **Capabilities narrow identity**: the five sets flow via the `execve` formula, the Bounding set narrows monotonically, and `PR_SET_NO_NEW_PRIVS` severs setuid/file-cap escalation; NNP is the prerequisite lock that seccomp/Landlock cannot bypass, and the deployment order is NNP → interception rules → drop caps → run untrusted code.
- **The lesson of CVE-2022-0492**: a capability check that asks the wrong user namespace is equivalent to opening a backdoor inside isolation; "read-only cgroup by default, no privilege given, no `--privileged`" often saves you before a patch does.

Back to that opening `unshare`: after filling in Cgroups, `pivot_root`, and capability narrowing, that "fake" sandbox finally, for the first time, truly holds — but with the view, the usage, and the identity all tightened, one largest piece of attack surface remains untouched: **as long as a process can still issue system calls to the kernel, the 300-plus kernel entry points are a potential escape channel.**

**Next Chapter Preview**: chapter 4 turns the knife on system calls themselves — how `seccomp-bpf` builds a "firewall" at the kernel's entry points, how `seccomp-unotify` forwards high-risk calls to a user-space proxy while avoiding the TOCTOU race, and how Landlock lets an ordinary process, without root, impose irrevocable declarative policies on its own file and network paths.

## Further Reading

1. **`namespaces(7)`, `user_namespaces(7)`, `time_namespaces(7)`, `pid_namespaces(7)`** (Linux man-pages) — give, one by one, the kernel semantics of the eight namespaces, their ownership relation to the user namespace, and the time-ns offset setup (the util-linux `timens` demonstration tool); they are the authoritative source for this chapter's tables.
2. **`capabilities(7)`** (man-pages) — the definitions of the five sets, the `execve` transition formula, and the background to introducing Ambient; recommended to be checked against the formula in 3.4.2 line by line.
3. **`cgroup(7)` and the kernel document `Documentation/admin-guide/cgroup-v2.rst`** — the unified-hierarchy design, the `no internal process constraint`, and the precise semantics of each controller's interface; 3.3's write-up conforms to them.
4. **The `kernel/cgroup/cgroup-v1.c` and `fs/fs_context.c` sources** — corresponding respectively to CVE-2022-0492 (the `cgroup_release_agent_write` capability check) and CVE-2022-0185 (the `legacy_parse_param` length wraparound) revisited in this chapter; reading the fix commits shows the security weight of "one line of validation."
5. **`pivot_root(2)`, `mount(2)`, and the LWN article *"Mount propagation"* series (2006)** — for understanding shared/slave/private/unbindable propagation and `pivot_root`'s `EINVAL` trigger conditions.
6. **Christian Benvenuti, *Understanding Linux Network Architectures* / Robert Love, *Linux System Programming*, 2nd ed.** — a systematic reference on the `clone3(2)` system-call path and the underlying process/namespace mechanisms.

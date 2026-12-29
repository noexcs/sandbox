# Appendix B Core Linux System Calls and Kernel Interfaces for Sandbox Development — Quick Reference

> Numbering follows the man-page convention: `(2)` system calls, `(7)` overviews, `(5)` file formats. Where possible, features are annotated with the kernel version in which they reached the mainline; actual availability depends on the target distribution's kernel and configuration (`CONFIG_*`) — always verify with `man` and `/boot/config-$(uname -r)` before use.

## B.1 Processes, Namespaces, and Threads

| Interface | Section | Purpose / key points |
| :--- | :---: | :--- |
| `clone(2)` | 2 | Creates a process and can create namespaces at the same time (`CLONE_NEWNS/NEWPID/NEWNET/NEWIPC/NEWUTS/NEWUSER/NEWCGROUP`); `CLONE_PARENT` affects the parent chain and signal semantics |
| `clone3(2)` | 2 | The extensible replacement for `clone(2)`, using `struct clone_args`; `CLONE_NEWTIME` (time ns, 5.6); uses the `set_tid`/`pidfd` fields |
| `unshare(2)` | 2 | Detaches the current process into a new namespace (no fork required); `unshare -Urn` for quick experiments |
| `setns(2)` | 2 | Joins an existing namespace (via `/proc/<pid>/ns/*` or a bind-mount fd); `nsenter(1)` is built on this |
| `pidfd_open(2)` | 2 | Obtains a stable fd representing a process, avoiding PID-reuse races; combines with `seccomp`/`procfs` for safe references |
| `pidfd_getfd(2)` | 2 | Clones an fd from a target process, used for **controlled** file-descriptor injection; the keystone of the seccomp-unotify security pattern |
| `pidfd_send_signal(2)` | 2 | Sends a signal directed at a pidfd, with no PID-reuse ambiguity |
| `waitid(2)` | 2 | Waits precisely on a child's state (`WNOWAIT` observes without reaping) |
| `namespaces(7)` | 7 | Overview of the semantics of the eight namespaces and their `/proc` interfaces |
| `user_namespaces(7)` | 7 | UID/GID mappings, `uid_map`/`gid_map`, `setgroups`, the `newuidmap` SUID helper, and the kernel's `max_user_namespaces` |

## B.2 Filesystems and Mounts

| Interface | Section | Purpose / key points |
| :--- | :---: | :--- |
| `mount(2)` | 2 | Mount/bind/propagation; `MS_BIND`, `MS_REC`, `MS_PRIVATE`/`MS_SLAVE`/`MS_SHARED`, `MS_RDONLY`, `MS_REMOUNT` (changing attributes requires a second remount) |
| `pivot_root(2)` | 2 | Switches the root filesystem and moves the old root into put_old; requires first setting the target as a new mount point with non-shared propagation |
| `chroot(2)` | 2 | Changes only the root directory, **not a security boundary** (escapable via `chdir("..")`+`chroot`), see Chapter 3 |
| `open_tree(2)` | 2 | Clones a mount point into a detached mount fd (5.2, `OPEN_TREE_CLONE` requires `CAP_SYS_ADMIN`); assembles with `move_mount`/`mount_setattr` |
| `move_mount(2)` | 2 | Moves a mount within the new-style API (5.2); `AT_*` flags control the target |
| `fsopen(2)`/`fsconfig(2)`/`fsmount(2)` | 2 | The new-style filesystem configuration/mount API (5.2); historically the `fsconfig` integer overflow was related to CVE-2022-0185 |
| `memfd_create(2)` | 2 | An anonymous in-memory file, never written to disk; a double-edged sword for staging inside a sandbox and hiding executables |
| `finit_module(2)`/`init_module(2)` | 2 | Loads kernel modules; a sandbox should deny these via seccomp unless `CAP_SYS_MODULE` is explicitly granted |
| `statx(2)` | 2 | Enhanced stat, including `STATX_DIOALIGN` (6.1) and more; used to obtain path attributes safely |
| `copy_file_range(2)` | 2 | In-kernel file copy (CoW may take effect), affecting quota/deduplication semantics |
| `ioctl_ficlonerange(2)` | 2 | File-range reflink (CoW clone), relevant to snapshots/deduplication |

## B.3 Privilege, Capabilities, and Interception

| Interface | Section | Purpose / key points |
| :--- | :---: | :--- |
| `prctl(2)` | 2 | `PR_SET_NO_NEW_PRIVS` (3.5, severs setuid/dumpable privilege escalation, a prerequisite for Landlock/seccomp), `PR_CAPBSET_DROP`, `PR_SET_SECCOMP`, `PR_SET_PDEATHSIG`, `PR_CAP_AMBIENT` |
| `capset(2)`/`capget(2)` | 2 | Reads a process's five capability sets (Permitted/Inheritable/Effective/Bounding/Ambient); debug with `capsh(1)` |
| `seccomp(2)` | 2 | Operations: `SECCOMP_SET_MODE_STRICT`/`SECCOMP_SET_MODE_FILTER`, `SECCOMP_GET_ACTION_AVAIL`/`GET_NOTIF_SIZES`; `SECCOMP_FILTER_FLAG_*` (LOG/TSYNC/NEW_LISTENER) |
| `seccomp_unotify(2)` | 2 | User-space notification proxy (5.0): `SECCOMP_IOCTL_NOTIF_RECV/NOTIF_SEND/ID_VALID/ADDFD` (the prefix is `SECCOMP_IOCTL_`, not `SECCOMP_FILTER_CMD_`, and there is no `GET_FD`); `ADDFD` has the kernel install the proxy-side fd into the target process's fd table, whereas "taking an existing fd from the target process" is a different interface, `pidfd_getfd(2)`; for sizes and the toggle see `SECCOMP_GET_NOTIF_SIZES` and `SECCOMP_FILTER_FLAG_NEW_LISTENER`; for TOCTOU see Chapter 4 |
| `landlock_create_ruleset(2)` | 2 | Creates a Landlock ruleset (5.13), probing the ABI version (`LANDLOCK_CREATE_RULESET_VERSION`) |
| `landlock_add_rule(2)` | 2 | Adds rules: `LANDLOCK_RULE_PATH_BENEATH`, `LANDLOCK_RULE_NET_PORT` (networking from ABI v4 / 6.7; scope is the ruleset's `scoped` field, not a rule) |
| `landlock_restrict_self(2)` | 2 | Enforces the ruleset, **irrevocable**, and stackable; `flags` must be 0 before ABI v7, controls audit logging (`LOG_*`) in v7+, and supports `TSYNC` in v8+ |
| `personality(2)` | 2 | `READ_IMPLIES_EXEC`, `ADDR_NO_RANDOMIZE` and the like affect security properties; a sandbox usually forbids `READ_IMPLIES_EXEC` explicitly (to prevent readable pages implying executability) |
| `process_vm_readv(2)`/`process_vm_writev(2)` | 2 | Cross-process memory read/write, one information-leak surface; seccomp commonly denies it |
| `ptrace(2)` | 2 | Tracing/injection; `PTRACE_TRACEME`; sandboxes usually forbid it (`yama ptrace_scope`) |

## B.4 cgroups, Resources, and Memory

| Interface | Section | Purpose / key points |
| :--- | :---: | :--- |
| `cgroups(7)` | 7 | v1 multiple hierarchies vs. v2 unified hierarchy; `cgroup.controllers`, `cgroup.subtree_control` delegation |
| `cgroup_namespaces(7)` | 7 | Isolates the `/proc/*/cgroup` view, hiding the host's cgroup paths |
| `pids.max` / `cgroup.procs` | - | Prevents fork bombs; `cgroup.freeze` freezes while preserving the scene |
| `memory.max` / `memory.high` / `memory.swap.max` | - | Hard limit / soft throttle / swap limit; `memory.oom.group` for group-level OOM |
| `cpu.max` / `cpuset.cpus.effective` | - | CFS quota / CPU affinity and core pinning (mitigates side channels) |
| `io.max` | - | Block I/O bandwidth and IOPS throttling, preventing disk noisy neighbors |
| `sched_setaffinity(2)` | 2 | Core pinning, combined with disabling SMT to reduce same-core side channels |
| `userfaultfd(2)` | 2 | User-space page-fault handling, the demand-paging core of snapshot/migration (`UFFD_FEATURE_MISSING_HUGETLBFS` and the like) |
| `madvise(2)` | 2 | `MADV_DONTNEED`/`MADV_FREE`/`MADV_HUGEPAGE`; memory reclaim and snapshot differencing |
| `mlock(2)` | 2 | Locks pages to prevent sensitive data from being swapped out; confidential-data residency |
| `process_madvise(2)` | 2 | Batch madvise against a pidfd (5.10), requires privileges |

## B.5 Virtualization and Snapshots

| Interface | Section | Purpose / key points |
| :--- | :---: | :--- |
| `/dev/kvm` `KVM_CREATE_VM` | ioctl | Creates a VM (KVM since 2.6.20; `KVM_X86_SW_PROTECTED_VM` requires 6.9+), with optional confidential-VM types |
| `KVM_SET_USER_MEMORY_REGION` | ioctl | Registers guest memory (user space provides the HVA) |
| `KVM_CREATE_VCPU` / `KVM_RUN` | ioctl | Creates/runs a vCPU, returning the exit reason |
| `KVM_GET_REGS`/`_SREGS`/`_MSRS`/`_XSAVE` | ioctl | Reads/writes vCPU state, the snapshot core |
| `KVM irqfd`/`ioeventfd` | ioctl | In-kernel interrupt/IO event passthrough, reducing VM-Exit overhead |
| `/dev/vhost-net` and other vhost nodes | - | Data-plane kernel acceleration (virtio); interfaces in the kernel docs at `Documentation/…/vhost` |
| `KVM_XEN_HVM_*` | ioctl | Xen PV support (modern kernels) |

## B.6 Networking and Credentials (Sandbox-Relevant)

| Interface | Section | Purpose / key points |
| :--- | :---: | :--- |
| `socket(2)`/`connect(2)` | 2 | seccomp commonly filters egress families by `domain` (AF_INET/INET6) |
| `bind(2)`/`listen(2)` | 2 | Landlock's networking ABI restricts port binding |
| `landlock` scope `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`/`SIGNAL` | - | Constrains abstract UNIX sockets and inter-process signals (from ABI v6 / 6.12) |
| `bpf(2)` `BPF_PROG_LOAD`/`BPF_PROG_ATTACH` | 2 | TC/XDP egress filtering, LSM hooks (KRSI) |
| `getrandom(2)` | 2 | A randomness source; for entropy issues after snapshot cloning, see Chapter 9 |
| `vmgenid` / `KVM pv clock` | - | Refresh machine uniqueness and the clock after a clone/restore |

## B.7 Quick Self-Check Checklist

- Target kernel version vs. the **minimum introduction version** of each required syscall (enumerate the call set with `strace -c`/`perf trace`, inspect denied items with `ausearch -m SECCOMP,AVC`).
- The **degraded path when a namespace or feature is blocked by seccomp/LSM** in a container/cloud environment.
- Whether sensitive syscalls (`ptrace`, `process_vm_readv`, `kexec_load`, `bpf`, `init_module`, `userfaultfd`) have already been explicitly adjudicated in the policy.
- Whether `PR_SET_NO_NEW_PRIVS` is set before `seccomp`/`Landlock`.

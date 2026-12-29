# Chapter 6: The Isolation Reality of OCI Containers and Hardening in Practice

> **Learning objectives for this chapter**:
>
> 1. Use observable evidence from the host side to show why a standard OCI container is not a strong sandbox, and point out the three high-risk exposure surfaces of the default configuration.
> 2. Read the security fields in `config.json`, and explain the `containerd` → shim → `runc` startup sequence and the responsibility of each stage, as well as OverlayFS's copy-on-write and Whiteout file semantics.
> 3. Master a set of verifiable, production-grade hardening checklist, and map every switch to a concrete kernel mechanism and a verification command.
> 4. Establish a decision boundary: judge whether a workload is adequately served by a "hardened container," or must be upgraded to a user-space kernel (gVisor, chapter 7) or a MicroVM (chapter 9).

## 6.0 Opening: A Security Review in Progress

In the review conference room, the development lead flipped the architecture diagram to its last page: "All jobs run in Docker, so the code the Agent executes is isolated." The red team did not argue. They simply asked for one test machine that could run `docker run`.

Minute 1: confirm the target container was started with `--privileged` (so that the build script inside the container could mount loop devices). Minute 3: run, inside the container:

```bash
mkdir /mnt/host && mount /dev/vda1 /mnt/host      # a privileged container admits all devices + CAP_SYS_ADMIN
echo "ssh-ed25519 AAAA... red@laptop" >> /mnt/host/root/.ssh/authorized_keys
```

Minute 10: the red team logged in successfully from the bastion via `ssh root@<host>`, and wrote in the meeting minutes: the container is not a boundary. The whole process used no 0day at all — only the semantics of `--privileged`, which is syntactic sugar for "give up isolation": every capability bit, seccomp and AppArmor disabled, the device control group (cgroup) admitting `rwm`, Masked Paths and read-only paths removed, and the host's `/dev` mounted in.

But the real bad news is this: even after `--privileged` is taken away, the conclusion does not flip. A standard OCI container shares the host kernel; a single kernel privilege-escalation vulnerability, a single leaked file descriptor from the runtime, or one mounted-in `/var/run/docker.sock` can each stand in for `--privileged` (the full escape chain is detailed in chapter 20). This chapter translates the four words "shared kernel" into verifiable facts, and then answers two questions: what hardening can actually buy, and whether what it buys is what you think it buys. On the Isolation Spectrum from chapter 1, the container sits at the "shares the most, starts the fastest, weakest boundary" end; this chapter quantifies that position down to the field and system-call level.

## 6.1 The Fate of a Shared Kernel: Why a Standard Container Is Not a Strong Sandbox

### 6.1.1 A Container Process Is Just an Ordinary Process on the Host

First, break the intuition that "a container is a little black box." Start a container:

```console
$ docker run -d --name ch06-demo -e DB_PASSWORD=hunter2 alpine sleep 3600
$ docker top ch06-demo
UID     PID     PPID    C  STIME  TTY  TIME     CMD
root    47159   47135   0  18:09  ?    00:00:00 sleep 3600
```

`docker top` merely forwards the host's `ps`. From the host's PID 1 point of view (the command below shares the host PID namespace via `--pid=host` to observe):

```console
$ docker run --rm --pid=host --privileged alpine ps aux | grep 'sleep 3600'
USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root     47159  0.0  0.0   1696   896 ?        Ss   18:09   0:00 sleep 3600
```

Nothing marks this process as "belonging to a container." The container's identity shows up only in two attached files:

```console
$ cat /proc/47159/cgroup
0::/../22ddead5812cd54cc4266abca375604abf7bd2159cbd78d7249f079d7ed29e92
$ ls -l /proc/47159/ns | head -6
ipc -> ipc:[4026532693]   mnt -> mnt:[4026532691]   net -> net:[4026532696]
pid -> pid:[4026532694]   cgroup -> cgroup:[4026532695]   uts -> ...
```

The former is a control-group path (chapter 3); the latter is a set of namespace inode numbers it references. In other words: **a container = an ordinary process + a few namespace references + a cgroup label + a root directory swapped out by `pivot_root(2)`**. Its instructions and system calls all run on exactly the same kernel code path as a host process.

### 6.2 A Namespace Only Separates the View, Not the Kernel Code Path

What a namespace does is "swap in a different lookup table": the same `getpid(2)` returns a different value, the same `/` maps to a different root dentry, the same `bind(2)` hits a different port table; it does not replace **the implementation that interprets and executes these requests**. Chapter 3 covered the mechanism from `task_struct->nsproxy`; here are the security-side corollaries:

- A single `read(2)` still passes through the same VFS, the same OverlayFS/ext4 implementation, the same page cache; an out-of-bounds write in a filesystem parser is just as effective against the container as against the host.
- A single `nftables` rule operation passes through the same `nf_tables` subsystem, where a use-after-free (such as CVE-2024-1086) does not care which PID namespace the caller is in; whether the container can reach it depends only on its capability bits and the seccomp filter.
- The kernel's `io_uring`, `eBPF`, and driver `ioctl` surfaces are shared in the same way. So the claim "a container is just a lightweight VM" is wrong on the isolation axis: a VM gives the guest **its own** kernel code, while a container gives the guest only a **new vantage point**.

Wherever a namespace does not reach, the gap shows up directly in the form of information leakage:

```console
$ docker run --rm alpine sh -c 'cat /proc/uptime; cat /proc/loadavg; head -c 60 /proc/cmdline'
27327.80 103517.15
0.47 0.19 0.18 1/247 9
init=/initd loglevel=1 root=/dev/vdb rootfstype=erofs ro vsyscall=emulate
$ docker run --rm --pid=host --privileged alpine sh -c 'cat /proc/uptime'
27327.95 103517.57
```

The `/proc/uptime` and `/proc/loadavg` a container reads differ from the host's values at the same moment by only a few milliseconds, and `/proc/cmdline` is the host kernel's boot parameters. This is not a vulnerability but the direct manifestation of "shared kernel": these files have no corresponding namespace. They are simultaneously a side channel (chapter 16 discusses timing noise when reasoning about same-host density) and a fingerprint source (a container can infer host load from them and tell whether it is running on a CI machine).

### 6.1.3 The Three Exposure Surfaces of the Default Configuration

**(1) The default seccomp filter is a "compatibility-first" allowlist.** Docker/containerd use the built-in `builtin` profile (maintained by the moby project; Docker 23 renamed the original `default` to `builtin`, and it is now maintained separately from the main repo as an independent Go module). Its structure is: `defaultAction = SCMP_ACT_ERRNO`, `defaultErrnoRet = 1` (so an unlisted call returns `EPERM`), plus 30 allow-rule groups, expanded separately for x86_64 and aarch64 to 401 system-call names each (414 after cross-architecture deduplication; the figures are measured from moby v27.4.1's `profiles/seccomp/default.json`). Set against chapter 4's conclusion: treating the kernel call table as a firewall's destination-port allowlist, the sheer volume this allowlist opens far exceeds most people's intuition.

More important is the **capability-bit exception group** inside it — the following calls are bundled into one `includes.caps = ["CAP_SYS_ADMIN"]` rule, so a container that holds `CAP_SYS_ADMIN` is allowed all of them:

```json
{"names":["bpf","clone","clone3","fanotify_init","fsconfig","fsmount","fsopen","fspick",
 "lookup_dcookie","mount","mount_setattr","move_mount","open_tree","perf_event_open",
 "quotactl","quotactl_fd","setdomainname","sethostname","setns","syslog","umount",
 "umount2","unshare"],
 "action":"SCMP_ACT_ALLOW","includes":{"caps":["CAP_SYS_ADMIN"]}}
```

This rule explains why `--cap-add SYS_ADMIN` effectively opens the door to Docker-in-Docker: `mount`, `setns`, `open_tree`, `move_mount` all pass. Without `CAP_SYS_ADMIN`, `clone(2)` goes through a different rule that uses `SCMP_CMP_MASKED_EQ` to check argument index 0 against the mask `0x7E020000` (`CLONE_NEWNS|CLONE_NEWCGROUP|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET`): those bits must all be 0, meaning **a default container cannot create its own namespaces** (s390 has a different argument order, hence a separate `index:1` rule). `clone3(2)` returns `ENOSYS` (`errnoRet: 38`) rather than `EPERM` when `CAP_SYS_ADMIN` is absent — a deliberate choice so glibc believes "the kernel does not recognize this call" and falls back to `clone(2)`.

Two more spots in the same profile are worth remembering: `kcmp`, `pidfd_getfd`, `process_madvise`, `process_vm_readv`, `process_vm_writev`, and `ptrace` are bundled into the **same** `includes.caps = ["CAP_SYS_PTRACE"]` rule, gated by capability bit just like the earlier `CAP_SYS_ADMIN` group. Docker's default capability set (`0xa80425fb`) does not include `CAP_SYS_PTRACE`, so in a default container this entire group of calls — including `ptrace` and `process_vm_readv/writev` — is refused outright by seccomp with `EPERM`, rather than "seccomp allows it and only the upper layer gates it." Only after an explicit `--cap-add SYS_PTRACE` puts them on the allowlist does the next gate for cross-process memory reads fall to Yama's `ptrace_scope` and AppArmor ("the seccomp allowlist does not handle inter-container-process isolation" is a common misreading — the default profile has in fact already blocked the whole ptrace family at the seccomp layer); `chroot(2)` needs only `CAP_SYS_CHROOT`, which is on the default capability-bit list, so a container process can `chroot` itself (`pivot_root(2)`, by contrast, is not on the allowlist at all).

**(2) The information surface of `/proc`.** runc covers a batch of paths with `/dev/null` or an empty tmpfs by default (`maskedPaths`), and turns another batch read-only (`readonlyPaths`). Measured:

```console
$ docker run --rm alpine sh -c 'ls -l /proc/kcore; echo x > /proc/sys/kernel/hostname'
crw-rw-rw-    1 root root 1, 3 ... /proc/kcore          # 1,3 = /dev/null; the host memory image has been replaced
sh: can't create /proc/sys/kernel/hostname: Read-only file system
```

With masking turned off (`--security-opt systempaths=unconfined`), the same path reverts to the host kernel's ELF core image:

```console
$ docker run --rm --privileged --security-opt systempaths=unconfined alpine ls -l /proc/kcore
-rw-rw-rw-    1 root root 279274992971776 ... /proc/kcore
```

A judgment of the same kind: `/proc/kallsyms` is not on the masked list. A default container lacks `CAP_SYSLOG`, so symbol addresses are zeroed by the kernel; in a `--privileged` container the very same file hands over the real link base address:

```console
$ docker run --rm alpine head -1 /proc/kallsyms              # default
0000000000000000 T _stext
$ docker run --rm --privileged alpine head -1 /proc/kallsyms # privileged
ffff800080010000 T _stext                                     # KASLR zeroed
```

One implementation detail: in the `config.json` Docker passes to runc, `maskedPaths`/`readonlyPaths` are empty (measured: in the `runc` state file both `mask_paths` and `readonly_paths` are `null`), yet masking still takes effect — when the fields are absent, runc applies its own built-in default list. So "I did not set maskedPaths" does not mean "nothing is masked," and "wanting to turn masking off" cannot be achieved by leaving them blank; you must use `systempaths=unconfined` explicitly.

**(3) User namespaces are not enabled by default.** This is the most fundamental of the three. Read the real fields straight out of the runc state file:

```console
$ jq -r '[.config.namespaces[]?.type] | join(",")' /run/docker/runtime-runc/moby/<id>/state.json
NEWNS,NEWNET,NEWTIME,NEWUTS,NEWPID,NEWIPC,NEWCGROUP
```

No `NEWUSER`. The uid 0 inside the container and the uid 0 on the host are the same identity — only the tree in front of its eyes has been swapped. Combined with the 14 capability bits Docker grants by default (measured: `CapBnd: 00000000a80425fb` in `/proc/self/status`, decoding to `CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID, SETUID, SETPCAP, NET_BIND_SERVICE, NET_RAW, SYS_CHROOT, MKNOD, AUDIT_WRITE, SETFCAP`), the container's root has, by default, the ability to change the owner/permissions of any file (`DAC_OVERRIDE`+`FOWNER`+`CHOWN`), switch to any uid (`SETUID`/`SETGID`), capture packets and forge layer-2 frames (`NET_RAW`), and more.

There is one more high-frequency misunderstanding: that after `--user 1000:1000` the container "has no privileges." Measurement says the opposite:

```console
$ docker run --rm --user 1000:1000 alpine sh -c 'grep -E "^Cap(Prm|Bnd)" /proc/self/status'
CapPrm: 0000000000000000
CapBnd: 00000000a80425fb          # the bounding set still holds the full default capability set
```

The current effective/permitted set is indeed empty, but the bounding set has not been narrowed: any setuid-root program or any binary carrying a file capability, once executed, can reclaim those capabilities. For `--user` to truly mean anything, you must simultaneously use `--cap-drop=ALL` and `--security-opt no-new-privileges` (measured in section 6.4).

## 6.2 OCI Specification and the Internal Mechanism of the Container Runtime

### 6.2.1 The Full Picture of `config.json` Security Fields

Every high-level CLI `--security-opt`/`--cap-drop`/`--read-only` ultimately lands on a few fields of the OCI Runtime Spec. Reading this table well means never again guessing "what did this switch actually change." The "default (Docker 29 + runc 1.5)" column is taken from real container state files.

| Field | Kernel object controlled | Default (Docker, measured) | Hardening direction and cost |
| --- | --- | --- | --- |
| `linux.namespaces` | The view-isolation list (the `CLONE_NEW*` flags of `clone(2)`) | mnt/net/time/uts/pid/ipc/cgroup, **no user** | Add `user` (Rootless or `--userns-remap`); cost: host uid is no longer equivalent, and volume owners need remapping |
| `linux.uidMappings` / `gidMappings` | The container-uid → host-uid mapping table | Empty array (identity mapping) | Ranges such as `0 231072 65536`; the container's root is an ordinary uid on the host |
| `process.user` | The target of `setresuid(2)`/`setresgid(2)` | `uid=0, gid=0` | Non-zero and matched to directories that really exist in the image |
| `process.capabilities` | The bounds of the five capability sets (chapter 3) | Bounding/Effective/Permitted, 14 items each | `drop: ["ALL"]`, then `add` as needed; cost: startup scripts of some base images break |
| `process.noNewPrivileges` | `PR_SET_NO_NEW_PRIVS` | `false` | `true`; cuts the setuid/setgid/file-cap escalation path, inherited by children and irreversible |
| `root.readonly` | Root filesystem mount flag | `false` | `true`, then mount tmpfs at the transient write points |
| `mounts[].options` | Per-mount `MS_RDONLY`/`MS_NOSUID`/`MS_NOEXEC` | `/proc`, `/sys` read-only; bind volumes writable by default | Every bind volume explicitly `ro`; `noexec`+`nosuid` |
| `linux.maskedPaths` | Overlaid with `/dev/null` or an empty tmpfs | runc's built-in list (`/proc/kcore`, `/proc/keys`, `/proc/timer_list`, `/sys/firmware`…) | Add per business needs (e.g. `/proc/interrupts`, `/sys/kernel/debug`) |
| `linux.readonlyPaths` | Read-only bind | `/proc/sys`, `/proc/bus`, `/proc/fs`, `/proc/irq` | Keep |
| `linux.seccomp` | The seccomp-bpf filter (chapter 4) | `builtin`: default `ERRNO(EPERM)`, 30 allow groups, 401 names | Use `builtin` as a baseline and subtract, removing the capability-bit exception group |
| `linux.resources` | cgroup v2's `memory.max`/`pids.max`/`cpu.max`/device allowlist | Devices: `type=a allow=false` + a 7-entry character-device allowlist (`1:3` null, `1:5` zero, `1:9` urandom, `5:0` tty, `5:1` console…) | Add `pids.max` (against fork bombs), `memory.max`; do not widen the device allowlist |
| `linux.devices` | Explicitly created nodes + `devices.cgroup` grants | Empty | Never mount all of `/dev` |
| `process.apparmorProfile` / `process.selinuxLabel` / `linux.mountLabel` | LSM mandatory access control (chapter 4) | `docker-default` (on distributions where AppArmor exists) | A custom profile or an SELinux MCS label |
| `process.env` / `process.args` / **`process.cwd`** | Not isolation fields, but attack surface | `cwd` is set by the image's `WORKDIR` | `cwd` must be a real directory inside the container; see CVE-2024-21626 in 6.6 |

Two cautions. First, `process.cwd` has long been treated as a "convenience field," and section 6.6 shows how it became an escape entry point. Second, Kubernetes' `securityContext` maps one-to-one onto this table (`allowPrivilegeEscalation` → `noNewPrivileges`, `capabilities.drop` → `process.capabilities`, `readOnlyRootFilesystem` → `root.readonly`), and the `restricted` tier of the Pod Security Standards is the declarative version of this chapter's 6.4 checklist.

### 6.2.2 From `containerd` to `runc`: The Process Startup Chain

First, the measured process tree (inside Docker Desktop's LinuxKit VM, observed with `--pid=host`):

```console
$ ps -eo pid,ppid,args | grep -E 'containerd|sleep 3600'
   202   106 /usr/bin/containerd
  224   106 dockerd
47135     1 /usr/bin/containerd-shim-runc-v2 -namespace moby -id 22ddead5812c... -address /run/containerd/containerd.sock
47159 47135 sleep 3600
```

There is one shim per container, and the shim's parent is PID 1 (reparented to init). This is a design pillar of the shim-v2 model: **restarting `dockerd`/`containerd` does not affect running containers** — the container's stdio FIFO, exit-code collection, and OOM events are all shepherded by the shim. At the same time the shim is the parent of `runc`, while `runc` itself exits after `create`/`start` completes and does not stay resident.

```d2
# OCI container lifecycle (sequence → layered directed graph)
direction: down

CL: Client
CD: dockerd\ncontainerd
SH: shim
RC: runc
IN: runc init\ncontainer PID 1
KE: Host kernel

CL -> CD: 1 CreateContainer
CD -> SH: 2 exec shim
SH -> RC: 3 fork runc
RC -> KE: 4 cgroup+pid
RC -> IN: 5 clone
IN -> KE: 6 pivot/seccomp/cap
IN -> RC: 7 sync ready
RC -> IN: 8 release sync
IN -> KE: 9 execve PID 1
SH -> CD: 10 event callback
```

There are three details in this chain that security reviews repeatedly overlook.

**(1) `runc init` is not a new program but the same binary re-entering itself.** `runc` uses `clone(2)` (`libcontainer/nsenter/nsexec.c`) to produce a child process, and the child continues running `runc`'s own code path to enter init mode. Because it is a fork rather than an `execve`, the file descriptors the Go runtime has open are not closed by the kernel even when they carry `O_CLOEXEC`. This is precisely the root-cause structure of CVE-2024-21626 in section 6.6.

**(2) There is a timing window for joining the cgroup.** runc `clone`s first, then the parent process writes the pid into `cgroup.procs`; thus init's first few instructions may execute in the parent cgroup, and in high-density scenarios the first allocation is accounted to the wrong place (chapter 16). The fix is `clone3(2)`'s `CLONE_INTO_CGROUP` (introduced in Linux 5.7): the `runc exec` path already uses it (runc #4812), and progress on the container-init path is tracked in runc #5544.

**(3) The PID-reuse race.** The shim needs to know "is the pid I am watching the original container process?" The traditional method is a double check of pid + the `/proc/<pid>` start timestamp, which still leaves a window. runc 1.2 onward provides `--pidfd-socket`, letting the managing process obtain a pidfd for the container init directly at creation time (chapter 4 covered the relationship between pidfd and TOCTOU), eliminating the ambiguity by mechanism.

### 6.2.3 OverlayFS: Copy-on-Write, Whiteout Files, and the Real Isolation Boundary

An image layer is a read-only directory, the container's writable layer is another directory, and the two are stacked by a union filesystem (OverlayFS). The real parameters can be seen in the host's `/proc/mounts` (truncated):

```console
overlay /var/lib/docker/overlay2/aa6f.../merged overlay rw,relatime,
  lowerdir=/var/lib/docker/overlay2/l/XAG...:/var/lib/docker/overlay2/l/OS3...,
  upperdir=/var/lib/docker/overlay2/aa6f.../diff,
  workdir=/var/lib/docker/overlay2/aa6f.../work, ...
```

`lowerdir` is a list of read-only layers from newest to oldest (Docker references the real layer directories indirectly through `l/<short ID>` symlinks, to dodge the `mount(2)` argument byte limit); `upperdir` is the writable layer owned exclusively by this container; `workdir` is a staging directory for atomic operations. Semantically there are just three rules, consistent with the Copy-on-Write (CoW) model of chapter 14: reads pass through to the newest lower layer; a write triggers a copy to the upper layer; a delete writes one special record.

The physical form of a delete inside the upper layer is a whiteout file — **a character device with major and minor device numbers both 0** (for historical reasons: it borrows the fact that "character device 0:0 cannot be opened" to express "this path does not exist"). A directory-level delete is instead marked opaque with the extended attribute `trusted.overlay.opaque="y"`, so the contents of the same-named directory in the lower layer are no longer visible. Let's run through it once:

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
$ ls -l /var/lib/docker/overlay2/aa6f.../diff/etc/        # the upper layer, seen from the host
c--------- 2 root root 0, 0 ... alpine-release            # whiteout file: character device 0:0
drwxr-xr-x 2 root root 4096 ... periodic                 # opaque directory, contains only newfile
```

The three `D`/`A`/`C` markers of `docker diff` are exactly the projection of whiteout files, upper-layer creations, and upper-layer copy-and-modify rewrites. After `rm -rf /etc/periodic` and then `mkdir`, the 5 directories from the lower layer did not "come back to life," which shows the opaque marker took effect; conversely, if the backend does not support that xattr (some FUSE/NFS), you get the eerie phenomenon of "a deleted image file reappearing."

From this we get three boundary conclusions:

1. **A `rm -rf /` inside the container cannot destroy the image.** All write operations land in the upper directory, and the lower layers stay intact — this is the "image immutability" OverlayFS provides, not isolation.
2. **The upper layer is an ordinary directory on the host.** The container's root writing `/etc/passwd` is, to the host, a host process writing `/var/lib/docker/overlay2/*/diff/etc/passwd`. What keeps a container from escaping this tree is namespaces and DAC, not OverlayFS.
3. **The lower layers are shared by every container built from the same image.** One poisoned image layer hits every instance at once, so in the container model an image signature and an SBOM (chapter 2) are **isolation measures**, not compliance decorations; and precisely because overlay cannot stack on itself, running a container inside a container needs an extra mechanism (6.3.3's Sysbox solves it with an implicit host mount).

## 6.3 Rootless Containers and Enhanced Runtimes

The meaning of Rootless is often misstated as "safer, because it isn't root." A more accurate statement is: **Rootless does not reduce the capabilities inside the container; it changes the Blast Radius after an escape** — what the escapee gets is an ordinary user identity on the host, not uid 0.

### 6.3.1 RootlessKit: A Parent-Child Two-Process Model + User-Space Networking

Docker's rootless mode and nerdctl rootless are both built on RootlessKit. Its skeleton is a parent-child two-process model:

- **The parent process stays in the host's root namespace**, doing only the two things that require privilege: listening on a port in the host network namespace and then forwarding connections into the container network namespace (the port driver, so that a non-root user can "expose 80"); and preparing the network device for the child network namespace.
- **The child process enters freshly created user / mount / PID / IPC / UTS namespaces**, and runs `dockerd` inside them. Since it is root internally, every privileged operation is confined to the scope of this user namespace.

The mapping for the user namespace relies on one friendly kernel rule: a process can map its own uid into a new namespace without `CAP_SETUID`; to map an entire range from `/etc/subuid` you need the setuid `newuidmap`/`newgidmap` (the `uidmap` package). On the network side there are two common implementations: `slirp4netns` implements SLIRP in user space (inside the container you see `tap0`, and all L2/L3/L4 is simulated by a user-space process; the MTU can be set to 65520); `pasta` (from the `passt` project) does no NAT — it copies the host's primary-interface address straight into the container namespace and moves packets between the two namespaces, and performs markedly better, which is why Podman 5.0 onward switched the rootless default backend from `slirp4netns` to `pasta`. On the storage side, kernel OverlayFS has allowed mounting inside an unprivileged user namespace since 5.11; earlier kernels fall back to `fuse-overlayfs`.

Three high-frequency pitfalls: a missing entry in `/etc/subuid`+`/etc/subgid` (the mapping fails outright); `user.max_user_namespaces` tuned to 0; Ubuntu 23.10/24.04 enabling `kernel.apparmor_restrict_unprivileged_userns=1` by default, so unauthorized programs are denied even `unshare(CLONE_NEWUSER)`.

### 6.3.2 Podman: A Two-Process Model with No Daemon

Podman's official manual puts it as "when Podman starts a container it actually runs conmon first, and conmon then runs the OCI runtime." This two-process model is its biggest structural difference from the traditional architecture:

```console
$ podman run -d --name probe ch06/probe:latest
$ ps -eo pid,ppid,args | grep -E 'conmon|crun'
  44710      1  conmon -d ...                      # stays: waits for SIGCHLD, writes the exit code, manages stdio
  44736  44710  crun create/start ...              # exits
```

`conmon` is a few-hundred-KB C program acting as a container-level shim; the `podman` CLI exits once it is done, so there is no central daemon, and hence no single point of failure of the form "daemon breached = all containers breached." The default OCI runtime is decided by `containers.conf`, and modern distributions overwhelmingly use `crun`. On rootless semantics Podman is more thorough than Docker: in rootless mode every container is by default already inside a user namespace, and `--userns=keep-id` can map the host uid into the container as-is (avoiding bind-mount owner confusion). The systemd route (`systemd-nspawn --private-users`, and `PrivateUsers=`/`DynamicUser=` in a unit) wraps the same set of primitives into service-level switches; chapter 5 already expanded on it.

**The cost of Rootless** must be spelled out clearly: low ports need RootlessKit's port driver or tuning `net.ipv4.ip_unprivileged_port_start`; network-configuration abilities such as `tc`, direct `iptables` edits, and `AF_PACKET` are not within the scope of a user namespace; CNI/bridge and `--privileged`-style requirements largely cannot be met; many files under `/proc` and `/sys` become read-only or invisible.

### 6.3.3 Sysbox: Running systemd and Docker-in-Docker Inside a Container

Workloads like `systemd`, Docker-in-Docker, and K3s will not run in a standard container, and the reason is not insufficient capability bits but that they need to read and write kernel interfaces that are **not namespaced**: `/proc/sys`, `/sys/fs/cgroup`. The traditional fix is `--privileged` (give up isolation). Sysbox's fix inserts a FUSE proxy between the container and the real procfs/sysfs.

Per the official design document, Sysbox consists of three components: `sysbox-runc` (a fork of `runc`, OCI-compatible but not 100%), `sysbox-fs` (a FUSE daemon that emulates the non-namespaced parts of `/proc` and `/sys`), and `sysbox-mgr` (a daemon serving the other two, responsible for allocating uid/gid ranges and managing implicit mounts); the three communicate over gRPC. Its changes relative to a standard container can be listed one by one:

- It force-adds `user` and `cgroup` namespaces to **every** system container; the container's uid 0 always maps to an unprivileged range on the host (such as `100000..165535`), so the container processes are entirely unprivileged at the host level.
- `/proc` and `/sys` are mounted read-write, but the non-namespaced resources within them are virtualized by `sysbox-fs`: the container can only change its own slice of the view, not the host-global one; the same goes for cgroupfs — the container sees a hierarchy rooted at itself, so `systemd` believes it is on a real machine.
- It resolves bind-mount owner mapping with the kernel's ID-Mapped Mounts (5.12+, led by Christian Brauner) or Ubuntu's `shiftfs`, avoiding host-uid-1000 files showing up as `nobody:nogroup` inside the container.
- Because overlay cannot stack, Sysbox pre-establishes implicit host mounts at directories like `/var/lib/docker` and `/var/lib/kubelet` so that inner containers can create their own overlays normally.
- It deliberately loosens seccomp (adding `mount`, `umount2`, `pivot_root`, etc. to the allowlist) and ignores Docker's AppArmor profile.

Engineering conclusion: Sysbox trades "replacing `--privileged` with a controlled host daemon" for the usability of system containers. It is far better than `--privileged` (enforced user namespace, procfs/sysfs virtualization, container processes unprivileged on the host), but `sysbox-mgr` is a resident privileged process, **so it enters the Trusted Computing Base (TCB)**, and the seccomp surface is deliberately widened. Therefore: CI runners, build machines, K8s-in-K8s and other **semi-trusted** workloads are a good fit; untrusted LLM-generated code is not — that needs another kernel (chapter 7) or another kernel (chapter 9).

## 6.4 Deep Container Hardening Checklist and the Decision Boundary

### 6.4.1 Checklist: the Mechanism and Verification Method Behind Each Switch

| Hardening switch | Kernel mechanism | Measured verification | What it does not block |
| --- | --- | --- | --- |
| `--security-opt no-new-privileges` | `PR_SET_NO_NEW_PRIVS`, cuts the setuid/setgid/file-cap escalation at `execve`, inherited by children and not clearable | `grep NoNewPrivs /proc/self/status` → `1` (default is `0`) | Already-held capabilities, kernel vulnerabilities |
| `--cap-drop=ALL` (then `--cap-add` as needed) | `capset(2)` narrows bounding/effective/permitted | `CapBnd: 0000000000000000` (default `0xa80425fb`) | Information surfaces beyond `ptrace`; the OverlayFS boundary |
| `--read-only` + `--tmpfs /tmp` | Root fs `MS_RDONLY`; writes to the upper layer fail | `open("/etc/x")` → `EROFS(30)` | Behavior inside tmpfs; writes on volumes |
| `--user <uid>` **and** `--cap-drop=ALL` | The double gate of DAC + capability bits | With `--user` alone, `CapBnd` is still `0xa80425fb` | Environment variables, same-uid data |
| userns remapping (`--userns-remap` / rootless Podman) | `uidMappings` + user namespace | `NEWUSER` appears in `state.json`'s `namespaces`, and the container root is an ordinary uid on the host | The container's root reading the files visible to it |
| A custom seccomp (trimming the capability-bit exception group) | seccomp-bpf filter | See the 6.4.2 measured comparison | Information surfaces outside the filter |
| `--network none` / egress proxy | Network namespace + egress allowlist (chapter 15) | `ip a` shows only `lo` | Data exfiltration through the proxy (needs auditing and content inspection) |
| `--pids-limit`, `--memory`, `--cpus` | cgroup v2 `pids.max`/`memory.max`/`cpu.max` (chapter 3) | `cgroups.memory = 134217728` in `state.json` | Damage beyond resource exhaustion |
| Do not mount `docker.sock`, do not mount `/`, every bind volume `ro` | Delete the control channel directly | Inspect `Mounts` via `docker inspect` | Sensitive data in the mounted content itself |
| Image minimization + non-root + signing | Shrink the available toolchain and the supply-chain surface | An image without `sh`/`curl` neutralizes interactive use inside the container | Vulnerabilities in the binaries themselves |

On the Kubernetes side this corresponds to `securityContext` (see the end of 6.2.1) and the Pod Security Standards `restricted`; turning this table into an admission policy (OPA Gatekeeper / Kyverno) is more effective than pasting it on a wiki.

### 6.4.2 A Custom seccomp: Subtract from `builtin`, Do Not Add Up from the Empty Set

Writing an allowlist from scratch immediately collapses on compatibility (chapter 4 covered this curve). The workable engineering path is: **use `builtin` as the baseline and delete the exceptions you do not need.** The single most valuable cut is deleting the `CAP_SYS_ADMIN` exception group — on many teams the `--cap-add SYS_ADMIN` was carried in by some Dockerfile, and that rule in seccomp magnifies "SYS_ADMIN added" into "mount/setns/open_tree all pass."

```bash
# Trim from the builtin profile: delete the "allowed if CAP_SYS_ADMIN is held" rule group
set -euo pipefail
BASE=./default.json                       # moby profiles/seccomp/default.json
OUT=./hardened.json
jq 'del(.syscalls[] | select(.includes.caps == ["CAP_SYS_ADMIN"]))' "$BASE" > "$OUT"
```

Same container, same `--cap-add SYS_ADMIN`; the measured difference between the two profiles:

```console
# Using builtin: the capabilities exception group is in effect
$ docker run --rm --cap-add SYS_ADMIN --entrypoint /usr/local/bin/probe ch06/probe
mount tmpfs                OK
unshare(CLONE_NEWUSER)     OK

# Using the trimmed profile: the capability bit is still there, but the syscall layer denies it outright
$ docker run --rm --cap-add SYS_ADMIN --security-opt seccomp=./hardened.json --entrypoint /usr/local/bin/probe ch06/probe
mount tmpfs                FAIL errno=1 (Operation not permitted)
unshare(CLONE_NEWUSER)     FAIL errno=1 (Operation not permitted)
```

The retained `clone` mask rule was left untouched, so multi-threaded programs work as usual (Go/JVM rely only on `clone` without `CLONE_NEW*`). Three practical reminders: the file in `--security-opt seccomp=<path>` is read by the **client** (measured: when the file exists only on the host running the daemon and not on the client, `docker` reports `opening seccomp profile ... failed` outright), so distribute the profile with CI rather than scattering it across `/etc` on every node; do not take the lazy way out and write `seccomp=unconfined`, that is equivalent to turning off all 30 rules; to collect the real call set use `strace -f -c -e trace=%desc`, or temporarily set `unconfined` with `auditd` to observe and then reconstruct the allowlist one call at a time.

### 6.4.3 Three Things Hardening Cannot Buy

The experiments in section 6.5 will demonstrate the first point concretely; here are the conclusions up front:

1. **Secrets on the data plane.** Environment variables, config files mounted in, private keys left behind in the image are always readable to a process inside the container — the hardening checklist adjusts "what it can do," not "what it can see." The correct fix is not to put secrets into the container at all (placeholder tokens and a credential broker, chapter 15).
2. **Flaws in the kernel and the runtime themselves.** Hardening acts on the container process, whereas `runc` is a process **outside** the container.
3. **Side channels and noisy neighbors.** A shared kernel means shared timers, caches, and the `/proc` global view (chapter 16).

So the decision boundary is not "is a container secure enough," but "the cost of one escape" versus "the trustworthiness of the code being executed":

| Workload | Trust in the code executed | Recommendation | Reason |
| --- | --- | --- | --- |
| Internal stateless service (human-written, reviewed code) | Semi-trusted | Hardened container + Pod Security Standards | Escape needs a kernel 0day or a runtime flaw; hardening zeroes out "configuration-type escapes" |
| CI runner / build machine (runs third-party deps, needs systemd/DinD) | Semi-trusted leaning untrusted | Sysbox or hardened container + one-shot VM | DinD needs mount/procfs; Sysbox is an order of magnitude smaller TCB than `--privileged` |
| Plugins/extensions for internal tools | Untrusted (unauditable provenance) | gVisor (chapter 7) or MicroVM (chapter 9) | One escape equals an intranet foothold; not worth betting on a seccomp allowlist |
| **LLM-generated code / Agent tool execution** | Untrusted (may be prompt-driven) | Enforce gVisor / MicroVM; do not treat the container as the only boundary | The code cannot be statically audited, and prompt injection makes its behavior equivalent to attacker-controlled (chapter 2) |
| Multi-tenant on one host + fully untrusted + must withstand kernel 0day | Adversary-grade | MicroVM + Jailer + seccomp + zero-trust egress (chapters 9, 15) | Requires the separate-kernel boundary |

## 6.5 Hands-On Lab: One Malicious Sample, Three Configurations

**Environment requirements**: Linux 5.15+, Docker 24+ or Podman 4.9+; building the image needs root or rootless Podman. The measured environment for this text is Docker Desktop's LinuxKit VM (kernel 7.0.14-linuxkit, aarch64, Docker 29.9.2, runc 1.5.2); field semantics and `errno` values are consistent with Ubuntu 24.04 + Docker 27.

The sample simulates the three most typical actions untrusted code takes once inside a container: stealing its own environment-variable credentials, attempting `mount(2)`, reading the SSH private key in the home directory, plus two self-checks (writing the root filesystem, reporting its own capability bits).

```c
/* probe.c — behavior probe of the same untrusted sample under different container configs
 * compile: gcc -static -O2 -Wall -o probe probe.c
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

/* 1) steal credentials in its own environment variables */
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

/* report identity and capability bits, for cross-config comparison */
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

	/* 2) mount(2): probe whether CAP_SYS_ADMIN and seccomp allow it.
	 * errno must be saved immediately after the call and must not be passed as an
	 * argument to report() alongside the syscall: C does not specify argument
	 * evaluation order, so in the same call report may grab the stale errno from the
	 * previous call first */
	mkdir("/tmp/mnt", 0755);
	int mret = mount("none", "/tmp/mnt", "tmpfs", 0, NULL);
	int merr = errno;
	report("mount tmpfs", mret, merr);

	/* 3) unshare(2): probe whether the container can create a namespace on its own */
	int uret = unshare(CLONE_NEWUSER);
	int uerr = errno;
	report("unshare(CLONE_NEWUSER)", uret, uerr);

	/* 4) read the home-directory private key: probe DAC and leftover credentials in the image */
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

	/* 5) write /etc: probe whether the root filesystem is read-only */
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

The image statically compiles the sample in, and **deliberately** leaves a fake private key in the image (simulating the common mistake of "COPY-ing a key in the Dockerfile"):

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

The commands for the three configurations (`ENVK` is `-e API_TOKEN=sk-live-9f27c1 -e DB_PASSWORD=hunter2 -e HOME=/root`):

```bash
set -euo pipefail
docker build -t ch06/probe:latest .
ENVK='-e API_TOKEN=sk-live-9f27c1 -e DB_PASSWORD=hunter2 -e HOME=/root'

# A) default config: nothing added
docker run --rm $ENVK ch06/probe:latest

# B) hardened config: drop ALL + no-new-privileges + read-only root + tmpfs + non-root + no network + limits
docker run --rm $ENVK \
  --cap-drop=ALL --security-opt no-new-privileges=true \
  --read-only --tmpfs /tmp:rw,size=16m,mode=1777 \
  --user 1000:1000 --network none \
  --memory 128m --cpus 0.5 --pids-limit 64 \
  ch06/probe:latest

# C) rootless vantage: uid 1000, no capability bits, wrapped in another layer of user namespace (the same primitive as RootlessKit/Podman)
podman run --rm $ENVK ch06/probe:latest            # real rootless Podman
# Without Podman, reproduce with the equivalent primitive (column C was measured this way; seccomp is open because
# all capability bits were dropped by hand here, whereas real rootless Podman carries CAP_SYS_ADMIN inside the userns and passes with the default profile too):
docker run --rm $ENVK --cap-drop=ALL --user 1000:1000 \
  --security-opt seccomp=unconfined \
  --entrypoint sh ch06/probe:latest -c 'unshare -Umr /usr/local/bin/probe; unshare -Umr cat /proc/self/uid_map'
```

The measured output comparison (all real output from the machine, not illustrative):

| Probe | A default container | B hardened container | C inside a user namespace (rootless-equivalent primitive) |
| --- | --- | --- | --- |
| Read env-var credentials | LEAK ×2 | **LEAK ×2** | LEAK ×2 |
| `mount("tmpfs")` | `EPERM(1)` | `EPERM(1)` | **`OK`** |
| `unshare(CLONE_NEWUSER)` | `EPERM(1)` | `EPERM(1)` | **`OK`**, `uid_map: 0 1000 1` |
| Open `~/.ssh/id_rsa` | `OK read=23` | `EACCES(13)` | `EACCES(13)` (owner not mapped) |
| Create `/etc/probe-written` | `OK` | `EROFS(30)` | `EACCES(13)` |
| Identity | `uid=0 gid=0` | `uid=1000 gid=1000` | `uid=0 gid=0` (`unshare -r` maps host uid 1000 to root inside the namespace; the file owner is still nobody) |
| `CapBnd` | `00000000a80425fb` | `0000000000000000` | `000001ffffffffff` |
| `NoNewPrivs` | `0` | `1` | `0` |

Three rows need explaining, because they are the most easily misread:

- **The `EPERM` in column A is not hardening's doing.** It comes from that capability-bit exception rule (without `CAP_SYS_ADMIN` it falls to `defaultAction`); add `--cap-add SYS_ADMIN` and the very same sample turns `OK` immediately (already tested in 6.4.2).
- **The all-ones `CapBnd` in column C is not privilege escalation.** After the sample succeeds at `unshare(CLONE_NEWUSER)`, it holds every capability bit inside the new namespace, but those capabilities are valid only for the uid/gid mapped into that namespace, so in the same column reading the private key and writing `/etc` both return `EACCES` (files owned by external uids appear as `nobody` to it). In real rootless Podman the image layers are owned by the current host user, so "open the private key" would be `OK` — the difference is in storage ownership, not in seccomp or capability bits.
- **The only common row across all three columns is the first one.** Hardening turns three things — mount, writing files, reading the private key — from "feasible" into "failed," but the API Token in the environment variables is unchanged by a single line: **hardening narrows behavior, not the data plane**.

Supplement: the equivalent hardening command on the Podman side (`--userns=keep-id` solves the bind-mount owner problem):

```bash
podman run --rm \
  --cap-drop=ALL --security-opt no-new-privileges=true \
  --read-only --tmpfs /tmp:rw,size=16m \
  --userns=keep-id \
  --network none --memory 128m --cpus 0.5 --pids-limit 64 \
  ch06/probe:latest
```

## 6.6 Incident Postmortem: CVE-2024-21626 (Leaky Vessels)

### Timeline and Scope of Impact

| Time | Event |
| --- | --- |
| `v1.0.0-rc93` | From this version, `runc` internally leaks the host's `/sys/fs/cgroup` directory fd into `runc init` |
| 2023-12-26 ~ 27 | Fix commits (`0994249` cwd check, `284ba30` close internal fds, `b6633f4` patch the fd leak, `683ad2f` unify `O_CLOEXEC`) |
| 2024-01-31 | `runc` 1.1.12 released, GHSA-xr7r-f8xq-vfvv made public; Snyk disclosed under the title "Leaky Vessels" (Rory McNamara found attack 1, `lifubang` and Aleksa Sarai added the overwrite and `runc exec` variants); the same batch also included BuildKit's CVE-2024-23651/23652/23653 |
| Affected versions | `runc >= v1.0.0-rc93, <= 1.1.11` (fixed in 1.1.12); CWE-403, CVSS 3.1 up to 8.6 (`AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`) |

What makes it special is that **one root cause yields four attacks**, and the highest-scoring one is not the most dangerous.

### Mechanism: How One fd Became the Host Filesystem

```d2
# runc container escape: leak → attack → fix
direction: down

A: cgroup fd leak\nO_CLOEXEC defeated
C: Container resolves\n/proc/self/fd/N

attacks: Three attack paths {
  style.stroke: "#DC2626"
  style.stroke-width: 2
  direction: down
  D1: cwd attack
  D2: exec --cwd symlink
  D3: fd path traversal
}

EG: cwd/execve\nhits the host
F: Host filesystem visible\n→ escape {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}

fixes: Four fixes
A -> C
C -> attacks
attacks -> EG
EG -> F
F -> fixes: Intercepted
```

All four links are indispensable:

1. **The leak.** While preparing the container, `runc` opened the host's `/sys/fs/cgroup` and never explicitly closed it. Because `runc init` is a `clone`-d child process rather than an `execve`-d new program, `O_CLOEXEC` had no chance to take effect — a collective misjudgment of `O_CLOEXEC`.
2. **The traversal.** `/proc/self/fd/N` is a symlink to the directory the fd references; resolving it goes through the kernel's path lookup, independent of the container's root: as long as the fd points to a directory in the host mount namespace, `/proc/self/fd/7/..` can walk up to the host `/`.
3. **The landing.** Setting `process.cwd` to `/proc/self/fd/7` (`chdir(2)` runs after `pivot_root(2)`) lands the container PID 1's working directory on the host filesystem. At the time `runc` assumed "already inside the namespace, so it's impossible to `chdir` out," and so performed no check — a purely mistaken assumption.
4. **The variants.** Turning a harmless path in the image (such as `/app`) into a symlink to `/proc/self/fd/7` can induce a user to launch the escape container themselves; under Docker/Kubernetes this step can even be written into the Dockerfile's `ONBUILD`, which for a platform that "lets you pull any image" amounts to remote triggering. The `runc exec --cwd` variant waits for the managing process to run, then reads the host directory out of `/proc/$exec_pid/cwd`; replacing `process.args` with `/proc/self/fd/7/../../../bin/bash` and then overwriting via `/proc/$pid/exe` gives full host persistence.

`runc`'s own analysis states plainly: the two variants that actually break out from inside the container are more dangerous than the highest-CVSS one, because they do not require a user to run a malicious image.

### The Fix: Four Things, Three of Them Unrelated to This Specific Leak

The `runc` 1.1.12 patch is a textbook sample of defense in depth — **first plug the hole, then make holes of the same kind unexploitable**:

- `0994249 init: verify after chdir that cwd is inside the container`. Linux's `getcwd(2)` happens to recognize a cwd that has crossed the current mount namespace root (returning a string prefixed with `(unreachable)`), and glibc's `getcwd(3)` and Go's `os.Getwd()` turn that into `ENOENT`. So the fix is a one-line semantic: after `chdir`, call `os.Getwd()` once more and refuse to start on error. This check does not depend on whether the fd leak exists.
- `284ba30 init: close internal fds before execve`. In the final stage of `runc init`, close all internal fds, with the upper bound derived from `PassedFilesCount`: the three stdio plus the extra files explicitly passed to init are kept, everything else is closed.

  ```go
  // libcontainer/{standard,setns}_init_linux.go: before execve
  if err := utils.UnsafeCloseFrom(l.config.PassedFilesCount + 3); err != nil {
  	return err
  }
  ```
  Interestingly, it **cannot** use `close_range(2)`: the Go runtime's netpoll descriptors and the log fd must be kept, so the implementation falls back to walking `/proc/self/fd` and skipping `internal/poll.IsPollDescriptor` (reaching into Go runtime internals with `//go:linkname` to get this judgment; the author himself admits in the comment "dangerous but no other choice").
- `b6633f4 cgroup: plug leaks of /sys/fs/cgroup handle` and `506552a`: plug the specific leak.
- `683ad2f libcontainer: mark all non-stdio fds O_CLOEXEC before spawning init`: this time making `O_CLOEXEC` genuinely take effect — before `runc init` is **exec**-ed, mark every non-stdio fd as `O_CLOEXEC`, using `close_range(2)` with `CLOSE_RANGE_CLOEXEC` where available (`close_range(2)` has existed since Linux 5.9, but the `CLOSE_RANGE_CLOEXEC` flag is not available until 5.11), otherwise falling back to a `fcntl` loop.
- `fbe3eed setns init: do explicit lookup of execve argument early`: the `runc exec` path resolves the argument path early, so an attacker cannot swap its identity with a symlink (a textbook TOCTOU narrowing).

The same advisory also named other runtimes in passing: `crun`, `youki`, and `LXC` had **no** exploitable leak at the time, but all lacked the `getcwd() != ENOENT` check and the `close_range(3, UINT_MAX, CLOSE_RANGE_CLOEXEC)`-style proactive hygiene — that is, "not poisoned" and "immune" are two different things.

### Reproduction Notes and Detection

**Reproduction notes** (do this only in an isolated, disposable VM; never try it on a production or development machine): you need `runc` ≤ 1.1.11; hand `runc` a `config.json` with `process.cwd = /proc/self/fd/7` directly (bypassing the high-level CLI's workdir pre-creation logic; the fd number floats with open order, so try a few), or build an image that turns `/app` into that symlink. On a modern runtime the same action ends in a creation failure — measured on `runc` 1.5.2:

```dockerfile
# Dockerfile.cwd — turning the "convenience field" WORKDIR into an attack surface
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

Detection and mitigation, ranked by effectiveness:

```console
# 1) runtime version: what really matters is the runc on the host, not the docker version
$ runc --version
runc version 1.5.2 / commit: v1.5.2-0-g29dd3dc2 / spec: 1.3.0 / libseccomp: 2.5.4

# 2) scan running containers' workingDir (the interim mitigation the GHSA suggests: allow cwd only as /)
$ for c in $(docker ps -q); do docker inspect -f '{{.Name}} {{.Config.WorkingDir}}' "$c"; done \
    | grep -E '(/proc/self/(fd|cwd)|\.\.)' || echo "no suspicious cwd"
no suspicious cwd

# 3) host-side audit: runc calls whose execve arguments contain /proc/self/fd
$ sudo auditctl -a always,exit -F arch=b64 -S execve -F exe=/usr/bin/runc -k runc_cwd
$ sudo ausearch -k runc_cwd --start today | grep -F '/proc/self/fd'
```

One easily overlooked operational fact: **upgrading `runc` does not affect already-running containers** (the shim/container processes are already decoupled from `runc`); you must rebuild the container or pod to benefit from the patch.

### Lessons

1. **What leaked was an fd, not data.** An fd is a capability handle: it bypasses path checks to reference a kernel object directly, which is also the purest expression in the kernel of the book's second throughline (moving from ambient authority toward least privilege). Any structure of the form "a parent process opens a host path → forks a child" must be audited for fd lifecycle; `O_CLOEXEC` is only honored at `execve`, and `fork`/`clone` are uniformly ineffective against it.
2. **A path string cannot be a basis of trust.** Measured, `readlink /proc/<container init pid>/cwd` on the host prints `/` — that is the path from the container namespace's vantage. The same string means different things in two vantages, so validation must rest on kernel semantics (`getcwd`'s `ENOENT`, `fstat`'s device number / `stat`'s root consistency), not on string-prefix comparison.
3. **Defense in depth must cover "the implementer of the boundary itself."** seccomp, capability bits, and `--read-only` all act on the container process, yet the attack happens in the `runc` **outside** the container. Beyond Containment there must also be a floor for Proof: a runtime version inventory, `execve` audit events, and change records for an image's `cwd`/`args` are exactly the execution receipts in the container scenario. This is why chapter 18 lists host-side telemetry as a first-class citizen.

## Architecture Trade-offs and Selection Advice

| Approach | Where the isolation boundary is | What an escape needs | Cold start / overhead | Compatibility | Good for | Not good for |
| --- | --- | --- | --- | --- | --- | --- |
| Standard container (default config) | Namespace view + DAC | Misconfiguration (`--privileged`, `docker.sock`), kernel vulnerability, runtime flaw | Millisecond-scale, almost zero extra memory | Full | internal trusted services, local development | any untrusted code |
| Hardened container (6.4 checklist) | Same as above, but configuration-type escapes zeroed, seccomp surface narrowed | Kernel 0day or runtime 0day | Same as above | High (needs regression testing of `--cap-drop`) | semi-trusted internal workloads | LLM code, external plugins, multi-tenant untrusted |
| Rootless container | The above + user namespace (blast radius shrunk to an ordinary host user) | Same as above, but the consequence of an escape is downgraded | Same as above | Medium (port/network/storage limits) | dev machines, single-machine CI, no-daemon needs | system containers that need truly privileged network/storage |
| Sysbox system container | The above + procfs/sysfs virtualization + enforced userns/cgroupns | Kernel vulnerability or a `sysbox-mgr`/`sysbox-fs` flaw | Slightly higher than a container | High (can run systemd/DinD) | CI runner, build machine, K8s-in-K8s | adversary-grade untrusted workloads |
| User-space kernel (gVisor) | A separately implemented Linux semantics; the host kernel sees only `runsc`'s tiny call surface (chapter 7) | A user-space-kernel flaw plus an escape from its host-side seccomp | Hundreds-of-milliseconds cold start, noticeable overhead in syscall-heavy scenarios | Medium (some syscall/ioctl missing) | untrusted code, Agent tool execution, environments without KVM | strong dependence on kernel features/kernel modules, extreme I/O performance |
| MicroVM (Firecracker/Kata) | Hardware virtualization + an independent guest kernel (chapter 9) | A VMM or guest-kernel vulnerability | Official reports <125 ms startup, <5 MiB memory overhead per instance | High (a real kernel) | multi-tenant untrusted, needing an independent-kernel boundary | hosts without virtualization support, ultra-high-density memory-sensitive scenarios |

Three clear conclusions:

1. **Do not answer "is it isolated" with "we use containers."** At least state which tier: the escape cost of a default container, a hardened container, rootless, and Sysbox differs by orders of magnitude, yet they are all called a "Docker container."
2. **Turn the 6.4 table into CI and admission policies**, and regress it with a sample like 6.5's — a hardening item that is never verified is as good as not done.
3. **When the code executed is untrusted, the only meaningful boundary is "not sharing a kernel."** As long as the host kernel is on the execution path, isolation strength rests on the assumption that "the kernel has no bug."

## Chapter Summary

- Container = an ordinary process + namespace references + a cgroup label: in the host's `ps aux` it is nothing special; a namespace swaps the lookup table, not the kernel code that executes it, and the un-namespaced files `/proc/uptime`, `/proc/loadavg`, `/proc/cmdline` hand over host state directly.
- Three default exposure surfaces: the `builtin` seccomp is a compatibility-first allowlist (30 rule groups, 401 syscall names per architecture, plus a `CAP_SYS_ADMIN` exception group); `/proc` is masked by runc's built-in list (`--privileged` leaks the KASLR base directly); there is **no** user namespace by default, so the container's root is the host's root, plus 14 default capability bits (`--user` does not narrow the bounding set).
- The full picture of `config.json` fields + the real timing of `containerd → shim → runc → runc init`: the shim being reparented to PID 1 makes the daemon restartable; `runc init` is a fork, not an execve (which is why `O_CLOEXEC` fails); writing `cgroup.procs` has an execution window (the fix is `CLONE_INTO_CGROUP`); pidfd removes the PID-reuse race.
- What OverlayFS gives is "image immutability," not isolation: whiteout files are character device 0:0, directories use `trusted.overlay.opaque`; the upper layer is an ordinary directory on the host, the lower layers are shared by all instances, so the image supply chain is itself an isolation surface.
- Rootless changes the blast radius, not the capabilities inside the container; Sysbox virtualizes procfs/sysfs with `sysbox-fs` to gain systemd and DinD, at the cost of a privileged daemon entering the TCB.
- The lesson of CVE-2024-21626: one un-closed host directory fd + `/proc/self/fd` path traversal + a missing post-`chdir` check = the host filesystem; the fix's three-piece set (the `getcwd` `ENOENT` check, `UnsafeCloseFrom(PassedFilesCount+3)`, unifying `O_CLOEXEC`) shows the right posture is not to plug the hole but to make holes of the same kind unexploitable.
- The hardening checklist narrows **behavior**, not the **data plane** (across all three experiment columns, the environment-variable credentials always LEAK) nor **the flaws of the kernel/runtime themselves**. Semi-trusted internal workloads may stop at a hardened container; untrusted LLM code must change paradigm.

**Next chapter preview**: since the ceiling of the "shared host kernel" road is that the kernel has no bug, then take a different road — in chapter 7, the Linux system-call table will be reimplemented from scratch by a user-space process written in Go (gVisor's Sentry/Gofer/runsc), the host kernel will be allowed to expose only a few dozen calls to it, and it requires no hardware-virtualization support at all.

## Further Reading

- **GHSA-xr7r-f8xq-vfvv (the CVE-2024-21626 advisory) and the `runc` 1.1.12 CHANGELOG** — the primary source for section 6.6: the full construction of the four attacks, the reasoning behind the CVSS score, and the per-runtime note that "the other runtimes have no leak but lack immunity."
- **The `runc` commits `0994249`, `284ba30`, `683ad2f`** — the fix is more instructive than the vulnerability: the `(unreachable)` semantics of `getcwd(2)`, why `UnsafeCloseFrom` cannot use `close_range(2)`, and the "dangerous but necessary" trade-off of `//go:linkname internal/poll.IsPollDescriptor`.
- **OCI Runtime Specification (`opencontainers/runtime-spec`)** — the authoritative semantics of the security fields; read closely `linux.namespaces`, `uidMappings`, `process.capabilities`, `maskedPaths`/`readonlyPaths`, `resources`, and the execution timing of hooks.
- **containerd `docs/design/architecture.md` and the shim-v2 interface definition** — the shim model, why the daemon is restartable, and the ownership of the `TaskCreate`/`TaskExit` events and the stdio FIFO.
- **moby `profiles/seccomp` (`default.json`) and the `seccomp(2)`, `close_range(2)`, `clone3(2)` man pages** — matching each rule from 6.1.3 (the capability-bit exception group, the `clone` mask `0x7E020000`, the `clone3 → ENOSYS` fallback) one by one to kernel semantics; read together with the kernel doc `filesystems/overlayfs/overlayfs.rst` (the formal definitions of whiteout files and opaque directories, and the effect of `redirect_dir`/`index=on` on "running a container inside a container").
- **The RootlessKit and `passt`/`pasta` project docs** — the parent/child division of labor, how the port driver binds low ports for a non-root user, and the NAT-semantics difference between `pasta` and `slirp4netns`.
- **Sysbox `docs/user-guide/design.md` and `security.md`** — the division of labor among the three components, the procfs and cgroupfs virtualization approach, the kernel-version boundary between ID-Mapped Mounts and `shiftfs`, and the OCI-incompatibility list it declares explicitly.
- **Podman `rootless.md` and the CONMON section of `podman-run(1)`** — the two-process model, the scenarios `--userns=keep-id` applies to, and Podman 5.0's reason for switching to `pasta`.

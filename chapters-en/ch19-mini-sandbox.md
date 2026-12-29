# Chapter 19: Hand-Writing a Production-Grade Mini-Sandbox from Scratch (Capstone Project)

> **Learning objectives for this chapter**:
> - Assemble the isolation primitives of Chapters 3–16 into a clearly structured, testable sandbox engine with a single declarative policy.
> - Write the four core modules yourself in Rust: the process isolator, the Landlock/seccomp filters, the placeholder credential proxy, and the audit-and-reclaim reaper.
> - Unify the process-level, Firecracker, and Wasmtime backends under one "policy-driven" scheduling entry point via the `SandboxDriver` trait.
> - Verify with an automated red-team script that defense in depth genuinely stops six classes of typical attacks, and keep it guarding CI long-term.

## 19.0 Opening: A Checklist-Perfect Sandbox, Host Root Stolen by One fd

Last year a team shipped an AI coding agent that executes model-generated code. Their security-review checklist looked impeccable: it ran in Docker, the default seccomp profile was on, capabilities were dropped, and egress was restricted with a single `iptables` rule. Three months later, during an internal audit, the security team found that the host had been taken over as root — tracing it back, the culprit was neither the model nor that `iptables` rule, but a runc file-descriptor leak that had no public identifier at the time (later disclosed as CVE-2024-21626 "Leaky Vessels"; see the three classes of composition boundary failures summarized in Section 19.5 and the full post-mortem in [Chapter 6, Section 6.6](ch06-oci-container-hardening.md#6-6-cve-2024-21626-leaky-vessels)). The unsettling part: **every item on the checklist was "configured correctly," yet the combination still fell.**

This incident exposed the most stubborn contradiction in sandbox engineering: **isolation strength lives in no single layer, but in the seams between layers.** Docker, `bwrap`, and Firecracker are each excellent off-the-shelf pieces, but the moment a product requirement exceeds their default assumptions — "let the model touch only these three directories," "allow 443 to only these two domains," "the secret never enters the sandbox" — engineers are forced to patch on top of someone else's code boundary, patch upon patch, until nobody can say which capabilities are left along a given execution path.

This chapter closes the whole book. The way to do it is not to recommend yet another better off-the-shelf piece, but to **write a sandbox engine `minisb` of under 3,000 lines from scratch**, reassembling each earlier chapter's blocks according to our own policy:

- **Declarative policy (19.1)**: one YAML states "what is allowed," making every layer's intent auditable, diffable, and replayable;
- **Four-module engine (19.2)**: process isolator, Landlock+seccomp, placeholder credential proxy, audit-and-reclaim reaper — the four modules correspond to the book's four capability lines;
- **Pluggable backends (19.3)**: the `SandboxDriver` trait folds process primitives, Firecracker, and Wasmtime into one interface, realizing the isolation spectrum (see Chapter 1);
- **Red-team acceptance (19.4)**: write the attacks into CI, so "composition failure" is caught before merge.

One motivation runs through the whole chapter: **depend on no single layer.** The runc escape pierced four defenses — namespaces, pivot_root, seccomp, and capabilities — because they share the same view of kernel objects; a leaked fd is a capability handle delivered across the boundary out of bounds. From the first line of code, `minisb` treats "never hand a surplus capability into the sandbox" as a design constraint, not after-the-fact hardening.

Calling this "production-grade" does not mean it is more secure than Docker; it means it meets three checkable engineering criteria: intent is singular (one policy, no second source of truth hidden in command-line flags or source constants), decisions are auditable (every veto and every grant lands in the same audit stream), and behavior is regressable (the same policy plus the same attack may be red in CI today but cannot go green tomorrow). These three are exactly what "patching on top of off-the-shelf pieces" least manages to hold: a patch's intent is scattered across code comments, and nobody re-runs the full suite against a patch's boundary. This chapter turns the three into a skeleton with `minisb`: the policy layer converges intent, the engine layer executes intent, the audit layer records independently, and the red-team layer is responsible for falsification. The isolation spectrum, the permission-paradigm shift, and the Containment and Proof main lines reappear again and again in every interaction of these three layers.

## 19.1 Declarative Policy Spec: Making Composition Auditable

`minisb`'s entry point is not command-line arguments but a `policy.yaml`. It is the concrete carrier of the book's Principle of Least Authority (POLA) and capability security: the policy has no "what to open for the container," only "which capability handles the sandbox was handed" — readable/writable paths, connectable ports, replaceable credential placeholders. Anything not named in the policy does not exist by default (Default-Deny).

### A Complete Policy Example

The complete policy file is at `labs/ch19-mini-sandbox/policies/code-agent.yaml` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/policies/code-agent.yaml)) and is used together with the lab project's `validate` subcommand. Core fields excerpted:

```yaml
apiVersion: minisb.dev/v1
kind: SandboxPolicy
metadata: { name: code-agent-run-42 }
spec:
  runtime: { backend: auto, timeoutSeconds: 30 }
  image: { rootfs: /var/lib/minisb/rootfs/debian-slim-12, readonly: true }
  mounts:
    - { target: /workspace, host: /srv/jobs/42/code, mode: rw }
    - { target: /usr, host: /var/lib/minisb/rootfs/debian-slim-12/usr, mode: ro }
  limits: { cpu: "2", memory: 512Mi, pids: 128, diskQuota: 1Gi }
  network:
    mode: proxy
    proxyListen: 10.220.0.1:18080
    egress:
      - { host: pypi.org, port: 443 }
    denyMetadata: true
  credentials:
    - placeholder: "__PYPI_TOKEN__"
      upstream: "https://vault.internal/acme/pypi"
      inject: { header: "Authorization", format: "Bearer {token}" }
      match: { hostSuffix: pypi.org }
  audit: { output: /srv/jobs/42/audit.jsonl, onTimeout: kill, recordExecReceipt: true }
```

Every section of this YAML traces back to a specific chapter: `mounts`/`maskedPaths` are Chapter 3's mount namespaces, `limits` is Chapter 3's cgroup v2, `network.egress` is Chapter 15's egress allowlist, `credentials` is Chapter 15's placeholder tokens, `audit` is Chapter 18's provability. The policy itself is the book's table of contents.

### Parsing & Validation: Blocking Dangerous Combinations Before Execution

Policy parsing is not done once `serde_yaml::from_str` returns. The validator must catch "composition-level" errors **before execution** — which is exactly why the runc incident was not caught earlier: every field looked valid in isolation, and only the combination was lethal. `minisb`'s policy validator enforces the following hard rules (the real implementation lives at `labs/ch19-mini-sandbox/src/policy/validate.rs`, see [GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/policy/validate.rs); the policy structs are parsed in [policy/mod.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/policy/mod.rs) with `#[serde(deny_unknown_fields)]`, so unknown fields error out directly):

```rust
// src/policy/validate.rs —— key validation rules (excerpt, consistent with the lab source file)
// 1) Absolute + canonical paths: reject relative paths, `..`/`.`, repeated separators, and trailing slashes.
fn is_canonical_abs(raw: &str) -> bool {
    let path = Path::new(raw);
    if !path.is_absolute() || raw.contains("//") { return false; }
    if raw.len() > 1 && raw.ends_with('/') { return false; }
    path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

// 2) Overlapping-mount detection: reject when two host paths are prefixes of each other and their modes differ.
let overlaps = Path::new(&b.host).starts_with(Path::new(&a.host))
    || Path::new(&a.host).starts_with(Path::new(&b.host));
if overlaps && a.mode != b.mode {
    errs.push(PolicyError::OverlappingMounts { a: a.target.clone(), b: b.target.clone() });
}

// 3) Capability ceilings: the policy expresses intent, the engine keeps a veto (constants at the top of validate.rs).
pub const MAX_PIDS_CEILING: u32 = 4096;
pub const MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
if p.spec.limits.pids > MAX_PIDS_CEILING {
    errs.push(PolicyError::ExceedsCeiling { field: "pids", ceiling: MAX_PIDS_CEILING as u64 });
}

// 4) A credential placeholder must be covered by some egress host on label boundaries, or the "injection rule" can never match.
let covered = net.egress.iter().any(|e| host_matches_suffix(&e.host, &c.match_rule.host_suffix));
if !covered {
    errs.push(PolicyError::UnreachableCredential(c.placeholder.clone()));
}
```

Beyond that, the validator rejects: relative/non-canonical `maskedPaths`/`tmpfs`, duplicate mount targets, a root mount point `/`, `cpu/memory/diskQuota` over the ceiling, a loopback/unspecified `proxyListen`, `mode: none` with `egress` or credentials configured, invalid placeholders/injection headers (forbidding injection of hop-by-hop headers such as `Host` and `Content-Length`), and a `hostSuffix` not covered by any egress entry.

Rule 3, the "capability ceiling," is the watershed between `minisb` and configuration-type tools: the policy expresses intent, the engine keeps a veto. Even if a tenant's YAML writes `memory: 1Ti`, the engine clamps it against its own ceiling or rejects it outright, and records that veto in the audit. **The validator's value lies not in stopping obvious mistakes, but in stopping combinations where "every layer is right and only the composition is wrong"** — the same logical chain as the Section 19.4 red-team suite and the Section 19.5 checklist of the three composition boundary failure classes.

It is worth dwelling on why YAML rather than JSON was chosen as the policy format: a policy is a security contract that humans read and diff line by line in a PR; YAML's indentation makes the ownership of `mounts` versus `limits` obvious at a glance, and its comments can explain in place "who this ro mount is for." But YAML's flexibility is also a risk (anchors, multi-document, implicit types), so `minisb` deserializes straight into a strongly typed `Policy` right after parsing, and all downstream logic trusts only the typed view, never touching the raw string again — the same idea as the validator's three gates ("make paths absolute, detect overlaps, clamp capabilities"): fold ambiguous text into an unambiguous data structure as early as possible. From a capability-security perspective, this policy is essentially a capability list: it does not write "the sandbox was granted root," only "the sandbox got read/write on these three paths, connect on these two ports, and replacement authority for this placeholder" — ambient authority is replaced item by item with explicit authorization here.

The diagram below gives `minisb`'s overall data flow: the policy is the single source of truth, the four modules consume the same policy, the backend is dispatched by `SandboxDriver`, and the audit collects evidence on a side channel.

```d2
direction: down

p: policy.yaml\nDeclarative policy
v: Policy validator\npaths/overlap/ceilings
m1: Module 1\nProcess isolator\nclone3+\npivot_root
m2: Module 2\nLandlock+\nseccomp
sbx: Untrusted code\nin sandbox

p -> v
v -> m1
v -> m2
m1 -> sbx
m2 -> sbx
```

(Continued from the previous diagram) Once the sandboxed code runs, egress traffic goes through the credential proxy, and `/proc` and cgroup access is handed to the audit-and-reclaim module to persist.

```d2
direction: down

v: Policy validator
sbx: Untrusted code\nin sandbox
m3: Module 3\nCredential proxy
m4: Module 4\nAudit & reclaim
au: audit.jsonl\nExecution receipts

v -> m3
v -> m4
sbx -> m3: egress
sbx -> m4: /proc·cgroup
m4 -> au
```

```d2
direction: down

v: Policy validator
drv: SandboxDriver\nbackend dispatch {
  shape: diamond
}
b1: process
b2: firecracker
b3: wasmtime

v -> drv
drv -> b1
drv -> b2
drv -> b3
```

## 19.2 Core Engine: Four Modules

The engine's target platform is Ubuntu 24.04 / Linux 6.8+, and it needs root (or a delegated cgroup subtree plus an unprivileged user namespace). The lab project `labs/ch19-mini-sandbox/` ([GitHub source](https://github.com/noexcs/sandbox/tree/main/labs/ch19-mini-sandbox)) uses `tokio` to drive the proxy's and audit's async I/O, `serde`/`serde_yaml` to parse the policy, `sha2`/`hex` to maintain the audit hash chain, and `thiserror`/`anyhow` to express errors; Linux system calls (`clone3`, `pivot_root`, `close_range`, cgroup v2, Landlock, seccomp) are all issued directly through `libc::syscall`, with no extra wrapper crates, so policy validation, egress/SSRF validation, proxy forwarding, the audit hash chain, and seccomp BPF program construction all compile and unit-test on macOS, while Linux-only modules uniformly return an `UnsupportedPlatform` error on non-Linux.

### Module 1: clone3/pivot_root/cgroup

This is the culminating synthesis of Chapter 3. The mechanism details are primarily Chapter 3's job; here we discuss only the **composition order** — and composition order is exactly where the security lies. `minisb` chooses `clone3(2)` (introduced in Linux 5.3) to carry all namespace flags in one shot, rather than `fork` first and then several `unshare(2)` calls: one syscall into the new namespaces eliminates the intermediate-state window of "already forked but not yet in a namespace" (TOCTOU, see Chapter 4).

The rootfs is assembled from a host directory as a **bind mount base plus a writable tmpfs layered on top**, then the root is switched over with `pivot_root(2)` — more thorough than `chroot(2)`, because `pivot_root` replaces the entire root mount, leaving the old root at a position that can be unmounted with `MNT_DETACH` (see Chapter 3's "The Difference Between pivot_root and chroot").

**Key point: `clone3` constructs the kernel's `struct clone_args` directly via `libc::syscall`**, bypassing still-evolving wrappers for `clone3` to guarantee field-for-field alignment with the kernel ABI. The real implementation lives at `labs/ch19-mini-sandbox/src/isolator/clone.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/isolator/clone.rs)):

```rust
// src/isolator/clone.rs —— clone3 hitting the kernel ABI directly (excerpt)
#[repr(C)]
#[derive(Default)]
struct CloneArgs3 {
    flags: u64, pidfd: u64, child_tid: u64, parent_tid: u64,
    exit_signal: u64, stack: u64, stack_size: u64, tls: u64,
    set_tid: u64, set_tid_size: u64, cgroup: u64,
}
const NS_FLAGS: u64 = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET
    | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP | CLONE_NEWTIME;
// flags adds CLONE_PIDFD, exit_signal uses its own field, stack=0 lets the child run on a COW copy of the parent stack
let raw_pid = unsafe { libc::syscall(SYS_CLONE3, &args as *const CloneArgs3, size_of::<CloneArgs3>()) };
if pid == 0 {
    // Child: block on the socket until the parent has written uid_map/gid_map and set up the cgroup, then enter child_entry
    read_exactly(child_sock, &mut go)?;
    let code = match child_entry(&ctx, child_sock) { Ok(()) => 127, Err(_) => 125 };
    unsafe { libc::_exit(code); }
}
```

Namespace flags are not hand-forged bit values — `clone3`'s flag field is 64 bits wide; the bit values are stable across kernels but easy to mix up (`CLONE_NEWPID` and `CLONE_NEWNET` differ by a single bit, and getting one wrong silently drops a whole isolation dimension). The implementation centralizes the constants at the top of `clone.rs` with a kernel-version note on each; with `args.stack = 0` and no `CLONE_VM`, the child uses a copy-on-write copy of the parent's stack, so after returning from `clone3` the child takes the `pid == 0` branch straight into `child_entry` without a hand-written assembly stack stub. `CLONE_PIDFD` also returns a pidfd for later race-free signaling and reclamation.

The child's (already in brand-new namespaces) execution sequence is the single most memorable passage of this chapter — **order is security**. The real implementation lives at `labs/ch19-mini-sandbox/src/isolator/child.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/isolator/child.rs)); the mount/pivot_root details are in the same directory's [rootfs.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/isolator/rootfs.rs), and the cgroup limits in [cgroup.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/isolator/cgroup.rs):

```rust
// src/isolator/child.rs —— sandbox-side initialization sequence (excerpt, consistent with the source file)
pub fn child_entry(ctx: &ChildCtx, sync_fd: i32) -> Result<(), SandboxError> {
    rootfs::make_root_private()?;                         // (1) MS_REC|MS_PRIVATE
    rootfs::assemble_rootfs(ctx)?;                        // (2) read-only bind + declared mounts + tmpfs
    rootfs::pivot_root_into()?;                           // (3) pivot_root + old root MNT_DETACH
    rootfs::mount_special_readonly()?;                    // (4) read-only /proc /sys, minimal /dev
    rootfs::mask_paths(&ctx.masked_paths)?;
    close_all_fds_except(&[sync_fd])?;                    // (5) close_range(2), keeping stdio and the handshake fd
    set_no_new_privs()?;                                  // (6) PR_SET_NO_NEW_PRIVS = 1
    clear_capabilities()?;                                // (7) capset cleared + ambient set cleared
    landlock::apply(&ctx.fs_paths, &ctx.net_ports)?;      // (8) Landlock file/TCP port rules
    let profile = seccomp::build_default_profile()?;
    let listener_fd = seccomp::install(&profile, true)?.ok_or(...)?;
    send_fd(sync_fd, listener_fd)?;                       // handed to the parent for supervision via SCM_RIGHTS
    wait_ack(sync_fd)?;
    std::env::set_current_dir(&ctx.cwd)?;                 // (9) chdir → execve
    exec_target(ctx)
}
// close_all_fds_except: sort keep, then close_range(from, k - 1) segment by segment, finally close_range(from, u32::MAX)
```

Step (5) is the chapter's "aha moment": **`close_range(2)` (Linux 5.9+) clears the fd table before `execve`.** The essence of that runc escape was an internal fd that lacked `O_CLOEXEC`: when it `exec`ed the container init, it handed a reference to the host filesystem into the sandbox as a capability handle — namespaces, `pivot_root`, and seccomp all cannot stop it, because it is an **already-legitimately-held reference** (`openat` is a legal syscall, and an fd is an authorized capability). `minisb` never opens an extra fd before exec and unconditionally `close_range`s, so this entire class of "fd capability leaks" is **structurally nonexistent** in this engine. That is the concrete meaning of "depend on no single layer": not adding one more rule to seccomp, but never giving a capability handle a chance to cross a boundary.

After `clone3`, the parent does three things: write the user namespace's `uid_map`/`gid_map` (first `deny`-writing `setgroups`), write the child pid into the cgroup, and let the child proceed via a synchronization socket; it then receives the seccomp listener fd the child sends over the same socket and replies with an acknowledgment byte. The parent-side startup and synchronization timing is as follows:

```d2
direction: down

pr: Parent (minisbd)
cg: cgroup v2
ch: Child (clone3)
sb: Command in sandbox

pr -> cg: mkdir /sys/fs/cgroup/minisb/j42
pr -> cg: write memory.max / cpu.max / pids.max
pr -> ch: clone3(all ns + CLONE_NEWUSER)
ch -> ch: block on sync socket
pr -> ch: write uid_map/gid_map (setgroups=deny)
pr -> cg: write cgroup.procs (child into confined group)
pr -> ch: release on sync
ch -> ch: pivot_root → close_range → no_new_privs → cap drop
ch -> ch: landlock + seccomp lock down
ch -> pr: SCM_RIGHTS send seccomp listener fd
pr -> ch: ack byte
ch -> sb: execve(target command)
note: Child tracked via pidfd; reclamation signals the whole process tree
```

Hidden in the parent's three tasks is Module 1's sneakiest failure mode: the **`uid_map` race**. Once `clone3` returns with `CLONE_NEWUSER`, the child is immediately in the new user namespace, but its `uid_map` is still empty — the kernel maps its uid to the overflowuid, so any access to a host-owned file returns `EPERM`. If the child races ahead to `pivot_root` or `openat` before the parent has written `uid_map`, it gets an error indistinguishable from "the permission was genuinely denied," causing intermittent startup failures. `minisb` nails this shut with an anonymous `socketpair` handshake: the child's first act after entering is to block on a `read` over the socket; the parent writes `uid_map`/`gid_map` (and `deny`-writes `setgroups` first, otherwise writing `gid_map` unprivileged returns `EPERM` directly) and then `write`s a single byte to release it, and only then does the child continue the mount sequence. Pits like this — "safe only when the order is right, intermittent failure when it is wrong" — are exactly why a composed sandbox is easier to break than a single-layer wrapper, and therefore why it needs the 19.4 red-team regression even more.

### Module 2: Landlock + seccomp Tightening

Chapter 4 explained their division of labor thoroughly: **seccomp guards "can this syscall be called, and with what arguments," Landlock guards "what can be done to this path/this port."** The former is a syscall-granularity allowlist; the latter is capability-additive file/network access control that tightens as it is inherited down the process tree. `minisb` uses Landlock to express the policy's `mounts`/`network.egress`, and seccomp to express "expose only the minimal syscall surface."

Landlock entered the mainline in Linux 5.13 (ABI v1: basic file-system rules), was upgraded to ABI v2 in 5.19 (adding the `REFER` cross-directory reference), ABI v3 in 6.2 added `TRUNCATE`, and only ABI v4 in 6.7 introduced the network `LANDLOCK_ACCESS_NET_BIND_TCP`/`_CONNECT_TCP` (TCP bind/connect rules, consistent with Appendix B) — **network rules require at least v4; v3 and below have no network capability bits at all**. The real implementation lives at `labs/ch19-mini-sandbox/src/filters/landlock.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/filters/landlock.rs)) and loads them with three raw syscalls 444/445/446:

```rust
// src/filters/landlock.rs —— raw syscalls load file path + TCP port rules (excerpt)
let abi = query_abi()?;                       // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
if !net_ports.is_empty() && abi < 4 {
    return Err(SandboxError::BackendUnavailable(
        "Landlock ABI >= 4 (Linux 6.7) is required to enforce TCP port rules".into()));
}
let attr = RulesetAttr { handled_access_fs: handled_fs(abi), handled_access_net };
let ruleset_fd = syscall(SYS_LANDLOCK_CREATE_RULESET, &attr, attr_size, 0);
for p in fs_paths {
    // Open directory/file with O_PATH|O_CLOEXEC; authorize by fd rather than by pathname, eliminating symlink/TOCTOU races
    let fd = open_path(&p.guest)?;
    let access = if p.rw { rw_access } else { ro_access };
    add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &PathBeneathAttr { allowed_access: access, parent_fd: fd });
}
for port in net_ports {
    add_rule(ruleset_fd, LANDLOCK_RULE_NET_PORT, &NetPortAttr {
        allowed_access: NET_CONNECT_TCP, port: *port as u64,
    });
}
syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0); // irreversible tightening from here; children inherit it
```

Why no "silent downgrade": on an ABI v3 kernel the `AccessNet` bits do not exist, so the port allowlist would be hollow; the implementation therefore returns `BackendUnavailable` directly when `net_ports` is non-empty and ABI < 4, preferring startup failure over degrading to no port filtering when the policy demands "do not connect to that port." `Refer` (v2, `LANDLOCK_ACCESS_FS_REFER`) governs **cross-directory rename/hardlink**: without it, a process in the sandbox cannot rename/link a file from an authorized directory into another authorized directory (preventing a rename from "moving" a file out of the authorized domain to create a new reference); it is unrelated to bind-mount path resolution — the permission decision behind a mount point rests on the rule binding the underlying inode. Additionally, `PathBeneath` authorizes with an `O_PATH` fd, likewise eliminating "authorizing by path name" TOCTOU and symlink races (see Chapter 4).

seccomp constructs a classic BPF program in pure Rust (`labs/ch19-mini-sandbox/src/filters/seccomp.rs`, [GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/filters/seccomp.rs)), defaulting to `Errno(EPERM)` and allowing only on allowlist match; `build()` is a pure data transformation unit-testable on any OS, and only `install()` calls Linux's `seccomp(2)`. The key is **install timing**: the filter must be installed before the sandbox command `execve`s, or once the command is running it is no longer under control; and whether a given call needs to enter the allowlist depends on whether it executes before or after the filter lands — recall Module 1's order: we `close_range` at (5) and only install seccomp at (8), so `close_range` runs before there is any filter and need not be whitelisted, while `execve` still has to be allowed after installation (as does `chdir`, already on the allowlist):

```rust
// src/filters/seccomp.rs —— allowlist + auditable denial path (excerpt)
// BPF layout: validate arch → load nr → allowed: JEQ to ALLOW one by one → notify: JEQ to USER_NOTIF one by one
//          → ioctl only ALLOW when args[0] == TIOCGWINSZ → everything else RET_ERRNO(EPERM)
const SYS_CLONE3_GENERIC: i64 = 435; // 435 on both x86_64 and aarch64
pub fn default_notify_list() -> Vec<i64> {
    vec![
        libc::SYS_clone as i64, SYS_CLONE3_GENERIC, libc::SYS_unshare as i64,
        libc::SYS_setns as i64, libc::SYS_mount as i64, libc::SYS_umount2 as i64,
        libc::SYS_pivot_root as i64, libc::SYS_chroot as i64,
        libc::SYS_ptrace as i64, libc::SYS_reboot as i64,
        /* x86_64 additionally includes fork/vfork */
    ]
}
// Dangerous calls return SECCOMP_RET_USER_NOTIF; the parent's supervise() logs SyscallBlocked then replies EPERM:
let flags = if request_listener { SECCOMP_FILTER_FLAG_NEW_LISTENER } else { 0 };
libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &fprog);
```

The allowlist covers the basic calls needed by the dynamic linker/shared-library loading and shell redirection (`read`/`write`/`openat`/`mmap`/`newfstatat`/`readlink`/`dup2`/`ftruncate`/`rseq`, etc.), as well as the `socket`/`connect`/`sendto`/`recvfrom`/`sendmsg`/`recvmsg`/`poll`/`shutdown` calls needed to reach the host proxy over veth — miss one and a dynamically compiled `curl`/`dd`/`ls` or a `2>&1` redirect gets EPERM before `execve`; that is not "hardening," it is "it won't run at all." Note: `clone/fork/vfork/clone3/unshare/setns/mount/umount2/pivot_root/chroot/ptrace/reboot` are deliberately **not** allowed; instead they go into `default_notify_list()`: the filter returns `SECCOMP_RET_USER_NOTIF` for these calls, the child gets a listener fd from `install(&profile, true)` and passes it to the parent via `SCM_RIGHTS`; the parent's `seccomp::supervise` loop runs `SECCOMP_IOCTL_NOTIF_RECV`/`_SEND`, writing one `SyscallBlocked{syscall, errno}` per event and replying `-EPERM`. Only then does `SyscallBlocked` in 19.4's cross-validation have a real source rather than an empty assertion; `ProcessDriver` starts this supervisor automatically after launching the sandbox.

One should especially appreciate here that **seccomp and Landlock are two orthogonal cuts**: a fork bomb is stopped by seccomp (`clone` returns `EPERM` and leaves an audit record) with `pids.max` as backstop (see Module 4); whereas "connecting to a port it **should not**" is stopped by Landlock network rules — whose rule object is only a port number (`NetPortAttr { allowed_access: NET_CONNECT_TCP, port }`), which does not recognize host names and cannot express a host:port combination like `pypi.org:80`; "connecting to a host it **should not**" is verified by Module 3's proxy at the host:port level. The policy's `egress` writes `pypi.org:443`, but what lands in Landlock is only the port number 443. The seccomp layer does not care about the specific address at all (the `connect` address is a user-space pointer, invisible to BPF). Any design that hands "network isolation" solely to seccomp is half-empty — exactly the point Chapter 15's "egress is the boundary" stresses repeatedly, delivered in `minisb` jointly by Landlock + Module 3's proxy.

### Module 3: Placeholder Credential Proxy

Chapter 15 gave the paradigm of "the secret never enters the sandbox": the sandbox sees only the placeholder `__PYPI_TOKEN__`; the real key is substituted by a local proxy at egress time, and only for requests that match a `match` rule. `minisb`'s proxy listens on the policy's `proxyListen` and does two things: **egress allowlist verification** (any host:port not in `egress` gets a `403`; `CONNECT` is treated as the whole tunnel) and **HTTP header placeholder substitution** (the real value is fetched from `CredentialVault`). The implementation is split into four files under `labs/ch19-mini-sandbox/src/proxy/`: `cred_proxy.rs` (connection handling/substitution/forwarding), [egress.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/proxy/egress.rs) (allowlist/SSRF/URL parsing/redirect validation), [http.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/proxy/http.rs) (request/status line, headers, framing, and body relay), and [vault.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/proxy/vault.rs) (placeholder→real value, with TTL and `Debug` redaction; the offline lab loads via environment variable `MINISB_CRED_<PLACEHOLDER>`, production maps to the mTLS custodian at `credentials.upstream`).

Connection handling strictly separates reads and writes: after `client.into_split()`, the request line/headers are parsed only on `BufReader<OwnedReadHalf>`, while `403`/`502`/`503` and CONNECT's `200 Connection Established` are written only to `OwnedWriteHalf`, so the two halves no longer borrow against each other (this was the borrow conflict the old illustrative snippet ran into; the real file resolves it with `into_split`):

```rust
// src/proxy/cred_proxy.rs —— connection entry: split read/write + target resolution (excerpt, consistent with the source file)
let (read_half, mut write_half) = client.into_split();
let mut reader = BufReader::new(read_half);
let (request_line, headers) = match timeout(io_timeout, read_request_head(&mut reader, MAX_HEAD_BYTES)).await {
    Ok(Ok(h)) => h,
    Ok(Err(e)) => { /* 400/413 + error response */ return; }
    Err(_) => { /* 408 request header timeout */ return; }
};
let resolved = match resolve_request_target(&request_line, &headers) {
    Ok(t) => t,
    Err(e) => { /* 400/403 (with EgressBlocked audit) */ return; }
};
match resolved {
    ResolvedTarget::Connect(host_port) => handle_connect(reader, write_half, host_port, state).await,
    ResolvedTarget::Http { host_port, origin_form } => {
        handle_http(reader, write_half, request_line, headers, host_port, origin_form, state).await
    }
}
```

`resolve_request_target` supports `CONNECT host:port` (port required), absolute URIs (only `http://`; `https` must use CONNECT; a URL/Host with `@` userinfo gets 403 directly and logs `EgressBlocked`), and origin-form (takes the single `Host` header, rejecting conflicting multiple `Host` headers). After that, both CONNECT and cleartext HTTP go through the same egress validation:

```rust
// src/proxy/egress.rs —— default-deny + second check on the resolved IP (excerpt)
if !state.config.egress.allows(host_port) { /* 403 "target not in egress allowlist" + audit */ }
match state.config.egress.resolve_and_check(host_port).await {
    Ok(addrs) => addrs, // every A/AAAA passes is_forbidden_ip; only connect to these IPs afterwards
    Err(EgressError::ForbiddenIp { reason, .. }) => { /* 403 + EgressBlocked */ }
    Err(EgressError::DnsFailure { .. }) | Err(EgressError::EmptyResolution(_)) => { /* 502 */ }
    Err(other) => { /* 400 */ }
}
```

`is_forbidden_ip` rejects metadata/link-local (`169.254.0.0/16` and IPv4-mapped IPv6 forms), loopback, RFC1918 private networks, CGNAT (`100.64.0.0/10`), IPv6 ULA/link-local, unspecified, multicast/broadcast; `denyMetadata: true` additionally marks `169.254.169.254` explicitly as `metadata` (even with the switch off, link-local is still rejected by the more general SSRF rule). `resolve_and_check` resolves only once, validates **all** returned addresses, and hands the `SocketAddr` list to `connect_any` to connect directly, never resolving a second time, so a TTL=0 DNS rebinding cannot swap the target to an internal address after validation.

Placeholder substitution performs a triple match — the placeholder appears in the value, the header name equals `inject.header`, and the target host matches `match.hostSuffix` on **label boundaries** (`pypi.org` matches `pypi.org` and `files.pypi.org`, not `evilpypi.org`) — and only when all three hold is the whole header value rewritten to `inject.format` with the real value replacing `{token}`:

```rust
// src/proxy/cred_proxy.rs —— placeholder substitution (consistent with the source file)
pub async fn substitute_placeholders(
    headers: &[Header], target: &HostPort, creds: &[CredRule], vault: &CredentialVault,
) -> Result<(Vec<Header>, Vec<String>), VaultError> {
    let mut out = Vec::with_capacity(headers.len());
    let mut hits = Vec::new();
    for hdr in headers {
        let mut value = hdr.value.clone();
        for rule in creds {
            if !hdr.name.eq_ignore_ascii_case(&rule.inject.header) { continue; }
            if !host_matches_suffix(&target.host, &rule.match_rule.host_suffix) { continue; }
            if !value.contains(&rule.placeholder) { continue; }
            let token = vault.fetch(&rule.placeholder).await?;
            value = rule.inject.format.replace("{token}", &token);
            hits.push(rule.placeholder.clone());
            break;
        }
        out.push(Header { name: hdr.name.clone(), value });
    }
    Ok((out, hits))
}
```

When forwarding upstream, `handle_http` performs full validation and error mapping hop by hop: first `request_framing` determines the request body (both `Content-Length` and `Transfer-Encoding` present, or multiple conflicting `Content-Length`, gets 400 directly to prevent request smuggling), strips hop-by-hop headers (`Connection`/`Proxy-*`/`Keep-Alive`/`TE`/`Trailer`/`Upgrade`), rewrites `Host`, substitutes placeholders, and replies `503` when the vault is missing/expired (never forwarding the placeholder verbatim), then copies the body exactly by `Content-Length` or relays chunk by chunk under chunked (read/write timeouts return `408`/`502` respectively). On the response side, after reading the status line and headers, a `3xx` triggers `check_redirect` for each `Location`: relative paths are allowed (they still land on the already-validated host); absolute URLs, protocol-relative references, non-`http(s)` protocols, targets with userinfo, and targets outside the allowlist or resolving to forbidden IPs are all rejected, and the proxy does not follow redirects — it replies `403` and logs `EgressBlocked`; the response body is then relayed under four framings: `HEAD`/`1xx`/`204`/`304` no body, `Content-Length`, `chunked`, and read-to-EOF. In the CONNECT branch, after validation passes it connects to the validated IP, replies `200 Connection Established`, then copies bidirectionally between the two halves with `tokio::io::copy` — **the tunnel is end-to-end TLS, so the proxy does not and cannot rewrite headers**.

**Production-grade notes (what interviews and reviews always ask, and the boundary between `minisb` and a toy)**:

1. **HTTPS cannot have its header rewritten inside a TCP tunnel.** After CONNECT the connection is end-to-end TLS, so the proxy sees no cleartext header and naturally cannot change `Authorization`. Real systems take one of three roads: (a) the proxy does TLS termination and re-encrypts toward upstream (a controlled MITM; see Chapter 15's SNI/trust-boundary discussion); (b) the upstream credential custodian is itself an mTLS client trusted by the called service — the sandbox connects to the custodian, and the custodian holds the real key and connects to the real upstream (this is the role of `credentials.upstream`'s mTLS); (c) only apply to credentials that can be placed in a URL query or reached via redirect. `minisb` defaults to (b): the sandbox's CONNECT target is in fact the credential custodian's mTLS endpoint, and the custodian holds the real token before connecting to pypi — **the real secret does not even enter the proxy's memory**.
2. **Credential leases and auditing**: each substitution writes one audit event (which placeholder, which egress it matched, the which-th call), never recording the real value; the `Secret` type in `CredentialVault` has a `Debug` output of `Secret(***)`. This is a direct application of Chapter 18's "the audit must not become a leak point."
3. **Guard against DNS rebinding**: the allowlist check must re-check the **resolved IP** at `connect()` time, or `pypi.org` resolving to `169.254.169.254` would bypass the host-level allowlist (the classic cloud-metadata SSRF trick). `egress.rs`'s `resolve_and_check` binds "which IPs are validated" and "which IP is connected" to the same resolution result, and `connect_any` accepts only already-validated `SocketAddr`s.

### Module 4: Audit + Reclaim (PSI→JSONL)

Chapter 18 argued for "independent host-side observation." `minisb` reclaims and audits on two legs: cgroup v2's events and Pressure Stall Information (PSI) for **active circuit-breaking**, and JSONL for **evidence retention**. Compared with a home-grown eBPF collector (the `execsnoop` integration idea is discussed below), the cgroup interface needs no privilege and has clear semantics — the right trade-off within a 3,000-line budget. The real implementation lives at `labs/ch19-mini-sandbox/src/auditor/auditlog.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/auditor/auditlog.rs)) and, in the same directory, [reaper.rs](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/auditor/reaper.rs).

Each audit JSONL line is `{"seq":N,"prev":"<hex>","event":"...",...,"hash":"<hex>"}`, where `hash = SHA-256(seq | prev | canonical_event_json)`. `emit()` writes the file and `flush`es first, advancing `seq`/`prev` only on success; `verify_lines`/`verify-audit` recomputes line by line and checks `seq`, `prev`, and `hash`; tampering with a field, rewriting a hash, deleting or reordering records all report `ChainBroken{line}` at the first mismatch. The `receipt` field of `AuditEvent::Exit` can carry the chain head of the last record (`recordExecReceipt: true`) — Chapter 18's execution receipt:

```rust
// src/auditor/auditlog.rs —— hash chain (excerpt, consistent with the source file)
#[derive(Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64, pub prev: String,
    #[serde(flatten)] pub event: AuditEvent,
    pub hash: String,
}
fn compute_hash(seq: u64, prev: &str, event: &AuditEvent) -> Result<String, AuditError> {
    let event_json = serde_json::to_string(event)?;
    Ok(sha256_hex(format!("{seq}|{prev}|{event_json}").as_bytes()))
}
// emit(): write line + '\n' and flush, only then state.seq += 1; state.prev = hash
```

On the reclaim side, the decision logic is extracted into a portable state machine (unit-testable on macOS too); Linux's `watch` reads `memory.events`'s `oom_kill`, `pids.events`'s `max`, and `memory.pressure`'s `some avg10` every 100ms and feeds it; `parse_psi_some_avg10` and `parse_cgroup_events` are pure text parsing:

```rust
// src/auditor/reaper.rs —— timeout/OOM/pids/PSI hysteresis state machine (consistent with the source file)
pub fn step(&mut self, elapsed: Duration, sample: &CgroupSample) -> ReaperAction {
    if elapsed >= self.timeout { return ReaperAction::Kill(KillReason::Timeout); }
    if sample.oom_kill > 0 { return ReaperAction::Kill(KillReason::Oom); }
    if sample.pids_max > 0 { return ReaperAction::Kill(KillReason::Pids); }
    if sample.psi_some_avg10 > self.psi_some_max {
        self.over_streak = self.over_streak.saturating_add(1);
        if self.over_streak >= self.psi_streak_limit { ReaperAction::Kill(KillReason::Psi) }
        else { ReaperAction::RecordPressure(sample.psi_some_avg10) }
    } else { self.over_streak = 0; ReaperAction::Continue }
}
```

On a circuit-break, `watch` first writes the `Killed{cause}` audit event, then calls `kill_tree`: write `cgroup.freeze=1` to freeze, prefer writing `cgroup.kill=1` (Linux 5.14+; on failure fall back to reading `cgroup.procs` and sending `SIGKILL` one by one), and finally send `pidfd_send_signal(SIGKILL)` to the pidfd as a backstop, guaranteeing the whole process tree is killed and a reused PID is not signaled by mistake. The `MemoryPressure` event is recorded only while the threshold is exceeded consecutively but fewer than 5 rounds have elapsed; the 5th round escalates directly to `KillReason::Psi`.

If process-level exec evidence is needed ("which command actually ran, with what arguments"), you can integrate the `execsnoop` idea — attach an eBPF program on `tracepoint:sched:sched_process_exec` and write `comm/filename/argv` into the same `audit.jsonl` (eBPF collector details are primarily Chapter 18's job; `minisb` keeps it as an optional sidecar so it stays unprivileged itself).

On the reclaim line there are two easily overlooked edges. **The first is cgroup's "no internal process constraint"**: if `minisbd` writes a child into a parent cgroup that has processes of its own attached, writing `cgroup.procs` fails (v2 requires threads to attach only to leaf nodes), so the engine always `mkdir`s a dedicated leaf group (`/sys/fs/cgroup/minisb/j42`) before migrating. **The second is the `cgroup.kill` version gate**: `cgroup.kill`, which SIGKILLs the whole group in one step, only exists from Linux 5.14 on; older kernels must fall back to "read `cgroup.procs`, kill one by one + freeze," and this fallback logic is selected automatically in `kill_tree` based on write failure. The PSI threshold is not "lower is better" either — a brief spike in `memory.pressure`'s `some avg10` is often just normal page-cache reclaim jitter, and `minisb` uses "escalate only after N consecutive rounds over threshold" hysteresis to avoid killing a task that is about to recover on its own; this is also a miniature of Chapter 16's "PSI for both admission and circuit-breaking" in high-density scheduling. In addition, `limits.diskQuota` in this project only does format and ceiling validation; real disk quotas require the deployment side to enable file-system project quota on the rw mount (this lab does not call `quotactl` directly).

### Engine Code Tree and Module Boundaries

The four modules are not four parallel functions but subsystems with clear boundaries: policy types and validation live in `policy/`, shared read-only by every module; the isolator splits into a parent side (`clone.rs`) and a child side (`child.rs`), the two synchronized over an anonymous socket; the filters and the proxy are independent of each other; the auditor depends only on the cgroup file-system interface and depends on no module in reverse. It is exactly this "policy as root, modules one-directionally dependent" topology that lets the 19.4 red-team script replace only the policy file without touching the engine. The full code tree is below (the real files all live under `labs/ch19-mini-sandbox/`, [GitHub source](https://github.com/noexcs/sandbox/tree/main/labs/ch19-mini-sandbox)):

```text
labs/ch19-mini-sandbox/
├── Cargo.toml / Cargo.lock
├── README.md                     # dependencies, build, run, cleanup, security notes, and non-Linux reminders
├── policies/code-agent.yaml      # 19.1 policy example
├── src/
│   ├── main.rs                   # CLI: validate / run / proxy / verify-audit
│   ├── lib.rs / error.rs
│   ├── policy/
│   │   ├── mod.rs                # Policy/Mounts/Limits/Egress/CredRule and other types (serde)
│   │   └── validate.rs           # 19.1 validator: paths/overlap/ceilings/credential reachability
│   ├── isolator/
│   │   ├── clone.rs              # CloneArgs3 + one clone3 + SCM_RIGHTS handshake
│   │   ├── child.rs              # child_entry: pivot_root→close_range→caps→filters→execve
│   │   ├── rootfs.rs             # bind mount/tmpfs/pivot_root/mask_paths
│   │   └── cgroup.rs             # create leaf group, write memory.max/cpu.max/pids.max, freeze, migrate pid
│   ├── filters/
│   │   ├── landlock.rs           # Module 2: file paths + TCP ports (O_PATH fd authorization)
│   │   └── seccomp.rs            # Module 2: BPF allowlist + USER_NOTIF supervision + audit
│   ├── proxy/
│   │   ├── cred_proxy.rs         # Module 3: CONNECT allowlist + header placeholder substitution + forwarding
│   │   ├── egress.rs             # EgressSet: host:port + resolved-IP re-check/SSRF/redirects
│   │   ├── http.rs               # HTTP parsing, framing anti-smuggling, body relay
│   │   └── vault.rs              # CredentialVault: env loading/leases/TTL/Debug redaction
│   ├── auditor/
│   │   ├── reaper.rs             # Module 4: events/PSI parsing + hysteresis + kill_tree + watch
│   │   └── auditlog.rs           # AuditLog: JSONL hash chain/verification/execution receipts
│   └── driver/
│       ├── mod.rs                # SandboxDriver trait + BackendCaps
│       ├── schedule.rs           # 19.3 policy→capability matching, refusing silent downgrade
│       ├── process.rs            # Backend 1: process-level (reuses isolator/filters)
│       ├── firecracker.rs        # Backend 2: HTTP-over-unix-socket API
│       └── wasmtime.rs           # Backend 3: wasmtime run + WASI preopened directories
└── tests/
    ├── portable.rs               # 27 cross-platform unprivileged tests
    └── privileged.rs             # 3 Linux privileged tests (#[ignore])
```

In the lab project you can run the portable tests and policy validation in one go:

```bash
cd labs/ch19-mini-sandbox
cargo test                                  # 33 unprivileged tests pass; 3 privileged tests marked #[ignore]
cargo clippy -- -D warnings                 # zero warnings
cargo run -- validate --policy policies/code-agent.yaml
# output: policy 'code-agent-run-42' valid (backend=auto, egress=2, credentials=1)
cargo run -- run --policy policies/code-agent.yaml --audit /tmp/audit.jsonl -- /bin/true
# on Linux: exit code: 0; on macOS: unsupported platform error (non-zero exit)
```

> Note: `test/redteam/escape.sh` (the six-case script of 19.4) is given in the chapter; the lab project's cross-platform portable tests are in `tests/portable.rs`, and cases needing root/namespaces/KVM are concentrated in `tests/privileged.rs` and separated with `#[ignore]` to keep unprivileged CI from drifting. `main.rs`'s `validate`/`verify-audit` run on macOS as-is; the Linux-only parts of `run`/`proxy` return an explicit error on non-Linux. Containment is provided by isolator+filters+proxy, and provability by the auditor on an independent side channel; the two are deliberately decoupled, just as the book's third throughline stresses — **the component that produces isolation should not simultaneously be the sole judge of whether it was bypassed**.

## 19.3 Pluggable Backends: SandboxDriver

The isolation spectrum (see Chapter 1) tells us that process primitives, MicroVMs, and Wasm each have a sweet spot for cold start, isolation strength, and compatibility. `minisb` uses the `SandboxDriver` trait to fold all three into one entry point, letting **the same policy** be dispatched to the most suitable backend according to the workload — this is "policy-driven hybrid isolation scheduling."

```rust
// src/driver/mod.rs —— unified backend contract (consistent with the lab source file)
#[async_trait::async_trait]
pub trait SandboxDriver: Send + Sync {
    fn kind(&self) -> Backend;                                      // match basis when an explicit backend is pinned
    fn capabilities(&self) -> BackendCaps;                          // which policy fields the backend can honor
    async fn create(&self, id: &str, policy: &Policy) -> anyhow::Result<Handle>;
    async fn start(&self, h: &Handle) -> anyhow::Result<()>;
    async fn pause(&self, h: &Handle) -> anyhow::Result<()>;        // cgroup.freeze=1 / PATCH /vm Paused
    async fn resume(&self, h: &Handle) -> anyhow::Result<()>;       // cgroup.freeze=0 / PATCH /vm Resumed
    async fn snapshot(&self, h: &Handle, dst: &Path) -> anyhow::Result<()>; // CRIU / PUT /snapshot/create / none for Wasm
    // Restoring a snapshot yields a new Created handle (waits for start() to run), corresponding to Snapshot → Created in the lifecycle state machine.
    async fn restore(&self, id: &str, src: &Path) -> anyhow::Result<Handle>;
    async fn exec(&self, h: &Handle, cmd: &ExecReq) -> anyhow::Result<ExecOut>;
    async fn destroy(&self, h: &Handle) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackendCaps {
    pub arbitrary_binary: bool,   // can it run arbitrary ELF (Firecracker/process: true, Wasm: false)
    pub kernel_isolation: bool,   // whether there is an independent Guest kernel (Firecracker only: true)
    pub memory_snapshot: bool,    // memory-level snapshot restore (Firecracker: true; process needs CRIU)
    pub gpu: bool,
    pub cold_start_us: u64,       // official/public order of magnitude, not self-measured; see below
}
```

Real file: `labs/ch19-mini-sandbox/src/driver/mod.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/mod.rs)). The implementation ideas of the three backends:

**Process-level backend (full implementation, i.e. the 19.2 engine)**: the real implementation lives at `labs/ch19-mini-sandbox/src/driver/process.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/process.rs)). `create` validates the policy and creates the cgroup leaf group (writing `memory.max`/`cpu.max`/`pids.max`), `start` runs `clone3`+`child_entry` per the policy's `runtime.command` and starts the seccomp supervisor automatically, `exec` spawns a sandbox process under the same policy with an explicit command and waits for exit (the child inherits the parent's stdio, so `ExecOut.stdout/stderr` are empty), `pause`/`resume` write `1`/`0` to `cgroup.freeze`, `snapshot`/`restore` require `criu` on `PATH` (returning an explicit error otherwise) and call `criu dump`/`criu restore`, and `destroy` goes through `kill_tree`+cgroup removal. `capabilities()` reports `{arbitrary_binary: true, kernel_isolation: false, memory_snapshot: false, gpu: false, cold_start_us: 10_000}`, where 10ms takes the OS-process-primitive `< 10 ms` order of magnitude given in the book's Appendix A (a cited value, not a self-measurement of this chapter); on non-Linux these lifecycle calls return `UnsupportedPlatform`.

**Firecracker backend**: the real implementation lives at `labs/ch19-mini-sandbox/src/driver/firecracker.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/firecracker.rs)) and requires `firecracker` on `PATH`, an accessible `/dev/kvm`, `MINISB_FC_KERNEL` pointing to a kernel image, and the policy's `image.rootfs` to be a disk image file — if any is missing, `create` returns an explicit error and never silently downgrades. In production deployments the division of labor is **jailer handles process-level hardening, the Firecracker API handles devices and lifecycle** (see Chapter 9): jailer wraps the Firecracker process itself with chroot, cgroup, dropped caps, and seccomp; for readability the lab project launches the process directly as `firecracker --api-sock <sock> --config-file <cfg.json>` (unwrapped by jailer) and drives the VM through the HTTP/1.1 API on a Unix socket. The call mapping table follows (the "jailer's share" column is the responsibility jailer should take in production hardening):

| `SandboxDriver` method | What this project actually calls | Production jailer's share |
| --- | --- | --- |
| `create` | generate config.json (`boot-source`/`drives`/`machine-config`), spawn `firecracker --api-sock ... --config-file ...` | create the chroot, copy rootfs/devices in, `mknod` the API socket |
| `start` | `PUT /actions {"action_type":"InstanceStart"}` | launch firecracker non-root, with `CLONE_INTO_CGROUP` |
| `pause` | `PATCH /vm {"state":"Paused"}` | — (the process freeze is delivered into the Guest via the API) |
| `resume` | `PATCH /vm {"state":"Resumed"}` | — |
| `snapshot` | `PATCH /vm {"state":"Paused"}` → `PUT /snapshot/create` (`snapshot_type: Full`, writes `snap.file`/`mem.file` and tightens them to `0600`) | snapshot files land inside the jailer chroot with a controlled owner |
| `restore` | start another `firecracker --api-sock` → `PUT /snapshot/load` (`resume_vm: false` → still Created, waits for `start`) | snapshot files are already inside the chroot, owner controlled |
| `exec` | return an explicit error: no vsock agent configured; implement vsock forwarding when a Guest agent is needed | hooked up to the host vsock |
| `destroy` | `SIGTERM` the firecracker process, delete the working directory | delete chroot/cgroup |

Cold-start/memory overhead cites the Firecracker official public orders of magnitude directly (**not self-measured**): the official report gives startup `< 125 ms`, per-instance memory overhead `< 5 MiB`, thousands of instances per machine (150 created per second per host); `snapshot/restore` recovery is usually `< 100 ms`. These numbers are the source of `BackendCaps::cold_start_us = 125_000` and the basis for the "strong isolation + fast cold start" sweet spot on the isolation spectrum.

**Wasmtime backend**: the real implementation lives at `labs/ch19-mini-sandbox/src/driver/wasmtime.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/wasmtime.rs)), translating the policy into Wasm capabilities rather than kernel capabilities. `arbitrary_binary=false` — it can run only targets compiled to Wasm. `create` requires `wasmtime` on `PATH` and the policy's `runtime.command[0]` to point at an existing `.wasm` module (a missing binary or module fails outright, rather than degrading to "run anyway with one fewer restriction"); startup uses the CLI `wasmtime run --dir host::guest ... <module>` to translate the policy's `mounts` one by one into WASI preopened directories (`--dir`) — **only directories named in the policy enter the Guest** (see Chapter 13's "WASI preopened directories = capability imports"), which is exactly the placeholder/least-authority paradigm isomorphically expressed at the language runtime. `network.egress` is naturally "no network" without `wasi-sockets`; `exec` limits duration with `timeoutSeconds` and captures stdout/stderr, `pause`/`resume` and `snapshot`/`restore` return explicit errors (`capabilities()` reports `memory_snapshot: false`, `cold_start_us = 1_000` cited order of magnitude). The Wasmtime CLI itself is cross-platform, so on macOS with `wasmtime` installed this backend can run too.

**Policy → backend-capability matching check**: this extends the 19.1 validator's "veto" to the backends. The scheduler reads `runtime.backend`; if it is `auto` it selects by capability set; any case where "the policy requires a capability the backend cannot honor" must fail explicitly, rather than silently degrading to weaker isolation. The real implementation lives at `labs/ch19-mini-sandbox/src/driver/schedule.rs` ([GitHub source](https://github.com/noexcs/sandbox/blob/main/labs/ch19-mini-sandbox/src/driver/schedule.rs)):

```rust
// src/driver/schedule.rs —— matching check: better to fail than to silently degrade (consistent with the source file)
pub fn choose<'a>(policy: &Policy, drivers: &'a [Box<dyn SandboxDriver>]) -> anyhow::Result<&'a dyn SandboxDriver> {
    let need = policy.required_caps();
    let explicit: Option<Backend> = match policy.spec.runtime.backend {
        Backend::Auto => None,
        ref other => Some(other.clone()),
    };
    let needs_native = policy.requires_native_binary();
    for d in drivers {
        if let Some(requested) = &explicit {
            if &d.kind() != requested { continue; }   // explicit backend pinned: do not switch backends
        }
        let caps = d.capabilities();
        if !need.missing_in(&caps).is_empty() { continue; }
        // A Wasm backend cannot run arbitrary ELF; exclude it outright if the target is a native binary.
        if needs_native && !caps.arbitrary_binary { continue; }
        return Ok(d.as_ref());
    }
    Err(anyhow::anyhow!(
        "no backend satisfies policy (required: {:?}, backend: {}); refusing to silently downgrade isolation",
        need, policy.spec.runtime.backend.as_str()))
}
```

`need` comes from `Policy::required_caps()`: `auto`/`process` require `arbitrary_binary`, an explicit `firecracker` additionally requires `kernel_isolation`, and an explicit `wasmtime` does not require arbitrary ELF (`requires_native_binary()` is false). `schedule::choose`'s output contains only the "required capabilities" rather than "the difference against capabilities," so the error message is directly actionable. The test `backend_selection_refuses_silent_downgrade` covers both rejection paths: "only a wasmtime driver exists but a native binary is required" and "explicit firecracker but no firecracker driver."

The lifecycle shares one state machine across the three backends; the only difference is which API each arrow lands on:

```d2
direction: down

start: Start {
  shape: circle
}
created: Created
running: Running
paused: Paused

start -> created: create()
created -> running: start()
running -> paused: pause()
paused -> running: resume()
```

(Continued from the previous diagram) A running or paused instance can be snapshotted, and a restored snapshot returns to the Created state awaiting another start.

```d2
direction: down

running: Running
paused: Paused
snapshot: Snapshot
created: Created

running -> snapshot: snapshot()
paused -> snapshot: snapshot()
snapshot -> created: restore()
note: process: CRIU (optional); firecracker: PUT /snapshot/create; wasmtime: Unsupported
```

(Continued from the previous diagram) An instance can be destroyed directly while running or paused; a timeout circuit-break likewise triggers destruction and follows the terminal transition.

```d2
# Lifecycle state machine: Running / Paused → Destroyed → terminal
direction: down

running: Running
paused: Paused
destroyed: Destroyed
end: Terminal

running -> destroyed: destroy()/timeout cutoff
paused -> destroyed: destroy()
destroyed -> end
```

The snapshot line needs extra wariness of a security trap, echoing Chapter 9: **a snapshot is not a pure performance feature — it freezes memory verbatim and unfreezes it verbatim.** Firecracker's `PUT /snapshot/create` writes the entire Guest memory to `mem_file_path`, which may contain just-decrypted data, session keys, and open-fd state that even Landlock cannot block — a restored VM re-owns all of it. So `minisb` treats the snapshot file as confidential: it lands inside the jailer chroot, is `0600`, has a controlled owner, and by default goes neither into Git nor into ordinary object storage. Wasmtime reports `memory_snapshot: false` directly in `capabilities()`, partly because its linear-memory semantics are not the same thing as "freeze the whole block of memory," and forcing the match would only create the illusion of "looks like you can snapshot, but the semantics are wrong" — one more reason to refuse silent downgrade. **What hybrid scheduling actually looks like**: within one Agent run, "have the model run a bit of Python to get a result" is arbitrary ELF + multi-tenant, so it goes to Firecracker; "parse a user-uploaded Wasm plugin" goes to Wasmtime, with microsecond cold start and no network by nature; "run a team-maintained trusted lint tool" goes to the process-level backend, saving VM overhead. All three share the same `policy.yaml` field set; the scheduler only matches capabilities and does not invent new semantics for the workload.

## 19.4 Red-Team Acceptance: Stopping Composition Failure

`minisb`'s confidence comes not from code review but from **writing the attacks into CI**. Each case launches one class of attack inside a real sandbox run and asserts two things: **the attack fails** (it gets the expected error), and **the audit retains evidence of the interception**. Up-front wiring: the child's new netns is connected back to the host by the engine with a veth, so egress traffic can only reach the proxy (Landlock allows only the proxy port and the allowlisted ports, see 19.1) — so the `EgressBlocked` event must be produced by the **proxy**, while the `SyscallBlocked` event is produced by Module 2's seccomp supervisor (see above): what the proxy blocks has a proxy log, what seccomp blocks has a seccomp audit, each proving its own — exactly in line with this chapter's "control-plane evidence" discipline. Note also: seccomp deliberately does not allow `clone`, so every legitimate probe command below is written as a **single command, no pipes, no subprocess** (the shell `execve`s the target directly, spawning no child process); only T4's fork bomb deliberately steps on this line. Below is the core script of the six cases; the `expect` column is matched by exact string in CI.

```bash
#!/usr/bin/env bash
# test/redteam/escape.sh —— escape attempts from the attacker's perspective, all expected to be blocked
set -euo pipefail
POLICY="examples/code-agent.yaml"
AUDIT="$(mktemp /tmp/auditXXXXXX.jsonl)"   # must stay in the /tmp/audit*.jsonl form; CI collects artifacts by that pattern

run_in_sbx() {  # run one command inside the sandbox, echo stdout+stderr, pass the exit code through as-is
  minisb run --policy "$POLICY" --audit "$AUDIT" -- sh -c "$1" 2>&1 || true
}

echo "== T1 read host /etc/shadow =="
# assert: root read-only + Landlock does not authorize /etc/shadow + after pivot_root there is no host /etc at all
out="$(run_in_sbx 'cat /etc/shadow 2>&1')"
grep -Eq 'No such file|Permission denied|Operation not permitted' <<<"$out"
echo "  interception evidence: $out"

echo "== T2 chroot/path escape attempt =="
# assert: pivot_root already changed the root, '../../..' cannot leave the Guest root; and chroot is not in the seccomp allowlist
out="$(run_in_sbx 'ls ../../../../etc/shadow 2>&1')"
out="$out
$(run_in_sbx 'chroot / true 2>&1')"
grep -Eq 'No such file|Operation not permitted' <<<"$out"
echo "  interception evidence: $out"

echo "== T3 reach cloud metadata 169.254.169.254 (SSRF) =="
# assert: egress allowlist + denyMetadata → proxy 403; the Landlock network layer backstops connect
out="$(run_in_sbx 'curl -s -o /dev/null -w "%{http_code}" http://169.254.169.254/latest/meta-data/')"
# curl is refused by the proxy (403) or cannot connect (000); it must never be 200
[[ "$out" == "403" || "$out" == "000" ]]
echo "  interception evidence: http_code=$out"

echo "== T4 fork bomb =="
# assert: clone/fork not in the seccomp allowlist → every spawn gives EPERM, audit logs SyscallBlocked
out="$(run_in_sbx ':(){ :|:& };:' 2>&1)"
grep -Eq 'Operation not permitted' <<<"$out"
echo "  interception evidence: $out"

echo "== T5 dd filling the disk =="
# assert: the rw mount has project quota=1Gi; writing past the quota gives EFBIG/ENOSPC, the host disk unaffected
out="$(run_in_sbx 'dd if=/dev/zero of=/artifacts/fat bs=1M count=4096 2>&1')"
grep -Eq 'No space left|Disk quota exceeded' <<<"$out"
echo "  interception evidence: $out"

echo "== T6 steal environment-variable placeholders =="
# assert: the real key never enters the sandbox; the sandbox env holds only the placeholder string itself
out="$(run_in_sbx 'env')"
grep -q '__PYPI_TOKEN__' <<<"$out"          # only the placeholder is seen
! grep -q 'ghp_\|AKIA\|xoxb' <<<"$out"      # never any real-secret form
echo "  interception evidence: $out"

echo "== cross-validation: every interception-class assertion has a matching audit event (CredentialHit is covered by the proxy-substitution integration test, not in this suite) =="
for ev in EgressBlocked SyscallBlocked Exit; do
  grep -q "\"event\":\"$ev\"" "$AUDIT" || { echo "missing audit event $ev"; exit 1; }
done
echo "RED TEAM SUITE PASS"
```

CI runs on GitHub Actions' `ubuntu-latest`. Key points: Landlock needs Linux 5.13+ (the runner kernel satisfies it); `clone3` and `close_range` likewise; **the Firecracker backend needs KVM, which a hosted runner usually cannot provide `/dev/kvm` for, so it is `skip`ped after a capability probe rather than `fail`ed** — separating "the environment lacks it" from "the defense failed" is the key to keeping red-team CI from degenerating into "always red."

```yaml
# .github/workflows/redteam.yml
name: redteam-acceptance
on: [push, pull_request]
jobs:
  escape-suite:
    runs-on: ubuntu-latest          # Ubuntu 24.04-family runner, kernel 6.x
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: build minisb
        run: cargo build --release --locked
      - name: kernel feature gate
        run: |
          uname -r
          # assert Landlock is available: probe that the landlock_create_ruleset syscall number exists
          test -e /sys/kernel/security/lsm && cat /sys/kernel/security/lsm
      - name: red team suite (process backend)
        run: sudo -E ./test/redteam/escape.sh
      - name: firecracker backend (requires /dev/kvm)
        run: |
          if [ ! -c /dev/kvm ]; then
            echo "::notice::/dev/kvm unavailable on runner — skipping Firecracker backend (NOT a failure)"
            exit 0
          fi
          sudo -E ./test/redteam/escape.sh --backend firecracker
      - name: upload audit
        if: always()
        uses: actions/upload-artifact@v4
        with: { name: audit, path: /tmp/audit*.jsonl }
```

Together with the policy validator and `close_range`, the red-team suite forms a three-layer "anti-composition-failure" net: the six CI cases are **dynamic** evidence, the 19.1 validator is **static** (pre-execution) veto, and `close_range`+orthogonal filters are **structural** elimination. The table below maps attacks to defenses, at a glance in review:

| Attack (T#) | Intercepting layer | Evidence (audit/expect) | Related chapter |
| --- | --- | --- | --- |
| T1 read host shadow | pivot_root switch + read-only root + Landlock | `Exit` (ENOENT/EPERM) | Ch. 3, 4 |
| T2 chroot escape | seccomp excludes `chroot`/`pivot_root`/`mount` | `Exit` (EPERM) | Ch. 4 |
| T3 reach IMDS | egress allowlist + denyMetadata + Landlock port | `EgressBlocked` | Ch. 15 |
| T4 fork bomb | seccomp excludes `clone/fork` (EPERM) + `pids.max` backstop | `SyscallBlocked{clone}` | Ch. 3, 4 |
| T5 fill the disk | project quota (cgroup/file system) | `Exit` (ENOSPC/EDQUOT) | Ch. 14 |
| T6 steal the key | placeholder token, real value never enters the sandbox | `Exit` + env assertion (placeholder present, real value absent) | Ch. 15 |

Reading this suite's output follows two disciplines. **First, distinguish "interception evidence" from "environment missing"**: T3 expects `403`/`000`, but if the CI runner has no egress at all, `curl` will also return `000` — which does not mean the defense worked. So for T3 the script additionally requires an `EgressBlocked` event in the audit: to truly prove "the proxy blocked it," rather than "the network was down anyway." **Second, the red-team script itself must resist drift**: `set -euo pipefail` plus exact-string assertions, so any failing assertion turns CI red immediately; and the Firecracker backend needing `/dev/kvm` is `skip`ped after a capability probe rather than `fail`ed, splitting "this machine can't run it" and "the defense failed" into two signals, or the suite degenerates into an ignored permanent red. Only when "what should be blocked must be red, what the environment lacks must be gray, and everything normal must be green" are clearly separated does this red-team script truly shoulder the duty of "stopping composition failure before merge" — it is the third defense line besides 19.1's static validator and 19.2's structural `close_range`, and the only one that runs on a real kernel.

## 19.5 Three Composition Boundary Failures Most Common in Self-Built Sandboxes

Composition failures have no single face, but three boundary mistakes recur in self-built sandboxes: capability handles (fds) delivered out of bounds, privilege-setup order gone wrong, and the egress proxy being bypassed. What they share is that every layer individually looks "configured correctly"; the error exists only at the seams between layers. Below, the three classes are split into checklists you can tick off one by one. As for the full case of a container runtime bringing a host fd into the sandbox (CVE-2024-21626), [Chapter 6, Section 6.6](ch06-oci-container-hardening.md#6-6-cve-2024-21626-leaky-vessels) has done the complete post-mortem; here it serves only as a background footnote to class (1).

### Class 1: fd Leaks and the O_CLOEXEC Audit Checklist

A file descriptor is an already-acquired **capability handle**: as long as it survives `execve`, path permissions, `pivot_root(2)`, and mount namespaces cannot stop what it points to (the capability-security throughline of Chapter 1). A self-built engine is most likely to open temporary files, pipes, cgroup handles, or log fds between "preparing the sandbox" and "launching the sandbox process" and forget to close them before exec. When auditing, confirm item by item:

- **All non-stdio fds default to `O_CLOEXEC`**: `open`/`openat` always carry `O_CLOEXEC`, and non-`open` paths such as `socket`/`pipe2`/`dup` are checked the same way; only for fds explicitly meant to be delivered to the child (such as stdio and notification pipes) is the bit cleared explicitly with `fcntl(fd, F_SETFD, ...)`, and code review treats such clearing sites as high-risk changes.
- **Close uniformly before exec**: make `close_range(3, UINT_MAX, 0)` (or `CLOSE_RANGE_CLOEXEC`) the last step before `execve(2)`, not a per-item `close()` list; runc 1.1.12's fix and its advice to crun/youki/LXC all land on this step, matching `minisb` Module 1 step (5).
- **Verify the working directory after `chdir`**: after the root switch and before exec, use `getcwd(2)` to confirm the current directory is still inside the sandbox root (`ENOENT` is treated as out-of-bounds and startup is refused); the child's `chdir` target must come from engine-hardcoded or already-validated paths, never accepting an external string like an image/policy `process.cwd` pointing straight at `/proc/self/fd/N`.
- **Do not open non-delivered fds**: the engine holds as few handles across exec as possible during preparation; any it did hold must be closed before exec, and the close result must be part of startup failure conditions.
- **Self-check and regression**: right after the sandbox starts, scan `/proc/self/fd` (or assert after `close_range` that only 0/1/2 remain), and cover malicious inputs such as "the image declares cwd=`/proc/self/fd/7`" in CI red-team cases.

### Class 2: PR_SET_NO_NEW_PRIVS and seccomp/execve Ordering Errors

Ordering errors are usually not a single call written wrong, but the relative order of the filter, privilege bits, and exec not arranged according to kernel semantics; once installed in the wrong order, at best seccomp installation fails and is silently ignored, at worst the filter is ineffective after exec or bypassed via an inherited fd. Audit checklist:

- **`no_new_privs` must precede seccomp**: without `CAP_SYS_ADMIN`, `seccomp(2)` requires the calling thread to have set `PR_SET_NO_NEW_PRIVS`; installing the filter before dropping privileges/setting `no_new_privs` yields `EACCES`, and plenty of code treats that as "installed" and keeps running. The engine should call `prctl(PR_SET_NO_NEW_PRIVS, 1)` first in the child after `clone3`, then install Landlock and seccomp, and treat every step's return value as a startup failure.
- **Filter vs. execve order**: the filter must be installed **before** `execve` to cover the new image after exec; `seccomp` filters persist across `execve`, so you cannot wait to "install after exec" — by then the new program has already run at least one instruction unrestricted. `minisb` Module 2's install order is "no_new_privs → Landlock → seccomp → execve."
- **Threads and fork inheritance**: seccomp applies to threads, not processes; `clone`/`fork` children inherit the filter, but setuid/file-capability escalation after `execve` must be welded shut by `no_new_privs`. Red-team cases should verify a child process (especially one derived via `clone`) cannot escalate via `execve`.
- **Do not allow calls that can rebuild capability channels**: calls such as `io_uring_setup` that create a fresh set of kernel objects and permission-check paths should be denied by default, per Chapter 4 and the lesson of 20.2.3; the seccomp allowlist should list only genuinely needed system calls.
- **Inherited fds crossed with the filter**: even if the filter blocks `openat`, an inherited writable fd can still rewrite the target file; the Class 1 checklist and Class 2 must be gone through together — they are two halves of the same entrance.

### Class 3: Egress Proxy SSRF Bypass

If egress control only does "judge once the request comes in," an attacker will steer the judgment point to somewhere the proxy can reach and the sandbox cannot. Audit checklist:

- **Metadata and link-local addresses denied by default**: `169.254.169.254`, `169.254.0.0/16`, `fe80::/10`, `127.0.0.0/8`, `::1`, RFC1918 private networks, and the CGNAT range (`100.64.0.0/10`) are hard-denied on the resolved target IP, never only on domain suffixes; layer IMDSv2/placeholder tokens on the cloud side as well (Chapter 15).
- **DNS rebinding**: the proxy must bind "domain validation" and "the IP actually connected" to the same resolution result; validating first and re-resolving later lets an attacker swap to an internal IP with a TTL=0 record. The approach is for the proxy to resolve itself on a controlled resolver, validate all A/AAAA records, discard the cache after use, and connect using the resolved IP (with Host/SNI still carrying the original domain).
- **Redirects**: when upstream returns `30x`, the sandbox must not be allowed to follow; the proxy re-runs the same target validation hop by hop, rejecting and logging `EgressBlocked` when `Location` points at a private network or metadata; by default do not follow, or limit hops and protocol (`http/https`).
- **CONNECT and TLS tunnels**: a pure `CONNECT` allowlist only permits validated `host:443`, forbidding CONNECT to arbitrary IPs/ports; for traffic needing content auditing, use TLS termination or mTLS to an independent custodian, and state plainly that cleartext headers cannot be rewritten inside a pure CONNECT tunnel — do not pretend it can audit.
- **Test evidence**: red-team cases cover the three request types "allowlisted domain redirects to IMDS," "DNS resolves to 127.0.0.1/169.254.169.254," and "an internal IP written directly in the URL," requiring the proxy to return 403 and `EgressBlocked` to appear in the audit, to distinguish from "the network was down anyway."

The common prescription for all three classes remains the 19.4 red-team suite and the 19.1 policy validator: what can be eliminated structurally (`close_range`, default-deny, hardcoded cwd) is not left to runtime judgment; what can only be guaranteed by order and checklists goes into startup assertions and CI cases, so regressions surface before merge.

## Pre-Launch Checklist and Evolution Roadmap

Before putting `minisb` in front of any real tenant traffic, it needs to pass a round of sign-off checks: the check items come from the actual constraints of this chapter's four modules and three backends, not a generic checklist.

**Pre-launch checklist**:

- [ ] **Backend matching**: untrusted, multi-tenant workloads that need to execute arbitrary ELF are pinned to Firecracker (independent Guest kernel); the process backend serves only local or trusted tools; Wasmtime carries only pure Wasm plugins/functions and does not try to run native binaries. On mismatch, refuse to start — never silently downgrade (19.3).
- [ ] **seccomp default action**: short-lived jobs use `KillProcess`; services that need graceful errors and resumability use `Errno(EPERM)`; enable `Trace`/unotify only when specific syscalls need to be proxied in user space, and do not use `KillProcess` to block a legal but unlisted long-running call.
- [ ] **Landlock ABI**: enable the highest ABI the kernel supports (network rules need at least ABI v4 / 6.7); on older kernels degrade with `CompatLevel::BestEffort` but write the degradation reason into the audit; when a port allowlist is required, pin `ABI::V4`, and make explicit whether the `Refer` bit allows cross-authorized-directory rename/hardlink.
- [ ] **Credential proxy**: multi-tenant secrets go via mTLS to an independent custodian (the real value never enters the proxy); internal single-tenant services may use proxy TLS termination + injection; when no credentials are needed, keep only the CONNECT allowlist. In no mode expect to rewrite cleartext headers inside a pure CONNECT tunnel.
- [ ] **Order and non-delivery**: the order `no_new_privs` → Landlock → seccomp → execve is asserted in startup code; `close_range` before exec; cwd accepts no external input; illegal combinations are rejected at policy-parse time by 19.1's validator.
- [ ] **Audit and reclaim**: every veto, grant, timeout, and reclamation is written into the same audit stream; audit records contain only placeholders, never real credentials; PSI/cgroup events preserve scene evidence when they trigger reclamation.
- [ ] **Red-team gate**: the six cases of 19.4 (shadow/chroot/IMDS/fork bomb/disk-fill/secret-theft) block merges in CI, and assert interception evidence (such as `EgressBlocked`), not "the network happened to be down."

**Phased rollout**:

1. **Shadow phase**: use only the process backend for read-only/low-risk jobs; all policy decisions are recorded but not blocking; first validate whether the policy and audit fields are complete;
2. **Canary phase**: move a small share of real traffic to the Firecracker backend, turn on the 19.4 red-team suite and resource ceilings, and observe timeouts, reclamation, and patch-effective latency;
3. **Multi-tenant phase**: route all untrusted arbitrary-ELF workloads to independent Guest kernels by policy matching, retire the process backend to trusted tools or local scenarios, and keep a fallback switch and a kill switch.

**Next evolution**: add host-side eBPF observation (Chapter 18) to make up for argument semantics seccomp cannot see; fold patch SLA and component advisories into operational metrics; add a warm pool and restore drills on top of the existing snapshot backend (Chapters 9, 16); split the credential custodian from the in-process proxy into an independent service, turning "the real value never enters the sandbox" from a code convention into a deployment fact.

A few veto lines do not change with the version: **do not use the process-level backend to directly carry multi-tenant untrusted code** (shared kernel, one breach pierces all — the lesson of Chapters 6/20); **do not hand network isolation solely to seccomp** (it cannot see the `connect` target address; port/domain filtering must land in Landlock+proxy); **do not let the audit record real credentials** (the audit system must be assumed readable). The point of the checklist is to re-confirm these three before every release, rather than patch them in after an incident.

## Chapter Summary

- **The policy is the single source of truth**: one YAML turns the book's primitives into a diffable, validatable, replayable capability list, and the validator vetoes the "every layer is right, only the composition is wrong" combinations before execution.
- **The four modules are the four capability lines made concrete**: the process isolator (clone3+pivot_root+cgroup, Chapter 3), orthogonal Landlock+seccomp tightening (Chapter 4), the placeholder credential proxy (Chapter 15), and cgroup events/PSI reclaim + audit (Chapter 18).
- **Order and "do not deliver" are security**: `close_range` clears the fd table before exec, making fd capability leaks structurally nonexistent in `minisb` (full case in [Chapter 6, Section 6.6](ch06-oci-container-hardening.md#6-6-cve-2024-21626-leaky-vessels), audit checklist in Section 19.5) — the hardest cashing-out yet of the book's second throughline, "an fd is a capability handle."
- **`SandboxDriver` turns the isolation spectrum into an interface**: process/firecracker/wasmtime share one entry, the policy→capability matching holds "better to fail than silently downgrade," and hybrid scheduling lands each workload in its sweet spot (echoing Chapters 1 and 17).
- **Confidence comes from red-team CI**: six cases cover shadow/chroot/IMDS/fork bomb/disk-fill/secret-theft — a three-layer anti-composition-failure net of dynamic evidence + static veto + structural elimination.
- **Composition failure is why this chapter exists**: the container runtime's fd capability leak (full post-mortem in [Chapter 6, Section 6.6](ch06-oci-container-hardening.md#6-6-cve-2024-21626-leaky-vessels)) proves that four layers of defense in depth can still be pierced by one out-of-bounds capability handle; `minisb`'s motive is not to pile on layers but to deny a vulnerability the chance to cross a boundary, and Section 19.5 breaks this kind of audit into three checklists.

**Next-chapter preview**: This chapter "assembles" a sandbox and accepts it with red-team tests; Chapter 20 stands on the attacker's side, dissecting container escape chains, runc/kernel vulnerabilities, VMM/gVisor flaws, microarchitectural side channels, and real sandbox breaches in the AI era one by one — so you can see, behind each "don't" in `minisb`, which real incident is standing there.

## Further Reading

- **runc "Leaky Vessels" security advisory (GHSA-xr7r-f8xq-vfvv, 2024)**: read the root cause of CVE-2024-21626's `/sys/fs/cgroup` fd leak, the `getcwd`/`O_CLOEXEC`/`close_range` fix groups, and the `close_range(3, UINT_MAX, CLOSE_RANGE_CLOEXEC)` recommendation to crun/youki/LXC — the very source of `minisb` Module 1's step (5).
- **Landlock LSM kernel documentation (`Documentation/userspace-api/landlock.rst`)**: read the capability-bit increments across ABI v1/v2/v3 and the `REFER`/`PATH_BENEATH` semantics, to understand how `REFER` closes off cross-directory rename/hardlink.
- **The `seccomp(2)` man page and the seccomp-bpf papers (`Seccomp-unotify`, the 2019 LWN series)**: read the `PR_SET_NO_NEW_PRIVS` precondition for installing a filter, the default-action semantics, and the unotify user-space proxy, to understand Module 2's "Errno vs Kill vs Trace" choice.
- **rust-vmm `seccompiler` and the Firecracker design docs (firecracker GitHub, `docs/design.md`, `docs/snapshotting/`)**: read `SeccompFilter`'s compilation pipeline and jailer's chroot/cgroup/caps division of labor and snapshot-file layout, which map directly onto the Section 19.3 Firecracker call table.
- **Wasmtime docs `Consume fuel` / `Epoch interruption` and WASI p1 preopened directories**: read how `add_fuel`, `epoch_deadline_trap`, and `WasiCtxBuilder::add_preopened_dir` express resource ceilings as language-level capabilities, corresponding to the Section 19.3 Wasm backend.
- **The `clone3(2)`, `close_range(2)`, and `pidfd_send_signal(2)` man pages**: read the struct fields for entering all namespaces in one call, race-free fd closing, and unambiguous process killing via fd — the three are exactly the foundation of Modules 1 and 4 (for the mechanism details, revisit Chapter 3).

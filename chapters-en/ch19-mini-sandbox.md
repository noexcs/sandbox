# Chapter 19: Hand-Writing a Production-Grade Mini-Sandbox from Scratch (Capstone Project)

> **Learning objectives for this chapter**:
> - Assemble the isolation primitives of Chapters 3–16 into a clearly structured, testable sandbox engine with a single declarative policy.
> - Write the four core modules yourself in Rust: the process isolator, the Landlock/seccomp filters, the placeholder credential proxy, and the audit-and-reclaim reaper.
> - Unify the process-level, Firecracker, and Wasmtime backends under one "policy-driven" scheduling entry point via the `SandboxDriver` trait.
> - Verify with an automated red-team script that defense in depth genuinely stops six classes of typical attacks, and keep it guarding CI long-term.

## 19.0 Opening: The Engineering Problem and the Core Contradiction

Last year a team shipped an AI coding agent that executes model-generated code. Their security-review checklist looked impeccable: it ran in Docker, the default seccomp profile was on, capabilities were dropped, and egress was restricted with a single `iptables` rule. Three months later, during an internal audit, the security team found that the host had been taken over as root — tracing it back, the culprit was neither the model nor that `iptables` rule, but an runc file-descriptor leak that had no public identifier at the time (later disclosed as CVE-2024-21626 "Leaky Vessels"; see Section 19.5 and Chapter 20). The unsettling part: **every item on the checklist was "configured correctly," yet the combination still fell.**

This incident exposed the most stubborn contradiction in sandbox engineering: **isolation strength lives in no single layer, but in the seams between layers.** Docker, `bwrap`, and Firecracker are each excellent off-the-shelf pieces, but the moment a product requirement exceeds their default assumptions — "let the model touch only these three directories," "allow 443 to only these two domains," "the secret never enters the sandbox" — engineers are forced to patch on top of someone else's code boundary, patch upon patch, until nobody can say which capabilities are left along a given execution path.

This chapter closes the whole book. The way to do it is not to recommend yet another better off-the-shelf piece, but to **write a sandbox engine `minisb` of under 3,000 lines from scratch**, reassembling each earlier chapter's blocks according to our own policy:

- **Declarative policy (19.1)**: one YAML states "what is allowed," making every layer's intent auditable, diffable, and replayable;
- **Four-module engine (19.2)**: process isolator, Landlock+seccomp, placeholder credential proxy, audit-and-reclaim reaper — the four modules correspond to the book's four capability lines;
- **Pluggable backends (19.3)**: the `SandboxDriver` trait folds process primitives, Firecracker, and Wasmtime into one interface, realizing the isolation spectrum (see Chapter 1);
- **Red-team acceptance (19.4)**: write the attacks into CI, so "composition failure" is caught before merge.

One motivation runs through the whole chapter: **depend on no single layer.** The runc escape pierced four defenses — namespaces, pivot_root, seccomp, and capabilities — because they share the same view of kernel objects; a leaked fd is a capability handle delivered across the boundary out of bounds. From the first line of code, `minisb` treats "never hand a surplus capability into the sandbox" as a design constraint, not after-the-fact hardening.

Calling this "production-grade" does not mean it is more secure than Docker; it means it meets three checkable engineering criteria: intent is singular (one policy, no second source of truth hidden in command-line flags or source constants), decisions are auditable (every veto and every grant lands in the same audit stream), and behavior is regressable (the same policy plus the same attack may be red in CI today but cannot go green tomorrow). These three are exactly what "patching on top of off-the-shelf pieces" least manages to hold: a patch's intent is scattered across code comments, and nobody re-runs the full suite against a patch's boundary. This chapter turns the three into a skeleton with `minisb`: the policy layer converges intent, the engine layer executes it, the audit layer records independently, and the red-team layer falsifies. The book's three throughlines — the isolation spectrum, the permission-paradigm shift, and Containment & Proof — recur in every interaction among these layers.

## 19.1 The Declarative Policy Specification: Making Composition Auditable

`minisb`'s entry point is not command-line arguments but a `policy.yaml`. It is the concrete carrier of the book's Principle of Least Authority (POLA) and capability security: the policy has no "what to open for the container," only "which capability handles the sandbox was handed" — readable/writable paths, connectable ports, replaceable credential placeholders. Anything not named in the policy does not exist by default (Default-Deny).

### A Complete Policy Example

```yaml
# policy.yaml —— minisb declarative sandbox policy
apiVersion: minisb.dev/v1
kind: SandboxPolicy
metadata:
  name: code-agent-run-42
  labels:
    tenant: "acme"
    workload: "model-generated-code"

spec:
  # —— Execution body & rootfs ——
  runtime:
    backend: auto            # auto | process | firecracker | wasmtime
    timeoutSeconds: 30       # wall-clock timeout; on timeout kill the whole process tree
  image:
    # rootfs supplied by a local directory; a bind mount is the base layer, with a writable tmpfs layered on top
    rootfs: /var/lib/minisb/rootfs/debian-slim-12
    readonly: true           # root read-only; writes land only in explicitly declared mounts

  # —— File system: the capability set of the first of five defense layers ——
  mounts:
    - { target: /workspace, host: /srv/jobs/42/code, mode: rw }
    - { target: /artifacts, host: /srv/jobs/42/out,   mode: rw }
    - { target: /usr,        host: /var/lib/minisb/rootfs/debian-slim-12/usr, mode: ro }
  maskedPaths:               # masked as /dev/null or an empty tmpfs
    - /proc/kcore
    - /proc/sysrq-trigger
  tmpfs:
    - /tmp
    - /var/tmp

  # —— Resource limits (cgroup v2) ——
  limits:
    cpu: "2"                 # 2 cores = cpu.max 200000/100000
    memory: 512Mi            # memory.max
    pids: 128                # pids.max, the fork-bomb ceiling
    diskQuota: 1Gi           # set a project quota on the rw mount's project

  # —— Network: egress is the boundary (see Chapter 15) ——
  network:
    mode: proxy              # none | proxy
    proxyListen: 10.220.0.1:18080  # listens on the host-side veth address (the gateway of the sandbox subnet; the tap bridge address for the firecracker backend),
                                   # not 127.0.0.1 — 127.0.0.1 inside the sandbox netns is its own loopback, and a proxy bound there is unreachable from the sandbox;
                                   # the proxy serves only that veth subnet, and adds 18080 to the Landlock allowed ports —
                                   # otherwise the sandbox would be blocked by the port rules even from reaching the proxy itself
    egress:                  # CONNECT/HTTP only to these host:port
      - { host: pypi.org,        port: 443 }
      - { host: files.pythonhosted.org, port: 443 }
    denyMetadata: true       # explicitly block 169.254.169.254 (IMDS)

  # —— Credentials: placeholder tokens; the secret never enters the sandbox (see Chapter 15) ——
  credentials:
    - placeholder: "__PYPI_TOKEN__"
      upstream: "https://vault.internal/acme/pypi"   # mTLS to the credential custodian
      inject:
        header: "Authorization"
        format: "Bearer {token}"
      match:                 # inject only for requests matching these egress targets
        hostSuffix: pypi.org

  # —— Audit & proof (see Chapter 18) ——
  audit:
    output: /srv/jobs/42/audit.jsonl
    onTimeout: kill
    recordExecReceipt: true  # emit an execution receipt (hash chain) at the end
```

Every section of this YAML traces back to a specific chapter: `mounts`/`maskedPaths` are Chapter 3's mount namespaces, `limits` is Chapter 3's cgroup v2, `network.egress` is Chapter 15's egress allowlist, `credentials` is Chapter 15's placeholder tokens, `audit` is Chapter 18's provability. The policy itself is the book's table of contents.

### Parsing and Validation: Keeping Dangerous Combinations Out at the Parse Stage

Policy parsing is not done once `serde_yaml::from_str` returns. The validator must catch "composition-level" errors **before execution** — which is exactly why the runc incident was not caught earlier: every field looked valid in isolation, and only the combination was lethal. `minisb`'s policy validator enforces the following hard rules:

```rust
// src/policy/validate.rs —— key validation rules (illustrative, not a complete implementation)
pub fn validate(p: &Policy) -> Result<(), Vec<PolicyError>> {
    let mut errs = vec![];

    // 1) Make paths absolute: reject relative paths and un-cleaned .., so a policy author cannot be injected.
    for m in &p.spec.mounts {
        if !m.host.starts_with('/') {
            errs.push(PolicyError::RelativeHostPath(m.host.clone()));
        }
        let cleaned = clean_absolute(&m.host);   // resolve .. / symlink semantics
        if !cleaned.is_absolute() || cleaned != normalize(&m.host) {
            errs.push(PolicyError::NonCanonicalHostPath(m.host.clone()));
        }
    }

    // 2) Overlapping-mount detection: if two host paths are prefixes of each other, the later mount shadows the former,
    //    or is overwritten by it with unexpected permissions — a breeding ground for misconfiguration-class escapes (see Chapter 6).
    for pair in p.spec.mounts.iter().enumerate().flat_map(|(i, a)| {
        p.spec.mounts.iter().skip(i + 1).map(move |b| (a, b))
    }) {
        let (a, b) = pair;
        if overlaps(&a.host, &b.host) && a.mode != b.mode {
            errs.push(PolicyError::OverlappingMounts {
                a: a.target.clone(), b: b.target.clone(),
            });
        }
    }

    // 3) Capability ceilings: however wide the policy author writes, the engine clamps against its own hard ceilings.
    //    E.g. pids may not exceed half the host's pid limit, and memory may not exceed physical RAM.
    if p.spec.limits.pids > MAX_PIDS_CEILING {
        errs.push(PolicyError::ExceedsCeiling("pids".into(), MAX_PIDS_CEILING));
    }

    // 4) A credential placeholder must appear among the egress-allowed targets, otherwise the "injection rule" can never match,
    //    yet creates the illusion that "the secret is protected" — a textbook case of "looks like hardening, is actually misleading."
    for c in &p.spec.credentials {
        if !c.match_targets_covered_by_egress(&p.spec.network.egress) {
            errs.push(PolicyError::UnreachableCredential(c.placeholder.clone()));
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}
```

Rule 3, the "capability ceiling," is the watershed between `minisb` and configuration-type tools: the policy expresses intent, the engine keeps a veto. Even if a tenant's YAML writes `memory: 1Ti`, the engine clamps it against its own ceiling or rejects it outright, and records that veto in the audit. **The validator's value lies not in stopping obvious mistakes, but in stopping combinations where "every layer is right and only the composition is wrong"** — the same logical chain as the Section 19.4 red-team suite and the Section 19.5 CVE post-mortem.

It is worth dwelling on why YAML rather than JSON was chosen as the policy format: a policy is a security contract that humans read and diff line by line in a PR; YAML's indentation makes the ownership of `mounts` versus `limits` obvious at a glance, and its comments can explain in place "who this ro mount is for." But YAML's flexibility is also a risk (anchors, multi-document, implicit types), so `minisb` deserializes straight into a strongly typed `Policy` right after parsing, and all downstream logic trusts only the typed view, never touching the raw string again — the same idea as the validator's three gates ("make paths absolute, detect overlaps, clamp capabilities"): fold ambiguous text into an unambiguous data structure as early as possible. From a capability-security standpoint, this policy is essentially a capability list: it does not write "the sandbox is granted root," only "the sandbox has read/write on these three paths, connect on these two ports, and the right to replace this placeholder" — ambient authority is here replaced, item by item, with explicit grants.

The diagram below gives `minisb`'s overall data flow: the policy is the single source of truth, the four modules consume the same policy, the backend is dispatched by `SandboxDriver`, and the audit collects evidence on a side channel.

```d2
direction: down

p: policy.yaml\nDeclarative policy
v: Policy validator
m1: Module 1\nProcess isolation
m2: Module 2\nLandlock+seccomp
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

## 19.2 The Core Engine: Four-Module Implementation

The engine's target platform is Ubuntu 24.04 / Linux 6.8+, and it needs root (or a delegated cgroup subtree plus an unprivileged user namespace). The tech stack stays consistent throughout the book: `nix` for syscall wrappers, the `landlock` crate to load file-system/port rules, `seccompiler` (from rust-vmm, the very one Firecracker uses) to compile seccomp filters, `tokio` to drive the proxy's and audit's async loops, with `serde`/`serde_yaml` to parse the policy and the `caps` crate to manage capability bits.

The four modules below are the materialization of the book's four capability lines.

### Module 1: The Process Isolator (clone3 + All Namespaces + pivot_root + cgroup v2)

This is the culminating synthesis of Chapter 3. The mechanism details are primarily Chapter 3's job; here we discuss only the **composition order** — and composition order is exactly where the security lies. `minisb` chooses `clone3(2)` (introduced in Linux 5.3) to carry all namespace flags in one shot, rather than `fork` first and then several `unshare(2)` calls: one syscall into the new namespaces eliminates the intermediate-state window of "already forked but not yet in a namespace" (TOCTOU, see Chapter 4).

The rootfs is assembled from a host directory as a **bind mount base plus a writable tmpfs layered on top**, then the root is switched over with `pivot_root(2)` — more thorough than `chroot(2)`, because `pivot_root` replaces the entire root mount, leaving the old root at a position that can be unmounted with `MNT_DETACH` (see Chapter 3's "The Difference Between pivot_root and chroot").

**Key point: `clone3` builds the kernel's `struct clone_args` directly via `libc::syscall`**, bypassing `nix`'s still-evolving wrapper for this interface to guarantee field-for-field alignment with the kernel ABI. This is common practice in systems-level sandbox code:

```rust
// src/isolator/clone.rs —— clone3 that hits the kernel ABI directly (Linux 5.3+; the CLONE_INTO_CGROUP used by the cgroup field is 5.7+)
use std::ffi::c_void;

#[repr(C)]
#[derive(Default)]
struct CloneArgs3 {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,            // since 5.7: fd of the CLONE_INTO_CGROUP target directory
}

const SYS_clone3: libc::c_long = 435;   // x86_64; aarch64 likewise 435
```

Namespace flags are not hand-forged bit values — `clone3`'s flag field is 64 bits wide; the bit values are stable across kernels but easy to mix up (`CLONE_NEWPID` and `CLONE_NEWNET` differ by a single bit, and getting one wrong silently drops a whole isolation dimension). `minisb` prefers to reuse `nix::sched::CloneFlags`' bit definitions and then call `bits()`, so the bit definitions have a single source of truth, avoiding drift from writing them once in the struct and once in the bitmask:

```rust
// src/isolator/clone.rs —— namespace flags (reuse nix bit definitions) + a single clone3 call
use nix::sched::CloneFlags;

const NS_FLAGS: u64 = CloneFlags::CLONE_NEWUSER.bits() as u64
    | CloneFlags::CLONE_NEWNS.bits() as u64
    | CloneFlags::CLONE_NEWPID.bits() as u64
    | CloneFlags::CLONE_NEWNET.bits() as u64
    | CloneFlags::CLONE_NEWIPC.bits() as u64
    | CloneFlags::CLONE_NEWUTS.bits() as u64
    | CloneFlags::CLONE_NEWCGROUP.bits() as u64
    | CloneFlags::CLONE_NEWTIME.bits() as u64;   // since 5.6, isolates CLOCK_MONOTONIC/BOOTTIME

/// Parent process: prepare the stack and args, enter all namespaces in one clone3.
/// Returns the child pid and its pidfd (used for later synchronization and race-free process-tree killing).
fn spawn_sandbox(entry: extern "C" fn(*mut c_void) -> i32)
    -> std::io::Result<(i32, i32)>
{
    let mut stack = vec![0u8; 128 * 1024];
    let mut pidfd = -1i32;
    let mut args = CloneArgs3::default();
    args.flags       = NS_FLAGS | (libc::CLONE_PIDFD as u64); // pidfd must be paired with CLONE_PIDFD, else EINVAL
    args.exit_signal = libc::SIGCHLD as u64;                  // the exit signal is a separate field in clone3, no longer crammed into the low bits of flags
    args.pidfd       = &mut pidfd as *mut i32 as u64;
    args.stack       = stack.as_mut_ptr().add(stack.len()) as u64; // full descending stack
    args.stack_size  = stack.len() as u64;

    let pid = unsafe {
        libc::syscall(
            SYS_clone3,
            &args as *const CloneArgs3,
            std::mem::size_of::<CloneArgs3>(),
        )
    };
    // clone3 takes only the two arguments (args, size); fn/arg are forwarded by an entry stub at the top of the stack (glue omitted).
    if pid < 0 { return Err(std::io::Error::last_os_error()); }
    Ok((pid as i32, pidfd))
}
```

> Note: in real engineering, `fn/arg` jumps from the `clone3` convention into a Rust closure through an `extern "C"` stub; to keep the focus on the namespace/mount/capability throughline, the stub and context passing are given in the complete code tree (see the end of this section).

The child's (already in brand-new namespaces) execution sequence is the single most memorable passage of this chapter — **order is security**:

```rust
// src/isolator/child.rs —— sandbox-side initialization sequence (key excerpt)
pub fn child_entry(ctx: &ChildCtx) -> Result<(), std::io::Error> {
    // (1) Set the root mount to private/recursive, cutting off mount propagation from the host (see Chapter 3).
    nix::mount::mount(None, "/", None,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE, None)?;

    // (2) Assemble the rootfs: read-only bind of the host rootfs + declarative mounts + tmpfs.
    mount_bind(&ctx.rootfs, "/rootfs.new", MsFlags::MS_BIND | MsFlags::MS_REC)?;
    nix::mount::mount(None, "/rootfs.new", None,
        MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY | MsFlags::MS_REC,
        None)?;                              // flip the entire root to read-only
    for m in &ctx.mounts { mount_bind(&m.host, &format!("/rootfs.new{}", m.target),
        if m.mode == Mode::Ro { MsFlags::MS_BIND | MsFlags::MS_RDONLY } else { MsFlags::MS_BIND })?; }
    for t in &ctx.tmpfs { mount_tmpfs(&format!("/rootfs.new{t}"))?; }

    // (3) pivot_root: switch the root; leave the old root at /rootfs.new/old-root, then MNT_DETACH it.
    let old = "/rootfs.new/old-root";
    std::fs::create_dir_all(old)?;
    nix::unistd::pivot_root("/rootfs.new", old)?;
    nix::unistd::chdir("/")?;
    nix::mount::mount(Some("/"), "/", None, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None)?;
    nix::mount::umount2("/old-root", MntFlags::MNT_DETACH)?; // the old root vanishes from the sandbox's view
    std::fs::remove_dir("/old-root").ok();

    // (4) Mount a restricted /proc and /sys (a rw /proc would let through /proc/sysrq etc., see Chapter 6).
    mount_proc_sys_readonly()?;
    mask_paths(&ctx.masked_paths)?;          // cover /proc/kcore etc. with /dev/null

    // (5) ★ Close all inherited fds —— directly seals off CVE-2024-21626-class "fd capability leaks".
    //     The hardest tenet of the book's capability security: an fd is a capability handle, and none are left before exec.
    //     Must be called before installing seccomp, or it would have to be whitelisted.
    close_all_fds_except(&[ctx.sync_fd, ctx.stdout, ctx.stderr])?;

    // (6) Forbid new privileges (No New Privs), eliminating setuid-binary escalation paths.
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)?;

    // (7) Drop all capability bits. At this point, inside the user ns we still have CAP_SYS_ADMIN to finish the mounts above,
    //     but we are about to hand it over —— after exec the process keeps only the minimal DAC identity given by the uid/gid maps.
    caps::clear(None, caps::CapSet::Inheritable)?;
    caps::clear(None, caps::CapSet::Effective)?;
    caps::clear(None, caps::CapSet::Permitted)?;
    // also clear ambient, so the ambient set does not re-light effective at execve.
    caps::clear(None, caps::CapSet::Ambient).ok();

    // (8) Landlock + seccomp: see Module 2. Both are additive lockdowns, applied here in order.
    landlock::apply(&ctx.fs_paths, &ctx.net_ports)?;   // see Module 2
    seccomp::install(&ctx.seccomp_profile)?;           // see Module 2

    // (9) Pass the baton: switch to the working directory and exec the target command. execve is on the allowlist.
    nix::unistd::chdir(Path::new(&ctx.cwd))?;
    nix::unistd::execve(&ctx.argv[0], &ctx.argv, &env_for_sandbox(ctx));
    unreachable!()
}

fn close_all_fds_except(keep: &[RawFd]) -> Result<(), std::io::Error> {
    // Call close_range(2) on each contiguous fd range outside keep: faster than walking
    // /proc/self/fd, and no TOCTOU between scanning and closing.
    let mut keep: Vec<u32> = keep.iter().map(|f| *f as u32).filter(|f| *f >= 3).collect();
    keep.sort_unstable();
    let mut from: u32 = 3;
    for &k in &keep {
        if k > from { close_range(from, k - 1)?; }   // close [from, k)
        from = k + 1;                                  // skip the kept fd
    }
    close_range(from, u32::MAX)                        // close the whole tail
}

// close_range(2): Linux 5.9+. The number is exported by libc (libc::SYS_close_range, 436 on both x86_64 and aarch64),
// unlike clone3, so there is no need to define the constant yourself.
fn close_range(first: u32, last: u32) -> Result<(), std::io::Error> {
    if first > last { return Ok(()); }
    let rc = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) };
    if rc != 0 { return Err(std::io::Error::last_os_error()); }
    Ok(())
}
```

Step (5) is the chapter's "aha moment": **`close_range(2)` (Linux 5.9+) clears the fd table before `execve`.** The essence of that runc escape was an internal fd that lacked `O_CLOEXEC`: when it `exec`ed the container init, it handed a reference to the host filesystem into the sandbox as a capability handle — namespaces, `pivot_root`, and seccomp all cannot stop it, because it is an **already-legitimately-held reference** (`openat` is a legal syscall, and an fd is an authorized capability). `minisb` never opens an extra fd before exec and unconditionally `close_range`s, so this entire class of "fd capability leaks" is **structurally nonexistent** in this engine. That is the concrete meaning of "depend on no single layer": not adding one more rule to seccomp, but never giving a capability handle the chance to cross the boundary.

After `clone3`, the parent does three things: write the user namespace's `uid_map`/`gid_map` (first `deny`-writing `setgroups`), write the child pid into the cgroup, and let the child proceed via a synchronization socket. The parent-side startup and synchronization timing is as follows:

```d2
direction: down

pr: Parent minisbd
cg: cgroup v2
ch: Child clone3
sb: Command in sandbox

pr -> cg: 1: create cgroup
pr -> cg: 2: write resource limits
pr -> ch: 3: clone3 to create ns
ch -> ch: 4: blocking sync
pr -> ch: 5: write uid_map
pr -> cg: 6: attach to confined group
pr -> ch: 7: release on sync
ch -> ch: 8: pivot root · drop privileges
ch -> ch: 9: seccomp lockdown
ch -> sb: 10: execve
```

Hidden in the parent's three tasks is Module 1's sneakiest failure mode: the **`uid_map` race**. Once `clone3` returns with `CLONE_NEWUSER`, the child is immediately in the new user namespace, but its `uid_map` is still empty — the kernel maps its uid to the overflowuid, so any access to a host-owned file returns `EPERM`. If the child races ahead to `pivot_root` or `openat` before the parent has written `uid_map`, it gets an error indistinguishable from "the permission was genuinely denied," causing intermittent startup failures. `minisb` nails this shut with an anonymous `socketpair` handshake: the child's first act after entering is to block on a `read` over the socket; the parent writes `uid_map`/`gid_map` (and `deny`-writes `setgroups` first, otherwise writing `gid_map` unprivileged gives `EPERM` outright), then `write`s one byte to release the child, which only then continues the mount sequence. This kind of pit — "safe only when the order is right, intermittently failing when it is not" — is exactly why composable sandboxes trip up more than single-layer wrappers, and why they all the more need the Section 19.4 red-team regression.

### Module 2: Landlock + seccomp (Tightening the File System and Syscalls)

Chapter 4 explained their division of labor thoroughly: **seccomp guards "can this syscall be called, and with what arguments," Landlock guards "what can be done to this path/this port."** The former is a syscall-granularity allowlist; the latter is capability-additive file/network access control that tightens as it is inherited down the process tree. `minisb` uses Landlock to express the policy's `mounts`/`network.egress`, and seccomp to express "expose only the minimal syscall surface."

Landlock entered the mainline in Linux 5.13 (ABI v1: basic file-system rules), was upgraded to ABI v2 in 5.19 (adding the `REFER` cross-directory reference), ABI v3 in 6.2 added `TRUNCATE`, and only ABI v4 in 6.7 introduced the network `LANDLOCK_ACCESS_NET_BIND_TCP`/`_CONNECT_TCP` (TCP bind/connect rules, consistent with Appendix B) — **network rules require at least v4; v3 and below have no network capability bits at all**. `minisb` loads them declaratively with the `landlock` crate:

```rust
// src/filters/landlock.rs —— read/write paths + TCP ports, capability-style tightening
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr,
};

pub fn apply(fs_paths: &[AllowPath], net_ports: &[u16]) -> std::io::Result<()> {
    // Network rules (BIND/CONNECT_TCP) only exist from ABI v4 = 6.7 on: on v3 AccessNet::from_all is empty and
    // NetTcpConnect rules take no effect, making the port allowlist hollow. So we take V4 and declare
    // CompatLevel::BestEffort explicitly —— the landlock crate then automatically degrades on older kernels to the highest
    // ABI the kernel actually supports (see the landlock crate docs), turning "automatic degradation" from a comment into real behavior.
    let abi = ABI::V4;

    let mut ruleset = landlock::Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .create()
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    // Read-only paths get READ_FILE|READ_DIR; writable paths additionally layer WRITE_FILE|MAKE_* etc.
    for p in fs_paths {
        let access = if p.rw {
            AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::ReadDir
                | AccessFs::MakeChar | AccessFs::MakeReg | AccessFs::RemoveDir
                | AccessFs::RemoveReg | AccessFs::Refer
        } else {
            AccessFs::ReadFile | AccessFs::ReadDir
        };
        let fd = PathFd::new(&p.guest).map_err(std::io::Error::other)?;
        ruleset = ruleset.add_rule(PathBeneath::new(fd, access))
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        // PathFd holds an open directory's fd; Landlock authorizes by fd rather than by path name,
        // eliminating at the root the TOCTOU and symlink race of "authorizing by path name" (see Chapter 4).
    }

    // egress ports are handed to Landlock network rules: connecting to a port not in the table is met with EACCES.
    for port in net_ports {
        ruleset = ruleset
            .add_rule(landlock::NetTcpConnect::new(*port))
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }

    // restrict_self: irreversible tightening from here on; child processes inherit the same capability set.
    ruleset.restrict_self().map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(())
}
```

> Note: the `landlock` crate's helpers (`path_beneath_rules`, `net_tcp_connect_rules`) can compress the loops above into two lines; they are expanded here to make explicit the intent that "every egress port enters the connect allowlist." `Refer` (v2, `LANDLOCK_ACCESS_FS_REFER`) governs **cross-directory rename/hardlink**: without it, a process in the sandbox cannot rename/link a file from an authorized directory into another authorized directory (preventing a rename from "moving" a file out of the authorized domain to create a new reference); it is unrelated to bind-mount path resolution — the permission decision behind a mount point rests on the rule binding the underlying inode.

seccomp compiles the allowlist with `seccompiler` (the same one Firecracker uses), with a default action of `KillProcess` (or `Errno(EPERM)`, depending on how aggressive the policy is), allowing only on a match. The key is **install timing**: the filter must be installed before the sandbox command `execve`s, or once the command is running it is no longer under control; and whether a given call needs to enter the allowlist depends on whether it executes before or after the filter lands — recall Module 1's order: we `close_range` at (5) and only install seccomp at (8), so `close_range` runs before there is any filter and need not be whitelisted, while `execve` still has to be allowed after installation:

```rust
// src/filters/seccomp.rs —— seccompiler allowlist (compilable on x86_64)
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen as ArgLen, SeccompCmpOp::Eq,
    SeccompCondition as Cond, SeccompFilter, SeccompRule, TargetArch,
};
use std::collections::HashMap;

pub fn build_profile() -> BpfProgram {
    // Allowlist: list only the minimal set the sandboxed command needs to run.
    let allow: &[i64] = &[
        libc::SYS_read, libc::SYS_write, libc::SYS_openat, libc::SYS_close,
        libc::SYS_getdents64, libc::SYS_lseek, libc::SYS_mmap, libc::SYS_munmap,
        libc::SYS_mprotect, libc::SYS_brk, libc::SYS_rt_sigaction, libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn, libc::SYS_ioctl, libc::SYS_readv, libc::SYS_writev,
        libc::SYS_execve, libc::SYS_exit, libc::SYS_exit_group, libc::SYS_futex,
        libc::SYS_set_robust_list, libc::SYS_get_robust_list, libc::SYS_getrandom,
        libc::SYS_clock_gettime, libc::SYS_gettimeofday, libc::SYS_uname, libc::SYS_getuid,
        libc::SYS_getgid, libc::SYS_geteuid, libc::SYS_getegid, libc::SYS_getpid,
        libc::SYS_getppid, libc::SYS_arch_prctl, libc::SYS_set_tid_address,
        // Needed by the dynamic linker/shared-library loading and shell redirection: miss one and a dynamically
        // compiled curl/dd/ls or a `2>&1` redirect gets EPERM before execve —— that is not "hardening," it is "it won't run at all."
        libc::SYS_newfstatat, libc::SYS_fstat, libc::SYS_faccessat, libc::SYS_readlink,
        libc::SYS_fcntl, libc::SYS_dup, libc::SYS_dup2, libc::SYS_getcwd, libc::SYS_madvise,
        libc::SYS_sigaltstack, libc::SYS_rseq, libc::SYS_ftruncate,
        // Network calls: Module 3 reaches the host proxy over veth, so socket/connect/send/recv/poll must be allowed,
        // or T3's curl cannot even set up the proxy connection (only 000, never the proxy's 403).
        libc::SYS_socket, libc::SYS_connect, libc::SYS_sendto, libc::SYS_recvfrom,
        libc::SYS_getsockname, libc::SYS_getpeername, libc::SYS_setsockopt,
        libc::SYS_poll, libc::SYS_ppoll, libc::SYS_shutdown,
        // Note: deliberately excludes clone/fork/vfork/unshare/setns/mount/pivot_root/chroot/ptrace/reboot ——
        // these go through a second filter carrying SECCOMP_FILTER_FLAG_NEW_LISTENER, where a user-space supervisor
        // logs SyscallBlocked then returns EPERM (see supervise below), stopping fork bombs while leaving an audit trail.
        // Because clone is not allowed, every legitimate probe command in 19.4 is written as "single, no pipes, no subprocess"
        // so the shell execve's the target directly; the fork bomb deliberately steps on this line.
    ];
    let mut rules: HashMap<i64, Vec<SeccompRule>> = HashMap::new();
    for &nr in allow {
        // empty rule = this syscall is unconditionally allowed (a match sets action = Allow).
        rules.entry(nr).or_default().push(SeccompRule::new(vec![]).unwrap());
    }
    // Example tightening: ioctl allows only terminal queries like TIOCGWINSZ, blocking abuse beyond FIONREAD.
    rules.insert(libc::SYS_ioctl, vec![SeccompRule::new(vec![
        Cond::new(1, ArgLen::Dword, Eq, libc::TIOCGWINSZ as u64).unwrap(),
    ]).unwrap()]);

    let arch = if cfg!(target_arch = "x86_64") { TargetArch::x86_64 }
               else { TargetArch::aarch64 };
    // default = not in the table → Errno(EPERM); match = Allow.
    SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )
    .and_then(|f| f.try_into())
    .expect("build seccomp filter")
}

pub fn install(prog: &BpfProgram) -> Result<(), std::io::Error> {
    // Precondition: PR_SET_NO_NEW_PRIVS was set in Module 1 step (6) (a hard requirement for installing a filter unprivileged).
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut libc::sock_filter,
    };
    let rc = unsafe {
        libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &fprog)
    };
    if rc != 0 { return Err(std::io::Error::last_os_error()); }
    Ok(())
}

/// The monitored deny set (clone/fork/vfork/unshare/setns/mount/pivot_root/chroot/ptrace/reboot)
/// does not go through the default Errno; instead a second filter carrying SECCOMP_FILTER_FLAG_NEW_LISTENER
/// is installed, yielding a notify fd; the reclaim side (Module 4) polls it, faithfully writing the
/// "blocked syscall" into the audit, then lets the target process return with EPERM. Only then does
/// SyscallBlocked in 19.4's cross-validation have a real source rather than an empty assertion.
async fn supervise(notify_fd: i32, id: &str, log: &AuditLog) {
    loop {
        let (nr, req_id) = match notif_recv(notify_fd).await { Ok(x) => x, Err(_) => break };
        log.emit(Audit::SyscallBlocked {
            id: id.to_string(), syscall: syscall_name(nr).to_string(), errno: libc::EPERM,
        });
        notif_send(notify_fd, req_id, -(libc::EPERM as i64)); // return EPERM, equivalent to "not in the allowlist"
    }
}
```

One should especially appreciate here that **seccomp and Landlock are two orthogonal cuts**: a fork bomb is stopped by seccomp (`clone` is not in the allowlist, calling it gives `EPERM`) with `pids.max` as backstop (see Module 4); whereas "connecting to a port it **should not**" is stopped by Landlock network rules — whose rule object is only a port number (`NetTcpConnect::new(port)`), which does not recognize host names and cannot express a host:port combination like `pypi.org:80`; "connecting to a host it **should not**" is verified by Module 3's proxy at the host:port level. The policy's `egress` writes `pypi.org:443`, but what lands in Landlock is only the port number 443. The seccomp layer does not care about the specific address at all (the `connect` address is a user-space pointer, invisible to BPF). Any design that hands "network isolation" solely to seccomp is half-empty — exactly the point Chapter 15's "egress is the boundary" stresses repeatedly, and in `minisb` it is jointly cashed out by Landlock + Module 3's proxy.

### Module 3: The Placeholder Credential Proxy (a tokio Transparent Proxy)

Chapter 15 gave the paradigm of "the secret never enters the sandbox": the sandbox sees only the placeholder `__PYPI_TOKEN__`; the real key is substituted by a local proxy at egress time, and only for requests that match a `match` rule. `minisb`'s proxy listens on the policy's `proxyListen` and does two things: **CONNECT allowlist verification** (any host:port not in `egress` gets a `403`) and **HTTP header placeholder substitution** (the real value is fetched from the upstream credential custodian over mTLS).

```rust
// src/proxy/cred_proxy.rs —— transparent proxy core logic (tokio)
// Note: to focus on the "verify → allow/substitute" control flow, client.split() read/write separation and
// hop-by-hop error handling are omitted here; this is an illustrative excerpt showing the call order, not a line-by-line compilable version.
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

// creds: the 19.1 credentials entries (CredRule { placeholder, header, format, host_suffix });
// injection only takes effect for requests matching a match rule; see substitute_placeholders.
pub async fn serve(listen: &str, egress: EgressSet, creds: Vec<CredRule>, vault: CredentialVault)
    -> std::io::Result<()>
{
    let listener = TcpListener::bind(listen).await?;
    loop {
        let (mut client, _) = listener.accept().await?;
        let egress = egress.clone();
        let creds = creds.clone();
        let vault = vault.clone();
        tokio::spawn(async move {
            let mut buf = BufReader::new(&mut client);
            // parse the first request line (CONNECT host:port HTTP/1.1 or an absolute-URI GET)
            let mut line = String::new();
            if buf.read_line(&mut line).await.unwrap_or(0) == 0 { return; }
            let (method, target, _) = parse_request_line(&line);

            // —— 1) egress allowlist verification (default-deny) ——
            let hostport = match resolve_target(&method, &target) { Some(t) => t, None => {
                let _ = respond(&mut client, 403, "blocked by minisb egress policy").await;
                return;
            }};
            if !egress.allows(&hostport) {
                // when denyMetadata=true, 169.254.169.254 etc. fall into allows()=false and are explicitly blocked.
                let _ = respond(&mut client, 403, "target not in egress allowlist").await;
                return;
            }

            // —— 2) placeholder substitution (only HTTP cleartext can have its header rewritten) ——
            if method == "CONNECT" {
                // HTTPS tunnel: the proxy only sets up the TCP pipe + audits; header injection is left
                // to the upstream mTLS credential custodian or a TLS-termination layer (see "production-grade notes" below).
                let upstream = TcpStream::connect((hostport.host.as_str(), hostport.port)).await;
                match upstream {
                    Ok(mut up) => {
                        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.ok();
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                    }
                    Err(_) => { let _ = respond(&mut client, 502, "upstream unreachable").await; }
                }
            } else {
                // cleartext: read the headers, replace __PLACEHOLDER__ with the real value (fetched from the vault over mTLS).
                let mut headers = Vec::new();
                read_headers(&mut buf, &mut headers).await;
                let rewritten = substitute_placeholders(&headers, &hostport, &creds, &vault).await;
                // …forward rewritten + the original body to upstream, fill in the response and write the audit…
            }
        });
    }
}

/// placeholder → real value: the real key flows only between proxy and custodian, never written back to the client connection.
/// Substitution does a triple match against the 19.1 credentials rules: the placeholder, inject.header, and match.hostSuffix
/// must all line up with the current request before injecting —— otherwise "any host could get the real token" and the 19.1 match would be pointless.
async fn substitute_placeholders(h: &[Header], target: &HostPort, creds: &[CredRule],
                                 vault: &CredentialVault) -> Vec<Header> {
    let mut out = Vec::with_capacity(h.len());
    for hdr in h {
        let rule = find_placeholder(&hdr.value).and_then(|ph| creds.iter().find(|c|
            c.placeholder == ph                                        // this is the credential that matched
            && hdr.name.eq_ignore_ascii_case(&c.header)                // header name = inject.header
            && target.host.ends_with(c.host_suffix.as_str())));        // target = match.hostSuffix
        match rule {
            Some(rule) => {
                let cred = vault.fetch(&rule.placeholder).await;       // fetch the real token over mTLS (with cache/lease)
                out.push(Header { name: hdr.name.clone(),
                    value: rule.format.replace("{token}", &cred.token) });  // inject.format
            }
            None => out.push(hdr.clone()),          // target not in this credential's match scope: forward verbatim, do not inject
        }
    }
    out
}
```

> Compile note: the `buf` above borrows `client`, then a branch directly calls `client.write_all(..)` — real code must first do `let (mut rd, mut wr) = client.split();`, use `rd` to read the request line/headers and `wr` to write the `200`/`403` responses, so the two no longer conflict. The control flow is unchanged, so it is omitted.

**Production-grade notes (what interviews and reviews always ask, and the boundary between `minisb` and a toy)**:

1. **HTTPS cannot have its header rewritten inside a TCP tunnel.** After CONNECT the connection is end-to-end TLS, so the proxy sees no cleartext header and naturally cannot change `Authorization`. Real systems take one of three roads: (a) the proxy does TLS termination and re-encrypts toward upstream (a controlled MITM; see Chapter 15's SNI/trust-boundary discussion); (b) the upstream credential custodian is itself an mTLS client trusted by the called service — the sandbox connects to the custodian, and the custodian holds the real key and connects to the real upstream (this is the role of `credentials.upstream`'s mTLS); (c) only apply to credentials that can be placed in a URL query or reached via redirect. `minisb` defaults to (b): the sandbox's CONNECT target is actually the credential custodian's mTLS endpoint, and the custodian holds the real token before connecting to pypi —— **the real key never even enters the proxy's memory**.
2. **Credential leases and auditing**: each substitution writes one audit event (which placeholder, which egress it matched, the which-th call), never recording the real value. This is a direct application of Chapter 18's "the audit must not become a leak point."
3. **Guard against DNS rebinding**: the allowlist check must re-check the **resolved IP** at `connect()` time, or `pypi.org` resolving to `169.254.169.254` would bypass the host-level allowlist (the classic cloud-metadata SSRF trick).

### Module 4: Audit + Reclaim (cgroup events / PSI → Kill the Process Tree → JSONL)

Chapter 18 argued for "independent host-side observation." `minisb` reclaims and audits on two legs: cgroup v2's events and Pressure Stall Information (PSI) for **active circuit-breaking**, and JSONL for **evidence retention**. Compared with a home-grown eBPF collector (the `execsnoop` integration idea is discussed below), the cgroup interface needs no privilege and has clear semantics — the right trade-off within a 3,000-line budget.

```rust
// src/auditor/reaper.rs —— timeout/memory/PSI circuit-breaking + audit JSONL
use serde::Serialize;
use tokio::time::Instant;

#[derive(Serialize)]
#[serde(tag = "event")]
enum Audit {
    Start { id: String, ts: u64, backend: String },
    EgressBlocked { id: String, target: String, reason: &'static str },
    SyscallBlocked { id: String, syscall: String, errno: i32 },        // recorded by the seccomp supervisor
    CredentialHit { id: String, placeholder: String, target: String }, // does not include the real value
    MemoryPressure { id: String, some_avg10: f32 },
    Killed { id: String, cause: &'static str },        // "timeout" | "oom" | "pids" | "psi"
    Exit { id: String, code: i32, receipt: Option<String> }, // receipt = the execution-receipt hash chain (Chapter 18)
}

async fn watch(policy: &Policy, pidfd: i32, log: &AuditLog) -> KillReason {
    const PSI_SOME_MAX: f32 = 80.0;   // the some avg10 threshold for memory.pressure
    const PSI_STREAK: u32 = 5;        // this many consecutive rounds (100ms poll interval) above the threshold before escalating to reclaim
    let mut over = 0u32;
    // note: metadata and spec are siblings in the policy (see 19.1); the name is policy.metadata.name.
    let cg = format!("/sys/fs/cgroup/minisb/{}", policy.metadata.name);
    let deadline = Instant::now() + std::time::Duration::from_secs(policy.spec.runtime.timeout_seconds);

    loop {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // wall-clock timeout: prefer trusting cgroup.freeze, then SIGKILL the whole tree.
        if Instant::now() >= deadline { return KillReason::Timeout; }

        // memory.events: reclaim as soon as the oom_kill counter increments (more reliable than reading memory.current).
        if read_counter(&format!("{cg}/memory.events"), "oom_kill") > 0 { return KillReason::Oom; }
        // pids.events: a fork bomb hitting pids.max increments the "max" counter.
        if read_counter(&format!("{cg}/pids.events"), "max") > 0 { return KillReason::Pids; }

        // PSI: memory.pressure's some avg10 above the threshold means it is already thrashing. Hysteresis:
        // escalate to reclaim only after PSI_STREAK consecutive rounds above threshold; a single-round spike just records an event faithfully, avoiding a false kill from momentary jitter.
        let avg10 = psi_some_avg10(&format!("{cg}/memory.pressure"));
        over = if avg10 > PSI_SOME_MAX { over + 1 } else { 0 };
        if over > 0 {
            log.emit(Audit::MemoryPressure { id: policy.metadata.name.clone(), some_avg10: avg10 });
        }
        if over >= PSI_STREAK { return KillReason::Psi; }
    }
}

/// Kill the process tree: via pidfd + a cgroup broadcast, thorough and race-free (see Chapter 3's pidfd).
fn kill_tree(pidfd: i32, cg: &str) {
    // (a) Freeze the whole cgroup first, eliminating orphans from kill-vs-fork races.
    std::fs::write(format!("{cg}/cgroup.freeze"), b"1").ok();
    // (b) Send SIGKILL to every pid in the cgroup (read cgroup.procs and kill one by one),
    //     or use cgroup.kill (5.14+) on the whole group in one step.
    let _ = std::fs::write(format!("{cg}/cgroup.kill"), b"1");
    // (c) Backstop: if a pidfd is held, signaling it is immune to pid reuse (see Chapter 3).
    unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd, libc::SIGKILL,
                           std::ptr::null::<libc::siginfo_t>(), 0); }
}
```

The audit output is **JSONL, one JSON per line** — naturally appendable, `jq`-streamable, and stitchable into a hash chain. If you need process-level exec evidence ("which command actually ran, with what arguments"), you can integrate the `execsnoop` idea — attach an eBPF program on `tracepoint:sched:sched_process_exec` and write `comm/filename/argv` into the same `audit.jsonl` (eBPF collector details are primarily Chapter 18's job; `minisb` keeps it as an optional sidecar so it stays unprivileged itself).

On the reclaim line there are two easily overlooked edges. **The first is cgroup's "no internal process constraint"**: if `minisbd` writes a child into a parent cgroup that has processes of its own attached, writing `cgroup.procs` fails (v2 requires threads to attach only to leaf nodes), so the engine always `mkdir`s a dedicated leaf group (`/sys/fs/cgroup/minisb/j42`) before migrating. **The second is the `cgroup.kill` version gate**: `cgroup.kill`, which SIGKILLs the whole group in one step, only exists from Linux 5.14 on; older kernels must fall back to "read `cgroup.procs`, kill one by one + freeze," and this fallback logic is selected by `uname` probing in the full implementation. The PSI threshold is not "lower is better" either — a brief spike in `memory.pressure`'s `some avg10` is often just normal jitter from page-cache reclaim, so `minisb` uses hysteresis ("escalate only after N consecutive rounds above threshold") to avoid falsely killing a task about to recover on its own; this is also a miniature of Chapter 16's high-density scheduling where "PSI serves as both admission control and circuit-breaker."

### The Engine's Code Tree and Module Boundaries

The four modules are not four parallel functions but subsystems with clear boundaries: policy types and validation live in `policy/`, shared read-only by every module; the isolator splits into a parent side (`clone.rs`) and a child side (`child.rs`), the two synchronized over an anonymous socket; the filters and the proxy are independent of each other; the auditor depends only on the cgroup file-system interface and depends on no module in reverse. It is exactly this "policy as root, modules one-directionally dependent" topology that lets the 19.4 red-team script replace only the policy file without touching the engine. The full code tree is below (where the ~3,000-line budget lands):

```text
minisb/
├── src/
│   ├── main.rs               # CLI: run/exec/snapshot, dispatches after parsing the policy
│   ├── policy/
│   │   ├── mod.rs            # Policy/Mounts/Limits/Egress and other types (serde-derived)
│   │   └── validate.rs       # 19.1 validator: absolute paths / overlapping mounts / capability ceilings / credential reachability
│   ├── isolator/
│   │   ├── clone.rs          # CloneArgs3 + one clone3 (NS_FLAGS reuses nix bit definitions)
│   │   ├── child.rs          # child_entry: pivot_root→close_range→caps→filters→execve
│   │   ├── rootfs.rs         # mount_bind/mount_tmpfs/pivot_root/mask_paths and other helpers
│   │   └── cgroup.rs         # create the leaf group, write memory.max/cpu.max/pids.max, migrate pid
│   ├── filters/
│   │   ├── landlock.rs       # Module 2: read/write paths + TCP ports (PathFd authorizes by fd)
│   │   └── seccomp.rs        # Module 2: seccompiler allowlist + seccomp(2) installation
│   ├── proxy/
│   │   ├── cred_proxy.rs     # Module 3: CONNECT allowlist + header placeholder substitution
│   │   ├── egress.rs         # EgressSet: host:port allowlist + a second check on the resolved IP
│   │   └── vault.rs          # CredentialVault: fetch the real value over mTLS (with lease/cache)
│   ├── auditor/
│   │   ├── reaper.rs         # Module 4: cgroup events/PSI polling + kill_tree
│   │   └── auditlog.rs       # AuditLog: JSONL append + execution-receipt hash chain (see Chapter 18)
│   └── driver/
│       ├── mod.rs            # SandboxDriver trait + BackendCaps
│       ├── schedule.rs       # 19.3 policy→capability matching, refusing silent downgrade
│       ├── process.rs        # Backend 1: process-level (reuses the isolator)
│       ├── firecracker.rs    # Backend 2: HTTP-over-unix-socket call table
│       └── wasmtime.rs       # Backend 3: fuel + epoch + WASI preopened directories
├── test/redteam/escape.sh    # 19.4 six cases
└── examples/code-agent.yaml  # 19.1 policy example
```

The `env_for_sandbox`, `ChildCtx` assembly, and synchronization-socket handshake omitted from `main.rs`, along with helpers such as `mount_bind`, `read_counter`, `resolve_target`, and `find_placeholder` in the various `*.rs`, are all placed close by in the corresponding module according to this tree above — they are mechanical but unsurprising, and the chapter body keeps only the key excerpts that reflect design trade-offs. A reader who completes this tree obtains an engine that genuinely passes the 19.4 red-team suite: containment is provided by isolator+filters+proxy, provability by the auditor on an independent side channel, the two deliberately decoupled — as the book's third throughline stresses, **the component that produces isolation should not simultaneously be the sole judge of whether it has been bypassed**.

## 19.3 Pluggable Backends: SandboxDriver and Policy-Driven Hybrid Scheduling

The isolation spectrum (see Chapter 1) tells us that process primitives, MicroVMs, and Wasm each have a sweet spot for cold start, isolation strength, and compatibility. `minisb` uses the `SandboxDriver` trait to fold all three into one entry point, letting **the same policy** be dispatched to the most suitable backend according to the workload — this is "policy-driven hybrid isolation scheduling."

```rust
// src/driver/mod.rs —— unified backend contract
#[async_trait::async_trait]
pub trait SandboxDriver: Send + Sync {
    fn capabilities(&self) -> BackendCaps;                          // which policy fields the backend can honor
    async fn create(&self, id: &str, policy: &Policy) -> Result<Handle>;
    async fn start(&self, h: &Handle) -> Result<()>;
    async fn pause(&self, h: &Handle) -> Result<()>;                // cgroup.freeze=1 / PATCH /vm Paused
    async fn resume(&self, h: &Handle) -> Result<()>;               // the reverse of pause: cgroup.freeze=0 / PATCH /vm Resumed
    async fn snapshot(&self, h: &Handle, dst: &Path) -> Result<()>; // CRIU / Firecracker snapshot / none for Wasm
    // Restoring a snapshot yields a new Created handle (waits for start() to run), corresponding to Snapshot → Created in the lifecycle state machine.
    async fn restore(&self, id: &str, src: &Path) -> Result<Handle>;
    async fn exec(&self, h: &Handle, cmd: &ExecReq) -> Result<ExecOut>;
    async fn destroy(&self, h: &Handle) -> Result<()>;
}

#[derive(Debug, Clone, PartialEq)]
pub struct BackendCaps {
    pub arbitrary_binary: bool,   // can it run arbitrary ELF (Firecracker/process: true, Wasm: false)
    pub kernel_isolation: bool,   // whether there is an independent Guest kernel (Firecracker only: true)
    pub memory_snapshot: bool,    // memory-level snapshot restore (Firecracker: true; process needs CRIU)
    pub gpu: bool,
    pub cold_start_us: u64,       // official public order of magnitude, not self-measured; see below
}
```

Implementation notes for the three backends (process-level given an implementation skeleton, Firecracker/Wasm given contract essentials):

**Process-level backend (full implementation, i.e. the 19.2 engine)**: `create` assembles the rootfs+cgroup, `start` goes through `clone3`+`child_entry`, `pause`/`resume` write `1`/`0` to `cgroup.freeze`, `snapshot`/`restore` call `criu dump`/`criu restore` when CRIU is installed (otherwise returning `Unsupported`), and `destroy` goes through `kill_tree`+cgroup removal. `capabilities()` reports `{arbitrary_binary: true, kernel_isolation: false, memory_snapshot: false (without CRIU)}`, and `cold_start_us` takes the OS-process-primitive `< 10 ms` order of magnitude given in the book's Appendix A (a cited value, not a self-measurement of this chapter).

**Firecracker backend**: the division of labor is **jailer handles process-level hardening, the Firecracker API handles devices and lifecycle** (see Chapter 9). jailer wraps the Firecracker process itself with chroot, cgroup, dropped caps, and seccomp; `minisb` drives the VM through the HTTP API on a Unix socket, with the call table below:

| `SandboxDriver` method | Firecracker API call | jailer's share |
| --- | --- | --- |
| `create` | `PUT /machine-config`, `PUT /boot-source`, `PUT /drives/{id}`, `PUT /network-interfaces/{id}` | create the chroot directory, copy rootfs/devices in, `mknod` the API socket |
| `start` | `PUT /actions {"action_type":"InstanceStart"}` | launch firecracker non-root, with `CLONE_INTO_CGROUP` |
| `pause` | `PATCH /vm {"state":"Paused"}` | — (the process freeze is delivered into the Guest via the API) |
| `resume` | `PATCH /vm {"state":"Resumed"}` | — |
| `snapshot` | `PATCH /vm {"state":"Paused"}` → `PUT /snapshot/create` (`mem_file_path`+`snap_file_path`) | the snapshot file lands inside the jailer chroot with a controlled owner |
| `restore` | `PUT /snapshot/load` (`mem_file_path`+`snap_file_path`, `resume_vm:false` → still Created after load, waits for `start`) | the snapshot file is already inside the chroot, owner controlled |
| `exec` | agent forwarding over vsock (`vsock.uds`) | hooked up to the host vsock |
| `destroy` | close the API socket, SIGTERM firecracker | delete chroot/cgroup |

The cold-start/memory overhead cites the Firecracker official public orders of magnitude directly (**not self-measured**): the official report gives startup `< 125 ms`, per-instance memory overhead `< 5 MiB`, thousands of instances per machine (150 creations per second per host); `snapshot/restore` recovery is usually `< 100 ms`. These numbers are the source of the values for `BackendCaps::cold_start_us`, and the basis for the "strong isolation + fast cold start" sweet spot on the isolation spectrum.

**Wasmtime backend**: the policy is translated into Wasm capabilities rather than kernel capabilities. `arbitrary_binary=false` — it can run only targets compiled to Wasm. `create` constructs `Config::new().consume_fuel(true).epoch_interruption(true)`, the `Store` maps `limits.cpu` to fuel via `add_fuel`, and an `epoch` thread ticking every 10 ms backstops infinite loops; file-system capabilities are delivered through WASI p1's `WasiCtxBuilder::add_preopened_dir(dir, guest_path)?` (the wasmtime ≥ 22 signature; earlier versions use `preopened_dir(dir, guest_path, DirPerms::all(), FilePerms::all())?` — both return `Result`, and a failure to mount a directory makes `create` fail outright rather than degrading to "run anyway with one fewer restriction") — **only the directories named in the policy can enter the Guest** (see Chapter 13's "WASI preopened directory = capability import"), which is exactly the isomorph of the placeholder/least-authorization paradigm at the language runtime. `network.egress` is naturally "no network" when `wasi-sockets` is absent, and `snapshot`/`restore` return `Unsupported`.

**Policy → backend-capability matching check**: this extends the 19.1 validator's "veto" to the backends. The scheduler reads `policy.backend`; if it is `auto` it selects by capability set. Any case where "the policy requires a capability the backend cannot honor" must fail explicitly, rather than silently degrading to weaker isolation:

```rust
// src/driver/schedule.rs —— matching check: better to fail than to silently degrade
pub fn choose(policy: &Policy, drivers: &[Box<dyn SandboxDriver>]) -> Result<Box<dyn SandboxDriver>> {
    let need = policy.required_caps();   // e.g. snapshot=true → needs memory_snapshot
    for d in drivers {                   // order: process → firecracker → wasmtime (matched by capability, not increasing isolation: wasmtime is strong on provable memory isolation, weak on POSIX compatibility)
        let caps = d.capabilities();
        if let Some(miss) = need.missing_in(&caps) {
            // Key: do not "settle for less" by running on a capability-deficient backend, avoiding "looks like hardening, is actually a downgrade".
            continue;
        }
        // A Wasm backend cannot run arbitrary ELF; exclude it outright if the target is a native binary.
        if !caps.arbitrary_binary && policy.target.is_native_binary() { continue; }
        return Ok(d);
    }
    // Emit the capability set the policy actually requires: differencing the "necessary conditions" against "all capabilities" is meaningless,
    // and would only report a string of missing items unrelated to the failure.
    Err(anyhow::anyhow!(
        "no backend satisfies policy (required: {:?}); \
         refusing to silently downgrade isolation", need))
}
```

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

The snapshot line needs extra wariness of a security trap, echoing Chapter 9: **a snapshot is not a pure performance feature — it freezes memory verbatim and unfreezes it verbatim.** Firecracker's `PUT /snapshot/create` writes the entire Guest memory to `mem_file_path`, which may contain just-decrypted data, session keys, and open-fd state that even Landlock cannot block — a restored VM re-owns all of it. So `minisb` treats the snapshot file as confidential: it lands inside the jailer chroot, is `0600`, has a controlled owner, and by default goes neither into Git nor into ordinary object storage. Wasmtime reports `memory_snapshot: false` directly in `capabilities()`, partly because its linear-memory semantics are not the same thing as "freeze the whole block of memory," and forcing it would only create the illusion of "thinking it can snapshot when the semantics are wrong" — yet another case for refusing silent downgrade. **What hybrid scheduling actually looks like**: within a single agent run, "run a bit of Python for the model and get the result" is arbitrary ELF + multi-tenant, so it goes to Firecracker; "parse a Wasm plugin the user already uploaded" goes to Wasmtime, microsecond cold start, naturally no network; "run a trusted lint tool the team maintains itself" goes to the process-level backend, saving VM overhead. All three share the same `policy.yaml` field set; the scheduler only does capability matching, never inventing new semantics on the workload's behalf.

## 19.4 The Red-Team Acceptance Suite: Keeping "Composition Failure" Out Before Merge

`minisb`'s confidence comes not from code review but from **writing the attacks into CI**. Each case launches one class of attack inside a real sandbox run and asserts two things: **the attack fails** (it gets the expected error), and **the audit retains evidence of the interception**. Up-front wiring: the child's new netns is connected back to the host by the engine with a veth, so egress traffic can only reach the proxy (Landlock allows only the proxy port and the allowlisted ports, see 19.1) — so the `EgressBlocked` event must be produced by the **proxy**, while the `SyscallBlocked` event is produced by Module 2's seccomp supervisor (see above): what the proxy blocks has a proxy log, what seccomp blocks has a seccomp audit, each proving its own — exactly the chapter's "control-plane evidence" discipline. Also note: seccomp deliberately does not allow `clone`, so every legitimate probe command below is written as **single, no pipes, no subprocess** (the shell `execve`s the target directly without spawning a child); only T4's fork bomb deliberately tries to trip this line. Below are the core scripts of the six cases; the `expect` column is matched by exact string in CI.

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

Reading this suite's output follows two disciplines. **First, distinguish "interception evidence" from "environment missing"**: T3 expects `403`/`000`, but if the CI runner has no egress at all, `curl` will also return `000` — which does not mean the defense worked. So for T3 the script additionally requires an `EgressBlocked` event in the audit: to truly prove "the proxy blocked it," rather than "the network was down anyway." **Second, the red-team script itself must resist drift**: `set -euo pipefail` plus exact-string assertions, so any failing assertion turns CI red immediately; and the Firecracker backend needing `/dev/kvm` is `skip`ped after a capability probe rather than `fail`ed, splitting "this machine can't run it" and "the defense failed" into two signals, or the suite degenerates into a long red that everyone ignores. Only when the three — "what should be blocked is always red, what the environment cannot provide is always gray, what is all-normal is always green" — have clear boundaries does this red-team script truly bear the duty of "keeping composition failure out before merge." It is the third line of defense beyond the 19.1 static validator and the 19.2 structural `close_range`, and the only one that actually runs on a real host kernel.

## 19.5 Incident Post-Mortem: CVE-2024-21626 and "Composition Failure"

**Timeline.** On 31 January 2024, a security research team (the initial attack was reported by Snyk's Rory McNamara) published a set of runc vulnerabilities under the name "Leaky Vessels," of which **CVE-2024-21626** is a file-descriptor leak, corresponding to CWE-403 "Exposure of File Descriptor to Unintended Control Sphere." It affects `runc` from v1.0.0-rc93 through 1.1.11, fixed in 1.1.12.

**Root-cause mechanism.** During the container's **initialization phase**, runc opens several internal fds, one of which is a handle to the host's `/sys/fs/cgroup` (this leak was introduced in v1.0.0-rc93) without `O_CLOEXEC`. When runc `execve`s the container init, these fds are inherited into container PID 1 across the exec, so inside the container `/proc/self/fd/7` (the exact number depends on open order) is a "magic chain" pointing into the **host mount namespace**. A malicious image sets `process.cwd` to `/proc/self/fd/7/`, so container PID 1's working directory lands inside the host filesystem — because `pivot_root(2)` swaps the root mount a process sees, while an fd that directly references a host inode is unaffected by root switching, and runc before 1.1.12 also missed a "is the working directory still inside the container" check after `chdir(2)`. Combined with writing `process.args` to a path like `/proc/self/fd/7/../../../bin/bash`, this can use `/proc/$pid/exe` to overwrite an executable on the host, achieving a full container escape.

**Why "defense in depth" did not save it.** The attacked container had the default seccomp profile on, most capabilities dropped, and its mount view isolated by namespaces — every one of these worked as intended. The escape chain uses `openat`, `fchdir`, and `getdents64`, all legal syscalls, so not a single `Errno`/`Kill` rule touches it; capabilities are irrelevant too, because the fd itself is **an already-legitimately-acquired capability handle**. The four layers of defense share the same view of one kernel object — the process fd table. The attack does not need to "break" any layer; it only needs a capability handle to be **delivered out of bounds** from the runtime's hands into the sandbox. This is the **composition failure** the book defines over and over: security lives in the composition, and so does the failure.

**The fix.** runc 1.1.12 applied four patches at once: after `chdir`, verify the working directory is still inside the container by checking that `getcwd` returns `ENOENT`; **close all runc internal fds as the last step before `execve`**; mark `/sys/fs/cgroup` etc. as `O_CLOEXEC`; and uniformly mark every non-stdio fd `O_CLOEXEC` before exec. The advisory specifically named other runtimes (crun, youki, LXC) that should self-audit, and gave an explicit recommendation — call `close_range(3, UINT_MAX, CLOSE_RANGE_CLOEXEC)` before executing the process equivalent to `runc init`. That recommendation matches `minisb`'s Module 1 step (5) almost word for word.

**Implications for `minisb` (also the chapter's whole motivation).** CVE-2024-21626 lands squarely on the book's second throughline, "capability security": **a file descriptor is a capability handle.** runc's lesson is not "seccomp was not strict enough," but "surplus capabilities were handed across the sandbox boundary." `minisb` turns this into structural nonexistence with two decisions: first, the engine **never opens any non-delivered fd** before `execve` (it never even holds that `/sys/fs/cgroup` handle); second, Module 1 step (5) unconditionally `close_range(3, …, 0)`, and the child's `chdir` target is always the hard-coded literal `"/"`, never taken from an image-declared `process.cwd` as in runc — the attacker has no entry point to point cwd at `/proc/self/fd/N` at all. runc needs to add a `getcwd` check after `chdir` precisely because its cwd comes from an untrusted image; `minisb` never hands over that control at the source, so that check becomes redundant here. Thus, regardless of whether the host runtime carries such a bug, `minisb`'s sandbox cannot obtain a cross-boundary fd — this is not "add another layer" but "give the vulnerability nowhere to land," the most solid materialization yet of "depend on no single layer."

One more echo with the first throughline (the isolation spectrum) is worth making explicit: CVE-2024-21626 is so damaging precisely because `runc` sits at the shared-kernel end of the spectrum — every tenant shares the host kernel and the host's view of kernel objects, and the fd table is shared. `minisb` reproduces the same risk surface on its process-level backend, so the applicability boundary it sets for the process-level backend is "trusted or semi-trusted workloads"; once a workload is untrusted and multi-tenant, the 19.3 matching check pushes it to Firecracker, using an independent Guest kernel to isolate away the very fact of "the host fd table" — that is the real motive for sliding from this end of the spectrum to that end, not "Firecracker sounds more secure." In other words, this chapter gives two answers to the same CVE: at the process level, `close_range` gives it nowhere to land; at the architecture level, a stronger isolation backend keeps it off the same table entirely. Defense in depth and isolation selection are never an either/or, but a repeated calibration between blast radius and cold start.

## Architectural Trade-offs and Selection Guidance

`minisb`'s four modules and three backends answer not "which is most secure," but "given a workload, which combination is the best deal." The table below sets three decision lines side by side: backend choice, Landlock/seccomp aggressiveness, and proxy TLS mode:

| Decision axis | Conservative | Balanced | Aggressive | When to use / not |
| --- | --- | --- | --- | --- |
| **Backend** | Firecracker (independent Guest kernel) | process (full-primitive composition) | Wasmtime (capability-based) | untrusted arbitrary ELF + multi-tenant → Firecracker; local/trusted tools → process; pure Wasm plugins/functions → Wasmtime. Do not use Wasmtime to run native binaries (it cannot) |
| **seccomp default action** | `KillProcess` | `Errno(EPERM)` | `Trace` (unotify) | if the goal is "crash and rebuild" → Kill; for "graceful error, resumable" → Errno; to proxy some syscall in user space → Trace (see Chapter 4). Do not use Kill on a long-running service to block a legal, unlisted call |
| **Landlock ABI** | highest the kernel allows (v4=6.7, network rules from v4 on) | after probing, degrade via `CompatLevel::BestEffort` | file system only (no network) | in production use `BestEffort` to backstop older kernels; to want a port allowlist, pin `ABI::V4` (network rules need at least v4, v3 has no network bits). The `Refer` bit is a trade-off over whether cross-authorized-directory rename/hardlink is allowed (without it, rename stays within the same directory only) |
| **Credential proxy** | mTLS to an independent custodian (real value never enters the proxy) | proxy TLS termination + injection | CONNECT allowlist only (no injection) | multi-tenant secrets → custodian mode; internal single-tenant → terminate-and-inject; no credentials needed → pure allowlist. Do not expect to rewrite cleartext headers inside a pure CONNECT tunnel |

Several "don'ts" matter more than the "dos": **do not have the process-level backend directly carry multi-tenant untrusted code** (a single kernel 0-day pierces them all — exactly the lesson of Chapters 6/20; go to Firecracker or at least layer eBPF observation on top); **do not hand network isolation solely to seccomp** (it cannot see the `connect` address, so port/domain filtering must land in Landlock+proxy); **do not let the audit record real credentials** (the audit system itself must be assumed readable). Any one of these three vetoes, when violated, discounts all the hardening before it.

## Chapter Summary

- **The policy is the single source of truth**: one YAML turns the book's primitives into a diffable, validatable, replayable capability list, and the validator vetoes the "every layer is right, only the composition is wrong" combinations before execution.
- **The four modules are the four capability lines made concrete**: the process isolator (clone3+pivot_root+cgroup, Chapter 3), orthogonal Landlock+seccomp tightening (Chapter 4), the placeholder credential proxy (Chapter 15), and cgroup events/PSI reclaim + audit (Chapter 18).
- **Order and "do not deliver" are security**: `close_range` clears the fd table before exec, making CVE-2024-21626-class fd capability leaks structurally nonexistent in `minisb` — the hardest cashing-out yet of the book's second throughline, "an fd is a capability handle."
- **`SandboxDriver` turns the isolation spectrum into an interface**: process/firecracker/wasmtime share one entry, the policy→capability matching holds "better to fail than silently downgrade," and hybrid scheduling lands each workload in its sweet spot (echoing Chapters 1 and 17).
- **Confidence comes from red-team CI**: six cases cover shadow/chroot/IMDS/fork bomb/disk-fill/secret-theft — a three-layer anti-composition-failure net of dynamic evidence + static veto + structural elimination.
- **Composition failure is why this chapter exists**: CVE-2024-21626 shows that four layers of defense in depth can still be pierced by one out-of-bounds capability handle; `minisb`'s motive is not to pile on layers but to deny a vulnerability the chance to cross a boundary.

**Next-chapter preview**: This chapter "assembles" a sandbox and accepts it with red-team tests; Chapter 20 stands on the attacker's side, dissecting container escape chains, runc/kernel vulnerabilities, VMM/gVisor flaws, microarchitectural side channels, and real sandbox breaches in the AI era one by one — so you can see, behind each "don't" in `minisb`, which real incident is standing there.

## Further Reading

- **runc "Leaky Vessels" security advisory (GHSA-xr7r-f8xq-vfvv, 2024)**: read the root cause of CVE-2024-21626's `/sys/fs/cgroup` fd leak, the `getcwd`/`O_CLOEXEC`/`close_range` fix groups, and the `close_range(3, UINT_MAX, CLOSE_RANGE_CLOEXEC)` recommendation to crun/youki/LXC — the very source of `minisb` Module 1's step (5).
- **Landlock LSM kernel documentation (`Documentation/userspace-api/landlock.rst`)**: read the capability-bit increments across ABI v1/v2/v3 and the `REFER`/`PATH_BENEATH` semantics, to understand how `REFER` closes off cross-directory rename/hardlink.
- **The `seccomp(2)` man page and the seccomp-bpf papers (`Seccomp-unotify`, the 2019 LWN series)**: read the `PR_SET_NO_NEW_PRIVS` precondition for installing a filter, the default-action semantics, and the unotify user-space proxy, to understand Module 2's "Errno vs Kill vs Trace" choice.
- **rust-vmm `seccompiler` and the Firecracker design docs (firecracker GitHub, `docs/design.md`, `docs/snapshotting/`)**: read `SeccompFilter`'s compilation pipeline and jailer's chroot/cgroup/caps division of labor and snapshot-file layout, which map directly onto the Section 19.3 Firecracker call table.
- **Wasmtime docs `Consume fuel` / `Epoch interruption` and WASI p1 preopened directories**: read how `add_fuel`, `epoch_deadline_trap`, and `WasiCtxBuilder::add_preopened_dir` express resource ceilings as language-level capabilities, corresponding to the Section 19.3 Wasm backend.
- **The `clone3(2)`, `close_range(2)`, and `pidfd_send_signal(2)` man pages**: read the struct fields for entering all namespaces in one call, race-free fd closing, and unambiguous process killing via fd — the three are exactly the foundation of Modules 1 and 4 (for the mechanism details, revisit Chapter 3).

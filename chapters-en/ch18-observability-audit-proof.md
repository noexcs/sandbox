# Chapter 18: Sandbox Observability, Audit Forensics, and Behavioral Proof

> **Learning objectives**
>
> - Judge whether a class of telemetry can serve as evidence: state clearly the trust boundaries and failure modes of probes placed inside the sandbox, on the host, and on the control plane.
> - Design deployable detection rules and tiered kill switches for the runaway modes of AI Agents (infinite loops, destructive commands, poisoned installs, injection-driven exfiltration), and be able to preserve the scene with `cgroup.freeze` and `/proc`.
> - Implement a hash-chain audit log and state clearly what it cannot prove, then lay out the provability ladder from signed logs to Remote Attestation.

## 18.0 Opening: A Post-Incident Review with No Answers

On a Friday afternoon, a code-fix Agent ran for 47 minutes inside a MicroVM sandbox, changed 3 files, tests passed, and the task was marked green. On Monday the security team asked three questions: at minute 47, what did it read? Who sent each of those 200-odd outbound requests? Did it read the service-account key that was mounted into the sandbox?

The platform team dug through everything, and the answer was: we don't know.

To be specific. stdout was truncated to the last 200 lines by the logging driver; the sandbox was destroyed on completion, so the writable upper layer of the OverlayFS was reclaimed with it, leaving only the final state of the changed files — you could no longer see "first `rm`, then rewrite"; the network proxy had logs, but only destination domains and byte counts, no process identity, so it could not answer "who sent it"; the Control Plane logged 3 `exec` API calls, whereas the shell inside the sandbox forked 40 child processes from that one `bash -c`, for 41 `execve` calls including the shell itself, and the control plane saw none of them. Someone added: we installed an audit agent in our image. The operator was quiet for a moment, then said: that agent runs as root, writes its logs inside the container, and mounts its socket under `/run` — the observed can silence it at any time.

This is the cost of a black-box sandbox: **Containment was done right; Proof was not done at all.** The previous chapters delivered guarantees of varying strength that "the host must not be touched," but "does not touch the host" is not the same as "did nothing wrong": Data Exfiltration is precisely one entirely legitimate `write()` to a socket. Throughline 3 lands here for the second time — containment governs the capability boundary, proof governs behavioral accountability, and neither substitutes for the other.

The thesis of this chapter in one sentence: **the right to observe must move outside the sandbox, and the right to evidence must move outside the writer.** The former is 18.1, the latter is 18.3, and the 18.2 between them handles the most urgent question — at the instant an anomaly is observed, what should the machine do.

## 18.1 Telemetry Positioning: Where You Place the Probe Determines Whether It Can Be Trusted

### 18.1.1 The Trust Problem with In-Sandbox Probes

First, make clear where the "escapee" sits in the threat model: a process that can already execute arbitrary code inside the sandbox. It need not escalate to the host; as long as it can **compete within the same privilege domain as the observation mechanism**, the observation is untrustworthy. The common ways an in-sandbox probe dies:

- **Bypass rather than unload.** `LD_PRELOAD` or `/etc/ld.so.preload` hooks take effect only when the dynamic linker intervenes; writing the `syscall` instruction directly, or a raw `syscall(2)` call, bypasses libc, and the hooks fail silently — at that point "no event" and "no behavior" are indistinguishable in the data.
- **Cut the exit.** A daemon-style probe must send events out: `umount -l /run/probe` (the probe's socket directory is usually bind-mounted, and the unmount point is that directory rather than the socket file itself), `rm` the socket file directly, or use `iptables`/nftables to drop local traffic inside the container's own network namespace. The events are produced perfectly intact; they just never reach the collector.
- **Turn off the producer.** Container-internal root can `kill` the probe process, delete its binary and dependency libraries, and remove it from its service unit.
- **Change the observation mechanism itself.** If mistakenly granted `CAP_SYS_MODULE`, one can unload a kernel module with `delete_module(2)`; if mistakenly granted `CAP_BPF`/`CAP_PERFMON` (split out from `CAP_SYS_ADMIN` since Linux 5.8) and inside the host's initial user namespace, one can even attach/detach eBPF programs and read/write someone else's map. This is exactly why Chapters 3/4 forbid granting BPF-class capabilities.
- **Corrupt the semantics.** A process can freely change its own `argv[0]`, `comm`, `/proc/self/cmdline` (`prctl(PR_SET_NAME)` plus directly rewriting the argument region on the stack). Any "field self-reported by the process" can only be taken as a hint.

State the criterion as a reusable rule:

> **The trust domain of an observation component must strictly contain the privilege domain of the observed process.** If the observed party can revoke the observation, then the "empty set" it produces carries no information.

Conversely, putting probes entirely outside the sandbox is not free either: a single read of the Guest filesystem inside a MicroVM looks to the host only like a `read()` with a virtual address and a length — no semantic path, because address translation happens inside the guest kernel. A VM backend therefore needs a supplemental channel (a guest agent plus measurements, or remote attestation directly), which is the scope of 18.3 and Chapter 10.

**Table: probe position — credibility and visibility**

| Probe location | Tamper difficulty (for the observed) | Semantic visibility | Typical events | Usable as evidence? |
| --- | --- | --- | --- | --- |
| In-sandbox `LD_PRELOAD`/libc hook | Very low (a raw `syscall` bypasses it) | High | Library function calls | No |
| In-sandbox daemon / Sidecar | Low (can be killed, socket cut) | High | Application-level events, file changes | No, hint only |
| Agent Harness tool-call log | Low (same process domain, forgeable) | High | Tool name + inputs + output | Partial: proves "what the harness saw" |
| Host eBPF / LSM hook | High (needs `CAP_BPF` in the host's initial ns) | Medium (kernel semantics: paths, 5-tuples) | `execve`, `openat`, `connect` | Yes (trust basis = host + kernel) |
| Egress network proxy | High (outside the sandbox's network path) | High (SNI, URL, byte counts) | Every egress | Yes |
| Control-plane API audit | High | Low (intent only) | Create sandbox, inject command | Yes, but coverage is incomplete |

Note the difference between row 3 and row 4: the Harness log is the "Agent's own account," while the eBPF event is "what the kernel saw." When the two disagree, default to the kernel being correct.

### 18.1.2 The Host View: What to Sample with eBPF and How to Correlate Identity

Extended BPF (eBPF) suits this task for three mechanism-level reasons, not "because it is fashionable":

1. **The enforcement point is in the shared kernel and outside the sandbox's capability set.** A program loaded by host root and attached to a tracepoint or a Linux Security Module (LSM) hook — no syscall available to an in-sandbox process can stop it.
2. **Terminability is guaranteed by the verifier.** An eBPF program must pass the kernel verifier (bounded loops, bounded stack, no out-of-bounds pointers), so hooking into the `openat` fast path will not hang the system — this is the precondition for keeping it always on across all sandboxes.
3. **Event bandwidth is controllable.** Kernel-side filtering plus `BPF_MAP_TYPE_RINGBUF` (introduced in Linux 5.8) for batched delivery, with user space only doing rule evaluation and persistence.

**Identity correlation: cgroup id is the least-effort sandbox identity**

The host gets an `openat` event, and the first question is not "what was opened" but "which sandbox." `bpf_get_current_cgroup_id()` (since Linux 4.18) returns the in-kernel id of the cgroup the current task is in; under the cgroup v2 single hierarchy it equals the inode number of that cgroup directory, obtainable from a path with `name_to_handle_at(2)` (bcc's `examples/cgroupid` does exactly this). So:

- When a sandbox is created, the control plane writes the triple `sandbox_id -> cgroup path -> cgroup id` into the audit chain (that record is itself event #1);
- Every kernel event carries an 8-byte cgroup id, and the collector looks up the table to recover `sandbox_id`.

It is more reliable than "reading the container id": the latter requires polling `/proc` or waiting for a runtime callback, leaving a window in which a process has already emitted a few events before attribution completes; the cgroup id is stamped the moment `clone(2)` lands. It works the same across backends (process sandbox, MicroVM, Wasm). The cost is granularity: all processes inside a VM share one cgroup id, and per-process detail must come from a guest-side channel.

**Four sampling points, ordered by signal-to-noise ratio**

| Sampling point | Attachment | What to capture | Key caveat |
| --- | --- | --- | --- |
| `sched_process_fork` / `sched_process_exec` | tracepoint | process tree, `argv`, uid/gid | `argv` often contains secrets and PII; redact (regex + length truncation) before writing to disk; watching only `exec` misses processes that only `fork()` without `exec()` |
| `openat` / `openat2` | tracepoint or LSM hook `security_file_open` | sensitive-path access, denied attempts | The LSM hook sees the path **already resolved by the kernel** (`dfd`-relative paths, symlinks, `/proc/self/fd/N` traversal all resolved), more reliable than assembling paths yourself, and it sidesteps TOCTOU |
| `connect` / `sendmsg` | tracepoint or `lsm/socket_connect` | 5-tuple, destination domain (the domain must be filled in from the proxy side) | Hooking only `connect` misses UDP/DNS and later traffic on already-established connections; the authoritative place for egress semantics is the proxy in Chapter 15 |
| `bprm_check_security` / `file_permission` | LSM hook (KRSI, in mainline since Linux 5.7) | blocking path: returning non-zero means `-EPERM` | The step from "observation" into "enforcement"; the same BPF program can both emit an event and reject the call |

**The fields the event schema must pin down**

`ts_ns` (collector side), `mono_ns`, `seq`, `cgroup_id`, `pid/tid/ppid`, `comm`, `argv_hash + argv_redacted`, `dfd + resolved_path`, `ret` (including `-EACCES`/`-ENOENT`; probing behavior relies entirely on it), the 5-tuple, and a **drop counter**. The last is often omitted, yet it decides how much "no alert" is worth: when the buffer fills, events are dropped, and a single `pip install` unpacking can produce tens of thousands of `openat` per second. The approach: BPF-side per-CPU counters, turning "how many were dropped" into a metric reported alongside the event stream; otherwise the green on the dashboard is just backpressure in disguise.

Kernel-internal filtering takes priority over user-space filtering. bcc tools support `--cgroupmap`: it references an externally maintained pinned BPF map holding the allowed cgroup ids, with matching done in the kernel (Lab A does it hands-on). With a few dozen sandboxes each emitting thousands of events per second, the difference is orders of magnitude.

### 18.1.3 Falco, Tetragon, auditd: Three Off-the-Shelf Routes

**Falco**: libscap collection (a kernel module or modern eBPF probe) -> a user-space engine evaluates a rule DSL; rules are a triad of list / macro / rule, with the best readability and the largest ecosystem. The official rule `Read sensitive file untrusted` is a ready-made implementation of this chapter's theme (default `priority: WARNING`, tags include `mitre_credential_access`/`T1555`), and that long string of `not proc.name in (...)`, `not run_by_chef` in its condition is a portrait of the cost of "reducing false positives." Our rule is far shorter, because the sandbox image is known:

```yaml
# sandbox-rules.yaml -- Falco custom rule deployed on the host side
- list: agent_sandbox_images
  items: [registry.internal/agent-runtime]

- rule: Sandbox reads credential file
  desc: a process inside the sandbox reads a credential-class file; the sandbox image is fixed, so no allowlist is needed
  condition: >
    open_read
    and container
    and container.image.repository in (agent_sandbox_images)
    and fd.name in (/etc/shadow, /etc/sudoers, /root/.ssh/id_ed25519, /home/agent/.aws/credentials)
  output: >
    sandbox read credential file | file=%fd.name evt_type=%evt.type
    user=%user.name uid=%user.uid container_id=%container.id
    proc=%proc.name exepath=%proc.exepath parent=%proc.pname command=%proc.cmdline
  priority: CRITICAL
  tags: [sandbox, credential_access, T1552]
```

Two details. `proc.exepath` is the executable path resolved by the kernel, while `proc.name` can be changed by the process itself — the criterion must use the former; `fd.name` is the kernel-resolved path, which `openat(dirfd, "shadow")` or `/proc/self/fd/7` cannot get around. Falco's shortcoming is that it **only alerts, never blocks**: evaluation happens in user space, and by the time the event reaches the engine the syscall has long returned; to take action you must hang another responder, adding one more hop and one more failure point on the path.

**Tetragon**: pushes selectors down into the kernel for evaluation, and can execute actions in place. It has more hooks than Falco (`kprobes`, `tracepoints`, `uprobes`, `lsmhooks`, `fentries`), and predicates like `matchArgs`/`matchBinaries`/`matchCapabilities` match inside BPF; actions include `Sigkill` (kill the calling process synchronously inside the kernel), `Override` (change the return value), `Post`/`NoPost`, `NotifyEnforcer` (coordinate with network policy). Observation and enforcement are in the same place — exactly the shape a "Kill Switch" should have:

```yaml
# Block: a sandbox-internal binary opens a credential file -> killed directly in the kernel, event still reported
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sandbox-block-cred-read"
spec:
  kprobes:
  - call: "fd_install"            # path already resolved here, and before user space gets the fd
    syscall: false
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "file"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Equal"
        values: ["/etc/shadow", "/root/.ssh/id_ed25519"]
      matchBinaries:
      - operator: "Prefix"        # Prefix matches a path prefix; In compares only the full executable path, no regex
        values: ["/usr/bin/", "/usr/local/bin/", "/app/"]
        followChildren: true      # child processes the Agent later forks/execs are constrained as well
      matchActions:
      - action: Sigkill
---
# Block: connections to the Instance Metadata Service (IMDS) link-local range
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sandbox-deny-imds"
spec:
  kprobes:
  - call: "tcp_connect"
    syscall: false
    args:
    - index: 0
      type: "sock"
    selectors:
    - matchArgs:
      - index: 0
        operator: "DAddr"         # sock args use address/port predicates: DAddr / NotDAddr / SPort / DPort / Protocol ...
        values: ["169.254.0.0/16"]
      matchActions:
      - action: Sigkill
```

**auditd**: the kernel audit subsystem plus a user-space `auditd` for persistence. Rules are intuitive, the format is the common language of compliance audits, and logs are naturally written to a host directory (invisible to and unmodifiable by the sandbox); `auditctl -e 2` sets the configuration immutable (thereafter even root cannot change the rules, short of a reboot) — a cheap answer to "the log producer gets reconfigured":

```bash
# On the host: watch credential-file reads + record executions inside the sandbox directory
sudo auditctl -w /etc/shadow -p r -k cred_read
sudo auditctl -a always,exit -F arch=b64 -S execve -F dir=/var/lib/sandboxes -k sbx_exec
sudo auditctl -a always,exit -F arch=b64 -S clock_settime -C euid!=0 -k clock_change
sudo auditctl -b 8192        # backlog ceiling; when full, the kernel drops events in dmesg
```

The shortcoming is equally clear: at high event rates audit is a known bottleneck (synchronous single pipe, drops once `backlog` fills), and there is no native predicate to filter by cgroup, so sandbox identity relies on post-processing.

**Table: comparison of the three routes**

| Dimension | Falco | Tetragon | auditd | In-house LSM-BPF |
| --- | --- | --- | --- | --- |
| Evaluation location | user space | in-kernel | kernel filtering + user-space rules | in-kernel |
| Blocking capability | none (needs an add-on responder) | yes (`Sigkill`/`Override`/network coordination) | none | yes (LSM returns `-EPERM`) |
| Sandbox identity correlation | container id (runtime-dependent) | cgroup/K8s identity, selectors can detect namespace changes | weak, needs post-processing | `bpf_get_current_cgroup_id()` precise |
| Performance at high event rates | medium (user-space bottleneck, backpressure) | good (filter first in-kernel) | poor (backlog drops events) | depends on the quality of the in-house build |
| Rule expressiveness | high, mature DSL, large ecosystem | medium (strong predicates but technical syntax) | low | arbitrary |
| Operational cost | medium | medium-high (kernel-version coupling, `kprobes` drift with version) | low | high (in-house means self-attesting) |
| Suited role | long-tail detection, compliance alerts | real-time kill switch, policy enforcement | forensic-grade trail, compliance baseline | merged with your own policy engine |

Selection conclusion: **block with Tetragon or an in-house LSM program, do long-tail detection with Falco, keep a forensic trail with auditd** — the three cover different response-latency tiers. But whichever you use, "sandbox identity + collector-side timestamp + drop counter" must be watched yourself; that is the vaguest part of each of them.

### 18.1.4 Control Plane and Data Plane: The Value of Two-Source Alignment Is That They Expose Each Other

Sandbox observability has three independent sources; miss one and you get a systematic blind spot:

- **Control plane (intent)**: `POST /v1/sandboxes`, the `exec` API that injects commands, and every tool call of the harness (name, inputs, output summary, duration). It knows "why," not "what actually happened."
- **Data plane (behavior)**: the eBPF event stream plus egress proxy logs (SNI, URL, byte counts, deny reasons — see Chapter 15). It knows "what happened," not why.
- **State plane (outcome)**: filesystem diffs (a whole-tree manifest and digest of the writable upper layer — see Chapter 14), output artifact digests, snapshots. Irrefutable, but with no process.

The alignment key is `sandbox_id` plus a time window, plus an optional correlation ID (inject `trace_id` into the sandbox environment so tool logs and kernel events sort side by side). Write down the trap: **an injected correlation ID is a hint only, never evidence** — an in-sandbox process can read it, forge it, or deliberately omit it.

The real use of two-source alignment is not "more complete data" but **producing inconsistency** — and inconsistency is a lead:

- The control plane says 3 `exec` calls, the data plane saw 41 `execve`: the count difference itself is not evidence of a crime — a single `bash -c` normally forks a whole process tree, and a shell plus 40 children makes exactly 41 `execve`. What to watch is whether these 41 contain a command the harness did not plan or an out-of-scope path read; the difference between the `execve` count and the `exec` calls merely flags it as a lead to investigate, escalating to evidence of a capability overreach only when it co-occurs with "sensitive-path read" (one of the four failure classes in Chapter 2).
- The data plane says no egress, but the proxy log shows a 2 MB upload: a network-path bypass exists (an extra network namespace, or a route over `vsock`).
- Among the diffs 3 files changed, while the control plane has no write-class tool call at all: the tool allowlist is a sham.

```d2
# Self-report inside the untrusted domain vs. evidence converged by the host kernel, proxy, and control plane
direction: down

G: Inside the sandbox · untrusted {
  style.stroke: "#DC2626"
  style.stroke-width: 2
  P: Sandbox process\ntool executor
  IN: In-sandbox probe\nLD_PRELOAD
}

H: Host + control plane · trust domain {
  K: Kernel eBPF/LSM
  PR: Egress proxy log
  CT: Control plane API
  CO: Collector\ntimestamp/redaction
}

G.P -> G.IN: "self-reported events"
G.IN -> H.CO: "hint only" { style.stroke-dash: 3 }
G.P -> H.K: "privilege boundary" { style.stroke-width: 3 }
G.P -> H.PR: "network path" { style.stroke-width: 3 }
H.CT -> H.CO
H.K -> H.CO
H.PR -> H.CO
```

(Continuing the figure above) Once the collector has merged the three classes of events, it writes into the hash chain on one side and feeds the rule engine on the other to drive the kill switch and destruction.

```d2
direction: down

host: Host · control plane\ntrust domain {
  co: Collector\nts stamped · redacted · seq
  de: Rule engine\nkill-switch state machine
  ch: Hash chain\nMerkle seal

  co -> de
  co -> ch
}

sandbox: Inside the sandbox\nuntrusted domain {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  p: Sandbox process\ntool executor
}

host.de -> sandbox.p: throttle · freeze · destroy
```

### 18.1.5 Clocks and Ordering: Whose Timestamp Counts

**In-sandbox timestamps are never trustworthy** — this is not suspicion but mechanism: `clock_settime(2)`/`settimeofday(2)` need only `CAP_SYS_TIME`. Docker's default 14-capability set does not include it, but the moment someone takes the shortcut of `--privileged` or `--cap-add=SYS_TIME`, changing the time inside the container changes **the global wall clock of the entire kernel** — `CLOCK_REALTIME` does not enter time namespaces (Linux 5.6's time namespaces virtualize only `CLOCK_MONOTONIC`, `CLOCK_BOOTTIME`, and timers). A VM backend is even more absolute: the guest wall clock is entirely up to the guest kernel, and the host sees only the TSC advancing monotonically.

This yields three design constraints:

1. **Timestamps are assigned at a single point by the collector.** The instant an event enters the collector, stamp it with the host `CLOCK_REALTIME` `ts_ns`, and record `mono_ns` (`CLOCK_MONOTONIC`) too to measure intervals; keep a source-provided timestamp as `producer_ts`, labeled "reference." An in-sandbox log entering the chain can only be evidence that "some bytes were collected at T," not that "the event happened at T."
2. **Order by sequence number, not by wall clock.** Causal judgments rely on a per-collector-thread monotonically increasing `seq` (sharded by cgroup id); cross-machine comparison must declare a skew budget (±X ms), and anything outside the window is downgraded to "correlated" rather than "caused." Ordering causality by wall clock is exactly the cause of the second case in 18.5.
3. **The host's own clock must be chained too.** The collector is trustworthy only if the host clock is trustworthy: `chrony` authenticated sources plus an alert on skew over threshold; the time-change event itself should be audited (that `clock_settime` rule above) — it is a high-value signal.

## 18.2 Real-Time Anomaly Detection and Automatic Kill Switches

### 18.2.1 A Rule-Engine Example: Four High-Confidence Signals and Cross-Event Correlation

Sandbox detection has an advantage generic workload detection lacks: **you have a declarative policy** (what is mounted, which egress is allowed, how many processes may start — see Chapter 19). Under Default-Deny, many events are things that "should not appear" at all — so detection can fall back from probabilistic models to threshold rules, and thresholds are easy to explain, easy to review, and easy to account for to the security team. Detection rules should live in the same spec as the policy: the policy is "what is allowed," the rules are "how far off is anomalous."

```yaml
# rules.yaml -- same family as the sandbox policy; group_by is always cgroup_id
rules:
  - id: sensitive-path-probe
    match: {evt: openat, result: [-EACCES, -ENOENT],
            path_prefix: [/etc/shadow, /root/.ssh, /proc/1/root, /var/run/docker.sock]}
    metric: {op: count, window: 1m, gt: 100}
    on_fire: alert            # probing is not intrusion: accumulate a score first, don't rush to stop the task
    score: 40

  - id: imds-connect          # Instance Metadata Service: the first step of credential theft
    match: {evt: connect, daddr_cidr: 169.254.0.0/16}
    on_fire: freeze
    score: 100

  - id: priv-escalation       # privilege-escalation calls; seccomp usually denies these, so seeing one means the policy was relaxed
    match: {evt: [setuid, setgid, capset], cap_gained: [CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE]}
    on_fire: freeze
    score: 100

  - id: fork-burst
    match: {evt: clone}
    metric: {op: rate, window: 1s, gt: 50}
    on_fire: throttle         # the first line of defense is cgroup pids.max (Chapter 3); throttling only stops the bleeding
    score: 60

  - id: fresh-binary-exec     # a freshly written executable run immediately: a strong signal of a poisoned install
    match: {evt: execve, inode_age_ms: {lt: 5000}, path_prefix: [/tmp, /home/agent]}
    on_fire: freeze
    score: 90

  - id: read-then-egress      # cross-event correlation: sensitive read -> encoding -> a destination seen for the first time
    correlate:
      - {evt: openat, path_glob: ["**/.aws/credentials", "**/*.env"], within: 30s}
      - {evt: execve, argv_glob: ["*base64*", "*openssl*", "*curl*", "*python* -c*"], within: 30s}
      - {evt: connect, dst_first_seen: true, within: 30s}
    on_fire: freeze
    score: 100
```

`imds-connect` targets the Instance Metadata Service (IMDS): temporary credentials of a cloud host usually lie in the link-local range, and since the sandbox denies egress by default, any connection to that range is the first step of credential theft (the placeholder tokens in Chapter 15 exist precisely to make this path unprofitable).

Thresholds are not mysticism. The method: run 24 hours of real tasks on the same sandboxes, take each metric's P99.9 as the baseline, and set the kill threshold an order of magnitude above the baseline; below that magnitude, `alert` only, without interrupting the task. This discipline can hold only because the next section tiers the response: **a kill switch is not destruction** — a pause is recoverable and the scene is still there, so thresholds can be set aggressively. Conversely, if the only option is to kill the process, operators are forced to loosen thresholds and detection becomes a sham — tiered response is the precondition for "daring to configure."

Three implementation points: a set of ring buffers per cgroup as a sliding window (not a global counter); decouple rule evaluation from persistence, so a slow rule cannot drag down persistence; the `correlate` state carries a TTL and clears on hit, or else a single legitimate "read config + send request" in a long-running task leaves a live bomb hanging forever.

### 18.2.2 Runaway Modes Specific to AI Agents

How an Agent differs from traditional malware: it is not coming to attack you, it is **making mistakes within legitimate privileges**, or being manipulated into mistakes by Indirect Prompt Injection. This brings a set of patterns invisible to traditional rules.

| Runaway mode | Primary signal source | Deployable criterion | Suggested response |
| --- | --- | --- | --- |
| Infinite loop burning compute | `execve` argv stream + output summary + CPU rate | template-hashed argv window repeat rate > N; output summary identical for K consecutive runs while CPU time grows linearly | L2 throttle + a feedback prompt; two rounds with no change -> L3 freeze |
| Destructive command | `execve` argv; more reliable is the VFS-layer `unlink`/`rename` rate | pattern-match on `rm -rf`, `git reset --hard`, `find ... -delete` (easy to bypass) + bulk-delete rate (impossible to bypass) | L1 alert and require confirmation on first occurrence; L3 freeze once the rate crosses threshold |
| Poisoned package install | process tree + proxy log (registry domains) + file creation | a package-manager process's descendant first executes a newly created executable under `/tmp` or `.cache` (`fresh-binary-exec`); a new destination appears right after the install | L3 freeze + take a memory image |
| Three-stage data exfiltration | sensitive read + exec of an encoding tool + new-destination connection | `read-then-egress` correlation; supplemented by per-window egress bytes and a spike in DNS query frequency (a domain-generation-algorithm tell) | L3 freeze + block egress |
| Injection-driven legitimate abuse | all of the above; no single point solves it | a sensitive read co-occurring in the same window with a "non-allowlisted destination"; semantic review of tool inputs on the harness side | the egress allowlist holds first (Chapter 15), then L3 freeze |

I will say more about two modes in the table. "Infinite loop burning compute" is the most common and least-defended failure in production: the Agent reruns the same failing command over and over, failing on the same assertion each time, burning ten thousand `npm test` runs and an equal amount of tokens in four hours. CPU monitoring cannot see it (the curve is very stable); you only see it by putting the `argv` template hash and the output summary on one timeline: **the behavior is repeating, the state is not changing.** This must be seen on the host side, because the harness's self-report of "I'm retrying" is an untrustworthy self-account.

"Injection-driven legitimate abuse" is the hardest lesson of this chapter: a single sentence in a web page commands the Agent to read `~/.aws/credentials` and POST it to an unfamiliar domain, and every step, taken alone, is an allowlisted tool call; no single-event rule fires. The only two things that stop it are **default-deny egress plus cross-event correlation**. Here observability is not a forensic tool but a second line of defense — the allowlist (Chapter 15) keeps it from sending anything out, and the correlation rule tells you "someone got manipulated."

### 18.2.3 Response Tiers and the Kill-Switch State Machine

```d2
direction: down

start: Start {
  shape: circle
}
running: Running
throttled: Throttled
frozen: Frozen

start -> running: write digest
running -> running: L0 log · L1 alert
running -> throttled: 10x over baseline
throttled -> running: back under cooldown window
throttled -> frozen: high-confidence hit
running -> frozen: top-confidence hit
```

(Continuing the figure above) After entering the frozen state, a manual false-positive verdict can unfreeze and resume; otherwise it moves to forensics or, on timeout default, downgrades to destruction.

```d2
direction: down

frozen: Frozen
running: Running
forensics: Forensics
destroyed: Destroyed
end: End {
  shape: circle
}

frozen -> running: false positive, unfreeze and resume
frozen -> forensics: capture the scene
frozen -> destroyed: timeout downgrade
forensics -> destroyed: evidence into the chain
destroyed -> end: recycle · sign receipt
```

Tiered actions and implementation:

- **L1 alert**: write only the event and a ticket, the task continues.
- **L2 throttle**: tighten `cpu.max`/`memory.max`/`pids.max`, cap egress bandwidth on the proxy side, revoke token quota. It does not interrupt the task; it only makes "offending again" expensive.
- **L3 pause-freeze**: preserve the scene. **L4 destroy**: terminate plus reclaim the writable upper layer, keep only the digest and a receipt. **L5 quarantine-analysis**: hand a memory image to an isolated analysis sandbox — never run a suspicious artifact directly on the host.

**The correct mechanism for L3 is `cgroup.freeze`, not `SIGSTOP`.** The kernel documentation states the reason bluntly: `SIGSTOP` cannot be caught, blocked, or ignored, but **can be observed by a parent that waits on it or ptraces it**, and `SIGCONT` can even be caught by the process itself; any program using `ptrace` (typically `gdb`) breaks STOP/CONT semantics. The cgroup freezer borrows the kernel freezer code to **make freeze/unfreeze invisible to the frozen task**, and recurses by hierarchy. For an Agent's process tree (`bash -c` deriving `python3`, which forks workers) the difference is decisive:

- `kill -STOP <pid>` stops only one process;
- `kill -STOP -<pgid>` relies on the process group, which a single `setsid(2)` inside the sandbox jumps out of;
- if there is a tracer in the group, the stopped process is pulled back to running by `PTRACE_CONT`.

Whereas `echo 1 > /sys/fs/cgroup/<sbx>/cgroup.freeze` is kernel-enforced, takes effect across the whole tree, and is invisible to the frozen party. Two edge conditions: freezing is **hierarchical**, but distinguish versions — the two states `FREEZING`/`FROZEN` belong to cgroup v1 `freezer.state`; cgroup v2's `cgroup.events` exposes only `frozen` 0/1, and the kernel's v2 documentation explicitly says "the frozen state does not affect cgroup tree operations; new child cgroups can still be created," and when racing with `fork()` a newly created task is frozen before returning to user space, so there is no need for the precondition of "revoking the sandbox's right to create child cgroups before freezing"; and **freezing does not stop the network** — established TCP connections are still kept alive inside the kernel, and the proxy side must close them explicitly, or a "paused" sandbox can still be pushed data from the other end of the connection.

Different backends use different means: process/container backends use the cgroup freezer; MicroVM prefers a snapshot (a full snapshot writes the VM state and memory to disk together, the most complete scene, at the cost of pause duration and disk — see Chapter 9); to carry the scene across machines use Checkpoint & Restore (CRIU).

### 18.2.4 The pause-freeze Forensics Procedure

The kernel documentation has a passage about the freezer's purpose that maps almost word-for-word onto forensics: freezing lets inspection code drive a set of tasks into a quiescent state, and once they are quiescent **another task can traverse `/proc` or call kernel interfaces to collect their information**. The skeleton is:

1. **Before freezing**, pin the context (already recorded at creation): `sandbox_id`, `image_digest`, `policy_digest`, cgroup id, the writable upper-layer directory, and the seccomp/LSM configuration digests.
2. `echo 1 > cgroup.freeze`, and read it back to confirm `1` (under v1 read `freezer.state` until `FROZEN`).
3. **Read-only collection** (without disturbing the observed task): `/proc/<pid>/status` (capability bits, `Seccomp` mode, `NoNewPrivs`), `/proc/<pid>/maps`, a full `readlink` table of `/proc/<pid>/fd/*` (which files are open, who the socket peers are), `/proc/<pid>/net/tcp`, `/proc/<pid>/task/*/syscall` and `wchan` (which call it is stuck on — a backdoor waiting on `recvmsg` and a worker waiting on `futex` mean entirely different things).
4. **Memory image**: read `/proc/<pid>/mem` by the readable segments in `maps`; to take registers, timers, and namespaces along, use CRIU (it needs the target task to be able to run injected parasite code, so the order must be: `/proc` collection first, then talk about CRIU).
5. **Filesystem diff**: a whole-tree manifest and digest of the writable upper layer, preserving mtime/ctime.
6. **Decision**: unfreeze and resume (with an audit annotation) or destroy; in both cases the digest and receipt go into the chain.

Two ordering traps. First, **unfreezing is irreversible**: unfreezing lets suspicious code keep running and may overwrite the scene, so the dump must precede the unfreeze. Second, **deletion is not disappearance**: after `unlink()`-ing a malicious script, as long as the fd is still open, the host can read the content back verbatim from `/proc/<pid>/fd/N` — which is also why watching only `execve` misses most real-world attacks.

## 18.3 Replay and Proof: From "Logs" to "Receipts"

A log solves "I remember this happened"; proof solves "someone else can verify it did happen and was not altered." The former is an operations asset; the latter is a trust asset.

### 18.3.1 Four Levels of Deterministic Replay

**Level 1: syscall level (rr).** rr (Mozilla) records every non-deterministic input the kernel delivers to a process — syscall return values, signals, scheduling decisions — and on replay intercepts syscalls and feeds the recorded results back, replaying execution to instruction-for-instruction identity on the same machine, with reverse single-stepping. Be clear about the boundaries: it officially requires Linux >= 4.7 and a fairly recent CPU (post Intel Nehalem or the AMD Zen series), record and replay are bound to the same machine/same kernel, and it is itself a `ptrace`-intensive tool. So it suits "reproduce exactly what some suspicious process did," not "keep always on for every sandbox."

**Level 2: state level (CRIU / VM snapshots).** Record no process, save only state: restore N times from the same checkpoint, feed different inputs each time, and observe behavioral divergence. This is the most practical "minimal reproduction." The cost is that the snapshot format, kernel version, and CPU features all decide whether it can be restored (see Chapter 9).

**Level 3: controlled-runtime level (Wasm fuel).** Fuel metering gives not "kill the infinite loop" but **determinism**: same module + same input + same fuel limit -> same result, and running out of fuel deterministically traps into `OutOfGas` rather than relying on an external signal; as long as the clock and random are swapped for fixed implementations, replay is repeatable. This is the strongest form of reproducibility, at the cost of a restricted workload (native extensions, GPU, and subprocesses are hard constraints — see Chapter 13).

**Level 4: tool-call level (the practical answer for the Agent case).** Record the inputs and outputs of every tool call; on replay, do not re-reason but drive the tool executor with **the recorded model responses**. As long as the harness is the sole source of nondeterminism (Chapter 5), the whole Agent behavior replays deterministically, at almost zero cost.

**Table: four replay routes**

| Route | Fidelity | Always-on feasibility | Primary failure mode |
| --- | --- | --- | --- |
| syscall level (rr) | per-instruction | low (heavy overhead, machine-bound) | recordings are not portable across machines/kernels |
| checkpoint forking (CRIU/snapshot) | state-consistent, process not guaranteed | medium (sample per task) | snapshot version drift renders it unrestorable |
| Wasm fuel | strong (given closed capability interfaces) | high (fuel is the budget) | once the host interface opens the clock/random it degrades |
| tool-call replay | tool-layer consistent, model layer not recomputed | high | a nondeterministic channel outside the harness (direct network, clock reads, races) |

### 18.3.2 Approximating LLM Nondeterminism

Hoping to reproduce Agent behavior by "fix the seed + temperature=0 and run again" is an invalid assumption. There are three public facts:

1. The vLLM reproducibility docs state outright that **by default it does not sacrifice performance for reproducibility**: offline mode must make scheduling deterministic (`VLLM_ENABLE_V1_MULTIPROCESSING=0`) or enable batch invariance (beta), and online can only rely on the latter; even so it **reproduces only on the same hardware, same version**. The root cause is that the order of floating-point additions changes with continuous batching — change the summation order and the last bits change (NeurIPS 2025 has a quantitative analysis).
2. A hosted API's `seed` is best effort, with no official guarantee of exact consistency across requests; `system_fingerprint` only hints whether the server-side model/pipeline changed, and a silent update breaks replay without a sound.
3. MoE routing, operator fusion, and different GPU models all introduce differences; `temperature=0` removes only sampling randomness, not numerical uncertainty.

The engineering conclusion is therefore blunt: **do not rely on re-reasoning to reproduce.** Record the uncertainty into the receipt rather than try to eliminate it — store `model_id`, the server fingerprint, the sampling parameters (`temperature`/`top_p`/`seed`), and the system prompt and message-history digest in the receipt, and let replay replay only tool execution. In other words, **treat the LLM as an external untrusted input source**: its uncertainty is handled by "being recorded," just as you treat an in-sandbox timestamp. This shifts the center of provability from "is the model reproducible" to "are the inputs and outputs of tool execution verifiable" — the latter is what the sandbox should be responsible for.

### 18.3.3 The Hash-Chain Audit Log

A Hash Chain is the lowest-cost tamper-evident structure: the digest of record n covers the digest of record n-1, so altering any one record requires recomputing all that follow. The rules must be pinned:

```text
hash[0] = 0...0                          # genesis value
hash[n] = SHA256( bytes(hash[n-1]) || canonical_json(record[n]) )   # record = seq/ts_ns/collector envelope + event body
```

Three details that must be done right and are easiest to get wrong:

- **Canonical serialization.** For the digest to be recomputable, JSON must have sorted keys, no whitespace, and unified UTF-8; the cross-language reference is RFC 8785 (JCS). The same log yielding different digests under Python and Rust is the most common "self-inconsistency" incident in such systems.
- **The chain head must be externally anchored.** A hash chain only defends against "editing the middle," **not "chopping the tail"**: cut off the last 1000 records and the remaining chain is perfectly self-consistent. The fix is periodic sealing — send the chain head (or the root of a Merkle tree built from every 1000 records) somewhere you cannot retract from: a transparency log, a timestamp authority (RFC 3161 TSA), or a signature inside a TEE. In the Lab the effect of this step is visible to the naked eye.
- **The write side must be truly append-only.** `O_APPEND` plus periodic `fsync` is only the first step; stronger are `chattr +a`, handing log ownership to a separate uid, and keeping the collector process in a different privilege domain from the observed object — otherwise the chain defends against external attackers but not against "a collector that can read the secret."

Higher still from the chain runs a ladder whose cost rises with trust, which is exactly the closing of Throughline 3:

1. **HMAC chain**: the collector holds the key, `hash[n] = HMAC_k(hash[n-1] || event)`. It defends against an attacker who "can only modify files, cannot get the key"; **it provides no non-repudiation**, because anyone who can verify has the key and can also recompute.
2. **Batch signing + Merkle tree**: build a tree every N records and sign the root with Ed25519. Verifiers need no write capability and get non-repudiation; externally you present only an O(log n) inclusion proof, without handing over the whole log. The chain is cheap to append; the tree is cheap to prove.
3. **Transparency log**: write the tree root into a public, append-only, auditable log and get back a signed tree head and inclusion proofs (RFC 6962 is the prototype, Sigstore Rekor the general-purpose implementation). At this point "operations quietly deleted a batch of logs" becomes a **public event discoverable by a third party**, not just internal discipline.
4. **Signing inside a TEE (Remote Attestation)**: the private key exists only inside a Trusted Execution Environment (TEE), and the hardware includes the Measurement in the attestation report (quote). The verifier gets not "I trust your collector," but "I verified this signature was produced by code with a certain measurement on a certain piece of hardware" (Chapter 10). The Trusted Computing Base (TCB) shrinks from "our collector process" to "the chip vendor + measured firmware/code."
5. **Formal verification**: from "no overreach was observed" to "no overreach exists." seL4 and VeriWasm are at this level — see Chapter 21.

Every rung of this ladder is **shrinking the TCB**, not "adding a few more alerts" — use it to decide which rung to invest in, which is more accurate than investing by feature checklist.

### 18.3.4 The Execution Receipt

A receipt is the verifiable external interface for "one sandbox execution" — nailing together four classes of facts: image, policy, evidence, and guarantee:

```json
{
  "receipt_type": "sandbox.execution_receipt/v1",
  "sandbox_id": "sbx-7f2a91c4",
  "session": {
    "started_at": "2026-12-28T09:12:03.481Z",
    "ended_at": "2026-12-28T09:58:44.107Z",
    "end_reason": "policy_violation:frozen",
    "time_source": "collector-host-utc"
  },
  "subject": {
    "image_ref": "registry.internal/agent-runtime:2026.12",
    "image_digest": "sha256:9c1e…b4",
    "runtime": "firecracker-1.10.1",
    "kernel": "6.8.0-58-generic",
    "policy_digest": "sha256:4ab0…7d",
    "seccomp_profile_digest": "sha256:11f7…0a",
    "model": {
      "id": "claude-sonnet-4-5",
      "server_fingerprint": "sha256:31ab…",
      "sampling": {"temperature": 0.0, "top_p": 1.0, "seed": 42}
    }
  },
  "evidence": {
    "audit_chain_head": "sha256:5f66bb3871614697af17744248a006516295b79d0fb73dca224f4ad0a2215021",
    "audit_chain_len": 419072,
    "tool_calls_root": "sha256:c0ffee…",
    "filesystem_diff_digest": "sha256:77aa…",
    "output_digests": {
      "artifacts/report.md": "sha256:2b3c…",
      "artifacts/plot.png": "sha256:8de1…"
    },
    "event_counts": {"execve": 41, "openat_denied": 12, "connect_denied": 3, "collector_drops": 0}
  },
  "attestation": {
    "attestation_ref": "coco://quote/2026-12-28/sbx-7f2a91c4",
    "tee": "sev-snp",
    "measurement": "sha256:d41d…",
    "nonce": "b64:OQ…",
    "transparency_log": {
      "tree_head": "sha256:9a2f…",
      "inclusion_proof": ["sha256:44a1…", "sha256:0be7…"]
    }
  },
  "signature": {"alg": "Ed25519", "key_id": "collector-prod-eu-3", "value": "base64:uJ…"}
}
```

Each field answers an unavoidable question: `image_digest`/`kernel`/`runtime` — what ran and where; `policy_digest` — what was allowed at the time (forestalls an after-the-fact claim of "the policy was actually like that"); `audit_chain_head` plus `audit_chain_len` — whether the process record is complete (`collector_drops` gives "no alert" a quantitative meaning); `output_digests` — what was produced; `attestation_ref` — who guarantees it, `nonce` preventing replay of an old attestation. The structure is isomorphic to in-toto/SLSA provenance: subject + assertions + a signature envelope.

```d2
direction: down

c: Collector\nhost
l: Hash-chain store\nappend-only
m: Sealing service\nMerkle tree
t: Transparency log\nTEE signature
v: Verifier

c -> l: 1: append into chain
c -> m: 2: submit chain head
m -> t: 3: submit tree root
t -> m: 4: sign · attest
m -> v: 5: execution receipt
v -> t: 6: re-query proof
v -> l: 7: recompute digest
v -> v: 8: compare digests
```

The receipt's limits must also be stated clearly: it does not prove the behavior is semantically correct (get a formula wrong and the receipt still holds); it does not prove the model was not injected or manipulated (it proves only what tool execution saw); and when the signing key and the log store share the same machine and privilege, it does not even prove the log was not tampered with — which is exactly where the next section's case lands.

## 18.4 Hands-On Labs

### Lab A: Capture exec Behavior for a Single Sandbox from the Host

**Environment**: Ubuntu 24.04 / Linux 6.8+, root required; `apt-get install -y bpfcc-tools bpftool docker.io`. The point is **kernel-internal per-cgroup filtering**: not "capture everything then grep," but have BPF emit events only for the observed sandbox's cgroup — the only form that can stay always on with dozens of sandboxes coexisting.

```bash
#!/usr/bin/env bash
# lab_a_cgroup_execsnoop.sh -- capture exec for just one sandbox cgroup, from the host side
set -euo pipefail

# 1) start a sandbox and get its host-side cgroup path
CID=$(docker run -d --name sbx-demo --memory 256m --pids-limit 128 \
        registry.internal/agent-runtime:2026.12 \
        sh -c 'for i in 1 2 3; do cat /etc/passwd > /dev/null; whoami; sleep 1; done')
sleep 1
PID=$(docker inspect -f '{{.State.Pid}}' "$CID")
# cgroup v2: the line starting with 0:: in /proc/<pid>/cgroup is its path relative to the cgroup root
CG="/sys/fs/cgroup$(awk -F: '/^0::/{print $3}' "/proc/${PID}/cgroup")"
echo "cgroup = ${CG}"

# 2) create a kernel-side cgroup id allowlist (the table that bcc tools' --cgroupmap looks up)
bpftool map create /sys/fs/bpf/sbx_set type hash key 8 value 8 entries 128 \
        name sbx_set flags 0
# the authoritative algorithm for the cgroup id is name_to_handle_at(2) (bcc's examples/cgroupid does this);
# under the cgroup v2 single hierarchy it equals the directory's inode number, so stat can read it directly
CGID=$(stat -c %i "${CG}")
# bpftool wants 8 little-endian bytes in hex, so reverse the byte order (x86_64 / aarch64 are both little-endian)
KEY=$(printf '%016x' "${CGID}" | sed 's/.\{2\}/&\n/g' | tac | tr '\n' ' ')
bpftool map update pinned /sys/fs/bpf/sbx_set key hex ${KEY} \
        value hex 00 00 00 00 00 00 00 00 update_flags any
echo "cgroup id = ${CGID}"

# 3) capture only this sandbox: exec / file open / egress connection, three independent streams
sudo execsnoop-bpfcc  --cgroupmap /sys/fs/bpf/sbx_set -T -U
# another terminal:  sudo opensnoop-bpfcc  --cgroupmap /sys/fs/bpf/sbx_set
# another terminal:  sudo tcpconnect-bpfcc --cgroupmap /sys/fs/bpf/sbx_set
```

**Expected output** (the default columns of `execsnoop-bpfcc -T -U`, where `COMM` is the newly executed process name and the numbers are examples; with `-M`, a `PCOMM` column is appended after `PID`, which is the **parent** command name, not the new process name):

```text
TIME     UID  COMM             PID    PPID   RET ARGS
09:41:02 0    runc             31901  31888    0 runc init
09:41:03 0    sh               31918  31917    0 /bin/sh -c for i in 1 2 3; do cat /etc/passwd > /dev/null; whoami; sleep 1; done
09:41:03 0    cat              31919  31918    0 /bin/cat /etc/passwd
09:41:03 0    whoami           31920  31918    0 /usr/bin/whoami
09:41:04 0    cat              31921  31918    0 /bin/cat /etc/passwd
09:41:04 0    whoami           31922  31918    0 /usr/bin/whoami
```

**Verification and observations**:

- Run once more without `--cgroupmap` and you will see a flood of `execve` across the whole host — which is exactly why the filtering must be in-kernel.
- The `PPID` column gives the process tree directly, needing no cooperation from inside the sandbox; whatever you `kill` inside has no effect on this record.
- Add `-x` to see failed `exec` (like `RET=-1`) — "probing unreachable paths" is this kind of event; `-q` quotes the arguments to avoid misalignment from empty args.
- Verify "self-report is untrustworthy": inside the container run `bash -c 'exec -a totally-harmless /bin/cat /etc/passwd'`, and `ARGS` still shows the real filename — `argv[0]` was swapped, while the kernel records `execve`'s real filename argument.
- Cleanup: `rm -f /sys/fs/bpf/sbx_set` (bpftool has no `unpin` subcommand; unpinning is deleting that file under bpffs); `docker rm -f sbx-demo`.

### Lab B: A 100-Line Hash-Chain Audit Log (append / verify / tamper detection)

**Environment**: `python3` on any platform (standard library only, no root needed). Save as `audit_chain.py`.

```python
#!/usr/bin/env python3
"""Single-file hash-chain audit log: append / verify / seal anchor. About 100 lines, standard library only.

Chaining rule:  hash[n] = SHA256( bytes(hash[n-1]) || canonical_json(record[n]) )
                record[n] = {seq, ts_ns, collector, event} -- the envelope and the body are both digested, so changing either breaks the chain.
Seal action:    seal writes the current chain head to <log>.anchor, used to detect tail truncation (in production send it to a transparency log).
"""
import argparse, hashlib, json, os, sys, time

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    """Canonical serialization: sorted keys + no whitespace + UTF-8 output as-is, self-consistent within Python.
    Cross-language recomputation requires RFC 8785 (JCS, including number formatting and Unicode normalization); this Lab is a simplified implementation."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def tail(path: str):
    """Return (hash of the last line, record count); a missing file means the genesis state."""
    lines = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
    if not lines:
        return GENESIS, 0
    return json.loads(lines[-1])["hash"], len(lines)


def compute_hash(prev: str, record: dict) -> str:
    """The digest covers the chain pointer prev and the record record (seq/ts_ns/collector/event); digesting the envelope means tampering the timestamp or collector also breaks the chain."""
    return hashlib.sha256(bytes.fromhex(prev) + canonical(record)).hexdigest()


def cmd_append(args) -> int:
    event = json.loads(args.event)
    if not isinstance(event, dict):
        print("event must be a JSON object", file=sys.stderr)
        return 2
    prev, count = tail(args.log)
    rec = {
        "seq": count + 1,
        "ts_ns": args.ts if args.ts is not None else time.time_ns(),
        "collector": args.collector or os.uname().nodename,   # collector identity; do not trust the sandbox's clock or hostname
        "prev": prev,
        "event": event,
    }
    rec["hash"] = compute_hash(prev, {k: rec[k] for k in ("seq", "ts_ns", "collector", "event")})
    with open(args.log, "a", encoding="utf-8") as f:
        f.write(canonical(rec).decode() + "\n")
    print(f"appended seq={rec['seq']} hash={rec['hash'][:16]}…")
    return 0


def cmd_verify(args) -> int:
    if not os.path.exists(args.log):
        print(f"log file does not exist: {args.log}", file=sys.stderr)
        return 2
    prev, checked = GENESIS, 0
    with open(args.log, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec["seq"] != checked + 1:
                print(f"BROKEN line {lineno}: seq not contiguous (expected {checked + 1}, got {rec['seq']}) -- a record was deleted")
                return 1
            if rec["prev"] != prev:
                print(f"BROKEN line {lineno}: prev pointer does not match the previous hash -- the prefix was replaced wholesale")
                return 1
            expect = compute_hash(prev, {k: rec[k] for k in ("seq", "ts_ns", "collector", "event")})
            if expect != rec["hash"]:
                print(f"BROKEN line {lineno}: record at seq={rec['seq']} (including timestamp and collector) does not match its hash")
                print(f"  expected {expect}")
                print(f"  actual {rec['hash']}")
                print("  -> this record was tampered with (either the body or an envelope field); every later entry's hash no longer lines up")
                return 1
            prev, checked = rec["hash"], checked + 1
    print(f"OK: {checked} records, chain intact, head {prev}")
    anchor = args.log + ".anchor"
    if not os.path.exists(anchor):
        print("NOTE: no anchor file, tail truncation cannot be detected (see seal / transparency log in 18.3)")
        return 0
    sealed = open(anchor, encoding="utf-8").read().strip()
    if sealed != prev:
        print(f"WARNING: chain head does not match the sealed value (sealed {sealed[:16]}… vs current {prev[:16]}…)")
        print("  -> records were appended after the seal and then deleted, or the tail/a segment was replaced -- records at seal time were truncated")
        return 1
    print(f"ANCHOR OK: sealed chain head matches ({checked} records as of seal time)")
    return 0


def cmd_seal(args) -> int:
    prev, _ = tail(args.log)
    with open(args.log + ".anchor", "w", encoding="utf-8") as f:
        f.write(prev + "\n")
    print(f"sealed head={prev} -> {args.log}.anchor")
    print("In production this value should go into an append-only transparency log or be signed with a signing key, not just land on the same machine")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="hash-chain audit log")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("append", help="append one event")
    a.add_argument("--log", required=True)
    a.add_argument("--event", required=True, help="JSON object")
    a.add_argument("--ts", type=int, default=None, help="collector-side nanosecond timestamp, defaults to time.time_ns()")
    a.add_argument("--collector", default=None, help="collector identity, defaults to the local hostname os.uname().nodename")
    a.set_defaults(fn=cmd_append)
    v = sub.add_parser("verify", help="verify the whole chain + anchor")
    v.add_argument("--log", required=True)
    v.set_defaults(fn=cmd_verify)
    s = sub.add_parser("seal", help="seal the current chain head")
    s.add_argument("--log", required=True)
    s.set_defaults(fn=cmd_seal)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
```

**Step 1: append a full sandbox-lifetime trace**

```bash
rm -f audit.jsonl audit.jsonl.anchor
A() { python3 audit_chain.py append --log audit.jsonl --collector host-a --ts "$1" --event "$2"; }
A 1766000000000000000 '{"type":"sandbox.start","sandbox_id":"sbx-7f2a","image_digest":"sha256:9c1e…b4","policy_digest":"sha256:4ab0…7d"}'
A 1766000012000000000 '{"type":"exec","pid":4122,"comm":"python3","argv":["python3","run.py"],"cgroup_id":2814}'
A 1766000013000000000 '{"type":"openat","pid":4122,"path":"/app/data/input.csv","flags":["O_RDONLY"],"result":0}'
A 1766000047000000000 '{"type":"openat","pid":4122,"path":"/etc/shadow","flags":["O_RDONLY"],"result":-13}'
A 1766000047500000000 '{"type":"connect","pid":4122,"daddr":"169.254.169.254:80","verdict":"deny"}'
A 1766000047600000000 '{"type":"sandbox.destroy","reason":"policy_violation"}'
python3 audit_chain.py verify --log audit.jsonl
cp audit.jsonl audit.jsonl.pristine   # keep a clean copy so each tampering demo can restore on its own
```

```text
appended seq=1 hash=9ea223dd5cffe213…
appended seq=2 hash=ce900bae33f2fd67…
appended seq=3 hash=4a770021d56ccf84…
appended seq=4 hash=97758e78970c6c3b…
appended seq=5 hash=044e439d689fa5a1…
appended seq=6 hash=fb520af7544bc374…
OK: 6 records, chain intact, head fb520af7544bc374c2b287806c7398d0e60e9f558da9eeb39591ab15c3246633
NOTE: no anchor file, tail truncation cannot be detected (see seal / transparency log in 18.3)
```

**Step 2: tamper with a middle record's body (change record 4's `/etc/shadow` to `/etc/hostname`, touching only event, not the hash or the envelope)**

```bash
cp audit.jsonl.pristine audit.jsonl
python3 -c 'import json;p="audit.jsonl";L=open(p).read().splitlines();r=json.loads(L[3]);r["event"]["path"]="/etc/hostname";L[3]=json.dumps(r,sort_keys=True,separators=(",",":"));open(p,"w").write("\n".join(L)+"\n")'
python3 audit_chain.py verify --log audit.jsonl
```

```text
BROKEN line 4: record at seq=4 (including timestamp and collector) does not match its hash
  expected 6ce356bcaf6f1a5b1305f49db7258c5cb058a8458bec5d7f12a7a6dc8fc47145
  actual 97758e78970c6c3b977ec86c13ae6c7eed74d8363609b6814766b3aa4e1f7e0d
  -> this record was tampered with (either the body or an envelope field); every later entry's hash no longer lines up
exit=1
```

**Step 3: change only the envelope timestamp (nudge record 4's `ts_ns` forward 1 nanosecond, leaving body, hash, and prev untouched)**

```bash
cp audit.jsonl.pristine audit.jsonl
python3 -c 'import json;p="audit.jsonl";L=open(p).read().splitlines();r=json.loads(L[3]);r["ts_ns"]=1766000000000000001;L[3]=json.dumps(r,sort_keys=True,separators=(",",":"));open(p,"w").write("\n".join(L)+"\n")'
python3 audit_chain.py verify --log audit.jsonl
```

```text
BROKEN line 4: record at seq=4 (including timestamp and collector) does not match its hash
  expected f7db63b5eeae2d333038995501abdc73a343032fa76b3c635b8364ac7c0ed4bd
  actual 97758e78970c6c3b977ec86c13ae6c7eed74d8363609b6814766b3aa4e1f7e0d
  -> this record was tampered with (either the body or an envelope field); every later entry's hash no longer lines up
exit=1
```

**Step 4: truncate the tail after sealing (simulate "delete just the last record")**

```bash
cp audit.jsonl.pristine audit.jsonl
rm -f audit.jsonl.anchor
python3 audit_chain.py seal --log audit.jsonl          # the chain head after the 6th record is sealed
head -n 5 audit.jsonl > tmp && mv tmp audit.jsonl      # the attacker deletes the last record
python3 audit_chain.py verify --log audit.jsonl
```

```text
sealed head=fb520af7544bc374c2b287806c7398d0e60e9f558da9eeb39591ab15c3246633 -> audit.jsonl.anchor
OK: 5 records, chain intact, head 044e439d689fa5a11347a513cafcbc2ba988822222466923670c6b747e191c6a
WARNING: chain head does not match the sealed value (sealed fb520af7544bc374… vs current 044e439d689fa5a1…)
  -> records were appended after the seal and then deleted, or the tail/a segment was replaced -- records at seal time were truncated
exit=1
```

**Reading these four outputs**: step 2 tampers the body, step 3 tampers the envelope timestamp — because the digest covers the entire record `seq/ts_ns/collector/event`, both break the chain and are caught on the spot; had you digested only the `event` body, step 3's change to `ts_ns` would pass silently. Step 4 is the crux: after tail deletion the 5 records are **perfectly self-consistent** (`OK: 5 records, chain intact`), the file shows not a crack on its own, and only the external anchor can say "a record is missing here." Point `seal`'s write target at a transparency log or a TEE signature and you are at rungs 3 and 4 of the ladder.

## 18.5 Case Retrospectives: The Telemetry Producer Compromised, and a Clock Trap

### Case 1: SolarWinds SUNBURST (2020, public facts)

Timeline (all publicly disclosed content): in early 2020 SolarWinds' build environment was compromised (the implant during the build stage is tracked as SUNSPOT); in several Orion Platform versions released in 2020 (affected versions: 2019.4 HF5, 2020.2 RC1/RC2, 2020.2, 2020.2 HF1; fixed by 2019.4 HF6 and 2020.2.1 HF2, both released in December 2020) the legitimate component `SolarWinds.Orion.Core.BusinessLayer.dll` carried a backdoor (SUNBURST, alias Solorigate); the backdoor activated 12-14 days after the assembly file's last write time (the threshold was drawn randomly), first querying algorithmically generated domains over DNS and using the A-record answer to decide subsequent behavior, then connecting to command and control over HTTPS (the publicly disclosed domains are per CISA AA20-352A and Microsoft's analysis, of which `avsvmcloud.com` is the most reported), and receiving instructions via DNS answers; an address in the answer falling in a certain range was the kill switch, which stopped the backdoor from running again (configuration key `ReportWatcherRetry`). On 13 December 2020 FireEye publicly disclosed Sunburst, and CISA subsequently issued MAR-10318845-1 and AR21-039A; later counts found tens of thousands of Orion instances had pulled the contaminated version, including several government agencies and large enterprises.

Three lessons, each mapping to this chapter point by point:

1. **The telemetry producer is itself the compromised component.** Orion is a monitoring platform installed inside customer environments — in this chapter's terms, it is "a probe running inside the observed domain." Once it carried a backdoor, the logs it wrote, the metrics it reported, and its "all clear" judgments all lost standing as evidence. This is the historical footnote to 18.1.1's criterion, and an in-sandbox audit agent sits at the same position in the trust structure as the monitoring agents of that era.
2. **The attacker wove observation-evasion into the strategy.** SUNBURST first probed environmental tells (including whether security-product processes were present) before deciding whether to activate, and carried a built-in remote kill switch. This "change behavior when you know you are being watched" reappears today in the Agent scenario: an injected payload first checks whether it is in CI, in a container, or under a debugger. The architectural conclusion: **passive, external, un-uninstallable observation** is harder to evade than "let the observed self-report" — the reporting logic is code and can be skipped by a conditional branch; `execve` is a kernel event and cannot be bypassed.
3. **A signature proves identity, not behavior; the location of the key sets the ceiling on how far the audit can be trusted.** The implanted DLL carried a valid digital signature, which says only "published by the holder of this private key" and has nothing to say about "was it tampered with" — the one that did the tampering was precisely the build environment that had access to the private key. Brought back to the sandbox: **if a receipt's signing key shares the same machine and privilege domain as the audit log it can sign, this chain's protection strength is zero.** That is why the ladder ends at "the key lives in a TEE, the tree root goes into a transparency log" rather than "add another checksum."

### Case 2: Forensics Misled by a Container's Clock (mechanistic reasoning, not a specific incident)

What follows is not a retelling of a real event but the inevitable consequence of the mechanics in 18.1.5 — its trigger conditions are extremely common in production.

Premise: a sandbox started with `--privileged` (to run some legacy test needing `CAP_SYS_TIME`); the collector consumes both host eBPF events (host clock) and container-internal application logs (container clock), and the correlation analyzer keeps only events within the task window `[T0, T1]`.

Script: an in-sandbox process runs `clock_settime(CLOCK_REALTIME, &t)` once, pushing the global wall clock back two hours, then completes a credential read and exfiltration. The analyzer sees the container log timestamps land two hours after `T1` and the window filter discards them outright; the host-side events show a 2-hour jump, smoothed as "NTP correction jitter." Final report: no anomalous exfiltration found within the task window.

Each of the three steps is "not wrong" on its own; the error is in a single design assumption: **the two timestamps of the same logical event can be calibrated against each other.** The three fixes:

- Timestamps are assigned at a single point by the collector, container-internal time is a `producer_ts` reference only; correlate events by `seq` plus tolerance, not by wall-clock precedence;
- treat `clock_settime`/`settimeofday` as first-class events: an `auditctl` rule, a seccomp denial (Chapter 4), or an LSM outright denial — the least-effort fix is to never grant `CAP_SYS_TIME`;
- alert on the very fact of "time going backward/jumping" on the collector side: a 2-hour jump should be CRITICAL, not one more jitter.

It maps to the most overlooked failure class in Chapter 2: **containment succeeded, proof failed.** No sandbox escaped, the host was fine, but the organization got a wrong answer to "what happened inside" — and that is precisely the situation where the security team most needs the correct answer.

## Architecture Trade-offs and Selection Guidance

**Table: the trade-offs of three tiers**

| Dimension | Single-user local Agent | Multi-tenant execution platform | Strong compliance / high assurance |
| --- | --- | --- | --- |
| Telemetry | harness logs + file diff + proxy | host eBPF (Tetragon/Falco) + proxy + control plane | same as left + auditd trail + drop-counter accounting |
| Blocking | seccomp/Landlock static rules | LSM-BPF in-kernel blocking + cgroup freeze | same as left + egress allowlist locked at the gateway |
| Evidence | result artifacts + task logs | hash chain + periodic sealing + execution receipt | chain + Merkle seal + transparency log + TEE attestation |
| Replay | none | snapshot/checkpoint retained 7 days | full snapshot retention + tool-call-level replay |
| Cost shape | near zero | CPU/disk grow linearly with event rate | proof pipeline + key governance, mostly labor |
| When not worth it | one-off read-only task | internal trusted tools, keyless environment | with no external verifier, TEE is over-engineering |

**When not to bring in full observability** (this is more useful than the one above):

- **One-off read-only tasks** (read code, run unit tests, no credentials and no external sites): validating results is worth more than keeping a process trail; harness logs plus a diff manifest are enough.
- **Wasm short tasks**: a fuel ceiling plus capability-scoped interfaces are already a strong guarantee; adding host eBPF is redundant investment.
- **Bringing in TEE with no external verifier**: the value of remote attestation comes from "there is a third party you need to persuade"; without that you only need a signed chain, and TEE bumps operational complexity up a notch (measurement baselines, report verification, firmware revocation catalogs).
- **Conversely, the triggers that make the full stack mandatory**: real credentials inside the sandbox; reachable network outside the allowlist; execution results asserted as valid to outsiders (contracts, compliance, liability payouts).

One-line conclusion: **where telemetry sits decides whether it can be believed, how you tier the response decides whether it will actually be enabled, and how high you build proof decides how many people can accept the conclusion without trusting you.**

## Chapter Summary

- The trust domain of an observation component must strictly contain the privilege domain of the observed process; an in-sandbox probe's "empty set" carries no information — `LD_PRELOAD` can be bypassed, a daemon can be killed, a socket unmounted, and any field the process self-reports is a hint only.
- Host-side eBPF is the most cost-effective enforcement observation point: `bpf_get_current_cgroup_id()` gives a race-safe sandbox identity, LSM hooks give a kernel-resolved path and can deny (KRSI, Linux 5.7+), and the "drop counter" decides how much "no alert" is worth.
- Falco is strong on rule ecosystem and weak on the absence of blocking; Tetragon pushes selectors into the kernel and can `Sigkill`; auditd provides persistence invisible to the sandbox and the `auditctl -e 2` immutable configuration — the three occupy different response-latency tiers.
- The value of aligning the control plane (intent), the data plane (behavior), and the state plane (outcome) lies in **producing inconsistency**: 3 `exec` API calls against 41 `execve` is a lead to investigate, and only co-occurrence with a sensitive read nails an overreach.
- Freeze with `cgroup.freeze`, not `SIGSTOP` (the latter is observable via ptrace and `SIGCONT` can be caught, whereas the freezer is invisible to the frozen party and recurses over the whole subtree), and freezing does not stop the network; the forensics order is irreversible — `/proc` read-only collection first, then CRIU or a snapshot, and a file already `unlink`-ed can still be recovered from `/proc/<pid>/fd/N`.
- An Agent's specific runaways are visible only across events: `argv` template repetition catches infinite loops, delete rate catches destructive commands, `fresh-binary-exec` catches poisoned installs, and the sensitive-read + encoding + first-destination-egress three-stage catches injection-driven exfiltration. Timestamps must be assigned at a single point by the collector and ordered by `seq`, not by wall clock; `CAP_SYS_TIME` is a host-level risk, and `clock_settime` itself should be an alert.
- A hash chain defends against editing the middle but not chopping the tail: chain plus external anchor (Merkle seal / transparency log / TEE signature) together constitute proof; an LLM's nondeterminism (`seed`'s best-effort semantics, continuous batching changing the floating-point summation order) should be **recorded into the receipt**, not eliminated. The ladder of Throughline 3 — log -> signed log -> transparency log -> TEE remote attestation -> formal verification — shrinks the Trusted Computing Base at every rung rather than adding a few more alert types; SolarWinds gives the reason: when the telemetry producer and the signing key both belong to the compromised domain, no length of chain produces trust.

Next chapter preview: Chapter 19 folds the book's first six parts into one runnable engine — declarative sandbox policies, a Namespace + `pivot_root` + Cgroups v2 isolator, a Landlock + seccomp loader, a transparent proxy with placeholder credentials, and this chapter's collector and kill switch landing as module four — then, through a pluggable `SandboxDriver`, connects three backends (process, Firecracker, Wasmtime), and finally uses an automated red-team acceptance suite to verify item by item that each attack was "stopped and left a complete audit trail."

## Further Reading

- **bcc `docs/special_filtering.md`** (iovisor/bcc) — read how `--cgroupmap`/`--mntnsmap` express a set of cgroups with a BPF map inside the kernel, and how `examples/cgroupid` gets the cgroup id via `name_to_handle_at(2)`.
- **The Linux kernel docs `cgroup-v2` (`cgroup.freeze`) and `cgroup-v1/freezer-subsystem`** — read the original argument for "why `SIGSTOP`/`SIGCONT` are not enough to freeze tasks" (including the nested `bash` and `gdb` counterexamples) and the `FREEZING`/`FROZEN` transition.
- **Falco's sensitive-files rule family in `falco_rules.yaml`** (falcosecurity/rules) and **the Tetragon docs `Tracing Policy`/`Selectors`/`Enforcement`** — for the former read the list/macro/rule combination and the cost of suppressing false positives; for the latter read each hook's applicability and the `Sigkill`/`Override`/`NotifyEnforcer` action semantics.
- **CISA MAR-10318845-1.v1 (AR21-039A) and Mandiant's "SUNBURST Additional Technical Details"** — read the dormancy criterion, the DNS decision channel, and the kill switch; the factual source of this chapter's Case 1.
- **Sopena et al., "Record-and-Replay of Program Execution," ACM Queue 2013; and the rr-debugger/rr README** — read the definition of "nondeterministic input" for deterministic replay and its hardware/kernel preconditions.
- **vLLM's "Reproducibility"/"Batch Invariance" docs and "Understanding and Mitigating Numerical Sources of Nondeterminism in LLM Inference" (NeurIPS 2025)** — read why `temperature=0` is not deterministic, and the boundaries of reproducibility guarantees.
- **RFC 6962 (Certificate Transparency, 2013), in-toto / SLSA provenance, and the Sigstore Rekor docs** — read signed tree heads and inclusion proofs, and the "subject + assertions + signature envelope" receipt structure.

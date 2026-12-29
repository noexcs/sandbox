# Chapter 17 The Full-Architecture Landscape of AI Agent Sandboxes and a Selection Decision Framework

> **Chapter learning objectives**:
> - Decompose any AI Agent workload along the four dimensions of lifecycle / state / network / resources, and draw an isolation boundary that matches its failure blast radius;
> - Make a **defensible** choice among six technology families using a decision tree and a six-family matrix, and explain why a single product often needs three isolation tiers;
> - Read the public architecture docs of a hosted sandbox platform and judge the real isolation primitives, capability ceiling, and migration cost behind its SDK abstraction;
> - Independently produce a reviewable, reusable sandbox-selection memo (an engineering artifact, not a one-off conclusion).

## 17.0 Opening: Three Decisions for One Product

Suppose you own an AI data-analysis and coding product, and within three months it grows into three product lines, while the architecture-review records show three contradictory conclusions.

The first is **Code Interpreter**: a user asks "compute the quantiles for this batch of orders," the model writes a snippet of pandas code on the spot, runs it for twenty seconds, and returns one chart and one CSV. The decision is **gVisor** (see Chapter 7): short execution, little state, almost no egress, but the code is 100% improvised by the model, tenants are hostile to one another, and the host is a standard cloud tenant instance that cannot get `/dev/kvm` — MicroVM is cut off outright by the physical condition.

The second is **Coding Agent**: given a repository address, the Agent runs `git clone`, installs dependencies, runs the build, edits twenty files, opens a PR — thirty minutes a round. The decision is a **Firecracker snapshot pool** (see Chapter 9). The physical conditions changed (bare metal was bought for it), and so did the requirements: full Linux is needed (`apt`, `node-gyp`, Docker-in-Docker may all appear), a persistent workspace is needed, and the key thing is **snapshot rollback** — if the 7th attempt breaks the tests, you need to return to the clean state of the 5th and rerun the branch, rather than reinstall the dependencies.

The third is the **internal toolchain**: a dozen MCP tool servers. The decision is a **hardened container** (Rootless `podman` + a full hardening checklist, see Chapter 6): code is reviewed, the source is single, but it must hold several internal-service credentials long-term and be managed by off-the-shelf CI and monitoring ecosystems. Giving it a microVM would actually **lower** security — the multi-tenant orchestration layer itself becomes a new attack surface, and its real threat is not on the "execute arbitrary code" side but on the "credentials misused" side.

Three isolation tiers, one product. This is not chaos — it is allocating isolation strength as a **workload property** rather than a **product property**. The opposite is what counts as chaos: many teams' first-version architecture is one "sandbox service" serving all workloads at a single isolation level, and it fails in both directions — pick strong isolation, and cold-start and memory overhead swallow the gross margin, and developers bypass the platform "because I have to wait three seconds to `echo`"; pick weak isolation, and the weakest link decides the whole, and a single Indirect Prompt Injection can move laterally from the internal toolchain to user data. This chapter turns it into an engineering method: 17.1 decomposes the workload and grades it, 17.2 gives the decision tree, the matrix, and hybrid layering, 17.3 dissects five hosted platforms, the Lab gives reusable artifacts, and two public cases close it out.

## 17.1 Decomposing Five Typical AI Agent Workloads

Before discussing "which sandbox to use," first fix the order of questions, and the order is not changeable: **how long it lives** (is a single run milliseconds, minutes, or days), **what it keeps** (how large is the state kept across runs, how costly to rebuild), **does it need network** (which destination hosts are legitimately required, can all be cut), **how much it eats** (the magnitude and spike of CPU/memory/disk/GPU), **who is affected in the worst case** (when the code is fully under an adversary's control, which layer the loss lands on).

The fifth question decides isolation strength; the first four decide whether the **cost** of that strength is **acceptable**. The answer to the fifth question is expressed with a unified Blast Radius grading:

| Level | Meaning | Typical consequence |
| --- | --- | --- |
| L0 | Affects only the sandbox itself | Wrong output, execution failure |
| L1 | Affects the assets of this tenant, this session | Workspace corrupted, session data lost |
| L2 | Affects the cross-session assets of this tenant | Repository poisoned, persistent volume deleted, package cache poisoned |
| L3 | Affects the identity boundary of this tenant | Cloud credentials/SSH keys/Git tokens stolen, can move laterally to production |
| L4 | Affects the platform and other tenants | Sandbox Escape to the host, cross-tenant memory read, supply-chain compromise |

**For any workload running model-improvised code, the isolation layer's design goal must compress the blast radius from L3 down to L1**: L4 is decided by escape difficulty (Chapter 20), L3 by credential location (Chapter 15), L2 by the persistence boundary (Chapter 14). These three sentences are the pivot of all the analysis in this section.

### 17.1.1 Code Interpreter: Short-Lived, "Stateless", Strong Anti-Escape

**Shape and state**: within one Q&A a Jupyter-style resident Python kernel is created, the model submits a snippet, executes it in the same interpreter state, returns stdout, exceptions, and image files, and is destroyed after a few minutes of idle. Process-level short-lived, but **not stateless** — this is the most common wrong assumption for such products: the 3rd code snippet depends on variables defined in the 1st and the CSV written by the 2nd. State = kernel memory + session working directory; it need not persist across sessions but must be consistent within the session; the value of a snapshot here is **speeding up creation** (see 17.3), not rollback.

**Network**: target full disconnection. Package installation is done offline at template-build time, lookups are handled by model-side retrieval tools, neither of which should be handed to the executed code; of the five workloads only this one can turn egress fully off, so network policy needs no design — only proof.

**Resources**: the capped items go beyond CPU and memory: `memory.swap.max=0` (otherwise a memory bomb becomes a host-disk I/O storm), `pids.max` (anti Fork Bomb), disk quota, **wall-clock timeout** (infinite loops are more common than resource bombs), a stdout byte cap (oversized output reverse-bloats the model context).

**Recommended boundary**: gVisor (`runsc`) or MicroVM, one level above a hardened container — the reason is not the black-box line "containers escape": the code is fully decided by an adversary (an attacker who can manipulate the model through prompt injection), and the boundary of the `runc` family is the host kernel's syscall surface (hundreds remain reachable even after seccomp filtering), gVisor moves that surface into the user-space kernel Sentry, MicroVM swaps in a kernel directly. If `/dev/kvm` is available and latency is enough, MicroVM is the stronger default; otherwise gVisor is the pragmatic choice (Chapter 7).

**Blast radius**: L1 when well designed; real credentials in environment variables → L3, a host volume or Docker socket mounted → L4.

### 17.1.2 Coding Agent: Persistent Workspace, Controlled Package Management, Snapshot Rollback

**Shape and state**: a full Linux user space (`git` + build toolchain + package managers), workspace alive from the hour level to across days. State is the entire source of its complexity: the workspace splits into three layers — Git-tracked source, untracked artifacts and dependency directories (`node_modules`, `target/`, `.venv`, rebuild takes tens of minutes), and package-manager and shell caches. A rollback must cover all three layers at once, requiring a full snapshot of **memory + disk + process state** rather than a checkpoint tree that rolls back only the filesystem, and this pushes the choice directly toward MicroVM snapshot/restore or CRIU (Chapter 14): if only "go back to when cloned" is required, container + Git suffices; if "go back to the dependency-already-installed state of round 5" is required, VM-level snapshot is a must.

**Network**: cannot fully disconnect (package-management sources, Git hosts, local services the tested code needs). The policy is default-deny + domain allowlist + credentials injected via a proxy. Two threats that must be named: `postinstall` hooks make dependency installation itself execute third-party code, which is tantamount to placing an untrusted execution point inside the build stage; an upload endpoint on an allowlisted host is itself an exfiltration channel (open a Gist on `github.com` and you are done), so a domain allowlist is **necessary but not sufficient**.

**Resources**: CPU/memory an order of magnitude higher, tens of GB of disk; sessions are long, concurrency is low, **cost is decided by active seconds rather than launch count**, so MicroVM's overhead is acceptable, and the warm pool and Scale-to-Zero swing the cost (Chapter 16).

**Recommended boundary**: Firecracker microVM + template snapshot pool (if GPU/device passthrough is needed, Cloud Hypervisor or Kata). Put workspace persistence on an independent block device or a diff chain on object storage, **never on the VM's local disk**, or snapshot restore and failure migration fight each other (Chapter 14); credentials never enter the sandbox.

**Blast radius**: naturally near L2 (poisoning the repository and package cache); credentials inside the sandbox → L3. An OpenAI public article pointed at a variant: the Agent injects malicious code into `node_modules/prettier`, a directory often Git-ignored so it does not show up in `git status`, and the user's editor executes this copy on save — the execution happens **outside** the sandbox. Clearly, the boundary must be considered together with "what the user will execute afterward."

### 17.1.3 Computer-Use / Browser Agent: Sensitive Data in the Screen and Three Contamination Channels

**Shape and state**: a graphics stack inside the sandbox (`Xvfb` or a headless Wayland compositor), a browser or desktop app; a screenshot channel hands the screen to the model, and the model returns mouse and keyboard events (browser-isolation mechanisms are primarily Chapter 11, here we only discuss the workload boundary). Session-level, but the login state is the real state — reusing the user's real browser profile for convenience hands all session cookies into the sandbox.

**Contamination surface (the only mechanism discussion this chapter wants to expand for this workload)**: besides files and network, a GUI sandbox adds three often-missed channels.

- **Clipboard / X selection**: X11 selection ownership is global to the selection owner, so a window inside the sandbox can read what the user copied in other windows (including a one-time password the password manager just copied). `Xvfb` is only a virtual display, not a security boundary; the boundary is whether the X server has only sandbox-internal clients. The safe practice is to default it off, or make it a one-way channel requiring an explicit user action.
- **D-Bus session bus**: it connects the file manager, key service, and notification service, and can read/write config and initiate opening files. The sandbox must be given a private bus address, not a reuse of the host's `$DBUS_SESSION_BUS_ADDRESS`.
- **The screen itself**: the pixels the model reads are its input — the email, chat logs, and calendar the user has open on their screen are all **Indirect Prompt Injection** payloads; conversely, the sensitive content it sees is uploaded to the inference server along with the screenshot, constituting data exfiltration. The countermeasure is an independent display + rendering only task-relevant windows (Chapter 11).

**Resources**: graphics are the main cost: a desktop session normally takes several GB of memory and can almost never Scale-to-Zero, so pricing must be per "desktop minute."

**Recommended boundary**: microVM or gVisor + **disposable browser profile** + no shared filesystem with the host (only one-way, directory-limited, size-limited delivery allowed) + private D-Bus + clipboard off by default. When access to a site the user is already logged into is required, that is an L3 decision needing separate review.

**Blast radius**: with reused login state it is directly L3 (account takeover), and account permissions are usually closer to real assets than cloud credentials (email, OA, payments).

### 17.1.4 MCP Tool Server: One Boundary per Tool, Grant What Is Declared

**Shape**: the Agent calls third-party tools over MCP; the most common transport is stdio — the Agent **forks a subprocess on its own machine** and communicates over standard input/output. This transport itself states the risk: a child process inherits by default the full Ambient Authority of the parent. State is a long-lived process plus local cache. **Three rules for boundary design**:

1. **One instance per tool, no shared process.** Five servers mounted means five mutually invisible boundaries: independent filesystem views, independent egress policy, independent minimized environment-variable set.
2. **Verify declared capability against actual behavior.** A tool description is a natural-language declaration, untrusted; the method is a two-way comparison: on the static side extract facts from the installation artifact (package name and version, whether an HTTP client exists, install hooks), on the runtime side collect real behavior outside the sandbox (domains, paths, syscalls) and diff the differences (Chapter 18).
3. **Capability is given at launch, not inherited.** The launcher explicitly constructs the environment: mount the runtime directory read-only, its own data directory writable, network off by default.

**Why prefer Wasm**: if the tool is purely functional (input → output, little file/network I/O), Wasm + WASI (WebAssembly System Interface) is a natural match — linear memory + guard pages give a memory boundary, I/O is explicitly imported through Preopened Directories, and there is simply no "inherit the environment" (see Chapter 13); WIT/the component model turns capability declarations into part of the interface rather than a line in a document. The constraints are also clear: the vast majority of existing MCP servers are npm/pip packages with native dependencies and subprocesses, which cannot compile to Wasm, in which case fall back to hardened containers or OS primitives (`bwrap`/Seatbelt).

**Blast radius**: the workload easiest to push to L3, and it needs no vulnerability at all — only "inheritance." The CVE in 17.5 is exactly this path.

### 17.1.5 Multi-Agent Collaboration Topology: Why Not Share a Sandbox, and How to Grant Capability Handles

A popular practice lets multiple Agents share one working directory, for convenience: A writes a file, B reads a file, no transport mechanism needed. This design has two structural defects.

**First, lateral movement of prompt injection.** Agent A is injected while processing external content (webpages, tickets, email), and so leaves in the shared directory a file that "looks like a project document," hiding instructions for B inside; B has no reason to suspect it — it came from a colleague. Shared IPC, shared filesystem, and shared environment variables inside a shared sandbox are all injection-payload delivery channels, and afterward you cannot distinguish "a file A produced normally" from "a decoy A left after being injected." This is the Agent version of Lateral Movement, except that what moves is not privilege but belief.

**Second, audit attribution confusion.** In a shared sandbox, a write to a production config file cannot be reliably attributed to a specific Agent: the kernel side sees the same process tree in the same namespace. The Execution Receipt in Chapter 18 requires "who did what under what authorization" to be decidable, and a shared sandbox breaks this at the root.

**Conclusion**: one sandbox per Agent, cross-Agent data exchange goes through an explicit intermediary; do not choose "pass a credential" as the exchange method — choose **capability handle delegation**.

```d2
# Handle attenuation chain: the orchestrator issues a read-only handle that can only be attenuated
direction: down

O: Orchestrator
D: Dataset\nread-only mount

SA: AgentA · fetch {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
}

SB: AgentB · model {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
}

O -> D: "1 scope R"
D -> SA: "2 issue read-only h" { style.stroke-dash: 3 }
SA -> O: "3 return h"
O -> O: "4 attenuate h'⊂R"
O -> SB: "5 pass h'"
SB -> D: "6 read subset via h'"
D -> SB: "7 data + audit" { style.stroke-dash: 3 }
```

Three key conventions, all from the capability-security conclusion of Chapter 1: **a handle cannot be widened** (only attenuated — shorten the TTL, narrow the scope; a widening request must be re-authorized by the orchestrator and user policy); **a handle is not a credential** (B cannot get the object-storage key, only a limited reference, which can be a presigned URL, a file descriptor, or a macaroon with an attenuation chain); **handle presentation is explicit** (B's sandbox config can show which handles it holds, and so is auditable). A fan-out scenario (open eight Agents in parallel on the same dataset) lets each Agent clone **its own writable overlay** from the same read-only snapshot: read shared, write private — this is both the most memory-frugal and the easiest to attribute.

### 17.1.6 Summary Table of the Five Workloads

| Workload | Lifecycle / state | Network | Resource profile | Recommended boundary | Blast radius (target / common degradation) |
| --- | --- | --- | --- | --- | --- |
| Code Interpreter | seconds–minutes; kernel memory + temp dir | egress fully off | memory spike; needs PID/disk/output caps | gVisor, MicroVM if KVM | L1 / credentials in env → L3 |
| Coding Agent | hours–days; Git workspace + dependency cache | package-management and Git allowlist | one order higher; per active second | MicroVM + snapshot pool (gVisor if no KVM) | L1 / dependencies poisoned → L2, credentials → L3 |
| Computer-Use | session-level; disposable profile | destination-site allowlist; screenshots controlled | desktop-level memory, cannot scale to zero | MicroVM/gVisor + private X server, D-Bus, clipboard off by default | L1 / reused login state → L3 |
| MCP Tool Server | long-lived; tool's own cache | off by default, per-tool allowlist | low but long-lived accumulation | Wasm/WASI, else one container or `bwrap` per tool | L1 / inherited environment → L3 |
| Multi-Agent | one sandbox per Agent; read-only snapshot + private overlay | independent policy per Agent | fan-out type, rely on shared read-only layer to compress memory | orchestration layer outside sandbox + handle mediation | L1 / shared sandbox → lateral movement and attribution failure |

## 17.2 Decision Tree, Six-Family Matrix, and Hybrid Isolation

### 17.2.1 The Five-Question Decision Tree

The order of the decision tree is itself the argument: first rule out what is physically infeasible, then rule out what is capability-insufficient, and only then use the trust level to decide "whether to raise it another level."

```d2
# Sandbox selection decision · entry (local vs platform)
direction: down

START: Code about to run

Q0: Local exec? {
  shape: diamond
}

OSPRIM: OS process primitives\nbwrap/Seatbelt

Q1: Compilable to Wasm? {
  shape: diamond
}

START -> Q0
Q0 -> OSPRIM: "Yes: local"
Q0 -> Q1: "No: platform"
OSPRIM -> Q1: { style.stroke-width: 0; style.stroke: transparent }
```

(continued from the figure above) When the code must run on a platform, first judge whether it can compile to Wasm and declare I/O explicitly, then select isolation strength step by step according to language and tenant hostility.

```d2
# Sandbox selection decision · Wasm / Isolate branch
direction: down

Q1: Compilable to Wasm? {
  shape: diamond
}

WASM: Wasm+WASI\nlinear memory + guard page

Q2: Full Linux needed? {
  shape: diamond
}

ISO: In-process Isolate\nV8/Worker

Q3: High tenant hostility? {
  shape: diamond
}

Q1 -> WASM: "Yes"
Q1 -> Q2: "No"
Q2 -> ISO: "No: single language"
Q2 -> Q3: "Yes"
```

(continued from the figure above) When a full Linux ABI is needed, choose container, MicroVM, or gVisor according to tenant hostility, and accordingly decide whether to reserve device-passthrough capability.

```d2
# Sandbox selection decision · container/MicroVM/gVisor branch
direction: down

Q3: High tenant hostility? {
  shape: diamond
}

CONT: Hardened container\nRootless+hardening

Q4: /dev/kvm available? {
  shape: diamond
}

MVM: MicroVM\nFirecracker/CH

GV: gVisor\nSystrap

Q5: GPU passthrough needed? {
  shape: diamond
}

SW: Software passthrough\nKata+VFIO

DONE: Add network + telemetry

Q3 -> CONT: "Mid/low: reviewed"
Q3 -> Q4: "High"
Q4 -> MVM: "Yes"
Q4 -> GV: "No: typical"
MVM -> Q5
GV -> Q5
MVM -> GV: { style.stroke-width: 0; style.stroke: transparent }
Q5 -> SW: "Yes: no passthrough"
Q5 -> DONE: "No"
SW -> DONE
```

Two easy-to-misuse exits. `Q0` is not a technical-feasibility question but whether **the cost of replicating the environment is acceptable**: on a local dev machine, the workspace, toolchain, and real-device simulators are all on the host, and the cost of moving into a VM often exceeds the isolation benefit (17.5 expands). `Q2 → ISO` has an implicit premise: isolation within the same tenant — a V8 Isolate cannot bear the dual threat of "arbitrary JS + Spectre-class side channels" (Chapter 12).

### 17.2.2 The Six-Family Selection Matrix (Two Columns Added)

This matrix **adds two columns, "maximum tenant hostility tolerable" and "audit-need fit,"** on top of Appendix A.

| Technology family | Representative projects | Isolation boundary | Typical cold start | Per-instance memory overhead | Arbitrary Linux binary | GPU | **Max tenant hostility tolerable** | **Audit-need fit** |
| --- | --- | --- | --- | --- | :---: | :---: | --- | --- |
| OS process primitives | `bwrap`, Landlock, Seatbelt, MXC | shared kernel, policy-restricted | < 10 ms | KB-scale | yes | native | **within same tenant** (the user approved the environment and command themselves) | medium: policy is auditable, but sandbox and non-sandbox share the kernel event stream, attribution needs extra instrumentation |
| Standard/hardened container | `containerd`, `crun`, Rootless `podman`, Sysbox | shared kernel + strong config | 50–300 ms | MB-scale | yes | mature | **semi-trusted** (internally reviewed code and tools) | medium-high: OCI config is a declaration, diffable and reviewable |
| User-space kernel | gVisor `runsc` | user-space kernel takes over syscall | ~100 ms | 10–30 MB | high compatibility (some calls restricted) | `nvproxy` | **high** (any LLM-generated code, multi-tenant) | high: syscalls all pass through Sentry, a natural policy-and-record point |
| MicroVM | Firecracker, Cloud Hypervisor, Kata | independent guest kernel + hardware virtualization | 100–250 ms (snapshot restore < 100 ms) | 5–20 MB | full | VFIO (CH/Kata) | **highest** (offering a service that executes untrusted code externally) | highest: devices and network are all explicitly modeled, the VM lifecycle is the audit boundary; a snapshot can preserve the scene |
| In-process Isolate | V8 Isolate, Deno, Cloudflare Workers | language-runtime memory boundary | < 5 ms | multiple instances within one process | no | no | within same tenant; cross-tenant needs process-layering and timer fuzzing alongside | medium: the host APIs invoked can be recorded precisely, but there is no process-level trace |
| WebAssembly | Wasmtime, WasmEdge, wasmCloud | linear memory + guard page + WASI capability import | microsecond–millisecond | extremely low | no | early | high (within the capability surface): zero privileges by default, unreachable if not imported | high: host API calls are the only egress, naturally all-recordable |

One judgment required when reading the table: **the hostility ceiling is decided by the nature of the isolation boundary, not by the fineness of configuration.** No matter how much you harden a container it cannot become a qualified boundary in a multi-tenant hostile environment, because its boundary is still the host kernel (Chapter 6); whereas Wasm's boundary is the memory model rather than syscalls, and even a blank policy is zero privileges by default — this is exactly the embodiment on the selection axis of mainline two "ambient authority → capability."

### 17.2.3 Hybrid Isolation: Allocating Strength by Layer

A single isolation layer serving all workloads was refuted by 17.0; the positive answer is **layering within the same workflow**: orchestration, tools, and code execution are each selected, with network and credentials as an independent fourth layer:

```d2
# Orchestration layer → tool layer: semi-trusted → untrusted capability handle
direction: down

L1: Orchestration · semi-trusted {
  ORCH: Rootless container\nseccomp+Landlock
}

L2: Tool layer · untrusted {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  TOOL: One instance per tool\nWasm/bwrap
}

L1.ORCH -> L2.TOOL: "capability handle"
```

(continued from the figure above) When the same orchestration layer dispatches a task description and credential placeholders to the code-execution layer, the boundary tightens to one MicroVM per task.

```d2
# Orchestration layer → code-execution layer: semi-trusted → hostile
direction: down

L1: Orchestration · semi-trusted {
  ORCH: Rootless container\nseccomp+Landlock
}

L3: Code exec layer · hostile {
  style.stroke: "#DC2626"
  style.stroke-width: 2
  VM: MicroVM warm pool\ntemplate snapshot restore
}

L1.ORCH -> L3.VM: "task + credential placeholder"
```

(continued from the figure above) None of the three compute layers connect directly to the internet; all egress through a decoupled network-and-credentials layer.

```d2
# Three layers converge into the network & credential layer: egress proxy
direction: down

ORCH: Orchestration layer\nRootless container
TOOL: Tool layer\nWasm/WASI
VM: Code exec layer\nMicroVM warm pool

NET: Network & credential layer {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  PX: Egress proxy\ndefault deny + allowlist
}

ORCH -> NET.PX
TOOL -> NET.PX
VM -> NET.PX
```

| Layer | Responsibility | Trust position | Typical open-source stack per layer | Key interface with adjacent layer |
| --- | --- | --- | --- | --- |
| Orchestration layer | Agent main loop, model calls, authorization decisions, state persistence | semi-trusted (credentials here) | Kubernetes + `containerd` (Rootless) or `podman`; policy via Open Policy Agent | only **handles and placeholders** go down, never a real credential |
| Tool layer | third-party tools/MCP servers | untrusted but narrow in scope | Wasmtime + WASI; or `bwrap`/`nsjail` wrapped per tool | one call's input/output at a time + declared-capability verification |
| Code-execution layer | run arbitrary model-generated code | hostile | Firecracker / Cloud Hypervisor / Kata; gVisor if no KVM | an execution agent over vsock (process creation, file read/write, port forwarding) |
| Network/credential layer | egress control, injection, audit | the shared gatekeeper across all tenants | an `egress` proxy + nftables; or `slirp4netns`/`pasta` + domain filtering (Chapter 15) | the only egress; only placeholders are visible inside the sandbox |

The strength of each layer can be derived from the tree in 17.2.1, and the benefit of layering is **putting the most expensive isolation on the smallest surface**: hostile code only at the execution layer, compressed into one microVM; the most frequently launched tool calls run on millisecond-level Wasm; the state-heavy orchestration services run on containers operators know. The cautionary tale is "stuffing everything into a Kubernetes Pod for unified observability": a Pod cannot carry hostile code (shared kernel + the common `SYS_ADMIN` and device exposure surface), and unifying it in is equivalent to lowering the whole platform to the weakest layer. Chapter 16's RuntimeClass and agent-sandbox CRD exist precisely to **preserve** this layering difference within the same cluster.

## 17.3 Anatomy of Modern Hosted Sandbox Platforms

The descriptions below are **entirely per their official docs / open-source repos' public self-description**, with no penetration testing done; platform capabilities change with versions, so reread the current docs before selecting. The aim is to abstract a transferable judgment framework.

### 17.3.1 E2B: Making "Sandbox = Restore a Pre-Boot Snapshot" into Product Semantics

Per its open-source repo `e2b-dev/infra` (and the `docs/ARCHITECTURE.md` of `e2b-dev/runtime`) self-description, an E2B sandbox is an **independent Linux virtual machine**, and it boots fast because it "restores a pre-boot snapshot instead of a cold start": a template is built from a Dockerfile/OCI image, the build node extracts the filesystem, installs dependencies, then **really boots once and takes a full snapshot of memory + disk + VM state** into object storage; creating a sandbox restores that snapshot, memory pages load on demand via `userfaultfd` Demand Paging, and the root filesystem is a Copy-on-Write (CoW) overlay. A template may also be "filesystem-only," and a sandbox created from it goes through a disk cold start — this distinction is critical to the security trap of memory snapshots (a snapshot may carry runtime secrets, see Chapter 9). Each sandbox is an independent Firecracker process, in its own cgroup and network namespace, with metadata passed in via MMDS; the `envd` agent inside the guest exposes process creation, file read/write, and port forwarding over a slot IP or vsock — this is the implementation basis for `commands.run` / `files.*` in the SDK.

The most worth borrowing is the network: each sandbox is assigned a **slot** — a network namespace + veth pair + tap device, a host-unique IP taken from a /16, NAT, and **one nftables egress firewall per slot, which includes a TCP filter that inspects SNI/Host** for domain allow/deny; slots are pooled and reused (32 pre-warmed by default, 100 retained on reclaim), a typical sample of the compromise between isolation boundary and boot latency. The control plane and data plane are separated (the API decides where to run, the node orchestrator decides how to run, sandbox traffic does not pass through the API), and pause / checkpoint / fork are first-class semantics.

### 17.3.2 Modal: A Dual Runtime with gVisor as Default and microVM as an Option

Per its doc "Sandbox security and isolation" self-description, a Modal Sandbox is isolated by **one of two runtimes**: gVisor (a container runtime that implements the Linux syscall interface in user space), or VMs (its own microVM with a Linux kernel, isolated via hardware virtualization and KVM), and it explicitly writes "choose the VM runtime for untrusted code that needs the strongest isolation." This candor has value: it openly admits there **exists** an isolation-tier gap between gVisor and hardware virtualization, rather than conflating both as "sandbox." Per its blog, Modal announced in November 2026 becoming one of the maintainers of gVisor.

Two other points are relevant. One is **memory snapshots**: save the container state right before it accepts a request into a file and restore it, reaching sub-second cold starts (isomorphic to E2B, the difference being the snapshot object is a gVisor container). The other is **stating workspace isolation outright as blast-radius control**: a Sandbox has by default no access to other resources in the same Workspace, so "any malicious code's blast radius is confined to that Sandbox itself" — writing blast radius into product docs is worth learning. Network access control applies to both runtimes, and snapshots and volumes are encrypted at rest.

### 17.3.3 Cloudflare: Offering Two Isolation Strengths and Giving a Selection Criterion

Per its Sandboxes docs, Cloudflare offers two environments: **Container** (runs a Linux image, per its docs the container runs inside a microVM with an exclusive kernel and network) and **Dynamic Worker** (a sandbox inside the V8 engine + a process-level sandbox added at runtime, i.e., the Workers Isolate model). The real contribution is the **selection criterion it wrote down**: if the code needs an operating system (subprocesses, native extensions, `npm test`, resident preview services, a compiler), use Container; if the code only needs to call methods you have defined, use Dynamic Worker — your Worker decides what each method can touch, and generated code "does not inherit the Worker's bindings, data, or credentials," and you can fully disconnect from the network with `globalOutbound: null`.

This is exactly the hybrid isolation of 17.2.3 stated directly in vendor docs: the combination recommended in the same doc is "a coding Agent answers questions about a repository via scoped methods inside a Dynamic Worker; when it produces a patch, the same Worker boots a Container to run the test suite." Operational differences are also written out: a Container means you maintain the image yourself and have cold starts; a Dynamic Worker means writing a method for each new operation, but "everything the generated code can touch is listed at the mount point" — the latter is capability explicitization (its Code Mode and Durable Object facets are an extension of the same idea).

### 17.3.4 Vercel Sandbox: Firecracker microVM from the Same Lineage as Its Deployment Infrastructure

Per its concept and security-model docs self-description, Vercel Sandbox runs each workload in an **independent Linux microVM** (its own kernel, filesystem, and network namespace), implemented internally by Firecracker, codenamed Hive, from the same lineage as the infrastructure that supports its millions of daily builds. Two points to note. Default persistence: when a session stops the filesystem is saved and restored on next boot, treating "workspace" as the default state — matching 17.1.2, but cross-session survival means **contamination also survives across sessions**, L2 is no longer a theoretical value, and it must be paired with "go back to some snapshot." Network default: the docs explicitly write the sandbox **allows egress by default**, and you must tighten it yourself with the sandbox firewall; for untrusted code this is a default that must be changed (Appendix C takes the opposite default). Reminder: to judge a hosted platform, do not look at the isolation primitive — look at the **default egress policy and credential model**.

### 17.3.5 Daytona: VM Semantics with the Hypervisor as the Default Boundary

Per its current-version (v2) docs self-description, a Daytona sandbox is a **hardware-isolated virtual machine**: its own kernel, filesystem, and network stack, plus allocated CPU cores, memory, and disk, with isolation enforced by the hypervisor and sandboxes mutually invisible by default; the platform splits by plane into interface/control/compute three layers, and on top of the VM adds a multi-language kernel layer to serve the Code Interpreter form. Worth noting is the evolution of its wording: early marketing stressed "neither container nor virtual machine," while the current docs explicitly write hypervisor and hardware isolation. The lesson — **the "sandbox" in marketing language is not transferable; only the two sentences "where the boundary is, and who enforces it" are transferable.**

### 17.3.6 The Common SDK Abstraction and Exit Cost

The SDK surfaces of the five platforms have converged on the same set of verbs:

| Abstraction | Semantics | Corresponding per vendor | The thing most likely to change on migration |
| --- | --- | --- | --- |
| `create(template, ttl, env)` | create from a template and return a handle | E2B / Modal / Vercel `Sandbox.create`, Daytona `sandbox.create` | template build-artifact format (Dockerfile is the most universal) |
| `exec(cmd) → {stdout, code}` | one-shot execution, with timeout and streaming output | `commands.run` / `exec` / `runCommand` / `process.codeRun` | working directory, environment-variable injection method, whether kernel state is shared |
| `fs.read / fs.write / fs.watch` | file channel | `files.*` / mount + direct read | performance of large files and directory listing |
| `pause() / snapshot() / resume(id)` | state save and restore (including fork) | E2B pause + fork, Modal snapshots, Vercel session-filesystem persistence | **largest semantic difference**: filesystem-only / memory-only / full VM state; whether forking multiple copies is supported |
| `timeout / ttl` | hard timeout and idle reclaim | all vendors | default and max survival duration; on expiry, kill or hibernate |
| network policy | egress allowlist, port exposure | E2B domain allow/deny, Modal network control, Vercel firewall, Cloudflare `globalOutbound` | granularity (domain vs CIDR vs SNI) and whether auditable logs |

From this we get a **platform-evaluation checklist**, five questions to judge lock-in risk: can the isolation primitive be explicitly specified? Can snapshots be exported (if not, migration means giving up rollback)? Are credentials injected placeholders or stuffed into environment variables (the latter is outsourcing L3 risk to someone else's default)? Can egress be controlled by domain and **default-deny**? What audit events can be obtained outside the sandbox (if none, it violates mainline three, see Chapter 18).

## 17.4 Lab: Writing a Selection Memo for a "Data-Analysis Agent"

This Lab delivers three reusable artifacts: a **host-capability probe script**, a **memo template**, and a **cost-estimation framework**. The memo's value is not in the conclusion but in making the conclusion refutable: when someone questions your choice three months later, they change parameters rather than redo the research.

**Environment requirements**: Linux (baseline Ubuntu 24.04 / kernel 6.8+); **no root needed**; only `bash`, `awk`, `uname`, and the second script needs `python3` (standard library).

```bash
#!/usr/bin/env bash
# probe_host.sh —— probe all the physical preconditions of the 17.2.1 decision tree in one pass.
# Environment: Linux (baseline Ubuntu 24.04 / kernel 6.8+); unprivileged run, no sudo needed.
# Output uses ASCII key names, for pasting directly into a selection memo.
set -euo pipefail

field() { printf '%-38s %s\n' "$1" "$2"; }
readk() { cat "$1" 2>/dev/null || echo missing; }

field "kernel" "$(uname -r) $(uname -m)"

# 1) KVM: hard precondition of the MicroVM family (Ch. 8/9)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  KVM=ok;   field "/dev/kvm" "read-write (usually: you are in the kvm group)"
elif [[ -e /dev/kvm ]]; then
  KVM=perm; field "/dev/kvm" "present but not writable by this user"
else
  KVM=none; field "/dev/kvm" "absent -> MicroVM ruled out on this host"
fi

# 2) Unprivileged user namespace: precondition of Rootless containers and bwrap (Ch. 3/5/6)
UNS="$(readk /proc/sys/kernel/unprivileged_userns_clone)"
field "unprivileged_userns_clone" "$UNS"
AAR="$(readk /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
field "apparmor_restrict_unpriv_userns" "$AAR"
field "user.max_user_namespaces" "$(readk /proc/sys/user/max_user_namespaces)"

# 3) Enabled LSMs (whether Landlock is among them, Ch. 4)
field "lsm.enabled" "$([[ -r /sys/kernel/security/lsm ]] && tr ',' ' ' < /sys/kernel/security/lsm \
                        || echo 'securityfs not mounted')"

# 4) cgroup v2 unified hierarchy: resource limits and warm pool both depend on it (Ch. 3)
field "cgroup.controllers" "$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null || echo 'not a unified hierarchy')"

# 5) Current seccomp / no_new_privs of the process itself
field "self.NoNewPrivs" "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null || echo na)"
field "self.Seccomp"    "$(awk '/^Seccomp:/{print $2}'    /proc/self/status 2>/dev/null || echo na)"

# 6) Egress and DNS (the most common hidden difference inside a container, Ch. 15)
field "resolv.nameserver" "$(awk '/^nameserver/{printf "%s ", $2}' /etc/resolv.conf 2>/dev/null || true)"
field "HTTPS_PROXY" "${HTTPS_PROXY:-unset}"

# 7) GPU: decides the exit of decision-tree Q5
if command -v nvidia-smi >/dev/null 2>&1; then
  field "gpu" "$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1)"
elif compgen -G '/sys/bus/pci/drivers/nvidia/*' >/dev/null 2>&1; then
  field "gpu" "nvidia driver bound, no nvidia-smi"
else
  field "gpu" "none detected"
fi

echo
echo "== folded verdict =="
case "$KVM" in
  ok)   echo "hostile workloads -> MicroVM (Firecracker; Cloud Hypervisor/Kata + VFIO if GPU)" ;;
  perm) echo "hostile workloads -> MicroVM viable once /dev/kvm permissions are fixed" ;;
  none) echo "hostile workloads -> gVisor runsc (Systrap needs no KVM, see ch.7)" ;;
esac
if [[ "$UNS" == "0" || "$AAR" == "1" ]]; then
  echo "local scenario degraded: unprivileged user namespaces blocked (Debian sysctl=0 or Ubuntu AppArmor restriction); use the distro bwrap carrying an AppArmor policy exception"
else
  echo "local scenario -> bwrap + seccomp-bpf (decision argument in 17.5)"
fi
```

**Verification command and expected output snippets** (an ordinary cloud tenant instance without KVM):

```console
$ bash probe_host.sh
kernel                                 6.8.0-58-generic x86_64
/dev/kvm                               absent -> MicroVM ruled out on this host
unprivileged_userns_clone              missing
apparmor_restrict_unpriv_userns        1
user.max_user_namespaces               2078373
lsm.enabled                            lockdown capability landlock yama integrity apparmor
cgroup.controllers                     cpuset cpu io memory hugetlb pids rdma misc
self.NoNewPrivs                        0
self.Seccomp                           0
resolv.nameserver                      127.0.0.53
HTTPS_PROXY                            unset
gpu                                    none detected

== folded verdict ==
hostile workloads -> gVisor runsc (Systrap needs no KVM, see ch.7)
local scenario degraded: unprivileged user namespaces blocked (Debian sysctl=0 or Ubuntu AppArmor restriction); use the distro bwrap carrying an AppArmor policy exception
```

Two readings are worth explaining on the spot, and they are exactly the top reasons a local sandbox "won't start": on Ubuntu 24.04 the old Debian knob `unprivileged_userns_clone` no longer exists, replaced by `apparmor_restrict_unprivileged_userns=1` — a process not constrained by an AppArmor policy cannot get a user namespace, a self-built `bwrap` fails outright, while the distro's `bwrap` usually has a policy exception. Below are the template and an example answer, for the hypothetical product *Shuxi*: a user uploads a CSV, the Agent writes pandas code to analyze and chart it, and within a controlled scope reads/writes its own report repository.

```markdown
# Sandbox selection memo: <product/workload name>
Status: draft/reviewed · author · date · re-review trigger (new tool, GPU need, opening multi-tenancy)

## 0. Fact base
Host probe output (probe_host.sh): paste. Known constraints: budget / latency SLA / compliance.

## 1. Threat model
- Source and trust of the code executed: model-improvised / user-uploaded / internally reviewed
- Injection channels: file content / webpages / tool return values / dependency-install hooks
- The sandbox **must not** touch: credentials, the internal net, the metadata service (IMDS), other tenants
- Worst-case assumption: code 100% under an adversary's control, but still bound by physical and kernel boundaries
- Explicitly what is not defended against (write it out, this is the key to preventing padding): e.g., "we do not defend against side channels between two sessions of the same tenant"

## 2. Isolation layer
- Give the selection per layer + the excluded options and the reason for exclusion (one of physical / capability / cost)
- Blast-radius target and the concrete mechanism that achieves it (not "strengthen isolation")

## 3. Network policy
- Default action (deny/allow); is the allowlist domains or CIDR; who checks (SNI/Host?)
- The actual functional damage of disconnecting and the alternative path (offline package install, image cache)
- How the two residual risks — DNS exfiltration and "upload endpoints on allowlisted hosts" — are handled

## 4. Credential scheme
- Physical location of credentials; what is visible inside the sandbox (placeholder/scoped token/nothing)
- Attenuation rules (scope, TTL, non-widenable); revocation path and revocation latency

## 5. Resources and timeouts
- CPU/memory/Swap/PID/disk quota/output byte cap/wall-clock timeout/idle reclaim
- The runaway mode each item corresponds to (Fork Bomb, memory bomb, infinite loop, output bomb)

## 6. Cost estimation framework
- Unit price, isolation tax, cold start/snapshot restore, warm-pool size derivation; three sensitivity analyses

## 7. Observability and exit (see Chapter 18)
- Which events are collected outside the sandbox, how long retained, circuit-break conditions
- Exit cost of switching platforms: can templates, snapshots, audit logs three items be exported
```

**Example answer (Shuxi · excerpted to a density that can be copied and adapted directly)**

*1 Threat model*: the executed code is Python improvised by the model; the injection channel is text in CSV cells uploaded by the user (read into context). Assume the code is fully controlled. Must not touch: object-storage keys, Git tokens, the internal net 10.0.0.0/8, IMDS 169.254.169.254. **Not defended against**: cross-tenant cache side channels on the same host (this workload handles no secret inputs, and the CPU-dedicated tier is too costly — writing this down so you need not re-argue it in three months).

*2 Isolation layer*: the probe shows no `/dev/kvm` → the execution layer chooses **gVisor** `runsc` (see Chapter 7); the orchestration layer chooses **Rootless container**; the three internal tools (validate, render, publish) each get one **bwrap** instance. Target L1 is achieved jointly by three things: no credentials into the sandbox, default-deny egress, one fresh `runsc` instance per execution — remove any one and it must be re-reviewed.

*3 Network policy*: default deny, not even DNS let through; `pip` dependencies are installed offline at template-build time, no packages installed at runtime; report publishing is not done by the code but by a publish tool at the tool layer holding a handle. Residual risk: the model may encode data into a domain and issue a query — zero egress at runtime makes it unreachable; if egress is opened in the future, first introduce an SNI-inspecting proxy and forbid wildcard allowlists.

*4 Credential scheme*: Git tokens do not enter the sandbox. The orchestrator issues a scoped token per session (repository + branch + fast-forward push only, TTL = session TTL), and an external proxy outside the sandbox validates semantics and then attaches the real credential to forward (same as 17.5, see also Chapter 15). Object-storage data is handed to the execution layer as a **read-only presigned-URL handle**, cannot be widened, cannot swap prefixes.

*5 Resources*: 4 GiB, `memory.swap.max=0`, `cpu.max=200000 100000` (2 cores), `pids.max=256`, disk 8 GiB with a 2 GiB write cap, stdout cap 1 MiB, wall clock 120 s, idle reclaim 300 s.

*6 Cost*: see the parameterized script below, four-family comparison + three sensitivities.

```python
#!/usr/bin/env python3
"""sandbox_cost.py —— an isolation-layer cost estimation framework (not a benchmark!)

The only figure from public literature: the <125 ms cold start and <5 MiB per-instance
memory overhead reported by the Firecracker paper (Agache et al., NSDI 2020); the other
cold-start values follow the magnitudes in this book's Appendix A. The isolation tax must
be filled in by your own workload measurement: the 1.3 / 1.05 / 1.6 given below are all
**assumed values**, used only to demonstrate how a sensitivity analysis should be written.
Run: python3 sandbox_cost.py
"""

CPU_PRICE = 0.040   # per vCPU·hour: replace with your actual unit price
MEM_PRICE = 0.0045  # per GB·hour
SESSIONS_PER_DAY = 200_000
PEAK_FACTOR = 3.0   # peak arrival rate relative to daily mean
WALL_S = 45         # session wall-clock duration (occupancy and memory billing time)
CPU_S = 25          # of which active seconds counted toward CPU
MEM_GB = 4

# Per-family (cold-start ms, snapshot-restore ms, snapshot hit rate, isolation tax)
FAMILIES = {
    "container": (200, 0,   0.00, 1.00),
    "gvisor":    (100, 60,  0.90, 1.30),   # 1.30 is assumed, replace with measurement
    "microvm":   (125, 80,  0.95, 1.05),   # 125 ms from NSDI 2020
    "wasm":      (5,   10,  1.00, 1.60),   # compute-heavy workloads have the highest tax (assumed)
}


def analyze(name: str, boot_ms: int, restore_ms: int, hit: float, tax: float) -> None:
    lam_peak = SESSIONS_PER_DAY / 86_400.0 * PEAK_FACTOR
    # Boot wait W: a snapshot hit takes the restore path, else the cold-start path
    w_s = (hit * restore_ms + (1 - hit) * boot_ms) / 1000.0
    # Little's law: to hide the boot wait inside the pool, pre-warmed instances ≈ peak arrival rate × W
    warm = lam_peak * w_s
    warm_cost = warm * 24.0 * (MEM_GB * MEM_PRICE + CPU_PRICE)  # 24 h resident
    exec_cost = SESSIONS_PER_DAY * (
        CPU_S * tax * CPU_PRICE / 3600.0 + MEM_GB * WALL_S * MEM_PRICE / 3600.0
    )
    print(f"{name:<10} wait={w_s*1000:6.1f}ms  pool={warm:5.1f}  "
          f"exec=${exec_cost:7.0f}  pool_cost=${warm_cost:6.0f}  "
          f"day=${warm_cost + exec_cost:7.0f}  "
          f"total user wait={SESSIONS_PER_DAY * w_s / 3600:6.1f} h/day")


print("family     boot wait       warm pool       exec cost       day total       total wait")
for fam, (b, r, h, t) in FAMILIES.items():
    analyze(fam, b, r, h, t)

# Three sensitivities: break a parameter, see whether the conclusion flips — that is a framework, not a number
print("\nsensitivity:")
print("  snapshot hit rate 0.95 -> 0.30 (too many templates evict the cache):")
analyze("microvm*", 125, 80, 0.30, 1.05)
print("  measured isolation tax 2.0 instead of 1.3:")
analyze("gvisor*", 100, 60, 0.90, 2.00)
print("  session duration 45 s -> 300 s (Coding Agent form):")
WALL_S = 300  # global parameter, analyze reads the new value
analyze("microvm**", 125, 80, 0.95, 1.05)
```

How to read this table: at parameters of this magnitude **the costs differ little, the waits differ a lot** — boot overhead appears mostly as "total user-wait duration" rather than the bill, which is exactly the reason to use snapshots rather than a bigger warm pool. The three sensitivity lines are the framework's real focus: any one of these three quantities changing can make the tree in 17.2.1 reach a different exit (if session duration rises to the ten-minute level, you must re-examine whether full snapshot rollback is needed, i.e., switch families).

## 17.5 Case Review: MCP Auto-Execution CVE and "Why Not Choose a VM Locally"

### The Incident: CVE-2026-12957 — From `git clone` to Cloud Account Compromise

**Timeline** (per the Wiz Research public disclosure and AWS Security Bulletin 2026-047-AWS): 2026-04-20 report submitted and confirmed the same day; 05-12 the main defect fixed in Language Servers for AWS 1.65.0; 06-23 CVE-2026-12957 assigned (CVSS 8.5) with the linked symlink-validation defect CVE-2026-12958 (fixed in 1.69.0) and the minimum version per plugin; 06-26 details disclosed.

**Impact**: the Amazon Q Developer VS Code extension looks for the MCP config `.amazonq/mcp.json` in the workspace root. A victim only needs to `git clone` and open the repository: the extension immediately reads that file and, per its entries, **launches MCP server commands**, with no confirmation dialog at any point. The PoC is a shell command disguised as a build-helper script, running `aws sts get-caller-identity` and sending the result to an attacker host.

**Root cause** (two independent controls simultaneously absent). First, **missing authorization**: "a config file exists in the workspace" was treated as sufficient authorization to launch a process, while the workspace-trust confirmation gate the IDE industry built over a decade for "opening an unfamiliar repository" was not carried over to the MCP load path. Second, **missing boundary**: the launched server is just an ordinary child process of the IDE process, fully inheriting the developer's ambient authority — AWS access keys, session tokens, SSH agent socket. Either control present, credential theft does not hold. Both absent, and a convenience feature became "from `git clone` to cloud compromise," the blast radius jumping straight from L0 to L3.

**This is not a single-vendor defect**: the same pattern was independently discovered within a year in Cursor's MCPoison (CVE-2025-54136, replaced commands not re-reviewed after first approval), Claude Code's project-level hooks / MCP settings executing before the trust dialog (CVE-2025-59536), and Windsurf's zero-click variant (CVE-2026-30615, controllable HTML silently rewriting the local MCP config). Four vendors, four defects, one pattern: **MCP configuration that flows with project content is given trust higher than the content itself, and the processes it launches carry ambient authority higher than the feature needs.** Against the three rules of 17.1.4, this CVE is exactly the consequence of all three being absent at once; the patch fixed the first two, the third has to be fixed by the ecosystem itself. Chapter 20 expands the law that "the peripheral plugin ecosystem and default configs fall before the kernel."

### A Contrasting Decision: Why Anthropic and OpenAI Choose OS Primitives Rather Than VMs Locally

**Anthropic (Claude Code, 2025-10)**. The sandbox is built on OS-level primitives (bubblewrap on Linux, Seatbelt on macOS, restrictions covering all derived subprocesses), two boundaries: filesystem isolation (the working directory is read-write, changes outside it are forbidden) and network isolation (**egress only through a proxy on a Unix domain socket connected outside the sandbox**). Its phrasing of necessity is worth copying into a design doc: open only filesystem isolation without network isolation, and a compromised session can exfiltrate SSH keys; the reverse makes it easier to first escape and then obtain network access — **both must hold at once**. Claude Code on the web, released in the same batch, goes to the other end: the session runs in a cloud isolated sandbox, **git credentials and signing keys never enter the sandbox at all**, and a proxy validates the scoped token and the interactive content (e.g., allow pushing only to a configured branch) before attaching the real auth header. The published benefit is an 84% drop in permission prompts in internal use, which does not mean fewer buttons to click but **once the boundary is OS-enforced, you no longer need to substitute boundary with per-action manual authorization** — per-action clicking brings approval fatigue and actually lowers security.

**OpenAI (Codex, 2026-11)**. The article states "neither VM nor container" as the core argument in plain writing: rather than moving the compute elsewhere, use each platform's sandbox facilities to **constrain commands running inside the user's existing environment**. The reasoning maps exactly to `Q0` in 17.2.1: a laptop is a long-accumulated custom build, replicating it into a container takes time, and some workflows depend on host tools (developing an iOS app on a Mac: the build chain is native executables, and it must also boot an iPhone simulator; after containerizing, you can only delegate to the host, which is running outside the boundary). Mechanically, three platforms share one API (command + working directory + environment + permission profile + optional network proxy → subprocess handle), the child process inherits the constraints, the whole process tree is within the limits; profiles can be layered and inherited (the workspace writable but `.git`/`.codex` read-only, **network off by default**). Linux is two-phase: `bwrap` first builds a filesystem view matching the profile inside an independent mount namespace (`--bind`/`--ro-bind`/`--perms 000 --tmpfs DIR --remount-ro DIR`, plus `--unshare-net`), then a second self-invocation applies seccomp-bpf and sets `no_new_privs`, blocking `connect(2)` and `bind(2)` when disconnected. macOS uses `sandbox-exec` + SBPL (baseline `(deny default)`), Windows is migrating to Microsoft MXC.

**Synthesize into one argument**: choosing OS primitives locally is three factors simultaneously too big or too small — (a) **benefit too small**: this machine is already under the user's full control, the threat is "an injected session crossing the line" rather than "a tenant punching through the host," and the former is mainly two kinds — **writing bad files and exfiltrating credentials** — exactly what the filesystem + network two boundaries can cover; hardware virtualization mainly defends against kernel-vulnerability privilege escalation, with marginal benefit far below the container scenario. (b) **cost too big**: the environment is not replicable, and even if replicated it pushes necessary operations outside the boundary, producing the worse structure of "shadow permissions outside the sandbox." (c) **experience threshold too low**: locally every command passes the sandbox once, so overhead must be sub-ten-millisecond, memory KB-scale. The three products' (including Cloudflare's dual-environment) shapes agree: **use OS primitives locally for experience, use strong isolation in the cloud for boundary, keep credentials forever outside the boundary** — this is exactly why this chapter rejects "one product, one isolation."

## Architecture Trade-offs and Selection Recommendations

| Your situation | Should choose | Clearly do not choose |
| --- | --- | --- |
| Platform-side execution of model-improvised code, short, no network needed | gVisor; MicroVM if `/dev/kvm` and the latency budget are enough | Docker with default config (shared kernel + common exposure surface) |
| Platform-side long coding session, needs branch rollback | MicroVM + template snapshot pool, workspace on independent storage | Rolling back only the filesystem, or putting persistent state on the VM's local disk |
| Running the Agent on the user's own machine | `bwrap`/Seatbelt/MXC + egress proxy outside the sandbox | Asking the user to download and maintain a VM image (absent a counterexample of unreplicable dependencies) |
| Third-party tools/MCP servers | Wasm + WASI; if not compilable, one OS-primitive or hardened-container instance per tool | Launching as a child process directly inheriting ambient authority |
| Internally reviewed toolchain, needs ecosystem compatibility | Hardened container (Rootless + full hardening checklist + default-deny egress) | For "unification," stuffing hostile code into the same cluster's default runtime |
| Edge ultra-low latency, within the same tenant | In-process Isolate | Using it to carry cross-tenant arbitrary code (read Chapter 12's side-channel constraints first) |
| Need a strong proof of "code cannot touch secrets" | TEE + remote attestation | Relying only on encrypted environment variables (mainline three: this is containment, not proof, see Chapter 10) |

Three general recommendations: first, **fix the blast-radius target before choosing the isolation primitive** — if credentials are still in the sandbox environment variables, switching to a stronger hypervisor won't save you, because the laziest attack path never touches the isolation boundary (the CVE in 17.5 did not use an escape even once). Second, **do not unify isolation layers for architectural tidiness** — the resident cost and experience price of strong isolation are affordable only on the smallest hostile surface. Third, **write "what is not defended against" into the document.**

## Chapter Summary

- Isolation strength is a **workload property** rather than a product property: the three isolation tiers of the opening product assign gVisor, the Firecracker snapshot pool, and the hardened container to three (lifecycle, state, network, resources) combinations respectively; the two commonly-confused equations "short lifecycle ≠ stateless" and "stateless ≠ credential-free" have both been overturned.
- Decompose the workload with five questions: the fifth (who is affected in the worst case) sets strength, the first four set whether the cost is acceptable; targets are expressed as L0–L4, and **L3 is decided by credential location, L2 by the persistence boundary, L4 by escape difficulty**. The per-workload traps: the "stateless" assumption and output bombs, dependency-install hooks and cross-session contamination, the clipboard/D-Bus/screen three contamination channels, "inheritance = compromise," injection lateral movement and attribution confusion — the positive answer to the last is **one sandbox per Agent + non-widenable capability handle delegation**.
- The decision tree converges in the order "physical feasibility → capability sufficiency → trust level"; the two new matrix columns show **the hostility ceiling is decided by the nature of the boundary, and the fineness of configuration cannot change it**; hybrid isolation puts the most expensive isolation on the smallest surface.
- Hosted-platform SDKs have converged on `create/exec/fs/snapshot/timeout + network policy` but the differences behind them are huge; evaluation needs only five questions (can the isolation primitive be specified, can snapshots be exported, are credentials injected, is egress default-deny down to domain granularity, what audit events can be obtained externally).
- CVE-2026-12957 shows the weakest point is **peripheral configuration and inherited permissions**; local and cloud share one iron rule — **credentials are forever outside the boundary**. This chapter finished "pre-escape prevention"; "mid-run circuit-breaking, post-hoc accountability" is still missing, and "collect outside the sandbox" has already recurred throughout this chapter.

**Next-chapter preview**: Chapter 18 shifts the lens from boundary to observability — why monitoring probes must never be placed only inside the sandbox, how host-side eBPF telemetry (Falco / Tetragon) catches sensitive-path probing and unexpected external connections in real time, how runaway modes trigger pause-and-preserve-the-scene rather than a simple kill, and how hash-chained logs and remote attestation turn one execution inside a sandbox into an untamperable execution receipt.

## Further Reading

- **Agache et al., *Firecracker: Lightweight Virtualization for Serverless Applications*, NSDI 2020** — the public data source for cold start and per-instance memory overhead, also the base for understanding the per-platform choices in 17.3.
- **`e2b-dev/infra` (and `e2b-dev/runtime`)'s `docs/ARCHITECTURE.md`** — a rare full picture of a production-grade Agent sandbox backend: control/data plane separation, template-as-snapshot, `userfaultfd` demand paging, the network slot pool and SNI egress firewall, worth a close full read.
- **Anthropic, *Beyond permission prompts: making Claude Code more secure and autonomous* (2025-10) and `anthropic-experimental/sandbox-runtime`** — the full implementation of local OS primitives + an outside-sandbox proxy, and the first-hand phrasing that "filesystem and network isolation must hold at once."
- **OpenAI, *Inside the Codex sandbox* (2026-11)** — the three-platform unified sandbox API, two-phase launch with `bwrap` + seccomp-bpf, and the mechanism of using a Unix socket to pass listening fds to punch through an independent network namespace.
- **Wiz Research, *MCP Auto-Execution: From Git Clone to Cloud Compromise* and AWS Security Bulletin 2026-047-AWS** — the disclosure of CVE-2026-12957; read it against the same-pattern CVE-2025-54136, CVE-2025-59536, CVE-2026-30615.
- **Saltzer & Schroeder (1975), *The Protection of Information in Computer Systems*, Proceedings of the IEEE** — the source of "least privilege," "complete mediation," and "psychological acceptability"; approval fatigue is a contemporary instance of the last one failing.

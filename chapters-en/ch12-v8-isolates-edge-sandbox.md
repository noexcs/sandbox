# Chapter 12: V8 Isolates and the Edge Function Sandbox

> **Learning objectives for this chapter**:
> 1. Explain the memory-isolation mechanism of the V8 Isolate and the four pillars of millisecond / sub-millisecond cold starts, and state precisely what it costs that this isolation boundary is drawn inside the engine rather than at the kernel boundary.
> 2. Reason out the blast radius of a shared process address space: JIT engine vulnerabilities and Spectre-class side channels, plus the design logic of the entire mitigation stack — frozen timers, dynamic process isolation, and trust sharding.
> 3. Reproduce the escape chain of Node.js's `vm` module, and rewrite an untrusted-code host with `worker_threads` + a message boundary + an egress allowlist.
> 4. Judge where the isolate family of sandboxes fits — and where it does not — for edge function and AI Agent workloads.

## 12.0 Opening: Why Not Containers

An HTTP request from a user in Tokyo arrives at the edge datacenter closest to that user. On this machine nearest the user, the platform must run a piece of JavaScript **written by another tenant**: it may rewrite one response header, it may do a single key-value lookup, it may just spend 200 microseconds validating a JWT. Do it the standard way — cold start (Cold Start) a Node.js process inside a container for this tenant — and even with snapshots and lazy image loading, scheduling to first byte takes tens to hundreds of milliseconds (see chapters 6, 9 and 14), while the code itself is worth 0.2 milliseconds. Density is the harsher problem: a single machine hosts tens of thousands of tenants, most of which see a handful of requests per second and, almost all of the time, have nothing to do at all. Keep one resident process per tenant and page tables, task structs, and runtime copies alone eat the machine alive.

Cloudflare Workers' answer is to pull the isolation boundary up from the operating system: several hundred or even a thousand tenants inside one process on one machine, where the boundary is not a process but a V8 isolate inside the JavaScript engine. The public comparison given in the official documentation is that starting an isolate is roughly a hundred times faster than cold-starting a Node process in a container/VM, with an order of magnitude less memory at startup; the Workers team's own post-mortems supply the other half — forcing "one process per tenant" inflates CPU overhead on the same machine by a factor of 10 with ease, and edge computing would then only be sellable to the few large customers who can afford it.

And so at the far-left end of the isolation spectrum (Isolation Spectrum, see chapter 1) there now stands an engineering marvel: **sub-millisecond tenant switching, thousands of tenants in a single process, per-request billing granularity**. Its Achilles' heel is equally conspicuous: all tenants' code shares one process address space, and what isolates them is neither hardware page tables nor separate kernels but V8 — a body of several million lines of C++ comprising a parser, an interpreter, a JIT compiler, and a garbage collector. Its correctness is the entire reason thousands of tenants never see one another. This chapter lifts the hood of that machine: 12.1 looks at how it isolates and how it is fast; 12.2 at the security debt a shared address space runs up and how it gets paid back line by line; 12.3 at the capability boundaries it was born with. The Lab reproduces "isolated but not secure" by hand in Node.js, and the case retrospective uses the real CVE-2020-6418 to answer one question — when the engine itself has a bug, what is left of an in-process sandbox.

## 12.1 In-Process Isolation

### 12.1.1 What's in an Isolate

V8's object model has two granularities. The coarse one is `v8::Isolate`: **a separate VM instance** — its own young/old generation heaps, its own garbage collector, its own handle system, its own compilation pipeline and code space. Multiple isolates can coexist inside one OS process, and the "isolate" in the name refers to the heap: GC needs no global lock, and heap corruption in one isolate does not naturally bleed through into a legitimate object in another. The fine one is `v8::Context`: one set of global objects plus one set of intrinsics — a realm in the spec's sense; many contexts can live in one isolate, each seeing its own `globalThis` and its own `Object`.

The crucial limitation has to be stated at the mechanism level: what an isolate guarantees is **zero mutual reachability at the JS object layer** — heap objects in different isolates share no references, and crossing over requires the host to implement serialization/cloning explicitly (the structured clone algorithm, structured clone); but an isolate **guarantees no boundary whatsoever at the virtual-memory layer**. The heap memory of every isolate in a process lives in one address space, mutually reachable within the width of a pointer. Which is why the engine's own documentation and its embedders have always used the same wording: an isolate is a memory isolation domain, **not a security boundary**. The moment the engine itself has a memory-corruption bug (type confusion, out-of-bounds read/write), the wall of the "isolated heap" is tissue paper to an attacker — and that is precisely the origin of the warning about the same engine's `vm` module in Node.js's official documentation (quoted verbatim in 12.4).

Line up the coordinate system against two close relatives:

- **Web Worker (browser)**: in Chromium a dedicated worker usually owns one thread and one isolate, and whether it shares a process with the page is decided by the Site Isolation policy — the process boundary is drawn where security requires it, the isolate boundary where the runtime requires it (see chapter 11).
- **Node.js `worker_threads`**: each Worker thread holds its own V8 isolate, shares no JS heap with the host thread, and communicates via message ports + structured clone; `resourceLimits` are the ceilings applied to that separate heap. Same process, same uid, same seccomp(2) filter — a thread gives you an isolate, not a kernel boundary.

| Granularity | What it isolates | What is still shared | Failure domain (reach of a single bug) | Switch / startup cost |
| :--- | :--- | :--- | :--- | :--- |
| V8 Context (realm) | One set of global and intrinsic objects | **The entire heap**, GC, the process | Almost no failure domain (objects on one heap can reach each other) | Microseconds |
| V8 isolate | Heap, GC, handles, code space | **The process virtual address space**, kernel resources | An engine memory-corruption bug → the whole process | Milliseconds (sub-millisecond with snapshot acceleration) |
| `worker_threads` | isolate + its own thread + stack | Process address space, uid, file descriptors | As above + the native layer (libuv / V8 C++) | Milliseconds |
| OS process | Virtual address space, page tables | The kernel, CPU caches, and (in the same container) everything else | Kernel bugs | Sub-millisecond to milliseconds (fork/exec and page-table costs) |

This table is the chapter's core tension: **going from the `worker_threads` row to the OS-process row buys an address-space boundary and pays several thousand times more user-mode/kernel-mode round trips per event**. The edge function bets that "the engine has been hammered enough"; the MicroVM bets that "hardware page tables don't have typos".

### 12.1.2 Sub-ms Start Pillars

"A hundred times faster than a container cold start" is not magic; each of the four pillars shaves the same stretch of startup path:

1. **The V8 startup snapshot.** Bootstrapping itself from source costs V8 tens of milliseconds — building builtins, built-in objects, and prototype chains. `mksnapshot` serializes "the heap as it looks once bootstrap is complete" into a binary blob at build time, and at run time the `v8::SnapshotCreator` path deserializes it directly, pushing the entire bootstrap cost into the build.
2. **Bytecode caching for user code.** A tenant's script is compiled into Ignition bytecode at deploy time and shipped alongside the code; when an isolate starts it deserializes rather than re-parsing and re-compiling, and TurboFan's machine-code optimization tiers up on its own according to heat inside the isolate — cold code never pays JIT's bill.
3. **Isolate hot residency and pooling.** After the last request, an isolate stays resident for a few seconds, during which a new request lands directly on a "hot" tenant — the overwhelming majority of production requests never experience a cold start at all; the runtime also maintains a pool of pre-built, pre-deserialized isolates, squeezing the occasional cold start under a millisecond.
4. **Request-level context switching.** Once an event arrives at an existing worker process, the host performs only a user-mode action like "switch to the target isolate, deliver the event" — no `fork(2)`/`execve(2)`, no page-table switch, no runtime image load. The official figure of a single core shuttling between thousands of tenants per second is exactly this scale of switch.

Incidentally, the same preemptibility (preemption) will come to the rescue again later: an isolate can be suspended, evicted, or migrated by the host at any moment to another process or another machine — a mobility bought by tenants voluntarily handing over control, and something containers and VMs cannot do anywhere near this cheaply.

### 12.1.3 workerd/Deno Perms

Talking only about isolation misses the other half of this family — their design for "what you may do" is as aggressive as their design for "what you cannot see". Start with Cloudflare's published architecture (the official blog post *Mitigating Spectre and Other Security Threats* and the official documentation's "Security model" page describe one and the same design):

**The API is the attack surface; subtraction is hardening.** Hosted Workers have no filesystem API — "no API means no access" — so tenant code cannot express the intent "read a file" even in its signatures. Storage and messaging services like KV/R2/D1/Queues are injected as **bindings**: the host hangs a set of capability objects (capability handles) onto the `env` argument of `fetch(request, env, ctx)`, every read or write of storage a tenant performs is a method call on an opaque handle, and underneath it travels over Cap'n Proto RPC — an RPC protocol whose native first-class citizens are capability objects — to a service process **outside the sandbox** process. This is the industrial specimen of chapter 1's capability-security throughline: capabilities are wired in precisely at deploy time, and at run time they cannot be enumerated, forged, or escalated.

**Truth lives outside the sandbox process.** A supervisor process supplies code and keys, per key: a worker process receives the decryption key for a Worker's code only when a request for that Worker arrives, and fetches the code with that key; it cannot enumerate which other tenants live on the machine, much less ask for the TLS private key of this tenant's HTTPS traffic — the private key terminates in the inbound proxy outside the runtime and never enters the executing process. Egress works the same way: there is no socket API, outbound HTTP is handed to a local egress proxy, which validates that the destination is the public internet or the tenant's own origin — private networks and the metadata service (IMDS) are stopped at the first hop (chapter 15 covers the egress boundary in full).

**Then wrap the outside with the OS as a backstop.** A worker process starts up and, **before any isolate loads**, welds itself shut with Linux namespaces and seccomp(2): an empty mount namespace, every filesystem-related system call blocked, the network stack forbidden, with nothing left but UNIX domain sockets for talking to processes on the same machine. The official write-up points out that this goes further than a container engine can: a container cannot delete the filesystem entirely, because `exec()` still has to load the program from disk; here the "guest" is not a native binary and the runtime image was loaded long ago (see chapters 3 and 4 for the primitives). On top of that there is trust sharding (cordon): several groups of runtime instances run on one machine, and free-plan and enterprise tenants never enter the same process — defense in depth held in reserve for the assumption "V8 has a zero-day". A Worker that a debugger attaches to is moved into its own process plus a process-level sandbox, for a refreshingly frank reason: the debugger protocol was historically built for the browser alone and has had less audit than the rest of V8.

Deno is another vehicle on the same spectrum: it is built on a V8 isolate too, but it hands the code the full "browser + Node" class of system APIs, so the permission layer moves from "no API" to "API present, Default-Deny":

```bash
# Deny everything by default; grant capabilities one at a time, down to host and path
deno run --allow-net=api.example.com:443 --allow-read=/etc/hosts bot.ts

# Or revoke precisely in the reverse direction
deno run --allow-read --deny-read=/etc/shadow tool.ts
```

Mechanically, the permission check is **not in the JS layer**: a call like `Deno.readFile` crosses the JS/Rust boundary into an op in the embedder layer, which first rules against a permission descriptor (a shape like `{ name: "read", path: "/etc/hosts" }`) and only then performs the real system call — there is no `process`/`require` on the JS side that could "check for itself", so there is nothing to forge either. The evolutionary track is a clear permissions paradigm shift (chapter 1's throughline two): 1.x relied on explicit CLI flags, coarse-grained through fine-grained arguments; 2.x promoted the `Deno.permissions` programmatic API (`query`/`request`/`revoke`/`check`), making permission descriptors first-class objects that can be queried at run time and voluntarily given up — a library can "declare what it needs and ask for it on demand", which is exactly the implementation shape of POLA and of the anti-Confused Deputy pattern. But see clearly what this permission layer blocks: **out-of-scope intent**; it does not block **kernel vulnerabilities or in-process memory corruption** — a Deno process still runs on the host, and hosting untrusted code in production still needs a namespace/seccomp or gVisor wrapper on the outside (chapters 4 and 7).

```d2
# Edge runtime: one process, multi-tenant isolates + lockdown
direction: down

host: Host\nprimitive backstop {
  grid-columns: 1
  inp: Inbound proxy\nTLS termination
  sandbox: Runtime sandbox lockdown, N isolates {
    grid-columns: 1
    style.stroke: "#2563EB"
    style.stroke-dash: 4
    style.stroke-width: 2
    l2: namespaces+seccomp\nempty fs, no network
    i1: Isolate tenant A\ncapability handles
    i2: Isolate tenant B, suspect\ncan be migrated out
  }
  out: supervisor+egress proxy\nserve code, default-deny
}

inp -> sandbox: event delivery
sandbox -> out: Cap'n Proto, UDS
```

One-sentence summary of the layering: **the isolate handles "cannot see", permissions and bindings handle "cannot do", and namespace/seccomp handle "dying badly when you cannot do it and do it anyway".**

## 12.2 Security at Extreme Density

### 12.2.1 Engine Bug = Escape

Read the 12.1.1 table backwards and you have the threat model: the isolation boundary is drawn inside the engine, so the Trusted Computing Base (TCB) is drawn inside the engine too — parser, regexp engine, interpreter, both JITs, concurrent GC, all of it lying directly behind the attack surface. One type confusion is enough: forge an object reference → arbitrary read/write → every tenant's heap in the whole process, and every capability handle the host injected. No kernel has your back; an in-process sandbox's power to contain a memory-corruption vulnerability is **strictly zero**.

The two sides of this bet. The good side: V8 is probably the most aggressively fuzzed (fuzzing) and most richly bountied "sandbox" in history — the Chrome security team and Pwn2Own-grade opposition have been grinding on it for years, and five-figure-dollar escape bounties bring well-intentioned researchers to the scene before the underground does. The bad side: vulnerabilities will be found regardless, so security converges into a **patch gap race** — the time from a public fix to full coverage of the production fleet. In recent years Chrome has kept compressing that gap from public patch to production coverage (the public figure is on the order of two weeks); Workers, controlling every machine directly with fully automated build and release, puts its public figure under 24 hours. Note the subject here: the security control is not some mechanism, it is **the release pipeline itself** — which is also "containment vs. proof" (throughline three) in its in-process variant: since an engine bug cannot be contained, all you can prove is "I patch faster than you exploit".

The platform keeps an elastic muscle in reserve as well: isolates are preemptible, and a suspicious tenant — one that trips resource limits, gets flagged by a detector, or simply behaves oddly — is evicted immediately or moved into a dedicated process. 12.2.2 shows more systematic uses of this.

### 12.2.2 Spectre Next Door

Spectre-class attacks make the CPU act first and report later, using sensitive data for speculative computation before a branch misprediction is caught; after the rollback the traces — mostly cache state — remain in the microarchitecture and are read out through a timing side channel. For every multi-tenant platform this is a bill, but the in-process isolate is in the worst position of all: cross-tenant data **lives inside the same process virtual address space (each still in its own isolate heap)**, so for an attacker to "reach" a neighbor's bytes it only has to fool the engine's bounds checks — no, it does not even need to, because speculative execution can reach past the bounds check itself to addresses that were already in range. There is no page-table boundary inside a process, and that is what makes a cross-isolate-heap attack possible. Page-table protection, KPTI, microcode patches and the rest of the process/VM-level remedies are useless here, because the neighbor is not across the wall at all. The V8 team's public position is blunt: the engine cannot defend itself against Spectre (the v8.dev Spectre series and arXiv:1902.05178).

The Workers strategy is worth copying down layer by layer; it is a textbook of **cascading slow-downs**: **the goal is never to kill the attack, only to slow it until detectors can react and reaction mechanisms can stack up**.

- **Layer 0: no native code is accepted.** Only JS and Wasm are accepted, recompiled into machine code twice over by the host. This layer by itself does not stop Spectre, but it determines how much freedom remains later: accept native binaries and you can neither forbid instructions like `CLFLUSH`, which exist almost solely for side channels, nor remove high-resolution timers (that would break half the software ecosystem). An intermediate representation means the host retains final say over the execution process.
- **Layer 1: confiscate the local clock.** `Date.now()` does not return the current time but **the moment the last I/O arrived**, and it stays frozen while code executes; no high-resolution monotonic timer is provided at all; threads and `SharedArrayBuffer` are forbidden — thread races can be turned into a home-made timer, so no threads. The attack in 12.4 — "run a million speculative reads and then time it" — has no stopwatch here at all. Cloudflare stresses that this design landed in mid-2017, before Spectre was published, and defended against timing side channels in general.
- **Layer 2: remote timing + detection + Dynamic Process Isolation (DyPris).** No local clock, but a client can still time responses and use statistics to average out the noise — slow, but theoretically not dead. So when an attack is forced to crawl on the scale of hours and days, it instead shows up in behavioral signatures: a Spectre payload produces an abnormally high branch-misprediction rate, and that class of signature can be sampled at very low cost from CPU performance counters. Workers partnered with TU Graz — where Spectre's co-discoverers work — to ship dynamic process isolation: performance counters flag Workers that "look like an attack" (and incidentally any heavyweight tenant causing high-CPU events, whose isolation was already cheap at the margin), and move their isolate into a dedicated process — from that moment on, OS-level Spectre mitigations apply to it again. False positives are harmless: a normal application merely pays a little extra process overhead.
- **Layer 3: day-scale reshuffling.** The entire runtime restarts daily, reshuffling every object on the heap — including the location of any key worth stealing; tenants are periodically reshuffled across machines and across cordons, cutting the window of "living next to a high-value neighbor" into fragments. Once an attack is slow enough to be measured in days, these cheap daily actions become the defense themselves.

```d2
# Same-process side-channel detection and migration (sequence -> layered digraph)
direction: down

a: Malicious tenant isolate
r: Runtime, same process
o: Observation and scheduling layer

a -> a: speculative read of\nneighbor memory\ncache residue
a -> r: request egress\nextract bits
o -> o: counter anomaly -> DyPrIs\ndaily restart, key reshuffle
o -> r: migrate out -> dedicated\nprocess-level sandbox
```

In 2021 Cloudflare brought DyPrIs into production based on its assessment of remote-timing attacks; in 2026 academia proposed "Remote-Timer-as-a-Service" (arXiv:2608.17043), re-measuring how far an attacker can lean on third-party services to reduce remote-timing noise, and Cloudflare promptly published a retrospective examining how well its existing lines hold up — both sides of the offense-defense are still updating, and there is no "fixed". Compare the browser in chapter 11: Chrome cannot confiscate high-resolution clocks (the Web-compatibility baggage), so it can only take the other road of Site Isolation + timing quantization (clamped to the hundreds-of-microseconds range) + in-engine barriers; Workers can take the timer off the API surface entirely, because it is a greenfield platform. **Being able to define the API surface is the biggest structural dividend of an in-process sandbox.**

### 12.2.3 Isolate Memory Hard Limits: Three Ledgers — Heap, External, and Linear Memory

12.1.1 says an isolate isolates "the heap", but "the heap limit" and "how much memory this tenant can occupy at most" are two different questions. Lay out the ledgers, and there are at least three:

1. **V8 heap.** The young generation, old generation, and code space each have their own accounting. `--max-old-space-size` constrains the old generation (`--max-semi-space-size` constrains the young generation's semi-space), and the embedding layer has equivalent parameters when creating an isolate (such as `worker_threads`' `resourceLimits.maxOldGenerationSizeMb`). This is the only one of the three ledgers the engine actively enforces.
2. **Off-heap memory (external memory).** The backing stores of `ArrayBuffer`/`SharedArrayBuffer`, Wasm linear memory, Node's `Buffer` pool, external strings, embedder objects, and the like are usually allocated directly by `ArrayBufferAllocator` or `mmap`. The engine counts them as "external memory" to heuristically trigger GC (the embedding layer can report via V8's external-memory accounting interface), but **by default they are not folded into the heap limit, nor does it refuse allocation as the limit approaches**.
3. **Runtime metadata.** JIT code pages (code range), compilation intermediates, type feedback and inline caches, handle tables, GC metadata, and each isolate's fixed base. They exist for real in the process RSS, yet do not scale visibly and linearly with the number of JS objects.

Wasm linear memory is the item easiest to get wrong. The engine reserves a large virtual-address range for each memory (on the order of GiB at the upper bound), using guard pages + bounds checks so an out-of-bounds access traps, but only touched pages commit into RSS; `memory.grow` merely marks more pages as committable. So "virtual reservation" and "actual occupancy" can differ by orders of magnitude, and billing and limits must look at committed page count or the `maximum` parameter, not at JS heap statistics. Likewise, the machine code TurboFan compiles for hot functions lands in code space (also off-heap, with its own code range limit): a tenant with a "tiny heap" can simultaneously own a large pile of machine code and a large pile of ArrayBuffers, while the heap metric looks harmless.

**Why the heap limit is not the container memory limit**, in one sentence: `--max-old-space-size` only counts the old generation. A tenant hangs several GB of ArrayBuffers on a few dozen JS objects; heap occupancy is only KB-scale, while process RSS climbs by several GB. Neighbors in the same process, host memory pressure, and the cgroup's OOM killer all see it — only V8's heap limit does not. Exceeding the cgroup kills the entire process without distinguishing who caused it — the most typical "collective punishment" of in-process multi-tenancy. So the embedding layer must account for off-heap memory itself (count at the allocator or API entry, capping total `ArrayBuffer` bytes, maximum Wasm memory pages, and allocation rate), and leave the cgroup-level cap as the final backstop. Qualitatively: the in-heap limit is responsible for "letting one tenant fail gracefully", the process/cgroup limit for "keeping failure from spilling over" — both are indispensable.

**What happens when approaching and crossing the limit**:

- **Approaching the heap limit**: the engine raises GC frequency and intensity (more frequent incremental marking, more aggressive compaction) in exchange for space, showing up as a sudden drop in tenant throughput and tail-latency jitter — a "noisy neighbor" competes not only for CPU but also for GC and memory bandwidth. If still insufficient, heap OOM. By default a single isolate's OOM is a **fatal error** rather than a catchable JS exception; if the embedder leaves it undefended, the whole process exits together. The engineering practice is to hook a "near heap limit" callback, or set a hard limit when creating the isolate: on exceeding it, terminate that isolate, release the heap, and make only that one tenant fail. `worker_threads`' `resourceLimits` reporting an over-limit through the worker's `error` event (`ERR_WORKER_OUT_OF_MEMORY`) to the host while the main thread stays alive is exactly this pattern embodied in Node.
- **Exceeding off-heap**: the engine has no synchronous hard signal to rely on, and can only refuse at the allocation entry by the embedding layer (throw / return failure), otherwise one has to wait for cgroup OOM. This is also why hosted platforms put a layer of their own allocator accounting in the runtime instead of trusting only `--max-old-space-size`.
- **Reclamation and reuse**: evicting an isolate destroys its heap, code space, external backing stores, and Wasm mappings — large mappings are returned relatively quickly with `munmap`, small-block allocators may retain fragmentation; the next tenant is freshly created from a snapshot or taken from a pool. Destruction cost grows with the object graph (qualitative), so platforms prefer "per-tenant cumulative cap + rebuild after eviction" rather than frequently recycling hot isolates. Process-level residue (allocator fragmentation, leaked native handles, code pages) cannot be cleared by destroying an isolate, which is why the whole-process periodic restart and cross-machine reshuffling of 12.2.2 are needed.

Fencing memory has at least four levels: per-event temporary buffer cap → per-tenant cumulative (heap + external) cap → process cgroup cap → eviction/migration triggered by a host watermark. The first two levels decide "who dies", the last two decide "the death stays controlled". Crossing the first two should go through backpressure (reject new events, return 503), not wait for OOM to happen.

### 12.2.4 Microtask Queue and Time Slice: The Boundary of Cooperative Preemption

The event loop's unit of scheduling is the "task": one macrotask (an I/O callback, a timer, a new request) runs synchronously to completion, then a microtask checkpoint happens — draining the **entire** microtask queue of the current round (Promise reactions, `queueMicrotask`; in Node, the `process.nextTick` queue still runs ahead of Promise microtasks) — before the next task is taken. The key is in the word "drain":

```js
// Microtask self-renewal: the queue never drains, the event loop can never take the next task
function spin() {
  Promise.resolve().then(spin);   // each then appends a new microtask
}
spin();
setTimeout(() => console.log('never prints'), 0);
```

This code has no `while (true)` and looks like it "yielded" — it does yield the synchronous stack, but not **control**: there is no I/O wait, no new task, and other tenants on the same thread queue behind the same loop. `await` does not solve it automatically either: `await` on an already-resolved value likewise just puts the continuation onto the microtask queue, and recursive `await` starves just the same. So "asynchronous" does not equal "preemptible".

This also explains why this chapter keeps saying long CPU tasks belong elsewhere: this isolation is **cooperative**, and the runtime regains control only at yield points (task boundaries, explicit yields, interrupt checkpoints). Long synchronous loops, large regex backtracking, giant `JSON.parse`, synchronous encryption, and Wasm compute loops do not yield. V8 provides an embedding interface to request termination of execution across threads (of the `TerminateExecution` kind), which the runtime answers at interrupt checkpoints; but the interrupt arrives asynchronously, and native code or a loop that has not reached a checkpoint may delay the response (qualitative). Once terminated by a timeout, an isolate cannot "pause and resume in place" — heap state may be cut at an arbitrary instruction, and the safe move is to discard and rebuild from a snapshot, which is why platforms destroy an isolate on timeout rather than suspend it.

So the real meaning of "time slice" in the in-process model is **the CPU-time budget per event**, not thread-level preemptive time-slice round-robin. Billing and limiting by CPU time (rather than wall clock) makes sense: wall clock includes waiting on `await` I/O, which should not be charged to the tenant; the watchdog accumulates only the CPU usage while the isolate is actually executing, and terminates it on exceeding the budget. The trade-off is clear (qualitative comparison): a small budget gives better fairness and tail latency and smaller impact from a single bad tenant, but raises the cost of switching, GC scheduling, and batch amortization; a large budget gives good throughput and amortization, but makes same-thread neighbors queue behind. The remedy is not to squeeze the budget to the limit but to work at the architecture layer: if several tenants share one event loop/thread, give them stricter per-event budgets and terminate heavy tenants first on timeout; move persistently CPU-hungry heavy tenants out of the shared process (the same mechanism as DyPrIs in 12.2.2); give tenants explicit yield points at the language layer (streaming chunks, `await` waiting on real I/O, a cooperative scheduling API). But in the end one must assume tenants will cheat — without an external watchdog, cooperative isolation is only a gentleman's agreement.

### 12.2.5 The Engineering Bill for Timer Degradation: Compatibility, Attack Cost, and Detection

12.2.2 already laid out the layers of cascading slowdowns; here we account for "confiscating the local clock" on its own: it simultaneously raises attack cost, improves detectability, and breaks a batch of ordinary software.

**Attack-side gain (mechanism level).** The core primitive of a local side-channel attack is "measure the time difference between a cache hit and miss, repeat for many rounds and take statistics" (Flush+Reload and the like). A high-resolution monotonic clock, plus `SharedArrayBuffer` threads letting one run victim code and the measuring thread concurrently, reduces each bit to millisecond-scale local sampling. Freezing `Date.now()`, removing `performance.now()`, and forbidding threads and `SharedArrayBuffer` removes the stopwatch and the amplifier at the same time: the attacker is forced back to full remote statistics — a request's server-side processing time must cross network jitter, scheduling, and other tenants' noise, each bit requires massive repetition, and the attack pace is dragged from seconds to hours/days. And a slowed attack is exactly what exposes it to detectable behavioral signatures (layer 2 of 12.2.2), so "timer degradation" and "detection + dynamic isolation + reshuffling" must work together; no single layer suffices.

**The compatibility bill** — every item below is something ordinary code really trips over:

- **Logs and metrics**: `Date.now()` does not move within a single event, so multiple log lines of the same request share a timestamp, and sorting by time, deduplication, and elapsed-time calculation all distort.
- **Time-branching business logic**: TTL/cache expiration, rate-limit windows, backoff retries, JWT `exp` freshness checks, lease renewal — with the clock frozen inside an event, polling/backoff loops may never exit or immediately consider things expired.
- **Observability and benchmarking**: performance libraries, APM, and micro-benchmarks relying on `performance.now()` cannot measure function duration; the platform can only substitute CPU-usage-type metrics, and it is better to guarantee the API "exists but is coarse-grained" — throwing `ReferenceError` is worse than returning a coarse-grained value.
- **Timed scheduling**: `setTimeout`'s precision stacked with "does not advance within an event" means precise-interval tasks can only wait across events.
- **The ecosystem binary cliff reappears**: pure-JS libraries that unconditionally call high-resolution timers either go through platform shims on Workers or fail outright; library authors should make the clock an injectable dependency.

Why browsers cannot copy this wholesale: `performance.now()`, `Date.now()`, and `SharedArrayBuffer` have a large base of existing sites and third-party scripts depending on them, and removing them would break Web compatibility — browsers are not greenfield platforms. So Chrome's road is to **keep the API, quantize the precision** (timer resolution clamped to coarse granularity, `SharedArrayBuffer` re-opened only for cross-origin-isolated documents), with the main line of defense on Site Isolation — pages from different sites go into different processes, and the process boundary brings page tables and hardware mitigations back into force; timing quantization only serves to raise attack cost and narrow the usable time window. Workers can delete the timer from the API surface entirely, which is the other side of the "can define the API surface" dividend: freedom comes from being able to afford ecosystem breakage.

**Trade-off table (qualitative comparison, not measured data)**:

| Measure | Compatibility cost | Attack cost | Detectability | Residual risk |
| :--- | :--- | :--- | :--- | :--- |
| Freeze `Date.now()`, remove high-resolution monotonic clock | High: logs/cache/JWT/perf libraries need a platform time source | High: loses local timing, only remote statistics remain | Medium: remote amplification yields many samples, easier statistical detection | Remote timing still works; time still advances across requests |
| Forbid threads and `SharedArrayBuffer` | Medium: concurrency libraries, high-throughput computation need chunking/multiple isolates | High: loses the concurrency amplifier and race timing | Low: directly unavailable | In-thread cache side channels still exist |
| Remote timing amplification (response-latency statistics) | None (transparent to tenants) | Medium: per-bit cost depends on network noise | High: long-duration, high-frequency querying stands out | Third-party services can reduce noise (Remote-Timer-as-a-Service) |
| Performance-counter detection + migration to a dedicated process | Low: normal tenants only pay process overhead | High: triggering loses shared-address-space neighbors | Very high: hardware features directly observable | False positives; counter virtualization differs by environment |
| Day-scale restart / cross-machine reshuffling | Low: cold-start cost, cache invalidation | Medium: windows for keys and object locations are fragmented | None | A small leak can still complete within the window |
| Browser-style timing quantization + Site Isolation | Low (backward compatible) | Medium: raises the local timing bar | Low | Under cross-origin isolation `SharedArrayBuffer` restores the amplifier |
| Keep timers, rely only on process/kernel boundaries | None | Low (in-process attack feasible) | Relies on external detection | Not applicable to the in-process isolate scenario |

Engineering advice: security-related "now" (expiration, rate limiting, leases) should be provided by host capabilities (isomorphic to the bindings of 12.1.3); do not press the judgment onto the tenant process's `Date.now()`. On the platform side, implement time APIs as "present but coarse-grained" rather than removing them outright, unless ecosystem breakage is explicitly accepted; expose "the arrival timestamp of this request" to tenants as part of the request context. Finally, do not be comforted by "degraded": timing side channels have only had their cost raised, Spectre's local cache channel remains, and cross-tenant data still sits in one address space — measurement-type mitigations must be stacked with process isolation (Chapter 11's Site Isolation / this section's DyPrIs); timers alone are never a security boundary.

## 12.3 Capability Boundaries

The boundaries derive directly from the mechanisms; no list needs to be memorized:

**A good fit** — short-lived JS/TS, request-level API glue (authentication, response rewriting, A/B routing, edge rendering), WebAssembly compute units, event-driven storage reads and writes. The reasons: the event-driven model is isomorphic with an isolate's residency/switching/eviction machinery; Web standard API signatures natively express no filesystem, child process, or raw socket, so the code has "no dependency to declare" from the source; a pure-JS dependency tree costs only deserialization at cold start, with no image layers.

**A bad fit** — anything that must touch native code, and anything long or heavy:

- **Native extensions**: Node's `.node` files (N-API/C++ addons — image processing, cryptographic acceleration, database drivers) are native dynamic libraries loaded into the process, which collides head-on with the premise "no third-party code beyond JS and the engine", and the platform offers no `dlopen`-style API either.
- **Long CPU tasks**: the platform sets hard caps on per-event CPU time and wall clock (see the official limits page); the design premise is "events are brief and can be preempted at any time"; batch processing belongs to the world of chapters 9 and 16.
- **System dependencies**: child processes, files, non-HTTP protocols, arbitrary Linux binaries — not "restricted", absent.

**JS ecosystem coverage** is this family's underrated selection dimension and deserves its own paragraph: npm's pure-JS packages (isomorphic utility libraries, frameworks, vendor SDKs) migrate at nearly zero cost, and compatibility layers (such as Workers' `nodejs_compat`) shim a large share of Node-idiomatic APIs; but the moment a dependency tree touches a native addon — not rare among image/video, native cryptography, or syscall bindings — coverage drops from "nearly everything" to "zero", with no middle ground at all. That is a binary-cliff coverage profile; by contrast the Wasm family covers "Rust/C/C++ willing to compile to the target format" well and covers "an off-the-shelf Linux binary" with zero (chapter 13), while the container/VM family is a different kind of zero-cost total coverage. The full comparison table sits in the next section, with its figures aligned to appendix A.

## 12.4 Lab: Isolated but Not Secure

Environment: Node.js ≥ 22.13 (`--permission` was promoted there; earlier versions only have `--experimental-permission`). This chapter's output was captured on v26; either macOS or Linux works, and no root is required. The three experiments build isolation strength rung by rung: a `vm` context → a `worker_threads`-owned isolate → `--permission` run-time default-deny.

### 12.4.1 vm: Real Isolation

The original wording at the very top of Node's official `vm` module documentation: **"The `node:vm` module is not a security mechanism. Do not use it to run untrusted code."** Below we reproduce why — not to endorse it, but to get the evidence.

```js
// lab1_vm_escape.js —— Node vm module: the isolation is real, the security is not
'use strict';
const vm = require('node:vm');

// Plant a secret in the main process that "the sandbox should not see"
process.env.LAB_SECRET = 'db-password-123456';

// [1] Naive expectation: no process in the new context
console.log('[1] inside sandbox typeof process =', vm.runInNewContext('typeof process'));

// [2] Classic escape: the sandbox is a plain object literal from the host realm
//     this.constructor -> host realm's Object -> .constructor -> host Function
//     Function("return process") compiles in the host realm, scope chain reaches process
const escaped = vm.runInNewContext(
  'this.constructor.constructor("return process")().env.LAB_SECRET',
  { /* the "empty room" you thought you had */ });
console.log('[2] secret read after escape =', escaped);

// [3] Switch to a null-prototype sandbox and this chain breaks……
const nullBox = Object.create(null);
vm.createContext(nullBox);
try {
  vm.runInContext('this.constructor.constructor("return process")()', nullBox);
  console.log('[3] still escaped');
} catch (e) { console.log('[3] chain blocked:', e.message); }

// [4] ……but leak any host function (even one console.log) and the door reopens
nullBox.log = console.log; // a contextified property becomes a sandbox global directly
try {
  const secret = vm.runInContext(
    'log.constructor.constructor("return process")().env.LAB_SECRET', nullBox);
  console.log('[4] escaped via host function, secret =', secret);
} catch (e) { console.log('[4] threw:', e.message); }
```

```bash
$ node lab1_vm_escape.js
[1] inside sandbox typeof process = undefined
[2] secret read after escape = db-password-123456
[3] chain blocked: process is not defined
[4] escaped via host function, secret = db-password-123456
```

Checking the mechanism claim by claim: `[1]` shows the context really does swap out the globals — `process` does not exist inside the sandbox; `[2]` shows that a different door handle is enough — the sandbox passed to `vm.runInNewContext` defaults to a `{}` **created in the host realm**, contextify only adds a mirror on top of it, and global property lookup walks this object's prototype chain into the **host realm**'s `Object.prototype`, so the `Function` obtained via `constructor.constructor(...)` compiles and executes in the host realm, with `process` sitting plainly in scope on its scope chain; `[3]` shows that switching to `Object.create(null)` breaks the chain — note that this seals only **this one** chain; `[4]` puts any host function (in the example just a `console.log`) into the sandbox and the realm boundary becomes transparent again in an instant — a function object carries everything about the realm it was born in. Historically there was an even lazier door: older Node hung the C++ builtin entry point `process.binding()` directly on the object graph (now deprecated, but still callable on v26 where these experiments run; see Node's deprecation list, DEP0111). The conclusion matches the documentation: what `vm` gives you is **execution-context management**, not a sandbox; the escape chain needs no memory corruption, a single property lookup suffices — ten thousand times cheaper than the engine vulnerability in 12.5.

### 12.4.2 worker_threads Boundary

The posture one rung above `vm` is "no shared heap, only messages", with the egress decision pulled outside the sandbox into the host — but `[C]` below immediately slaps that: this is still only **reducing the attack surface**, and it cannot give **least privilege**.

```js
// lab2_worker_host.js —— host: worker_threads + explicit message boundary + egress allowlist
'use strict';
const path = require('node:path');
const { Worker } = require('node:worker_threads');

process.env.LAB_SECRET = 'db-password-123456';        // host-side secret: [C] below checks whether it leaks
const ALLOWED_HOSTS = new Set(['example.com']);       // egress allowlist injected at deploy time

function runUntrusted(code) {
  return new Promise((resolve, reject) => {
    const w = new Worker(path.join(__dirname, 'lab2_worker_sandbox.js'), {
      // Heap cap: pressures the V8 heap only, cannot govern ArrayBuffer/native resources, and is no permission boundary
      resourceLimits: { maxOldGenerationSizeMb: 32 },
      workerData: { code },
      stdout: true, stderr: true,
    });
    const timer = setTimeout(() => { w.terminate(); reject(new Error('timed out, worker reclaimed')); }, 2000);
    w.on('message', (msg) => {
      if (msg.type === 'fetch') {                     // only governs egress "requested via host"
        if (!ALLOWED_HOSTS.has(msg.host)) {
          w.postMessage({ type: 'fetch-result', error: `egress denied: ${msg.host} not in allowlist` });
        } else {
          w.postMessage({ type: 'fetch-result', body: `[simulated] data fetched from ${msg.host}` });
        }
        return;
      }
      clearTimeout(timer); w.terminate(); resolve(msg);
    });
    w.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

(async () => {
  // The hosted "tenant code". The message boundary only blocks the "requested via host" route;
  // the tenant code still runs in the Worker's own global scope, where process is within arm's reach.
  const evil = `const r = await host.fetch('internal-admin.corp'); return r;`;
  console.log('[A] via host, malicious host:', JSON.stringify(await runUntrusted(evil)));
  const good = `const r = await host.fetch('example.com'); return r;`;
  console.log('[B] via host, allowlisted host:', JSON.stringify(await runUntrusted(good)));

  // [C] the tenant ignores the host and reaches straight for process in the Worker global: the allowlist is moot
  const bypass = `return {
    envSecret: process.env.LAB_SECRET,
    fsReachable: !!process.getBuiltinModule('node:fs').existsSync('/etc/hosts'),
  };`;
  console.log('[C] bypassing host, grabbing process =', JSON.stringify(await runUntrusted(bypass)));
})();
```

```js
// lab2_worker_sandbox.js —— sandbox side: its own V8 isolate, no shared JS heap with the host
'use strict';
const { workerData, parentPort } = require('node:worker_threads');

const host = {
  fetch(hostName) {                                   // capability handle: nothing but a message post
    return new Promise((resolve) => {
      parentPort.postMessage({ type: 'fetch', host: hostName });
      parentPort.once('message', (m) => resolve(m));  // wait for the host to reply
    });
  },
};

(async () => {
  // The tenant code is wrapped in a strict-mode async function. Honestly: new Function evaluates the
  // function body in the Worker's own global scope, and the scope chain is not truncated by the host
  // parameter — the Worker global has process, so the tenant can route around host and call
  // process.getBuiltinModule('node:fs') directly.
  const fn = new Function('host', `"use strict"; return (async () => { ${workerData.code} })();`);
  try {
    parentPort.postMessage({ type: 'result', ok: true, result: await fn(host) });
  } catch (e) {
    parentPort.postMessage({ type: 'result', ok: false, error: e.message });
  }
})();
```

```bash
$ node lab2_worker_host.js
[A] via host, malicious host: {"type":"result","ok":true,"result":{"type":"fetch-result","error":"egress denied: internal-admin.corp not in allowlist"}}
[B] via host, allowlisted host: {"type":"result","ok":true,"result":{"type":"fetch-result","body":"[simulated] data fetched from example.com"}}
[C] bypassing host, grabbing process = {"type":"result","ok":true,"result":{"envSecret":"db-password-123456","fsReachable":true}}
```

Set against 12.1.3, in `[A]`/`[B]` the message boundary really does block the "property chain" route of 12.4.1: `fetch` is nothing but a message post, the egress ruling happens outside the sandbox, `resourceLimits` and the timeout correspond to the platform's hard CPU/memory caps, and structured clone moves only **values** — it never hands a host function or object in — so the tenant never obtains the **host realm**'s `Object`/`Function` and that constructor chain has nothing to stand on. But `[C]` immediately punctures the "capability sandbox" illusion: tenant code runs in the Worker's own global scope, where there is a `process` of its own — `process.env` is a copy of the host environment (`LAB_SECRET` reads straight out), `process.getBuiltinModule('node:fs')` returns the real `fs`, and the uid and seccomp domain are identical to the host's. The allowlist governs only traffic that goes "requested via host"; the tenant reaches past it with one hand. **That is exactly why Node's official documentation never lists `worker_threads` as a security mechanism: it eliminates realm-level property-chain escapes but cannot provide resource-level least privilege.** To actually host untrusted code you must stack 12.4.3's `--permission` outside it — measured, with it enabled the `fs` call in `[C]` throws `ERR_ACCESS_DENIED` (note that `--permission` does not govern `process.env` either, as it has no env permission token) — or, more thoroughly, go straight to a process/OS boundary. Bugs in libuv and the native layer still share this address-space layer, and starting from `[C]` you do not even need to assume the engine has a bug: one `getBuiltinModule` is enough.

### 12.4.3 Run-Time Default-Deny

Node has offered a permission model since v18.17/v20 behind `--experimental-permission`, promoted to `--permission` in v22.13/v23.5; on the v26 used for this book the prefixed legacy flag has been removed, so readers on earlier versions (< 22.13) must swap `--permission` for `--experimental-permission` in the examples below. It moves Deno's default-deny semantics into the runtime — the checkpoints sit in the C++/builtin-module layer, not in the JS layer:

```bash
$ echo 'TOP-SECRET' > secret.txt
$ node --permission -e "try{require('node:fs').readFileSync('secret.txt','utf8')}catch(e){console.log('default deny:',e.code,'->',e.resource)}"
default deny: ERR_ACCESS_DENIED -> /private/tmp/booklab/secret.txt
$ node --permission --allow-fs-read=$(pwd -P)/secret.txt -e "console.log('allowlisted file:', require('node:fs').readFileSync('$(pwd -P)/secret.txt','utf8').trim()); try{require('node:fs').readFileSync('/etc/hosts','utf8')}catch(e){console.log('everything else still denied:',e.code,'->',e.resource)}"
allowlisted file: TOP-SECRET
everything else still denied: ERR_ACCESS_DENIED -> /etc/hosts
```

The three rungs are walked: realm isolation (escapable) → isolate + message boundary (blocks the property chain, still shares a process) → run-time permission semantics (default-deny, blocks out-of-scope intent but not memory corruption). **To truly host untrusted code, either switch to a runtime with complete permission semantics and put an OS boundary outside the process, or go straight to namespace/seccomp/gVisor/MicroVM** — Cloudflare's hosting architecture is exactly "the final form of this section + the outer backstop of chapters 3/4", productized.

## 12.5 Case: CVE-2020-6418

| When | Event |
| :--- | :--- |
| 2017 (the Chrome 60 era) | The change that introduced the defect lands in TurboFan (the Bug-Introducing CL published by Project Zero) |
| 2020-02-24 | Fixed in Chrome 80.0.3987.122; Project Zero characterizes it as a TurboFan incorrect side-effect modelling error |
| 2020-02~03 | Clément Lecigne of Google TAG confirms **in-the-wild exploitation**: chained with a Windows zero-day and an Android n-day, used in watering hole attacks |
| 2020-08-05 / 2021-01 | Samuel Groß and Sergei Glazunov publish the RCA and the In-the-Wild series analyses, respectively |

**Root cause (mechanism layer)**. When TurboFan performs type inference, `NodeProperties::InferReceiverMapsUnsafe` walks backwards along the effect chain to an object's birthplace in order to infer its Map — V8's hidden class, which determines an object's field layout and its array elements kind. The inference comes back in two grades: "reliable" (at run time it must still be this Map) and "unreliable" (it once was this Map, so the caller must insert a `CheckMap` or re-verify through CodeDependencies). The inference rules walk along checking each node's `kNoWrite` flag: meet a node with writable side effects and the grade degrades to "unreliable". Only the handling of `kJSCreate` nodes — the operation that creates an object — was written wrong: when the object being inferred is not the product of this JSCreate, the loop simply steps over it and keeps going, **forgetting to degrade**. But `JSCreate` has side effects: a constructor, or the `new.target`/handler of `Reflect.construct`, can run arbitrary JS — a Proxy hook, say — that changes the target array's elements kind from SMI (small-integer encoding) to Double (a floating-point array) at a moment no compile-time analysis could foresee, i.e. one Map transition. The machine code already generated therefore keeps writing elements under a stale Map assumption: writing into a heap buffer whose layout has already become Double, using SMI widths and encodings — an **SMI/Double type confusion**.

**Exploitation chain**. The type confusion yields `fakeobj` (make the engine dereference an arbitrary number as an object pointer); with it the attacker forges a TypedArray object on the heap whose `buffer` points at an address of the attacker's choosing — arbitrary read/write achieved; the final step overwrites the machine code of a **JIT-compiled WebAssembly function** with shellcode. Note this hop: the platform "allowing only JS and Wasm" did not keep the attack inside a language sandbox — the engine compiles Wasm into real native code, and that native code sits in the same process and the same address space, a ready-made RWX landing pad.

**Fix and defense in depth**. The patch degrades JSCreate's inference per the rules (JSCreate had long been correctly annotated with side effects; it was the **code consuming the inference result** that left a back door for it). Project Zero's RCA calls out two things that keep defenders awake: first, this class of JIT side-effect bug usually **produces no observable runtime error**, so generic fuzzing rarely stumbles into it, and this vulnerability more likely came from a manual audit of security-critical functions; second, side-effect modelling defects "have been discovered and exploited in all mainstream engines" — this is a bug class, not an outlier. Chromium's response since has been structural: in-heap pointer corruption enclosed by the V8 Sandbox, JIT/Wasm code pages managed for read/write permission with MPK/PKU, compartmentalized compilation pipelines — all of it chapter 11's remit; here remember only one line: these hardenings are **paying down the debt of the in-process model**.

**Four lessons for in-process sandboxes**:

1. **An engine bug is an escape.** For an isolate-type sandbox, the JIT compiler's correctness is kernel-grade; the TCB is not "V8's core interpreter", it is "all of V8's optimization assumptions".
2. **Logic bugs do not crash, so fuzzers are blind.** A type-inference error only shows itself when execution happens to keep computing under the wrong assumption, which makes the supply curve of engine-class vulnerabilities steeper than for memory-safe languages — a density platform must therefore assume vulnerabilities persist (12.2.1's patch-gap race is a necessity, not a nice-to-have).
3. **The last stage of an exploit chain is always a machine-code page.** Nearly every modern V8 exploitation travels the road `fakeobj` → forged TypedArray → rewritten JIT code page; Wasm paved an extra lane on it (chapter 13 looks at the same problem from the format side).
4. **The release pipeline is a security control.** When CVE-2020-6418 was exploited in the wild, it had already been fixed in supported versions — an unpatched endpoint was the target. For a platform like Workers, "replace the runtime on every machine within 24 hours" ranks alongside "install seccomp".

## Trade-offs & Selection

Figures aligned with appendix A, with three columns added along this chapter's throughline:

| Dimension | In-process isolate (workerd/Deno) | WebAssembly (Wasmtime, etc.) | Container / hardened container | gVisor | MicroVM |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Isolation boundary | Engine memory domain (language runtime) | Linear memory + bounds checks + capability imports | Shared kernel (policy-restricted) | User-space kernel | Hardware virtualization + separate kernel |
| Cold start | Sub-millisecond to milliseconds (snapshot + hot residency) | Microseconds to milliseconds | 50–300 ms | ~100 ms | 100–250 ms (lower with snapshot restore) |
| Memory per tenant | MB-scale, thousands of tenants per process | Very low | MB-scale | 10–30 MB | 5–20 MB |
| Arbitrary Linux binary | No (JS/TS/Wasm) | No (must compile to Wasm) | Yes | High compatibility | Yes |
| **JS ecosystem coverage** | Pure JS ≈100% (incl. compat layer); **native addons = 0**, cliff-shaped | Irrelevant for pure JS; the JS engine itself can be compiled to Wasm and run indirectly | 100% (incl. native addons) | Nearly 100% | 100% |
| **Blast radius of a single engine vulnerability** | Every tenant in the whole process | Every instance in the host process (engine implementation / host function defects, 13.6); single-instance only when each instance gets its own process/VM | The whole node (shared kernel) | All tenants inside the Sentry | One VM |
| **Preemptibility / live migration** | Extreme: isolates evicted / moved to another process / moved to another machine at any time | Compiled artifacts cacheable, fast rebuild, preemptible; no general serialization of running state | Medium | Medium | Weak (migration is heavy) |
| Typical scenario | Edge functions, request-level API glue, plugin hot paths | Plugins / MCP tools, zero-authority function composition | Internal microservices, CI | Multi-tenant K8s without KVM | The default layer for untrusted code |

Conclusions:

- **Use it when**: the workload is pure JS/TS, its lifetime is measured in milliseconds, tenant density is the core cost, and you can build all three of "API subtraction + capability injection + an OS backstop outside" the way Cloudflare does. Missing any one of the three means you do not have this architecture, only "a shared process nobody happens to be attacking".
- **Do not use it when**: the code must touch native extensions or arbitrary binaries; a single task's CPU time is measured in minutes; the security review will not accept the assumption "V8's TCB plus a 24-hour patch race"; and — the most common mistake — you merely want "something lighter than a container" but treat it as a multi-tenant security boundary.
- For Agent workloads: the default layer for LLM-generated code is still MicroVM/gVisor (the decision tree in chapter 17); the isolate family's use is the "high-frequency, light, pure JS" glue execution inside an Agent's tool surface, or meeting the next stop in Wasm form.

## Chapter Summary

- An isolate isolates the heap, the GC, and the code space — not the virtual address space: it is a memory isolation domain, not a security boundary, and that is the axiom under all of this chapter's security reasoning.
- Sub-millisecond cold starts rest on four pillars: snapshots, bytecode caching, hot residency, and request-level context switching; the density bought in return (thousands of tenants per process, roughly a hundred times container startup speed, a 10×-class process-isolation overhead gap) is this machine's entire commercial rationale.
- The permission layer is the other half of the design: Workers use "no API means no access" + bindings capability injection + supervisor/proxy processes + namespace/seccomp welded on immediately after startup; Deno uses default-deny + permission descriptors + embedder-layer checks. Both are mechanism-level instances of throughline two (Ambient → Capability).
- A shared address space runs up two debts: engine vulnerabilities (blast radius = the whole process; a patch-gap race is the only solution) and Spectre (confiscate the local clock, cascading slow-downs, DyPrIs dynamic migration, day-scale reshuffling). The Lab and the case study pinch the same proposition from both ends: one property chain in `vm` escapes, and one modelling error in TurboFan escapes too — **an engine bug is an escape**.
- Next chapter preview: if the in-process model's security must ultimately stake itself on engine correctness, can the thing we trust be swapped from a huge engine for a **statically verifiable bytecode format**? Chapter 13 enters WebAssembly — linear memory and guard regions, the innate CFI of structured control flow, Fuel metering and WASI's capability imports — to see how far the "format as sandbox" bet can run.

## Further Reading

- Samuel Groß & Sergei Glazunov, *CVE-2020-6418: Chrome incorrect side-effect modelling issue in Turbofan leading to type confusions*, Project Zero, 2020-08. The complete causal chain of a JIT logic bug and its in-the-wild exploitation path; read how the "reliable/unreliable" inference contract was violated.
- Sergei Glazunov, *In-the-Wild Series: Chrome Exploits*, Project Zero, 2021-01. The operational context of this case: how it was chained with Windows/Android vulnerabilities, and the attack scenario.
- Samuel Groß, *Exploiting Logic Bugs in JavaScript JIT Engines*, Phrack #70, 2021. The authoritative survey of JIT logic-bug exploitation methodology; understand why type confusion is the skeleton key of engine escapes.
- Kenton Varda, *Mitigating Spectre and Other Security Threats: The Cloudflare Workers Security Model*, Cloudflare Blog, 2020. First-hand design statement of the two-layer sandbox, capability RPC, and cascading slow-downs; the official documentation's "Security model" page is its documented version.
- Cloudflare × TU Graz, *Dynamic Process Isolation* (2021) and *A revisit of remote Spectre attacks on Cloudflare Workers* (2026). The first is the account of shipping performance-counter detection and dynamic process isolation; the second re-measures remote-timing attacks — a live case in which neither side of the offense-defense has finished.
- The browser-engine counterpoint: *A year with Spectre* (v8.dev/blog/spectre) and arXiv:1902.05178. Read what an engine can do and what it cannot.
- The Cloudflare Workers documentation's *How Workers works* and *Security model* pages. Current wording on isolate lifecycle, eviction conditions, cordon, supervisor, and patch gap.
- The Deno documentation's *Security and permissions* and the Node.js documentation's `vm` module warning section. Two generations of runtimes stating what "default deny" means and what is not a security mechanism.
- The workerd source repository (`github.com/cloudflare/workerd`). Read the Cap'n Proto interface definitions under `src/workerd/` — capability injection is not a metaphor, it is `.capnp` files.

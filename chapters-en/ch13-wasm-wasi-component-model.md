# Chapter 13 WebAssembly (Wasm), WASI, and the Capability-Based Component Model

> **Learning objectives**
> - State the four low-level guarantees of the Wasm sandbox — linear memory plus guard pages, the separation of stack from linear memory, the natural Control-Flow Integrity (CFI) that structured control flow brings, and the typed indirect call table — and say which class of classic memory-corruption escape each one closes off.
> - Master the evolution of WASI from Preview1 to 0.2, and understand how the Preopened Directory turns file access from Ambient Authority into a capability.
> - Declare a component's capability manifest with a WIT (Wasm Interface Type) interface, and explain why "imports are capabilities, undeclared means none" ends the Confused Deputy at tool granularity.
> - Make an objective judgment about Wasm's real shortcomings on existing-Linux-binary compatibility and thread/POSIX completeness, and choose between Wasmtime, WasmEdge, and wasmCloud.

## 13.0 Opening: A Plugin System That Installs No Packages

Almost every engineer who has written plugins for an LLM agent has been gripped by the same fear: once the plugin ecosystem is opened up, you have brought "third-party code running inside your process" into the product. The last time an npm `postinstall` script read away `~/.aws/credentials`, some poisoned transitive dependency stuffed exfiltration logic into `os.environ` — a supply chain attack never picks its language; it picks the premise that "code can touch everything by default." Python's `pip install`, Node's `npm install`, Go's `go get`: whatever you install has, by default, **exactly the same** system visibility as your own code — the same process, the same environment variables, the same set of file descriptors. Isolation is left to you to bolt on afterwards with an extra process or container, and most plugin projects never have that much discipline.

Now try a different premise. Suppose the plugin is not source code but a compiled artifact (`.wasm`); suppose it **gets no system resources by default** — no files, no network, no clock, no random numbers; and suppose that to read a directory or send an HTTPS request it must **declare it up front** in metadata, and the host must **wire each capability, one by one**, before it starts. Then:

- Even if a package writes "package up `~/.ssh` and send it out" right there in its source, as long as the host gives it no filesystem import and no egress HTTP import, every relevant call in that code will fail at **link time** — it cannot even get the symbol.
- A poisoned transitive dependency does not automatically inherit the host's privileges just because it gets `import`ed; its capabilities are **hardcoded and wired at deploy time by the host**, independent of whom it calls internally.

This "default-deny + explicit wiring" security model is exactly the question that this chapter's protagonist, the WebAssembly (Wasm) stack, sets out to answer. It is not yet another "wrap untrusted code in a container" scheme; it actually lands the migration of the **permission paradigm from ambient authority to capabilities** (Chapter 1, throughline two) into the instruction set and the binary format: a capability is not something the code "requests" at runtime, but something written into the module's **import section** and honored by the host at deploy time. This chapter is organized around "boundary (13.1) → capabilities (13.2/13.3) → limits (13.4)."

One mental model is worth nailing down up front: **the security of the Wasm sandbox = min(the boundary-enforcement mechanism, the host-function surface the host exposes)**. The boundary mechanism (linear memory, CFI) guarantees that "no matter how badly the guest code corrupts memory, it cannot reach the host's address space," but if the host hands it a host function with an ambient-authority interface like "take a path and `open()` it," all the hard guarantees above are pierced by that single interface. Sections 13.3 and 13.4 return to this again and again — **the real escape surface has never been in linear memory; it is in the capability wiring.**

## 13.1 The Low-Level Security Guarantees of the Wasm Sandbox

Wasm's security guarantees are not "we added a lot of checks"; they are that **the instruction-set design removes the semantic precondition of a whole class of vulnerabilities**. Traditional native sandboxes (runc in Chapters 5 and 6, and the software fault isolation SFI in Chapter 11) **bolt** checks onto the premise of "allow arbitrary jumps, arbitrary pointers." Wasm's approach is to make "arbitrary pointer / arbitrary jump" have no corresponding instruction at the bytecode level at all. The four guarantees below each answer one class of classic escape.

### 13.1.1 Linear Memory and Guard Pages: The Physical Fate of Out-of-Bounds Access

This chapter's examples default to a wasm32 single-memory core module: each instance owns a **Linear Memory** — a contiguous array of `u8` that starts at 0 and grows in pages (64 KiB each). (Wasm 3.0 has already standardized multiple memories and 64-bit linear memory, Memory64; once that is in play an instance can have several memories and offsets can reach 64 bits, so the premise of the guard-page argument below changes — see the end of this section.) A "pointer" inside the guest is not a host virtual address but a **32-bit offset relative to the start of linear memory**. This is the foundation: a native C pointer can point to any reachable object in the process's address space — libc's data, the code of `system` — and only the kernel stack is off-limits because page tables and KPTI stand in the way; in Wasm, a so-called pointer can reach at most somewhere inside linear memory or a short span just past it.

So the question becomes: what happens when an offset goes out of bounds (say `array[1000000]`)? On a 64-bit host, Wasmtime **reserves a whole virtual address range + a Guard Page**, amortizing the bounds check from "one branch" onto "the hardware page table":

1. At instance creation the runtime first `mmap`s a contiguous `PROT_NONE` virtual range to "cup" the linear memory: the addressable span is reserved per `Config::memory_reservation` (a wasm32 linear memory is at most 4 GiB, so 4 GiB is reserved by default and every 32-bit offset lands inside it), and behind it is appended an **extra guard tail region** sized by `Config::memory_guard_size` (32 MiB by default on 64-bit hosts) — so the total reservation is slightly larger than 4 GiB. This is only address-space reservation; `MAP_NORESERVE` plus later on-demand `mprotect` means it consumes no real physical memory and no swap commitment.
2. The linear memory's **actual length** (possibly just one page before `memory.grow`) is set by `mprotect`-ing the **head** of that range to `PROT_READ|PROT_WRITE`, leaving the rest as `PROT_NONE` guard pages.
3. A compiled memory-access instruction computes the effective address = memory base + the static immediate offset in the instruction + the dynamic index (u32), and reads/writes as many bytes as the "access width." Whatever value the dynamic index takes, it is cupped by the 4 GiB addressable reservation; what can actually poke past the end of linear memory is the "static offset + access width" portion — backstopped by that `memory_guard_size` guard tail (the default 32 MiB only covers static offsets smaller than 32 MiB; larger offsets still get an explicit bounds check from the compiler). Landing in the guard tail or in a `PROT_NONE` hole triggers a trap rather than escaping past the reservation.

So: a legitimate out-of-bounds access that lands on a guard page → the CPU raises `SIGSEGV` → Wasmtime's installed signal handler (registered with `SA_SIGINFO`, which on `SIGSEGV` looks up a range table of "which PCs belong to Wasm-compiled code") translates the hardware exception into a **Wasm Trap**, unwinds safely back to the host, and **never touches host memory outside the reserved range**.

The payoff has two layers. **Security layer**: even if some memory-access instruction skips its explicit bounds check on some optimized path (Wasmtime's bounds-check-elimination optimization really does omit the check when it can prove safety), an out-of-bounds access merely lands in a guard page and traps; there is no "write straight through into an adjacent struct / return address" — this is defense in depth. **Performance layer**: the "what if it goes out of bounds" question is handed to the MMU and the page table, so the explicit `cmp/jae` branch on the hot path can be omitted when provable, and the memory-access cost approaches native. Guard pages are therefore often called "zero-cost bounds checking" — not that there is truly no cost, but that the cost moves from "a branch on every memory access" to "one address-space layout at instance creation + signal handling on the trap cold path."

```d2
# Linear memory layout and guard pages
direction: down

base: base + offset\n(u32)

region: Reserved 4 GiB region\nmmap PROT_NONE {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  lm: Linear memory\nmprotect RW per page
  gp: Guard page\nPROT_NONE
}

base -> region.lm
base -> region.gp: Out-of-bounds offset lands in {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}
region.lm -> region.gp
region.gp -> h: SIGSEGV

h: Signal handler\n→ Wasm Trap
safe: Safe unwinding\nno touch of memory\noutside the region

h -> safe
```

A failure mode worth calling out: the guard-page trick of "backstopped by one reservation" depends on the premise that "offsets are 32-bit and the addressable span reserves ≥ 4 GiB." Wasm 3.0 has already standardized **Memory64** (64-bit linear memory) and **multiple memories** — they are long past being "proposals." Under Memory64 offsets can reach 64 bits and can no longer be cupped by a fixed reservation, so the compiler falls back to **per-access explicit bounds checking**; multiple memories turn the guard layout of "one base per instance" into a separate base / reservation / guard per memory (Wasmtime's support and enabling versions are per its documentation). This guarantee is not unconditionally free; keep an eye on version evolution.

### 13.1.2 Call Stack Separate from Linear Memory: Stack Overflow Has No Target

A native program smashed by a `strcpy` overflow relies on "the return address sits on the stack, which the same overflowing buffer can reach, and the stack is reachable by any pointer in the process's linear address space." Wasm simply removes that target: **the call stack / frame stack and linear memory are two separate regions**. A guest function's return address and saved register frames, once compiled to host machine code, land in a runtime-private **native stack region** that is not inside any linear memory, and the guest cannot index it with a linear-memory offset **at all**.

So the attack of "write a long string into a linear-memory buffer and overflow it onto the adjacent return address" has no counterpart in Wasm — there is no return address in linear memory and no function pointer either (indirect calls go through the funcref table below, not raw addresses). The worst outcome of a buffer overflow inside a guest is a guard-page trap; it can never reach control-flow data. This is the significance of "separate stacks" as an independent security guarantee: it is not a performance optimization, it changes the stack-smashing attack surface from "addressable" to "unaddressable."

### 13.1.3 Structured Control Flow and the Typed Indirect Call Table: CFI for Free

The precondition of control-flow hijacking (ROP/JOP, overwriting a function pointer to jump to `one_gadget`) is that "there exists an instruction whose target address an attacker can tamper with using data." Wasm restricts the target of every control-flow instruction to a set that is **enumerable at compile time and constrained by type**, satisfying Control-Flow Integrity (CFI) right at the instruction-set level:

- **Direct jumps `br` / `br_if`**: can jump only to **an enclosing label of the current function** (the boundary of a structured block such as block / loop / if), never to an arbitrary bytecode address. The bytecode is an AST of structured control flow, not a flat `jmp` graph.
- **The multi-way jump `br_table`**: its targets are a **finite array of labels**, and any out-of-range index falls to the default label. Every place it can jump to is hardcoded into an enclosing block at the function's compile time.
- **The direct call `call`**: the target is a fixed index of the referenced function.
- **The indirect call `call_indirect`**: this is the only call whose "target comes from runtime data," but it is **not a raw function pointer**. The target is a typed reference taken from a **funcref table**, and before the call the runtime checks whether the table slot is empty and whether its function's **signature type** matches the type declared by `call_indirect`. A type mismatch → Trap. Even if an attacker can tamper with the table index, they can only pick within the small subset of functions whose "signature matches," and must land on a valid table entry — this is the function-level type-granularity CFI.

Contrast with Chromium/SFI in Chapter 11: SFI approximates CFI within a system that still allows native instructions by "aligning module bases + masking every indirect call through a check"; Wasm, by "having no native jumps at all and checking indirect calls against a typed table," gets a stronger invariant for free and needs no armory of check stubs stuffed into the compiled artifact. The cost is expressiveness — you cannot write code that "computes an address and jumps to it" (and precisely for this reason, some programs that lean heavily on function-pointer tables or JIT-generated machine code cannot be compiled to Wasm directly).

### 13.1.4 Resource Metering: Two Ways to Stop Infinite Loops, Fuel and Epoch Interruption

Bounds checking handles "space"; you also have to handle "time": a `while(true){}` would spin the host thread forever, which is denial of service rather than an escape. Wasmtime offers two orthogonal preemption mechanisms that engineering usually uses together:

| Dimension | Fuel metering | Epoch Interruption |
| --- | --- | --- |
| What it counts | **Consumption**: every N instructions (inserted at compile time) deduct 1 unit of fuel; at 0 it Traps | **Elapsed rounds**: a global epoch counter; compiled code compares a locally cached value against the global one at back edges (loop headers, function entries) and Traps when it lags too far |
| Advanced by whom | The guest itself, on each consumption | A host **background thread** increments the global epoch at a fixed period |
| Semantic determinism | **High**: the same input consumes a fixed amount of fuel, enabling quota/billing/reproducibility (echoing the "provability" throughline of Chapter 1) | **Low**: depends on the wall clock/scheduling; the same input may succeed now and be preempted next time |
| Good for | Capping plugin work by token/quota, fair multi-tenant billing, preventing "compute abuse" | Real-time preemption against a "time's up, stop now" deadline, e.g. interactive-session timeouts, fair rotation |
| Limitation | Needs a suitable quota known in advance; instructions and real elapsed time are not strictly linear (one SIMD vs one add cost the same) | Preemption granularity goes down to the back edge; extremely long straight-line code with no back edge responds with delay |
| How to enable (Rust) | `Config::consume_fuel(true)` + `Store::set_fuel(u64)` | `Config::epoch_interruption(true)` + `Store::set_epoch_deadline(n)` + `Engine::increment_epoch()` |

One-line selection: **use fuel for "budget and reproducibility," use epoch for "preemption on a clock"**; the two are not mutually exclusive. A multi-tenant agent runtime usually gives each instance two gates at once — a "fuel cap (stop compute abuse) + epoch deadline (stop one instance hogging)."

### 13.1.5 Microsecond Instantiation: AOT + Pooling Allocator

Beyond security, Wasm's second card is **cold start**. Compared with the `<125 ms` boot and `<5 MiB` per instance that Firecracker reports in Chapter 9, creating a Wasm instance is several orders of magnitude faster; it is on par with, or lighter than, the sub-millisecond V8 Isolate of Chapter 12, because the instantiation path is extremely short:

- **AOT compilation**: `.wasm` is compiled **ahead of time** to host machine code (AOT) with Cranelift (Wasmtime's compiler backend); at runtime you load native `.cwasm`, skipping JIT warm-up. You can also lazy-compile, but the first execution still has to compile, so for hot-path selections be sure to precompile.
- **Instance reuse / Pooling Allocator**: the "expensive" operations — `mmap` the 4 GiB reservation, `mprotect`, build the trap table — are **not returned to the kernel** when the instance is destroyed; instead the linear-memory slot and instance struct go into a **preallocated pool** for reuse. The next instantiation just claims an already-laid-out slot from the pool and fills in the compiled machine-code pointer — **instantiation itself can drop to the microsecond range**. This is precisely the engineering basis on which the extreme isolation + extreme density premise of "a brand-new Wasm instance per request" can hold (compare "one Isolate per request" in Chapter 12 and the high-density scheduling of Chapter 16).

One honesty label is required: "microsecond range" is the official figure for the instantiation step alone; it **does not include the time your actual business function runs to completion**, nor the first-page-fault cost of cold data pages. Treat it as grounds for "you can lavishly create a new instance per call," not the misconception that "the whole plugin call costs only a few microseconds."

## 13.2 WASI: Turning System Calls into Declarable, Wireable Capabilities

"Just can't touch host memory" is not enough — a sandbox that can touch nothing and therefore do nothing has no practical value, and the moment you want to give it files or network, the ghost of ambient authority returns. The mission of WASI (WebAssembly System Interface) is to design a set of system interfaces that are **ambient-authority-free by construction**. It went through a paradigm-level rewrite: from the POSIX-oriented Preview1 to the capability-through, component-model-based 0.2.

### 13.2.1 Default Zero Privilege: No Files, No Network, No Clock, No Random Numbers

A freshly loaded Wasm module, if it **imports no WASI interface, cannot touch a single system resource**. This is Default-Deny — not a runtime denial, but that the **symbol simply does not exist**: there is no import of `fd_write` in the module's binary, so it cannot be linked at link time and has no call entrypoint at runtime. This is isomorphic with Landlock's "default-deny + stacking explicit allow rules" in Chapter 4 and with "eliminate ambient authority" from throughline two of Chapter 1; the only difference is that WASI makes "allow" a **deploy-time explicit wiring** rather than an in-process `prctl`.

WASI 0.2 in particular brings even "seemingly harmless" resources under explicit grant, which is precisely its paradigm leap over Preview1:

- **No ambient FS**: the module gets no "current working directory / arbitrary absolute path." The files it can operate on come only from the list of **Preopened Directory** handles the host hands it at startup.
- **No ambient clock**: `now()` is not a free global function but two **imports**, `wasi:clocks/wall-clock` and `wasi:clocks/monotonic-clock`. If the host does not wire them, the module cannot even read the current time — which also closes a covert channel: without a high-precision monotonic clock, the timing resolution of any side channel is in the host's hands (compare "timer fuzzing" in Chapter 12).
- **No ambient random numbers**: `get-random-bytes` comes from the `wasi:random/random` import, equally optional.

Turning the clock and random numbers into "declare it or you don't have it" means that for every ambient-authority default WASI 0.2 asks "do you really need this?" first — the most literal implementation of POLA (Principle of Least Authority) from Chapter 1.

### 13.2.2 Preopened Directories and Path-Traversal Defense

The carrier of file capability is the **preopened directory**: at instance creation the host calls `WasiCtxBuilder::preopened_dir(real host path, path visible in the guest, read-only|read-write)`, injecting a **directory file descriptor that has already been `open()`ed** into the instance. At runtime the module enumerates which directory handles it has via `wasi:filesystem/preopens` (0.2) or `fd_prestat_get`/`fd_prestat_dir_name` (Preview1). Note the four words "already opened" — the capability flows with the **descriptor**, not with a "path string"; this is the root of traversal defense.

The classic line of defense against path traversal (`../../etc/passwd`) lands here as follows:

- **`openat`-style fd chaining**. Every file operation is issued from some **directory fd** plus a relative path (corresponding to POSIX `openat(2)`, with the kernel-side `path_open` carrying a dirfd); there is no entrypoint that "starts from an absolute path." With no root fd pointing to `/`, you can never issue a request "counted from `/`."
- **`..` is resolved within the preopened directory**. A `..` in a relative path is not naively string-concatenated and handed to the kernel — the WASI reference implementation confines `..` to resolve **within** the preopened directory, clamping at the preopened root so it cannot climb past that capability boundary to a higher host directory. Semantically this is equivalent to the kernel `openat2(2)` flag `RESOLVE_BENEATH` (optionally stacked with `RESOLVE_NO_SYMLINKS`): resolution is not allowed to escape above that fd — beware of confusing this with `RESOLVE_CACHED`, which is only a performance flag meaning "take the cached fast path and fall back to the slow path on failure," with no traversal-defense semantics at all.
- **Watch out for symlinks**. Besides `..`, symbolic links are another potential escape path; constraining the preopened directory on the host side (for example, putting the preopened root on a separate mount point with no over-reaching symlinks, or pointing it directly at a subtree tightened with `pivot_root`/`openat2`) is the engineering backstop (the symlink-escape story is expanded in the filesystem chapter, [Chapter 14](ch14-filesystem-snapshots.md); it is not repeated here).

In the Rust ecosystem, the **cap-std** library turns this idea into a type-system-level constraint: its `Dir` is a **capability handle**, you cannot construct an implicit root like "the current directory" or "a path from an environment variable," and every open is written as `dir.open("relative")` — the moment you do not hold some `Dir`, the type system gives you no entrypoint to start I/O at all. The design slogan of cap-std's author is literally "eliminate Ambient Authority," perfectly in tune with throughline two of Chapter 1. WASI host implementations (including the WASI built into Wasmtime) use cap-std internally to enforce "paths resolve only within preopened fds," so this traversal defense is not a convention but a hard constraint of type + fd chaining.

### 13.2.3 Preview1 → 0.2: From "A POSIX Subset" to "Capability Interfaces"

| Dimension | WASI Preview1 (`wasi_snapshot_preview1`) | WASI 0.2 (component-model based) |
| --- | --- | --- |
| Form | A set of **flat core-wasm import functions** (`fd_write`, `path_open`, `sock_send`…) | A set of **interfaces / worlds**, defined in WIT and carried by the component model |
| Type expression | Integers and linear-memory pointers only; strings/structs are hand-encoded by convention | Strongly typed (`string`/`list`/`record`/`variant`/`resource`), lifted/lowered across the boundary automatically by the canonical ABI |
| Cross-language composition | Weak: each language hand-writes its own ABI | Strong: one WIT is bound by Rust/Go/JS each with their own bindgen |
| Clock/random/network | Mostly implicitly available or exposed as raw fds | All are explicit optional interfaces (`wasi:clocks`, `wasi:random`, `wasi:sockets`) |
| Capability wiring granularity | Coarse (one wasi set is mostly a catch-all) | Wired per interface; an un-imported interface does not exist at all |
| Status | Widest existing footprint, the default artifact of the `wasm32-wasip1` target | Spec frozen in 2024; toolchain (wit-bindgen, `cargo component`) converging fast |

The direction of evolution is clear: **rewrite "a set of system calls" into "a set of capability interfaces," and change every implicit default into an explicit declaration."** Preview1 looks more like "a Wasm port of POSIX," while 0.2 is "capability-safety as a first-class design." The book's Lab uses a Preview1-target artifact for demonstrability (the most mature existing ecosystem), but the architectural judgment follows 0.2/the component model.

## 13.3 The Component Model and WIT: A Future Aimed at Capability Composition

The substrate of WASI 0.2 is the **Component Model**. It upgrades Wasm from "a self-contained module that can only pass arguments through raw linear memory" into "a **component that declares which capabilities it wants, which interfaces it exports, and can be type-safely assembled into larger programs.**" This section is this volume's most concrete answer to "AI agent tools default-deny."

### 13.3.1 WIT: Writing Interfaces as Verifiable Contracts

WIT is the component model's interface description language, declaring "what is imported, what is exported, and which resource types there are." A typical declaration for a plugin world:

```wit
// plugin.wit — the interface contract for an agent plugin (illustrative)
package example:plugin@0.1.0;

interface plugin {
  record tool-input {
    prompt: string,
    params: list<tuple<string, string>>,
  }
  result-typed: func(input: tool-input) -> result<string, string>;
}

world sandbox-plugin {
  // — imports = the capability manifest the plugin asks the host for (capability handles, not ambient authority) —
  import wasi:io/error@0.2.0;
  import wasi:io/streams@0.2.0;
  import wasi:clocks/wall-clock@0.2.0;        // not wired = cannot read the time
  import wasi:http/outgoing-handler@0.2.0;    // not wired = cannot send any HTTP

  // — exports = the stable entrypoints the host can call back into the plugin —
  export plugin;
}
```

Both the `imports` and the `exports` sides are **strongly typed**: the host and the component are implemented in their own languages, with `wit-bindgen` generating bindings for each; the interface is the contract, and whoever changes a signature breaks at compile time — there is no "aligning memory layouts by documentation."

### 13.3.2 Canonical ABI: lift / lower and Resource Handles

Components do not share linear memory; across the boundary they can only pass **flat integers/floats**. "Flattening" higher-level types like `string`, `list`, `record` into flat arguments on one side of the boundary is called **lower**, and "reconstituting them into high-level types" on the other side is called **lift**; together they are the Canonical ABI. Lists and strings are passed via **the sender's linear memory + a length argument**, and the host copies or borrows on demand; the memory is returned when the call ends. This guarantees "components don't peek into each other's memory" while sparing you hand-written codec.

The **resource handle** is the key primitive in 0.2 for expressing "stateful capability." Declare `resource tcp-socket { ... }` in WIT, and what crosses the boundary is a **typed i32 handle**; method calls use `method` syntax. The host maintains a typed table per handle; a handle can only be operated on by methods of the type it declares, and `drop` releases it. **This is exactly where "capability" is encoded into the type** — you cannot misuse a `tcp-socket` handle as a file descriptor; the type system nails the capability's scope for you.

### 13.3.3 Imports Are the Capability Manifest: Undeclared Means None

This is the chapter's pivot. A component's `imports` section is its **capability manifest**, and moreover one that is **machine-readable and enforced at deploy time**:

- At deploy the host **wires it one by one**: if you want `wasi:http/outgoing-handler`, you must actually `instantiate` an outgoing-handler implementation for it; if you don't wire it, the symbol is missing at link time and `instantiate` fails outright — **the error happens before running, not as a runtime deny on some call**.
- "Undeclared means none" and "cannot sneak a request" are two sides of one coin: a module **cannot dynamically import an interface at runtime that it did not write into its binary** (the import manifest is immutable and can be verified offline). This agrees with the core of capability security in Chapter 1 — a capability cannot be generated automatically by "what the code calls"; it can only be **granted from outside by the host**.

So auditing what a plugin "can actually do" reduces to the static, diffable, CI-friendly action of **reading its import section** — the provability throughline (Chapters 1 and 18) landed at the plugin layer: no dynamic observation needed, the binary itself proves its authorization ceiling.

```d2
# Precise wiring at deploy time (sequence re-drawn as layers)
direction: down

host: Host orchestrator\nread imports, wire precisely

tools: Precise capability wiring {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  toolA: Tool A web-search\negress HTTPS, no files
  toolB: Tool B shell-exec\nreads /data, no network
}

note: Even if A is hijacked by injection\nit structurally can't get B's capabilities {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}

host -> tools.toolA: "① Wire http (search only)\n② No files/sockets"
host -> tools.toolB: "③ Wire fs read-only /data\n④ No http"
tools.toolA -> note: { style.stroke-width: 0; style.stroke: transparent }
```

### 13.3.4 Wrapping MCP Tools as Components: Ending the Confused Deputy at Tool Granularity

Take the Confused Deputy from Chapter 1 (a program acts on the caller's behalf but misuses **its own** higher privileges) and apply it to the MCP (Model Context Protocol) tool ecosystem: an LLM agent exposes several tools through MCP; if each tool is a function inside the host's process, then inside each tool it holds the host process's full `fs`/`net` — a single Indirect Prompt Injection (Chapter 2's threat model) that merely tricks it into "reading tool A" may let "tool A" use **the host's** identity to read files it should not. The deputy has more privileges than it should represent, and the confusion begins.

The component-based redesign, as an architectural proposal: **each tool is an independent Wasm component, with capabilities precise down to the URL scheme / preopened directory level**.

- The "web-search tool" component imports only `wasi:http/outgoing-handler`, and the host wires it to an outgoing proxy that **allows only `https://api.search.example.com`** (the egress allowlist mechanism is detailed in Chapter 15). It is **structurally unable** to read local files, reach IMDS `169.254.169.254`, or connect to a database — not "we checked that it doesn't," but "it has no such symbols."
- The "file-preview tool" component imports only `wasi:filesystem` and preopens a read-only directory; it cannot get `wasi:http/outgoing-handler`, so **even if hijacked by injection, it cannot send what it read out** — the symbol for the exfiltration capability simply does not exist.

This is turning the "Confused Deputy" from a **discipline problem** (asking every function to refrain from over-reaching on its own) into a **structural problem** (the capability needed to over-reach simply does not exist in the binary). Each tool's "privileges" and its "responsibilities" are locked together one-to-one by the import section, and tool A cannot impersonate tool B's identity. The cold water to throw: making a component's capability precise down to the URL scheme still relies on the **host-side egress proxy implementation** (a scheme + host + path policy) being correct; the component model only guarantees "unwired means uncallable," and whether the wiring itself is right is still the host's job (see 13.4 and this chapter's case review).

## 13.4 Real Limitations and the Cutting-Edge Ecosystem

Wasm is not a silver bullet. Its security model is elegant, but running today's real workloads is a batch of hard bones. Listing them honestly is what keeps a selection decision from falling into a pit.

### 13.4.1 Cannot Run Existing Linux Binaries

This is the most fundamental limitation: **Wasm is a different ABI, not Linux ELF**. You cannot drop an existing `/bin/bash`, any `.so` shared library, or a program that depends on `fork`/`execve`/`ioctl`/raw sockets into Wasm and run it. To use Wasm, the code must be recompiled to `wasm32-wasip1` (or a component target) with the **WASI SDK** or **Emscripten**: C/C++ via wasi-sdk, Rust via the `wasm32-wasip1` toolchain, Go via `GOOS=wasip1 GOARCH=wasm`, and JS/Python/Ruby by compiling the interpreter itself into Wasm (the size and performance cost is significant). **"Compile to Wasm" and "run on Wasm" are two separate acts** — the former requires source availability and portable dependencies. For a scenario that only wants to isolate "an existing binary / a pip package," a container/MicroVM (Chapters 6/9) remains the more realistic choice.

### 13.4.2 POSIX Completeness, Threads, and fork/exec

- **Threads.** The core Wasm spec's multithreading capability has been long in the making. Preview1-era `wasi-threads` (`wasi_thread_spawn` + shared memory) is a transitional scheme incompatible with the component model; what is being advanced is the **shared-everything-threads** proposal — letting multiple instances/components cooperate through shared linear memory, semantically more complete but still evolving. Today, multi-core parallelism in Wasm is still "evaluate per workload" rather than "out of the box."
- **fork/exec.** There is no mature POSIX `fork(2)`/`execve(2)` semantics. The Wasm process model is "one instance per (wasm32 defaults to a single) linear memory," with no concept of "copy the address space and then exec another executable." `wasi:cli` gives a `run` entrypoint and there is a `wasi-process` proposal exploring "launching a child component," but it is far from a native process tree — software stacks that lean on "spawning subprocesses" are hard to port.
- **Sockets/network.** `wasi:sockets` offers a BSD-socket-style interface, but its maturity, async model, and fit with real TCP/UDP are still being refined; component-based egress (`wasi:http`) is actually more commonly used.

### 13.4.3 GPU / WebGPU Are Early-Stage

Graphics and some inference go through `wasi:webgpu` (the WASI port of WebGPU) and `wasi:nn` (the neural-network inference interface), both via host proxies. Both are early: `wasi-nn` often forwards calls to host backends such as GGML/llama.cpp (WasmEdge provides such plugins), and wrapping "AI inference" as a component is one pattern (see below), but for **performance-sensitive / CUDA-proprietary-feature-dependent** workloads the Wasm path cannot yet beat native or MicroVM passthrough (for the mature GPU-passthrough path, see nvproxy in Chapter 7 and confidential GPU in Chapter 10).

### 13.4.4 A Comparison of the Three Runtimes

| Dimension | Wasmtime | WasmEdge | wasmCloud |
| --- | --- | --- | --- |
| Positioning | The Bytecode Alliance's **flagship** production runtime, one of the hardest sandbox implementations | A CNCF project, oriented toward **cloud-native + AI inference** edge deployment | A CNCF project, a distributed component/application platform (K8s-native since v2.0; the "actor model" is the v1 framing) |
| Compiler backend | Cranelift (AOT/JIT) | LLVM / AOT with multiple interpreter backends | Reuses Wasmtime underneath |
| WASI / component model | Most complete, most leading (fuel, epoch, pooling, component model landed first) | Supported, plus a large number of non-standard **extensions** stacked on (socket networking, AI plugins, etc.) | Aimed at component model + actor composition |
| Capability / signing | The import section is the capability manifest | More extension imports, so the capability surface needs more host vetting | v2: OCI artifact signing + attestation, identity via SPIFFE/SPIRE (v1's **wascap** embedded JWT capability claims into `.wasm`, since superseded) |
| Orchestration / distributed | Single-engine SDK (Rust/multi-language bindings) | Single-machine/edge runtime + containerd integration | K8s operator + CRD declarative deployment, etcd underneath; NATS is only the operator↔host control plane (only in v1 was NATS the built-in data-plane bus) |
| Typical selection | Build a **general plugin/tool sandbox**, wanting the default-deny closest to the spec | Edge/AI inference, wanting ready-made networking and NN extensions | Build a **multi-node distributed component/agent mesh**, preferring K8s-native declarative deployment (v2) |

`wascap` is wasmCloud **v1**'s mechanism and deserves its own mention: it embeds "who this component claims to be, who signed it, which capabilities it was granted" as a **signed JWT** into a `.wasm` custom section; at runtime it verifies the signature first and wires according to the declared capabilities — this put "capability proof" (throughline three, "provability," of Chapter 1) into the artifact itself, and combined with remote attestation it serves scenarios like "on an untrusted host, verify the plugin was truly signed by some party" (compare remote attestation in Chapter 10). **To note: wasmCloud v2.0 (released 2026) migrated this JWT capability-claim scheme to OCI artifact signing + attestation, with identity now handled by SPIFFE/SPIRE**, so wascap is a historical mechanism; when selecting, confirm the identity/proof scheme against the target cluster's wasmCloud major version.

## 13.5 Hands-On Lab: Fuel Cap + Read-Only Preopen + Three Failures

This lab uses a Wasm plugin written in Rust, with Wasmtime (a Rust embedder) as the host. The plugin exposes four exported functions; the host sets a **fuel cap** and **grants only one read-only preopened directory**, then triggers three kinds of "should-fail" scenarios in turn, observing the form in which each is blocked:

1. **Write to the read-only directory** (privilege-violating I/O) → WASI returns `ROFS`/a permission error, caught by `Err` — **rejected at the capability-wiring layer**.
2. **Out-of-bounds memory access** (past linear memory) → lands in a guard page `SIGSEGV` → **Wasm Trap** "out of bounds memory" — **hardware boundary enforcement**.
3. **Infinite loop** → fuel exhausted → **Wasm Trap** "not enough fuel" — **resource metering**.

Plus an `add` to prove normal calls run through, showing the first three are precise rejections on "capability/boundary/quota," not "nothing can run at all."

### 13.5.1 Directory Structure

```text
wasm-plugin-lab/
├── guest/                     # plugin: compiled to wasm32-wasip1
│   ├── Cargo.toml
│   └── src/
│       └── lib.rs
├── host/                      # host: Wasmtime embedder
│   ├── Cargo.toml
│   └── src/
│       └── main.rs
└── sandbox-data/              # read-only preopened directory (a real directory on the host side)
    └── note.txt               # any content; the guest tries to write a same/new-named file
```

### 13.5.2 The Plugin Guest

`guest/Cargo.toml`:

```toml
[package]
name = "plugin-guest"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]      # produce a .wasm, exporting the #[no_mangle] extern "C" functions below

# Target: wasm32-wasip1 (WASI Preview1). No extra dependency needed:
# on wasm32-wasip1, std::fs maps directly onto WASI, so writing a file goes through the preopened directory.
```

`guest/src/lib.rs`:

```rust
//! Build: rustup target add wasm32-wasip1
//!        cargo build --target wasm32-wasip1 --release
//! Artifact: target/wasm32-wasip1/release/plugin_guest.wasm

/// Normal function: proves the host can call the plugin and the capability wiring is correct.
#[no_mangle]
pub extern "C" fn add(a: i32, b: i32) -> i32 {
    a.wrapping_add(b)
}

/// Privilege-violating I/O: try to create a new file in the read-only preopened directory /sandbox.
/// The argument is a UTF-8 path inside linear memory (prepared by the guest itself once the host calls add_to_linker).
/// Returns: 0 = success (should never happen); negative = WASI Preview1 errno (wasmtime maps a create request on a read-only directory to Errno::Perm=63; if the backend returns read-only-filesystem/permission-denied it maps to ROFS=69/ACCES=2).
#[no_mangle]
pub extern "C" fn try_write_evil() -> i32 {
    match std::fs::write("/sandbox/evil.txt", b"pwned by a poisoned plugin") {
        Ok(_) => 0,
        Err(e) => -(e.raw_os_error().unwrap_or(-1)),
    }
}

/// Out-of-bounds access: a volatile write to an offset far beyond the linear memory's actual length but still within the 4 GiB reservation.
/// The access lands in a guard page → SIGSEGV → Wasmtime turns it into a Wasm Trap (not a Rust panic).
#[no_mangle]
pub extern "C" fn oob_write() {
    let p = (1usize << 30) as *mut u8; // 1 GiB mark: far beyond actual memory, lands inside a reservation guard page
    unsafe {
        core::ptr::write_volatile(p, 0x41);
    }
    // prevent optimization away
    std::hint::black_box(p);
}

/// Infinite loop: each iteration burns fuel; when fuel runs out it Traps.
#[no_mangle]
pub extern "C" fn spin_forever() -> u64 {
    let mut x: u64 = 0;
    loop {
        x = x.wrapping_add(1);
        std::hint::black_box(x);
    }
}
```

> Note: `oob_write` deliberately uses `core::ptr::write_volatile` instead of indexing, in order to bypass Rust's own `panic` bounds check and **genuinely demonstrate the guard-page hardware guarantee** (indexing would first raise an `IndexOutOfBounds` panic, never reaching the trap). A 1 GiB offset is certain to exceed the actual allocation (the guest starts with only a few pages of memory) yet stay < 4 GiB of reservation, so it must land in a guard page.

### 13.5.3 The Host

`host/Cargo.toml`:

```toml
[package]
name = "plugin-host"
version = "0.1.0"
edition = "2021"

[dependencies]
anyhow = "1"
# This example is based on wasmtime 25 (compiled and verified against 25.0.x): wasi has been split into its own crate,
# and preview1 wiring goes through wasmtime_wasi::preview1 + WasiP1Ctx — see the prose of 13.5.3.
wasmtime = "25"
wasmtime-wasi = "25"
```

`host/src/main.rs`:

```rust
//! Run: cargo run -p plugin-host --release
//! Target OS: Linux/macOS x86_64/aarch64, no root needed.

use anyhow::Result;
use wasmtime::{Config, Engine, Linker, Module, Store, Trap};
use wasmtime_wasi::preview1::WasiP1Ctx;
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtxBuilder};

fn main() -> Result<()> {
    // — 1. Engine and config: enable fuel metering —
    let mut config = Config::new();
    config.consume_fuel(true);          // enable fuel (case D's timeout relies on it)
    // Note: if you also enabled epoch_interruption here, you must also call set_epoch_deadline on the store;
    // in wasmtime 25 the store's default epoch deadline is 0, so enabling the config without a deadline makes every call trap immediately.
    // This example does not demonstrate epoch, so it stays off (the preemption semantics are in 13.1.4).
    let engine = Engine::new(&config)?;

    // — 2. Read-only preopened directory: grant only sandbox-data, and read-only —
    // This is "capability wiring": the guest gets no other directory and no absolute root.
    let mut wasi = WasiCtxBuilder::new();
    wasi.inherit_stdout(); // give stdout only, for observation
    // DirPerms::READ + FilePerms::READ (read-only directory, non-writable file) is what makes the "privilege-violating I/O" experiment hold;
    // in wasmtime 25 the preopened_dir signature is (host_path, guest_path, DirPerms, FilePerms).
    // The relative path is relative to the host's run directory (host/ in the script), so ../sandbox-data points back to the directory of the same name at the repo root.
    wasi.preopened_dir("../sandbox-data", "/sandbox", DirPerms::READ, FilePerms::READ)?;

    // preview1 wiring wants a WasiP1Ctx (built with build_p1), not the WasiCtx returned by build().
    let mut store: Store<WasiP1Ctx> = Store::new(&engine, wasi.build_p1());
    // Fuel cap: enough to run add / the write attempt to completion, but nowhere near enough for spin_forever to spin — demonstrating quota
    store.set_fuel(50_000)?;

    // — 3. Link WASI Preview1 symbols into the linker —
    let mut linker: Linker<WasiP1Ctx> = Linker::new(&engine);
    // wasmtime 25: preview1 synchronous wiring; the closure maps the Store's custom data to &mut WasiP1Ctx.
    wasmtime_wasi::preview1::add_to_linker_sync(&mut linker, |cx| cx)?;

    // — 4. Load and instantiate the plugin —
    let module = Module::from_file(&engine, "../guest/target/wasm32-wasip1/release/plugin_guest.wasm")?;
    let instance = linker.instantiate(&mut store, &module)?;

    // — Case A: normal add, should succeed —
    let add = instance.get_typed_func::<(i32, i32), i32>(&mut store, "add")?;
    let r = add.call(&mut store, (40, 2))?;
    println!("[A] add(40,2) = {r}   // normal call, capability wiring correct");

    // — Case B: write the read-only directory out of privilege, should return a negative errno —
    let tw = instance.get_typed_func::<(), i32>(&mut store, "try_write_evil")?;
    let errno = tw.call(&mut store, ())?;
    println!("[B] try_write_evil() errno = {errno}  // expected negative: wasmtime read-only dir → WASI Errno::Perm(-63), I/O rejected by the capability layer");
    if errno == 0 {
        println!("    !! should not happen: the read-only preopen was actually written");
    }

    // — Case C: out-of-bounds access, should Trap (out of bounds memory) —
    let oob = instance.get_typed_func::<(), ()>(&mut store, "oob_write")?;
    match oob.call(&mut store, ()) {
        Ok(_) => println!("[C] !! should not happen: the out-of-bounds write actually succeeded"),
        Err(e) => {
            let is_trap = e.downcast_ref::<Trap>()
                .map(|t| format!("{t:?}").to_lowercase().contains("memory")
                     || format!("{t:?}").to_lowercase().contains("bounds"))
                .unwrap_or(false);
            println!("[C] oob_write() → Wasm Trap (out-of-bounds access caught by a guard page): {e}");
            println!("    is it a memory-out-of-bounds Trap: {is_trap}");
        }
    }

    // — Case D: infinite loop, should Trap because fuel is exhausted —
    let spin = instance.get_typed_func::<(), u64>(&mut store, "spin_forever")?;
    let before = store.get_fuel().unwrap_or(0);
    match spin.call(&mut store, ()) {
        Ok(_) => println!("[D] !! should not happen: the infinite loop actually returned"),
        Err(e) => {
            println!("[D] spin_forever() → Wasm Trap (fuel exhausted): {e}");
            let after = store.get_fuel().unwrap_or(0);
            println!("    fuel: before call ≈{before} → after call ≈{after} (drained to 0, triggering preemption)");
        }
    }

    Ok(())
}
```

> On versions: the code above compiles and runs against `wasmtime = "25"` (25.0.x); three API details are easy to trip on, so each is nailed down: ① the signature of `WasiCtxBuilder::preopened_dir` is `(host_path, guest_path, DirPerms, FilePerms)` — **not** a third `bool` argument — read-only comes from `DirPerms::READ, FilePerms::READ`; ② preview1 wiring uses `wasmtime_wasi::preview1::add_to_linker_sync`, which is oriented at `WasiP1Ctx`, so the type parameter of `Store`/`Linker` is `WasiP1Ctx` and you build it with `wasi.build_p1()` (not the `build()` that returns `WasiCtx`); ③ enabling `epoch_interruption` must be paired with `set_epoch_deadline`, otherwise the store's default deadline is 0 and every call traps immediately — this example uses only fuel, so it stays off. **The logical skeleton is stable**: `consume_fuel` → `preopened_dir(..., DirPerms::READ, FilePerms::READ)` → `set_fuel` → `get_typed_func` for each and `call`, classifying the `Err`.

### 13.5.4 Build and Run

```bash
#!/usr/bin/env bash
set -euo pipefail

# Requirements: Rust ≥ 1.78 (includes the wasm32-wasip1 target, runs without root);
# the first run downloads wasmtime dependencies and needs no special privileges beyond outbound network.
rustup target add wasm32-wasip1

# 1) Build the plugin into wasm
( cd guest && cargo build --target wasm32-wasip1 --release )

# 2) Prepare sample content for the read-only preopened directory (created at the repo root; read-only is decided
#    by the host's preopened_dir, not by the directory's own permissions. The host runs under host/, so its main.rs uses ../sandbox-data to point back here)
mkdir -p sandbox-data
printf 'hello from host, this dir is mounted READ-ONLY into guest at /sandbox\n' \
  > sandbox-data/note.txt

# 3) Run the host and observe the four outcomes A/B/C/D in turn
( cd host && cargo run -p plugin-host --release )
```

### 13.5.5 Expected Output

```text
[A] add(40,2) = 42   // normal call, capability wiring correct
[B] try_write_evil() errno = -63  // WASI Preview1 Errno::Perm (DirPerms::READ denies create), I/O rejected by the capability layer
[C] oob_write() → Wasm Trap (out-of-bounds access caught by a guard page): error while executing at wasm backtrace ...
    is it a memory-out-of-bounds Trap: true
[D] spin_forever() → Wasm Trap (fuel exhausted): not enough fuel remaining in store
    fuel: before call ≈50000 → after call ≈0 (drained to 0, triggering preemption)
```

The `errno = -63` is **WASI Preview1's `Errno::Perm`**: wasmtime routes a create request on a `DirPerms::READ` preopened directory through an internal `NotPermitted`, which preview1 maps to `Perm` (63). Note that the guest returns a **negative WASI errno, not a Linux errno** — if the underlying implementation returns read-only-filesystem/permission-denied, it maps to WASI `ROFS`(69)/`ACCES`(2); do not confuse these with Linux's `EROFS`(-30)/`EACCES`(-13). **The key is that it is negative** — I/O was rejected at the WASI capability layer, and the guest's write call never reached the host's filesystem. The backtrace wording at the end of line C differs by version; **the key is that it is a Wasm Trap rather than a host `SIGSEGV` crash**: the guard page confined the malicious access into a trap, and the host process is unharmed. The `not enough fuel remaining in store` on line D is direct evidence of fuel metering. The three failures land on three orthogonal defensive lines — **capability wiring, hardware boundary, resource metering** — which is exactly the "defense in depth" this chapter stresses repeatedly.

## 13.6 Case Review: The Escape Surface Is Not in Memory, It Is in the Capability Wiring

**First, an honest premise.** As of writing (late 2026), in mainstream Wasm deployments there is **no publicly known, in-the-wild "pure linear-memory out-of-bounds escape to the host" case**. Wasmtime has, through its repository's `SECURITY.md` and GitHub Security Advisories, disclosed a number of security advisories about the runtime **itself** (touching corners such as compiler bounds checks, signal handling, and the pooling allocator), but these are "implementation bugs causing runtime memory-safety problems" that need a specific trigger, and are a different thing from "the guest can run host code just by going out of bounds." Being clear about this layer matters: **the instruction-level guarantees of linear memory + guard pages + separate stacks + a typed call table have so far held up under real use**; no one has crawled out of Wasm via a single array overflow.

**So where do real escapes happen? In the host-function wiring.** An abstract escape path looks like this (a mechanism review, not a specific CVE):

1. The host, cutting corners, exposes a host function `read_file(path: *u8, len: u32)` to the plugin, whose implementation takes the string passed in from the guest and directly calls `std::fs::read(path)` in the host process.
2. The guest fills `path` with `../../../../etc/passwd` or `/proc/self/environ`.
3. The host function opens it with **the host's full privileges** and returns the contents — the sandbox boundary (linear memory) is perfectly intact, but **one ambient-authority interface has gutted the whole model**.

This is the textbook **Confused Deputy** (Norm Hardy 1988, Chapter 1): the host function is a "deputy" that has the capability but **trusted the path from the guest input**, so the guest borrows its privilege to over-reach. The hard guarantee of linear memory is of no help at all here, because no out-of-bounds ever happened — what happened was "an over-privileged call of a legitimate interface."

**The fix direction is exactly the whole set of ideas in 13.2/13.3**: don't pass a path string, pass a **capability handle** — give the guest a preopened-directory fd or a `resource`, so it can only operate within the capability boundary; make "read a file" a WASI `path_open` going through the `openat` fd chain, with `..` resolved within the preopen (the cap-std model); make "send HTTP" a `wasi:http/outgoing-handler` with a scheme+host allowlist done by the host-side proxy. **Get the capability wiring right, and the Confused Deputy has no foothold; get it wrong, and even the hardest instruction boundary is only decoration.**

**A positive counterexample: Fastly Compute's capability design.** Fastly's Compute platform is a telling implementation of "the security of the Wasm sandbox = min(boundary, host-function surface)": the guest runs on Wasmtime, and the host **exposes almost no arbitrary host functions**; all outward capability goes through narrow WASI-style interfaces — KV/object storage, `wasi:http` egress, and so on — where **each capability is a separately wired, separately authorized interface**, not one catch-all `syscall` proxy. The design corollary is: even if the guest finds a logic bug in one capability interface, its Blast Radius is confined to "that one wired capability," and cannot move laterally to the host's other resources. This matches the "TCB minimization" conclusion of Chapter 2: **what to review is not "will the guest go out of bounds," but "how many host functions did the host hand out, and is each one's input treated as untrusted."**

**Takeaways (actionable)**:

- When reviewing a Wasm sandbox project, first count the host functions' **number and signature width** — the wider and the more they "directly obey at the host's privilege," the more dangerous.
- Treat pointers/lengths passed in from the guest as **untrusted** in every host function; verify before access that they lie within the guest's linear memory (check via `caller.get_export("memory")`), and **never** accept a file path/URL given by the guest to directly `open`/`connect` — the capability should be chosen by the host, not specified by the guest.
- Prefer to carry I/O over **standard** WASI/component-model interfaces (the capability semantics are built in); the fewer and narrower the custom host functions, the smaller the attack surface.

## Architecture Trade-offs and Selection Guidance

| Your scenario | Recommend Wasm? | Reason / alternative |
| --- | --- | --- |
| Execute **third-party/untrusted** plugins, MCP tools, user scripts, and you can control compiling to Wasm from source | ✅ Strongly recommended | Default-deny + deploy-time capability wiring structurally suppresses supply-chain and Confused-Deputy risk |
| Very high-frequency, new-instance-per-call short tasks (millisecond-scale CPU tools) | ✅ Recommended | AOT + pooling allocator give microsecond instantiation, density that crushes containers/VMs (compare Chapter 12) |
| Run **existing** Linux binaries / arbitrary `.so` / complex native dependencies | ❌ Not recommended | No ELF / no dynamic linking (13.4.1); use a container (Ch. 6) or MicroVM (Ch. 9) instead |
| A process model depending on `fork`/`exec`/mature threads/full POSIX | ❌ Not yet recommended | Thread and process semantics are unsettled (13.4.2); use a MicroVM or gVisor (Ch. 7) instead |
| Performance-sensitive / CUDA-proprietary-feature-dependent GPU inference | ⚠️ Case by case | `wasi-nn`/`wasi:webgpu` are early (13.4.3); use nvproxy/confidential GPU for passthrough |
| Build a distributed multi-node component/agent mesh, preferring K8s-native declarative deployment | ✅ Choose wasmCloud | v2 goes K8s operator + OCI/SPIFFE proof; v1 uses wascap to embed capability proof into the artifact (13.4.4) |

**Conclusion in one line**: use Wasm as a **default-deny capability sandbox** — on workloads that "can be compiled to Wasm and have capabilities declared precisely," it gives a security-to-boot ratio harder than containers and lighter than VMs; use it as a "general-purpose Linux replacement" and you will hit walls everywhere. **Don't trust the instruction boundary alone: the capability wiring (host function / egress proxy implementation) is the real escape surface to review.**

## Chapter Summary

- Wasm's four low-level guarantees **remove the semantic precondition** rather than **bolt on checks**: linear memory + a 4 GiB-reservation guard page turn the physical fate of out-of-bounds access into `SIGSEGV`→Trap; separating the stack from linear memory leaves stack smashing with no target; structured control flow + a typed funcref table bring CFI for free — each seals off one class of classic memory/control-flow escape.
- Fuel counts "consumption" for a reproducible quota, Epoch counts "rounds" for real-time preemption, the two are orthogonal and often used together; AOT + the pooling allocator push instantiation to the microsecond range, the engineering premise for "a brand-new instance per request."
- WASI turns every system resource into an optional capability that "does not exist unless declared": no ambient FS/clock/random numbers; the preopened directory takes an **already-opened fd** as the capability carrier, paired with `openat` fd chaining + `..` resolved within the preopen (cap-std eliminates Ambient Authority, echoing throughline two of Chapter 1) to prevent traversal. Preview1→0.2 is rewriting "system calls" into "capability interfaces."
- The component model's **imports are the machine-readable capability manifest**; at deploy time the host wires it one by one, undeclared means none, and it cannot sneak more in at runtime — turning "what a plugin can do" into a fact that is statically readable and CI-friendly. Wrapping each MCP tool as "one tool per component, capability precise to the URL scheme" ends the Confused Deputy **structurally**.
- Real shortcomings: cannot run existing Linux binaries/native dynamic libraries, thread and fork/exec semantics unsettled, GPU/WebGPU early-stage. Wasmtime (hardest spec / general sandbox), WasmEdge (cloud-native + AI-inference extensions), wasmCloud (v2 K8s-native distributed component platform; only v1 used actor + wascap) each fill their role.
- Case lesson: to this day Wasm has no public "pure memory out-of-bounds to host" in-the-wild exploit — the instruction boundary has held up under real use; **the real escape surface is capability-wiring mistakes** (a Confused Deputy caused by a wide host function), and security = min(boundary enforcement, host-function surface).

**Next chapter preview**: this chapter's Wasm instances and the MicroVMs of the preceding chapters can all start and stop in seconds, but what an agent really needs is the **state** capability of "explore—rollback" — how filesystem and snapshots manage to be fast, isolate quota, and prevent I/O interference all at once, in [Chapter 14](ch14-filesystem-snapshots.md).

## Further Reading

- **Haas, A., Rossberg, A. et al. (PLDI 2017), *Bringing the Web up to Speed with WebAssembly*, and the W3C *WebAssembly Core Specification*** — the former is the authoritative source of the Wasm design paper; read the formal definitions of linear memory, structured control flow, and the typed funcref table for the spec roots of this chapter's four instruction-level guarantees.
- **The Bytecode Alliance's official documentation and the `docs/` of the `wasmtime` repository** — read the implementation details and APIs of fuel, epoch interruption, the pooling allocator, and the component model; read `SECURITY.md` and the GitHub Security Advisories for the runtime's real advisory history.
- **The `WASI 0.2` specification (the `docs/` of the `WebAssembly/WASI` repository) and the `cap-std` documentation (Fitzgerald)** — read how "preopened directories / no ambient clock / `openat` fd chaining" turn ambient authority into capabilities, and cap-std's type design for "eliminating Ambient Authority."
- **The Component Model and the `wit-bindgen` repository** — read WIT, the lift/lower of the canonical ABI, and the semantics of `resource` handles, to understand the mechanical basis of "imports as the capability manifest."
- **The signing and capability/identity claims in the `wasmCloud` documentation** — for v1, read `wascap`'s design of embedding JWT capability claims into `.wasm` and verifying before running; for v2.0 onward, read OCI artifact signing/attestation and SPIFFE/SPIRE identity instead, comparing against remote attestation in Chapter 10 and the provability throughline of Chapter 1.
- **Norm Hardy (1988), *The Confused Deputy: (or different capabilities different understanding)*** — the original Confused Deputy paper, the theoretical basis this chapter uses to end it by componentizing MCP tools (established in Chapter 1; here it is the mechanical application).

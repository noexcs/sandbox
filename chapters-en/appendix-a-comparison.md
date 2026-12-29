# Appendix A A Panoramic Comparison of Mainstream Sandbox Technologies — Quick Reference

> This table is the engineering quick-reference distillation of the isolation spectrum in Chapter 1 and the selection matrix in Chapter 17. Every "typical" figure is an order-of-magnitude reference drawn from public materials and official documentation — **not** a rigorous benchmark conclusion; hardware and kernel generations can shift the numbers by an order of magnitude. Unless marked "end-to-end," cold-start figures are stated at the kernel/engine level (excluding image pull and decompression); for end-to-end numbers, see Chapters 14 and 16.

## A.1 The Main Table: Six Families

| Technology family | Representative projects | Isolation boundary | Typical cold start | Memory overhead | Arbitrary Linux binary | GPU support | Typical use case |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| **OS process primitives** | Linux: `bwrap`, Landlock; macOS: Seatbelt; Windows: Job Object/AppContainer | Shared kernel (policy-constrained) | < 10 ms | Very low (KB-scale) | Yes (Linux primitives only; Seatbelt and Job Object run only their own platform's native binaries) | Native support | Local Coding Agents, restricted execution of CLI tools |
| **Standard/hardened containers** | Docker, `containerd`, Podman, Sysbox | Shared kernel (configuration-hardened) | 50–300 ms | Low (MB-scale) | Yes | Mature support | Internal semi-trusted microservices, CI tasks with moderate isolation requirements |
| **User-space kernel** | gVisor (`runsc`) | A user-space kernel intercepts syscalls; the host kernel exposes only a narrow surface | ~100 ms order of magnitude | Moderate (tens of MB per Sentry) | High compatibility (some special syscalls restricted) | Supported via `nvproxy` | Public cloud/K8s multi-tenancy without KVM, compute-intensive workloads |
| **MicroVM** | Firecracker, Cloud Hypervisor, Kata Containers | Dedicated guest kernel + hardware virtualization | 100–250 ms (snapshot restore < 100 ms; the Firecracker paper reports < 125 ms) | Fairly low (the Firecracker paper reports < 5 MiB per VMM; the guest kernel is accounted separately) | Full support | Cloud Hypervisor/Kata support VFIO passthrough | Multi-tenant AI Agent code execution, strong-isolation Serverless |
| **In-process Isolate** | V8 Isolates, Deno, Cloudflare Workers | Language-runtime heap boundary (+ outer OS backstop) | < 5 ms | Very low (multiple instances share a single process) | No (JS/TS/Wasm) | No | Edge functions, ultra-low-latency lightweight scripts and API transforms |
| **WebAssembly** | Wasmtime, WasmEdge, wasmCloud | Linear memory + guard pages + WASI capability model | Microseconds–milliseconds (AOT + instance pool) | Very low | No (must compile to Wasm) | Early exploration (proposals such as `wasi:webgpu`) | Plugin systems, MCP tool sandboxes, default-zero-permission function composition |

## A.2 The Second Dimension: Security and Operational Attributes

| Family | Kernel attack-surface exposure | Escape difficulty (qualitative history) | Cold-start percentile stability | State snapshot/fork | Audit attachment point | Multi-tenant hostility tolerance |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| OS process primitives | High (policy merely narrows it) | Low — a policy flaw is an escape | Excellent | Weak (depends on CRIU, brittle) | Host eBPF/LSM logs | Low: suited to semi-trusted or local |
| Hardened containers | High | Medium-low — misconfiguration accounts for most escapes | Good | Medium (OverlayFS layers) | Host eBPF + CRI events | Medium-low: internal multi-tenancy |
| gVisor | Medium (Sentry wraps the host surface with seccomp) | Medium-high — requires breaching Sentry's syscall/filesystem implementation (all four flaws in that chain in 20.2.4 lie in Sentry/DirectFS); Gofer is another independent surface | Good (Systrap platform) | Good (checkpoint/restore is a first-class citizen) | Full observability inside Sentry | Medium-high: well-precedented on public multi-tenant networks |
| MicroVM | Low (dedicated kernel + minimal VMM) | High — must penetrate the guest kernel plus the VMM's seccomp, two layers | Snapshot path excellent; full cold start good | Excellent (memory snapshot + UFFD demand paging) | VMM side + guest agent | High: the default for cloud-vendor multi-tenancy |
| V8 Isolate | Shared host kernel + shared engine address space | An engine vulnerability = cross-tenant; relies on mitigations and sharding | Extremely good | None (stateless model) | Instrumentation inside the runtime | Medium: public-internet edge, dependent on engine health |
| Wasm | Low (no system interface by default) | Depends on the width of the host's wiring | Extremely good | Weak (only precompiled modules are serializable; running-instance state has no built-in snapshot by default — the Wasmtime in 19.3 reports `memory_snapshot: false` outright) | Full observability on the host side | High: under a capability-minimization premise |

## A.3 One-Page Decision Points (full version in Chapter 17)

1. **First ask whether the workload can compile to Wasm/JS** — if so, enter the "language runtime" family, where the density and determinism payoffs are enormous.
2. **Need a full Linux toolchain?** Yes → choose among container / gVisor / MicroVM.
3. **Are the tenants explicitly hostile?** Yes → MicroVM (if KVM is available) or gVisor (if KVM is unavailable); "hardened containers" only merit semi-trusted internal workloads.
4. **Need a GPU?** Within the MicroVM family, Cloud Hypervisor/Kata (VFIO), or gVisor `nvproxy`; for confidential scenarios look at NVIDIA CC.
5. **Running an Agent on a local development machine?** OS primitives (Linux `bwrap`/Landlock, macOS Seatbelt, Windows Job Object/AppContainer) plus a proxy chokepoint — see Chapter 5.
6. **Whichever layer you pick, design egress networking and the credential scheme independently** (Chapter 15): collapsing the network does not resolve automatically with stronger isolation.

# Appendix D: A Reading Roadmap of Classic Papers, Specifications, and Open-Source Projects

> Organized as "foundational theory → the core systems of each family → modern specifications and engineering practice → new threats of the AI era". Every entry states **what to read, which sections, and why**. Items marked 🔁 are ones worth close re-reading, repeatedly.

## D.1 Foundational Papers (chronological)

| Year | Paper / authors | What to read | Related chapters |
| :--- | :--- | :--- | :--- |
| 1966 | *Programming Semantics for Multiprogrammed Computations* (Dennis & Van Horn) | The origin of capability security: authorization through object handles rather than global names | 1, 13 |
| 1974 | 🔁 *Protection* (Lampson, ACM SIGOPS Operating Systems Review 8(1)) | The access-matrix model and protection domains: the starting point of modern access-control theory (the similarly titled *Protection in Operating Systems* is the HRU paper in the next row) | 1 |
| 1975 | 🔁 *The Protection of Information in Computer Systems* (Saltzer & Schroeder) | The eight design principles: economy of mechanism, complete mediation, least privilege, open design, psychological acceptability … map each one onto today's practice | 1, 5, 15 |
| 1976 | *Protection in Operating Systems* (Harrison, Ruzzo & Ullman, CACM) | Formalizes the protection matrix and proves its safety question undecidable — the boundary of "can a policy be verified by an algorithm" | 1 |
| 1988 | 🔁 *The Confused Deputy* (Norm Hardy) | The exact construction of confused-deputy privilege abuse and its "capability transfer" antidote; required reading for understanding MCP / delegated authorization | 1, 13, 15 |
| 1993 | *Efficient Software-Based Fault Isolation* (Wahbe, Lucco, Anderson, Graham) | The original SFI idea: instruction rewriting + address masking; the ancestor of today's Wasm/V8/NaCl | 11, 13 |
| 2005 | *The Sorcerer's Apprentice* (Halderman et al., IEEE Security & Privacy Magazine) | Ambient authority running amok in scheduled jobs — the canonical study of ambient-authority harm | 1, 15 |
| 2006 | 🔁 *Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control* (Mark S. Miller, PhD dissertation) | The full argument for POLA, the E language's capability model, and a rigorous definition of the "object capability" | 1, 13 |
| 2009 | *seL4: Formal Verification of an OS Kernel* (Klein et al., SOSP 2009) | Mechanically checkable proofs of functional correctness; verification cost and the "assumption boundary" (the 2010 CACM article is the survey version) | 21 |
| 2017 | *Hyperkernel: Push-Button Verification of an OS Kernel* (Nelson et al., SOSP) | A tiny kernel that reuses x86 hardware isolation plus one-click SMT verification; a template for verifying a small TCB | 21 |
| 2020 | 🔁 *Firecracker: Lightweight Virtualization for Serverless Applications* (Agache et al., NSDI 2020) | MicroVM design goals, the jailer's defense-in-depth, and the measurement basis behind the cold-start/density numbers | 8, 9 |
| 2021 | *Доверяй, но проверяй: SFI Safety for Native-Compiled Wasm* (VeriWasm, Johnson et al., NDSS) | Produces SFI isolation proofs for native binaries compiled from Wasm; deployed in production at Fastly | 21 |

## D.2 System-Implementation Papers (learn one family thoroughly)

- **gVisor**: the official design document *The gVisor API Manual* and the blog post "The gVisor open source sandbox". Read how responsibilities split among Sentry/Gofer/netstack and the evolution of platforms (ptrace → KVM → systrap). → Chapter 7
- **KVM**: *kvm: the Linux Virtual Machine Monitor* (Kivity, Kamay, Laor, Lublin, Liguori, Linux Symposium 2007) + the kernel's `Documentation/virt/kvm/api.rst`. Read VMCS/VM-Exit and the `KVM_RUN` loop. → Chapter 8
- **VirtIO**: *VirtIO: Towards the Integration of I/O Virtualization* and Chapter 2 of the OASIS VirtIO 1.x specification (split/packed virtqueue). → Chapter 8
- **Chromium**: the Chromium Security design documents (Sandbox Design, Site Isolation, and the V8 Sandbox blog series). Read "zero privileges in the target process + broker mediation + strongly typed IPC". → Chapter 11
- **V8**: the V8 Security blog posts "Sandboxing in V8 and beyond" and "On \"danger V8\"". Read how the V8 sandbox downgrades an engine RCE into constrained read/write. → Chapter 12
- **CHERI**: *The CHERI capability model: Revisiting RISC in an age of risk* (Woodruff et al., ISCA 2014); for the engineering angle continue with *CHERI: A Hybrid Capability-System Architecture for Scalable Software Compartmentalization* (Watson et al., IEEE S&P 2015) + the Morello platform documentation. → Chapter 21
- **Side channels**: *Spectre Attacks* (Kocher et al.), *Meltdown* (Lipp et al.), *L1TF/Foreshadow*, *Downfall* (Moghimi et al., USENIX Security 2023). For each, read the threat model and mitigation sections. → Chapter 20

## D.3 Core Specifications (must-read for engineering)

| Specification | Key parts | Related |
| :--- | :--- | :--- |
| OCI Runtime Specification | the security fields of `config.json`: `linux.namespaces`, `uidMappings`, `capabilities`, `seccomp`, `maskedPaths`, `readonlyPaths`, `resources` | 3, 6 |
| Linux `man-pages` | `namespaces(7)`, `user_namespaces(7)`, `cgroups(7)`, `seccomp_unotify(2)`, `landlock_*` | 3, 4, Appendix B |
| Landlock kernel documentation | `Documentation/userspace-api/landlock.rst` + the ABI version table | 4 |
| WASI Preview 2 / 0.2 | the preopen/capability model of the WASI `filesystem`, `sockets`, `http`, and `io` interfaces | 13 |
| WebAssembly Component Model / WIT | `canonical-abi` (lift/lower), the `wasi:http/*` handler interfaces | 13 |
| VirtIO 1.2 | virtqueue layout, MMIO/PCI transports | 8 |

## D.4 Open-Source Projects (ordered by "run it first, then read the source")

- **Bubblewrap (`bwrap`)**: the minimal SUID-free isolation engine. Read the namespace assembly and the bind-mount ordering in `bubblewrap.c`. → Chapter 5
- **runc**: read the `specconv`/`createLinux` code paths and the CVE-2024-21626 fix commit (fd leak, `closeFrom`). → Chapter 6
- **gVisor**: read `runsc` startup, the syscall table in `pkg/sentry`, and `gofer` with 9P/LISAFS. → Chapter 7
- **Firecracker**: read the `vmm` main loop, the jailer's chroot/cgroup/seccomp assembly, and the `snapshot` module. → Chapter 9
- **Cloud Hypervisor**: read `vm-virtio`/`vm-device` and `vfio`/hotplug. → Chapter 9
- **Kata Containers**: read `runtime-rs`/virtcontainers, the `agent`, and the `virtio-fs` integration. → Chapter 9
- **rust-vmm**: `kvm-ioctls`, `vm-memory`, `virtio-queue` — the Lego bricks of a modern VMM. → Chapter 8
- **Wasmtime**: read the `cranelift` compilation flow, `InstancePre`/pooling allocator, `fuel`/`epoch` interruption, and `wasi-common` preopens. → Chapter 13
- **kubernetes-sigs/agent-sandbox**: read the `SandboxTemplate`/`SandboxClaim` CRDs and the controller lifecycle. → Chapters 16, 17
- **Landlock (`landlock` crate / the `sandboxer` example)**: read ruleset construction and ABI probing. → Chapters 4, 19
- **Falco / Tetragon**: read the syscall-event rule DSL and how eBPF probes are attached. → Chapter 18

## D.5 New Threats of the AI Era (keep tracking; highly time-sensitive)

- OWASP *Top 10 for LLM Applications* (especially LLM01 Prompt Injection and LLM06 Excessive Agency — numbered LLM08 in the 2023 edition).
- Simon Willison's series of essays on **prompt injection** and the "**lethal trifecta**" (private data + untrusted content + an outbound communication channel). → Chapters 2, 15, 20
- **Official blog posts** such as OpenAI's on **Codex** long-running tasks / sandbox escape and Anthropic's on the Claude Code sandbox (first-party sources on escapes and isolation practice). → Chapters 17, 20
- Security-research reports on malicious **MCP servers / the tool ecosystem** (supply chain + indirect injection). → Chapters 2, 13, 20
- The NVIDIA *Confidential Computing* whitepaper and remote-attestation (RIM/SPDM) documentation. → Chapter 10

## D.6 Three Reading Routes (by goal)

- **Building foundations (2 weeks)**: Saltzer & Schroeder → Miller's POLA → `namespaces(7)`/`cgroups(7)`/`seccomp_unotify(2)` → run every experiment in Chapters 3/4 once through.
- **Going to production (1 week)**: the Firecracker paper → the security fields of the OCI Runtime Spec → the Appendix C checklist → Chapters 15/17/19.
- **Watching the frontier (ongoing)**: CHERI/Morello → seL4/Hyperkernel/VeriWasm → the Agent-Native OS → OWASP LLM Top 10 + lethal trifecta.

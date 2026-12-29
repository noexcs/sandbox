---
layout: home

hero:
  name: Sandbox Systems
  text: Design & Implementation
  tagline: A systems engineer's monograph on process isolation, containers, user-space kernels, MicroVMs, WebAssembly, and production-grade security architecture for AI agents.
  actions:
    - theme: brand
      text: Start reading
      link: /en/preface
    - theme: alt
      text: Jump to Chapter 1
      link: /en/chapters/ch01-nature-of-sandbox

features:
  - title: Parts I–II · Theory & OS Primitives
    details: Rice's theorem, POLA, and the confused-deputy problem, then Linux namespaces, cgroups v2, seccomp, Landlock, and cross-platform local sandboxes.
    link: /en/chapters/ch01-nature-of-sandbox
  - title: Parts III–IV · Containers, User-Space Kernels & MicroVMs
    details: The truth about OCI isolation boundaries, gVisor's Sentry/Gofer design, KVM/VirtIO, Firecracker snapshot restore, and confidential-computing TEEs.
    link: /en/chapters/ch06-oci-container-hardening
  - title: Parts V–VI · Wasm, Browsers & Core Subsystems
    details: Chromium's sandbox, V8 isolates, the WASI component model, copy-on-write storage, and zero-trust egress proxies with zero credential exposure.
    link: /en/chapters/ch11-sfi-chromium-sandbox
  - title: Parts VII–VIII · AI Agent Practice & Offense/Defense
    details: Observable, provable agent sandbox architecture; a production mini-sandbox built from scratch; real escape-chain retrospectives; CHERI and formal verification.
    link: /en/chapters/ch17-agent-sandbox-architecture
---

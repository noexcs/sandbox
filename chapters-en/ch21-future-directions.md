# Chapter 21 The Future of the Sandbox — Hardware Evolution, Formal Verification, and Autonomous-Agent Security

> **Learning objectives**:
> - Explain why capability hardware can drive the cost of fine-grained in-process compartments close to zero, and where it still stumbles today;
> - Distinguish the three tiers of Formal Verification (implementation correctness / design completeness / runtime-invariant preservation), and ask the three right questions of any "verified" system;
> - Sketch the key primitives of an Agent-Native computing substrate at three confidence levels (shipped / in progress / speculative);
> - On a CHERI platform, provoke a capability violation by hand and watch it turn from a silent memory-corruption into a locatable trap.

## 21.0 Opening: The Spectrum Has Not Disappeared — Its Two Ends Are Changing Shape

[Chapter 1](ch01-nature-of-sandbox.md) laid down an iron law: the more you share the host kernel, the faster the cold start, the lower the overhead, and the weaker the boundary; stronger isolation trades exactly the other way. This Isolation Spectrum governed nearly every selection conclusion in the book's first twenty chapters. Measured from the arrival of `chroot` in BSD in 1979, more than forty years have passed and the spectrum itself has not vanished — today, still, no system is both as light as a thread and as hard as an air gap. What is changing are the two ends of the spectrum:

- **The hardware end is getting cheaper.** CHERI (Capability Hardware Enhanced RISC Instructions) builds the "boundary" into the pointer itself: fine-grained isolation is no longer a heavy tool reserved for processes/VMs, and in-process Compartmentalization promises to approach zero cost.
- **The mathematical end is getting harder.** seL4 pins a microkernel implementation to its specification with machine-checkable mathematical proofs, and "no escape" becomes a theorem for the first time rather than a marketing slogan — of course a theorem has premises, and that is the part section 21.2 will honestly account for.
- **The workload itself is changing species.** What the sandbox protects is shifting from "a program written by a human engineer, reviewed, then deployed" to "an Agent whose code a model generates at runtime, drives by prompts, and lets autonomously decide what to call next." The tacit assumption in the threat model (Chapter 2) — "no one would maliciously exploit this benign code" — no longer holds.

What will the sandbox of the next decade look like? This chapter splits the answer into three threads: 21.1 on capability hardware, 21.2 on formal verification, and 21.3 on a next-generation computing substrate for clusters of autonomous agents. A closing chapter is allowed to look ahead, but every claim carries a confidence tag — **shipped** (usable in production today), **in progress** (prototype/paper stage, engineering not finished), **speculative** (the authors' extrapolation, with no mature implementation). Please read 21.3 as a design discussion, not a product datasheet.

```d2
# Deformation at both ends of the isolation coordinate system, converging on the autonomous Agent
direction: down

today: Today (chapter 1 coordinate system) {
  grid-columns: 1
  A: Process/container\ncheap but shares the kernel
  B: MicroVM\nstrong boundary but costly
}

morph: Deformation at both ends {
  grid-columns: 1
  C: CHERI capability hardware\nfine-grained isolation gets cheap
  D: seL4-style proof\nboundary becomes provable
}

E: Autonomous Agent\nboundary needs machine delegation/proof

today -> morph: { style.stroke-width: 0; style.stroke: transparent }
today.A -> morph.C
today.B -> morph.C
morph.C -> E
morph.D -> E
today.B -> E
```

## 21.1 Hardware-Level Capability Architecture: When the Pointer Steps Out of Bounds, the Hardware Interrupts It Immediately

### A Capability = a Pointer + Bounds + Permission Bits + an Unforgeable "Trust Bit"

A traditional pointer is just a 64-bit integer: wherever it points, you can read and write; once overwritten by an overflow, wherever it points is for the attacker to decide. CHERI's move is to promote the pointer into a first-class hardware type — the **Capability**. A 128-bit compressed capability encodes four things:

1. **Base and length**: the legal bounds of this memory region;
2. **Permissions**: loadable, storeable, executable, may-hold-capability, may-modify-bounds… trimmed as needed;
3. **Address**: the current cursor, which can move only within the bounds;
4. **Capability tag**: an **out-of-band** metadata bit (it does not occupy the 128 bits themselves; the cache/memory subsystem carries it alongside the data). The moment a capability is forged by integer arithmetic, partially overwritten, or "read out of a data region and reinterpreted," the tag will not be set, and the hardware treats it as illegal.

Item 4 is the crux: it disables, at the hardware level, the one path every exploitation chain must take — casting an integer `0x7fff...` into a pointer. You can only *derive* a new capability from a legitimate one, and derivation may only tighten bounds and permissions, never loosen them.

```d2
# CHERI: csetbounds tightens a capability
direction: down

A: Valid capability\nbase/len/perm/tag=1
B: Smaller capability\ntransferable sealable

A -> B: csetbounds tighten
```

(Continuing the figure above) every smaller capability must, on each memory access, pass the threefold hardware check of tag, address legality, and permission.

```d2
# CHERI: hardware check on every memory access
direction: down

B: Smaller capability\ntransferable sealable
C: Hardware access check\ntag∧address∧perm {
  shape: diamond
}
D: Access commits normally
E: Capability-violation trap\nkernel gets full context

B -> C
C -> D: pass
C -> E: any fails
```

(Continuing the figure above) once a check fails or a capability tag is forged, both fall onto the same violation-trap path, but the attacker is left with only a crash rather than a memory-write primitive.

```d2
# Forging the tag fails → trap → only a crash
direction: down

A: Valid capability\nbase/len/perm/tag=1
E: Capability-violation trap\nkernel gets full context
F: Process terminates/compartment restarts\nattacker gets a crash, not a write primitive

E -> F
A -> E: forge/overwrite tag=0 {
  style.stroke: "#DC2626"
  style.stroke-dash: 4
  style.stroke-width: 2
}
```

Every memory access — including a function return, a virtual call, or the internals of `memcpy` — passes this check. Going out of bounds no longer means "quietly corrupting an adjacent vtable," but "trapping on the spot."

### What the Instruction Set Looks Like

The ISA extensions of a capability architecture fall roughly into the following families (mnemonics differ across vendors; below is a stylized rendering in the flavor of CHERI-RISC-V / Arm Morello — the precise names are per each vendor's ISA documentation):

```pseudocode
; All of the below are illustrative (pseudo-assembly), showing the shape of the capability instruction family, not the exact text of any one ISA
CGetAddr   cd, cb          ; take the integer address from a capability — afterward it is no longer a capability and cannot be used to access memory
CGetBase   cd, cb          ; get the base
CGetLen    cd, cb          ; get the length
CGetPerm   cd, cb          ; get the permission bitmap
CSetBounds cd, cb, rs      ; tighten the bounds to rs bytes; widening traps
CSetOffset cd, cb, rs      ; move the cursor; stepping out of bounds yields an illegal capability outright
CAndPerm   cd, cb, rs      ; trim permissions (clear writable → become a read-only capability)
CSeal      cd, cb, cs      ; seal the capability into an object type: only ccall/cinvoke may use it to jump
CCall      cc, cd          ; make a controlled cross-compartment call along an "entry capability"; the hardware switches the PCC bounds
CReturn                       ; return from a compartment: the hardware checks whether the return-address capability came from this compartment's stack
CLD / CST  cd, off(cb)      ; capability load/store: bounds, permissions, and tag are checked by nature
```

Three things are worth pausing to look at twice: `CSetBounds` can only tighten, `CAndPerm` can only clear permissions, and after `CSeal` a capability can serve only as a "capability token" and cannot be read or written directly. These three "may-only-shrink, never-grow" properties give the delegation and the Principle of Least Authority (POLA) we discuss in section 21.3, for the first time, hardware-semantic backing: **how far a capability can be trimmed before you hand it to someone else is guaranteed by the hardware, not by the caller's self-discipline.**

### Morello: The Industrial Proving Ground for Capability Architecture

CHERI began around 2011 as a research project by the Cambridge Computer Laboratory and SRI International under DARPA funding; from 2014 Arm joined Cambridge's CHERI research, and in 2019 it launched the Morello programme (funded by the UK government, with Microsoft and others joining afterward), turning it into touchable hardware — **Morello**: an Arm-architecture experimental SoC with 128-bit capabilities integrated into a Neoverse N1-class out-of-order core, accompanied by FPGA and system-level FVP/QEMU models. The software stack is complete: **CheriBSD** (the CHERI edition of FreeBSD, which manages the initial distribution of capabilities and trap handling), a CHERI edition of LLVM/clang (mapping C/C++ pointers to capabilities), and the **Morello SDK**. Around the same period Microsoft and Cambridge were also pushing **CHERIoT** in the embedded direction: an RV32E-based capability processor and the open-source **CHERIoT RTOS**, aimed at MCU-class fine-grained isolation. Status: the SoC and software stack are **shipped** (for research/evaluation use); entering mainstream product lines is **in progress**.

Binaries on CheriBSD come in three ABI tiers, and understanding them is understanding CHERI's engineering tension:

- **hybrid**: ordinary integer pointers carry on as before, and only pointers explicitly annotated `__capability` are protected. Migration cost ≈ zero, protection ≈ local;
- **purecap**: every user-space pointer — including return addresses, frame pointers, and GOT entries — is a 128-bit capability, with complete spatial safety;
- **purecap-benchmark**: a measurement variant of purecap that sidesteps microarchitectural flaws unrelated to the capability model (such as the branch predictor), used to attribute the source of the overhead.

### The Death of the "One-Hop Out of Bounds" and the Zero-Overhead Vision for In-Process Compartments

Recall the software fault isolation (SFI) of Chapter 11: to keep untrusted code inside a linear memory region, the compiler must insert mask/compare instructions before every memory access. CHERI turns the very same thing into a free instruction, in hardware. Even cleverer is the **cross-compartment call**: one process can be carved into several compartments (kernel/driver/parser/crypto-primitive each in its own, each holding a narrow capability that covers only its own data), with the compartment boundary enforced by the PCC (program-counter capability) switch on `CCall`/`CReturn` — so much of the "least-privilege carving" that once required IPC or a process boundary can degrade into a single hardware check at function-call granularity. The OpenSSL and FreeBSD-component compartmentalization demonstrated by the CheriBSD team and Arm is exactly this route (in progress). The "zero overhead" of in-process compartments is a vision: the checks live in hardware, but the 128-bit pointer doubling is a physical fact — a 2025 IISWC empirical study of Morello (Singer et al., covering SPEC CPU2017, SQLite, QuickJS, and LLaMA.cpp for a total of 20 workloads) reports the pure-capability-mode end-to-end overhead range as "**from negligible to 1.65×**"; pointer-dense and access-sensitive workloads fare worst, the root cause being the extra memory-access volume and L1/L2 cache pressure that 128-bit capabilities bring; the authors also argue that most of the penalty comes from microarchitectural flaws of "patching a capability model onto an off-the-shelf 64-bit core," not from the capability model itself. The memory side is the same: purecap's resident set and data segment bloat markedly, a magnitude frequently seen in academic evaluations is **roughly 30% (depending on struct pointer density; a research-measurement figure, not an official benchmark number)**. In short, the bill for taking the boundary from "per page" to "per object" is paid by the memory subsystem, and the next generation of microarchitectures designed natively for the capability width will thin that bill. The ecosystem's migration cost is equally real: the C world must be recompiled wholesale, third-party binaries and JITs must realign to the ABI, and the full-stack port of Linux/distributions is years out and still under way — this, not any dispute over the technology, is the fundamental reason CHERI has so far stayed an "evaluation platform" and not a shelf product.

**CHERI versus three close relatives already introduced in this book** (MPK/MTE/PAC all already appeared in Chapter 11):

| Dimension | CHERI | MTE (Memory Tagging Extension) | PAC (Pointer Authentication Codes) | MPK/PKU (Memory Protection Keys) |
| --- | --- | --- | --- | --- |
| Boundary granularity | Per object / per memory access (base+len travels with the pointer) | A 4-bit tag at 16-byte granularity | No notion of bounds, only checks that the pointer has not been tampered with | One key (4 bits) per page, allocated statically by the kernel/runtime |
| Protection target | Spatial safety (out-of-bounds/type confusion) + evolvable temporal safety | Spatial + partial temporal (use-after-free, probabilistic detection) | Control-flow hijack: forging return addresses/function pointers | Coarse compartments (e.g. the metadata pages of V8's heap sandbox) |
| Detection nature | Deterministic: checked on every memory access | **Probabilistic**: 16 tag values, a single miss probability of 1/16 | Cryptographic strength: tampering is rejected outright | Deterministic, but bounds are maintained by hand in software |
| Performance/memory cost | Pointer doubling, 128-bit memory-access pressure; measured overhead negligible to 1.65× | Very low (tags stored out of band, checking near-zero cost) | Very low (a few instructions) | Switching near-zero (the PKRU instruction), but only 16 keys |
| Ecosystem maturity | CheriBSD usable, Morello evaluation platform; not yet seen in mainstream product lines | From Armv8.5-A onward, the heap tagging of Pixel 8/Android is already in use; HWASan is its software predecessor | Mass-produced from Armv8.3-A onward, enabled by default on iOS/macOS | Mass-produced on Intel's server line, in production use by Chromium |
| Key shortcoming | Migration cost, memory bloat | Probabilistic detection can be evaded by repeated attempts | Does not stop out-of-bounds read/write of data | Granularity too coarse to protect a single object |

Selection implication: MTE/PAC are "the tourniquet you can apply today," whereas CHERI is "the root-cause surgery that means swapping the ISA." In the years before you can get your hands on a CHERI machine, the defense-in-depth stack (Chapter 2's idea) of MTE + PAC + V8/MPK compartments remains the real-world answer.

## 21.2 Formal Verification: Handing the Isolation Boundary Over to Mathematics

### Three Tiers of Proof

"This sandbox is formally verified" is a dangerous sentence, because at least three strengths of "verification," wildly different in force, share the one word. This book draws one main axis (auxiliary properties are omitted from the figure):

```d2
# Three-layer proof stack of verifiable isolation and its breakpoints
direction: down

L3: Layer 1 C implementation\nrefines spec · seL4
L2: Layer 2 completeness\nnon-interference → isolation
L1: Layer 3 runtime\nper-instruction · VeriWasm

L3 -> L2: a hole in the spec collapses all {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}
L2 -> L3: implementation diverges, theorem decouples {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}
```

- **Tier 1 (implementation correctness)**: the machine checks that "this code behaves, on all inputs, exactly as the formal specification says." seL4 was the pioneer: Klein et al. announced at SOSP 2009 the functional-correctness proof of a microkernel completed in Isabelle/HOL — a kernel of about 8,700 lines of C plus 600 lines of assembly; the machine-checkable Isabelle proof scripts totaled about 200,000 lines at first completion and accumulated to about 500,000 lines under subsequent maintenance; the official accounting puts design, documentation, implementation, and verification together at about 25 person-years, with an estimate that a redo with today's understanding could fall below 10 person-years. This was the first "implementation-level" complete proof in the history of OS kernels (shipped).
- **Tier 2 (design completeness)**: prove that the specification itself satisfies the isolation property. The seL4 team filled in, starting in 2012, the integrity and (constrained) non-interference confidentiality theorems, turning "the kernel guarantees the compartment" into a theorem rather than a belief.
- **Tier 3 (runtime-invariant preservation)**: the most pragmatic tier, and the best fit for a sandbox. It does not require the whole system to be correct, only that an invariant such as "linear-memory accesses always land inside the guard region" holds at every instruction position. **Hyperkernel** (SOSP 2017, Nelson et al.) proved a shortcut to be possible: reuse x86's off-the-shelf hardware isolation (page tables + ring protection), write a kernel core of a few thousand lines in C (the paper has a separate section explaining why they abandoned their earlier Rust attempt), then verify its isolation property "at the push of a button" (an SMT solver, not an interactive proof assistant) — the paper reports performance near Linux on syscall-heavy workloads, at a proof cost far below seL4's hand-crafted refinement. **VeriWasm** (NDSS 2021, Johnson et al., a UCSD and Fastly collaboration) moved the verified object from "the kernel" to "the sandbox artifact": it performs post-compile static verification of the x86-64 native binary compiled from Wasm, proving that every memory access is bounded by a bounds check and that the check itself cannot be bypassed — i.e. it turns the isolation of a Wasm sandbox from "trust that the JIT has no bug" into "issue a proof about the final binary," and it is deployed in Fastly's production; its follow-up work (Bosamiya et al., USENIX Security 2022) extends this route to the scenario of multiple languages compiling to Wasm.

### The Cost Paradox: Why Only Components with a Tiny TCB Are Worth a Complete Proof

The cost of a proof is roughly proportional to "the amount of correct code that must be proved together": every extra line of untrusted code forces every theorem to be redone around it. A sober fork thus appears — **a complete proof belongs only to components whose Trusted Computing Base (TCB) is small, a few thousand to ten thousand lines** (a microkernel, an isolation core, an interpreter, a key-policy engine). A monolithic kernel with millions of lines of Linux, a million lines of drivers, and a combinatorial explosion of feature matrices is neither feasible nor necessary for a functional-correctness proof in any foreseeable era: what a sandbox system ever needs to prove is not "everything is correct," but the narrow property that "**the boundary invariant cannot be bypassed**." A row can therefore be added to Chapter 17's selection matrix: when your TCB can shrink below ten thousand lines (an isolation core + a policy engine + a receipt issuer), proof turns from "an unprofitable luxury" into an asset that "costs once and grants long-term immunity to a whole class of vulnerabilities" — the seL4 team's own operational data: since the functional-correctness proof was completed, **no functional-correctness defect has ever been found in the verified code**, while unverified configurations/components in the same period kept yielding defects (the public figure on the official verification page).

### Outlook: Rust Pushes Proof Down to the Driver Level

Rust's ownership and borrow checking is itself a "compile-time proof of a runtime invariant," and its soundness was formally established by RustBelt (POPL 2018). On top of it, an intermediate "proof-to-the-people" route is growing: **Verus** — an SMT-based Rust verifier that proves unsafe boundaries and data-structure invariants with specifications written in `requires/ensures` and proofs in `proof fn` (shipped, actively open-source); **Kani** — AWS's open-source bounded model checker for Rust, which turns Rust code into symbolically-exhausted per-function checks (shipped, already used in AWS production code). They do not reach seL4's theorems, but at a cost of "seconds to minutes per PR" they push the memory-safety proof from ten thousand kernel lines down to **drivers, compartment boundaries, and policy engines** — precisely the few thousand lines most worth proving in a sandbox system (in progress). Chapter 19's Mini-Sandbox `SandboxDriver` interface, rewritten in Rust + Kani, would be this route's most natural practice ground.

## 21.3 An Agent-Native Computing Substrate: A Confidence-Tagged Extrapolation

The following constructs are all tagged **speculative** (no mature production implementation; they are convergence points the book's authors extrapolate from the three main threads). But each one can find parts in the preceding text that have already shipped — and that is exactly why they are credible.

**First, zero privilege by default, everything a capability (in progress → speculative).** Today a process inherits its environment at birth: a pile of secrets in environment variables, inherited open file descriptors, an inherited user identity — these are the residual Ambient Authority that Chapter 1 criticized. In an Agent-Native substrate a process is born with no privilege at all: the filesystem, the network, tools, and other Agents are all passed in as explicit arguments in the form of **capability tokens**; capabilities are unforgeable (the sealed capabilities of 21.1 are their hardware prototype), may be delegated only in an attenuating direction (a delegation chain = monotonically tightening permissions), and can expire and be revoked. Landlock's rule stacking (Chapter 4), WASI's preopened directories (Chapter 13), and placeholder-token proxies (Chapter 15) are all forerunners along this line: they have already proved that "hand capabilities around as arguments" is feasible at the API layer; what is missing is making it the OS default and giving "revocation" a native mechanism.

**Second, state forking is a system primitive (speculative, parts shipped).** An Agent's workload is naturally a tree: probe several approaches in parallel, roll back on failure, "just try it first" during human–machine collaboration. For VMs, snapshot + `userfaultfd` demand paging (Chapter 9) plus image on-demand loading (Chapter 14) have already brought "clone a world" down to sub-second; what the substrate must do is make it a first-class citizen — `fork_state()` as cheap and semantically precise as `fork(2)` (what forks is **executable state**, not a memory image), branch-isolated, optionally mergeable, burned on discard. At that point "run it once first to see if it breaks" will no longer be an engineering slogan but an allocation in the scheduler.

**Third, an execution proof becomes an API field (speculative, parts shipped).** The Remote Attestation of Chapter 10 and the hash chains and Execution Receipts of Chapter 18 are today used mostly for compliance forensics. The next step is to front-load them onto the call path: what each tool call returns is not a bare result but `{result, receipt}` — the receipt is signed by the execution environment and attests to "which code version, which policy set, which sandbox generation this output came from, and whether the circuit breaker tripped midway." The caller (another Agent) has, for the first time, a means to **verify the other side without trusting it**. This is the terminal form on the product API of the "containment vs. proof" thread (Chapter 1): proof is no longer an audit report but a protocol field.

**Fourth, multi-agent delegation and auditing become native (speculative).** When an Agent hands a subtask to a sub-agent, it is in essence capability attenuation-in-transit: the parent Agent narrows the "read this bucket" capability it holds to "read-only, may access only the prefix `tasks/42/`, valid for one hour," then delegates it down — hardware sealed capabilities (21.1) make such narrowing unforgeable, so the confused deputy (Chapter 1) is blocked at the mechanism layer. Deeper still: **the audit trail no longer relies on logs** but is a byproduct of the capability graph — every action must pass along some capability edge, and the creation, attenuation, and use of edges naturally form a causal chain (echoing Chapter 18's hash chains, but moving the trust anchor from a log service into the kernel). Wherever a capability travels, that is where auditing reaches.

**Fifth, from a human-interaction operating system to an Agent operating system (speculative).** One tacit assumption deserves suspicion: the CLI, the TTY, exit codes, stdout — the whole Unix interface is designed for "a human seated at a terminal": the eye scans text once, the `|` pipe stitches stages together, exit codes follow convention. The Agent does not need these anthropomorphic interfaces; it needs a **typed capability interface**: tools are functions with schemas, inputs and outputs are structured data, errors are enumerable semantics, permissions are arguments, and auditing is a return value. Chapter 13's WIT and the Component Model (Wasm Interface Type / Component Model) already offer the blueprint: capability is interface, interface is boundary, and cross-boundary is provable. When the kernel schedules not merely processes but the **delegation graph of capabilities**; when an interface's "type check" is simultaneously the access control's "authorization check" — a human-interaction operating system begins to deform into an Agent operating system. This endgame has no timeline, but its direction is head-to-tail consistent with the first four.

## 21.4 Hands-On Lab: Run Into a Capability Violation on CHERI

**Environment requirements**: a Linux/macOS development machine (Apple Silicon is served only by the QEMU image of Route B below; Route A's Morello FVP requires an x86_64 Linux host); reserve ≥ 10 GB of disk; you need Docker or a cross-compiling CHERI clang. This lab does not aim to build a full Morello environment, but to **see what a capability-violation trap looks like at minimal cost**.

**Route A (official Morello, the truest experience but a large download)**: follow the CHERI project's Quick Start to obtain Arm's Morello FVP model + CheriBSD image + CHERI LLVM toolchain (entries at github.com/CTSRD-CHERI/cheribsd and morello-project.org; the images total several GB, and the FVP generally requires an x86_64 Linux host). Compile and run `demo.c` inside a CheriBSD guest.

**Route B (lighter: CHERI-RISC-V + a CheriBSD QEMU image)**: the official daily builds (the nightly artifacts referenced by the cheribsd.org docs) provide a riscv64-purecap kernel + root filesystem + matching QEMU, from a few hundred MB up to GB; alternatively, use the CHERI official cross-compiling Docker image (e.g. `cheri/clang`; the exact tag per the repository README) to compile, then run it inside a guest.

Step one, write a "one-hop out of bounds" victim program:

```c
/* demo.c — demonstration of a CHERI capability-bounds violation
 * Target: CheriBSD (Morello purecap or riscv64-purecap), CHERI clang toolchain
 * Privilege: ordinary user
 * Expected: in-bounds write succeeds; the one out-of-bounds store triggers a capability-violation trap
 */
#include <stdio.h>

static int buf[16];

int main(void)
{
    /* Narrow an ordinary pointer into a capability that covers only the body of buf:
     * under the purecap ABI every pointer is a capability to begin with; here we demonstrate explicitly tightening the bounds */
    int *bounded = (int *)__builtin_cheri_bounds_set((void *)buf, sizeof(buf));

    for (unsigned i = 0; i < sizeof(buf) / sizeof(buf[0]); i++)
        bounded[i] = (int)i;                      /* in bounds: every memory access passes the hardware check */

    printf("in-bounds write ok, last=%d, length=%#llx\n",
           bounded[15], (unsigned long long)__builtin_cheri_length_get(bounded));

    bounded[16] = 0xdead;                          /* one hop out of bounds: the hardware traps on the spot */

    printf("this line is unreachable under CHERI purecap\n");     /* on a conventional CPU this line would write normally */
    return 0;
}
```

Step two, compile and run (after cross-compiling, copy the binary into the CheriBSD guest, or invoke `cc` directly inside the guest):

```bash
#!/usr/bin/env bash
# Cross-compile demo.c into a CHERI pure-capability binary (target triple / -march per the toolchain you use)
set -euo pipefail

# Method 1: a Dockerized CHERI toolchain (image name/tag per the CTSRD-CHERI official README)
docker run --rm -v "$PWD":/src -w /src cheri/clang \
  clang --target=riscv64-unknown-freebsd -mcpu=cheri -mabi=purecap -O0 -o demo demo.c   # purecap must pair with the CHERI ISA (-mcpu/-march); giving -mabi alone is rejected by the toolchain

# Method 2 (Morello AArch64): works either inside the guest or in a cross environment
# clang --target=morello-unknown-freebsd -march=morello+c64 -mabi=purecap -O0 -o demo demo.c

file demo    # expected output contains strings such as "CHERI capability" / "riscv" / "FreeBSD"
```

Step three, execute it in CheriBSD and see a scene similar to the following (**reference output**; field names and format vary with kernel/ISA version, illustrated as follows):

```text
in-bounds write ok, last=15, length=0x40
[pid 1024, tid 100237] capability violation: offset 0x40 out of bounds (len=0x40)
    violating capability: tag=1 base=0x..40 len=0x40 perms=RW-  target offset=0x40
zsh: segmentation fault (core dumped)  ./demo
```

**Verification points**: the in-bounds loop lets all 16 memory accesses through, while `bounded[16]` traps on the spot; the core fact is that the store **did not happen** — the kernel gets the full violating-capability scene (bounds, permissions, tag), and the attacker is left with a crash and a log, not a write primitive into adjacent memory. Change `sizeof(buf)` back to an ordinary-pointer write (the hybrid ABI accesses directly by integer offset), and the same out-of-bounds line slips through silently — that contrast is the entire CHERI pitch in miniature.

## 21.5 Risk Retrospective: "Verified" Is Not "Secure" — the Price of a Proof's Assumptions Failing

Formal verification is often written up as a silver bullet, yet the real lessons fall precisely **outside** the boundary of the proof. Two cases.

**Case one: seL4 — what the proof covers, and what it does not.** seL4's official verification page is admirably honest: the functional-correctness proof states that "**the code exactly implements the formal specification**," and, "as with all proofs, there remain assumptions that must be satisfied." These assumptions include: the hardware behaves per its model (the proof does not verify the hardware itself); the compiler is correct (binary-level proof greatly narrows this, but hardware execution remains an assumption); unverified components such as the boot loader; and — the one most easily swallowed by a marketing line — **microarchitectural side channels are outside the coverage**. The Trustworthy Systems team's own phrasing is: seL4 provably blocks integrity and confidentiality violations (including covert storage channels), which makes timing channels "the last fundamental security problem still unresolved"; their follow-up work (such as the "time protection" series) is precisely closing that gap. The official data is equally honest: verified code has had zero functional defects for over a decade, but every class of unverified component (hardware interface, compiler, boot code) **has** yielded defects — so the seL4 project still runs several hundred tests on every change. Retrospective conclusion: seL4's proof eliminated an entire class of "implementation-level memory/logic vulnerabilities," and it never needed to, nor promised to, eliminate the world outside its assumptions. Translating "has a proof" into "cannot be breached" is the number-one misuse of that work.

**Case two: VeriWasm and CVE-2021-32629 — the object proved ≠ the artifact shipped.** VeriWasm's idea was "do not verify the compiler, verify only the compiled product": perform static verification of the native binary compiled from Wasm, proving the linear-memory bounds checks complete and unbypassable. But a follow-up paper (Bosamiya et al., USENIX Security 2022) points out that Wasmtime's real vulnerability **CVE-2021-32629** (RUSTSEC-2021-0067, critical) is exactly what VeriWasm **failed to cover** at the time: under register pressure, Cranelift's new x64 backend performed sign extension instead of zero extension when spilling/reloading i32 values ≥ `0x8000_0000`, so the upper bound used by the bounds check was corrupted, letting a WebAssembly module escape its linear memory — digging a hole precisely directly underneath the very invariant the verifier proved (the defect entered the new backend in September 2020 and became the default path from version 0.73 onward). The root cause is not that the idea of "verification" was wrong, but a threefold misalignment between verification coverage, toolchain evolution, and the shipped artifact: the verifier's analysis model did not cover that instruction path of the new backend; and the build that was verified was not byte-for-byte the build running in production. The lesson is therefore two-fold: the scope of a proof must be realigned on every evolution of the toolchain under audit; and the verified image and the deployed binary must hash-match, otherwise the phrase "verified" holds only for something that does not exist.

Merging the two lessons yields one engineering rule: **"verified" is always relative to a specification, a set of assumptions, and a concrete artifact**. To evaluate any sandbox component that claims to be verified, first ask three questions — what property does the specification omit? which hardware/compiler/side-channel assumptions stand in the way? do the verified artifact and the binary you deploy hash-match? This is still Chapter 2's defense-in-depth idea: no single technique — mathematics included — can endorse a threat model on your behalf.

## Architecture Trade-offs and Selection Advice

| Direction | Status | What you can do today | What you should not do today |
| --- | --- | --- | --- |
| CHERI / Morello | In progress (evaluation platform available) | Put "in-process compartmentalization" into a 3–5 year architecture plan; use CHERIoT ideas to assess MCU/accelerator firmware; treat memory-safety debt as an ISA-migration-readiness metric (use MTE/PAC to their fullest first) | Postpone today's boundary design in the hope of CHERI; bet that purecap becomes the off-the-shelf default within 2–3 years |
| Formal verification | Shipped (where TCB ≤ ten thousand lines) | Charter verification or SMT-to-the-people (Verus/Kani level) for small TCBs such as an isolation core / policy engine / receipt issuer; on purchase, demand the specification, the assumption list, and the artifact hash | Pay for "having a proof" without getting the assumption list and proof artifacts; expect coverage of side channels and hardware |
| Agent-Native primitives | Speculative (parts shipped) | Replace environment-variable secret-passing with capability tokens; build an Agent state-fork MVP with snapshot + UFFD; make an execution receipt an optional API field | Treat WIT as "something for the future" — Chapter 13's route is its substrate; rewrite today's stable business layer to the 21.3 endgame form |

The conclusion in three sentences: rather than wait for hardware, first use what the hardware already has (MTE/PAC); rather than wait for a complete proof, first prove the smallest ring (the isolation core and policy engine); rather than wait for an Agent OS, today hand capabilities as arguments and put receipts into responses.

## Chapter Summary

- Capability hardware puts the "boundary" into the pointer: the tag defeats forgery, and the may-only-shrink derivation makes delegation trustworthy — a "one hop out of bounds" becomes a trap on the spot; the price is the 128-bit capability's memory-access and memory bill (measured negligible to 1.65×, roughly 30% memory bloat, research-measurement figures), and the migration of the whole ABI ecosystem (in progress).
- Formal verification has three tiers: implementation correctness (seL4), design completeness (information-flow theorems), and runtime-invariant preservation (Hyperkernel, VeriWasm). The cost paradox dictates that only components with a tiny TCB are worth a complete proof; the Rust ecosystem (Verus/Kani) is pushing "proof" down to a few minutes inside every PR (in progress).
- The five primitives of an Agent-Native substrate — zero-privilege-by-default capability arguments, state forking as a first-class citizen, execution receipts in the API, delegation-as-audit, and typed Agent interfaces — are all assembled from this book's parts; only the "assembly" itself remains speculative.
- A proof's value is as real as its boundary: seL4's proof does not cover hardware or side channels, and VeriWasm missed CVE-2021-32629 on the production artifact. To evaluate "verified," check the specification, the assumptions, and the artifact hash first.

## Closing Remarks of the Whole Book

**The three main threads converge on one and the same thing.** The isolation spectrum tells us there is always an exchange rate between boundary strength and cost — what CHERI changes is the exchange rate, not the existence of the trade itself, so Chapter 17's matrix will remain valid for a decade, only the "fine-grained compartment" row will move from "make do with a process" to "the hardware gives it to you free." The shift of the permission paradigm, from Dennis and Van Horn's 1966 capability machine to today, has already walked the whole course from theory (Chapter 1), to API (Landlock, WASI), to network and credentials (Chapter 15), to hardware semantics (sealed capabilities); what remains is not to invent mechanisms but to clear, one by one, the residues of ambient authority (secrets in environment variables, the inherited uid). The line of containment and proof, meanwhile, runs from Chapter 1's "two-dimensional mission," to the cryptographic proofs of Chapters 10 and 18, to this chapter's "receipt as API field" — proof is becoming a return value of every call, no longer a report for the security team.

**The sandbox is a means, not an end.** A sandbox constrains what code can cause; it never answers what code should do. This grows ever more glaring when the constrained object turns from a human-written program into an autonomous Agent: containment makes it impossible for a bad outcome to reach the host, but it cannot make the goal itself correct; alignment failure will not vanish because the boundary is perfect — it will only become "safely executing useless things." Chapter 1 used Rice's theorem to explain why static review cannot substitute for a sandbox; the converse holds just as strongly — a sandbox also cannot substitute for scrutiny of intent, evaluation of output, and restraint in granting permission. Treating the sandbox as the end is a mistake every generation of systems security repeats: setting a perfect boundary around a capability that should never have existed.

**Action starts with the checklist.** The path to turning this book into engineering reality is already written into Appendix C's production security checklist: untrusted code defaults to MicroVM or gVisor, non-root + all capability bits cleared + `PR_SET_NO_NEW_PRIVS` + a read-only root filesystem, default-deny egress, no secrets (placeholder tokens), resource caps and timeouts, and tamper-proof auditing outside the sandbox. Tick it off line by line, then come back to talk about the future. Chapter 17's matrix decides the selection, Chapter 19's engine decides the implementation, Appendix C decides whether you sleep tonight — and this chapter's three future threads decide what that checklist will look like three years from now.

## Further Reading

- **Klein et al. (2009), *seL4: Formal Verification of an OS Kernel*, SOSP 2009** — the founding work of the implementation-level complete proof; read closely the proof architecture (abstract specification / refinement chain) and the limitations the authors themselves list.
- **The seL4 official verification page (sel4.systems/Verification/proofs.html)** — the precise wording of the four theorem classes (functional correctness / binary / security / initialization), and the official discussion of "assumptions" and "why testing is still needed" — first-hand material that dispels silver-bullet imaginings.
- **Nelson et al. (2017), *Hyperkernel: Push-Button Verification of an OS Kernel*, SOSP 2017** — the cost curve of "reuse hardware isolation + push-button SMT verification," the template for the small-TCB verification route.
- **Johnson et al. (2021), *Доверяй, но проверяй (Trust, but Verify): SFI Safety for Native-Compiled Wasm*, NDSS 2021** — the VeriWasm paper: issuing an isolation proof for a compiled Wasm binary, with Fastly deployment details; the accompanying USENIX Security 2022 multi-language follow-up (Bosamiya et al.) and its coverage-gap analysis of CVE-2021-32629 is the first-hand source for Case two in 21.5.
- **Arm and Cambridge's *Morello: A system-level research platform* series + the CTSRD-CHERI/cheribsd repository and Quick Start** — first-hand documentation of the CHERI hardware/ABI/CheriBSD toolchain; must-read before running the lab.
- **Sun, Singer, Wang (2025), *Sweet or Sour CHERI: Performance Characterization of the Arm Morello Platform*, IISWC 2025** — the overhead attribution from 20 workloads × 3 ABIs; the preferred source when citing CHERI performance numbers.
- **The Arm CHERI architecture specification (Arm CHERI ISA / CHERI constraint documents) and the CHERIoT RTOS repository (github.com/CHERIoT-Platform)** — consult as needed when looking up instruction semantics and capability-encoding details.
- **Jung et al. (2018), *RustBelt: Securing the Foundations of the Rust Programming Language*, POPL 2018** — the formal foundation of Rust's type-safety guarantee, for understanding why the Verus/Kani route is sound.
- **Mark S. Miller (2006), *Robust Composition* (the POLA doctoral dissertation)** — the theoretical matrix of all of 21.3's speculations; it closes the loop back to Chapter 1.

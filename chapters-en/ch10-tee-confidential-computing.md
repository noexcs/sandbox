# Chapter 10: Confidential Computing and Hardware-Grade Trusted Sandboxes (TEE & Confidential Computing)

> **Learning objectives for this chapter**
>
> - After the threat model inverts — "the host is untrusted" — state clearly what changes in the sandbox's protected object, the location of the root of trust, and its failure modes.
> - Master the mechanical differences among the three memory-encryption-and-integrity designs AMD SEV-SNP, Intel TDX, and Arm CCA, and how NVIDIA's confidential GPU joins a CPU TEE to form a single chain of trust.
> - Independently recompute a SEV-SNP launch measurement (launch digest), and explain why the three things in a remote-attestation report — "signature valid," "measurement matches," and "TCB up to standard" — are each indispensable.
> - Describe, in the component vocabulary of Confidential Containers (CoCo), an end-to-end sandbox that is "both contained and provable" for cloud-native workloads, and judge which scenarios should not adopt confidential computing.

## 10.0 Opening: Handing Model Weights to "Someone Else's Ops Team"

Suppose you work at a company that builds a code-completion model. Self-hosted GPUs have a four-month queue, so you sign for a cloud provider's confidential-VM instance: eight H100s, with both your customer's code and your model weights running inside. On the eve of launch, the security lead asks a question none of the previous nine chapters covered:

> "The cloud provider's host ops team — they have root, they have IPMI/BMC, they have live-migration capability, they have the build artifacts of every kernel on that physical machine of ours — while we're running inference, can they dump the weights out of the GPU memory?"

Every tool in the previous nine chapters fails here. The Namespaces, cgroups, and seccomp of chapters 3–5 stop **processes inside the Guest from crossing the line**; the containers and gVisor of chapters 6–7 shrink the **attack surface of a shared kernel**; the KVM/MicroVM of chapters 8–9 separate Guest from host kernel with hardware virtualization — but note the subject: KVM is **part of the host kernel**, and `KVM_SET_USER_MEMORY_REGION` on `/dev/kvm`, `process_vm_readv(2)`, `ptrace(2)`, and any `CAP_SYS_ADMIN` process on the host can read **all of that VM's guest memory in plaintext**. Virtualization's isolation is "a two-way wall, but the key is on only one side": the semantics of VM-Exit require the VMM to have access to guest physical memory (EPT/NPT only translate addresses — encryption and denial-of-access were never in virtualization's original goals). The chapter-9 discussion of snapshots already stepped on this premise: if the host can read guest memory, then writing a memory snapshot to disk equals handing the key to the host.

So what this chapter changes is the **assumption**, not the stacking of mechanisms. Once you allow "the host's ring 0 is also in the attacker's hands," the sandbox must answer three new questions:

1. **Who keeps the key?** There is no longer any trusted place in the software stack; the key must come from hardware (an on-die Root of Trust), and be unreadable by host software.
2. **How is the guest's boot process made verifiable?** The host can change your image, kernel, and command line, so whatever it changed must be discoverable **cryptographically** — that is Measurement and Remote Attestation.
3. **What do you get after attestation?** Attestation produces no isolation; it produces an authorization decision: a verifier hands over the decryption key (weights, image keys, tenant data) only in the presence of a trusted guest.

These three questions map respectively to 10.1 (trust-model inversion), 10.2 (hardware architecture), and 10.3 (attestation and confidential containers). The hardware boundary built for this purpose is the **Trusted Execution Environment (TEE)**, and the whole body of engineering around it is **Confidential Computing**. This is also the second formal appearance of main thread three, "containment vs. provability": chapter 2 stated the case, chapter 18 builds a host-side audit trail, and this chapter, for the first time, **turns provability into a hardware primitive**.

## 10.1 Trust-Model Inversion: From "Guard Against the Guest Harming the Host" to "Guard Against the Host Harming the Guest"

### 10.1.1 Seeing the Inversion in One Table

| Dimension | Conventional sandbox (chapters 3–9) | Confidential-computing sandbox (this chapter) |
| --- | --- | --- |
| Protected object | Host kernel, other tenants on the host | Code, data, model weights, and tenant privacy inside the guest |
| Assumed attacker | Untrusted code inside the Guest (including kernel exploits) | Host root, the hypervisor/VMM implementation, ops staff who pull memory sticks offline |
| Root-of-trust location | Host kernel and hardware (CPU privilege rings) | On-die CPU keys (AMD PSP / Intel SEAM and MKTME / Arm EL3); host software is outside the trust base |
| Core mechanism | Isolation and restriction: Namespaces, seccomp, EPT, VirtIO | Memory-and-link encryption + page-integrity metadata + measured, signed reports (10.2) |
| Meaning of "escape" | From a confined execution environment into the host kernel | Leaking plaintext out of the guest's encrypted boundary, or making the measurement report lie |
| Main failure modes | Kernel/VMM vulnerabilities, misconfiguration (`--privileged`) | Shared-memory windows, firmware and TEE-module logic flaws, voltage/microarchitectural side channels, image supply chain |
| Deliverable | The after-the-fact fact that "the host wasn't harmed" | **Evidence** a third party can verify: a signed report + measurement values |
| Typical cost | Cold start, syscall overhead | Encryption bandwidth and bounce-buffer copies, attestation and reference-value operations |

The inversion is not "a bit stricter" — it **swaps the axis of the isolation spectrum** (echoing main thread one in chapter 1). On that spectrum, this chapter's sandbox sits almost on top of chapter 9's MicroVM — CoCo is a Kata VM — and the extra layer is not stronger isolation but **provability**: once SEV-SNP/TDX is added to the same Kata Pod, "the host can't see me" changes from "the implementation was good enough that nothing went wrong" into a proposition you can prove to the tenant with a signed report.

### 10.1.2 What the Hardware Actually Guarantees

The guarantees that the three CPUs' confidential-computing offerings provide can be compressed into three sentences:

1. **Confidentiality**: guest private memory is ciphertext in DRAM; host software (hypervisor, `/dev/mem`, a new kernel after `kexec`) can read only ciphertext or all zeros; the key lives on-die, is unreadable by software, and is destroyed when the VM ends.
2. **Integrity/ownership**: the host cannot **remap** a page of the guest's physical memory to another GPA, cannot make it its own page, and cannot replay an old snapshot. The three vendors implement this differently: AMD uses a Reverse Map Table (RMP) for per-page reverse lookup, Intel uses the page metadata (PAMT) and private KeyIDs maintained by the TDX Module, and Arm uses a Granule Protection Table (GPT) to tag each granule with a physical-address-space label.
3. **Provability**: the guest can obtain a report signed by an on-die private key, containing the launch measurement and runtime extended-measurement registers; the report can embed a caller-supplied 64-byte `REPORT_DATA` binding a nonce, to prevent replay.

In one sentence: **what the hardware guarantees is "things a certain class of attacker cannot do," not "this code is semantically correct."** The negation list below is just as important as the guarantees above — it decides whether you should still put a seccomp inside the TEE.

### 10.1.3 What a TEE Does NOT Guard Against (Engineering-Boundary Checklist)

| Category | Current state | Engineering consequence |
| --- | --- | --- |
| Advanced physical attacks (bus probing, in-package probing, fault injection) | Vendors explicitly exclude these from the threat model; ciphertext on the bus does not resist probing | Do not treat TEE as "you can hand the datacenter to the adversary"; it defends against "the datacenter is trusted, the ops software is not" |
| Microarchitectural side channels (Spectre family, TSX speculative garbage execution, cache probes) | Only partial mitigations (microcode, disabling SMT) | Sharing a single physical core across tenants is still taboo for sensitive workloads (echoing the side-channel taboos in chapter 16) |
| Power/clock fault injection | Realistically broke SGX (section 10.5) | A correct measurement ≠ a correct computation result |
| Firmware/TEE-module logic flaws | Recur continuously; managed via TCB version numbers + microcode/module upgrades | Verification policy must check the TCB version, not just measurement matching |
| Shared-memory windows | Exist for I/O, essentially plaintext (expanded next section) | Keys/weights must never flow through shared pages; the driver and the virtio backend are audit priorities |
| Availability | The host can power off, drop packets, or deny service at any time | Requires external arbitration (multiple replicas, transparency log); TEE offers no liveness |
| Logic flaws inside the guest | Produce vulnerabilities just like ordinary software | Even after attestation passes, least privilege and egress control are still needed (chapters 4/15) |
| Measurement ≠ authorization | The report only describes "which image is running," not whether the key should be granted | The policy engine (Rego/reference values) is the actual decision point, and must default to deny |

### 10.1.4 The Most Overlooked Hole: the Shared-Memory Window

AMD SEV encodes "whether this page is encrypted" into one of the high bits of the guest physical address (GPA), called the **C-bit (encryption bit)**: set means encrypt/decrypt under this VM's key, clear means visible in plaintext to the host. Its position depends on the CPU (bit 47 of the GPA on Milan, bit 51 on Genoa/Turin; the exact value is reported by `CPUID 0x8000001F.EAX[5:0]`), and Linux maintains it via interfaces like `cc_platform_has(CC_ATTR_MEM_ENCRYPT)` and `set_memory_decrypted()`. Every page the guest deliberately downgrades to shared for the sake of DMA — the virtqueue ring, `vhost`'s descriptors, and the bounce buffers for restricted DMA (`swiotlb`'s restricted pool on Linux) — is **plaintext and tamperable** in the host's eyes.

Two hard disciplines; the confidential GPU and confidential containers discussed later both revolve around them:

- **Confidentiality direction**: plaintext data must already be encrypted by an application-layer or GPU-side key before it crosses the private/shared boundary. The reason NVIDIA's confidential GPU must place an "encrypted bounce buffer" in the host's shared memory is precisely that host DMA can touch only shared pages.
- **Integrity direction**: the host can silently change shared-page contents (that is not overstepping — it is its own turf), so the Guest side must validate every descriptor length and every response coming from a shared buffer, or it is a repeat of chapter 9's VirtIO attack surface. Existing shared-page side-channel research works by observing the **plaintext residue and traffic shape** of bounce buffers to reconstruct model inputs — this path is not "the cipher was broken" but "the boundary was used wrong."

## 10.2 Modern Hardware Confidential-Computing Architectures

### 10.2.1 AMD SEV-SNP: Per-VM Keys + RMP + VMPL

SEV (Secure Encrypted Virtualization) entered the host kernel with Linux 4.16; SEV-ES (guest side, 5.11) fixed "even the vCPU registers are visible," but the one that makes the inversion real is **SEV-SNP (Secure Nested Paging)**: host-side KVM support only reached mainline with Linux 6.11, the guest side requires at minimum 5.19 and 6.11 is recommended (`guest_memfd` and full attestation in place).

**Memory encryption.** The encryption engine sits in the on-die memory controller, not in the cores, and so is transparent to software: from AES-128-XTS (Milan generation) to AES-256-XTS (from the fourth-generation EPYC Genoa onward; the guest can demand it via the `MEM_AES_256_XTS` bit of the guest policy). One key (TEK) per VM, derived by the on-die AMD Secure Processor (PSP/ASP) from the platform key hierarchy — software can never obtain the key itself. XTS is a **deterministic, tweakable construction**: under the same page and the same key the ciphertext is reproducible, so encryption alone cannot stop "cart a whole page away and carry it back" — integrity must be supplied by the RMP below.

**RMP: writing "who owns this page" as a hardware table.** The RMP is a system-wide structure; each 4 KiB DRAM page has an entry recording the VM (ASID) the page currently belongs to, its owning GPA, the page type (Regular, VMSA, Secrets, CPUID, Zero, Unmeasured, etc.), and **four groups of read/write permission bits, one per VMPL**. Every guest memory access does two translations: NPT maps GPA→SPA, then the hardware uses the RMP to reverse-check "is this SPA registered to you, does the GPA match, are the permissions allowed." If the host tries to "remap your code page into its own writable page" or "replay with an old page," the reverse lookup raises an RMP fault outright — AMD's response is to terminate the VM (fail-stop), not to quietly return wrong data. This is the substance of "Secure Nested Paging" in the name SNP: **it patches the side chapter 8's EPT/NPT never defended.**

**VMPL (Virtual Machine Privilege Level).** SNP carves four privilege levels inside the guest (VMPL0 highest), and the RMP stores permissions per VMPL, so "the privileged services inside the guest" need not be run by the host: Hyper-V's VSM and the open-source CoCONUT-SVSM put page tables and interrupt policy in VMPL0 while the ordinary OS runs in VMPL2 — even if the OS is compromised it cannot modify the critical pages — a reuse of "compartmentalization" (chapter 1) inside the guest.

**Measurement and report.** The launch flow is `SNP_LAUNCH_START` / `SNP_LAUNCH_UPDATE` / `SNP_LAUNCH_FINISH` (driven by QEMU's `-object sev-snp-guest,...`); the firmware accumulates a SHA-384 digest chain page by page over the GCTX, yielding the **launch digest**. Its update rule is simple enough to hand-compute (SNP Firmware ABI #56860 §8.17.2); section 10.4 recomputes it on the spot:

```text
LD_{i+1} = SHA384( LD_i ‖ SHA384(page_contents) ‖ PAGE_INFO )
PAGE_INFO = u16(0x0070) ‖ u8(page_type) ‖ u8(is_imi) ‖ u8[4](VMPL3/2/1 permission & reserved) ‖ u64(GPA)
```

The key is the final `u64(GPA)`: **the page's contents and the address it should sit at are bound into the same digest** — even copying one legitimate ciphertext page to a different GPA changes the measurement. The RMP is the runtime defense and the measurement the launch-time defense; both watch the same thing. At runtime the guest uses `VMGEXIT` + `SNP_GUEST_REQUEST` to ask the firmware for a report; the firmware signs it with its own VCEK (Versioned Chip Endorsement Key, derived from the chip-unique ID and the current TCB version) using ECDSA-P384; a verifier must validate along the ARK (AMD Root Key) → ASK → VCEK certificate chain, and the VCEK certificate must be fetched online or offline from the AMD KDS (Key Distribution Service) by chip `hwid` + TCB version. **This step fails most often in practice**: not because the cryptography is wrong, but because the TCB version of your cached VCEK certificate is older than what the chip reports.

### 10.2.2 Intel TDX: a TDX Module in SEAM + Private KeyIDs

Intel's route is to turn "the trusted piece of code" into a module. From chapter 8 we know VMX root lives on the hypervisor side; TDX introduces **SEAM (Secure Arbitration Mode)** and an isolated region defined by SEAMRR, inside which the **TDX Module** runs (Intel-signed code that is allowed to load only after the CPU measures it). All of the host's sensitive VM operations must go through SEAM calls (`TDH.MEM.*`, `TDH.VP.*`) requesting the module to act: the module maintains trust, the host is merely a "scheduler + mover." A guest in TDX is a **TD (Trust Domain)**.

**Memory: MKTME's multi-key + private KeyIDs.** Intel TME-MK (Total Memory Encryption with Multiple keys) holds a key table in the memory controller, with the high bits of the physical address carrying a KeyID. The BIOS splits KeyIDs into a shared group and **private KeyIDs**, the latter programmable only with `PCONFIG` from inside SEAM — the host cannot write keys and cannot decrypt the ciphertext. Page ownership is recorded in the TDX Module's **PAMT (Physical Asset Metadata Table)**: a host-allocated page becomes a TD-private page only after the guest accepts it with `TDG.MEM.PAGE.ACCEPT`, preventing the host from "stuffing in one dirty page" to masquerade as your memory. The difference from AMD is worth remembering: **TDX 1.0's private memory is primarily about confidentiality; per-page cryptographic integrity is not fully provided.** Integrity mainly lands on the SEAM region and the TD control structures; ownership and anti-remap rely on PAMT + the access control of private KeyIDs.

**Measurement: MRTD + 4 RTMRs.** During TD build, the firmware and image pages accumulate via `TDH.MR.EXTEND`, and `TDH.MR.FINALIZE` freezes them into **MRTD** (equivalent to SEV's launch digest, and to TPM's PCR[0] slot); at runtime the guest extends **RTMR[0..3]** via `TDG.MR.RTMR.EXTEND` (GRUB/kernel/initrd/cmdline landing in layers, the same idea as chapter 9's UEFI measured boot). The report path has two legs: the guest's `TDG.MR.REPORT` yields a **TDREPORT** (MAC'd by the CPU hardware key, trusted locally only), which is handed to the Quoting Enclave (QE, an enclave running inside SGX, usually provided by the Quote Generation Service) to turn into a **TD Quote** — signed with the platform PCK, its certificate chain hanging off the Intel SGX Root CA; verification also needs TCB info, the QE identity, the CRL and other collateral. This piece of historical baggage is worth remembering: TDX's signing infrastructure **parasitizes on SGX**, and SGX is exactly the feature section 10.5 got hit in.

Linux-side timeline: the TD guest driver entered mainline with 6.2 (`/dev/tdx-guest`, whose only ioctl is `TDX_CMD_GET_REPORT0`); Quote generation moved from 6.7 onward to the TSM (Trusted Security Module) configfs interface (`/sys/kernel/config/tsm/report`) provided to QGS; and **host-side KVM's TDX support only merged into mainline in 2025 (6.16)** — this explains why essentially all confidential-VM products before 2024 ran on out-of-tree kernels.

### 10.2.3 Arm CCA/RME: a Fourth World + Granule Protection Table

Arm's idea is not "encrypt + a reverse-lookup table" but **add a world to the address space**. Trustzone originally carved the processor into three worlds — Secure / Non-secure / Root (EL3); Armv9-A's **RME (Realm Management Extension, FEAT_RME)** adds a fourth world, **Realm**, and tags each granule with a 2-bit **Physical Address Space (PAS)** label. After translation and before memory access, a **Granule Protection Check (GPC)** is inserted: it uses the **Granule Protection Table (GPT)** held by EL3 to look up which PAS the physical address belongs to, and if it disagrees with the world it raises a **Granule Protection Fault (GPF)**.

Why this step is critical: chapter 8 said the page tables belong to the host — the hypervisor controls Stage-2 translation, so isolation that leans on page tables cannot defend against the hypervisor itself. GPC patches exactly this: **it checks physical-address ownership, and host EL2 has no right to rewrite the GPT.** Memory enters Realm only via explicit "delegation": the Non-secure side uses **RMI (Realm Management Interface)**'s `RMI_GRANULE_DELEGATE` to hand over a granule, after which the host cannot even read the plaintext.

Inside the Realm is managed by the **RMM (Realm Management Monitor)** — it runs in Realm EL2 and is "the hypervisor inside the guest"; the host creates a **REC (Realm Execution Context)** through RMI, and the guest kernel requests services (shared pages, interrupts, measurement extension, generating an attestation token) through **RSI (Realm Service Interface)**. The measurement model is isomorphic to the other two but named differently: when the Realm activates, the RMM computes the **RIM (Realm Initial Measurement)**, occupying slot 0 of the 5 measurement slots; at runtime `RSI_MEASURE_EXTEND` extends 4 **REM (Realm Extensible Measurement)** slots. The RMM directly generates a CBOR-format **EAT (Entity Attestation Token)** token as the report (standardized in draft-ffm-rats-cca-token), signed by a key endorsed by the platform key hierarchy; the verifier needs the platform verification key issued by the vendor — the certificate chain relies on the SoC vendor more than x86's does, which is the least mature link on the verification side of today's CCA rollout (Neoverse N3/V3, TF-RMM + the CVM project).

### 10.2.4 Confidential GPU: the CPU TEE Is Only a Ticket of Admission

Back to the opening question: the model weights lie in the H100's 80 GB of HBM, and the three mechanisms above **can't reach a single line of the video memory**. There are three layers of reasons:

1. **Video memory is not on the CPU's memory-encryption path**: the encryption engine is on the CPU's DRAM controller; the GPU's HBM goes through its own memory subsystem, which neither passes through the C-bit nor carries a KeyID.
2. **DMA is a bypass**: for the GPU to DMA it must land in guest physical memory, and that can only be shared pages visible to the host (see 10.1.4).
3. **The driver is on the untrusted side**: in a traditional deployment `nvidia.ko` runs in the host kernel, and the pointer, length, and content of every H2D copy are fully transparent to it — once the host is removed from the trust base, this component itself is the biggest leak surface.

NVIDIA's answer on Hopper (H100) is a four-piece set of "CPU TEE + GPU security logic + link encryption + dual-sided attestation":

- **Establishing a session (SPDM)**: once the open-source kernel module inside the guest loads, it authenticates mutually with the CC logic in the GPU firmware over PCIe using the SPDM (Security Protocol and Data Model) protocol: the GPU presents an x509 device-certificate chain (device-ID certificate chaining up to the NVIDIA root) and a **device-measurement report** (measurements of the GPU firmware, VBIOS/gSP, the PCIe firewall and the MIG isolation configuration, etc.); both sides negotiate a session key, after which commands and data travel only as ciphertext within the session.
- **Moving data (IDE + encrypted bounce buffer)**: where the platform supports it, **PCIe IDE (Integrity and Data Encryption)** provides link-layer encryption and integrity protection; on platforms without IDE (and in all DMA scenarios) an **encrypted bounce buffer** is placed in the host's shared memory — plaintext exists only at the two ends, the guest's private memory and the GPU's video memory, at the cost of one extra CPU-side copy plus encryption. The whitepaper gives an encrypted-path throughput ceiling of about **4 GB/s** (limited by the CPU's encryption capability), which is why "small batch, token-by-token in/out" inference hurts most: the compute is unchanged, but the bandwidth and copies at the boundary changed.
- **Splicing the chain of trust**: the driver extends the hash of the GPU measurement report into the TD's RTMR (on TDX platforms) or binds it into the SNP report's `REPORT_DATA`, so **a single CPU-side signed report also speaks for the GPU**: what the verifier sees is not only that the firmware and kernel measurements match, but also that this card's measurement matches and passed SPDM authentication.
- **A move by the verifier**: the GPU report's reference measurements (golden measurements) come from NVIDIA's **RIM (Reference Integrity Manifest) service**, while the certificate chain and revocation status are handed to NRAS (NVIDIA Remote Attestation Service) or a local Verifier library. Note that "RIM" means entirely different things in the two places Arm (Realm Initial Measurement) and NVIDIA (Reference Integrity Manifest), an easy trap when reading the docs.

```d2
# GPU-CC confidential-computing trust boundary (weights are plaintext only inside the TEE, end to end)
direction: down

cvm: Guest private memory (inside TEE) {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  grid-columns: 1
  w: Model weights\nplaintext
  drv: GPU driver\nSPDM key
  rtmr: RTMR\nmeasurement reg
}

shared: Host-visible shared memory {
  bb: Encrypted bounce buffer\nciphertext+virtqueue
}

gpu: H100 (GPU security boundary) {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  grid-columns: 1
  sec: GPU security logic\nmeasurement+cert
  vram: HBM memory\nplaintext
}

ver: Verifier + policy engine\nRIM/cert chain/TCB
host: Host root / VMM\nassumed attacker {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}

# Primary data flow (solid, vertical)
cvm.w -> shared.bb: Encrypted by driver, out of boundary
shared.bb -> gpu.sec: DMA+PCIe IDE
gpu.sec -> gpu.vram: Decrypt on card entry

# Attestation and control (dashed, side paths)
gpu.sec -> cvm.rtmr: Measurement report { style.stroke-dash: 3 }
cvm.drv -> gpu.sec: SPDM mutual auth { style.stroke-dash: 3 }
cvm.rtmr -> ver: Signed report+evidence { style.stroke-dash: 3 }
ver -> cvm.drv: Release key on verify pass { style.stroke-dash: 3 }
host -> shared.bb: Ciphertext only, no plaintext { style.stroke-dash: 3 }

# Enforced vertical backbone
cvm -> shared: { style.stroke-width: 0; style.stroke: transparent }
gpu -> ver: { style.stroke-width: 0; style.stroke: transparent }
ver -> host: { style.stroke-width: 0; style.stroke: transparent }
```

Also remember this scheme's **frank boundaries**: the video memory itself is not encrypted (in-package probing is out of scope); inside a multi-card NVLink domain it is plaintext, so the confidential domain equals one NVLink partition; the host can always see the **size and timing** of transfers (a metadata side channel). NVIDIA's official blog (2026-09) reported a set of inference numbers where CC-on retains 96.1–98.2% of CC-off output throughput — the numbers are real, but read the premises clearly: the test platform was 8×B200 running DeepSeek-R1 (TP=8, 32K input/1K output, concurrency 1–16), and that workload was one the authors deliberately chose to **expose** overhead — long context, long output, low concurrency (heavy prefill compute, which dilutes the encrypted path's share); switch to an interactive Agent workload with frequent small H2D/D2H objects, and third-party reproductions put the overhead into the double-digit percentage range. When selecting, don't copy the percentage — copy its premises: which card generation, which kind of workload.

### 10.2.5 Comparison of the Three Architectures

| Dimension | AMD SEV-SNP | Intel TDX | Arm CCA / RME |
| --- | --- | --- | --- |
| Isolation implementation | Per-VM memory encryption (AES-XTS) + RMP per-page reverse lookup | TDX Module + PAMT page state machine + MKTME private KeyID | PAS label + GPT/GPC hardware check |
| Host anti-remap/replay | Strong RMP checks, violation terminates the VM | Private KeyID + pages must be ACCEPTed by the guest | GPF exception, GPT held solely by EL3 |
| Per-page cryptographic integrity | Yes (RMP + launch measurement) | 1.0 is primarily about confidentiality; integrity concentrated on the SEAM region and TD control structures | Relies on PAS ownership and the RIM measurement |
| Measurement registers | Launch digest (SHA-384 GCTX) | MRTD + RTMR[0..3] | RIM (slot 0) + REM[1..4] |
| Report signer | VCEK (derived from chip ID + TCB), ARK→ASK→VCEK | TDREPORT (CPU MAC) → QE signs Quote (PCK chain) | RMM emits an EAT/CBOR token, endorsed by the platform key |
| Reference-value/cert service | AMD KDS | Intel SGX PCK CRL / TCB info / QE identity (DCAP) | Vendor platform verification key + Arm token profile |
| Host-kernel minimum | KVM support Linux 6.11 | KVM support Linux 6.1x (2025) | TF-A/TF-RMM + host kernel 6.x |
| Mental model | "Give the VM a hardware title deed" | "Replace the hypervisor with a measurable module" | "Add world labels to physical memory" |

## 10.3 Remote Attestation and Confidential Containers

### 10.3.1 The Measurement Chain: Who Measures Whom, and Into What

The hardware provides only "a register you can sign"; what really matters is the **measurement chain**: at boot each link measures the next into itself, and where the chain breaks is where the trust breaks. The three vendors name things differently but share the structure:

| Stage | AMD SEV-SNP | Intel TDX | Arm CCA | Typical landing spot |
| --- | --- | --- | --- | --- |
| Hardware and firmware self-attest | Firmware + PSP derive the VCEK | SEAM loads and measures the TDX Module | EL3/Root world + vendor key | Signer identity + TCB version |
| Initial image (OVMF/GRUB) | Launch digest (per-page over GCTX) | MRTD (`TDH.MR.EXTEND`→`FINALIZE`) | RIM (RMM accumulates per descriptor) | The "firmware + boot" layer |
| Kernel / initrd / kernel command line | The firmware writes the SHA-256 of all three into the `SNP_KERNEL_HASHES` metadata page, which enters the GCTX as an ordinary page | RTMR[1] (GRUB/kernel/initrd/cmdline in layers) | REM[1..2] (`RSI_MEASURE_EXTEND`) | "What the guest OS is" |
| Runtime components | VMPL policy pages, SVSM | RTMR[2..3] (CoCo uses `initdata` and an event log) | REM[3..4] | "What the image/policy is" |
| Accelerator | — | The GPU measurement report's hash is extended into RTMR | — | "What that card is" |

**The kernel command line must be in the measurement** — the direct interface between this chapter and chapter 9's snapshot topic: you can shove `init=/bin/sh` into the command line, or turn off IOMMU. Measuring only the kernel bytes but not `--append` degrades the attack surface to "the host can pick which boot method to use." CoCo fixes this lesson as `initdata`: a TOML/YAML blob the deployer generates, measured into the register; after the guest boots it checks the blob's hash, and any initdata whose hash doesn't match the measurement is refused service outright — configuration is brought into the attestation as well, which is the confidential-computing answer to configuration drift.

### 10.3.2 One Verification Must Nod at Three Things

After receiving evidence, the verifier's judgment splits into three stages, each indispensable; the most common mistake in practice is treating the first stage's pass as "verification passed."

1. **The signature and certificate chain are valid**: the signature validates along the chain up to the vendor root (AMD ARK→ASK→VCEK; Intel PCK→Intel SGX Root CA; NVIDIA device-ID certificate→NVIDIA root; Arm platform verification key), and is not expired or revoked (CRL). This step answers only "the report really was signed by this chip."
2. **The measurement equals the reference value**: the report's measurements equal, field by field, the measurements of "the image you actually meant to deploy." Reference values are either computed offline yourself (which is exactly what section 10.4's Lab does) or taken, for values written at build time, from a **transparency log (an append-only log of Rekor's kind)** — the latter is publicly auditable, avoiding "changing the reference value at the same time as swapping the image."
3. **The policy is met**: the TCB version is no lower than required (was the microcode/module patched), the attribute bits are correct (for example, was debug allowed), the report is fresh (`REPORT_DATA`/nonce bound to this session, to prevent replay), and **the GPU evidence is inside the same token's claims**. The policy engine emits a **result token** following the RATS (Remote ATtestation procedureS) model (in CoCo an EAR token that can carry business claims, with rules written in Rego).

```d2
# Confidential-computing remote attestation flow (sequence → layered directed graph)
direction: down

op: Deployer\nimage build
tl: Transparency log\nRekor
cl: Guest\nattester
hw: CPU TEE\nGPU
kbs: KBS + policy\nRego
reg: Image registry

op -> tl: 1 write reference measurements
cl -> hw: 2 request report
hw -> cl: 3 signed evidence
cl -> kbs: 4 attest
kbs -> tl: 5 fetch reference values
kbs -> cl: 6 sign EAR
cl -> reg: 7 exchange for credentials
reg -> cl: 8 ciphertext image
```

Note the order of steps 13–15: **attest first, then grant credentials.** This is the same paradigm as chapter 15's placeholder tokens — replacing "a long-lived secret" with "a small secret issued on demand after one verification per use" is exactly where main thread two (ambient authority → least authority) lands in confidential computing. The host only ever moves ciphertext and evidence: it can neither read the key nor forge the evidence (forgery would require the on-die private key).

### 10.3.3 Confidential Containers: Assembling the MicroVM and Attestation Into One Pipeline

CoCo (Confidential Containers, a CNCF project) does not reinvent the sandbox; it **swaps the runtime on chapter 9's Kata and adds attestation**: Kata provides "one MicroVM per Pod" containment, the confidential runtime (QEMU/Cloud Hypervisor's `sev-snp-guest`/`tdx` modes) provides encryption and measurement, and the components inside the guest wire attestation into the container pipeline.

| Component | Location | Responsibility |
| --- | --- | --- |
| `qemu` / `cloud-hypervisor` + confidential mode | Host | Boots the VM in hardware mode; it is no longer a trusted party, just a mover |
| attestation-agent (AA) | Guest | Fetches evidence, extends events (`/aa/evidence?runtime_data=…`), validates initdata |
| confidential-data-hub (CDH) + `cc_kbc` | Guest | Completes the attestation handshake with the KBS, retrieves keys/credentials, acts as `ocicrypt`'s keyprovider |
| image-rs | Guest | **guest-pull**: the guest connects directly to the registry to pull the image, verifies cosign signatures, decrypts layers — the host's containerd no longer participates in image content |
| Trustee (KBS + AS + RVPS) | Outside the cluster / an independent trust domain | Verifies evidence, runs Rego policy, provides/checks reference values (including a Rekor backend), signs EAR tokens |
| `peer-pods` / RuntimeClass | Kubernetes | Abstracts the confidential VM into a RuntimeClass; scheduling and operations reuse K8s semantics |

The **guest-pull change is the underrated key**. Conventional Kata has containerd on the host pull the image, then pass it through with `virtio-fs` — image content is fully visible to the host, the equivalent of "you encrypted the memory but handed the filesystem over." CoCo changes to `image-rs` inside the guest pulling directly over HTTPS; the registry credentials are issued by the KBS only after attestation passes, and layer decryption also happens in the guest (`ocicrypt`'s JWE layers), so the host's CRI sees only ciphertext layers and metadata. The signature policy (a cosign public key or `reject`/`insecureAcceptAnything`) is likewise decided inside the guest — **the verification point must be on the trusted side**, or the verification result itself can be discarded by the host.

One-line status of the managed ecosystem: Azure productizes **Confidential Containers on AKS** (SEV-SNP node pools + Azure Attestation + image reference values); on Google's side it's **Confidential GKE Nodes / Confidential Space**; the framings all converge on "a Kata-class runtime + vendor attestation service + policy-driven verification." **You can run the flow end to end without confidential hardware**: CoCo provides a sample/software TEE driver to get the "collect evidence → verify → release key" protocol stack running first — which is also the fallback for the next section's Lab.

## 10.4 Hands-On Lab: Recomputing a SEV-SNP Launch Measurement on Any Dev Machine

**Choosing the route.** This lab takes the **offline recomputation** path: `sev-snp-measure` is a pure-Python measurement calculator that never touches hardware instructions, so it runs on an Apple Silicon laptop, on an old Xeon without SEV, even in a container. What it computes is exactly **the value a verifier needs to predict** — first compute "what measurement this firmware+kernel+initrd+command line should yield," then use it as the reference value. With real hardware, see 10.4.5/10.4.6.

> An honest premise: this lab verifies **the measurement's construction and its sensitivity** (change the input and the measurement must change; the address is bound into the digest), not the hardware's encryption strength or the signature chain's validity — the latter requires the chip's cooperation.

### 10.4.1 Environment Setup

```bash
# Dependencies: Python 3.8+ (uses only hashlib/struct/uuid), openssl, coreutils, GNU sed/awk
# Verified environment: macOS 15 + Python 3.9.6 + sev-snp-measure 0.0.12;
# Ubuntu 24.04 + Python 3.12 + the same version reproduces just as well (the measurement is independent of the host CPU)
set -euo pipefail
mkdir -p ~/cclab && cd ~/cclab
python3 -m venv .venv && . .venv/bin/activate
pip install sev-snp-measure
sev-snp-measure --version   # note the version down: different versions may differ in VMSA-construction details
```

### 10.4.2 Laying Out the Measurement's Inputs: a Firmware Stub with ASEV Metadata

In a real environment `--ovmf` points at a firmware build artifact (such as AmdSev's `OVMF.fd`). To be reproducible on any machine, the script below **synthesizes** a 1 MiB OVMF stub, laying out the two structures the measurement actually cares about: the **OVMF footer table** at the tail (the reset block, and the coordinates of the metadata and kernel-hashes table) and the **`ASEV` metadata** (declaring per segment which GPAs are secure memory/secrets/CPUID/kernel-hashes table).

```python
#!/usr/bin/env python3
"""Construct a minimal OVMF stub with the OVMF tables and ASEV metadata (synthetic stub).
On real hardware, replace this stub directly with a firmware build artifact (such as AmdSev's OVMF.fd).
"""
import struct, sys, uuid

OVMF_TABLE_FOOTER_GUID  = "96b582de-1fb2-45f7-baea-a366c55a082d"
SEV_HASH_TABLE_RV_GUID  = "7255371f-3a3b-4b04-927b-1da6efa8d454"
SEV_ES_RESET_BLOCK_GUID = "00f771de-1a7e-4fcb-890e-68c77e2fb44e"
OVMF_SEV_META_DATA_GUID = "dc886566-984a-4798-a75e-5585a7bf67cc"
SEC_MEM, SECRETS, CPUID, KERNEL_HASHES = 1, 2, 3, 0x10

def guid_le(s: str) -> bytes:
    return uuid.UUID("{" + s + "}").bytes_le

def entry(guid_str: str, data: bytes) -> bytes:
    # The footer table parses from the tail backwards: in the buffer an entry is [data][size][guid],
    # where size covers the 18-byte header (size 2 + guid 16) plus the data.
    return data + struct.pack("<H", 18 + len(data)) + guid_le(guid_str)

def main(out_path: str, size: int = 2 << 19) -> None:
    image = bytearray(b"\xff" * size)

    # 1. ASEV metadata: tell the measurement logic "which GPAs are pages of what nature"
    meta_off_from_end = 0x800                      # offset relative to the end of the image
    meta_start = size - meta_off_from_end
    sections = [
        (0x00800000, 0x1000, SEC_MEM),         # secure memory  -> zero pages
        (0x00810000, 0x1000, SECRETS),         # secrets page
        (0x00820000, 0x1000, CPUID),           # cpuid page
        (0x00830000, 0x1000, KERNEL_HASHES),   # kernel/initrd/cmdline hashes table
    ]
    hdr  = b"ASEV" + struct.pack("<III", 16 + 12 * len(sections), 1, len(sections))
    body = b"".join(struct.pack("<III", gpa, sz, typ) for gpa, sz, typ in sections)
    image[meta_start:meta_start + len(hdr) + len(body)] = hdr + body

    # 2. Footer table: the firmware writes the coordinates of the above structures at the tail of the image
    table  = entry(SEV_ES_RESET_BLOCK_GUID, struct.pack("<I", 0xFFFFFFF0))
    table += entry(OVMF_SEV_META_DATA_GUID, struct.pack("<I", meta_off_from_end))
    table += entry(SEV_HASH_TABLE_RV_GUID,  struct.pack("<Q", 0x00830000))
    footer = struct.pack("<H", 18 + len(table)) + guid_le(OVMF_TABLE_FOOTER_GUID)
    start = size - 32 - 18 - len(table)      # the footer table ends 32 bytes before the end of the image
    image[start:start + len(table)] = table
    image[size - 50:size - 32] = footer

    open(out_path, "wb").write(image)
    print(f"{out_path}: {size} bytes, image base GPA = {(1 << 32) - size:#x}")

if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2], 0) if len(sys.argv) > 2 else 2 << 19)
```

```bash
./mk_ovmf_stub.py ovmf-stub.fd
printf 'fake-bzImage-payload' > bzImage      # the measurement only looks at bytes, so fake files suffice to demonstrate sensitivity
printf 'fake-initrd-payload'  > initrd
# Output: ovmf-stub.fd: 1048576 bytes, image base GPA = 0xfff00000
```

### 10.4.3 Compute With the Official Tool, Then Hand-Compute It Again to Cross-Check

```bash
# ① Compute only the firmware measurement (at deploy time it is the most stable segment, so it can be pinned separately)
sev-snp-measure --mode snp:ovmf-hash --ovmf ovmf-stub.fd
# e720ca3986d91d97dfa9a6dc6952d0e9af7e44b54453258e8d9f5db5bd9e52f2b8e0f74f5cdf2d17826033d172085daf

# ② Full launch measurement: firmware + metadata page + kernel/initrd/command line + VMSA
sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Milan --vmm-type QEMU \
  --ovmf ovmf-stub.fd --kernel bzImage --initrd initrd \
  --append "console=ttyS0 reboot=k panic=1" --guest-features 0x1
# 5b9290cf36cd7d3b2a27a9e887b7a4bbd0a5943a5ba4f68c332c6cd5d33af7fd3948ccb3e4aef327d476f303d6a5f3f8

# ③ Reuse ①'s firmware measurement: the result must be bit-for-bit identical to ② (showing the firmware measurement can be cached/pinned independently)
sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Milan --vmm-type QEMU \
  --ovmf ovmf-stub.fd --snp-ovmf-hash e720ca3986d91d97dfa9a6dc6952d0e9af7e44b54453258e8d9f5db5bd9e52f2b8e0f74f5cdf2d17826033d172085daf \
  --kernel bzImage --initrd initrd --append "console=ttyS0 reboot=k panic=1" --guest-features 0x1
# 5b9290cf36cd7d3b2a27a9e887b7a4bbd0a5943a5ba4f68c332c6cd5d33af7fd3948ccb3e4aef327d476f303d6a5f3f8
```

Now implement the update rule yourself, to confirm that the launch measurement of this so-called "hardware-grade trust" is, at bottom, nothing but one 112-byte hash concatenation:

```python
#!/usr/bin/env python3
"""Recompute the firmware prefix of the SEV-SNP launch measurement by hand, without any vendor library (AMD SNP Firmware ABI #56860 §8.17.2)."""
import hashlib, struct, sys

FOUR_GB, PAGE = 1 << 32, 4096
NORMAL = 1

def gctx_update(ld: bytes, page_type: int, gpa: int, content_hash: bytes) -> bytes:
    buf = ld + content_hash + struct.pack("<HBBBBBB", 0x70, page_type, 0, 0, 0, 0, 0) \
          + struct.pack("<Q", gpa)
    assert len(buf) == 112, len(buf)          # 48 digest + 48 page hash + 16 page descriptor
    return hashlib.sha384(buf).digest()

data = open(sys.argv[1], "rb").read()
gpa_base, ld = FOUR_GB - len(data), bytes(48)          # LD0 = 48 bytes all zero
for off in range(0, len(data), PAGE):
    page = data[off:off + PAGE]
    ld = gctx_update(ld, NORMAL, gpa_base + off, hashlib.sha384(page).digest())
print("LD =", ld.hex())
```

```bash
./gctx_ovmf_hash.py ovmf-stub.fd
# LD = e720ca3986d91d97dfa9a6dc6952d0e9af7e44b54453258e8d9f5db5bd9e52f2b8e0f74f5cdf2d17826033d172085daf
# Exactly identical to ①
```

### 10.4.4 Two Properties You Must See With Your Own Eyes

**Property one: the GPA is bound into the measurement — i.e., "the host remapping will break the measurement."** The same page contents, with only the GPA moved from the firmware base to `0x1000`, and the very first digest changes:

```bash
# gctx_one_step.sh: complete one GCTX update with openssl, proving the GPA/page type are bound into the measurement
set -euo pipefail
ld0=$(printf '00%.0s' {1..48})                       # LD0 = 48 bytes all zero
h=$(dd if=ovmf-stub.fd bs=4096 count=1 status=none | openssl dgst -sha384 -binary | xxd -p -c 64)

mk_info() {                                          # $1 = GPA
  printf '7000'                                      # page_info_len = 0x0070 (little-endian)
  printf '01'                                        # page_type = 1 (normal)
  printf '00000000'                                  # is_imi + VMPL3/2/1 permission bits
  printf '00'                                        # reserved
  printf '%016x' "$1" | sed 's/../& /g' | awk '{for(i=NF;i>0;i--) printf "%s",$i}'
}

for gpa in 0xfff00000 0x00001000; do
  info=$(mk_info "$gpa")
  ld1=$(printf '%s%s%s' "$ld0" "$h" "$info" | xxd -r -p | openssl dgst -sha384 -hex | awk '{print $NF}')
  echo "GPA=$(printf '0x%016x' "$gpa")  LD1=$ld1"
done
# GPA=0x00000000fff00000  LD1=743f4d6da88cf77a044822e84964fafc4a256c93ae34c771922c4e6a302b67275f8f8bdb24946dfe61b6ae0cd6fafa02
# GPA=0x0000000000001000  LD1=40ac0ab4eec77b9ab09861a824fc2bc47ce641c3dededac037a91eaff09ec823665e001fe2765b49dc7244c5a9684463
```

**Property two: change one word of the command line and the measurement is unrecognizable** — the quantified evidence for 10.3.1's "the cmdline must be in the measurement":

```bash
sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Milan --vmm-type QEMU \
  --ovmf ovmf-stub.fd --kernel bzImage --initrd initrd \
  --append "console=ttyS0 reboot=k panic=1 oops=panic" --guest-features 0x1
# ee7cbbecbde02de1871e8f560d1c8c2d3f30ef15995d7d14091da4b9ab9c7e5b1ca554b170692c655c88867282ab48e1  ← completely different from ②

# The vCPU count is also a measurement input (the VMSA pages enter the GCTX one per vCPU), so scaling changes the measurement:
sev-snp-measure --mode snp --vcpus 4 --vcpu-type EPYC-Milan --vmm-type QEMU \
  --ovmf ovmf-stub.fd --kernel bzImage --initrd initrd \
  --append "console=ttyS0 reboot=k panic=1" --guest-features 0x1 --output-format base64
# mqMdtYlVDCEEYQRU5euXxyz1k1E8tq7HS5EAJ7M1EeixZDEcZFPjQ8Dhll9+r5wa
```

Read the two together: **however sensitive the measurement is to configuration, that's how painful reference-value operations are.** The vCPU count, the machine type (`--vcpu-type` changes the CPUID/signature in the VMSA), the command line, the firmware point release — each needs its own reference value — so production tends to fix the machine type and spec, and herd the variable parts into the runtime extension of `initdata`/RTMR.

**Debugging log (actually hit in this lab)**: when `--kernel` doesn't match the metadata, the tool refuses to compute and reports `Error: Kernel specified but OVMF metadata doesn't include SNP_KERNEL_HASHES section`. The meaning is exactly row three of 10.3.1's table — the kernel hashes need the `SNP_KERNEL_HASHES` metadata segment to carry them, and if the firmware declares none, the kernel/initrd/cmdline cannot be brought into the measurement. On real hardware you'll usually hit this because you used a generic `OVMF.fd` without AmdSev metadata.

### 10.4.5 Getting the Verifier to Run Without Hardware: Standing Up the "Attest → Release Key" Flow First

The above solves "I know how to compute it"; what's still missing is "how the verifier judges." CoCo's sample TEE driver runs the protocol stack through in a hardware-less confidential environment (**for verifying the flow and policy only; it provides no confidentiality whatsoever**, as the official docs also state):

```bash
# Guest side (here a plain VM/container stands in): AA exposes REST, binding runtime data to this session's nonce
RD=$(openssl rand -hex 32)
curl -sS "http://127.0.0.1:8006/aa/evidence?runtime_data=${RD}" | tee evidence.json
curl -sS "http://127.0.0.1:8006/aa/token?runtime_data=${RD}"    # only yields a result once the KBS is configured

# Verification side (Trustee's KBS protocol, three steps: get nonce → submit evidence → fetch resource)
NONCE=$(curl -sS -X POST "$KBS/kbs/v0/auth" -d '{"nonce":null}' | jq -r .nonce)
curl -sS -X POST "$KBS/kbs/v0/attest" \
  -d "{\"tee_pub_key\":{...},\"evidence\":$(jq -c . evidence.json),\"runtime_data\":\"${RD}\"}" \
  | jq -r .token                      # only yields an EAR token on pass; a policy that isn't met returns 4xx outright

# Use the token to fetch a key/registry credential — the host never sees the plaintext key
curl -sS -H "Authorization: Bearer $TOKEN" "$KBS/kbs/v0/resource/default/weight/aes-key"
```

The thinking behind reference values and policy is best expressed with the cosign mental model (the commands below are **illustrative**; they only express the verification order, not the exact CLI of some tool):

```bash
# Illustrative: a cosign-style three-stage "verify signature + compare reference values + policy decision"
cosign verify --key cosign.pub "$IMAGE"                  # ① supply-chain identity: who built it
coco-reference extract "$IMAGE" | tee rv.json            # ② the measurement computed at build time (written into Rekor)
attester-verify --evidence evidence.json \
                --reference rv.json \
                --policy  'input.measurement == reference.launch_digest
                           and input.tcb.tee_tcb_splm >= 0x0300002F
                           and input.report_data == nonce' \
                --out ear.token                          # ③ measurement comparison + TCB floor + freshness
# Any single stage failing rejects the whole thing; "signature verified" never equals "safe to release"
```

### 10.4.6 With Hardware: On-Machine Cross-Checking and Observing the Shared Window

The following commands need the corresponding CPU/firmware (EPYC Milan or newer, or Sapphire Rapids or newer with a host kernel that meets the respective threshold: the AMD line ≥6.11, the Intel TDX line a post-2025 distro kernel), and **must be executed by an ops person with root on a dedicated machine** — the irony here is that the precondition for running a confidential-computing lab is to first fully trust this host.

```bash
# SEV-SNP: QEMU boots the guest and uses the offline-computed measurement as the acceptance baseline (illustrative; parameters vary with QEMU version)
sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Genoa --vmm-type QEMU \
  --ovmf /usr/share/OVMF/OVMF.fd --kernel vmlinuz --initrd initrd.img \
  --append "console=ttyS0" --guest-features 0x1
qemu-system-x86_64 -object sev-snp-guest,id=sev0,policy=0x3033,cbitpos=51,reduced-phys-bits=1 \
  -machine confidential-guest-support=sev0,cvm=on ...
# After entering the guest, request a report and compare it against the offline value above (the report field MEASUREMENT should be bit-for-bit equal)
openssl rand 64 > req.bin   # the report needs a 64-byte request file, whose content is written into the report's REPORT_DATA field
./snpguest report ./report.bin req.bin --vmpl 0   # you can also use --random to let snpguest generate the request data itself
openssl base64 -in report.bin -out report.b64    # this is the blob you hand to the verifier

# Intel TDX: QEMU + TDX Module, Quote generated by QGS (illustrative)
qemu-system-x86_64 -object tdx-guest,id=tdx,quote-generation-service=vsock:2:4050 \
  -machine memory-encryption=tdx,cvm=on ...
# Inside the guest: /dev/tdx-guest exposes only TDX_CMD_GET_REPORT0 (Linux ≥ 6.2);
# from 6.7 onward the Quote is fetched via TSM configfs (/sys/kernel/config/tsm/report)

# Observable evidence of the shared window: the restricted-DMA bounce buffer really is heavily used
cat /sys/kernel/debug/swiotlb/io_tlb_used /sys/kernel/debug/swiotlb/io_tlb_nslabs
# the pages in this pool are plaintext in the host's eyes — the two disciplines of 10.1.4 become one command line here
```

## 10.5 Incident Retrospective: Plundervolt — Voltage Can Beat "Hardware Guarantees" Into a Single Sentence

This chapter keeps saying "hardware guarantees," so it must answer: **under what conditions do those guarantees fail**. The cleanest lesson comes from Intel SGX — the TEE feature that reached production earliest of them all, apart from this chapter's three.

**Timeline**

| Time | Event |
| --- | --- |
| 2019-06-07 | Murdock, Garcia, Oswald, Van Bulck, Gruss, Piessens report to Intel that software under-volting can break the integrity of computation inside an SGX enclave |
| 2019-12-10 | Intel publicly discloses it as CVE-2019-11157 / INTEL-SA-00289, releasing a microcode update (together with BIOS) to close the voltage-adjustment interface |
| 2020-05 | The paper *Plundervolt* is published at IEEE S&P 2020 |
| 2020-08 | V0LTpwn (USENIX Security 2020) proves the same technique can break integrity in ordinary x86 mode as well |

**Mechanism**. The CPU's dynamic voltage-adjustment interface (a hidden MSR `0x150` on some platforms) was built for overclocking/power saving, but writing a negative voltage offset lets a core run chronically undervolted. The authors' play: first under-volt to the critical point outside the enclave, then **attacker-controlled host code** times the `EENTER` moment precisely, pressing the voltage droop onto a handful of instructions inside the enclave. The result is not a crash but a **silent computational error** — the same input yields a wrong output, while the enclave's memory protection, encryption, and measurement all keep working as usual: what was tampered with was the computation, not the memory. The specific targets the authors broke were all cryptographic operations: ECDSA signing inside the enclave (`sgx_ecdsa_sign`), RSA-CRT private-key operations (one faulty output suffices to factor out the key via `gcd`), and the AES-GCM MAC. The signature-class targets are the most critical: even the multiplication on the path to "signing the attestation report" can be perturbed, and once the root end of the trust chain is no longer reliable.

The **root cause** is not a miscoded line but a **misclassified attack surface**: SGX's threat model excluded physical and analog attacks, so it categorized the voltage-adjustment interface under "ops/overclocking features," treating it as a low-risk local privileged interface; but SGX's threat model **precisely requires assuming the OS is entirely untrusted**, and writing this MSR needs only local privilege. The set difference between the two models is exactly this attack path. The fix also confirms this: Intel could not fix it within SGX semantics (the enclave cannot control the OS writing the MSR), and could only **revoke the interface** via microcode — shrinking the attack surface, not fixing a bug.

**Two other classes of "TEE broken by logic" cases from the same period** differ in mechanism but share the lesson:

- **Load Value Injection (LVI, CVE-2020-0551 / INTEL-SA-00334, 2020-03-10)**: the unprivileged side first fills an L1D cache line with an attacker-chosen value, then triggers an exception/interrupt inside the enclave; a load on the enclave's return from the asynchronous event may hit that poisoned cache line, opening the "attacker writes, enclave reads" cross-boundary data flow. It violates no memory-protection rule; it violates "the enclave's secrets can't get out." Intel's mitigations (flushing L1D on entering/exiting the enclave, adjusting suspect loads) are costly and offer limited protection for uses that are "solely about shielding memory contents" — this is a design-level isolation gap, not an implementation flaw.
- **Transient-execution class**: ZombieLoad and friends (2019, the RIDL/Fallout family) use TSX transactional speculative garbage execution to carry enclave data into the attacker's registers, and even a transaction rollback can't withdraw the data already landed in cache/registers; SgxPectre (EuroS&P 2019, journal extension 2020) goes further, directly exploiting **the enclave program's own** Spectre v1 gadget to leak the key. The mitigations (disable TSX, disable SMT, serialize instructions) all levy a tax on performance.

**Three takeaways on "hardware ≠ mathematical proof"**:

1. **The measurement covers only "what the bytes are," not "whether the computation was done correctly."** In Plundervolt the measurement value was normal and the signature structure valid, but the signature value and key had already been altered by the fault. Any design that equates "attestation passed" with "the result is trustworthy" is missing one thing: critical computations need redundancy or checking (pairing verification, dual-compute comparison).
2. **The strength of a trust boundary is set by whichever interface is easiest to misclassify.** The voltage MSR, `/dev/mem`, shared memory pages, the GPU driver in the kernel — all are things "historically deemed ops/performance interfaces." When doing a threat model, it's worth asking once specifically: **which interfaces have privilege assumptions that are inconsistent with the worst-case assumption?**
3. **A TEE does not rescind defense in depth.** The guest still needs seccomp (chapter 4), an egress allowlist (chapter 15), and least privilege (chapter 3); the converse holds too — chapter 9's MicroVM hardening is still necessary inside a TEE, because "the host is untrusted" ≠ "the apps inside the guest are unbreakable."

## Architecture Trade-offs and Selection Advice

| Your situation | Recommendation | Reason |
| --- | --- | --- |
| Renting a public-cloud GPU for model weights/fine-tuning data, with customers in a strongly regulated industry | Adopt a confidential VM + confidential GPU (SEV-SNP/TDX + H100 CC), and write the reference values into a transparency log | The only scheme that can **prove** to a third party that "the host can't see it"; the GPU is where the weights are, so a CPU TEE alone equals none |
| Running untrusted code multi-tenant (the kind of Agent sandbox and code execution of chapter 17) | **Do not** adopt confidential computing for this; Firecracker/Cloud Hypervisor + hardening is enough | The threat model is "the tenant harms the host," not the reverse; a TEE only adds cold-start and reference-value operation costs |
| Needing "auditable execution" but not secrecy (compliance forensics, audit trail) | Use chapter 18's hash chains/execution receipts; far cheaper than a TEE | What you want is the "record" part of provability, not the encryption part |
| Interactive low-concurrency inference with frequent small H2D/D2H objects (an Agent workload) | Measure the boundary overhead first, then decide; if needed, accept the overhead or batch the boundary | The encrypted-path throughput ceiling and bounce-buffer copies hurt most at low batch (10.2.4) |
| Multi-card training (large NVLink/IB domains, throughput first) | Not a fit for CC mode at this stage | The confidential domain equals one NVLink partition, topology constrained, the performance tax obvious |
| Agent sessions needing frequent scaling/snapshot reuse | Move the variable parts out of the launch measurement (fix machine type and spec, route configuration through `initdata`/RTMR extension) | The vCPU count, machine type, and command line all change the measurement (10.4.4), otherwise the reference-value matrix explodes |
| Just wanting "memory encryption" to sound fancier | Don't adopt it; finish chapter 6's hardening checklist first | Most "we need a TEE" needs are really an ungoverned `--privileged` and image supply chain |

Three "clearly should not use" criteria, worth pinning on the wall more than the scenario table above:

1. **Your secrets flow through the shared window** (the driver writes plaintext into the bounce buffer, stuffs the key into the command line, prints the token into the log) — then all the reassurance the TEE gives you is fake.
2. **You cannot maintain reference values.** Reference values change with every firmware/kernel/image build; without measurement generation in CI and a transparency log, you'll eventually write the policy as `allow = true`.
3. **You treat remote attestation as an authorization system.** Attestation answers "is this that machine/that image," not "can this user have this data" — the latter remains the token-and-policy problem of chapter 15.

Back in the book's coordinate system: confidential computing did not make isolation "stronger" — it made it **provable**. Once SNP/TDX and attestation are added to the same Kata MicroVM, the deliverable changes from "we did these hardenings" to "here is the evidence, verify it yourself." Chapter 18's hash chains record "what happened"; this chapter's signed report declares "what it runs on top of."

## Chapter Summary

- **The trust-model inversion is the fundamental change of this chapter**: the attacker set now includes host root and the VMM, the key must come from an on-die root of trust, host software is moved out of the trust base; the mechanisms of the previous nine chapters aren't scrapped but moved wholesale inside the guest to keep working.
- **Three vendors, three philosophies**: AMD uses per-page RMP reverse lookup (a title-deed model, the strongest integrity, KVM 6.11); Intel makes the trusted logic a TDX Module in SEAM + private KeyIDs (a module model, 1.0 primarily about confidentiality, host-side support only reaching mainline in 2025); Arm uses PAS labels + GPT/GPC hardware interception (a world-label model). The confidential GPU is SPDM authentication + IDE/bounce buffers + measurements folded into the CPU report, forming a spliced chain of trust.
- **The shared window is a design consequence, not a bug**: C-bit-cleared pages, virtqueues, and the `swiotlb` pool are forever plaintext and tamperable to the host; confidentiality relies on "already encrypted before crossing the boundary," integrity on "the Guest side validates everything."
- **The launch measurement = a per-page SHA-384 concatenation, with the GPA bound into the digest**: section 10.4 computed, on a dev machine with no confidential hardware, a value bit-for-bit identical to the tool's, and saw that "changing the GPA changes it," "changing one word of the command line changes it," "changing the vCPU count changes it."
- **Verification needs three things, each indispensable**: the signature chain valid, the measurement equal to the reference value, the policy (TCB floor + nonce freshness + attribute bits) met; skipping the second stage equals treating someone else's legitimate report as a passport, skipping the third equals admitting a machine with stale microcode into production.
- **CoCo is a combination**: Kata (containment) + hardware mode (encryption and measurement) + AA/CDH/image-rs/Trustee (provability, guest-pull, attest-then-issue-credentials), with configuration also brought into the measurement (`initdata`).
- **Hardware ≠ mathematical proof**: Plundervolt proved that "the measurement is correct" and "the computation is correct" are two things, and LVI and the transient-execution flaws proved that microarchitectural data flows can bypass isolation semantics. Defense in depth is not rescinded by adopting a TEE.

**Next chapter preview**: this chapter pushed the untrusted side out to the physical hardware boundary; chapter 11 goes to the other extreme — **relying on no hardware privilege at all** — using instruction-level constraints (Software Fault Isolation SFI, MPK/PKU, MTE, PAC) and process-level division of authority to take apart the most complex sandbox in human engineering history, the Chromium multi-process architecture with site isolation, and to answer a practical question: if you expose a headless browser to an AI Agent, exactly how many layers should you wrap it in?

## Further Reading

- **AMD's *SEV-SNP Firmware ABI Specification* (publication number 56860)**: `SNP_LAUNCH_START/UPDATE/FINISH`, the GCTX and the §8.17.2 `PAGE_INFO` layout, the `SNP_GUEST_REQUEST` report — the update rule in 10.4 comes from here; while you're at it, read the guest-policy bits (including `MEM_AES_256_XTS`).
- **Intel's *TDX Module Base Architecture Specification* (348549) and the TDX whitepaper**: SEAM/SEAMRR, the KeyID partition and `PCONFIG` restrictions, the PAMT page state machine and the division of labor between `TDH.MR.*`/`TDG.MR.*` — required reading to understand "the host can only act through the module."
- **Arm's *Realm Management Monitor Specification* (DEN0137) + the RME firmware-interface docs**: the RIM/REM measurement slots, the RMI/RSI call set, `RMI_GRANULE_DELEGATE` and GPT/GPF; pair them with draft-ffm-rats-cca-token to read the token profile.
- **NVIDIA's *Confidential Compute on NVIDIA Hopper H100* whitepaper (WP-11459)**: SPDM session establishment, IDE and encrypted bounce buffers, the encrypted-path throughput ceiling; for an easier read, start with ACM Queue's *Creating the First Confidential GPUs* (2023).
- **Murdock, Garcia, Oswald, Van Bulck, Gruss, Piessens, *Plundervolt: Software-based Fault Injection Attacks against Intel SGX*, IEEE S&P 2020**: how fault injection silently alters cryptographic operations inside an enclave, and why it could only be fixed by revoking the interface.
- **Van Bulck, Minkin, Moghimi, Schwarz, Lipp et al., *Load Value Injection*, IEEE S&P 2020 (CVE-2020-0551)**: cross-enclave L1 value injection, the best textbook on "isolation semantics vs. microarchitectural reality." For the RATS reference model, see RFC 9334.
- **The `virtee/sev-snp-measure` source** (`gctx.py` is barely over a hundred lines) and **confidential-containers/guest-components** (attestation-agent, confidential-data-hub, image-rs): the former is the reference implementation for this chapter's Lab, the latter the real code of the confidential-container pipeline; read them alongside the confidentialcontainers.org docs for the component boundaries.

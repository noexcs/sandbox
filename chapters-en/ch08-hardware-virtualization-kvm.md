# Chapter 8: Hardware Virtualization Internals and Minimalist VMM Design

> **Learning objectives for this chapter**
>
> - State clearly which hardware structure each of VT-x/AMD-V/ARM EL2 anchors the concept of a "virtual machine" to (VMCS/VMCB/HCR_EL2), and list the main VM-Entry/VM-Exit trigger sources and their costs.
> - Explain the three-stage GVA→GPA→HPA address translation, the root cause why shadow page tables were replaced by EPT/NPT, and the mitigations for the resulting TLB-flush cost.
> - Master the `/dev/kvm` control-plane ioctl sequence and the vCPU run loop, and understand how the VirtIO paravirtualized device model strips "device emulation" out of the VMM or reduces it to a minimum.
> - Understand the two fatal problems of a traditional full-featured VMM (QEMU) in sandbox scenarios — boot time and attack surface — and the answer given by the rust-vmm ecosystem; write a minimal ~100-line VMM by hand.

## 8.0 Opening: The Engineering Problem and the Core Tension

When an AI-agent code-execution platform team runs its first isolation POC, it usually ends up with a set of numbers like these. Boot a standard VM with `qemu-system-x86_64 -m 512`: BIOS self-test, PCI enumeration, GRUB, kernel decompression, systemd lighting up every service in series — the shell is usable only after about 20 seconds; the QEMU process holds more than 200 MiB of resident memory; a single host creates VMs at a rate in the single digits per second. The official Firecracker spec, by contrast, quotes: <125 ms cold start per instance, <5 MiB of extra memory overhead per MicroVM (micro virtual machine), and 150 VMs created per second on one host. Both run on KVM, both use hardware virtualization extensions — a gap of a full two orders of magnitude.

This contrast prompted the whole industry around 2018 to re-examine a question hidden behind a default answer: **what code does a virtual machine actually need?** The traditional VMM (Virtual Machine Monitor) paid an enormous price to "make the guest believe it is any PC made since 1981": complete BIOS/UEFI firmware, register-level emulation of hundreds of devices, ACPI/SMBIOS table generation. This compatibility machinery both slowed down booting and stuffed hundreds of thousands of C branches — directly touchable by guest code — into the Trusted Computing Base (TCB). But the "guest" of a sandbox scenario was never a Windows XP disc image to begin with; it is a trimmed-down Linux kernel we compile ourselves — one that has no need to pretend to be a PC.

This chapter answers what hardware virtualization gives a VMM and what it does not: CPU and memory virtualization are today almost entirely carried by the hardware (Section 8.1); how KVM organizes the remaining mechanical work into a tiny ioctl control plane, and how device interfaces are standardized with VirtIO (Section 8.2); and how QEMU's historical baggage gave rise to the rust-vmm component ecosystem (Section 8.3). Section 8.4 builds a minimal ~100-line VMM by hand, and Section 8.5 dissects a real vulnerability that carries "device emulation is attack surface" to its extreme. This thread leads straight into Chapter 9: the MicroVM big three are the engineered products of this chapter's principles.

## 8.1 Hardware-Assisted CPU and Memory Virtualization

### 8.1.1 The End of Ring Compression: VT-x, AMD-V, and ARM EL2

Popek and Goldberg gave the formal conditions for a virtualizable ISA in 1974: a privileged instruction executed in user mode must produce a perceptible change of behavior (a benign trap). x86 is precisely the most famous counterexample — more than a dozen sensitive instructions (`SGDT`, `SIDT`, `POPF`, and others) fail silently when executed at ring 3 instead of raising an exception, which the guest kernel would notice immediately. Before the hardware extensions landed, industry propped up the VM market with two detours: binary dynamic translation in hosted VMMs (VMware Workstation; Sugerman, Venkitachalam, Lim, USENIX ATC 2001) and ring-compression tricks (early Xen ran the guest kernel at ring 1 using task gates; User-Mode Linux replaced privileged instructions with system calls — see Chapter 3). The common thread: software tutoring on the CPU's behalf, with both performance and correctness taking a discount.

Hardware-assisted virtualization stopped tutoring and rewrote the textbook instead. x86's approach adds a dimension outside the ring model: **VMX root and VMX non-root**. Intel VT-x (shipped with the Pentium 4 in late 2005; AMD-V/SVM followed in 2006 on Opteron/Athlon 64) introduced the `VMXON`/`VMLAUNCH`/`VMRESUME` instructions; AMD SVM uses `VMRUN`/`VMEXIT`. The core data structure is a 4 KiB hardware state package: Intel calls it the VMCS, AMD the VMCB. It contains four logical regions: the guest-state region (registers, control registers, segment descriptor caches), the host-state region, the control region, and the read-only exit-information region. The VMM executes `VMLAUNCH` (first time) or `VMRESUME` (thereafter) in root mode; the CPU loads guest state from the VMCS, switches to non-root mode, and runs directly on the physical core — **the vast majority of guest instructions carry no overhead at all; they execute on bare hardware**. When the guest touches an interception condition set in the control region, the CPU hardware automatically saves the context (writing guest state back to the VMCS, loading host state from the VMCS), switches back to root mode, and resumes at a fixed entry address — this is the VM-Exit. Every bit in the control region is one "intercept or not" trade, which also makes it the complete inventory of VM-Exit trigger sources (the Intel manual lists more than 60 basic exit reasons):

| Trigger source | Typical instruction/event | Exit reason (Intel naming) | Handled by | High-frequency cost and mitigation |
| --- | --- | --- | --- | --- |
| Explicitly intercepted instructions | `CPUID` | `CPUID` | KVM in-kernel | a few thousand cycles each time; guests usually execute it only during boot |
| MSR access | `RDMSR`/`WRMSR` (intercepted per MSR bitmap) | `MSR_READ`/`MSR_WRITE` | mostly in-kernel; can be tightened with the MSR filter (`KVM_CAP_X86_MSR_FILTER` + `KVM_X86_SET_MSR_FILTER`, see 8.2) | virtualized TSC/timer MSRs are hot; KVM emulates them in software |
| Halt/wait | `HLT` | `HLT` | with an in-kernel irqchip the kernel scheduler yields; without an irqchip, control goes to user space | halt-polling spins the host for hundreds of microseconds to avoid sleep/wake overhead |
| Spin locks | `PAUSE` | `PAUSE` (pause-loop exiting) | in-kernel | keeps a spinning guest from pinning a physical core |
| Port I/O | `IN`/`OUT` (per I/O bitmap) | `IO_IN`/`IO_OUT` | user-space device emulation | one exit per byte; amortized by virtio shared-memory rings (Section 8.2) |
| Memory access | access to an MMIO region | `EPT_VIOLATION` (GPA falls in a device window) | user space (`KVM_EXIT_MMIO`) | virtio-pci BAR accesses; batched doorbells amortize the cost |
| Page fault | guest touches an unmapped GPA | `EPT_VIOLATION` (GPA is legitimate RAM) | KVM in-kernel page-back | memory storm at cold boot; snapshot restore pages on demand (Chapter 9) |
| External interrupt | host receives a device interrupt/timer | `EXTERNAL_INTERRUPT` | kernel injects the virtual interrupt and re-enters directly | interrupt-window control decides whether injection can be immediate |
| Exception | #GP/#PF etc. (per exception bitmap) | `EXCEPTION` | in-kernel | generally not intercepted; let the guest handle it itself |
| Active hypercall | `VMCALL`/`VMMCALL` | `VMCALL`/`VMMCALL` | user space or kernel (Hyper-V emulation) | a paravirtualized channel, itself controllable |
| Fatal state | triple fault | `TRIPLE_FAULT` → `KVM_EXIT_SHUTDOWN` | user space decides to reboot or destroy | — |

Three "voluntary concession" exits are worth remembering on their own: `KVM_EXIT_HLT`, `KVM_EXIT_IO`, and `KVM_EXIT_MMIO` — the first two are exactly the only exits the Lab in Section 8.4 uses: the guest writing output through port 0x402 is a `KVM_EXIT_IO`, and the stop after `HLT` is a `KVM_EXIT_HLT`; `KVM_EXIT_MMIO` corresponds to the virtio-pci BAR reads and writes mentioned in 8.2.1, which that Lab never touches. One exit-plus-re-entry costs on the order of thousands of clock cycles on modern x86, and mitigations for vulnerabilities like Spectre/L1TF (retpolines, flushing caches/microarchitectural state before entry) weigh it down further — Andrea Arcangeli's VM-Exit micro-optimization work at KVM Forum 2019 was precisely about this. The keynote of virtualization performance engineering has therefore never been "make exits faster" but **eliminate exits**: virtio batch transfers amortize I/O exits, halt-polling amortizes HLT, the in-kernel irqchip (`KVM_CREATE_IRQ_CHIP`) keeps interrupt injection entirely inside the kernel, and `KVM_CAP_X86_DISABLE_EXITS` (Linux 4.17+) even allows disabling HLT/PAUSE/MWAIT interception for trusted guests.

AMD-V's counterparts: the VMCB + two interception bitmaps (MSRPM, IOPM) + ASID (tagging TLB entries with a virtual-machine context). ARM had no patch to apply: it already had the Exception Level hierarchy, and its virtualization extensions (introduced in ARMv7-A in 2011; EL2 standard from ARMv8-A on) added EL2 above EL1 (the guest kernel) — the hypervisor runs there, using the trap-control bits of `HCR_EL2` to route sensitive system registers and exceptions from EL1/EL0 to EL2's vector table; ARMv8.1-VHE goes further and lets the host kernel itself run directly at EL2, saving the mode switches. The SMMU (ARM's IOMMU) provides the same address translation and interception for device DMA (Direct Memory Access); in passthrough scenarios its page tables are likewise part of the TCB (see Chapter 9 for VFIO/GPU passthrough).

Under nested virtualization, exit costs carry one more multiplier: an L2 exit must first be seen by L1's VMM and then handled by L0's, and the KVM Forum 2017 dissection of nested KVM found the hot spots almost entirely piled in the emulation work of the exit path — which is also why this chapter does not expand on nesting: it magnifies every concept by one level yet produces almost no new concepts. The practical way to profile exits is the `kvm_stat`/`perf` tracepoint combination from the Lab's fallback plan: measure the exit rate first, attribute causes against the 8.1.1 inventory, then eliminate the categories one by one with the weapons from Section 8.2 (virtio-ization, halt-polling, in-kernel irqchip, ioeventfd).

### 8.1.2 Memory Virtualization: From Shadow Page Tables to EPT/NPT Two-Dimensional Page Tables

Memory is the hardest piece of virtualization to get for free, because x86 carries the congenital burden of two stacked page-table systems: the segmentation-plus-paging GVA→GPA translation is already managed by the guest kernel independently, and the "physical address" the guest believes in (the GPA) simply does not exist on the host — it is only an offset into some `mmap`ed region of the host process's address space (the memory-slot registration in Section 8.2 registers exactly this mapping table). The complete translation chain is three-stage:

```d2
# GVA→GPA→HPA→DRAM two-stage address translation
direction: down

gva: GVA\nGuest virtual address {shape: rectangle}
gpa: GPA\nGuest physical address {shape: rectangle}
hpa: HPA\nHost physical address {shape: rectangle}
dram: DRAM {shape: cylinder}

gva -> gpa: CR3 page tables
gpa -> hpa: EPT/NPT
hpa -> dram
```

**Stage one (GVA→GPA)** is managed by the guest itself, with native hardware support. **The problem is stage two**: early on there was no hardware support whatsoever, so the VMM had to construct and maintain "Shadow Page Tables" in software — synthesizing "guest page tables ∧ current state of host physical memory" into the one page table the host hardware actually uses (Robin & Irvine's 2000 analysis of Pentium paging is this work). Shadow page tables have two structural flaws. First, they are a cache rather than the source of truth: when the guest modifies its own page table entries (this is an ordinary memory-write instruction at the `set_pte` level!), the VMM cannot perceive it directly and must write-protect the pages holding the guest's page tables and synchronize on every modification — and a `MOV CR3` loading a new page-table root triggers a full rebuild. Second, `mmu_lock` contention: guest paging, process switches (CR3 switches), and host memory reclaim (KSM, balloon, memory-slot hotplug) all trigger shadow synchronization, and when multiple vCPUs fault simultaneously the VMM's MMU lock becomes the serialization point.

Hardware's answer is **two-stage translation**: Intel EPT (Extended Page Tables, 2008, Nehalem), AMD NPT (Nested Page Tables, 2007, Barcelona), and in the ARM world Stage-1 (GVA→GPA, guest page tables) + Stage-2 (GPA→HPA, the secondary translation table pointed to by `VTTBR_EL2`), collectively called two-stage address translation. The VMM only needs to maintain one static GPA→HPA table per VM; the hardware completes the two-hop join automatically, and `mmu_lock` pressure drops sharply. The cost is that the page walk becomes two-dimensional: one GVA→HPA translation needs up to 4×4 levels of nested table lookups in the worst case, i.e., 24 memory accesses (the 4-level + 4-level worst case given in the Intel manual) — the TLB-miss penalty is amplified several-fold, and large-memory, high-fault-rate workloads (databases, Java applications) suffer the most. Hence a further three-layer mitigation: **VPID/ASID/VMID** tag TLB entries with the virtual-machine context, so switching between vCPUs no longer requires flushing the whole TLB; under EPT, TLB entries carry EPTP (the EPT base) as an implicit tag, with `INVEPT`/`INVVPID` instructions for targeted invalidation (SVM merges the two into the VMCB's flush control bits); `VMFUNC` lets a guest atomically switch EPTP without exiting, implementing compartments inside the guest (beyond Chromium's Site Isolation, in-process memory compartments such as Intel PST also take this route, echoing the SFI ideas of Chapter 11). KVM still keeps two MMU implementations to this day: the shadow MMU for when EPT/NPT are absent, and the TDP MMU — merged into mainline in 2020, organized by EPT entries (rather than guest page tables) — which brings the lock granularity of concurrent multi-vCPU page faults down to the SPTE level, a classic footnote to "the hardware arrived, and the software had to be rewritten anyway."

One-sentence summary of this section: CPU and memory virtualization are already **constants fixed by the hardware**; for any modern VMM the remaining work on both boils down to "configure the tables + handle the exits." What actually determines a VMM's size, speed, and fragility is the one thing the hardware never took charge of — devices.

## 8.2 Linux KVM and the Paravirtualized Device Model

KVM is not a complete virtual machine monitor but a set of Linux kernel modules (on x86: the generic `kvm.ko` plus the architecture modules `kvm-intel.ko`/`kvm-amd.ko`; on arm64 the architecture code is merged directly into `kvm.ko`, with no separate architecture module): it wraps the bare-hardware enter/exit primitives into a set of `ioctl(2)` calls, schedules vCPUs on ordinary kernel threads (so cgroups, the scheduler, and CPU pinning are all reused for free — see Chapter 3), but **deliberately does no device emulation** — devices always live in a user-space process (QEMU, crosvm, Firecracker... collectively, the user-space VMM). This "kernel mechanism + user-space policy" split is the fundamental divergence between KVM and monolithic hypervisors (such as Xen and Hyper-V), and it determines the shape of every API later in this chapter.

### 8.2.1 The /dev/kvm Control Plane: ioctl Sequence and the vCPU Run Loop

A user-space VMM's entire dependence on `/dev/kvm` compresses into seven `ioctl(2)` steps (a dozen or so calls when expanded):

1. `open(2)` `/dev/kvm` → the KVM system fd; `KVM_GET_API_VERSION` should return 12, and `KVM_CHECK_EXTENSION` probes capability bits.
2. `KVM_CREATE_VM` → the VM fd. One VM is one fd, and a file descriptor is naturally a sandbox resource handle — the jailer's chroot is stuffed with nothing but this one fd (Chapter 9).
3. `KVM_SET_USER_MEMORY_REGION` → register a memory slot: a mapping between a guest-physical address range and a host user-space virtual address range. All of the guest's memory is one `mmap` of the host process, and subsequent demand paging proceeds along the standard path: EPT violation → host page fault → allocate a physical page.
4. `KVM_CREATE_IRQ_CHIP` + `KVM_SET_GSI_ROUTING` (optional) → an in-kernel virtual interrupt controller, keeping interrupt injection inside the kernel.
5. `KVM_CREATE_VCPU` → the vCPU fd; `mmap(2)` that fd to get a single shared-memory page, `struct kvm_run` — the mailbox that passes exit reasons and data bidirectionally between kernel and user space (rust-vmm's `kvm-ioctls` automates this mmap).
6. `KVM_GET_SUPPORTED_CPUID`/`KVM_SET_CPUID2`, `KVM_GET_SREGS`/`KVM_SET_SREGS`, `KVM_SET_REGS` → define the CPU identity and initial state (Section 8.4 uses them to construct a real-mode entry directly).
7. `KVM_RUN` → enter the guest; on return, read `kvm_run->exit_reason`, handle it, and loop again.

The real shape of the vCPU main loop is as follows (schematic; Section 8.4 gives a runnable version):

```text
// Pseudocode: the vCPU run loop, noting which exits never even reach user space
loop {
    vcpu.KVM_RUN();
    switch (run.exit_reason) {
        // —— all of the following digested inside KVM kernel mode, invisible to user space ——
        // EPT violation (GPA is legitimate memory): gfn_to_pfn → host page fault → re-enter
        // CPUID / most MSRs / PAUSE (PLE) / HLT (halt-polling)
        // external interrupt + in-kernel irqchip injection → re-enter directly

        // —— the following need the user-space VMM to step in ——
        KVM_EXIT_MMIO => device model handles virtio-pci BAR reads/writes; fills in data;
        KVM_EXIT_IO   => device model handles IN/OUT (serial port, legacy devices); fills in data;
        KVM_EXIT_HLT  => halt semantics with no irqchip: this VMM's shutdown/exit path;
        KVM_EXIT_SHUTDOWN => triple fault: record and destroy the VM;
        KVM_EXIT_FAIL_ENTRY => VM-Entry rejected by hardware: invalid state, usually a VMM bug;
        KVM_EXIT_MEMORY_FAULT => private/shared memory conversion (SEV-SNP/TDX confidential computing, see Chapter 10);
    }
}
```

Two fast paths deserve a named shout-out. **ioeventfd**: `KVM_IOEVENTFD` registers a (GPA, value) pair as an eventfd write event, so when the guest writes the virtio doorbell register, KVM calls `eventfd_signal` directly on the exit path to wake the device thread — **producing no user-space exit**; **irqfd** works the same way in reverse: the device thread writes an eventfd and KVM injects the interrupt directly. On the ideal path, a virtio device can carry each packet of data without triggering a single VM-Exit — that is the entire secret of the paravirtualized device model's performance. Additionally, `KVM_X86_SET_MSR_FILTER` lets the VMM declare a whitelist of MSRs the guest may touch — a neat example of user space putting a lock on kernel-mode mechanism.

### 8.2.2 VirtIO: Replacing "Emulated Hardware" with an "Agreed Protocol"

The predicament of device emulation is this: the guest driver must be presented with an object it **believes** is hardware, and full hardware fidelity means a register-level parser — VENOM (Section 8.5) is exactly such a parser going wrong. The paravirtualization idea concedes that both sides are our own code: let the guest driver know the peer is not real hardware, and agree directly on an interface that is friendly to software. VirtIO is the standardized version of that agreement (drivers built into the Linux kernel, the specification maintained by OASIS), with exactly one core data structure: the **virtqueue**, a shared-memory protocol composed of three parts — a descriptor table, an available ring, and a used ring.

```d2
# VirtIO ring buffer: Guest↔VMM interaction (sequence → layered directed graph)
direction: down

G: Guest driver
V: VMM device backend

G -> G: "1 attach buffer chain to desc"
G -> V: "2 write avail, send notification"
V -> V: "3 collect buffers, read/write"
V -> G: "4 write used, inject interrupt"
G -> G: "5 reclaim and reuse"
```

The three tables each play their part: the descriptor table (desc) holds the chain nodes with `addr/length/flags/next` fields; the available ring is the producer pointer — "these chains are for you to process"; the used ring is the completion queue — "these chains are done, here is how many bytes were produced." Notifications and interrupts are merely fast-path hints: both sides can work purely by comparing `idx`, and a lost notification is backstopped by the other side polling. Since VirtIO 1.1 there is also the packed ring layout (a single ring reused, cache-friendly); the concept is unchanged and this book does not expand on it.

The virtqueue is decoupled from the transport, and two transports are common in deployments:

| Dimension | virtio-mmio | virtio-pci |
| --- | --- | --- |
| Discovery | no enumeration; the guest is told the base address via the device tree / kernel command line `virtio_mmio.device=` | PCI enumeration + capability chain; firmware participates |
| Implementation cost | one 512 B register frame, a few dozen lines of state machine | must implement a PCI host bridge, BAR allocation, config space, MSI-X table |
| Interrupts | one fixed IRQ | an independent MSI-X vector per queue |
| Typical adoption | Firecracker (paired with trimmed-firmware direct kernel boot) | QEMU, Cloud Hypervisor, crosvm |
| Firmware requirement | essentially zero | needs PCI-enumeration firmware (BIOS/UEFI/kernel ACPI parsing) |

Beneath the transport sits the question of where the data plane lives. **vhost-net** moves the virtio-net data plane out of the user-space VMM into a kernel thread (`/dev/vhost-net`; the VMM hands over the TAP fd and the memory table via ioctl, after which packet RX/TX never passes through the VMM main loop again); **vhost-user** moves the data plane into a separate daemon (DPDK/OVS/SPDK), passing shared-memory fds over a Unix socket. Note that "moving it out of the VMM" changes performance and VMM code volume but **does not automatically widen or tighten the security boundary**: a vhost data plane either lives in the kernel (enlarging the kernel TCB) or in another process (needing its own sandbox and authentication — see Chapter 15). In multi-tenant untrusted scenarios, the Firecracker-style answer — "everything inside the VMM process, the process itself locked down by seccomp" — is actually the simpler one.

### 8.2.3 The Cost of Full Device Emulation: Two Bills for Compatibility

Let us spread open the two ledgers of Section 8.2. The first is **boot time**: the traditional x86 boot chain POST → PCI enumeration → SMBIOS/ACPI tables → bootloader → kernel → init — every link depends on hardware behavior emulated by the previous one, and QEMU's full chain takes tens of seconds; but in a sandbox scenario the guest kernel is one we compile ourselves, so it can be loaded straight into memory per the Linux boot protocol, with the VMM constructing the paging and register state to jump into the kernel entry in one move — firmware and the entire legacy stage drop to zero. That is the first piece of the Firecracker 125 ms puzzle. The second is **attack surface**: a device emulator is essentially **a network service whose client is the guest** — guest kernel-mode code feeds it arbitrary byte sequences through MMIO/PIO, and it must parse every one correctly. The legacy devices QEMU maintains for this purpose (floppy drive, IDE, USB host controllers, the VMware backdoor...) are not one of them used in a sandbox, yet every one is on by default. VENOM was merely the earliest visitor found behind that door: see Chapter 20 for the systematic survey; Section 8.5 of this chapter revisits it in full.

## 8.3 From Traditional QEMU to the Rust Minimalist VMM Revolution

### 8.3.1 QEMU's Structural Burden

QEMU is millions of lines of C code developed over more than twenty years since 2003, supporting instruction translation (TCG) for over a dozen CPU architectures and emulation of hundreds of devices — the uncrowned king of desktop and private-cloud virtualization, and the largest holder of the "compatibility bill" this chapter keeps mentioning. For multi-tenant sandboxes its problem is not quality (its community is one of the strictest code-review communities in virtualization anywhere in the world) but the fact that **it was never designed to need only a minimal device set**: the QOM object model, the machine-type matrix (`pc-i440fx-*`/`pc-q35-*`), and the default machine's device inventory are all decided by twenty years of compatibility inertia, not by the scenario at hand. VENOM (CVE-2015-3456) was the bill's early cash-out (one-sentence version: a floppy controller nobody used yet emulated by default let root inside the guest overflow the host's heap — detailed in Section 8.5); afterward, the slirp user-mode-network CVE-2019-14378 (IPv6 fragment heap overflow) and CVE-2020-7211 (TFTP directory traversal, Windows hosts only) proved the same rule: **every guest-reachable parser you keep is another CVE lottery ticket.** Chapter 20 will continue unfolding the full attack-surface landscape of VMMs and container kernels.

### 8.3.2 rust-vmm: Breaking the VMM into Composable Building Blocks

Around 2019, Google's crosvm and AWS's Firecracker engineered the consensus of "cut the device list down to the bone" one step further: since what remains of a VMM is ioctl wrappers, page-table configuration, and virtqueue state machines, use Rust to extract these shared parts into independent components on crates.io, leaving each project to write only its differentiated pieces. The rust-vmm project is the collection of those building blocks:

```d2
# rust-vmm component ecosystem: component layer → VMM layer
direction: down

comp: rust-vmm component layer {
  direction: down
  core: memory/KVM/queues
  dev: device abstraction\nvhost
  rt: loading/firmware\nevent loop
}

VMM: independently evolving VMMs {
  direction: down
  DB: Dragonball
  FC: Firecracker
  CH: Cloud Hypervisor
  CR: crosvm
}

FC -> comp.core
CH -> comp.core
CH -> comp.rt
CR -> comp.core
CR -> comp.rt
DB -> VMM.CH: reuse
```

The expectation that needs calibrating: **rust-vmm is not "a Rust version of QEMU" but "the standard-parts library for building VMMs"** — Firecracker, Cloud Hypervisor, and crosvm share the same batch of low-level crates, yet part ways on device lists, transports, and extensibility. A memory-safe language eliminates whole classes of out-of-bounds and use-after-free bugs (exactly VENOM's bug class), but the borrow checker cannot catch a device state machine's logic error of computing a GPA as the wrong offset — vm-memory's `GuestAddress` type system plus the `read_obj`/`write_obj` bounds-checked interface exist precisely to turn that class of error into a compile-time failure or an explicit `Err`.

| Project | Origin/maintainer | Transport | Device inventory | Positioning and features | This chapter's angle |
| --- | --- | --- | --- | --- | --- |
| QEMU | community (since 2003) | full ISA/PCI/PCIe | hundreds of devices | full-featured, widest architecture support, TCG cross-architecture emulation | the cautionary benchmark of the compatibility bill |
| crosvm | Google (ChromeOS) | PCI-first | lean VirtIO, one sandboxed process per device (minijail) | ARCVM/Android virtualization; first to feed components back to rust-vmm | the "device-process isolation" route |
| Cloud Hypervisor | initiated by Intel, 2019 | virtio-pci | lean VirtIO | cloud VMs: CPU/memory/device hotplug, VFIO passthrough, full ACPI | the "features and Rust, both" route |
| Firecracker | AWS, 2018 | virtio-mmio (newer releases with limited PCI) | net/block/vsock/balloon + serial | serverless/multi-tenant untrusted code; <125 ms/<5 MiB; jailer | the extreme-subtraction route, main subject of Chapter 9 |
| Dragonball | Kata Containers (contributed by Alibaba) | library form, embedded | whatever Kata needs | embedded in the host-side shim/runtime-rs process (library form), eliminating a separate VMM process; kata-agent still runs inside the guest | connects to the Chapter 9 Kata ecosystem |

The engineering details of the big three plus libkrun (jailer, snapshots, GPU-passthrough boundaries) are all Chapter 9's responsibility and are not expanded here.

## 8.4 Hands-On Lab: A ~100-Line VMM That Runs a Real Virtual Machine

**Goal**: use rust-vmm's `kvm-ioctls` to create a VM, load a 512-byte hand-assembled boot sector into guest memory at `0x7C00`, let the guest write out a greeting byte by byte in 16-bit real mode (through I/O port `0x402`, the long-renowned conventional debug port of the KVM world), and finally exit on `HLT`. No BIOS, no virtio anywhere — you will see that the essence of a "virtual machine" needs no more code than this.

**Environment requirements**: Linux x86_64 (a QEMU/KVM VM with nested virtualization enabled, or bare metal / GCP N1+N2 and similar nesting-capable instances); `/dev/kvm` readable and writable by the current user (`ls -l /dev/kvm`; on Ubuntu: `sudo usermod -aG kvm $USER` then log in again). No root required. The code is written against `kvm-ioctls 0.25.x` / `kvm-bindings 0.14.x` and verified to compile under `cargo check --target x86_64-unknown-linux-gnu`.

**Step 1: hand-assemble the boot sector.** The 19 bytes below are a complete 16-bit program: starting at `0x7C00`, scan this sector until `0x00` ends it, write each character out via an `out` instruction to port `0x402`, then `HLT`. clang's 16-bit mode can regenerate and cross-check these bytes from the assembly source (`clang -target x86_64-unknown-none -c bs.s`, `objdump -d bs.o`):

```nasm
; bs.s — .code16, message first, code after, matching the BOOT_SECTOR layout on the Rust side
msg:
    .ascii "Hello from a handcrafted boot sector!\n"
    .byte 0
_start:
    movw  $0x7c00, %bx    ; BB 00 7C  load the base address (equivalent to the BIOS's DS/CS normalization)
    xorw  %si, %si        ; 31 F6     zero the offset
loop:
    movb  (%bx,%si), %al  ; 8A 00     read one byte
    testb %al, %al        ; 84 C0     end of the string?
    jz    done            ; 74 07
    movw  $0x402, %dx     ; BA 02 04  the KVM world's debug output port
    outb  %al, %dx        ; EE        → KVM_EXIT_IO, printed in user space
    incw  %si             ; 46
    jmp   loop            ; EB F3
done:
    hlt                   ; F4        → KVM_EXIT_HLT, back to the VMM main loop
```

**Step 2: the VMM itself** (`Cargo.toml` dependencies: `kvm-ioctls = "0.25"`, `kvm-bindings = "0.14"`, `libc = "0.2"`):

```rust
//! minivmm — a minimal KVM VMM: load a 512-byte handcrafted boot sector, print via I/O port 0x402, exit on HLT.
//! Runtime: Linux x86_64, current user has read/write access to /dev/kvm (Ubuntu: add the user to the kvm group).
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::{Kvm, VcpuExit};
use std::io::Write;

// The code inside the boot sector (hand-assembled; equivalent to clang -target x86_64-unknown-none -c -m16):
//   mov bx, 0x7c00 / xor si, si / loop: mov al,[bx+si] / test al,al / jz done
//   mov dx, 0x402 / out dx, al / inc si / jmp loop / done: hlt
const CODE: &[u8] = &[
    0xbb, 0x00, 0x7c, 0x31, 0xf6, 0x8a, 0x00, 0x84, 0xc0, 0x74, 0x07, 0xba, 0x02, 0x04, 0xee,
    0x46, 0xeb, 0xf3, 0xf4,
];
const MSG: &[u8] = b"Hello from a handcrafted boot sector!\n";

const MEM_SIZE: usize = 0xA_0000; // 640 KiB: the traditional PC low-memory layout
const SECT_GPA: u64 = 0x7C00;     // the boot sector's conventional guest-physical load address

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let kvm = Kvm::new()?;
    println!("KVM API version: {} (expected 12)", kvm.get_api_version());
    let vm = kvm.create_vm()?;

    // Guest memory is just an ordinary anonymous mapping on the host — the core of KVM's memory model
    let hva = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            MEM_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if hva == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error().into());
    }
    let region = kvm_userspace_memory_region {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: MEM_SIZE as u64,
        userspace_addr: hva as u64,
    };
    // SAFETY: single slot, no overlap; userspace_addr points to the memory just mmap'ed
    unsafe { vm.set_user_memory_region(region)? };

    // Assemble the 512-byte boot sector: message + 0x00 string terminator + code + zero padding + 0x55AA boot signature
    // The scan loop terminates on 0x00; MSG ends with \n, so append a 0 as the terminator; the code follows right after
    let mut sector = vec![0u8; 512];
    sector[..MSG.len()].copy_from_slice(MSG);
    sector[MSG.len()] = 0x00;
    let code_off = MSG.len() + 1;
    sector[code_off..code_off + CODE.len()].copy_from_slice(CODE);
    sector[510] = 0x55;
    sector[511] = 0xAA;
    // SAFETY: the destination lies within [hva, hva+MEM_SIZE)
    unsafe {
        std::ptr::copy_nonoverlapping(
            sector.as_ptr(),
            (hva as *mut u8).offset(SECT_GPA as isize),
            sector.len(),
        )
    };

    let mut vcpu = vm.create_vcpu(0)?;

    // Construct the 16-bit real-mode entry directly, skipping the BIOS: CS.base=0x7C00; in real mode the fetch address
    // = CS.base + RIP, so the entry must point at the code start (after the message + 0x00), not the message string at offset 0
    let mut sregs = vcpu.get_sregs()?;
    sregs.cr0 = 0x10; // real mode; the ET bit (bit 4) is fixed to 1 by VMX hardware validation
    sregs.cs.selector = 0;
    sregs.cs.base = SECT_GPA;
    vcpu.set_sregs(&sregs)?;
    let mut regs = vcpu.get_regs()?;
    regs.rip = code_off as u64; // the code's offset within the sector (39 in this example)
    regs.rflags = 2; // bit 1 is always set
    vcpu.set_regs(&regs)?;

    println!("vCPU ready, entering the KVM_RUN loop…");
    loop {
        match vcpu.run()? {
            VcpuExit::IoOut(0x402, data) => {
                // the conventional debug port: one byte written by the guest, one byte printed on the host side
                std::io::stdout().write_all(data)?;
                std::io::stdout().flush()?;
            }
            VcpuExit::IoOut(port, _) => println!("! unhandled port write: {port:#x}"),
            VcpuExit::IoIn(port, data) => {
                println!("! unhandled port read: {port:#x}");
                data.fill(0);
            }
            VcpuExit::Hlt => {
                println!("[exit] KVM_EXIT_HLT: guest halted; this VM's lifecycle ends here");
                break;
            }
            VcpuExit::Shutdown => {
                println!("[exit] KVM_EXIT_SHUTDOWN: guest triggered a triple fault or other fatal event");
                break;
            }
            VcpuExit::FailEntry(reason, cpu) => {
                println!("[exit] KVM_EXIT_FAIL_ENTRY: VM-Entry rejected by hardware, reason={reason:#x}, cpu={cpu}");
                break;
            }
            other => println!("[exit] other exit reason: {other:?}"),
        }
    }
    Ok(())
}
```

**Step 3: run and verify.**

```bash
set -euo pipefail
# 1) Confirm KVM is available (if this file is missing or permissions are insufficient, see the "Fallback plan" at the end of this section)
ls -l /dev/kvm
# 2) Build and run (minivmm/ is the project above)
cargo run --release
# Expected output:
#   KVM API version: 12 (expected 12)
#   vCPU ready, entering the KVM_RUN loop…
#   Hello from a handcrafted boot sector!
#   [exit] KVM_EXIT_HLT: guest halted; this VM's lifecycle ends here
```

Line up the code against the ioctl sequence of Section 8.2.1: `Kvm::new` (open + version probe), `create_vm`, `set_user_memory_region` (guest RAM = an anonymous mmap), `create_vcpu` (`kvm-ioctls` performs the mmap of the `kvm_run` page internally), `set_sregs/set_regs` (constructing the real-mode entry directly — note the `cs.base=0x7C00` line: after a real x86 reset CS.base=0xFFFF0000 and RIP=0xFFF0, and the BIOS reset code jumps around before it lands at 0x7C00; a VMM has the authority to arrive in one step), and then the run loop. If you see `KVM_EXIT_FAIL_ENTRY`, nine times out of ten the sregs state fails VM-Entry hardware validation (the ET bit of cr0, CS segment attributes casually modified, and the like).

**Fallback plan: no /dev/kvm?** On macOS (this chapter's code cannot run there; virtualization on Apple platforms goes through Virtualization.framework/EL2 — see Chapter 5) or on a cloud instance without nested virtualization, settle for observing **someone else's** exit distribution — on a Linux host already running a QEMU guest:

```bash
sudo kvm_stat -d 5           # one histogram round every 5 seconds (needs root and kernel KVM tracepoints; may print nothing if absent)
# Illustrative output (numbers vary with load):
#  kvm_exit                     218433   0.04
#  kvm_entry                    218415   0.04
#  kvm_page_fault                 9102   0.01
#  kvm_mmu_page_fault             9100   0.01
```

`perf stat -e 'kvm:*' -a sleep 5` yields equivalent counts. Have the guest run `yes > /dev/null`, compile a kernel, or run `stress-ng --switch`, watch how the `kvm_exit`/`kvm_entry` rates change, then guess the dominant cause against the 8.1.1 exit-source inventory — this is the first-hand method for profiling the performance of any virtualized workload.

## 8.5 Incident Retrospective: VENOM — The Floppy Disk Controller Nobody Turned Off

**CVE-2015-3456 (VENOM): an out-of-bounds write in the QEMU floppy disk controller (FDC) command FIFO — guest→host code execution.**

**Timeline**. On 2015-04-30, CrowdStrike researcher Jason Geffner submitted the vulnerability to the distros' private coordination list; in the early hours of 05-13, QEMU upstream merged the fix and Red Hat's Petr Matoušek published the analysis "VENOM – don't get bitten"; the same day at 12:22 UTC, CrowdStrike disclosed the full technical details on oss-security, and the press coined the codename VENOM as "Virtualized Environment Neglected Operations Manipulation." Git archaeology dates the defective FDC command-handling code to roughly a decade in the QEMU codebase — ten years during which no security tool ever passed through this never-actually-used code.

**Root cause**. Behind the FDC's PIO data port (base starting at `0x3F0`) sits a 512-byte command FIFO; `data_pos`/`data_len` in `struct FDCtrl` act as a "parameter-collection state machine." For every byte received, `fdctrl_write_data()` executes `fdctrl->fifo[fdctrl->data_pos++] = value`, and once the parameters are collected it calls the command handler; of the 32 commands, 30 reset `data_pos` when their handling ends — boundary safety depends entirely on this **implicit protocol**. Two handlers violate the protocol: `READ ID` defers the reset until a 20 ms timer expires, and within that window bytes can be written without limit; `DRIVE SPECIFICATION COMMAND` resets only when the most significant bit of the fifth parameter byte is 1 — when it is 0, neither branch is taken and `data_pos` is never reset to zero. An attacker (any code inside the guest holding `CAP_SYS_RAWIO` — i.e., any root) only needs to keep writing more than 512 bytes to `0x3F5` to overflow into adjacent heap fields of the `FDCtrl` struct; once adjacent pointers are adjusted, this escalates to an arbitrary write inside the host's QEMU process. The discoverer's public material stops at "potential arbitrary code execution," and Petr Matoušek judged actual exploitation to require heap-layout cooperation and to be far from easy — but that does not change the classification: **a single sequence of `out` instructions from guest user space/root touches the host heap.**

**Blast radius**. Default x86 machine types (`pc-i440fx` and friends) create the FDC unconditionally — even when the virtual machine was never configured with a floppy drive. Every solution that embeds the QEMU device model is hit: KVM/QEMU distributions (RHEL/CentOS/Ubuntu, including the VPS product lines of every major public cloud), Xen's QEMU device model, and VirtualBox, whose device code shares QEMU's lineage. If one guest on a host is taken, the data of every tenant on that host falls — the blast radius equals the entire physical machine.

**The fix**. Kevin Wolf's "fdc: Clean up and fix command processing" series did not stop at slapping a bounds-check patch on it; it rewrote the command-handling state machine so that "parameter collection complete" becomes explicit control flow rather than a verbal agreement between handlers. Machine types in QEMU 2.4+ no longer instantiate the FDC by default, and distributions promptly shut off this interception route. The real long-term answer comes from this chapter's other thread: minimalist VMMs simply do not have the device — Firecracker's device list (serial + virtio-net/block/vsock/balloon) leaves no legacy controller for a VENOM-class bug to nest in.

**Lessons**. First, **a device emulator is a protocol parser whose attacker is the guest**: it runs inside a privileged host process yet lacks the mature isolation and auditing of a network service; treating it with the standard attack-surface modeling playbook (default off, enable on demand, fuzz every parser facing untrusted input) is mandatory. Second, **code never used is code never tested**: a path untriggered for a decade is in nobody's fuzz coverage, and "shipped by default, explicitly used by no one" configurations are vulnerability breeding grounds (in Chapter 2's four-quadrant attack-surface taxonomy this is exactly the "unused yet exposed" quadrant). Third, deletion beats patching: every deletion from the device list simultaneously shrinks the TCB, shortens the boot chain, and eliminates a CVE class — the footnote to every argument in Section 8.3. Chapter 20 will put VENOM back into the full attack-chain context of VMM/gVisor/container-kernel vulnerabilities and revisit its follow-on exploitation techniques.

## Architecture Trade-offs and Selection Guidance

The three ledgers of this chapter (exit overhead, boot chain, attack surface) all cash out into the same selection question: **what code are you willing to let exist in your VMM?**

| Scenario | Recommendation | Rationale (mapped to this chapter) |
| --- | --- | --- |
| Multi-tenant untrusted code / AI-agent execution (main subject of Chapter 17) | Firecracker-style MicroVM, minimal virtio-mmio device set | boot ledger (8.2.3) + attack-surface ledger (8.5) optimal at once; jailer defense-in-depth in Chapter 9 |
| "Proper cloud VM" needing GPU/NIC passthrough and hotplug | Cloud Hypervisor (or the mature QEMU stack) | needs the full PCI/ACPI/VFIO compatibility kit (8.1.1 SMMU, 8.3.2 table); nothing left to delete |
| Desktop-class local sandbox (macOS/Windows dev machine) | Virtualization.framework/AppContainer, WSL2 (Chapter 5) | the platform ships EL2/Hyper-V out of the box; no need to build your own VMM |
| Must run Windows / arbitrary OS images | QEMU | only full device emulation deserves the word "arbitrary" |
| Custom VMM kernel / bespoke devices | rust-vmm components (the Lab skeleton of 8.4) | the control plane is a seven-step ioctl sequence; the real engineering effort is device state-machine correctness |

**When not to use a hardware-virtualization sandbox**: the trust boundary is inside a single process (use the SFI/Isolate/Wasm tools of Chapters 11–13); or the workload needs the complete GPU graphics stack and you are unwilling to carry the complexity of passthrough (re-evaluate with the libkrun/vfio routes of Chapters 5/9). **When not to use full-featured QEMU**: as long as the guest image is a Linux kernel you control, the two bills of full device emulation are pure cost for nothing — which is the entire reason MicroVMs exist.

## Chapter Summary

- x86's ring-compression contradiction was ended by VT-x/AMD-V's root/non-root modes: the VMCS/VMCB is a hardware-level state package, guest instructions execute at zero overhead by default, and the cost concentrates in VM-Exits — the keynote of performance engineering is eliminating exits, not accelerating them.
- The key leap of memory virtualization: shadow page tables → EPT/NPT two-dimensional page tables — the `mmu_lock` serialization point disappears, traded for a 24-memory-access worst case and the fine-grained management of a TLB tagging system (VPID/ASID/VMID, INVEPT, VMFUNC).
- KVM compresses a VM into one fd, a vCPU into one kernel thread, and the entire control plane into a seven-step `ioctl(2)` sequence; devices stay in user space, and the fast paths go to ioeventfd/irqfd.
- VirtIO replaces register-level hardware lies with the virtqueue protocol of "descriptor table + available ring + used ring"; the transport (mmio/pci) and the data-plane location (VMM process / vhost kernel / vhost-user process) are three independent engineering decisions.
- QEMU's million-line compatibility machinery is double liability in sandbox scenarios (boot time, guest-reachable parsers); rust-vmm breaks it into reusable building blocks and the big three each draw the cup they need — VENOM proves that every unused line of device code is a CVE waiting to cash in.
- The hundred lines of code in Section 8.4 verified this chapter's thesis: a "virtual machine" needs only memory slots, one vCPU, and a state machine that handles the exits.
- **Next chapter preview**: Chapter 9 turns this chapter's principles into products — how Firecracker delivers <125 ms and <5 MiB with "trimmed-firmware direct kernel boot + a self-locking jailer," how Cloud Hypervisor and Kata position themselves between subtraction and ecosystem, and how snapshot/restore lets the descendants of the VM you assembled by hand in this chapter "resurrect" in milliseconds.

## Further Reading

- Intel SDM Vol.3C Ch. 27–33 and Appendix B: VMX entry/exit rules, the complete VMCS field table, and the CR fixed-bit constraints — the mandatory specification text before writing a VMM.
- AMD64 APM Vol.2 Ch. 15 "SVM": the authoritative definitions of the VMCB, MSRPM/IOPM, and ASID; reading it alongside the Intel model deepens your grasp of the "abstraction layer."
- Popek & Goldberg, *Formal Requirements for Virtualizable Third Generation Architectures*, CACM 1974: the theoretical starting point for virtualization feasibility and the source of the "x86 is not virtualizable" conclusion.
- Sugerman, Venkitachalam, Lim, *Virtualizing I/O Devices on VMware Workstation's Hosted Virtual Machine Monitor*, USENIX ATC 2001: industry's toughest pre-hardware-answer (the primary-source paper on VMware's hosted VMM — binary dynamic translation on the CPU side, two-stage mapping on the I/O side), the best control group for understanding what the hardware "gave."
- Robin & Irvine, *Analysis of the Intel Pentium's Segmentation and Paging Mechanisms and of the Implementation of Virtual Machines on the Pentium*, USENIX 2000: the systematic analysis of the shadow-page-table era.
- Linux kernel documentation `Documentation/virt/kvm/api.rst`: the single authoritative definition of the KVM ioctls; every call in Section 8.2.1 has a field-by-field specification here.
- Jason Geffner's full VENOM disclosure on the oss-security mailing list (2015-05-13) and Petr Matoušek's "VENOM – don't get bitten": the best primary-source teaching material on the device-emulation attack surface, a model of code-level root-cause analysis.
- The rust-vmm documentation site and the `kvm-ioctls`/`vm-memory`/`virtio-queue` repositories: the source behind the Lab's dependencies in Section 8.4; the `kvm-ioctls` documentation example is isomorphic to this chapter's Lab and worth comparing line by line.
- Virtualization Compendium (Victor Bona, virtualization-compendium): a KVM API / x86 boot-state quick reference for VMM authors; a practical aid for the common FAIL_ENTRY troubleshooting in Section 8.4.

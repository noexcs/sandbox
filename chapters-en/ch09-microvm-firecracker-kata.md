# Chapter 9: MicroVM Architecture and Core Implementation — Firecracker, Cloud Hypervisor, and Kata Containers

> **Learning objectives for this chapter**
> - Grasp Firecracker's design logic of trading removed devices for security and speed, and be able to explain the construction order of the jailer's process sandbox and the reach of its seccomp allowlist.
> - Understand where Cloud Hypervisor, libkrun, and Kata Containers land differently in the "device richness — isolation strength — boot speed" triangle.
> - Be able to design a "snapshot template + sub-second clone" restore path for an Agent sandbox platform, and to recognize the three snapshot-clone traps: entropy duplication, clock jumps, and TCP sequence-number replay.
> - Complete, hands-on, one microVM cold start, two-sided vsock communication, and full timing of the "pause → create → load → resume" flow.

## 9.0 Opening: The Arithmetic of Cold Start

Around 2018, AWS Lambda faced a textbook scaling dilemma: function invocations were growing on the order of trillions of requests/events per month, and a single customer function had to spin up a large number of execution environments within seconds when burst traffic arrived, only to drop back to zero once the traffic passed. Lambda's original isolation scheme was "Linux containers to isolate functions, EC2 virtual machines to isolate customers" — but containers share the host kernel, so a single kernel bug could let different customers' functions see each other; while traditional virtual machines have boot latencies measured in seconds and memory overhead measured in hundreds of MB, which cannot be amortized at all on a workload where "the average execution may last only a few tens of milliseconds."

Sharper still is the blade of queueing theory. In the NSDI 2020 paper, Lambda's engineers worked out the arithmetic (Little's Law): to keep user requests from waiting on a VM to boot, a host must keep a warm pool of pre-booted microVMs resident at all times, with pool size ≈ creation rate × creation latency. If boot takes 125 ms, a creation rate of 8 VMs/sec needs only 1 pre-warmed instance on hand; if boot degrades to 2 s, the same traffic makes you idle-feed 16. Boot speed directly determines the economics of the whole machine.

So the Firecracker team set itself three hard design targets (Agache et al., NSDI 2020): **cold start to application-code execution in under 125 ms; the VMM's own per-instance memory overhead under 5 MiB; up to 150 microVMs created per second on a single host** — all while preserving KVM-VM-level hardware isolation, with thousands of them on one machine. These three numbers are not benchmark garnish but the coordinate system for the entire chapter: every design decision that follows — which devices to cut, whether to include a BIOS, what to store in a snapshot — can be tested against "does this serve those three goals."

This chapter unfolds across four layers: Firecracker's minimalist implementation (9.1), Cloud Hypervisor and libkrun growing toward "more devices" (9.2), Kata Containers stitching the microVM back into the Kubernetes ecosystem (9.3), and the snapshot-and-restore engineering that pushes cold start from milliseconds toward an "instant" (9.4). KVM's VM-Entry/VM-Exit, EPT address translation, and the VirtIO queue mechanism are chapter 8's responsibility; this chapter cites them directly without expanding on them.

## 9.1 A Deep Dive into Firecracker

### 9.1.1 The Device Inventory: An Inventory of What Is Missing

Firecracker is written in Rust, about 50,000 lines of code (including tests and auto-generated bindings), against QEMU's 1.4 million-plus lines compared in chapter 8 — the paper claims a 96% reduction in code volume. It was born from Chrome OS's crosvm, and the main line of work was "delete code": USB, GPU, and the 9p file-system protocol were all removed. The process model is simple process-per-VM: one Firecracker process per microVM; killing the process destroys the VM; there is no live migration and no orchestration logic — orchestration lives in the container stack already above.

Its device model is best examined item by item under the principle "presence is attack surface":

| Device | Implementation | Notes |
| --- | --- | --- |
| Serial port (16550 UART) | emulated, ~250 lines | guest console, `console=ttyS0` |
| i8042 keyboard controller | partly emulated, under 50 lines | one purpose only: respond to the guest's reset write |
| `virtio-net` | paravirtualized, `virtio-mmio` transport | backend is a host TAP device, with a built-in token-bucket rate limiter |
| `virtio-block` | paravirtualized | backend maps straight onto a host-kernel file/block device, with built-in IOPS and bandwidth rate limiting |
| `virtio-vsock` | paravirtualized | bidirectional mapping between the host's AF_UNIX and the guest's AF_VSOCK, the star of the 9.5 lab |
| `virtio-balloon` | paravirtualized | host reclaims the guest's free memory, enabling high-density overcommit |
| `virtio-rng` | paravirtualized, optional since v1.4.0 (2023-07) | entropy device that feeds entropy into the guest kernel, see the `/entropy` API |
| MMDS | emulated metadata service | answers link-local requests to 169.254.169.254 so the guest never reaches the real IMDS (credential brokering: chapter 15) |

Just as important is what is **not** there: no BIOS/UEFI, no booting of arbitrary kernels (only direct loading of a Linux kernel image is supported); no PCI for a long time — it was not until v1.13.0, released 2025-08, that the `--enable-pci` startup switch was introduced, switching virtio devices from the default MMIO transport to the virtio-pci transport to trade for higher I/O throughput; this is an "optionally enabled transport layer," still with no BIOS/UEFI, no general PCI topology, and no physical-device passthrough; no USB, sound card, or graphics card; no 9p/virtio-fs file-system passthrough (storage exposes block devices only — the paper's reason is blunt: file-system implementations are large and complex, and offering only block I/O keeps the host kernel's exposed surface out behind the file-system layer).

This has one direct consequence: **Firecracker does not natively support GPU passthrough.** The reason is worth expanding, because it is a textbook case of the "minimalism-for-security" logic. A GPU can only be attached through a PCI topology: the VMM must implement PCI configuration-space reads/writes, BAR-mapped MMIO windows, and MSI/MSI-X interrupt routing, and passthrough further requires exposing the device's DMA to vIOMMU constraints — every piece of this suite (configuration-space parsing, BAR relocation, DMA remapping) has historically been a hot zone for VM escapes, and it clashes with the scale assumption of "thousands of short-lived small VMs" (the paper's own words: the hardware at the time was not yet up to the passthrough needs of thousands of ephemeral VMs). The alternatives when you need a GPU are: switch VMM — use Cloud Hypervisor's VFIO passthrough (9.2); or switch isolation paradigm — in the shared-kernel camp, use gVisor's `nvproxy` device proxy (chapter 7). CVE-2026-5747 in section 9.6 will prove the point: even introducing just the small slice of virtio's PCI transport brings the incident in on schedule.

### 9.1.2 Firmware-Free Direct Boot and the Performance-Critical Path

Booting a traditional x86 VM runs the three-stage road of firmware (BIOS/UEFI) → bootloader → kernel. Firecracker skips all of it: the VMM loads an uncompressed vmlinux ELF (or PVH/bzImage) directly into guest memory, lays out the zero page and command line per the Linux boot protocol, and starts execution at the kernel entry point. No firmware means no device enumeration; virtio-mmio devices are "hard-wired" into the device layout at fixed addresses, and the kernel discovers them via the command line and platform description.

The boot-engineering details the paper discloses map almost item-for-item onto milliseconds you can save: disabling verbose serial logging in the kernel saves about 70 ms; an uncompressed kernel saves about 40 ms of decompression; a kernel trimmed to "keep only the virtio and serial drivers, all built-in, no modules compiled" is just 4.0 MB (a contemporary Ubuntu kernel is 6.7 MB plus 44 MB of modules), and it also avoids the kernel timing out probing legacy devices that are never emulated at all; statically configuring one network interface adds about 20 ms. By contrast, QEMU needs a BIOS to come up at all, and even swapping in the 20 ms-class slim firmware qboot is still paying for something that does not exist.

In the runtime structure, each Firecracker process has three kinds of threads: the **API thread** (handles REST requests on a Unix socket), a **single VMM thread** (an epoll event loop that serially emulates all devices — the single-threaded device model is both a complexity constraint and the precondition for snapshots being serializable), and **one thread per vCPU**, blocked in `KVM_RUN` (chapter 8). On the memory path, the guest address space is a one-shot mmap of anonymous memory registered via `KVM_SET_USER_MEMORY_REGION`, with pages faulting in on demand; in the paper era the team was still evaluating moving memory allocation and kernel loading into the configuration stage, leaving only the last step on the boot path. This is also why "taking a full snapshot" is actually expensive: the docs state plainly that a full snapshot faults in all guest memory and writes it to disk — taking a snapshot is write-path heavy, restore is read-path light (the snapshot mechanism itself is covered in 9.4).

A word on the other face of performance: minimalism is not free. The paper's own measurements (EC2 m5d.metal, 2020) found that the then-current `virtio-block` processed I/O serially and did not implement flush-to-disk, giving about 13,000 IOPS on 4 kB random reads — an order-of-magnitude gap from a bare disk's 340,000 IOPS; networking was about 15 Gb/s on a single stream. Six years on, throughput has improved substantially, but the "good enough is enough" trade-off has not changed.

### 9.1.3 jailer: Locking the Gatekeeper

The VMM is still a process on the host — if the guest kernel (treated as the attacker) finds a bug to punch into VMM code, where does defense in depth catch it? The answer is the `jailer` helper process. The NSDI paper gives a quantified promise: **the default seccomp-bpf configuration allows only 24 system calls, each with argument filtering; the ioctl allowlist has 30 entries, 22 of which are needed by the KVM ioctl interface** (data from the v0.20 era, changing slightly across versions but not by magnitude — by contrast, the paper cites QEMU as needing as many as 270 distinct system calls).

The jailer's sequence of operations is itself a tutorial on Linux process hardening, with every step mapping to a kernel primitive:

1. Validate all paths and the VM ID; close inherited file descriptors and clear environment variables;
2. Use `setrlimit(2)` to set resource limits (when not specified explicitly, `no-file` is clamped to 2048 by default);
3. Create the cgroup subdirectory and write this process's PID into it — the jailer supports both cgroup v1 and v2 (`--cgroup-version`) and can use `--parent-cgroup` to place the VM under a custom hierarchy;
4. Use `unshare(2)` to enter a new mount namespace, mark all mount points private, then bind-mount the jail root, switch the root with `pivot_root(2)`, unmount the old root with `umount2(2, MNT_DETACH)`, and finally reinforce once more with `chroot(2)`;
5. Use `mknod(2)` to recreate the `/dev/kvm` and `/dev/net/tun` character devices inside the jail and `chown(2)` them to the target uid/gid — these are the **entire** set of device entry points through which a process inside the jail can touch the host kernel;
6. Optionally `setns(2)` into a specified network namespace (`--netns`); optionally `--daemonize`, which calls `setsid(2)` to detach from the terminal; optionally `--new-pid-ns`, which uses `clone(2, CLONE_NEWPID)` to make Firecracker the init(1) of a new PID namespace;
7. Use `setuid(2)`/`setgid(2)` to drop privileges, then `execve(2)` into Firecracker.

The seccomp filter is instead loaded by the Firecracker process itself at startup, by thread role. Note the threat model's honest disclaimer: the jailer's inputs (paths such as `--exec-file` and `--netns`) are all treated as trusted, and **the operator running the jailer is inside the Trusted Computing Base (TCB)** — the jailer defends against escape in the guest direction, not against a malicious scheduler on the host.

```d2
# Firecracker microVM: guest + VMM + jailer process model
direction: down

WK: Untrusted workload
GK: Guest kernel

fc: Firecracker process {
  direction: down
  VC: vCPU thread\nblocked in KVM_RUN
  VMMT: VMM thread\nvirtio-mmio
  API: API thread
}

jail: jailer constraints\nchroot/cgroup\nsetuid/rlimit/seccomp

HK: Host kernel\n/dev/kvm

WK -> GK: syscalls touch kernel only
GK -> fc.VC: VM-Exit\nhardware boundary
fc.VC -> fc.VMMT: { style.stroke-width: 0; style.stroke: transparent }
fc.API -> fc.VMMT: { style.stroke-width: 0; style.stroke: transparent }
fc.VMMT -> HK: virtio backend
fc.VC -> HK: ioctl KVM
fc.VMMT -> jail: process-level constraints { style.stroke-dash: 3 }
```

### 9.1.4 The Snapshot API: Even Restore, Made Minimal

Firecracker's snapshot feature (taking shape from v0.25 onward) has only four APIs: the Paused/Resumed toggle on `PATCH /vm`, plus `PUT /snapshot/create` and `PUT /snapshot/load`. It is restrained to the point of near-cruelty: a snapshot is just two files (the device-and-vCPU state file + the guest memory image file), and the block-device backend file is managed by the user; the state file embeds a 64-bit CRC for minimal checking against accidental corruption, but the official docs state plainly that **in the threat model the snapshot files are trusted inputs, and their integrity and confidentiality (the snapshot contains all of memory in plaintext — keys and tokens are in there too) must be the integrator's responsibility** — encryption, signing, and access control all happen at the platform layer. The mechanism details and security traps are 9.4's main responsibility.

## 9.2 Cloud Hypervisor and libkrun: The Middle of the Device Spectrum

### 9.2.1 Cloud Hypervisor: For the Strong-Isolation Sandbox That Needs More Devices

Cloud Hypervisor (CH) shares its rust-vmm-community roots with Firecracker and starts from a similar place — Rust, virtio, minimal emulation — but chose the opposite direction of evolution: **grow toward device richness**. Its official goals list states CPU, memory, and PCI hotplug, plus migration between VMs, outright. The key differences relative to Firecracker:

- **Hotplug**: online vCPU scale-up/scale-down; memory hotplug defaults to the `virtio-mem` protocol (the ACPI hotplug method is deprecated); PCI device hotplug.
- **VFIO device passthrough**: a physical device (GPU included) bound to `vfio-pci` is passed to the VM as a whole card, with vIOMMU constraining DMA; the newer code path has moved to the iommufd interface, and the traditional VFIO container/group interface is deprecated as of v55.
- **The full vhost-user suite**: block, network, and file system can all be delegated to external user-space backend processes, moving the performance hot spots and failure domain out of the VMM.
- **CPU topology and NUMA**: the command line can describe socket/core/thread topology, vCPU core pinning, core scheduling, and NUMA-node binding — database-style tenants need the guest to see the real topology.
- **A more complete boot model**: supports direct kernel boot (PVH/bzImage) as well as the Rust-written lightweight firmware hypervisor-fw and the edk2 UEFI firmware, so it can run Windows guests.
- **Operational capability**: snapshot/restore and live migration are built-in features, with compatibility guaranteed across two major versions (n-2) as of v54. The minimum host-kernel requirement is 6.8; besides KVM it also supports Microsoft Hypervisor (MSHV).

Position it in one line: the world Firecracker deleted is exactly the world CH sells you. If a sandbox platform needs GPU passthrough, device hotplug, or a "just like a real cloud VM" guest experience, CH is the default choice in the Rust camp — which also makes it the workhorse backend for Kata Containers and confidential-computing containers (chapter 10).

### 9.2.2 libkrun: Making the VMM a Library

libkrun takes another road: **the VMM is not a daemon but an embedded library** — the application declares vCPUs, memory, and devices and starts a VM directly inside its own process via a C/Rust API. Platform backends: Linux uses KVM, macOS uses Apple's Hypervisor.framework (Apple's other higher-level framework, Virtualization.framework, is used by products such as Colima/Tart for the `vz` driver), Windows Hypervisor Platform is in development; there are also variant libraries that boot encrypted VMs directly with AMD SEV and Intel TDX (linking to chapter 10).

Its device model is as restrained as Firecracker's (virtio-block/net/vsock/console/balloon/rng, with optional virtio-gpu); networking can go through `virtio-net` plus a user-space proxy (passt/gvproxy), or use TSI (Transparent Socket Impersonation) to translate the guest's socket calls directly into operations on the host network stack, skipping the virtual NIC entirely. In the ecosystem, `crun` runs OCI containers straight into a microVM via the `krun` runtime; `krunkit` runs GPU-accelerated VMs on macOS; projects such as `virtx` use it to spin up one-off VMs on a laptop for AI Agents. libkrun's README carries a warning every platform team should copy into its design docs: **the VM boundary constrains only CPU and memory, not any host resource exposed through a device — what shared directories are mounted, and with what privileges the TAP/network is used, must be tightened by the embedder itself**. This is yet another appearance of the "device equals permission" principle (POLA) from the local Agent sandbox chapter (chapter 5).

## 9.3 Kata Containers: Stitching the MicroVM Back into Kubernetes

Both Firecracker and CH deliberately omit orchestration and container semantics. Who will pretend to kubelet that "I am an ordinary container runtime"? Kata Containers is that adapter.

### 9.3.1 Architecture and Creation Sequence

Kata's runtime is a containerd shim v2 ("shimv2")-compatible binary, `containerd-shim-kata-v2`: one shim instance per Pod, over a bidirectional gRPC channel. The shim embeds the virtcontainers library, translating Pod/container semantics into VMM operations; inside the guest runs a Rust-written `kata-agent` daemon (communicating over the ttrpc protocol) that acts as the guest-side "runc".

```d2
# Kata starts a Pod: call chain (sequence → layered directed graph, numbers are message order)
direction: down

kl: kubelet
cd: containerd
sh: shimv2\nvirtcontainers
hv: Hypervisor\nQEMU/CLH/FC

guest: Guest VM {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  ag: kata-agent\nGuest init
}

kl -> cd: 1 RunPodSandbox
cd -> sh: 2 Create
sh -> hv: 3 CNI, start VMM
hv -> guest.ag: 4 start agent
sh -> guest.ag: 5 Create/Start\nvsock
guest.ag -> sh: 6 ready
sh -> cd: 7 ready
cd -> kl: 8 Pod Running
```

Three sentences on the key mechanisms. **rootfs**: a Pod-level guest image (containing the agent) serves as the VM's root file system (modern default: erofs, accessed directly via pmem + DAX); each container's rootfs directory in its OCI bundle is prepared on the host side and shared into the guest via `virtio-fs`, and the agent carves another layer of Namespace/Cgroup container environment on top of the guest kernel — so Kata is a two-layer structure of "VM isolation + container isolation," and a containerized workload inside the guest cannot even see the VM's root directory. **Network**: CNI runs on the **host** as usual — the Pod netns, veth, and IPAM as kubelet sees them are unchanged; Kata merely feeds the interface that CNI already configured into the VM as a virtio-net device, so the `eth0` inside the guest directly carries the CNI-assigned IP, and Service/NetworkPolicy semantics need no change. **Storage**: after a CSI block volume is attached on the host, the whole disk is passed in as virtio-blk/scsi, and the agent formats and mounts it inside the guest; file volumes such as hostPath/ConfigMap go through virtio-fs sharing — the Kata case in section 9.6 comes straight out of this file-sharing path.

"One kernel per Pod" also means the number of containers sharing a VM within a Pod, and the number of cross-Pod containers sharing the host kernel, both drop to zero, shrinking the blast radius of a kernel bug from the whole node to a single Pod. The cost is the fixed per-Pod-VM overhead and the hotplug pressure, which is exactly why K8s integration places on the backend VMM requirements opposite to Lambda's.

### 9.3.2 Multiple Hypervisor Backends

Kata exposes multiple backends via RuntimeClass (the K8s scheduling entry point, detailed in chapter 16), selected by configuration file (for example `configuration-qemu.toml`, `configuration-fc.toml`):

| Dimension | QEMU | Cloud Hypervisor | Firecracker | Dragonball (embedded) |
| --- | --- | --- | --- | --- |
| virtio-fs shared rootfs | ✅ (DAX) | ✅ | ❌ (no virtio-fs/9p; rootfs needs a block-device/devmapper backend) | ✅ |
| CPU/memory/device hotplug | ✅ | ✅ | ❌ | partial |
| VFIO passthrough (GPU) | ✅ | ✅ | ❌ | ❌ |
| process self-lockdown (jailer-like) | external hardening | seccomp/built-in sandbox | official jailer | with runtime-rs |
| snapshot/template | yes | yes (n-2 compatible) | yes | yes |
| positioning | full-featured, best compatibility | mainstay for cloud workloads | fastest boot, smallest surface | no external VMM process, Rust-native |

The most informative cell in the table: Firecracker has neither virtio-fs nor 9p (9.1.1), so on it Kata can carry rootfs only on a block device (the official Firecracker how-to requires a block backend such as devmapper as the backing store), and file-level volume sharing has nowhere to go — the device-inventory trade-off is not waived because "we're just using K8s." From Kata 3.x there is also the Rust runtime `runtime-rs` combined with the embedded VMM library Dragonball, putting "run a VMM library directly inside the shim process" into the official implementation — arriving at the same place as libkrun by a different road.

## 9.4 Snapshots and Near-Instant Restore: The Sub-Second Engine for Agent Sandboxes

### 9.4.1 Why Agent Sandboxes Treat Snapshots as First-Class

Against chapter 1's isolation spectrum, the snapshot does something that changes the coordinate system: it deletes "cold-start cost" from the function signature. The standard play for Agent code-interpreter products (platforms in the E2B mold; the anatomy of hosted platforms is in chapter 17) is: boot a golden image to the moment "language runtime and dependencies fully warmed," take a snapshot and store it as a template; after that, each user task no longer goes through cold start but **restores** from the snapshot — restoring needs no kernel load, no dependency decompression, and no warm pool holding memory, and a single template snapshot can hatch tens of thousands of clones. Idle sessions are reverse-snapshotted to disk, achieving scale-to-zero (Scale-to-Zero). In the Firecracker-paper era snapshots were still an experimental feature; today they are already the commercial foundation of the whole category.

### 9.4.2 What a Snapshot Actually Contains

Before `PUT /snapshot/create` you must first `PATCH /vm {"state":"Paused"}`: all vCPU threads stop, device emulation halts, in-flight block I/O is drained, and the block-device backend file is `fsync`ed. The snapshot is then written out along three streams:

1. **vCPU state**: for each vCPU, read out the register set through the KVM interface — general/segment registers, FPU/SIMD state, the LAPIC, the MSR list (x86_64), the register order (the CPUID/MSR inventory is frozen into the snapshot, which is the root cause of restore requiring a homogeneous CPU), and so on. Paper- and doc-level detail: a few MSRs such as the TSX control bits need a CPU template to survive across restore; if a snapshot is taken before the guest kernel finishes booting, the device notifications injected on restore can crash a kernel that has not yet installed its interrupt handlers, so the official advice is "take the snapshot only after boot completes."
2. **Device state**: the desc/avail/used ring positions of every virtio queue, the feature-negotiation result, and the emulated state of the serial port and timers. On restore, device state and driver state must be self-consistent, which explains vsock's blunt handling: at `SnapshotCreate` a `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` is sent to the guest driver — **every established vsock connection is torn down, while listening sockets are preserved** (the standard reset event defined by the VirtIO specification).
3. **Memory pages**: a full snapshot writes out the entire memory image and fsyncs it (optionally skipped with `sync_snapshot_files:false`, trading the host page cache for speed); an incremental (diff) snapshot writes only "the pages dirtied since the last snapshot," producing a sparse file, which is then folded back onto the base layer by layer with `snapshot-editor edit-memory rebase`. Dirty-page sourcing is a choice of two: `track_dirty_pages:true` enables the KVM dirty-page log (precise, but it bookkeeps every page write, and it is mutually exclusive with transparent huge pages); without it, the method degrades to using `mincore(2)` to judge "whether a page is resident in memory" — which can only be coarser than the true dirty set, and requires swap to be off. Incremental snapshots are still in developer-preview state to this day.

### 9.4.3 Restore: MAP_PRIVATE, CoW, and userfaultfd

The magic on the restore side is that **the memory is not loaded in full at all**. After `PUT /snapshot/load` (which may only be called before the new process boots) obtains the memory file, the File backend's approach is to establish an `mmap(2, MAP_PRIVATE)` mapping of the file: a guest page is faulted in from the file via the page cache only when the guest reads it, and writing any page falls onto an anonymous page via Copy-on-Write (CoW). Restore time is therefore almost independent of "how big the snapshot file is," depending only on the fault-in latency of the first few pages — this is the physical source of the "sub-second boot" in 9.4.1, at the cost that the memory file cannot be touched for the entire lifetime of the clone (it keeps serving as a read-only backing store, and rewriting the file is tampering with the guest's memory).

The File backend hands faulting to the kernel, and pages can come only from a local file. To customize where pages come from and in what order (remote object storage, P2P, prefetch policies), use `backend_type: "Uffd"`: at `/snapshot/load`, a Unix socket passes the user-space page-fault-handling (userfaultfd, `userfaultfd(2)`) file descriptor to the platform's own page-service process, and each page fault the guest triggers becomes a message (carrying the faulting address and an fd pass), after which the page service reads back the corresponding page and injects it with the `UFFDIO_COPY` ioctl. This is the same technology as Post-copy Migration; the on-demand image pulling of chapter 14 does the same thing at the file-system layer. The SharedMemfd backend added in v1.x, meanwhile, collapses guest memory into a single memfd handed over wholesale to a user-space process, easing multi-instance sharing and CoW orchestration.

```d2
# Firecracker snapshot lifecycle (stateDiagram → nodes + back edges)
direction: down

b: Booting
r: Running
p: Paused
s: Snapshot\nmemory + device state
l: Loading\nnew-process load
p2: Restored Paused
r2: Running\non-demand paging

b -> r: ready
r -> p: drain+fsync
p -> r: Resumed in place
p -> s: create snapshot
s -> l: new process loads
l -> p2: load·stay Paused
p2 -> r2: Resumed·page-in on demand
r -> s: idle reverse snapshot\nScale-to-Zero
```

### 9.4.4 One Snapshot, N Clones: Fork Semantics and Three Traps

Restoring once from a snapshot and restoring ten thousand times from the same snapshot are two operations of entirely different character. The former is like a process exec'ing a child that never touches the origin again; the latter is a **timeline fork**: every clone keeps growing from the same microsecond, and they share the memory plaintext of the snapshot instant, the kernel PRNG state, the sequence numbers of established connections, and the wall-clock reading. The Firecracker official docs are very stern in wording: when it cannot be guaranteed that "what is supposed to be unique stays unique," **restoring and running the same snapshot more than once is considered unsafe** — unique identifiers, random numbers and random-number seeds, the guest OS entropy pool, and one-time tokens are all included. Platform engineering must catch each one:

**Trap one: entropy and key duplication.** The guest kernel's `/dev/urandom` and `getrandom(2)`, when read from user space, both derive from the CRNG state — and the snapshot freezes it exactly as it was. The TLS private keys, session cookies, and UUIDs that ten thousand clones each "randomly" generate after restore will come from the same source. The countermeasure chain is standardized: the VM Generation ID (VMGenID) virtual device exposes a 16-byte random identifier, which the VMM replaces and notifies on every restore from a snapshot; from Linux 5.18 (on ACPI platforms; extended to DeviceTree platforms from 6.10) the kernel, on receiving the notification, **reseeds the kernel PRNG with the new value** — Firecracker enables this device by default on both x86 and aarch64, completing the value change and interrupt injection before it restores the vCPUs. But note the red line the official docs draw: **this saves the kernel entropy pool, not user space** — random numbers an application process has cached on its heap and tokens it has already issued are cloned just the same. The mechanism for user-space self-check is the VMClock specification: the `vm_generation_counter` in the `vmclock_abi` struct atomically presents a new value after restore, and a user-space PRNG library can mmap it and poll it, or directly `poll(2)` for the notification. The common practice on E2B-style platforms goes a step further: the template snapshot must be taken "before any key is generated," and runtime keys are injected per instance from the control plane over vsock/MMDS — the MMDS data store is not persisted with the snapshot in the first place.

**Trap two: the clock.** The restored guest's wall clock sits frozen at the snapshot moment, and the official docs explicitly push the time-correction responsibility onto the guest side; on x86_64 mounted on the `kvm-clock` clocksource, you may optionally pass `clock_realtime: true` at load time (requiring a host kernel ≥ 5.16 and the snapshot source also using a TSC-family clock), having KVM write the real-time clock offset into the guest-visible pvclock wall clock — the guest's clock reads will jump forward suddenly. The 9.5 lab shows this directly: the guest timestamp carried back in the echo response stays at the snapshot moment, which is a live demonstration of exactly this effect. The monotonic clock is the same: the gap between load and the first resume is entirely invisible to the guest.

**Trap three: network and TCP sequence-number replay.** Ten thousand clones wake up with the same IP, the same MAC, and the same ARP cache; worse, if there is an ESTABLISHED connection in the snapshot, all clones will keep sending packets along the same sequence number — the peer kernel cannot tell them apart, a legitimate-sequence-number ACK sent by an old clone (or a retransmit segment from a destroyed clone still lingering in the network) can acknowledge a new clone's packets, and an out-of-order segment can directly make the peer or yourself trigger an RST, so the connection dies with both ends poisoning each other. The official reference solution (the network-for-clones doc) admits this is a platform-layer piece of the puzzle: put each clone in its own network namespace so identically named TAP devices can coexist legitimately, then use `iptables`/`nft` NAT for SNAT/DNAT to map "the same guest IP" to different clone addresses, and after restore run `ip neigh flush` inside the guest to clear the ARP/neighbor table; always closing the TCP connections you will use before snapshotting (letting the agent reconnect in a restore hook) is forever cheaper than fighting sequence numbers.

```bash
# Minimal skeleton for a clone's network namespace and TAP (the full egress/NAT scheme with veth + iptables MASQUERADE is in the official network-for-clones doc)
sudo ip netns add fc0
# mode may only be tun/tap; the TAP owner must match the identity that actually runs Firecracker (when configured with jailer, use its --uid/--gid)
sudo ip netns exec fc0 ip tuntap add name vmtap0 mode tap user "$(id -u)" group "$(id -g)"
sudo ip netns exec fc0 ip addr add 192.168.241.1/29 dev vmtap0
sudo ip netns exec fc0 ip link set vmtap0 up
# If the host TAP has a different name at restore time, you can re-bind it directly via the load API's network_overrides:
#   "network_overrides": [{ "iface_id": "eth0", "host_dev_name": "vmtap0" }]
```

## 9.5 Hands-On Lab: Cold Start, vsock Echo, and Snapshot Timing

**Environment requirements**: Ubuntu 24.04 (kernel 6.8+); x86_64 or aarch64; access to `/dev/kvm` — a bare-metal instance (on AWS only `.metal` models have KVM), or a cloud/local machine that supports nested virtualization; root (sudo) required; tools: `curl`, `jq`, `ssh`, `ssh-keygen`, `unsquashfs` (squashfs-tools), `mkfs.ext4`, `python3`. The guest kernel and rootfs are taken directly from Firecracker's official CI artifacts (the method is the official `docs/getting-started.md`).

### Step 1: Fetch the binary, kernel, and rootfs

```bash
#!/usr/bin/env bash
# lab_step1_fetch.sh — download firecracker plus the CI's vmlinux + ubuntu rootfs
set -euo pipefail
ARCH="$(uname -m)"
latest=$(basename "$(curl -fsSLI -o /dev/null -w %{url_effective} \
  https://github.com/firecracker-microvm/firecracker/releases/latest)")
curl -fL "https://github.com/firecracker-microvm/firecracker/releases/download/\
${latest}/firecracker-${latest}-${ARCH}.tgz" | tar -xz
mv "release-${latest}-${ARCH}/firecracker-${latest}-${ARCH}" ./firecracker
mv "release-${latest}-${ARCH}/jailer-${latest}-${ARCH}" ./jailer

S3="https://s3.amazonaws.com/spec.ccfc.min"
PREFIX=$(curl -fsSL "$S3?list-type=2&prefix=firecracker-ci/&delimiter=/" \
  | grep -oP "(?<=<Prefix>)firecracker-ci/[0-9]{8}-[^/]+/(?=</Prefix>)" | sort | tail -1)
KERNEL_KEY=$(curl -fsSL "$S3?list-type=2&prefix=${PREFIX}${ARCH}/vmlinux-" \
  | grep -oP "(?<=<Key>)(${PREFIX}${ARCH}/vmlinux-[0-9]+\.[0-9]+\.[0-9]+)(?=</Key>)" \
  | sort -V | tail -1)
wget -q -O vmlinux "$S3/${KERNEL_KEY}"
ROOTFS_KEY=$(curl -fsSL "$S3?list-type=2&prefix=${PREFIX}${ARCH}/ubuntu-" \
  | grep -oP "(?<=<Key>)(${PREFIX}${ARCH}/ubuntu-[0-9]+\.[0-9]+\.squashfs)(?=</Key>)" \
  | sort -V | tail -1)
wget -q -O rootfs.squashfs "$S3/${ROOTFS_KEY}"
unsquashfs -q rootfs.squashfs
ssh-keygen -f id_rsa -N "" -q
mkdir -p squashfs-root/root/.ssh
cp id_rsa.pub squashfs-root/root/.ssh/authorized_keys
sudo chown -R root:root squashfs-root
truncate -s 1G rootfs.ext4
sudo mkfs.ext4 -q -d squashfs-root -F rootfs.ext4
ls -l ./firecracker ./vmlinux ./rootfs.ext4
```

### Step 2: Boot the microVM (cold-start timing) + the vsock device

```bash
#!/usr/bin/env bash
# lab_step2_boot.sh — start the API service, configure, and cold-start, then bring up a vsock echo in the guest
set -euo pipefail
API=/tmp/firecracker.socket; SOCK=./v.sock
sudo setfacl -m u:${USER}:rw /dev/kvm 2>/dev/null || true

# host-side TAP (the guest IP is derived as 172.16.0.2 by fcnet-setup.sh inside the rootfs, from the MAC)
sudo ip link del tap0 2>/dev/null || true
sudo ip tuntap add dev tap0 mode tap user "$(id -u)" group "$(id -g)"
sudo ip addr add 172.16.0.1/30 dev tap0
sudo ip link set dev tap0 up

sudo rm -f "$API" "$SOCK"   # a prior run may leave a root-owned socket behind; it must be deleted with sudo
sudo ./firecracker --api-sock "$API" &
sleep 0.5
api() { sudo curl -fsS --unix-socket "$API" -X "$1" "http://localhost$2" \
        -H 'Content-Type: application/json' -d "${3:-}"; }

api PUT /machine-config '{"vcpu_count":2,"mem_size_mib":1024}'
api PUT /boot-source "{
  \"kernel_image_path\": \"$(pwd)/vmlinux\",
  \"boot_args\": \"console=ttyS0 reboot=k panic=1 pci=off nomodules root=/dev/vda rw\"
}"
api PUT /drives/rootfs "{
  \"drive_id\": \"rootfs\", \"path_on_host\": \"$(pwd)/rootfs.ext4\",
  \"is_root_device\": true, \"is_read_only\": false
}"
api PUT /network-interfaces/net1 '{"iface_id":"net1","host_dev_name":"tap0","guest_mac":"06:00:AC:10:00:02"}'
api PUT /vsock '{"guest_cid":3,"uds_path":"'"$(pwd)/v.sock"'"}'
T0=$(date +%s%N)
api PUT /actions '{"action_type":"InstanceStart"}'
echo "InstanceStart API round-trip about $(( ($(date +%s%N)-T0)/1000000 )) ms (InstanceStart returns as soon as the vCPUs start running; it does not mean the guest is ready)"

# cold start to usable: InstanceStart → sshd reachable (a different metric from the API round-trip above)
T1=$(date +%s%N)
until ssh -n -i id_rsa -o StrictHostKeyChecking=no -o ConnectTimeout=1 root@172.16.0.2 true 2>/dev/null; do sleep 0.2; done
echo "cold start (InstanceStart→sshd reachable) about $(( ($(date +%s%N)-T1)/1000000 )) ms"
cat > echo_srv.py <<'PY'
import socket, threading
from datetime import datetime
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.bind((socket.VMADDR_CID_ANY, 52)); s.listen(8)
def serve(c):
    with c:
        while (d := c.recv(1024)):
            c.sendall(d + b" |guest_time=" +
                      datetime.now().isoformat().encode())
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
PY
scp -q -i id_rsa -o StrictHostKeyChecking=no echo_srv.py root@172.16.0.2:/root/
ssh -i id_rsa -o StrictHostKeyChecking=no root@172.16.0.2 \
  'nohup python3 /root/echo_srv.py >/dev/null 2>&1 &'
echo "echo server now listening on the guest's vsock port 52"
```

Kernel-parameter notes: `console=ttyS0` attaches the serial console; `reboot=k panic=1` makes both the guest's `reboot` and a kernel panic terminate the VMM process (Firecracker implements no power management); `pci=off nomodules` skips PCI enumeration and declares no modules available (the current CI kernel needs neither of these two anyway; they are kept for demonstration — older integrations also commonly added `noapic` to skip probing the legacy interrupt controllers that are not emulated). The official minimal set is only the first three items.

### Step 3: Verify the vsock echo from the host over the UDS

```bash
#!/usr/bin/env python3
# lab_step3_vsock.py — host-side echo test (AF_UNIX + CONNECT text protocol)
import socket
u = socket.socket(socket.AF_UNIX); u.connect("./v.sock")
u.sendall(b"CONNECT 52\n")
print("Handshake:", u.recv(16))     # expected: OK <hostside_port>\n
u.sendall(b"hello-microvm")
print("Echo:", u.recv(128))
```

Expected output fragment:

```text
Handshake: b'OK 1073741824\n'
Echo: b'hello-microvm |guest_time=2026-12-28T02:1x:xx.xxxxxx'
```

### Step 4: Snapshot creation and restore timing (with vsock reset and clock-jump observation)

```bash
#!/usr/bin/env bash
# lab_step4_snapshot.sh — pause → create → kill the process → load in a new process → resume, timed
set -euo pipefail
API=/tmp/firecracker.socket
api() { sudo curl -fsS --unix-socket "$API" -X "$1" "http://localhost$2" \
        -H 'Content-Type: application/json' -d "${3:-}"; }

api PATCH /vm '{"state":"Paused"}'
api PUT /snapshot/create "{\"snapshot_type\":\"Full\",\"snapshot_path\":\"./vmstate\",\"mem_file_path\":\"./memfile\"}"
ls -l vmstate memfile          # the memfile is the same size as the guest memory (1 GiB here)
sudo pkill -f 'firecracker --api-sock' || true ; sleep 1   # the process was started with sudo and must be killed with sudo

sudo rm -f "$API" ./v.sock; sudo ./firecracker --api-sock "$API" &
sleep 0.5
T1=$(date +%s%N)
api PUT /snapshot/load "{
  \"snapshot_path\":\"./vmstate\",
  \"mem_backend\":{\"backend_type\":\"File\",\"backend_path\":\"$(pwd)/memfile\"},
  \"resume_vm\":true
}"
python3 lab_step3_vsock.py     # measure the echo immediately
echo "load+resume→first echo round-trip $(( ($(date +%s%N)-T1)/1000000 )) ms"
```

Expected output and three observations:

1. The `memfile` size equals the guest's configured memory (a full snapshot faults in and writes out all of it);
2. The echo still succeeds — the vsock **listening** socket from the snapshot moment survived the restore (an established connection would have been reset and torn down), but the `guest_time` in the echo stays near the snapshot moment: this is a live demonstration of trap two in 9.4.4, and host-side time correction or `clock_realtime` is follow-up homework;
3. The load→first-usable round-trip on a local bare-metal machine is usually single-digit to a few tens of milliseconds, and is almost independent of the 1 GiB memory file (direct evidence of `MAP_PRIVATE`'s on-demand paging); the exact number depends on your storage and page-cache warmth, so measure it yourself with this script and do not cite any "standard value."

For the production-hardened version, start under the jailer (an iron rule for production): `sudo ./jailer --id lab --exec-file $(pwd)/firecracker --uid 400000 --gid 400000 --cgroup-version 2 --parent-cgroup vm-lab --netns /var/run/netns/fc0 -- ...`; note that snapshot load requires relative paths to match, and for cross-jail restore use `drive_overrides`/`vsock_override`/`network_overrides`.

## 9.6 Incident Postmortem: CVE-2026-5747 — "Minimal Attack Surface" Is an Ongoing Tense

Firecracker's record of nearly eight years with no public escape CVE since its first release in November 2018 was broken less than a year after the PCI transport landed. This is no coincidence and deserves a full postmortem.

**Timeline**: On 2025-08-28, v1.13.0 introduced `--enable-pci` (the virtio-pci transport, with MMIO still the default); on 2026-04-07, AWS published security advisory 2026-015-AWS and GHSA-776c-mpj7-jm3r, numbered CVE-2026-5747, crediting Anthropic for reporting through the AWS vulnerability-disclosure program; fixes shipped in v1.14.4 and v1.15.1.

**Affected versions**: Firecracker 1.13.0–1.14.3 and 1.15.0, both x86_64 and aarch64.

**Mechanism**: an out-of-bounds write in the virtio-pci transport. The trigger path is "modifying the virtqueue configuration registers after the device is activated": the virtio specification lets a driver configure queue address/length through the PCI capability structures after negotiation, and if the VMM side validates against the old bounds cached at device-activation time while the configuration registers can still be rewritten by the guest after activation, the window difference between the two amounts to an out-of-bounds write into host memory. Under the "guest kernel hostile by default" threat model, a single root user inside the guest can crash the Firecracker process (a DoS in a multi-tenant setting); escalating that to arbitrary code execution on the host needs additional preconditions (a custom guest kernel, a specific snapshot configuration), and the AWS advisory states clearly that no AWS service was affected — but the threat model of a sandbox product is always "assume a hostile tenant who can swap the kernel," and you must not price your risk off a cloud vendor's exposure.

**Fix and mitigation**: patched in 1.14.4/1.15.1; the official mitigation is highly informative — the PCI transport is opt-in via `--enable-pci` in the first place, the default MMIO transport is unaffected, and simply falling back suffices, at the cost of lower virtio I/O throughput and higher latency.

**Lessons** (each mapping to a thread of this chapter):

1. **The attack surface moves.** Deleting PCI in 2019 let Firecracker hold the TCB to "roughly two dozen system calls"; reintroducing the PCI transport in 2025 for performance, and the CVE came due in 2026. A security property must be re-proven every time and cannot rest on historical momentum — this is the footnote to the book's repeated refrain that "containment takes continuous engineering."
2. **Default-deny bounded the blast radius.** The opt-in switch design kept the overwhelming majority of production deployments (default MMIO) entirely outside the hit surface — the real payoff of the minimization philosophy is not "never a hole," but that when a hole appears most people route around it at zero cost.
3. **An actionable checklist for Agent sandbox platforms**: when upgrading a dependency, read the CHANGELOG and not just the version number; run a separate threat review on every enabled non-default device path; treat the guest kernel and snapshot files as hostile inputs in the threat model (the host-RCE precondition in this very case was "custom kernel + specific snapshot configuration"); and validate the value of the seccomp/jailer last line of defense in drills.

**Related case (Kata, for contrast with 9.3)**: KCSA-CVE-2020-28914 (fixed in 1.11.5/1.12.0/2.0, reported by Alex Chapman): when a Kubernetes hostPath volume is mounted into a Kata Pod with `readOnly: true`, it is a read-only bind mount inside the container, but the shared path itself inside the guest VM is still mounted writable (`/run/kata-containers/shared/sandboxes/<pod-id>/...`). Once a container escapes into the guest root environment, the "read-only" volume can be arbitrarily rewritten or even deleted, and other Pods on the same node sharing that volume read straight into a poisoned view — the fix was to carry read-only semantics all the way down to the guest mount layer rather than leaving a fig leaf only at the container-view layer. The lesson is isomorphic to chapter 6: **permission semantics must be re-enforced at every boundary, and any read-only that "holds only at this layer" is not read-only at all.**

## Architecture Trade-offs and Selection Guidance

| Dimension | Firecracker | Cloud Hypervisor | Kata Containers (QEMU/CLH backends) | libkrun |
| --- | --- | --- | --- | --- |
| Cold start | fastest (paper target < 125 ms) | fast (same order of magnitude, more features) | medium (VM + agent readiness chain) | fast (library-embedded, shortest path) |
| VMM's own overhead | ~3 MiB class (paper measurement) | ~13 MiB class (paper measurement) | depends on backend | embedded in the host process |
| Device surface | tiny; no PCI (virtio-pci must be explicitly enabled) | large: hotplug/VFIO/vhost-user | depends on backend | small-to-medium; optional GPU (virtio)/TSI |
| GPU/passthrough | ❌ (VFIO support in progress) | ✅ | via CLH/QEMU backend | via krunkit etc., not physical passthrough |
| Snapshot ecosystem | de facto platform standard (orchestratable via UFFD) | built-in, n-2 compatible | depends on backend | SEV/TDX variants |
| K8s native-ness | needs custom integration (or via Kata/MicroVM products) | via Kata or used directly | ✅ plug in via RuntimeClass | via crun krun / Podman |
| Cross-platform | Linux only | Linux (KVM/MSHV) | Linux | Linux/macOS (+WHP in development) |
| Typical user | Lambda-style functions/Agent sandbox platforms | cloud VMs, confidential-container backends | multi-tenant K8s, strong-isolation Pods | local developer sandboxes |

Selection conclusions, stated more honestly as "when not to choose":

- **Choose Firecracker if you are building a high-density, short-lived, Linux-only untrusted execution environment** (Serverless, Agent code execution). Do not choose it when: you need GPU/PCI passthrough, you need device hotplug, the guest needs UEFI/Windows, or you run only a single-digit number of VMs on a machine (in which case no VMM's overhead difference is worth the compatibility cost of minimalism).
- **Choose Cloud Hypervisor if you want "a strong-isolation sandbox more like a cloud VM"**: GPU passthrough, hotplug, the vhost-user ecosystem, Windows guests. Do not choose it for a hundred-thousand-density warm pool — every device it keeps levies a boot and memory tax.
- **Choose Kata if the isolation decision is made at the Kubernetes boundary**: multi-tenant Pods, untrusted images, a need for CNI/CSI to work as-is. Do not choose it when: cold start is directly on an interactive-latency path at large scale (Kata+QEMU Pod creation is far slower than a function cold start); or when you have strong-consistency/high-throughput requirements for file sharing inside the guest — check the backend's virtio-fs capabilities item by item.
- **Choose libkrun if you want to embed "a little VM" into your own application as a library**, especially a local Agent sandbox on macOS. Always remember its docs' warning: the VM boundary does not govern host resources exposed through devices, device equals permission, and tightening those permissions is your (the embedder's) responsibility.

## Chapter Summary

- Firecracker stands on the word "remove": 50k lines of Rust, single-digit devices, firmware-free direct boot, and a jailer that locks down the VMM itself with `pivot_root(2)` + cgroup + `setuid(2)` + a seccomp allowlist of roughly two dozen system calls; the three numbers `<125 ms / <5 MiB / 150 VMs per second` made VM-level isolation viable in Serverless economics for the first time.
- Cloud Hypervisor and libkrun complete the spectrum along device richness and embeddability: hotplug, VFIO, and vhost-user give the strong-isolation sandbox with a passthrough GPU a Rust path; libkrun turns the VMM into a library and hands the "device equals permission" POLA responsibility back to the embedder.
- Kata Containers proves that a per-Pod independent kernel and the K8s ecosystem can coexist: CNI stays on the host, block volumes go via virtio-blk passthrough, file volumes via virtio-fs, at the cost that every device trade-off is cashed out cell by cell along the Hypervisor backend.
- Snapshots delete cold start from the coordinate system: three planes — vCPU registers + device state + memory pages — with the restore side implementing on-demand paging via `MAP_PRIVATE`/CoW and userfaultfd; but "one snapshot, N clones" introduces three kinds of uniqueness breakage — entropy duplication, clock jumps, and TCP sequence-number replay — and VMGenID, VMClock, and network namespace + NAT are the standardized answers.
- CVE-2026-5747 and CVE-2020-28914 jointly remind us: a minimal attack surface is continuous engineering, not a past achievement; permission and uniqueness semantics must be re-enforced at every layer's boundary.

Next-chapter preview: every bit of trust in this chapter is staked on the host kernel and the VMM working honestly — what if the host administrators and the cloud vendor themselves are untrusted too? Chapter 10 inverts the trust boundary, entering the confidential-computing world of AMD SEV-SNP, Intel TDX, and confidential GPUs, and wiring remote attestation into the proof thread of execution receipts (chapter 18).

## Further Reading

- Agache et al., *Firecracker: Lightweight Virtualization for Serverless Applications*, NSDI 2020 (USENIX) — the first scene of this chapter's numbers and decisions; read §3 device model and §3.4.1 jailer, §4.1.2 Lambda worker architecture closely.
- The Firecracker official docs `docs/jailer.md` and `docs/snapshotting/snapshot-support.md` (including `network-for-clones.md`, `random-for-clones.md`, `handling-page-faults-on-snapshot-resume.md`) — the authoritative wording of the three snapshot-uniqueness traps and the official remedies are all there.
- AWS security advisory 2026-015-AWS and GHSA-776c-mpj7-jm3r (CVE-2026-5747) — the full disclosure and fixed versions of the virtio-pci transport out-of-bounds write; reported by Anthropic.
- The Kata Containers architecture docs `docs/design/architecture/` (kata-containers/kata-containers) — the official narrative of the full shimv2/agent/virtio-fs chain, with a 1.x architecture history.
- The KCSA-CVE-2020-28914 advisory (the kata-containers/community repo, VMT/KCSA) — full reproduction steps for read-only volume semantics failing at the guest layer.
- The Cloud Hypervisor README and `docs/memory.md`, `docs/hotplug.md` — the normative sources for hotplug (virtio-mem), VFIO, and the snapshot n-2 compatibility promise.
- The libkrun README and `docs/security-model.md` — a model of the embedded-VMM threat model; see also crun's `krun.1.md` (OCI containers into a microVM).
- Microsoft, *Virtual Machine Generation Identifier (VMGenID)* specification and the systemd community's VMClock specification (uapi-group.org) — the two standardized mechanisms for post-restore uniqueness.
- The `userfaultfd(2)` man page and the `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` section of the virtio specification v1.1 — the underlying basis for on-demand paging on the restore side and vsock reset.

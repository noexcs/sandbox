# Chapter 14 Filesystems, Storage Snapshots, and State Persistence

> **Learning objectives for this chapter**:
> 1. Make a defensible choice among the three copy-on-write (CoW) granularities — directory-level, block-level, and file-level — for a sandbox root filesystem and disk images.
> 2. Explain the performance sources and security pitfalls of `virtio-fs`, 9P, and FUSE when sharing across VMs, and reproduce a symlink privilege-escaping resolution.
> 3. Use eStargz/Nydus to take "full image extraction" off the critical path of a cold start, and explain the mounting point of the OCI Snapshotter plugin.
> 4. Build a "time-travel" checkpoint tree for agentic exploratory execution, and block disk and I/O noisy neighbors with Project Quota and `io.max`.

## 14.0 Opening: One "Roll Back to Three Minutes Ago" and a Real 2GB Problem

At two in the morning, an Agent tasked with "getting this Python data-processing script to run" made more than forty tool calls in a row inside its sandbox. It `pip install`ed three packages, rewrote two files in the repository, accidentally `rm -rf`ed the cache directory, and finally got stuck on an `ImportError`. A human reviewer looked at the trace and said a single sentence: "Go back to before it first edited `parser.py`."

What does that sentence mean computationally? The sandbox must be able to jump back and forth between arbitrary historical moments, at a cost that does not grow linearly with the length of history. This is the chapter's first tension: **exploratory execution needs a forkable timeline, while the nature of a storage medium is to move forward one notch at a time**. A trace with N checkpoints, done naively, means N full copies — unaffordable in both disk and time. A workable solution must reduce "snapshot" and "clone" to metadata operations, storing shared data used by multiple forks only once.

The second tension is subtler but more often crushes production. Many people think a MicroVM's cold start is slow because of virtualization — Firecracker's official report claims a boot time under 125 ms and a per-instance memory overhead under 5 MiB, a number so pretty that teams pour all their optimization effort into the VM bring-up path. Then they find the end-to-end cold start is still several seconds: the real bottleneck is that the 2GB root image hasn't even landed on local disk yet, or, having landed, still has to extract every `tar` layer and merge it into OverlayFS. **The time to extract a 2GB image exceeds VM boot, kernel initialization, and Agent process `exec` combined by an order of magnitude.**

So this chapter answers two questions at once: **how the storage layer supports "time travel" without blowing up, and how to make an image "already ready" before a single byte of it has been downloaded**. Behind both lies the same thing — dismantling the assumption that "data must be fully physically present to be accessed." The former uses CoW to dismantle "every snapshot needs a full copy"; the latter uses on-demand loading to dismantle "everything must be fully written to disk before access."

## 14.1 Copy-on-Write and Virtual Filesystem Selection

### 14.1.1 Three Granularities of CoW

"Copy-on-write" describes one and the same thing: don't copy data when creating a copy; instead, copy it only when shared data is written for the first time, pointing the writer to the new copy. The only difference lies in **the smallest unit that is shared and copied**, which determines snapshot cost, fragmentation behavior, and operational cost.

**Block-level CoW (dm-thin)**. Device Mapper Thin Provisioning (dm-thin) works at the block-device layer: a thin pool consists of one data device plus one metadata device, a thin volume is a mapping to some logical device in the pool, redirecting ranges to blocks on the data device. A snapshot is **simply creating another thin volume that points at the same set of data blocks**; thereafter any write to a block of the original or snapshot volume first copies the old block to a new free block before modifying it. The difference from the early dm-snapshot is this: dm-snapshot reserves separate COW storage for each snapshot, and once that space is exhausted the snapshot fails, whereas all of dm-thin's snapshots share the pool's free blocks, allocating before write (pre-write) and then writing the new data. Metadata is written to disk in batches by transaction group, and `dmsetup message ... create_thin/create_snap` only adds or deletes one device record in the metadata, so creating a volume and taking a snapshot are both near-instantaneous, independent of the data already used in the pool. Its advantage is that granularity is filesystem-independent — running ext4, XFS, or bare LVM in the Guest does not affect host snapshots; its drawbacks are that every write incurs one extra copy, and once the metadata device fills up, the entire pool enters read-only or even error mode (`dmsetup status` shows `Must resize metadata dev`), a red line you must watch closely in operations. Metadata overhead correlates with the number of thin volumes and snapshots in the pool and how scattered the writes are; there is no fixed formula in engineering, so leave the metadata device ample headroom according to pool size and continuously monitor the two watermarks `data_blocks_used` and `metadata_blocks_used`; when they near the ceiling, expand the underlying device (loop/LV) early and then reload the pool table with a larger metadata device.

**Directory-level CoW (OverlayFS)**. An Overlay Filesystem (OverlayFS) stacks several read-only lower layers beneath a writable upper layer. It is not a general-purpose CoW filesystem but rather **performs copy-up on demand between layers**: when a file in a lower layer is written for the first time, it is copied whole to the upper layer and then modified. Deletion is marked with a whiteout file, a character device 0:0; deleting a directory, or "masking a same-named lower directory," is done by setting the extended attribute (xattr) `trusted.overlay.opaque = "y"` on the directory, making all content of the same-named lower directory invisible. Chapter 6 already covered OverlayFS layers and whiteout files thoroughly as a container isolation boundary; here we only add the two performance facts relevant to this chapter's theme:

- **The hidden cost of cross-layer directory rename**: `rename(2)` on a directory that exists only in a lower layer (not yet copied up) returns `EXDEV` by default — OverlayFS refuses to silently change the location semantics of a lower-layer directory. At that point `mv` degrades into a user-space "recursive copy + delete source," and the entire subtree gets rewritten into the upper layer: a single `mv node_modules/ node_modules.bak/` can blow up the upper layer. Be clear about the source of the cost — it is `mv`'s user-space fallback that blows up the upper layer, not the kernel's copy-up. The kernel documentation's `redirect_dir=on` is the real answer: the rename succeeds, the kernel copies up only the directory itself and stamps a `trusted.overlay.redirect` xattr in the upper layer to record the original path, **copying not a single byte of the directory's contents**; the cost is that the old path becomes invisible, it depends on xattr support, and older kernels and some backup/imagery tools do not recognize this xattr, so weigh the compatibility and security trade-offs before enabling it.
- **Single-writer model**: if multiple uppers concurrently copy up the same lower file, they overwrite one another; OverlayFS requires that a single upper/lower combination be writable-mounted by only one instance, which is the root reason each container in a container runtime has its own upper.

**File-level CoW (ZFS / Btrfs)**. These two are true CoW filesystems: no write ever overwrites in place — instead it writes new blocks, updates the pointer in transactional metadata, and keeps the old block valid until the last reference to it is released. Snapshots are therefore near-zero-cost by nature — a snapshot merely pins the current metadata's references. Btrfs's `btrfs subvolume snapshot` and ZFS's `zfs snapshot` are both O(metadata) sub-second operations; a clone (clone / ZFS `zfs clone`) creates a snapshot copy that can be written independently, likewise O(metadata). The costs are: physical blocks of a CoW file are scattered, degrading random-read and database-class workloads; ZFS's ARC cache and Btrfs's defragmentation (`balance`) each carry their own operational mental model; on quotas, ZFS uses `refquota`/`quota` cleanly, while Btrfs's qgroup quotas are notoriously slow.

Comparison of the three:

| Dimension | OverlayFS | dm-thin | ZFS / Btrfs |
| --- | --- | --- | --- |
| CoW granularity | File/directory (cross-layer copy-up) | Data block | File/block (within a transaction) |
| Snapshot creation cost | Must build yourself (tar or new upper) | O(metadata) | O(metadata) |
| Clone/fork cost | New upper layer, share lower | New thin volume pointing at same blocks | `clone`/`snap` O(metadata) |
| Filesystem-independent | Yes (manages only directories) | Yes (any fs inside the Guest) | No (requires this fs) |
| Random write / database workload | Good (upper writes in place) | One extra copy per write | Poor (CoW amplification) |
| Primary failure mode | Cross-layer mv degrades to recursive copy without `redirect_dir`, blowing up upper | Metadata device full → pool read-only | qgroup slow / defrag stalls |
| Typical sandbox use | Container rootfs layering | VM disk snapshot/clone | Backup, checkpoint storage pool |

Conclusion: use OverlayFS for the container rootfs (fast, isomorphic to the image-layer model); use dm-thin or a qcow2 backing chain for MicroVM disk snapshots and forks (granularity independent of fs); when retaining history long-term as a "checkpoint archive pool," ZFS/Btrfs's low snapshot cost is the most comfortable. The three are often combined — OverlayFS handles image layering, dm-thin handles time travel for VM disks.

### 14.1.2 Sharing Across the VM Boundary: virtio-fs, 9P, and FUSE

A MicroVM sandbox must read and write, inside the Guest, directories prepared on the Host (code repositories, uploaded files, Agent output). There are three main shared-filesystem approaches:

**9P (Plan 9 Filesystem Protocol)** is the oldest general-purpose approach, exposed by QEMU via `virtio-9p`. It was designed to cross networks and architectures, its protocol messages are verbose, a single `readdir` takes multiple round-trips, and metadata-heavy operations (`stat` storms, `git status`) perform terribly. In modern virtualization sharing it has largely become a "works, barely" fallback.

**virtio-fs** is designed specifically for "sharing a directory with a local VM": it runs FUSE messages directly over a VirtIO virtual queue (virtqueue), skipping the redundant copies of TCP and the kernel FUSE mount point, drastically reducing the fixed overhead per request. More importantly, it has an optional **Direct Access (DAX) window**: a memory window shared between the Host and the Guest (exposed inside the Guest as a DAX character device, shaped like `/dev/dax0.0` — note it is not the block device `/dev/vda`), where the Guest kernel can map file pages directly into a process's address space, with the Guest's page tables pointing at the host's physical pages, so read-heavy files (such as dynamic libraries in a read-only rootfs) incur almost zero I/O overhead. The FUSE window routes all metadata and write requests over the virtqueue; the DAX window handles zero-copy mapping of hot data — the two windows working together are the core of virtio-fs's performance.

```d2
# DAX hot-data direct mapping
direction: down

guest: Guest VM {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  app: App\nread()/write()
  gk: Guest virtiofs kernel
  pdax: /dev/dax0.0\nDAX page mapping
}

guest.app -> guest.gk
guest.gk -> guest.pdax: Hot-data direct mapping {
  style.stroke-dash: 3
}
```

(Continued from the figure above) Once the Guest-side request is handed to the Host-side VMM over the virtqueue, it takes the ordinary filesystem path and the DAX shared-memory path.

```d2
# virtiofs + DAX dual path
direction: down

guest: Guest VM {
  style.stroke: "#2563EB"
  style.stroke-dash: 4
  style.stroke-width: 2
  gk: Guest virtiofs kernel
  pdax: /dev/dax0.0\nDAX page mapping
}

host: Host {
  vmm: VMM\nvirtiofsd / DAX window
  hfuse: Host FUSE\nunderlying filesystem
  shm: Shared memory window DAX
}

guest.gk -> host.vmm: FUSE messages via virtqueue
host.vmm -> host.hfuse
guest.pdax -> host.shm: { style.stroke-dash: 3 }
host.shm -> host.hfuse: { style.stroke-dash: 3 }
```

**The FUSE-in-FUSE trap**. virtiofsd itself is often mounted on the host as a FUSE server, and the host's underlying layer may be another FUSE (for example, mounting an image as FUSE). FUSE forbids, by default, one FUSE mount point from being the backing of another FUSE mount, reporting "too many levels of symbolic links" or `ELOOP`. In engineering, either use a non-FUSE filesystem for the underlying layer, or explicitly enable `-o allow_other` and align the nested layers into different mount namespaces — but the latter opens a new permission surface, see below.

**The symlink attack: a problem you must reproduce with your own hands.** When the host bind mounts a Guest-writable directory into the sandbox and then, on the host side, reads a file under that directory as root, a process inside the Guest creates a symlink pointing at a sensitive host path; the moment the host process `open()`s this "user-provided path" without a second thought, path resolution expands the symlink **in the host's mount view** and reads `/etc/shadow`. This is a classic Confused Deputy: the host process has the permission, the Guest process does not, and the host opened, on the Guest's behalf, something it should not have opened.

```bash
# Target kernel/OS: Ubuntu 24.04 / Linux 6.8; requires two terminals or root
# Scenario: the host bind mounts /srv/agent-work into the sandbox and reads config.json inside it as root
set -euo pipefail

# —— Terminal A (host): prepare the shared directory and "good-naturedly" read the user config as root ——
sudo mkdir -p /srv/agent-work
sudo chown "$USER" /srv/agent-work          # the sandbox user can write the host directory (simulating a bind mount to the same inode)

# —— Terminal B (simulating untrusted code inside the sandbox; it actually writes to the same inode) ——
cd /srv/agent-work
ln -sf /etc/shadow config.json               # a symlink substituted for the expected regular file

# —— Back to Terminal A (host privileged process) ——
# Dangerous pattern: trust the path itself, open without checking whether it is a symlink
sudo cat /srv/agent-work/config.json         # reads the host's /etc/shadow; the escape happens
# Safe pattern: reject symlinks (O_NOFOLLOW), or validate that realpath falls inside the shared directory after resolving
python3 - <<'PY'
import os
fd = os.open("/srv/agent-work/config.json", os.O_RDONLY | os.O_NOFOLLOW)
# Hits ELOOP: os.open raises OSError [Errno 40] Too many levels of symbolic links
PY
```

Reproduction essentials: the `cat` line **does** print the contents of `/etc/shadow` (given the host's `/etc/shadow` is root-readable), proving that path resolution happens in the host's mount namespace rather than the Guest view. There are three layers of fixes: when the host reads a user path, always open it with `O_NOFOLLOW`, or use `openat2(2)` with `RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS` to lock resolution inside the directory tree; put the shared directory on its own filesystem with `nosuid`/`noexec`; at the root-cause level — **never let a privileged host process directly `open()` a Guest-controlled path**.

**Path traversal and TOCTOU**: even without symlinks, string traversal like `../../etc/passwd` reminds you that you cannot assemble a safe path by concatenating strings; you must anchor the directory at the file-descriptor (fd) level with the `openat` family. More subtle is the race between check time and use time (Time-of-Check to Time-of-Use, TOCTOU): the host first `stat`s to confirm "this is a regular file," then immediately `open`s — the attacker replaces the file with a symlink between the two steps. The correct posture is to first obtain an fd with `O_NOFOLLOW`/`openat2`, then `fstat` the fd, treating "the open" as the trust boundary rather than "the stat before the open."

**FUSE `allow_other` and UID mapping**. By default, only the user who mounted FUSE can access the mount point. For a sandbox to expose files across users, you must add `-o allow_other`, whereupon other UIDs on the host can also access it. First get the real semantics of each option straight: `allow_other` only **widens the set of subjects that may access** (allowing non-mounters to access); it does not rewrite a file's owner; `user_id`/`group_id` are the numeric UID/GID of the **mount owner** in FUSE mount options, used by the kernel for permission decisions — **not** a switch that translates a uid/gid sent by the Guest into some host identity. What host identity a Guest uid/gid actually shows up as depends on **user namespaces / idmapped mounts**, or on the mapping configuration of the specific FUSE daemon itself (for example virtiofsd's uid/map parameters); general FUSE has no `-o uid=1000` mount option at all — that is a private option each specific filesystem such as sshfs defines for itself, and cannot be copied verbatim to virtiofsd and the like. To control owner mapping, the correct means are idmapped mounts or namespace mapping, combined with `default_permissions` to let the kernel check permissions by owner; expecting `allow_other` to also solve mapping only collapses "per-user isolation" into "sharing one identity." Rootless Podman does not add `allow_other` by default precisely because this shortcut is unsafe on a multi-user host. The secure default for a shared directory should be: `allow_other` off, or combined with a separate user namespace that confines the mapping to the sandbox's own UID range.

## 14.2 Extremely Fast Image Distribution and On-Demand Loading

### 14.2.1 Why Full Extraction Is the Real Cold-Start Bottleneck

The timeline of `docker pull`-ing an image is roughly: **fetch (download each layer blob over the network) → unpack layers (each layer is a `tar` or `tar.gz`, unpacked into a directory tree) → merge (mounted as a lower layer of OverlayFS)**. The traditional flow forces "all three stages complete" before making the container usable. For a 2GB ML image compressed to 800MB, network fetch takes seconds to tens of seconds, and unpacking layers additionally uses a single CPU thread to spit every file out of the gzip stream and `write` them to disk one by one, often slower than the fetch. Yet the container may really need only `/usr/bin/python` and a few `.so` files — we downloaded and extracted 100% of the data for 5% of the files.

This is the motivation for **Lazy Pulling**: make an image "in the registry" yet "already ready locally," so the container can `exec` immediately, and only the bytes actually `read()` are pulled on demand. There is a counterintuitive metric for measuring it: what is truly fatal in a cold start is often not the total byte count, but **the read latency of the few files synchronously blocking the path between `exec` and the first meaningful output** — a Python image only needs `/usr/bin/python`, `ld.so.cache`, and a few `.so` files in place to start running; the remaining tens of thousands of site-packages files can wait until they are actually `import`ed. So the benefit of lazy pulling correlates strongly with the ratio of the "working set" to the "full image": interpreter/compiler images have a small working set and benefit greatly; an image that `import torch` right away, loading several GB of weights, has a working set near the full amount, and lazy pulling is actually worse than sequential prefetching.

### 14.2.2 The OCI Snapshotter Plugin Model: Where the Mount Point Is

containerd abstracts "how to prepare a container's root filesystem" into an interface called snapshotter; implementers provide methods such as `Prepare`/`View`/`Mounts` that return a set of mounts to attach to the container's rootfs. **This abstraction is exactly the seam lazy pulling plugs into**: a lazy snapshotter's `Mounts` does not return OverlayFS but a FUSE mount point or a virtio-fs/EROFS backend, pointing at a view where "the data is still remote, pulled on demand." You do not change a single line of containerd; you only register a proxy plugin in `config.toml`.

```d2
# stargz lazy pull (sequence flattened to layers)
direction: down

cri: containerd CRI
k: Container process
ss: stargz snapshotter
reg: Registry

cri -> ss: "① Prepare returns the mount immediately"
cri -> k: "② Start container, rootfs ready"
k -> ss: "③ open(/usr/bin/python)"
ss -> reg: "④ Fetch only this file's chunk · prefetch"
reg -> ss: "⑤ Return chunk" { style.stroke-dash: 3 }
ss -> k: "⑥ Return content (first-byte latency)" { style.stroke-dash: 3 }
```

**eStargz** changes the image format itself: standard `tar.gz` can only be streamed and unpacked sequentially and cannot randomly access a single file. eStargz embeds a TOC (Table Of Contents) index inside the gzipped tar, recording each file's content offset within the compressed stream; combined with a seekable gzip decompressor (such as `stargz-snapshotter`'s lazystargz) it can **randomly read by file**, enabling lazy pulling; the TOC's "fs-verity / prefetch information" additionally lets it predictively warm up common files at startup. It is OCI-distribution compatible and, after push, can be converted offline from existing images by the `ctr-remote` bundled with stargz-snapshotter: `ctr-remote image optimize <source image> <target image>` analyzes access patterns and generates a TOC, combined with priority pulling to arrange the metadata of high-frequency files toward the front of the image, while `ctr-remote image convert <source image> <target image>` does a non-optimized direct format conversion.

**Nydus** goes further: it does not keep the tar structure but cuts files into content-addressed chunks, organizing them into a read-only custom format (RAFS) optimized for sequential reads. The benefits are cross-image deduplication of identical chunks and precise per-chunk pulling. Nydus's data plane has two backends: one is FUSE (`nydusd` acting directly as the FUSE server), and the other makes the image an **EROFS (Enhanced Read-Only File System) on-demand read via fscache** — presenting a Nydus blob as a read-only block device, with missing blocks filled on demand by a daemon, closing the loop entirely inside kernel EROFS + cachefiles, saving the FUSE context switch. EROFS's fscache on-demand-read mode entered mainline as of Linux 5.19. For a MicroVM pursuing extreme cold start and security boundaries, EROFS-over-virtio-fs is currently the most radical path: the Guest mounts a virtio-fs backend, and a page fault triggers the host-side Nydus to pull a chunk.

### 14.2.3 Switching to stargz-snapshotter: Configuration Snippets

```toml
# /etc/containerd/config.toml —— register the stargz proxy plugin while keeping the default overlay snapshotter
version = 2

[proxy_plugins]
  [proxy_plugins.stargz]
    type = "snapshot"
    address = "/run/containerd-stargz-grpc/containerd-stargz-grpc.sock"

# To set it as the default snapshotter (caution: affects all workloads) —— the CRI snapshotter field is under the .containerd subtable:
# [plugins."io.containerd.grpc.v1.cri".containerd]
#   snapshotter = "stargz"
```

```bash
# Prerequisite: the stargz-snapshotter daemon is running and listening on the socket above (a rootless variant is needed if not root)
# Verify "start first, pull data later": launch with a stargz image + the stargz snapshotter, observe that network traffic first appears only on the first file read
ctr run --snapshotter stargz --rm \
  ghcr.io/stargz-containers/golang:1.20-org-esgz \
  lazy-demo sh -c 'ls /usr/local/go/bin >/dev/null; echo ready'
# Expected: the command returns "ready" almost instantly; before this, there is no complete image layer on the local disk,
# and the host netstat/traffic curve shows the go binary was pulled on demand only after the container exec.
```

The real operational trade-off: lazy pulling turns "download latency" into "first-access latency + a hard dependency on the registry." When the registry is flaky, running containers stall on reads, so production must either configure `prefetch` + a local cache (Nydus's cache directory / stargz's local mode) or still warm up high-priority images in the background. It optimizes the first-byte time of cold-start P50/P99, not steady-state throughput.

## 14.3 Sandbox State Branching, Rollback, and Disk Quotas

### 14.3.1 A "Checkpoint Tree" for Exploratory Execution

Think of an Agent session's sandbox filesystem as a git commit tree: each checkpoint is an immutable node, continuing execution from any node grows a child node, `roll back to three minutes ago` = return to some ancestor node, `I want to try two approaches at once` = fork from the same node. Three implementations correspond to three kinds of CoW:

- **tar + overlay chain** (file-level, pure user space): at each checkpoint, tar up the current upper layer into an archive, seal it as a new read-only lower, then open an empty new upper to keep writing. Rollback = reassemble a mount to some lower depth. The advantage is no kernel feature required, portable across hosts, and the tar itself is hashable (echoing the execution receipts of Chapter 18). The disadvantage is that tar cost grows with the upper increment, and cross-layer rename copies up, polluting the increment.
- **Block-level snapshot chain** (dm-thin / qcow2): a checkpoint = `create_snap` on the VM disk's thin volume; rollback = remount some snapshot volume; fork = clone two thin volumes from the snapshot to run in parallel. Cost O(metadata), seconds, the workhorse of MicroVM checkpointing.
- **ZFS clone**: a checkpoint = `zfs snapshot pool/vol@cp42`, fork = `zfs clone pool/vol@cp42 pool/branch-a`. Likewise O(metadata), with data blocks shared automatically between clone and source.

**The key property of fork semantics is "share-until-write"**: forking 100 parallel candidate approaches from the same checkpoint does not mean 100 copies of the data on physical disk — only the parts each writes diverge. This is why `clone cost = O(metadata)` rather than `O(data volume)`: an Agent can cheaply "cast a wide net across many edits" and then merge the best, which is exactly the core demand exploratory programming (agentic tree search) places on the storage layer. But share-until-write is not a free lunch: the more forks there are and the more scattered their writes, the more fragmented the reference-count management of shared blocks, and both dm-thin's metadata pressure and ZFS's fragmentation rate rise with the number of forks. So a checkpoint tree needs a **retention policy**: branches that are merged or discarded must actually be destroyed (dm-thin `delete`, `zfs destroy`, deleting the OverlayFS tar), or dead nodes still pin data blocks and the pool only grows. The deeper the tree and the more history is referenced, the cheaper "rollback" and the more expensive "reclamation" become — an inherent tension of any CoW system.

```d2
# Checkpoint chain and fork/rollback (state diagram flattened to layers)
direction: down

cp0: CP0 Sandbox start
cp1: CP1 Install deps\nimmutable node
cp2: CP2 Edit parser.py
cp3: CP3 Run tests
alt: Fork from CP1
cp2b: Try another edit

cp0 -> cp1: Sandbox start
cp1 -> cp2: Install deps
cp2 -> cp3: Run tests
cp3 -> cp1: Rollback {
  style.stroke-dash: 3
  style.stroke: "#DC2626"
  style.stroke-width: 2
}
cp1 -> alt: fork
alt -> cp2b: Another edit
```

### 14.3.2 Quotas and I/O Interference: Letting Neighbors Stay Out of Each Other's Way

In a high-density sandbox, a single runaway Agent `while true; do dd ...; done` can simultaneously **fill the disk** and **eat all the I/O bandwidth**. The two resource types must be governed separately.

**Disk/inode quotas: XFS Project Quota.** The traditional approach gives each sandbox a user quota, but sandbox processes often all run under the same UID, so user quotas cannot tell them apart. XFS's Project Quota attaches the quota to a "project ID" rather than a UID, mapping neatly to "one project per sandbox." `-p <id>` pins a directory to a project ID, `+P` makes its **newly created** children inherit that project ID, after which usage of that subtree counts toward the project.

```bash
# Environment: Ubuntu 24.04, XFS filesystem, root; verify Project Quota isolating two sandboxes
set -euo pipefail
# 1) Enable project quotas when mounting XFS (example device /dev/nvme1n1)
sudo mkfs.xfs -f /dev/nvme1n1
sudo mount -o pquota /dev/nvme1n1 /srv/sandboxes
# 2) Two sandboxes each occupy a directory, bound to different project ids
sudo mkdir -p /srv/sandboxes/{a,b}
sudo chattr +P -p 101 /srv/sandboxes/a
sudo chattr +P -p 102 /srv/sandboxes/b
# 3) Per-project limits: soft 500M / hard 1G, inode cap 200k
sudo xfs_quota -x -c 'limit -p bhard=1g bsoft=500m isoft=200k ihard=250k 101' /srv/sandboxes
sudo xfs_quota -x -c 'limit -p bhard=1g bsoft=500m isoft=200k ihard=250k 102' /srv/sandboxes
# 4) Write past 1G in a; the second write should report EDQUOT "Disk quota exceeded"
sudo fallocate -l 1500M /srv/sandboxes/a/blob   # Expected: fallocate failed: Disk quota exceeded
# 5) View each project's usage
sudo repquota -P /srv/sandboxes
```

`repquota -P` output lists used blocks, inode count, and soft/hard limits per project id (101/102), confirming the two sandboxes each stay under their own ceiling. ext4 also supports project quota (`mkfs.ext4 -O project,quota`, mount `prjquota`), isomorphic in mechanism, differing only slightly in toolchain.

**Sparse files and the backing chain.** A VM disk image is often "declared 20G, actually using 2G." `cp --sparse=always`, when copying qcow2/raw, restores all-zero blocks into filesystem holes, occupying only the bytes actually written — but beware: sparsification saves only disk, not the cost of "filling with zeros when read," and some tools (certain backup/transfer programs) expand holes into real zeros, blowing up the target disk instead, so confirm the whole link supports sparseness before transferring. qcow2's backing chain (`qemu-img create -f qcow2 -b base.qcow2 -F qcow2 diff.qcow2`) lets each sandbox's write layer record only the diff against the base, N sandboxes sharing one read-only base, with physical usage approaching "base + Σ each diff." This recreates the OverlayFS lower/upper idea at the block layer — "shared base + each one's write layer." The cost is the backing chain's read amplification: the Guest reading an unmodified block must walk back along the chain all the way to the base to hit it, and the deeper the chain, the slower the first read; a `qemu-img rebase` with the wrong base corrupts the image outright, so in production keep a shallow "one diff layer + read-only base" chain and use `commit` periodically to fold the diff back into the base.

**Rate-limiting on a dedicated device with `io.max` to stop noisy neighbors.** A quota only stops "total amount"; it cannot stop "instantaneous bandwidth grabbed by one sandbox." cgroup v2's blk-throttle uses `io.max` to set read/write byte rates and IOPS caps for a given block device on each sandbox's cgroup, in the format `major:minor rbps=... wbps=... riops=... wiops=...`:

```bash
# Environment: cgroup v2, root; limit sandbox A to ≤ 20 MiB/s read/write on /dev/vdb (assume 253:16)
set -euo pipefail
DEV="253:16"                                  # ls -l /dev/vdb to get major:minor
CG=/sys/fs/cgroup/sandbox-a
sudo mkdir -p "$CG"
echo "$DEV rbps=20971520 wbps=20971520 riops=512 wiops=512" | sudo tee "$CG/io.max"
# Put sandbox A's process in so it is rate-limited
echo $AGENT_PID | sudo tee "$CG/cgroup.procs"
# Observe actual throughput and queue latency
sudo cat "$CG/io.stat"
# Expected io.stat: the rbytes/wbytes growth rate capped around ~20MiB/s, rios/wios growth capped in step
```

This way no single sandbox can slow others on the same host with an I/O flood — pairing with the high-density scheduling of Chapter 16: the scheduler decides who runs where, and the quota plus `io.max` decide whether they can truly stay out of each other's way.

## 14.4 Hands-On Labs: dm-thin Time Travel and OverlayFS Rollback

### Lab A: dm-thin Snapshot + Clone, Verifying Two Snapshots Are Independent of Each Other

Environment: Ubuntu 24.04 / Linux 6.8+, requires root plus `device-mapper` and `e2fsprogs`.

```bash
#!/usr/bin/env bash
# Full dm-thin hands-on: loop -> thin pool -> thin volume -> snapshot -> clone -> verify independence
set -euo pipefail
POOL_BYTES=$((1<<30))            # data 1 GiB
META_BYTES=$((256<<20))          # metadata 256 MiB (starting value)
WORK=$(mktemp -d)
# Cleanup targets only this lab's objects: dmsetup remove_all would tear down the host's LVM/LUKS too, and losetup -D detaches all loop devices
trap 'umount /mnt/v0 /mnt/v1 /mnt/v2 2>/dev/null || true
      dmsetup remove snap1 2>/dev/null || true; dmsetup remove vol0 2>/dev/null || true; dmsetup remove pool 2>/dev/null || true
      losetup -d "${D:-}" "${M:-}" 2>/dev/null || true
      rm -rf "$WORK"' EXIT
mkdir -p /mnt/v0 /mnt/v1 /mnt/v2

truncate -s "$POOL_BYTES" "$WORK/data.img"
truncate -s "$META_BYTES" "$WORK/meta.img"
D=$(losetup -f --show "$WORK/data.img")
M=$(losetup -f --show "$WORK/meta.img")

# 1) Create the thin pool: table = "0 <size> thin-pool <meta_dev> <data_dev> <block> <low_water>"
# blockdev --getsz already returns a count of 512-byte sectors, use it directly; dividing by 512 again yields a tiny 2 MiB volume
TOTAL=$(blockdev --getsz "$D")
[ "$TOTAL" -eq $((POOL_BYTES / 512)) ] || { echo "Sector count mismatch: $TOTAL"; exit 1; }
echo "0 $TOTAL thin-pool $M $D 128 1024" | dmsetup create pool
# 2) Create the first thin volume (dev_id 0): first message to allocate, then create the linear mapping
dmsetup message /dev/mapper/pool 0 "create_thin 0"
dmsetup create vol0 --table "0 $TOTAL thin /dev/mapper/pool 0"
mkfs.ext4 -q /dev/mapper/vol0
mount /dev/mapper/vol0 /mnt/v1
echo "ORIGINAL" > /mnt/v1/marker.txt
sync; umount /mnt/v1

# 3) Take a snapshot: dev_id 1, origin is dev_id 0 —— this step only writes metadata, completes instantly
dmsetup message /dev/mapper/pool 0 "create_snap 1 0"
dmsetup create snap1 --table "0 $TOTAL thin /dev/mapper/pool 1"
mount /dev/mapper/snap1 /mnt/v2
grep -q ORIGINAL /mnt/v2/marker.txt && echo "[OK] Snapshot initial content matches the volume"

# 4) Fork verification: edit a file on snap1, vol0 is unaffected (copy-on-write has diverged)
echo "MODIFIED_IN_SNAP" > /mnt/v2/marker.txt
sync
mount /dev/mapper/vol0 /mnt/v0          # remount the original volume (dev_id 0)
echo "vol0 sees:  $(cat /mnt/v0/marker.txt)"
echo "snap1 sees: $(cat /mnt/v2/marker.txt)"
# Expected output:
#   [OK] Snapshot initial content matches the volume
#   vol0 sees:  ORIGINAL
#   snap1 sees: MODIFIED_IN_SNAP
# The two lines differ => the snapshot and the original volume's copy-on-write do not pollute each other; clone cost is metadata only, no data copy.
```

The key to the expected output is that the last two lines differ, proving the pre-write copy split the two volumes' data blocks apart; and that the `create_snap` step took almost zero time, proving the fork is O(metadata).

### Lab B: A Minimal OverlayFS "Time Travel" Implementation

Environment: Ubuntu 24.04, requires root or a working `user.map` (root is more intuitive for a demo).

```bash
#!/usr/bin/env bash
# overlayfs time travel: tar checkpoint -> new upper -> roll back to a historical lower
set -euo pipefail
B=$(mktemp -d); trap 'umount "$B/mnt" 2>/dev/null||true; rm -rf "$B"' EXIT
mkdir -p "$B"/{base,work,upper,lower,cp,mnt}
echo "v1 baseline" > "$B/base/hello.txt"
do_mount() { umount "$B/mnt" 2>/dev/null||true; mount -t overlay overlay -o "lowerdir=$1,upperdir=$B/upper,workdir=$B/work" "$B/mnt"; }

# CP1: initial mount, make one edit
do_mount "$B/base"
echo "v2 edited" > "$B/mnt/hello.txt"
# Take a checkpoint: tar up the upper into an archive (= a git commit, immutable, hashable)
tar -C "$B/upper" -czf "$B/cp/cp1.tar.gz" .
# Roll back: clear the upper, remount on the read-only base (= back to before CP0)
umount "$B/mnt"; rm -rf "$B/upper"; mkdir "$B/upper"
do_mount "$B/base"
echo "After rollback: $(cat "$B/mnt/hello.txt")"           # Expected: v1 baseline
# Fast-forward to CP1: extract cp1.tar.gz into a lower layer, stacked above base
mkdir -p "$B/l1"; tar -C "$B/l1" -xzf "$B/cp/cp1.tar.gz"
umount "$B/mnt"; rm -rf "$B/upper"; mkdir "$B/upper"
do_mount "$B/l1:$B/base"                          # lowerdir order: newer layer first
echo "Fast-forward to CP1: $(cat "$B/mnt/hello.txt")"        # Expected: v2 edited
# Expected output:
#   After rollback: v1 baseline
#   Fast-forward to CP1: v2 edited
```

The two Labs demonstrate **block-level** and **file-level** time travel respectively — the former forks in seconds, the latter has portable, hashable checkpoints — exactly the trade-offs described in 14.3.1.

## 14.5 Incident Postmortem: `/proc` Is a Filesystem Too — The runc CVE-2019-5736 Permission Confusion

Chapter 6 dissected CVE-2024-21626 from the "file-descriptor leak" angle; this section takes a classic case from a purely **filesystem perspective**, to see how procfs turns a "path" into an attack surface.

**Timeline**: On February 11, 2019, runc disclosed CVE-2019-5736, rated high severity, with almost every cloud and CI that runs containers with `runc` in scope — Docker, Kubernetes, containerd, CRI-O, none exempt.

**Root cause (filesystem perspective)**. When `docker exec`/`runc exec` enters a running container, a helper process derived by runc first `setns`es into the container's various namespaces, then **re-executes runc itself on the host** (`runc init`), the latter then launching the target command inside the container. What runc uses to answer "where is my executable" is precisely `/proc/self/exe` — a **symlink** maintained by the kernel pointing at the current process's executable file, and at this moment it already stands inside the container's mount view. The attacker proceeds in three steps accordingly:

1. **Make runc execute `/proc/self/exe`.** Replace the binary inside the container that `runc exec` is about to launch (by default `/bin/sh`) with a script whose first line reads `#!/proc/self/exe`. When the kernel processes the shebang it resolves this path relative to "the current process," so what gets exec'd is still runc itself: the person is already inside the container, the privilege still on the host.
2. **Get a file descriptor pointing at the host runc.** A process inside the container opens `/proc/<runc_pid>/exe`. By then runc had already set `PR_SET_DUMPABLE=0` (an existing guard since CVE-2016-9962), but under the default configuration the container process and runc are both uid 0, so this symlink is still readable, and the fd returned by `open()` points directly at the runc binary on the host disk.
3. **Wait until after runc exits, then write.** A running executable is protected by `ETXTBSY`; opening it directly in write mode and `truncate`ing usually only fails; but the fd from step 2 remains valid after runc exits, and the attacker writes through it (for example, opening the write mode of `/proc/self/fd/<n>`), replacing runc on the host with attacker code. The next time any container runs `runc`, the payload executes in the **host** context.

The crux: `/proc/self/exe` looks like just a file, but it crosses the namespace boundary and turns "one open inside the container" into "an open of a host binary" — another Confused Deputy, where the host kernel resolved, on the container's behalf, a symlink target it should never have been able to resolve. This and the symlink attack in 14.1.2 are **two instances of the same root cause**: path resolution happens in the privileged side's mount view, while the untrusted side controls the symlink at the end of the path.

**The fix.** There is a single mainline: **execution no longer goes through that overwritable named binary on the host.** Before entering the container's namespaces, runc first uses `memfd_create(2)` to copy its own image into an anonymous memory file, then seals it with `fcntl(fd, F_ADD_SEALS, ...)` applying `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, and finally re-executes from that fd. Thereafter any `/proc/<pid>/exe` appearing in the container context points at that memory which is "readable but unmodifiable," and the host's real binary no longer participates in execution. To clarify one point: `PR_SET_DUMPABLE=0` is not the patch for this CVE — it was already in runc init since CVE-2016-9962, and it cannot stop a container process running as root from reading this symlink. The core idea remains **migrating trust from "the path" to "an already-opened, already-sealed file descriptor"** — exactly the general prescription given in 14.1.2.

**Lessons.** Pseudo-filesystems such as procfs and sysfs likewise have "permissions" and "cross-boundary references," and must not be exempted from threat modeling just because they are "metadata the kernel provides." Any privileged process touching symlinks near container context, or referencing host objects indirectly via `/proc/<pid>/`, must be audited as a symlink escape.

## Architecture Trade-offs and Selection Recommendations

| Scenario | Recommended combination | Do not use / beware |
| --- | --- | --- |
| Container rootfs layering | OverlayFS | Do not do cross-layer large-directory rename on the writable layer; one upper per container |
| MicroVM disk snapshot/fork | dm-thin or qcow2 backing chain | Monitor the thin pool metadata device; when full the whole pool goes read-only |
| Long-term checkpoint archive pool | ZFS/Btrfs snapshot+clone | Do not put database-class random-write workloads on a CoW fs |
| Cross-VM read-only shared directory | virtio-fs + DAX window | 9P only as a fallback; mind the memory-sharing surface of the DAX window |
| Host reads Guest-controlled paths | `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` | Never use an unvalidated privileged `open()` on the host |
| Large images where cold start matters | eStargz/Nydus lazy pulling | Do not depend on the registry bare; pair with cache/prefetch |
| Multi-sandbox disk/inode quotas | XFS Project Quota (`+P`) | Do not expect user quotas for many sandboxes on the same UID |
| Preventing I/O floods | cgroup v2 `io.max` | A quota stops total amount, not bandwidth; enable both together |

A one-line summary: **filesystem selection is a joint decision over "granularity × isolation boundary × latency location."** CoW granularity determines snapshot and clone cost; the sharing boundary (OverlayFS inside the host fs, dm-thin at the block layer, virtio-fs across the VM) determines the size of the security surface; on-demand loading determines that latency moves from "before start" to "first access."

## Chapter Summary

- The opening "roll back to three minutes ago" requires snapshot/clone to be O(metadata): dm-thin, ZFS/Btrfs, and the tar+overlay chain can all do it, differing in granularity and portability.
- "2GB extraction is the real cold-start bottleneck" is addressed by eStargz (TOC embedded in a gz tar, random access) and Nydus (content-addressed chunks + fscache/EROFS), moving data pull off the startup critical path to first access, landing on the OCI Snapshotter plugin model.
- Across-boundary sharing (virtio-fs/9P/FUSE) gets its performance from the virtqueue and the DAX window, and its security surface from symlink resolution, path traversal, and TOCTOU, with a single prescription: **trust the fd, not the path**.
- Under high density, disk and I/O must be divided and governed: Project Quota stops total amount, `io.max` stops bandwidth.
- Mainline echo: the symlink attack and CVE-2019-5736 are both mechanistic examples of the permission-paradigm-shift mainline (moving trust from Ambient paths to explicit capabilities/fds).
- **Next chapter preview**: the filesystem has locked the data inside the sandbox, but a single egress TCP connection can leak source code, environment variables, and the in-cloud IMDS all out. Chapter 15 treats "egress" as the sandbox's true boundary, building a default-deny egress proxy and a Secret-less architecture of "placeholder tokens + trusted substitution," plugging this gap reopened from outside the storage layer.

## Further Reading

- The OverlayFS kernel documentation `Documentation/filesystems/overlayfs.rst` — the authoritative definition of whiteout files, opaque directories, and copy-up rules, including rename semantics.
- The `device-mapper thin provisioning` documentation and the `dmthin` man page — the thin pool table format, metadata-device sizing, and pre-write copy semantics.
- The eStargz paper/repository (containerd/stargz-snapshotter) — TOC layout, Seekable gzip, lazy pulling, and the engineering implementation of prefetching.
- Nydus (goharbor/nydus and EROFS+fscache on-demand) documentation — the content-addressed chunk format and the EROFS-over-virtio-fs backend.
- The virtio-fs design documentation (Red Hat / virtio-fs.org) and DAX window notes — the division of labor between the FUSE window and the DAX window.
- The openat2(2) man page and `RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS` — the modern API that locks path resolution inside a directory tree.
- The CVE-2019-5736 runc security advisory and cyphar's `/proc/self/exe` memfd-clone fix commit — the complete cause and fix of procfs symlink cross-namespace resolution.
- XFS Project Quota documentation (`xfs_quota(8)`, `xfs(5)`) — `+P` project-ID binding, soft/hard limits, and inode quotas.

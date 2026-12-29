# Chapter 16: Performance, Scheduling, and High-Density Multi-Tenant Orchestration

> **Learning objectives for this chapter**:
> - Define an acceptable SLI/SLO system for a sandbox platform, decomposing cold-start latency into segments that can be attributed to specific responsible modules;
> - Master the applicability boundaries and side effects of the four high-density techniques: warm pool, snapshot templates, memory overcommit, and scale-to-zero;
> - Use `RuntimeClass` on Kubernetes to organize heterogeneous isolation pools, and declare the sandbox lifecycle via the `kubernetes-sigs/agent-sandbox` CRDs;
> - Judge which memory-saving techniques (especially Kernel Same-page Merging, KSM) are security taboos in multi-tenant settings.

## 16.0 Opening: 200 per Second, 90-Second Lifetimes, 300 per Host

Suppose you operate a platform that provides code-execution capability to AI Agents. On the operations dashboard sit four numbers painfully real:

- A creation-request arrival rate of 200 per second (higher at peak);
- An average per-sandbox lifetime of 90 seconds;
- A cold-start P99 that must be under 800 ms, because the caller is a synchronously waiting Agent tool loop;
- 300 Firecracker microvirtual machines (MicroVMs) per host, or the unit cost cannot turn a profit.

Put these four numbers together and run the arithmetic. By Little's law $L = \lambda W$, steady-state concurrency is $200 \times 90 = 18{,}000$ live sandboxes; at 300 per host, that needs 60 hosts. If each sandbox is sold as 1 vCPU / 2 GiB, each host must carry 600 GiB of **nominal** memory—yet the sellable memory of a typical high-density host is on the order of 512 GiB. In other words, 512 GiB fits at most 256 of them; the 257th does not fit—the 300-per-host target already exceeds a single machine's sellable memory. To reclaim it, the host must gain the ability to "see which guest pages are unused."

Now latency. Within an 800 ms budget, a full cold-start path (control-plane admission → scheduling scoring → image pull → virtual NIC setup → kernel boot → in-Guest service binding a port → credential injection) exceeds this budget by an order of magnitude in every known implementation: in the Kubernetes ecosystem, the commonly quoted figure for "pulling up a Pod from scratch" is 10–30 seconds (a comparison figure given in the agent-sandbox project docs). So 800 ms is not about "making cold start fast"—it is that **cold start is almost not allowed to appear on the request critical path**: the path must contain only "take an already-live instance from the pool" or "restore a process image from a snapshot."

The chapter's core tension emerges:

> **Latency is bought by "doing work ahead of time," density by "reclaiming after the fact"—and the two compete for the same host memory.**

Every on-standby instance in a warm pool is paying your SLO for you while directly eating into density; a snapshot compresses a 90-second-lifetime instance into a disk object, yet restore demands the memory back all at once; the balloon driver and same-page merging can push density past 1.3×, at the cost of shifting reclamation uncertainty onto P99 and, in KSM's case, turning "whether two tenants' memory contents are equal" into a side channel outright. All the engineering substance of high-density orchestration is making **measurable, reversible, explainable** trade-offs along this tension. This chapter first nails down measurement (16.1), then dissects the four techniques one by one (16.2), and finally lands on Kubernetes declarative orchestration (16.3).

## 16.1 Sandbox Performance Metrics and Benchmarking Methodology

### 16.1.1 SLI Definitions: First Define 'from Which Moment to Which Moment'

Metrics on a sandbox platform deceive easily because the words "boot complete" have no common reference. The table below is a deployable SLI definition set for this domain; the "target" column lists example design targets (to illustrate orders of magnitude), not measured data from any vendor.

| SLI | Definition & measurement point | Reference pitfall | Example design target |
| --- | --- | --- | --- |
| Cold-start latency | Platform receives the creation request → the first successful round trip completes to the in-sandbox environment daemon (envd) port | Measuring only up to "VM leased / container Running" and calling it done, omitting runtime readiness and credential injection | P50 ≤ 250 ms, P99 ≤ 800 ms |
| Warm-restore latency | Restore request (or the first request routed in) → first successful round trip on the same port | Counting snapshot reads as "cold start" and thereby masking true restore performance | P99 ≤ 200 ms |
| Warm-pool hit rate | `pool_hit / (pool_hit + cold)`, must be tagged per request | A single global percentage, warm and cold mixed, mean deceives | ≥ 97% |
| Delivery success rate | Fraction delivered within the timeout budget and not downgraded (not fallen to a fallback runtime) | Counting "downgrade to `runc`" as success too | ≥ 99.9% |
| Density | Sandboxes hosted per GiB of host memory (report "nominal" and "measured RSS" separately) | Looking only at nominal quota, not at VMM and kernel accounting | Target 1.2–1.5× overcommit |
| Metadata overhead | Per-instance host-side fixed cost: VMM process RSS, KVM/virtual-queue (virtqueue) structures, page tables, `cgroup`/slab, TAP devices | Reporting only the VMM number, omitting kernel-side accounting | ≤ 5 MiB/instance (MicroVM) |
| Slowdown ratio | Ratio of syscall/network/disk throughput for the same load inside the sandbox vs. on bare metal | After switching tools or thread counts the two numbers are no longer comparable | Give a per-family matrix, set no single threshold |
| Mis-eviction rate | Fraction evicted as idle then woken again within $N$ minutes (i.e., "evicted the wrong one") | Looking only at eviction count, not at rework | ≤ 2% |
| Host OOM count per 10k creations | The worst consequence of overcommit, metered per host | Looking only in load tests, not in production | 0 (hard constraint) |

Two disciplines deserve separate emphasis. First, **metadata overhead** must be measured separately: the public reference from the Firecracker paper (NSDI'20) and the repo's `SPECIFICATION.md` is that—at 1 vCPU / 128 MiB with their tuned Guest kernel—the VMM thread memory overhead is under 5 MiB, boot is under 125 ms (the paper measures to application code, `SPECIFICATION.md` to the Guest `/sbin/init`), and a single host creates at most 150 MicroVMs per second. These three are lower bounds on the "VMM side," excluding the Guest kernel, page tables, and the eBPF programs you attach for network policy. Second, **the slowdown ratio sets no single threshold**: the sources of slowdown differ fundamentally across isolation families, so a matrix broken down by family and dimension must be reported (see 16.1.4).

### 16.1.2 Cold-Start Segmentation: Cutting 800 ms into Five Attributable Slices

The timeline of a single delivery is as follows:

```d2
# Sandbox creation: warm-pool hit vs cold path (sequence as layers)
direction: down

c: Caller Agent
g: Ingress & Admission\nQuota · Concurrency Limit
s: Scheduler
h: Host Agent\nWarm-Pool First
v: VMM / Runtime\nTAP · vsock · Boot Kernel
e: Guest envd

c -> g: Create Request
g -> s: Pick Host
s -> h: Bind & Take Instance
h -> e: Warm Pool · Label & Inject
h -> v: Cold Path · Snapshot Pages
v -> e: Cold · Boot Kernel · Listen
e -> h: Readiness Probe Pass { style.stroke-dash: 3 }
h -> c: Return Endpoint · First Round-Trip { style.stroke-dash: 3 }
```

Segments and responsible modules:

| Segment | Start/end events | Main time sources | Compression means |
| --- | --- | --- | --- |
| ① Admission & scheduling | Request arrives → host Agent accepts | Control-plane queuing and rate limiting, scoring computation, second-pass scheduling | Local reservation + single decision (no "pick host then pick node" two-hop); control plane separated from data plane |
| ② Image & memory pages in place | Accept → rootfs/memory backend readable | Image pull, unpack, missing snapshot pages | On-demand loading (eStargz/Nydus, see Chapter 14); lazily restore snapshot pages with user-space page-fault handling (userfaultfd) (see Chapter 9) |
| ③ Kernel boot / snapshot restore | VMM start → Guest init or restore complete | VM-Entry setup, kernel initialization, device emulation | Restore from a golden snapshot instead of booting a kernel cold |
| ④ Runtime ready | init → envd/Jupyter-kernel port serviceable | Interpreter imports, kernel registry, language-package import | Imports already completed inside the snapshot (Modal's memory snapshots take this as their main payoff, see 16.2.5) |
| ⑤ Externality injection | Ready → safely exposed outward | Egress allowlist delivery, credential-placeholder binding | Policy precompilation + sideband delivery (see Chapter 15) |

A usable budget split (example design targets, not measured): ① 50 ms, ② 150 ms, ③ 100 ms, ④ 300 ms, ⑤ 100 ms, 100 ms slack. Note that ④ is the largest slice—this is the direct consequence of "a VM boots fast ≠ serviceable": Firecracker's official <125 ms figure is to the Guest `/sbin/init`, and the Python interpreter importing numpy can take a full extra second. The most common engineering mistake is treating the optimization of ③ as the optimization of ④: you invest two weeks of a virtualization team and P99 drops only 60 ms.

### 16.1.3 Density Metrics: How Many VMs per GiB, and Where the 'Fixed Tax' Comes From

Let $M$ be sellable memory per host, $g$ the instance spec, $t$ the per-instance fixed overhead. Then nominal density $\approx M / \big(u\,(g+t)\big)$, where $u$ is actual memory utilization (overcommit is essentially pushing $u$ below 1). $t$ is a "fixed tax" that no amount of overcommit can remove; the source list:

- **VMM side**: process image and heap, virtual-queue (virtqueue) ring buffers, KVM memory-slot registration.
- **Second-level page tables**—x86's Extended Page Tables (EPT) / Nested Page Tables (NPT), ARM's Second Stage Translation (S2): with 4 KiB mappings, every 2 MiB of guest memory needs one 4 KiB page table, about $0.2\%$; switching to 2 MiB huge-page mappings drops this to one page per 1 GiB (about $4\times10^{-6}$). Three hundred 2 GiB instances mapped at 4 KiB is about 1.2 GiB of pure page tables—not a negligible number.
- **Kernel accounting**: `cgroup` structures, task structures, slab; one TAP device and network-policy rules per instance.
- **The Guest kernel itself**: it is accounted inside Guest memory, yet under overcommit it is the prime target for balloon reclamation—this is also why "minimum 128 MiB" instances often yield the worst overcommit return: the non-reclaimable part of the Guest kernel accounts for a large share.

Density metrics must be reported separately; do not mistake occupancy for density: `nominal density` (the sales-facing reference, the number of instances nominally hostable per GiB of sellable memory, $\approx 1/\big(u\,(g+t)\big)$) versus `measured density` (the number of instances actually hostable stably right now, divided by sellable memory, i.e. $N/M$). Two further 0–1 ratios should be listed on their own—they are inputs for back-computing measured density and $u$, not densities themselves: memory occupancy (host RSS / sellable memory) and per-instance utilization (instance RSS / $(g+t)$). The latter is exactly $u$—the ratio of a single instance's actual usage to its spec, the true health of the overcommit policy and the leading indicator of OOM risk.

### 16.1.4 Slowdown Ratio: Breaking Down 'How Much Isolation Costs' by Dimension

The correct way to measure slowdown is "same load, same tool, two environments, change only the isolation layer"; cross-tool comparison is forbidden. The measurement recipe and slowdown sources:

| Dimension | Collection method | Main mechanism source of slowdown | When it becomes severe |
| --- | --- | --- | --- |
| System calls | Fixed-count loops of `getpid`/`fstat`/`epoll_wait` (lmbench `lat_syscall` or a hand-written microbenchmark) | VM-Entry/VM-Exit and KVM handling; gVisor's user-space kernel interception and context switches (see Chapter 7) | High-frequency small calls: many `stat` calls, event loops, polling outside `io_uring` |
| Network | `iperf3` (throughput) + small-packet request-response tests (PPS/RTT) | virtio queue wakeups and interrupt coalescing, vhost thread scheduling, an extra copy in the user-space network stack (netstack) | Small packets at high PPS: RPC between Agent and tool gateway |
| Disk | `fio` 4 KiB random read/write + replay of a cold-start read storm | virtio-blk notification path, upper-layer write amplification in copy-on-write (CoW), duplicated page cache | Many concurrent cold starts all reading the same rootfs at once |
| Memory | `stress-ng --vm` (bandwidth), page-fault-heavy loads | Balloon reclamation jitter, copy-on-write on merged pages, demand-paged restore | High overcommit ratio + snapshot lazy-restore period |
| CPU | Fixed core-pinned integer arithmetic | Contention from Simultaneous Multithreading (SMT) siblings, remote NUMA accesses | 300 instances on one host, core overcommit |

Numbers must be self-measured: across kernel versions, `cgroup` hierarchy depths, and device models the differences can be several-fold, and no "cited slowdown ratio" carries cross-environment validity (which family to "choose" belongs to Chapter 17's selection matrix; this chapter deals only with "how to measure").

### 16.1.5 Benchmarking Methodology: Four Inviolable Disciplines

1. **Percentiles cannot be averaged.** P99 is a non-additive statistic: the arithmetic mean of 60 hosts' P99 values has no distributional meaning and systematically underestimates the tail (because the tail is often concentrated on a few hot hosts). The correct approach is to merge all samples into one histogram before taking quantiles—in production this lands as mergeable sketches like HDR Histogram / t-digest, or request-count-weighted quantile approximations. Likewise, a "warm/cold mixed P99" should be split into two curves reported separately.
2. **Warm/cold tiering.** Every request must carry a `pool_hit` label (or the three states `restore` / `cold`), and all latency metrics must be reported layered by that label. Without this label, no warm-pool tuning can be attributed.
3. **Control your variables.** Fix at least: host load level (distribution of tenant counts), NUMA topology and core-pinning policy, SMT on/off, CPU frequency governor (performance governor), transparent huge pages, kernel version, Guest kernel and rootfs digests. If any one of these drifts in the benchmark environment, the reported numbers are void. Cross-NUMA access differences and SMT siblings are enough to manufacture a regression that "looks caused by the isolation layer."
4. **Open-loop load and coordinated omission.** With closed-loop load testing (send one, wait for one), a system that slows down causes the client to automatically slow its send rate, systematically hiding tail latency. High-density sandboxes must use an open-loop model: drive load at the target arrival rate $\lambda$, the client does not pause because of waiting, and latency is measured from the "scheduled send time."

Furthermore, tail statistics need sample size: to estimate P99 stably, at least $10^3$ samples per cell; P99.9 needs $10^4$ or more; when samples are insufficient, reporting a quantile is more dangerous than reporting "max + sample count," because it looks objective. Finally, run benchmarks on shadow hosts (same config as production, carrying no real tenants) and commit the scripts along with the kernel/host fingerprints—otherwise no one can reproduce that "regression" three months later.

## 16.2 High-Density and Low-Latency Optimization Techniques

### 16.2.1 Warm Pool Dynamic Watermark

A warm pool is inventory management at heart: instances are stock, arrivals are demand, refill time is lead time. The key insight—**the watermark only needs to cover "arrivals within the refill window,"** not "total concurrency." Because as long as one instance remains in the pool, a request need not wait for a cold start; the pool's job is to press cold-start probability below the target miss rate, not to eliminate cold start.

Let the EWMA-smoothed arrival rate be $\lambda$ and the time to refill one instance be $R$; the expected demand over the refill period is $\lambda R$. Arrivals approximate Poisson, so add a square-root safety pad, with the safety factor $z$ set by the target miss rate (a 0.1% miss rate corresponds to $z \approx 3.1$):

$$n^{*} = \left\lceil \lambda R + z\sqrt{\lambda R} \right\rceil$$

Now its two side effects. (1) $R$ is determined by image placement and runtime startup; cutting $R$ from 5 s to 1 s cuts the watermark requirement 5-fold outright—this explains why "refill speed" is worth investing in more than "pool size." (2) The watermark's leading term is linear in $\lambda$ while the safety margin scales with $\sqrt{\lambda}$, so doubling traffic raises the watermark requirement by less than 2× (the leading term doubles, the margin grows only $\sqrt{2}$×): relative cost falls at peak, which is precisely the economic basis of platformized multi-tenancy.

```python
#!/usr/bin/env python3
"""Warm-pool watermark: EWMA arrival-rate forecast + square-root safety pad + hysteresis control (illustrative model, not a production implementation)."""
import math


class WarmPool:
    def __init__(self, refill_s: float, z: float = 3.0, floor: int = 2,
                 cap: int = 400, alpha: float = 0.3, hysteresis: float = 0.25):
        self.refill_s = refill_s   # time to refill one instance (seconds)
        self.z = z                 # safety-pad factor: the standard-normal quantile of the target miss rate
        self.alpha = alpha         # EWMA smoothing factor
        self.hyst = hysteresis     # hysteresis band, to stop watermark jitter from causing build/kill thrashing
        self.floor, self.cap = floor, cap
        self.rate = 0.0

    def observe(self, arrivals: int, dt: float = 1.0) -> None:
        inst = arrivals / dt
        self.rate = self.alpha * inst + (1 - self.alpha) * self.rate

    def target(self) -> int:
        # demand = expected demand over the refill period + square-root safety pad (arrivals approximate Poisson)
        m = max(self.rate, 1e-9) * self.refill_s
        need = m + self.z * math.sqrt(m)
        return int(min(self.cap, max(self.floor, math.ceil(need))))

    def decide(self, current: int) -> int:
        """Adjust only when the current watermark deviates from the target beyond the hysteresis band; return the adjusted target."""
        t = self.target()
        if current > t * (1 + self.hyst) or current < t * (1 - self.hyst):
            return t
        return current


if __name__ == "__main__":
    p = WarmPool(refill_s=1.2, z=3.0)
    print("Arrivals(per sec)  EWMA est.  Target level")
    for lam in (1, 5, 20, 50, 200):
        for _ in range(60):        # let EWMA converge to this arrival rate
            p.observe(lam)
        print(f"{lam:>10}  {p.rate:>8.1f}  {p.target():>7}")
```

Actual output when run on Linux:

```text
Arrivals(per sec)  EWMA est.  Target level
         1       1.0        5
         5       5.0       14
        20      20.0       39
        50      50.0       84
       200     200.0      287
```

EWMA is friendly to spikes but sluggish for **periodic** load (you see traffic rising 30 seconds after the morning peak arrives). In production this is usually overlaid with an hourly/day-of-week quantile forecast (one table per template), with EWMA only doing residual correction; the fallback when the forecast is wrong is "allow some requests down the cold path, but the cold path has its own independent fast lane" (see 16.2.2).

**Idle eviction (LRU + TTL)**. Once an instance is taken from the warm pool it becomes tenant property and is no longer the pool's to manage; the eviction discussed here targets two kinds of object: instances in the pool long unclaimed, and idle session-type sandboxes on the tenant side. The idle test **cannot look only at the wall clock**, or a session running a long compile (CPU busy, no requests) gets killed by mistake while a zombie session idling on a shell is kept. Usable signals:

- `cgroup` CPU-usage delta: read the difference of `usage_usec` in `cpu.stat` under the instance's `cgroup` directory (see 16.4 Lab); more reliable than a sampled average;
- File/IO deltas: `io.stat` and an mtime digest of key working directories;
- Connection activity: egress byte count, active socket count (whether a vsock/HTTP session is still up);
- Pressure Stall Information (PSI): the cgroup's `memory.pressure` describes how much the **tasks inside that sandbox** are stalled by memory reclamation/page faults; a rising `some` means it is itself thrashing under memory pressure—a reason to place it in the **evict/throttle-priority** queue (consistent with 16.4 using `memory.pressure` as an eviction trigger); but to judge whether it is "pressuring neighbors," you look at host-level or sibling-cgroup PSI and host load, not at its own `memory.pressure`.

Write the policy as `LRU (evict the longest inactive first) + TTL (hard cap, to guard against leaks when a signal fails) + hysteresis (don't evict one just woken)`, and use the "mis-eviction rate" defined in 16.1.1 as this policy's sole acceptance metric. The last point is often overlooked: **refill must be rate-limited**. Refilling 300 instances at once fires 300 requests to the image registry and API server in the same second and beats your own control plane to death—the agent-sandbox project's performance-tuning doc provides warm-pool refill shaping and API Priority and Fairness (APF) isolation config specifically for this; it is a wall every platform of this kind hits.

### 16.2.2 Snapshot Templates: Golden Snapshot + Diff

The cold-start path can be replaced wholesale by "snapshot + restore": run once up to "runtime ready" (end of segment ④), freeze the memory image and device state into a **golden snapshot**, and thereafter restore from the snapshot on every delivery. The critical path of a restore is one address-space setup plus on-demand page faults, so warm-restore latency's order of magnitude is set by "pages in place," not "kernel initialization" (snapshot/restore mechanics and the guest memory model are Chapter 9's responsibility; only orchestration is discussed here).

The correct structure under multi-tenancy is a **layered template**:

- **Golden base layer**: kernel + rootfs + a runtime with dependencies already imported. One copy exists on the host as `memfd`/page cache, and the unwritten pages of all instances share it; writes split off via CoW.
- **Diff snapshot layer**: stores only dirty pages relative to the base layer. Firecracker's differential snapshot relies on KVM's dirty-page tracking bitmap (dirty log); on restore only the pages of "this layer" need to be fetched.
- **Tenant data layer**: the workspace disk, carried separately on the CoW filesystem of Chapter 14.

This way the cost of "opening a new session for the same tenant" = mapping the shared base layer + applying a small diff, nearly decoupled from spec size. Two traps must be written into the design doc: (1) **snapshot reuse copies randomness, session tickets, and time state along with it**—if N instances restored from the same golden snapshot share one initialization entropy or one token, that is a cross-tenant incident (snapshot security traps are Chapter 9's responsibility); (2) **the diff layer must not span tenant template chains**, or one tenant's write path may land in another tenant's mapping.

### 16.2.3 Memory Overcommit: Balloon, Hotplug, and 'the Memory You Take Back'

Overcommit presumes the host can reclaim physical pages already given to the Guest. Three routes:

| Mechanism | Granularity & direction | Dependency | Main failure mode |
| --- | --- | --- | --- |
| `virtio-balloon` balloon driver | Page granularity, bidirectional (inflate/deflate) | Cooperation from the `virtio_balloon` driver inside the Guest | Completely ineffective if the Guest does not cooperate / the driver is disabled; reclamation lags, burst writes cause in-Guest OOM thrashing |
| `virtio-balloon` free page reporting | The Guest proactively reports free ranges; the host discards them via `madvise(MADV_DONTNEED)` (`MADV_REMOVE` on a shared memfd backend) | Kernel `CONFIG_PAGE_REPORTING`; a Linux Guest reports only free blocks ≥ 2 MiB, huge pages can be released only whole | Requires the Guest to keep returning memory to the allocator; when fragmented it fails to report 2 MiB blocks |
| `virtio-mem` memory hotplug | Block granularity (Firecracker default `block_size_mib=2`, `slot_size_mib=128`), bidirectional | Guest `CONFIG_VIRTIO_MEM`; x86_64 needs kernel ≥ 5.16, aarch64 ≥ 5.18 | Unplug requires the Guest to move all pages out of a block; memory fragmentation directly determines the success rate |
| KSM same-page merging | Anonymous pages of identical content merged into one write-protected page | `madvise(MADV_MERGEABLE)` registration + ksmd scanning | Cross-tenant is a side channel (see 16.2.4); scanning eats CPU |

A few selection judgments:

- **Prefer free page reporting over the traditional balloon.** The balloon asks the Guest to "give up" memory, which the Guest's allocator may not be willing to do; free page reporting merely `madvise`s away, on the host side, pages the Guest has already returned, without changing the Guest's allocation decisions—far less jitter. Firecracker offers `free_page_reporting` since v1.14.0 (that version also introduced memory hotplug via `virtio-mem`, PRs #5491/#5534; free page reporting is officially flagged as developer preview—stress-test it yourself before production).
- **`virtio-mem`'s value is "leave the ceiling to the guest, keep the baseline on the host"**: at boot give only baseline memory, hotplug in on burst and out when idle—naturally suited to "90-second lifetime but spiky peak memory" loads. Its protection model is stricter too: Firecracker cuts the hotpluggable region into slots, and unplugged regions can deny Guest access entirely (relying on `VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE`), keeping a malicious guest from touching unauthorized memory. In Kata Containers the corresponding switch is `enable_virtio_mem` (off by default; the template comment explicitly requires pairing it with `vm.overcommit_memory=1`).
- **Do not expect `virtio-balloon` to guarantee you against OOM.** Balloon reclamation is asynchronous and lagging; the last line of defense against OOM must be a host-side `cgroup` hard limit (`memory.max`) + host OOM-count alerting (the hard-constraint SLI of 16.1.1), plus admission: reject new instances when the memory watermark is below the safety line, rather than accepting them and dealing with it later.
- **Huge pages and overcommit undermine each other.** 2 MiB huge pages cut page-table metadata by an order of magnitude and reduce page-fault overhead, but turn "reclaim 4 KiB" into "must reclaim 2 MiB," directly lowering the attainable overcommit ratio. Highly isolated, heavily reused template loads (golden snapshots) usually suit huge pages better; strongly overcommitted mixed loads usually suit 4 KiB + free page reporting.

### 16.2.4 KSM's Side-Channel Taboo Under Multi-Tenancy

KSM entered the mainline in Linux 2.6.32. It works as follows: the application marks regions `MADV_MERGEABLE` with `madvise(2)`, and ksmd periodically scans the registered regions (`/sys/kernel/mm/ksm/{run,pages_to_scan,sleep_millisecs}`), replacing anonymous pages of identical content with one write-protected shared page that forks on copy-on-write. The kernel documentation states `run` defaults to 0 (it must be enabled explicitly) and provides `pages_shared`/`pages_sharing`/`pages_unshared`/`full_scans` and `/proc/<pid>/ksm_stat` for accounting the gain.

Its gain comes from "content-addressable sharing," and **"whether two are identical" is itself measurable**:

- **Write-timing probe.** Issue a write to a candidate page: if it has already merged with someone else's page, CoW is triggered and it is clearly slower; if not merged, it is an ordinary write. Thus "does my guessed byte sequence appear in someone else's memory" becomes a stopwatch reading.
- **Memory scraping and memory inference.** Suzaki et al. (EuroSec'11, *Memory Deduplication as a Threat to the Guest OS*) demonstrated a cross-VM attack: the attacker fills candidate content, waits for ksmd to merge, then unmaps and observes the change in available physical pages, thereby reading someone else's memory; they also demonstrated an inference attack that "sucks" someone else's page content into their own address space.
- **Co-residency detection.** Ristenpart et al. (ACM CCS 2009) used deduplication (memory/disk) as a co-residency oracle to decide whether a target is on the same physical machine as themselves; Zhang et al. (ACM CCS 2012) went further, mounting a cross-VM side channel once co-residency held, extracting the target's TLS private key.
- **Exploit primitivization.** Bosman et al. (IEEE S&P 2016, *Dedup Est Machina*) abstracted deduplication into composable read/write primitives, combined them with Rowhammer, and fully took over the Microsoft Edge process on fully-protected Windows 10—deduplication thereby escalated from "information leak" to "controlled write."
- **A CVE still unpatched.** CVE-2024-0564 (disclosed 2024-01-30) shows this is not a purely academic problem: the attacker maps `max_page_sharing` copies of a candidate page into their own address space, waits for ksmd to merge, then unmaps and times it—whether it merged with the victim's page, and whether that additionally produced ordinary physical pages, creates a reproducible difference in unmap timing, and the victim's page content is inferred out one slice at a time. It has **no upstream code fix**: Red Hat rated it low severity and WONTFIXed it in Bugzilla; the Debian security tracker still marks it unfixed even for sid, with the note "inherent design limitation, avoidable by not using KSM" (see the 16.5 post-mortem).

The platform-side conclusion is one hard rule:

> **Cross-tenant KSM is equivalent to handing every tenant a "does someone else's memory contain X" oracle—forbidden. Merging is allowed only between instances derived from the same tenant and same template, or KSM must simply be disabled.**

Two things to check in practice: (1) whether the host's `/sys/kernel/mm/ksm/run` is 1 and whether a `ksmtuned`-style service autostarts; (2) whether the VMM's memory backend quietly enabled merging—QEMU/KVM's `memory-backend-*,merge=on` is exactly calling `MADV_MERGEABLE` on the guest's behalf. If either is true, your multi-tenant isolation claim does not hold.

You can save memory without sharing content, and more safely:

| Means | What is shared | Requires identical content? | Cross-tenant safety |
| --- | --- | --- | --- |
| Page-cache sharing (same image file pages) | Read-only file pages | No (shared per file page, the kernel default already) | Safe, first choice |
| virtio-fs direct access (DAX) | Backend file pages mapped directly into the Guest | No | Safe, see Chapter 14 |
| Golden snapshot + CoW | The snapshot base layer | No | Safe (template chains must not cross tenants) |
| KSM | Any anonymous page content | Yes | **Cross-tenant taboo** |

### 16.2.5 Scale-to-Zero: Turning a 90-Second Lifetime into 90 Seconds Active + Zero Footprint

An average lifetime of 90 seconds means the great majority of instances are waiting for their next request, and during that wait they are pure cost. Scale-to-zero turns that "waiting period" from a compute resource into a storage object:

```d2
# Running → Idle → Snapshotting → Dormant state transitions
direction: down

R: Running
I: Idle
S: Snapshotting
D: Dormant\nSnapshot & Route Only

R -> I: "Idle Detected"
I -> S: "Pause vCPU\nWrite Dirty-Page Diff"
S -> D: "Destroy VMM\nKeep Route"
```

(Continuing the diagram) In the dormant state, a matched request restores it to running, or it is fully reclaimed when the TTL and billing policy expire.

```d2
# Dormant → Restoring → Running / Reaped recovery and reclamation
direction: down

D: Dormant\nSnapshot & Route Only
P: Restoring
R: Running
X: Reaped

D -> P: "Route Hit\nLook Up Snapshot"
P -> R: "envd Ready\nRebuild Session"
D -> X: "TTL Expired"
```

There are four engineering points along this chain:

1. **Routing must outlive the instance.** When a request arrives the instance does not exist; the ingress layer needs a `sandbox_id → snapshot location` directory and "waking up" buffering semantics (the request queues for a few seconds, rather than getting a 502).
2. **The post-restore world skips forward.** Wall-clock time jumps, all TCP sessions are void, file descriptors remain but kernel timers have already elapsed, credentials may have expired. Any logic that depends on "wall-clock continuity" (signature windows, lease renewal, heartbeat liveness) must be redone; credentials must be reissued through placeholder tokens (see Chapter 15).
3. **Snapshot storage and lifecycle are a real cost.** A dormant instance sitting in object storage is both a gain and a compliance burden: whose data, how long to keep it, can it be deleted.
4. **Wakeup storms.** A single scheduled task waking 5,000 dormant instances at once is more dangerous than 5,000 cold starts (the same base-layer pages are read in simultaneously); you must rate-limit and wake the most recently active first.

This is not theoretical design but the public behavior shape of current managed platforms (all of the below are public descriptions in each platform's docs; specific numbers per official docs): E2B provides sandbox pause/resume and snapshots, and supports "auto-wake on access to a dormant sandbox" (its `lifecycle` config carries `auto-resume` and TTL semantics); Modal uses Memory Snapshots to skip initialization work and compress cold start, and its Persistent Sandbox offers millisecond pause/resume; AWS Lambda SnapStart is the same idea in the shape of functions—the execution environment after initialization is snapshotted as a Firecracker MicroVM, and subsequent invocations restore from the snapshot. The three differ mainly in "who triggers dormancy" and "whether restore granularity is a function or a sandbox"; the mechanical skeleton matches the diagrams above.

As for **live state migration** (moving a VM to another host without downtime): the KVM side has the dirty-page bitmap interface needed for pre-copy/post-copy migration, but the whole chain (device state, network re-binding, memory convergence) is far more complex than restore-on-demand; for Agent sandboxes with a 90-second average lifetime the ROI is negative—the lifecycle itself is a natural relocation point; use it, don't patch around it.

## 16.3 Cloud-Native and Kubernetes Sandbox Orchestration

### 16.3.1 RuntimeClass: Making the Scheduler 'Know' Which Isolation You Want

`RuntimeClass` (`node.k8s.io/v1`) is itself only a mapping: a Pod names a class via `spec.runtimeClassName`, the class's `handler` field tells kubelet which registered container runtime to use, and the `scheduling` field binds node-selection constraints into the scheduler.

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc              # must match the runtime name in the node's containerd config
scheduling:
  nodeSelector:
    kubernetes.io/arch: amd64
    sandbox/runtime: gvisor
  tolerations:
  - key: sandbox/runtime
    operator: Equal
    value: gvisor
    effect: NoSchedule
```

Three mechanism points to note. First, the `handler`'s name must resolve on the node: the containerd CRI config must contain the corresponding `runtimes.<handler>` section (gVisor is `runtime_type = "io.containerd.runsc.v1"`, Kata is `io.containerd.kata.v2` or similar), or the Pod fails outright with `FailedCreatePodSandBox` / "runtime not found." Second, **kubelet does not know whether a node has KVM or `runsc` installed**: this is the single most-misused point of K8s in sandbox scenarios—all the scheduler sees are ordinary nodes. Heterogeneous isolation pools must be expressed by yourself via node labels + `RuntimeClass.scheduling` (or explicit `nodeSelector` + taint): "has `/dev/kvm`", "has `runsc` installed", "supports nested virtualization or is a bare-metal instance." Third, `runtimeClassName` is immutable after Pod creation; the runtime cannot be hot-switched—a sandbox already bound to `runc` will not become gVisor just because you want stronger isolation.

Organizing the three node pools for mixed placement:

| Pool | Node label / taint | RuntimeClass → handler | Good for | Density & latency characteristics |
| --- | --- | --- | --- | --- |
| General container pool | `sandbox/runtime=runc` | `runc` (default runtime) | Your own trusted builds, internal tools | Fastest startup, lowest overhead, weakest isolation (see Chapter 6) |
| User-space kernel pool | `sandbox/runtime=gvisor` | `gvisor` → `runsc` | Multi-tenant code snippets, data exploration | High density; slowdown obvious for syscall-heavy loads (see Chapter 7) |
| MicroVM pool | `sandbox/runtime=kata` + `/dev/kvm` | `kata-qemu` etc. | Untrusted code, full Linux toolchain | Needs KVM/bare metal; snapshot restore decides P99 (see Chapter 9) |

The real meaning of "mixed placement" is **one cluster, three cost tiers, three security claims**, and the choice must be made non-bypassable by callers: use admission policy (ValidatingAdmissionPolicy / OPA) to enforce "a Pod from an untrusted namespace must declare a non-`runc` runtimeClass," or someone will always dump untrusted code into the general pool to wait 300 ms less. The selection judgment itself belongs to Chapter 17's decision tree; this section only makes it orchestratable.

### 16.3.2 Node-Pool Isolation and Taint

```bash
# label the MicroVM pool and evict non-sandbox workloads
kubectl label node kvmmeta-01 sandbox/runtime=kata
kubectl taint node kvmmeta-01 sandbox/runtime=kata:NoSchedule
# only Pods with the matching toleration (usually injected by RuntimeClass.scheduling) may enter
kubectl get nodes -l sandbox/runtime=kata
```

At pool level you must also isolate three things: kernel and reboot cycle (the host kernel of a MicroVM pool is part of the escape surface—its version must be uniform and canary-able), control-plane visibility (put different pools in different node groups, to ease differentiated PDB/eviction policy), and the **neighbor assumption** (a MicroVM pool may assume its neighbors are VMs; a general container pool cannot).

### 16.3.3 agent-sandbox: Making the Sandbox Lifecycle a CRD

`kubernetes-sigs/agent-sandbox` (a project under SIG Apps) targets exactly this chapter's kind of load: single, stateful, singleton sandbox Pods that neither replicate statelessly like a Deployment nor need StatefulSet's ordinal semantics. It self-positions as a **sandbox orchestrator**: it hands the underlying isolation to the secure runtime specified by `RuntimeClass` and manages only the lifecycle itself. The CRD family:

| CRD | Group / version | Responsibility |
| --- | --- | --- |
| `Sandbox` | `agents.x-k8s.io/v1beta1` | A single stateful sandbox: stable identity, optional persistent volume, lifecycle (running/suspended/expiring) |
| `SandboxTemplate` | `extensions.agents.x-k8s.io/v1beta1` | A reusable blueprint (Pod template, volume templates, network policy, injection policy) |
| `SandboxWarmPool` | `extensions.agents.x-k8s.io/v1beta1` | Warm pool: `replicas` (can be taken over by HPA), refill and readiness grace |
| `SandboxClaim` | `extensions.agents.x-k8s.io/v1beta1` | A claim: bind a ready sandbox from the warm pool, with TTL and reclaim policy |

The lifecycle maps one-to-one onto this chapter's language: `SandboxWarmPool.spec.replicas` is the warm-pool watermark (corresponding to 16.2.1's $n^{*}$, drivable by HPA); `SandboxClaim`'s "binding" is exactly 16.2.1's "take an already-live instance from the pool," with the official docs quoting sub-second delivery on a warm-pool hit and 10–30 seconds on a miss; TTL is expressed by `shutdownTime` (an absolute expiry moment) and `shutdownPolicy` (`Delete`/`Retain`), with `ttlSecondsAfterFinished` on the Claim side too; reclamation is "on expiry tear down the Pod and Service first, then handle the object itself per policy"; the skeleton of scale-to-zero is provided by `operatingMode: Suspended` (terminate the Pod but keep the `Sandbox` object and volumes; on restore create a new Pod from the current `podTemplate` and remount the volumes).

Two fields embody the warm pool's real constraints and are worth copying into a design note:

- `SandboxWarmPool.spec.readinessGracePeriodSeconds` (default 300 s): a warm-pool member not ready within the timeout is judged stuck and replaced. Slow-boot runtimes (full MicroVM + large image) must relax this, or the pool falls into "build-kill-build-kill."
- `SandboxClaim.spec.env` and `SandboxClaim.spec.volumeClaimTemplates`: **once set, they force a cold start**, because warm-pool Pods are prebuilt under the template, and injecting env vars or adding volumes afterward can only rebuild the Pod. `SandboxTemplate.spec.envVarsInjectionPolicy` (default `Disallowed`) exists precisely to express this constraint as policy rather than an after-the-fact surprise. This kind of "flexibility you must give up to hit the warm pool" is the hidden cost of warm-pool design.

The network defaults are worth a word too: when `SandboxTemplate.spec.networkPolicy` is `Managed` (default) and no rules are supplied, the controller applies a strict default policy—inbound allows only the Sandbox Router, egress allows only the public internet and blocks RFC1918 internal addresses and the Instance Metadata Service (IMDS). This is a ready-made sample of landing Chapter 15's "egress is the boundary" into CRD defaults.

A complete `SandboxTemplate` example (structure referenced from that repo's README and `clients/python/agentic-sandbox-client/python-sandbox-template.yaml`):

```yaml
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata:
  name: python-runtime-template
  namespace: agent-sandbox-demo
spec:
  podTemplate:
    spec:
      runtimeClassName: gvisor          # switch to kata-qemu to move to the MicroVM pool
      automountServiceAccountToken: false   # the controller defaults this to false when created via a template
      nodeSelector:
        sandbox/runtime: gvisor
      tolerations:
      - key: sandbox/runtime
        operator: Equal
        value: gvisor
        effect: NoSchedule
      containers:
      - name: python-runtime
        image: registry.example.com/agent/python-runtime:2026-11
        ports:
        - containerPort: 8888
        readinessProbe:                 # the probe for segment ④ "runtime ready" lands here
          httpGet: { path: "/", port: 8888 }
          periodSeconds: 1
        resources:
          requests: { cpu: "250m", memory: "512Mi", ephemeral-storage: "512Mi" }
          limits:   { cpu: "1",     memory: "1Gi" }
      restartPolicy: OnFailure
  volumeClaimTemplates:
  - metadata: { name: workspace }
    spec:
      accessModes: [ReadWriteOnce]
      resources: { requests: { storage: 1Gi } }
  envVarsInjectionPolicy: Allowed       # injecting forces a cold start (see the constraint above)
  networkPolicyManagement: Managed      # default: inbound Router only, egress public-only and blocks the metadata service
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxWarmPool
metadata:
  name: python-warmpool
  namespace: agent-sandbox-demo
spec:
  replicas: 2                            # in production driven by HPA per the 16.2.1 watermark
  sandboxTemplateRef:
    name: python-runtime-template
  readinessGracePeriodSeconds: 120
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata:
  name: session-42
  namespace: agent-sandbox-demo
spec:
  warmPoolRef:
    name: python-warmpool
  lifecycle:
    shutdownTime: "2026-12-28T12:30:00Z" # TTL: on expiry, reclaim the Pod and Service
    shutdownPolicy: Delete
```

One sentence each on the neighboring projects: KubeVirt uses CRDs to bring **full virtual machines** (`VirtualMachine`/`VirtualMachineInstance`) into K8s orchestration, aimed at long-lived VMs and the VM-image ecosystem—much heavier than a "single-container sandbox"; Project Capsule (CNCF's multi-tenancy operator) governs tenants' boundaries at the API layer (namespace ownership, quotas, policy delivery), orthogonal to the execution boundary this chapter discusses; the two are complementary, not substitutes.

One last sobering truth: pushing 200 **sandbox-instance creations per second** straight at the API server is wrong; etcd writes and watch storms will make the control plane itself the P99 bottleneck. The viable division of labor is—let K8s manage low-frequency objects like "host pool + warm pool + templates," and route per-request bind/reclaim through a self-built data plane (or make the warm pool large enough that the per-request path basically produces no new API objects). agent-sandbox provides for this a controller-throughput benchmark, batch and sustained load-test tiers, multi-pool sharding, and an APF isolation checklist (see the repo's `docs/performance-tuning.md` and `docs/apf-insulation.md`); that documentation structure in itself says where the bottleneck lies.

## 16.4 Hands-On Lab

### Lab A: Building a cgroup Sandbox with `systemd-run`, and Observing PSI and CPU Throttling

**Environment**: Ubuntu 24.04 / Linux 6.8+, cgroup v2 unified hierarchy (`stat -fc %T /sys/fs/cgroup` outputs `cgroup2fs`), systemd ≥ 250, root required; install `stress-ng` with `apt install stress-ng`.

`systemd-run --unit` creates a **transient service** (asynchronous, observable); for a foreground scope that exits with the command, use `--scope`.

```bash
#!/usr/bin/env bash
# cgroup_psi_demo.sh —— resource limits + PSI/throttling observation
set -euo pipefail
UNIT=sbx-load.service
sudo systemctl reset-failed "${UNIT}" 2>/dev/null || true

# 1) apply limits: memory 256 MiB, CPU 50% (0.5 core), task count 64, IO weight reduced
sudo systemd-run --unit="${UNIT}" \
  -p MemoryMax=256M -p MemorySwapMax=0 \
  -p CPUQuota=50% -p TasksMax=64 -p IOWeight=10 \
  stress-ng --cpu 4 --timeout 20s

# 2) find its real cgroup path (do not hardcode the prefix)
CG=$(systemctl show "${UNIT}" --property=ControlGroup --value)
echo "cgroup: /sys/fs/cgroup${CG}"

# 3) observe: CPU throttling counters, memory events, cgroup-level PSI
cat "/sys/fs/cgroup${CG}/cpu.stat"
cat "/sys/fs/cgroup${CG}/memory.events"
cat "/sys/fs/cgroup${CG}/cpu.pressure"
cat "/sys/fs/cgroup${CG}/memory.pressure"

# 4) memory bomb: push 512 MiB into a 256 MiB limit, verify it is killed by the hard limit
set +e
sudo systemd-run --scope -p MemoryMax=128M -p MemorySwapMax=0 \
  stress-ng --vm 1 --vm-bytes 512M --vm-keep --timeout 10s
echo "oom demo exit=$?"
set -e
sudo dmesg | tail -n 5 || true   # you should see an oom-kill record
```

The key fields of `cpu.stat` and `memory.events`: `nr_periods` / `nr_throttled` / `throttled_usec` (how many times and for how long in total the CPU quota was throttled), `max` / `oom` / `oom_kill` (times `memory.max` was hit, and times a kill actually happened). The expected output shape is below—**the numbers are illustrative and vary with host core count and load; the format and field names are the kernel's real cgroup v2 interface**:

```text
cgroup: /sys/fs/cgroup/system.slice/sbx-load.service
usage_usec 9834127
user_usec 9610322
system_usec 223805
nr_periods 200
nr_throttled 194
throttled_usec 14208934
low 0
high 0
max 0
oom 0
oom_kill 0
some avg10=63.21 avg60=41.02 avg300=14.88 total=8213004
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
some avg10=0.00 avg60=0.00 avg300=0.00 total=0
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
```

How to read it ties directly to 16.2.1's idle test: `CPUQuota=50%` with `--cpu 4` makes `nr_throttled` true almost every period (`throttled_usec` climbing)—that is proof of "CPU under pressure," not a vague signal like "load average is high"; while the memory limit is unbroken, `memory.pressure`'s `full` is 0, and once the working set nears `memory.max`, `memory.pressure`'s `some`/`full` rise ahead of OOM—this is exactly why you make it an eviction trigger (the PSI mechanism is Chapter 3's responsibility). While at it, confirm whether this host secretly has KSM on:

```bash
cat /sys/kernel/mm/ksm/run            # 0 = not running (the correct answer for a multi-tenant host)
cat /sys/kernel/mm/ksm/pages_shared /sys/kernel/mm/ksm/pages_sharing
```

### Lab B: A gVisor `RuntimeClass` on a kind Cluster

**Environment**: a Linux host (gVisor needs Linux; kind runs in Docker, so on macOS you need a Linux machine). First install `runsc` and `containerd-shim-runsc-v1` on the **host** (official install script), then create the cluster:

```yaml
# kind-config.yaml —— mount the host's runsc binaries into the node and register the CRI runtime
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]
    runtime_type = "io.containerd.runsc.v1"
nodes:
- role: control-plane
  extraMounts:
  - hostPath: /usr/local/bin/runsc
    containerPath: /usr/local/bin/runsc
  - hostPath: /usr/local/bin/containerd-shim-runsc-v1
    containerPath: /usr/local/bin/containerd-shim-runsc-v1
```

```bash
set -euo pipefail
kind create cluster --name sbx-demo --config kind-config.yaml
kubectl apply -f - <<'EOF'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
EOF

# verify: the Pod lands on runsc
kubectl run sbx --image=alpine:3 --overrides='{"spec":{"runtimeClassName":"gvisor"}}' \
  --command -- sleep 3600
kubectl wait --for=condition=Ready pod/sbx --timeout=60s
kubectl get pod sbx -o jsonpath='{.spec.runtimeClassName}'; echo
kubectl exec sbx -- dmesg | head -3      # gVisor's boot banner appears, not the host kernel version
kubectl exec sbx -- sh -c 'ls /dev | wc -l'   # device-node count is far fewer than in an ordinary container
```

Expected: `runtimeClassName` echoes `gvisor`; `dmesg`'s first lines are gVisor Sentry's banner; the `/dev` entry count is far smaller than in an runc container (gVisor exposes only a controlled device set, see Chapter 7). If the slim image lacks `dmesg`, run `pgrep -af runsc` on the host to see the Sentry process for that Pod. Set `runtimeClassName` to an unregistered handler and you will see a `FailedCreatePodSandBox` with a "runtime not found"-type error—this is exactly the first failure mode cited in 16.3.1's warning that "the scheduler does not know node runtime capabilities." To validate a Kata pool on the same cluster you need `/dev/kvm`: a bare-metal host, or a cloud instance confirmed to support nested virtualization, then add the `kata-qemu` handler and taint per the Kata docs.

## 16.5 Incident Post-Mortem: Fifteen Years of the KSM Side Channel and CVE-2024-0564

**Background**. KSM is the gentlest memory-saver of the virtualization era: change no application, touch no Guest, and a scan yields 20% more memory. Precisely for that reason it long existed as "a background optimization ops leaves on by default" rather than being treated as a security decision.

**Timeline**.

- In 2009, Ristenpart et al. published their co-residency-oracle work at ACM CCS: using deduplication mechanisms (including memory dedup) to decide "is the target on my machine"; in 2012 Zhang et al., at the same conference, demonstrated a cross-VM side channel once co-residency held—extracting the target's TLS private key.
- In 2011, Suzaki et al. (EuroSec'11) gave a concrete attack against Linux KSM: memory scraping (fill candidate pages → wait for ksmd to merge → unmap → observe physical pages being returned) and memory inference, proving **guests on the same host can read each other's memory**.
- In 2016, Bosman et al. (IEEE S&P'16 *Dedup Est Machina*) abstracted the deduplication effect into composable read/write primitives and combined it with Rowhammer to take Edge end to end on fully-protected Windows 10—dedup escalated from "leak" to "controlled write."
- On 2024-01-30 CVE-2024-0564 was disclosed. The Red Hat and NVD descriptions point at one and the same exploitation path: the attacker maps `max_page_sharing` copies of a candidate page, waits for ksmd to merge, then uses the difference in unmap timing to judge whether its page merged with the victim's (whether it merged decides how many sharing links must be torn down and whether ordinary physical pages are additionally produced), and on that basis infers the victim's page content slice by slice. It is the first member of this side-channel family to get a CVE number, not a newly introduced kernel bug—upstream merged no code change for it (see "Fix" below).

**Root cause**. Two layers. Mechanism layer: content-addressable sharing turns "are these two pieces of memory equal" into a **timable, observable signal**, a signal that cannot be turned off while still delivering the merging gain—sharing is an oracle. Engineering layer: `max_page_sharing` is a performance knob set to bound reverse-mapping walk length (avoiding long-tail latency during swap/migration/NUMA balancing); it decides whether to keep merging by "how many times a page has already been shared," so "behavior changes past the cap" itself becomes a scale by which an attacker calibrates whether merging occurred—the performance knob became a timable probe this way. A kernel parameter reviewed for performance alone is a shift of the isolation boundary.

**Fix**. There is no "patch it" option here: upstream never merged any code change. In January 2024 the community discussed also counting "already fully shared pages" toward `max_page_sharing`, but that only moves where the timing difference appears; it cannot remove the signal itself. Distro handling confirms this—Red Hat rated it low severity and WONTFIXed it in Bugzilla (#2258514); the Debian tracker still marks it unfixed as of sid, the note being "Inherent design limitation, can be avoided by not using KSM." **In other words this CVE remains unpatched and cannot be fixed within KSM itself**: the sharing-degree cap bounds merge fan-in, while the discriminating signal the attacker wants comes from the timing of merging and reclamation; as long as cross-trust-domain merging exists, the signal exists. Only two reliable mitigations exist—set `/sys/kernel/mm/ksm/run` to 0 (and have the VMM memory backend not enable `merge=on`), or shrink the merge domain to instances derived from the same tenant and same template; tuning parameters like `max_page_sharing` only lowers exploitability and cannot close the channel. The vulnerability ledger must honestly note "mitigated, not fixed."

**Lessons** (drop straight into a checklist):

1. Any "content-addressed" sharing (memory/disk/compression dedup, edge-cache fingerprinting) must explicitly declare its **sharing domain**; cross-trust-domain sharing must be unlinkable, not "unlikely to collide by chance."
2. The platform must be able to **prove configuration**, not remember it: on the host `/sys/kernel/mm/ksm/run == 0`, no `ksmtuned` autostart, the VMM memory backend has not enabled `merge=on`—all three go into telemetry and compliance checks (see Chapter 18's host-side eBPF telemetry).
3. Performance knobs need an "isolation impact" column. `max_page_sharing`, the SMT toggle, huge pages, the CPU-quota period—all can open another channel while closing a long tail (the SMT/core-pinning trade-off is detailed in Chapter 20).
4. Memory savings must be converted to money as "price per GiB × reuse rate," then compared against cross-tenant risk. In most cases, page-cache sharing + golden-snapshot CoW (the 16.2.4 table) already captures most of KSM's gain without introducing any content channel at all—that is the correct answer.

## Architecture Trade-offs and Selection Recommendations

| Goal | Preferred means | Alternative | Do not do |
| --- | --- | --- | --- |
| Cold-start P99 < 800 ms | Warm pool (watermark set by $\lambda R$) | Golden-snapshot restore | "Speed up cold start" by swapping in a faster VMM/kernel while leaving out segment ④ |
| Cold-start P99 < 2 s, wide spec variance | Golden snapshot + diff + lazy restore | Warm pool sharded per template | One global warm pool serving all templates (hit rate diluted) |
| Per-host density (cost) | Free page reporting + `virtio-mem` | Balloon (last resort only) | Relying on the balloon to avoid OOM; cross-tenant KSM |
| Average lifetime ≪ session span | Scale-to-zero + wake routing | Keep-alive within the session (simple) | Only hard-killing by TTL, no wakeup (cliff in experience) |
| Strong isolation + high density | User-space kernel pool + read-only base-layer sharing | MicroVM + snapshot | Trading density with KSM/dedup |
| Orchestrability | K8s + `RuntimeClass` + agent-sandbox CRD | Self-built scheduler | Writing an API object per request (control plane saturates before the host does) |

Several clear conclusions:

- **Do adopt a warm pool**: as long as $\lambda R$ is not zero, the warm pool is the only means that pulls P99 into sub-second; but the watermark must be computed from the formula and a forecast, not fixed as a constant, and must come with rate-limited refill and mis-eviction-rate monitoring.
- **Do adopt scale-to-zero**: when average active time is only 10–20% of the session span, it is the single biggest win; but first write "the post-wake world skips forward" into the SDK contract, or in week one you will get incident tickets about expired credentials and heartbeat false-positives.
- **Do not trade density with KSM**: cross-tenant merging is an explicit taboo; even the gain within a tenant is usually covered by "read-only base-layer page-cache sharing + snapshot CoW," and the latter is far more controllable in reclamation behavior.
- **Do not push all sandbox orchestration into Kubernetes**: K8s is good for managing templates, warm pools, and node pools; the per-request hot path goes either through the pool or a self-built data plane. Express heterogeneous isolation with `RuntimeClass` + labels/taint, and seal off "untrusted load landing on `runc`" with admission policy.
- **Do not optimize without metrics**: if any of these holds—not separating warm/cold, averaging percentiles, closed-loop load testing—then your "optimization gain" is untrustworthy.

## Chapter Summary

- The core tension of a high-density platform is "latency bought ahead of time, density reclaimed after the fact, both competing for the same memory"; every technique is a redistribution of risk along that line.
- Metrics first: cold start must be decomposed and attributed across the five segments admission-scheduling / image-and-pages-in-place / kernel-or-snapshot-restore / runtime-ready / externality-injection; report metadata overhead (the VMM <5 MiB is the public reference; page tables and `cgroup` accounting are separate) paired with measured density; measure slowdown by dimension and family—numbers you did not self-measure carry no validity.
- The four methodology disciplines: percentiles cannot be merged by averaging, tag warm/cold into layers, control variables (NUMA/SMT/governor/kernel version), open-loop load to avoid coordinated omission.
- The warm-pool watermark is an inventory problem: $n^{*}=\lceil \lambda R + z\sqrt{\lambda R}\rceil$; cutting $R$ pays off more than adding $n$; evict using CPU/IO deltas + PSI + session activity, with the mis-eviction rate as the acceptance metric.
- For memory overcommit prefer "free page reporting / `virtio-mem`," the balloon only as last resort; huge pages and overcommit undermine each other; the OOM backstop is a host `cgroup` hard limit + admission, not the balloon.
- KSM is taboo under multi-tenancy: a fifteen-year research lineage (CCS'09 → EuroSec'11 → S&P'16) and CVE-2024-0564 show that "sharing is an oracle," and that performance knobs can silently shift the isolation boundary; the alternatives are page-cache sharing and snapshot CoW.
- The skeleton of scale-to-zero is idle-detection → snapshot → destroy → route-wake, and the public platforms (E2B, Modal, Lambda SnapStart) all take this shape; live cross-host migration is ROI-negative for short-lived sandboxes.
- On the Kubernetes side: `RuntimeClass` only decides "which runtime to use"; node capabilities must be expressed by yourself with labels and taints; agent-sandbox's `Sandbox`/`SandboxTemplate`/`SandboxWarmPool`/`SandboxClaim` turn the watermark, binding, TTL, and suspension into a declarative API, and fields like "injecting env/volumes forces a cold start" mark exactly where the warm pool's constraints lie.

**Next chapter preview**: The mechanisms and techniques are all in place, but a real project must answer one conjunctive question—can this code be compiled to Wasm, is a full Linux toolchain needed, does the host have KVM, is a GPU needed. Chapter 17 takes this chapter's metric references as input and gives a breakdown of five categories of AI Agent loads, a selection decision tree, a five-family matrix, and an architectural dissection of the mainstream managed platforms.

## Further Reading

- Agache et al., *Firecracker: Lightweight Virtualization for Serverless Applications*, NSDI 2020 — the original references for the density and boot metrics (<5 MiB, <125 ms, 150 microVM/s per host) and their measurement conditions.
- The `firecracker-microvm/firecracker` repo's `SPECIFICATION.md`, `docs/ballooning.md`, `docs/memory-hotplug.md`, `docs/snapshotting/` — the real semantics of the balloon and free page reporting, `virtio-mem`'s block/slot granularity and guest-kernel requirements, and the snapshot/restore limitations list.
- The Linux kernel doc `admin-guide/mm/ksm.html` — the `madvise(MADV_MERGEABLE)` model, `run`/`pages_to_scan`/`max_page_sharing` and the gain-accounting formula (`general_profit`), and why ksmd eats CPU.
- Ristenpart, Tromer, Shacham, Savage, *Hey, You, Get Off of My Cloud: Exploring Information Leakage in Third-party Compute Clouds*, ACM CCS 2009 — the founding work on dedup as a co-residency oracle, a must-read for multi-tenant isolation review.
- Zhang, Juels, Reiter, Ristenpart, *Cross-VM Side Channels and Their Use to Extract Private Keys*, ACM CCS 2012 — cross-VM extraction of TLS private keys once co-residency holds, upgrading the co-residency oracle into a real attack.
- Suzaki, Iijima, Yagi, Artho, *Memory Deduplication as a Threat to the Guest OS*, EuroSec 2011 — a minimally reproducible description of KSM memory-scraping and inference attacks.
- Bosman, Razavi, Bos, Giuffrida, *Dedup Est Machina*, IEEE S&P 2016 — primitivizing the dedup effect and combining it with Rowhammer into a full exploitation chain; understand how "leak" escalates into "controlled write."
- Gil Tene, *How NOT to Measure Latency* (public talk) — the best single source on coordinated omission and "percentiles cannot be averaged"; nearly all of 16.1.5's methodology traces back to it.
- The `kubernetes-sigs/agent-sandbox` repo's `docs/api.md`, `docs/performance-tuning.md`, `docs/apf-insulation.md`, and `examples/quickstart/` — CRD field semantics, controller throughput and warm-pool refill shaping, and ready-made engineering samples of API priority isolation.
- The gVisor docs `user_guide/install`, `user_guide/platforms`, and agent-sandbox's `examples/quickstart/gvisor.md` — the shortest path to register `runsc` into containerd and a `RuntimeClass` (for platform differences see Chapter 7).

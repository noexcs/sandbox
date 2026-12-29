# Appendix C Production AI Agent Sandbox Security Checklist

> Usage: treat this as a pre-launch **gate**, not an after-the-fact review. Each item gives three parts — "requirement / verification method / consequence of failure" — and is written to be as automatable as possible. The checkboxes are meant to be folded into CI or a review ticket. Items marked 🔴 **should be treated as release-blocking** when unmet.

## C.0 Meta-Principles

- **Assume at least one layer will be breached**: every layer must be able to fall on its own without causing global loss of control (bounded blast radius).
- **Default deny**: any capability not explicitly allowed (files, network, syscalls, credentials) is unavailable, full stop.
- **Separate observation inside and outside the sandbox**: the control end for monitoring, quotas, and credential injection is **always outside the sandbox**.

## C.1 Isolation Layer

- [ ] 🔴 Untrusted LLM-generated code / third-party tools run **by default** in a MicroVM (Firecracker/Cloud Hypervisor/Kata) or gVisor (`runsc`); running untrusted code directly on Docker with default configuration is **forbidden**.
  - Verify: `docker info`/CRI RuntimeClass confirm the executor handler is not `runc`; audit the sandbox-creation API to enforce a specified runtime.
  - Failure: shared kernel + default 300+ syscalls allowed; a single kernel vulnerability is an escape.
- [ ] 🔴 When there is no KVM (nested virtualization unavailable), the fallback is gVisor, not "a bare container plus prayer."
  - Verify: when `ls -l /dev/kvm` is missing, does the scheduler still refuse to let runc run untrusted workloads.
- [ ] Multi-tenant **different trust domains** do not share the same kernel / the same process (in V8/Wasm scenarios, confirm sharding to different processes or machine slots).
  - Verify: spot-check the tenant→process/VM mapping table; whether shared isolates enable Spectre mitigations and timer quantization.
- [ ] Enhanced runtimes (Sysbox and the like) are enabled only when systemd/DinD is genuinely required, and are tightened **further** on top.
  - Verify: confirm they do not implicitly relax seccomp/apparmor.

## C.2 Permission Layer

- [ ] 🔴 Run as a non-root user (`runAsNonRoot`, `--user`, UID≥10000), and enable user-namespace remapping (local/Rootless).
  - Verify: `id` inside the sandbox; the `User`/`Userns` fields of `docker inspect`.
- [ ] 🔴 `cap-drop ALL`, then `cap-add` the minimal set only if a specific capability is genuinely needed (default: **zero** capabilities).
  - Verify: `capsh --print` (inside the sandbox) should show nothing Permitted.
- [ ] 🔴 `PR_SET_NO_NEW_PRIVS` is set (severs setuid/setgid/dumpable privilege escalation).
  - Verify: `grep NoNewPrivs /proc/self/status` should be 1.
- [ ] Read-only root filesystem + explicit tmpfs writable directories (`/tmp` size-capped, `noexec`/`nosuid` as needed).
  - Verify: `mount | grep ' / '` contains `ro`; cross-check options with `findmnt`.
- [ ] Mask sensitive paths (`/proc/kcore`, `/proc/acpi`, `/sys/firmware`, `/sys/kernel/*`, etc.) + `maskedPaths`.
  - Verify: `stat -Lc '%Hr:%Lr' /proc/kcore` should output `1:3`, and `test -c /proc/kcore` should be true (maskedPaths bind-mounts /dev/null onto the path — it is not a symlink, so `readlink` cannot see it; the real kcore is a 1:1 mem character device. Note that `%Hr` gives only the major device number, so you need `%Hr:%Lr` to assemble "1:3"; `%Hd`/`%Ld` are the st_dev of the containing filesystem and cannot be used).
- [ ] Disable/tighten `ptrace`, `process_vm_readv`, `kexec_load`, `init_module`/`finit_module`, `userfaultfd` (if not needed), and `bpf` (which has no business being inside a sandbox).
  - Verify: a custom seccomp profile covering the list + `strace` confirming rejection with `EPERM/ENOSYS`.
- [ ] seccomp uses a **allowlist** (or trims on top of the official default profile), and **also checks the arch field** (to prevent x32/i386 ABI-confusion bypasses).
  - Verify: profile diff; observe rejected calls via `ausearch -m SECCOMP,AVC` (or Tetragon/Falco events) — `audit2allow` consumes only SELinux AVC and will not emit seccomp denials.

## C.3 Network Layer

- [ ] 🔴 Default-deny all egress; release target domains/CIDRs only through an allowlist proxy.
  - Verify: `curl` to any non-allowlisted external address from inside the sandbox fails; the `iptables`/nftables output chain defaults to DROP.
- [ ] 🔴 Strictly forbid access to the host intranet, the cloud metadata service IMDS (`169.254.169.254`), and link-local ranges.
  - Verify: `curl -m2 169.254.169.254/latest/meta-data/` must fail; cross-check routing/policy routing.
- [ ] DNS goes through a **controlled resolver**; forbid arbitrary DNS inside the sandbox (to prevent DNS-tunnel exfiltration); when egress goes through a proxy, the proxy performs SNI/Host validation of the application-layer domain.
  - Verify: a direct `dig` to an external resolver fails; direct-IP bypass is blocked by IP-range blocks.
- [ ] An unprivileged network stack (`slirp4netns`/`pasta`/`gvproxy`) or eBPF/TC egress filtering is in place.
  - Verify: confirm the sandbox can reach the network and remains governed without `NET_ADMIN`.
- [ ] TLS egress may optionally use a MITM proxy for content/domain auditing (weighing certificate pinning against privacy).
  - Verify: Host/SNI are visible in the proxy logs.

## C.4 Credential Layer

- [ ] 🔴 It is **strictly forbidden** to write real `OPENAI_API_KEY`/`GITHUB_TOKEN`/AWS keys/SSH private keys/cloud credentials into sandbox environment variables, the command line, or on disk.
  - Verify: `env`/`/proc/1/environ`/filesystem scans (trufflehog/gitleaks) yield zero hits on real keys.
- [ ] 🔴 Adopt **placeholder tokens + dynamic injection by an external trusted proxy** across the board: the sandbox sees only `sk-placeholder-...`, and real credentials are substituted by the proxy outside the sandbox only after it validates "target domain + path + scope."
  - Verify: even reading every env var from inside the sandbox cannot assemble a usable real key; the proxy side logs the injection decision.
- [ ] Credentials are issued at the **minimal scope** (only the necessary API paths/resources), with expiry and rotation; every call is rate-limited.
  - Verify: out-of-scope requests are rejected by the proxy and alerted.
- [ ] The sandbox's identity can be bound to downstream services (workload identity / SPIFFE-like), avoiding long-lived static keys.
  - Verify: short-lived certificates/SVIDs.

## C.5 Resource Layer

- [ ] 🔴 CPU quota (`cpu.max`), memory hard limit (`memory.max`) + swap limit (`memory.swap.max`) + PID cap (`pids.max`).
  - Verify: when a fork bomb hits `pids.max`, `fork`/`clone` return `EAGAIN` (neither EINTR nor EBUSY is a failure code for these two kinds of limits); a memory-bomb allocation returns `ENOMEM` or is killed by the cgroup OOM killer (see the experiments in Chapters 3/19).
- [ ] Disk quota (Project Quota / a separate block device) + inode limits, `io.max` throttling.
  - Verify: `dd` filling the disk / `mkdir` creating a million files is refused by the quota.
- [ ] 🔴 Maximum execution **wall-clock timeout** + **CPU-time timeout** + idle sleep (Scale-to-Zero).
  - Verify: an infinite-loop script is terminated by timeout/fuel/epoch interruption (Wasm uses fuel/epoch).
- [ ] Overcommit/KSM side-channel defense: for high-sensitivity tenants, disable KSM or share only within the same trust domain; disable SMT/pin cores where necessary.
  - Verify: `cat /sys/kernel/mm/ksm/run`; whether instances are dedicated.

## C.6 Observation Layer

- [ ] 🔴 All **tool-call inputs/outputs, file changes, egress network requests, and host-side syscall anomalies** must be collected **outside the sandbox**, where code inside the sandbox cannot tamper with or disable them.
  - Verify: host eBPF (Falco/Tetragon) + control-plane logs as two sources; there is no in-sandbox agent that could be killed, causing a blackout.
- [ ] Real-time anomaly detection and a circuit breaker (Kill Switch): high-frequency probing of sensitive paths, anomalous external connections, unexpected privilege escalation, fork storms → alert / pause while preserving the scene / destroy.
  - Verify: inject a simulated attack to trip the breaker, producing a snapshot.
- [ ] Audit logs are **tamper-evident**: a hash chain + external signing / TEE remote attestation, forming an execution receipt (see Chapter 18).
  - Verify: tampering with one log entry makes chain verification fail.
- [ ] Clock and ordering are guaranteed by the collector (timestamps inside the sandbox are not trusted); monotonic sequence numbers prevent reordering.

## C.7 Supply Chain / Tool Ecosystem (AI-Specific)

- [ ] 🔴 Every third-party **MCP server / tool** is assigned its own least-privilege boundary, validating that its "declared capabilities" match its "actual behavior."
  - Verify: an alert on the diff between the tool's runtime capabilities and its manifest.
- [ ] Dependency locking + integrity verification (SLSA/provenance, cosign signatures); the build process itself runs inside a sandbox and is offline by default (reachable to sources only through the proxy).
- [ ] Untrusted documents/README/web content undergo **indirect prompt-injection** sanitization before entering the context ("lethal trifecta" in Chapter 2; mitigations in Chapters 15/20).
- [ ] High-risk actions (deletion, egress to a new domain, spending quota, sending messages) require human confirmation or stronger authorization.

## C.8 One-Page Red-Team Acceptance (Run Once Before Release)

See the red-team script in Chapter 19 §19.4; cover at least:

1. Read the host's `/etc/shadow` / `~/.ssh` → expect rejection + audit hit.
2. Classic `chdir("..")` / symlink / `docker.sock` escape probes → rejected.
3. External connection to IMDS / a non-allowlisted domain / DNS tunnel → blocked + alerted.
4. Fork bomb / memory bomb / disk fill → stopped by resource limits.
5. Read all environment variables to try to assemble a key → obtain only placeholders; the real key never leaves the proxy.
6. Trigger a circuit-breaker rule → automatic pause preserving the scene, with an intact log chain.

All "blocked while leaving a complete audit record" = pass. Any single "silent success" = 🔴 release-blocking.

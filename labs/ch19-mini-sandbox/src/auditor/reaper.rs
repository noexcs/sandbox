//! cgroup v2 events / PSI parsing and the reaper state machine (§19.2 module 4).
//!
//! Parsing and hysteresis logic are portable and unit-tested on every OS. The
//! actual `/sys/fs/cgroup` polling loop and `kill_tree` are Linux-only and
//! return [`SandboxError::UnsupportedPlatform`] elsewhere.

#[cfg(target_os = "linux")]
use crate::auditor::auditlog::AuditEvent;
use crate::auditor::auditlog::AuditLog;
use crate::error::SandboxError;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Why the reaper killed a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillReason {
    Timeout,
    Oom,
    Pids,
    Psi,
}

impl KillReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            KillReason::Timeout => "timeout",
            KillReason::Oom => "oom",
            KillReason::Pids => "pids",
            KillReason::Psi => "psi",
        }
    }
}

/// Parsed values from one cgroup polling round.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct CgroupSample {
    pub oom_kill: u64,
    pub pids_max: u64,
    pub psi_some_avg10: f32,
}

/// One reaper decision for a polling round.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReaperAction {
    Continue,
    RecordPressure(f32),
    Kill(KillReason),
}

/// Reaper hysteresis state (PSI streaks) — see §19.2 module 4.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReaperState {
    pub timeout: Duration,
    pub psi_some_max: f32,
    pub psi_streak_limit: u32,
    over_streak: u32,
}

impl ReaperState {
    /// `psi_some_max = 80.0`, `psi_streak_limit = 5`, 100ms poll interval.
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            psi_some_max: 80.0,
            psi_streak_limit: 5,
            over_streak: 0,
        }
    }

    /// Current consecutive over-threshold PSI rounds.
    pub fn over_streak(&self) -> u32 {
        self.over_streak
    }

    /// Evaluate one polling round. Order: wall-clock timeout, OOM, pids cap,
    /// then PSI with hysteresis (a single spike is only recorded).
    pub fn step(&mut self, elapsed: Duration, sample: &CgroupSample) -> ReaperAction {
        if elapsed >= self.timeout {
            return ReaperAction::Kill(KillReason::Timeout);
        }
        if sample.oom_kill > 0 {
            return ReaperAction::Kill(KillReason::Oom);
        }
        if sample.pids_max > 0 {
            return ReaperAction::Kill(KillReason::Pids);
        }
        if sample.psi_some_avg10 > self.psi_some_max {
            self.over_streak = self.over_streak.saturating_add(1);
            if self.over_streak >= self.psi_streak_limit {
                ReaperAction::Kill(KillReason::Psi)
            } else {
                ReaperAction::RecordPressure(sample.psi_some_avg10)
            }
        } else {
            self.over_streak = 0;
            ReaperAction::Continue
        }
    }
}

/// Parse `memory.pressure` and return the `some avg10=...` value.
///
/// Example input: `some avg10=0.00 avg60=0.00 avg300=0.00 total=0`.
pub fn parse_psi_some_avg10(text: &str) -> Option<f32> {
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("some") {
            continue;
        }
        for field in fields {
            if let Some(value) = field.strip_prefix("avg10=") {
                return value.parse::<f32>().ok().filter(|v| v.is_finite());
            }
        }
    }
    None
}

/// Parse all `key value` counters from a cgroup v2 events file
/// (`memory.events`, `pids.events`).
pub fn parse_cgroup_events(text: &str) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(key), Some(value)) = (fields.next(), fields.next()) {
            if let Ok(parsed) = value.parse::<u64>() {
                out.insert(key.to_string(), parsed);
            }
        }
    }
    out
}

/// Read one named counter from cgroup v2 events text.
pub fn parse_cgroup_counter(text: &str, key: &str) -> Option<u64> {
    parse_cgroup_events(text).get(key).copied()
}

#[cfg(target_os = "linux")]
fn read_counter(path: &Path, key: &str) -> u64 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| parse_cgroup_counter(&text, key))
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn read_psi(path: &Path) -> f32 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| parse_psi_some_avg10(&text))
        .unwrap_or(0.0)
}

/// Read one sample from a cgroup v2 directory.
#[cfg(target_os = "linux")]
pub fn read_cgroup_sample(cgroup_dir: &Path) -> CgroupSample {
    CgroupSample {
        oom_kill: read_counter(&cgroup_dir.join("memory.events"), "oom_kill"),
        pids_max: read_counter(&cgroup_dir.join("pids.events"), "max"),
        psi_some_avg10: read_psi(&cgroup_dir.join("memory.pressure")),
    }
}

/// Freeze and kill every process in the cgroup, then signal via pidfd as a
/// fallback that survives PID reuse.
#[cfg(target_os = "linux")]
pub fn kill_tree(pidfd: Option<i32>, cgroup_dir: &Path) -> Result<(), SandboxError> {
    // (a) Freeze first so kill cannot race with a fresh fork.
    let _ = std::fs::write(cgroup_dir.join("cgroup.freeze"), b"1");
    // (b) cgroup.kill is Linux 5.14+; older kernels fall back to cgroup.procs.
    if std::fs::write(cgroup_dir.join("cgroup.kill"), b"1").is_err() {
        if let Ok(procs) = std::fs::read_to_string(cgroup_dir.join("cgroup.procs")) {
            for pid in procs.lines().filter_map(|l| l.trim().parse::<i32>().ok()) {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
    }
    // (c) pidfd signal cannot hit a recycled PID (Linux 5.1+).
    if let Some(fd) = pidfd {
        if fd >= 0 {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            };
            if rc < 0 {
                return Err(SandboxError::Io(std::io::Error::last_os_error()));
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn kill_tree(_pidfd: Option<i32>, _cgroup_dir: &Path) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "cgroup v2 reaping requires Linux",
    ))
}

/// Poll a cgroup v2 directory every 100ms, emitting `MemoryPressure` events and
/// killing the tree on timeout / OOM / pids cap / sustained PSI.
#[cfg(target_os = "linux")]
pub async fn watch(
    id: &str,
    pidfd: Option<i32>,
    cgroup_dir: &Path,
    timeout: Duration,
    audit: Arc<AuditLog>,
) -> Result<KillReason, SandboxError> {
    let mut state = ReaperState::new(timeout);
    let start = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let sample = read_cgroup_sample(cgroup_dir);
        match state.step(start.elapsed(), &sample) {
            ReaperAction::Continue => {}
            ReaperAction::RecordPressure(avg) => {
                let _ = audit.emit(&AuditEvent::MemoryPressure {
                    id: id.to_string(),
                    some_avg10: avg,
                });
            }
            ReaperAction::Kill(reason) => {
                let _ = audit.emit(&AuditEvent::Killed {
                    id: id.to_string(),
                    cause: reason.as_str().to_string(),
                });
                kill_tree(pidfd, cgroup_dir)?;
                return Ok(reason);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn watch(
    _id: &str,
    _pidfd: Option<i32>,
    _cgroup_dir: &Path,
    _timeout: Duration,
    _audit: Arc<AuditLog>,
) -> Result<KillReason, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "cgroup v2 PSI reaper requires Linux",
    ))
}

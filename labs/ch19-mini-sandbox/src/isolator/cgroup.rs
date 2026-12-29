//! cgroup v2 leaf group creation, limits, freezing, and removal (§19.2 module 1).
//!
//! The parent creates a dedicated leaf cgroup before moving the child into it
//! (v2 forbids processes in non-leaf groups) and writes the policy limits.

use crate::error::SandboxError;
use crate::policy::Policy;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

/// Parent directory under the cgroup v2 hierarchy.
pub const CGROUP_BASE: &str = "/sys/fs/cgroup/minisb";

/// cgroup v2 directory for a sandbox id.
pub fn cgroup_dir(name: &str) -> PathBuf {
    PathBuf::from(CGROUP_BASE).join(name)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::policy::validate::{parse_cpu_millis, parse_size};

    fn write_cgroup_file(dir: &Path, name: &str, value: &str) -> Result<(), SandboxError> {
        std::fs::write(dir.join(name), value).map_err(SandboxError::Io)
    }

    /// Create `/sys/fs/cgroup/minisb/<name>` and write cpu/memory/pids limits.
    pub fn prepare_cgroup(policy: &Policy) -> Result<PathBuf, SandboxError> {
        let dir = cgroup_dir(&policy.metadata.name);
        std::fs::create_dir_all(&dir).map_err(SandboxError::Io)?;

        let memory_bytes = parse_size(&policy.spec.limits.memory).ok_or_else(|| {
            SandboxError::InvalidState("invalid memory limit after validation".into())
        })?;
        write_cgroup_file(&dir, "memory.max", &memory_bytes.to_string())?;

        let cpu_millis = parse_cpu_millis(&policy.spec.limits.cpu).ok_or_else(|| {
            SandboxError::InvalidState("invalid cpu limit after validation".into())
        })?;
        // cpu.max = "$QUOTA $PERIOD" in microseconds; 1000 millicores = 1 core
        // = 100000us per 100ms period, so 1 millicore = 100us.
        let quota_us = cpu_millis.saturating_mul(100);
        write_cgroup_file(&dir, "cpu.max", &format!("{quota_us} 100000"))?;

        write_cgroup_file(&dir, "pids.max", &policy.spec.limits.pids.to_string())?;
        Ok(dir)
    }

    /// Move a pid into the leaf cgroup.
    pub fn move_pid(dir: &Path, pid: i32) -> Result<(), SandboxError> {
        write_cgroup_file(dir, "cgroup.procs", &pid.to_string())
    }

    /// Prepare the cgroup and move the freshly cloned child into it.
    pub fn setup_cgroup(policy: &Policy, pid: i32) -> Result<PathBuf, SandboxError> {
        let dir = prepare_cgroup(policy)?;
        move_pid(&dir, pid)?;
        Ok(dir)
    }

    /// Freeze (`true`) or thaw (`false`) every process in the cgroup.
    pub fn freeze(dir: &Path, frozen: bool) -> Result<(), SandboxError> {
        write_cgroup_file(dir, "cgroup.freeze", if frozen { "1" } else { "0" })
    }

    /// Remove the (now empty) leaf cgroup directory.
    pub fn remove_cgroup(dir: &Path) -> Result<(), SandboxError> {
        match std::fs::remove_dir(dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SandboxError::Io(e)),
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::{freeze, move_pid, prepare_cgroup, remove_cgroup, setup_cgroup};

#[cfg(not(target_os = "linux"))]
pub fn prepare_cgroup(_policy: &Policy) -> Result<PathBuf, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "cgroup v2 requires Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn move_pid(_dir: &PathBuf, _pid: i32) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "cgroup v2 requires Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn setup_cgroup(_policy: &Policy, _pid: i32) -> Result<PathBuf, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "cgroup v2 requires Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn freeze(_dir: &PathBuf, _frozen: bool) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "cgroup v2 requires Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn remove_cgroup(_dir: &PathBuf) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "cgroup v2 requires Linux",
    ))
}

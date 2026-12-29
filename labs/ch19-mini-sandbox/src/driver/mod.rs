//! Pluggable sandbox backends (§19.3): `SandboxDriver` contract and shared types.

pub mod firecracker;
pub mod process;
pub mod schedule;
pub mod wasmtime;

use crate::policy::{Backend, Policy};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Created,
    Running,
    Paused,
    Destroyed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle {
    pub id: String,
    pub backend: Backend,
    pub state: LifecycleState,
}

impl Handle {
    pub fn new(id: impl Into<String>, backend: Backend) -> Self {
        Self {
            id: id.into(),
            backend,
            state: LifecycleState::Created,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecReq {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
}

impl ExecReq {
    pub fn new(argv: Vec<String>) -> Self {
        Self {
            argv,
            env: Vec::new(),
            cwd: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExecOut {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// What a backend can deliver. `cold_start_us` values are published vendor
/// magnitude figures quoted in §19.3, not measurements from this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackendCaps {
    pub arbitrary_binary: bool,
    pub kernel_isolation: bool,
    pub memory_snapshot: bool,
    pub gpu: bool,
    pub cold_start_us: u64,
}

impl BackendCaps {
    /// Names of required capabilities missing from `have`.
    pub fn missing_in(&self, have: &BackendCaps) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.arbitrary_binary && !have.arbitrary_binary {
            missing.push("arbitrary_binary");
        }
        if self.kernel_isolation && !have.kernel_isolation {
            missing.push("kernel_isolation");
        }
        if self.memory_snapshot && !have.memory_snapshot {
            missing.push("memory_snapshot");
        }
        if self.gpu && !have.gpu {
            missing.push("gpu");
        }
        if self.cold_start_us > 0 && have.cold_start_us > self.cold_start_us {
            missing.push("cold_start_us");
        }
        missing
    }
}

#[async_trait::async_trait]
pub trait SandboxDriver: Send + Sync {
    /// Which backend this driver implements (used for explicit policy pinning).
    fn kind(&self) -> Backend;
    /// Capabilities this backend can deliver.
    fn capabilities(&self) -> BackendCaps;
    async fn create(&self, id: &str, policy: &Policy) -> anyhow::Result<Handle>;
    async fn start(&self, h: &Handle) -> anyhow::Result<()>;
    async fn pause(&self, h: &Handle) -> anyhow::Result<()>;
    async fn resume(&self, h: &Handle) -> anyhow::Result<()>;
    async fn snapshot(&self, h: &Handle, dst: &Path) -> anyhow::Result<()>;
    async fn restore(&self, id: &str, src: &Path) -> anyhow::Result<Handle>;
    async fn exec(&self, h: &Handle, cmd: &ExecReq) -> anyhow::Result<ExecOut>;
    async fn destroy(&self, h: &Handle) -> anyhow::Result<()>;
}

/// Locate an executable on `PATH` without spawning a shell.
pub fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(binary);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Best-effort SIGTERM for helper binaries started by the drivers.
#[cfg(unix)]
pub(crate) fn terminate_pid(pid: u32) {
    if pid > 0 {
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn terminate_pid(_pid: u32) {}

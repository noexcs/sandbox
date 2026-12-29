//! Module 1: namespace isolation (clone3), rootfs/pivot_root, cgroup v2.
//!
//! All Linux syscall code lives in the submodules behind
//! `#[cfg(target_os = "linux")]`; on other platforms the public entry points
//! return [`SandboxError::UnsupportedPlatform`].

pub mod cgroup;
pub mod child;
pub mod clone;
pub mod rootfs;

pub use clone::{spawn_sandbox, wait_pid};

use crate::error::SandboxError;
use crate::policy::{MountMode, NetworkMode, Policy};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowPath {
    pub guest: PathBuf,
    pub rw: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    pub target: PathBuf,
    pub host: PathBuf,
    pub writable: bool,
}

/// Everything the sandboxed child needs before `execve`.
#[derive(Debug, Clone)]
pub struct ChildCtx {
    pub id: String,
    pub rootfs: PathBuf,
    pub readonly_rootfs: bool,
    pub mounts: Vec<MountSpec>,
    pub masked_paths: Vec<PathBuf>,
    pub tmpfs: Vec<PathBuf>,
    pub fs_paths: Vec<AllowPath>,
    pub net_ports: Vec<u16>,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: PathBuf,
}

impl ChildCtx {
    /// Assemble the child context from a validated policy plus an explicit
    /// command/environment supplied by the driver.
    pub fn from_policy(policy: &Policy, argv: Vec<String>, env: Vec<(String, String)>) -> Self {
        let spec = &policy.spec;
        let mounts: Vec<MountSpec> = spec
            .mounts
            .iter()
            .map(|m| MountSpec {
                target: PathBuf::from(&m.target),
                host: PathBuf::from(&m.host),
                writable: matches!(m.mode, MountMode::Rw),
            })
            .collect();

        let mut fs_paths: Vec<AllowPath> = mounts
            .iter()
            .map(|m| AllowPath {
                guest: m.target.clone(),
                rw: m.writable,
            })
            .collect();
        for t in &spec.tmpfs {
            fs_paths.push(AllowPath {
                guest: PathBuf::from(t),
                rw: true,
            });
        }

        let mut net_ports: Vec<u16> = spec.network.egress.iter().map(|e| e.port).collect();
        if spec.network.mode == NetworkMode::Proxy {
            if let Some(listen) = &spec.network.proxy_listen {
                if let Ok(addr) = listen.parse::<std::net::SocketAddr>() {
                    // The sandbox must be able to reach the proxy itself; the
                    // policy comment in §19.1 calls this out explicitly.
                    net_ports.push(addr.port());
                }
            }
        }
        net_ports.sort_unstable();
        net_ports.dedup();

        Self {
            id: policy.metadata.name.clone(),
            rootfs: PathBuf::from(&spec.image.rootfs),
            readonly_rootfs: spec.image.readonly,
            mounts,
            masked_paths: spec.masked_paths.iter().map(PathBuf::from).collect(),
            tmpfs: spec.tmpfs.iter().map(PathBuf::from).collect(),
            fs_paths,
            net_ports,
            argv,
            env,
            cwd: PathBuf::from("/"),
        }
    }
}

/// Handle to a spawned sandbox process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxProcess {
    pub pid: i32,
    /// pidfd for race-free signalling; `-1` when unavailable.
    pub pidfd: i32,
    /// seccomp user-notification listener; caller must supervise it.
    pub notify_fd: i32,
}

impl SandboxProcess {
    /// Block until the sandboxed process exits and return its exit code
    /// (128 + signal when killed by a signal).
    pub fn wait(&self) -> Result<i32, SandboxError> {
        wait_pid(self.pid)
    }
}

/// Cgroup v2 directory for a sandbox id.
pub fn cgroup_dir(name: &str) -> PathBuf {
    cgroup::cgroup_dir(name)
}

/// Path helper used by tests/documentation.
pub fn guest_path(rootfs: &Path, target: &str) -> PathBuf {
    rootfs.join(target.trim_start_matches('/'))
}

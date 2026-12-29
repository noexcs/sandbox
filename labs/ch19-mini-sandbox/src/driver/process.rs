//! Backend 1: process-level isolation reusing the 19.2 modules.
//!
//! On Linux `create` prepares the cgroup, `start`/`exec` call
//! `spawn_sandbox` (clone3 + pivot_root + filters), and the parent supervises
//! the seccomp listener. On non-Linux hosts every lifecycle call fails with a
//! clear `UnsupportedPlatform` error from the underlying module.

use super::{BackendCaps, ExecOut, ExecReq, Handle, LifecycleState, SandboxDriver};
use crate::auditor::auditlog::AuditLog;
use crate::auditor::reaper;
use crate::error::SandboxError;
use crate::filters::seccomp;
use crate::isolator::{cgroup, spawn_sandbox, ChildCtx};
use crate::policy::{validate, Backend, Policy};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
struct ProcessEntry {
    policy: Option<Policy>,
    cgroup_dir: std::path::PathBuf,
    pid: Option<i32>,
    pidfd: Option<i32>,
    state: LifecycleState,
}

pub struct ProcessDriver {
    audit: Option<Arc<AuditLog>>,
    entries: Mutex<HashMap<String, ProcessEntry>>,
}

impl Default for ProcessDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessDriver {
    pub fn new() -> Self {
        Self {
            audit: None,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_audit(audit: Arc<AuditLog>) -> Self {
        Self {
            audit: Some(audit),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> anyhow::Result<std::sync::MutexGuard<'_, HashMap<String, ProcessEntry>>> {
        self.entries
            .lock()
            .map_err(|_| anyhow::anyhow!("process driver state lock poisoned"))
    }

    fn entry(&self, id: &str) -> anyhow::Result<ProcessEntry> {
        self.lock()?
            .get(id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown sandbox handle {id:?}"))
    }

    fn update_state(&self, id: &str, state: LifecycleState) -> anyhow::Result<()> {
        let mut map = self.lock()?;
        let entry = map
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("unknown sandbox handle {id:?}"))?;
        entry.state = state;
        Ok(())
    }

    fn spawn_supervisor(&self, id: &str, notify_fd: i32) {
        if notify_fd >= 0 {
            let audit = self.audit.clone();
            let id = id.to_string();
            tokio::spawn(async move {
                let _ = seccomp::supervise(notify_fd, id, audit).await;
            });
        }
    }
}

#[async_trait::async_trait]
impl SandboxDriver for ProcessDriver {
    fn kind(&self) -> Backend {
        Backend::Process
    }

    fn capabilities(&self) -> BackendCaps {
        BackendCaps {
            arbitrary_binary: true,
            kernel_isolation: false,
            memory_snapshot: false,
            gpu: false,
            // Quoted OS process-primitive cold start (< 10 ms), not a measurement.
            cold_start_us: 10_000,
        }
    }

    async fn create(&self, id: &str, policy: &Policy) -> anyhow::Result<Handle> {
        policy
            .validate()
            .map_err(|errs| anyhow::anyhow!("invalid policy: {}", validate::format_errors(&errs)))?;
        let dir = cgroup::prepare_cgroup(policy)?;
        let entry = ProcessEntry {
            policy: Some(policy.clone()),
            cgroup_dir: dir,
            pid: None,
            pidfd: None,
            state: LifecycleState::Created,
        };
        self.lock()?.insert(id.to_string(), entry);
        Ok(Handle::new(id, Backend::Process))
    }

    async fn start(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        let policy = entry
            .policy
            .clone()
            .ok_or_else(|| anyhow::anyhow!("handle {} has no policy; call create() first", h.id))?;
        let argv = policy.spec.runtime.command.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "process backend start requires runtime.command in the policy; use exec with an explicit command"
            )
        })?;
        let ctx = ChildCtx::from_policy(&policy, argv, Vec::new());
        let proc = spawn_sandbox(ctx, &policy)?;
        self.spawn_supervisor(&h.id, proc.notify_fd);
        // Reap in the background so the sandbox cannot outlive the handle as a
        // zombie; destroy() still kills the whole cgroup.
        tokio::spawn(async move {
            let _ = tokio::task::spawn_blocking(move || proc.wait()).await;
        });
        let mut map = self.lock()?;
        if let Some(e) = map.get_mut(&h.id) {
            e.pid = Some(proc.pid);
            e.pidfd = Some(proc.pidfd);
            e.state = LifecycleState::Running;
        }
        Ok(())
    }

    async fn pause(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        cgroup::freeze(&entry.cgroup_dir, true)?;
        self.update_state(&h.id, LifecycleState::Paused)
    }

    async fn resume(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        cgroup::freeze(&entry.cgroup_dir, false)?;
        self.update_state(&h.id, LifecycleState::Running)
    }

    async fn snapshot(&self, h: &Handle, dst: &Path) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        let pid = entry
            .pid
            .ok_or_else(|| anyhow::anyhow!("sandbox {} is not running", h.id))?;
        let criu = super::find_in_path("criu").ok_or_else(|| {
            anyhow::anyhow!(
                "criu binary not found in PATH; process backend snapshots require CRIU"
            )
        })?;
        std::fs::create_dir_all(dst)?;
        let status = std::process::Command::new(criu)
            .arg("dump")
            .arg("-t")
            .arg(pid.to_string())
            .arg("-D")
            .arg(dst)
            .arg("--shell-job")
            .status()
            .map_err(|e| anyhow::anyhow!("failed to run criu dump: {e}"))?;
        if !status.success() {
            anyhow::bail!("criu dump failed with status {status}");
        }
        Ok(())
    }

    async fn restore(&self, id: &str, src: &Path) -> anyhow::Result<Handle> {
        let criu = super::find_in_path("criu").ok_or_else(|| {
            anyhow::anyhow!(
                "criu binary not found in PATH; process backend restores require CRIU"
            )
        })?;
        if !src.is_dir() {
            anyhow::bail!("snapshot directory {} does not exist", src.display());
        }
        let status = std::process::Command::new(criu)
            .arg("restore")
            .arg("-D")
            .arg(src)
            .arg("--shell-job")
            .arg("--restore-detached")
            .status()
            .map_err(|e| anyhow::anyhow!("failed to run criu restore: {e}"))?;
        if !status.success() {
            anyhow::bail!("criu restore failed with status {status}");
        }
        self.lock()?.insert(
            id.to_string(),
            ProcessEntry {
                policy: None,
                cgroup_dir: cgroup::cgroup_dir(id),
                pid: None,
                pidfd: None,
                state: LifecycleState::Created,
            },
        );
        Ok(Handle::new(id, Backend::Process))
    }

    async fn exec(&self, h: &Handle, cmd: &ExecReq) -> anyhow::Result<ExecOut> {
        if cmd.argv.is_empty() {
            anyhow::bail!("exec requires a non-empty argv");
        }
        let entry = self.entry(&h.id)?;
        let policy = entry
            .policy
            .clone()
            .ok_or_else(|| anyhow::anyhow!("handle {} has no policy; call create() first", h.id))?;
        let mut ctx = ChildCtx::from_policy(&policy, cmd.argv.clone(), cmd.env.clone());
        if let Some(cwd) = &cmd.cwd {
            ctx.cwd = cwd.clone();
        }
        let proc = spawn_sandbox(ctx, &policy)?;
        self.spawn_supervisor(&h.id, proc.notify_fd);
        let code = tokio::task::spawn_blocking(move || proc.wait())
            .await
            .map_err(|e| anyhow::anyhow!("wait task failed: {e}"))??;
        // Process backend children inherit the parent's stdio, so captured
        // streams are empty; pass --audit/CLI output to observe them directly.
        Ok(ExecOut {
            code,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    async fn destroy(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        let kill_result = reaper::kill_tree(entry.pidfd, &entry.cgroup_dir);
        if let (Err(e), Some(pid)) = (&kill_result, entry.pid) {
            // Surface the real platform error unless a direct PID kill works.
            if !matches!(e, SandboxError::UnsupportedPlatform(_)) {
                return Err(anyhow::anyhow!("failed to kill tree: {e}"));
            }
            if pid > 0 {
                #[cfg(unix)]
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
        cgroup::remove_cgroup(&entry.cgroup_dir)?;
        let mut map = self.lock()?;
        if let Some(e) = map.get_mut(&h.id) {
            e.state = LifecycleState::Destroyed;
        }
        Ok(())
    }
}

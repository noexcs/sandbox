//! Backend 3: Wasmtime/WASI. Only runs Wasm modules (`arbitrary_binary=false`)
//! and delivers filesystem capabilities through WASI pre-opened directories.

use super::{BackendCaps, ExecOut, ExecReq, Handle, LifecycleState, SandboxDriver};
use crate::policy::{Backend, Policy};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone)]
struct WasmEntry {
    module: PathBuf,
    /// `(host_dir, guest_path)` pairs translated to `--dir host::guest`.
    preopens: Vec<(String, String)>,
    args: Vec<String>,
    timeout: Duration,
    pid: Option<u32>,
    state: LifecycleState,
}

pub struct WasmtimeDriver {
    entries: Mutex<HashMap<String, WasmEntry>>,
}

impl Default for WasmtimeDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl WasmtimeDriver {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> anyhow::Result<std::sync::MutexGuard<'_, HashMap<String, WasmEntry>>> {
        self.entries
            .lock()
            .map_err(|_| anyhow::anyhow!("wasmtime driver state lock poisoned"))
    }

    fn entry(&self, id: &str) -> anyhow::Result<WasmEntry> {
        self.lock()?
            .get(id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown wasmtime handle {id:?}"))
    }

    fn require_binary() -> anyhow::Result<PathBuf> {
        super::find_in_path("wasmtime").ok_or_else(|| {
            anyhow::anyhow!("wasmtime binary not found in PATH; install Wasmtime to use this backend")
        })
    }

    fn build_command(bin: &Path, entry: &WasmEntry, extra_args: &[String]) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("run");
        for (host, guest) in &entry.preopens {
            // Only directories named by the policy become WASI capabilities.
            cmd.arg("--dir").arg(format!("{host}::{guest}"));
        }
        cmd.arg(&entry.module);
        for arg in entry.args.iter().chain(extra_args.iter()) {
            cmd.arg(arg);
        }
        cmd
    }
}

#[async_trait::async_trait]
impl SandboxDriver for WasmtimeDriver {
    fn kind(&self) -> Backend {
        Backend::Wasmtime
    }

    fn capabilities(&self) -> BackendCaps {
        BackendCaps {
            arbitrary_binary: false,
            kernel_isolation: false,
            memory_snapshot: false,
            gpu: false,
            // Quoted Wasmtime engine start magnitude (~1 ms), not measured.
            cold_start_us: 1_000,
        }
    }

    async fn create(&self, id: &str, policy: &Policy) -> anyhow::Result<Handle> {
        Self::require_binary()?;
        let module = policy
            .spec
            .runtime
            .command
            .as_ref()
            .and_then(|argv| argv.first())
            .map(PathBuf::from)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "wasmtime backend requires runtime.command[0] to point to a .wasm module"
                )
            })?;
        if !module.is_file() {
            anyhow::bail!("wasm module {} does not exist", module.display());
        }
        if module.extension().and_then(|e| e.to_str()) != Some("wasm") {
            anyhow::bail!(
                "wasmtime backend only runs .wasm modules (got {})",
                module.display()
            );
        }
        let preopens: Vec<(String, String)> = policy
            .spec
            .mounts
            .iter()
            .map(|m| (m.host.clone(), m.target.clone()))
            .collect();
        let args = policy
            .spec
            .runtime
            .command
            .as_ref()
            .map(|argv| argv.iter().skip(1).cloned().collect())
            .unwrap_or_default();
        let timeout = Duration::from_secs(policy.spec.runtime.timeout_seconds.max(1));
        self.lock()?.insert(
            id.to_string(),
            WasmEntry {
                module,
                preopens,
                args,
                timeout,
                pid: None,
                state: LifecycleState::Created,
            },
        );
        Ok(Handle::new(id, Backend::Wasmtime))
    }

    async fn start(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        let bin = Self::require_binary()?;
        let mut cmd = Self::build_command(&bin, &entry, &[]);
        cmd.stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit());
        let child = cmd
            .spawn()
            .map_err(|e| anyhow::anyhow!("failed to spawn wasmtime: {e}"))?;
        if let Some(e) = self.lock()?.get_mut(&h.id) {
            e.pid = child.id();
            e.state = LifecycleState::Running;
        }
        Ok(())
    }

    async fn pause(&self, _h: &Handle) -> anyhow::Result<()> {
        anyhow::bail!("wasmtime backend does not support pause/resume")
    }

    async fn resume(&self, _h: &Handle) -> anyhow::Result<()> {
        anyhow::bail!("wasmtime backend does not support pause/resume")
    }

    async fn snapshot(&self, _h: &Handle, _dst: &Path) -> anyhow::Result<()> {
        anyhow::bail!("wasmtime backend does not support snapshot")
    }

    async fn restore(&self, _id: &str, _src: &Path) -> anyhow::Result<Handle> {
        anyhow::bail!("wasmtime backend does not support snapshot/restore")
    }

    async fn exec(&self, h: &Handle, cmd: &ExecReq) -> anyhow::Result<ExecOut> {
        let entry = self.entry(&h.id)?;
        let bin = Self::require_binary()?;
        let mut command = Self::build_command(&bin, &entry, &cmd.argv);
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in &cmd.env {
            command.env(k, v);
        }
        let output = tokio::time::timeout(entry.timeout, command.output())
            .await
            .map_err(|_| anyhow::anyhow!("wasmtime execution timed out after {:?}", entry.timeout))?
            .map_err(|e| anyhow::anyhow!("failed to run wasmtime: {e}"))?;
        Ok(ExecOut {
            code: output.status.code().unwrap_or(-1),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    async fn destroy(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        if let Some(pid) = entry.pid {
            super::terminate_pid(pid);
        }
        if let Some(e) = self.lock()?.get_mut(&h.id) {
            e.state = LifecycleState::Destroyed;
        }
        self.lock()?.remove(&h.id);
        Ok(())
    }
}

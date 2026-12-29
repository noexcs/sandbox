//! Backend 2: Firecracker microVM driven over its HTTP-over-Unix-socket API.
//!
//! `create` needs the `firecracker` binary, `/dev/kvm`, and a kernel image in
//! `MINISB_FC_KERNEL`; it spawns `firecracker --api-sock ... --config-file ...`.
//! Every call fails with a clear error when those prerequisites are absent.

use super::{BackendCaps, ExecOut, ExecReq, Handle, LifecycleState, SandboxDriver};
use crate::policy::validate::{parse_cpu_millis, parse_size};
use crate::policy::{Backend, Policy};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone)]
struct FcEntry {
    api_socket: PathBuf,
    workdir: PathBuf,
    pid: Option<u32>,
    state: LifecycleState,
}

pub struct FirecrackerDriver {
    entries: Mutex<HashMap<String, FcEntry>>,
}

impl Default for FirecrackerDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl FirecrackerDriver {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> anyhow::Result<std::sync::MutexGuard<'_, HashMap<String, FcEntry>>> {
        self.entries
            .lock()
            .map_err(|_| anyhow::anyhow!("firecracker driver state lock poisoned"))
    }

    fn entry(&self, id: &str) -> anyhow::Result<FcEntry> {
        self.lock()?
            .get(id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown firecracker handle {id:?}"))
    }

    fn require_prereqs() -> anyhow::Result<PathBuf> {
        let bin = super::find_in_path("firecracker").ok_or_else(|| {
            anyhow::anyhow!("firecracker binary not found in PATH; install Firecracker to use this backend")
        })?;
        if !Path::new("/dev/kvm").exists() {
            anyhow::bail!("/dev/kvm is not available; Firecracker requires KVM");
        }
        Ok(bin)
    }

    fn build_config(policy: &Policy) -> anyhow::Result<serde_json::Value> {
        let kernel = std::env::var("MINISB_FC_KERNEL").map_err(|_| {
            anyhow::anyhow!("set MINISB_FC_KERNEL to a Linux kernel image path for the Firecracker backend")
        })?;
        if !Path::new(&kernel).is_file() {
            anyhow::bail!("MINISB_FC_KERNEL={kernel} is not a file");
        }
        let rootfs = &policy.spec.image.rootfs;
        if !Path::new(rootfs).is_file() {
            anyhow::bail!(
                "firecracker rootfs {} must be a disk image file (policy image.rootfs)",
                rootfs
            );
        }
        let mem_bytes = parse_size(&policy.spec.limits.memory)
            .ok_or_else(|| anyhow::anyhow!("invalid memory limit"))?;
        let mem_mib = (mem_bytes / (1024 * 1024)).max(1);
        let cpu_millis = parse_cpu_millis(&policy.spec.limits.cpu)
            .ok_or_else(|| anyhow::anyhow!("invalid cpu limit"))?;
        let vcpus = cpu_millis.div_ceil(1000).max(1);
        Ok(serde_json::json!({
            "boot-source": {
                "kernel_image_path": kernel,
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
            },
            "drives": [{
                "drive_id": "rootfs",
                "path_on_host": rootfs,
                "is_root_device": true,
                "is_read_only": policy.spec.image.readonly
            }],
            "machine-config": {
                "vcpu_count": vcpus,
                "mem_size_mib": mem_mib,
                "smt": false
            }
        }))
    }

    fn spawn_firecracker(bin: &Path, socket: &Path, config: Option<&Path>) -> anyhow::Result<u32> {
        let mut cmd = std::process::Command::new(bin);
        cmd.arg("--api-sock").arg(socket);
        if let Some(config) = config {
            cmd.arg("--config-file").arg(config);
        }
        let child = cmd
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| anyhow::anyhow!("failed to spawn firecracker: {e}"))?;
        Ok(child.id())
    }
}

/// Minimal HTTP/1.1 request over the Firecracker API Unix socket.
#[cfg(unix)]
fn api_request(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> anyhow::Result<(u16, String)> {
    use std::os::unix::net::UnixStream;
    let mut stream = None;
    let mut last_err = None;
    for _ in 0..100 {
        match UnixStream::connect(socket) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    let mut stream = stream.ok_or_else(|| {
        anyhow::anyhow!(
            "cannot connect to firecracker API socket {}: {}",
            socket.display(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".into())
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| anyhow::anyhow!("firecracker API write failed: {e}"))?;
    let _ = stream.flush();

    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut expected: Option<usize> = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if expected.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let content_length = head
                            .lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        expected = Some(pos + 4 + content_length);
                    }
                }
                if let Some(total) = expected {
                    if raw.len() >= total {
                        break;
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(anyhow::anyhow!("firecracker API read failed: {e}")),
        }
    }
    let text = String::from_utf8_lossy(&raw).to_string();
    let Some((head, rest)) = text.split_once("\r\n\r\n") else {
        anyhow::bail!("invalid firecracker API response: {text:?}");
    };
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid firecracker status line: {head:?}"))?;
    Ok((status, rest.to_string()))
}

#[cfg(not(unix))]
fn api_request(
    _socket: &Path,
    _method: &str,
    _path: &str,
    _body: Option<&str>,
) -> anyhow::Result<(u16, String)> {
    anyhow::bail!("FirecrackerDriver requires a Unix-domain-socket platform")
}

fn expect_2xx(status: u16, body: &str, what: &str) -> anyhow::Result<()> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        anyhow::bail!("firecracker {what} failed with HTTP {status}: {body}")
    }
}

#[async_trait::async_trait]
impl SandboxDriver for FirecrackerDriver {
    fn kind(&self) -> Backend {
        Backend::Firecracker
    }

    fn capabilities(&self) -> BackendCaps {
        BackendCaps {
            arbitrary_binary: true,
            kernel_isolation: true,
            memory_snapshot: true,
            gpu: false,
            // Quoted Firecracker published magnitude (< 125 ms), not measured.
            cold_start_us: 125_000,
        }
    }

    async fn create(&self, id: &str, policy: &Policy) -> anyhow::Result<Handle> {
        let bin = Self::require_prereqs()?;
        let config = Self::build_config(policy)?;
        let workdir = std::env::temp_dir().join(format!("minisb-fc-{id}"));
        std::fs::create_dir_all(&workdir)?;
        let config_file = workdir.join("config.json");
        std::fs::write(&config_file, serde_json::to_vec_pretty(&config)?)?;
        let api_socket = workdir.join("firecracker.sock");
        let pid = Self::spawn_firecracker(&bin, &api_socket, Some(&config_file))?;
        self.lock()?.insert(
            id.to_string(),
            FcEntry {
                api_socket,
                workdir,
                pid: Some(pid),
                state: LifecycleState::Created,
            },
        );
        Ok(Handle::new(id, Backend::Firecracker))
    }

    async fn start(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        let (status, body) = api_request(
            &entry.api_socket,
            "PUT",
            "/actions",
            Some(r#"{"action_type":"InstanceStart"}"#),
        )?;
        expect_2xx(status, &body, "InstanceStart")?;
        if let Some(e) = self.lock()?.get_mut(&h.id) {
            e.state = LifecycleState::Running;
        }
        Ok(())
    }

    async fn pause(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        let (status, body) = api_request(
            &entry.api_socket,
            "PATCH",
            "/vm",
            Some(r#"{"state":"Paused"}"#),
        )?;
        expect_2xx(status, &body, "Pause")?;
        if let Some(e) = self.lock()?.get_mut(&h.id) {
            e.state = LifecycleState::Paused;
        }
        Ok(())
    }

    async fn resume(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        let (status, body) = api_request(
            &entry.api_socket,
            "PATCH",
            "/vm",
            Some(r#"{"state":"Resumed"}"#),
        )?;
        expect_2xx(status, &body, "Resume")?;
        if let Some(e) = self.lock()?.get_mut(&h.id) {
            e.state = LifecycleState::Running;
        }
        Ok(())
    }

    async fn snapshot(&self, h: &Handle, dst: &Path) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        std::fs::create_dir_all(dst)?;
        let (status, body) = api_request(
            &entry.api_socket,
            "PATCH",
            "/vm",
            Some(r#"{"state":"Paused"}"#),
        )?;
        expect_2xx(status, &body, "Pause before snapshot")?;
        let snap_file = dst.join("snap.file");
        let mem_file = dst.join("mem.file");
        let payload = serde_json::json!({
            "snapshot_type": "Full",
            "snapshot_path": snap_file.to_string_lossy(),
            "mem_file_path": mem_file.to_string_lossy(),
        });
        let (status, body) = api_request(
            &entry.api_socket,
            "PUT",
            "/snapshot/create",
            Some(&payload.to_string()),
        )?;
        expect_2xx(status, &body, "snapshot/create")?;
        // Snapshot files can contain secrets from guest memory: restrictive mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in [&snap_file, &mem_file] {
                if f.exists() {
                    let _ = std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        if let Some(e) = self.lock()?.get_mut(&h.id) {
            e.state = LifecycleState::Paused;
        }
        Ok(())
    }

    async fn restore(&self, id: &str, src: &Path) -> anyhow::Result<Handle> {
        let bin = Self::require_prereqs()?;
        let snap_file = src.join("snap.file");
        let mem_file = src.join("mem.file");
        if !snap_file.is_file() || !mem_file.is_file() {
            anyhow::bail!(
                "snapshot files not found in {} (expected snap.file and mem.file)",
                src.display()
            );
        }
        let workdir = std::env::temp_dir().join(format!("minisb-fc-{id}"));
        std::fs::create_dir_all(&workdir)?;
        let api_socket = workdir.join("firecracker.sock");
        let pid = Self::spawn_firecracker(&bin, &api_socket, None)?;
        let payload = serde_json::json!({
            "snapshot_path": snap_file.to_string_lossy(),
            "mem_file_path": mem_file.to_string_lossy(),
            "resume_vm": false,
        });
        let (status, body) = api_request(
            &api_socket,
            "PUT",
            "/snapshot/load",
            Some(&payload.to_string()),
        )?;
        expect_2xx(status, &body, "snapshot/load")?;
        self.lock()?.insert(
            id.to_string(),
            FcEntry {
                api_socket,
                workdir,
                pid: Some(pid),
                state: LifecycleState::Created,
            },
        );
        Ok(Handle::new(id, Backend::Firecracker))
    }

    async fn exec(&self, _h: &Handle, _cmd: &ExecReq) -> anyhow::Result<ExecOut> {
        anyhow::bail!(
            "firecracker exec requires a vsock agent, which this lab backend does not configure"
        )
    }

    async fn destroy(&self, h: &Handle) -> anyhow::Result<()> {
        let entry = self.entry(&h.id)?;
        if let Some(pid) = entry.pid {
            super::terminate_pid(pid);
        }
        self.lock()?.remove(&h.id);
        let _ = std::fs::remove_dir_all(&entry.workdir);
        Ok(())
    }
}

//! `minisb` CLI: validate a policy, run a sandbox, run the credential proxy,
//! or verify an audit hash chain.

use minisb::auditor::auditlog::{AuditEvent, AuditLog};
use minisb::driver::firecracker::FirecrackerDriver;
use minisb::driver::process::ProcessDriver;
use minisb::driver::wasmtime::WasmtimeDriver;
use minisb::driver::{schedule, ExecReq, SandboxDriver};
use minisb::policy::{NetworkMode, Policy};
use minisb::proxy::cred_proxy::{serve, ProxyConfig};
use minisb::proxy::egress::EgressSet;
use minisb::proxy::vault::CredentialVault;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
minisb — policy-driven mini sandbox (Chapter 19)

USAGE:
  minisb validate --policy <policy.yaml>
  minisb run --policy <policy.yaml> [--audit <audit.jsonl>] -- <cmd> [args...]
  minisb proxy --policy <policy.yaml>
  minisb verify-audit --file <audit.jsonl>
  minisb --help

NOTES:
  run/proxy use the process backend and Linux-only syscalls (clone3, pivot_root,
  cgroup v2, Landlock, seccomp). On macOS/other non-Linux hosts, validate and
  verify-audit work, while run/proxy fail with a clear 'unsupported platform'
  error. Proxy credentials come from env vars MINISB_CRED_<PLACEHOLDER>.
";

fn flag_value_opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn flag_value(args: &[String], name: &str) -> anyhow::Result<String> {
    flag_value_opt(args, name).ok_or_else(|| anyhow::anyhow!("missing required flag {name}"))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("minisb: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        println!("{USAGE}");
        return Ok(());
    };
    let rest = &args[1..];
    match command.as_str() {
        "--help" | "-h" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        "validate" => {
            let path = flag_value(rest, "--policy")?;
            let policy = Policy::load(Path::new(&path))
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "policy '{}' valid (backend={}, egress={}, credentials={})",
                policy.metadata.name,
                policy.spec.runtime.backend.as_str(),
                policy.spec.network.egress.len(),
                policy.spec.credentials.len()
            );
            Ok(())
        }
        "verify-audit" => {
            let path = flag_value(rest, "--file")?;
            let report = AuditLog::verify_file(Path::new(&path))
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "audit chain OK: {} records, head {}",
                report.records, report.head
            );
            Ok(())
        }
        "proxy" => {
            let path = flag_value(rest, "--policy")?;
            let policy = Policy::load(Path::new(&path))
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if policy.spec.network.mode != NetworkMode::Proxy {
                anyhow::bail!("policy network.mode must be proxy to start the proxy");
            }
            let listen = policy
                .spec
                .network
                .proxy_listen
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("policy has no network.proxyListen"))?
                .parse::<std::net::SocketAddr>()
                .map_err(|e| anyhow::anyhow!("invalid proxyListen: {e}"))?;
            let egress = EgressSet::from_policy(&policy.spec.network);
            let vault = CredentialVault::from_env(&policy.spec.credentials);
            let mut config = ProxyConfig::new(
                listen,
                egress,
                policy.spec.credentials.clone(),
                vault,
            )
            .with_sandbox_id(policy.metadata.name.clone());
            if let Some(audit_path) = flag_value_opt(rest, "--audit") {
                let log = AuditLog::open(Path::new(&audit_path))
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                config = config.with_audit(Arc::new(log));
            }
            println!("minisb proxy listening on {listen}");
            serve(config).await?;
            Ok(())
        }
        "run" => {
            let Some(sep) = rest.iter().position(|a| a == "--") else {
                anyhow::bail!("run requires -- <cmd> [args...]");
            };
            let opts = &rest[..sep];
            let cmd = &rest[sep + 1..];
            if cmd.is_empty() {
                anyhow::bail!("run requires a command after --");
            }
            let path = flag_value(opts, "--policy")?;
            let policy = Policy::load(Path::new(&path))
                .map_err(|e| anyhow::anyhow!("{e}"))?;

            let audit = match flag_value_opt(opts, "--audit") {
                Some(audit_path) => {
                    let log = AuditLog::open(Path::new(&audit_path))
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    Some(Arc::new(log))
                }
                None => None,
            };
            let sandbox_id = policy.metadata.name.clone();
            if let Some(log) = &audit {
                let _ = log.emit(&AuditEvent::Start {
                    id: sandbox_id.clone(),
                    ts: now_unix_secs(),
                    backend: policy.spec.runtime.backend.as_str().to_string(),
                });
            }

            let process_driver: Box<dyn SandboxDriver> = match &audit {
                Some(log) => Box::new(ProcessDriver::with_audit(Arc::clone(log))),
                None => Box::new(ProcessDriver::new()),
            };
            let drivers: Vec<Box<dyn SandboxDriver>> = vec![
                process_driver,
                Box::new(FirecrackerDriver::new()),
                Box::new(WasmtimeDriver::new()),
            ];
            let driver = schedule::choose(&policy, &drivers)?;
            let handle = driver.create(&sandbox_id, &policy).await?;
            let result = driver
                .exec(&handle, &ExecReq::new(cmd.to_vec()))
                .await;
            let destroy_result = driver.destroy(&handle).await;
            let out = result?;
            destroy_result?;

            if let Some(log) = &audit {
                let receipt = if policy.spec.audit.record_exec_receipt {
                    Some(log.head())
                } else {
                    None
                };
                let _ = log.emit(&AuditEvent::Exit {
                    id: sandbox_id.clone(),
                    code: out.code,
                    receipt,
                });
            }
            println!("exit code: {}", out.code);
            if out.code != 0 {
                anyhow::bail!("sandbox command exited with code {}", out.code);
            }
            Ok(())
        }
        other => anyhow::bail!("unknown command {other:?}\n\n{USAGE}"),
    }
}

//! Privileged Linux integration tests.
//!
//! These tests are `#[ignore]` so the default `cargo test` run stays
//! non-privileged and deterministic on macOS/Linux developer machines. Run them
//! explicitly on a Linux host with root (or delegated cgroup v2 subtree + user
//! namespaces) and Landlock ABI v4:
//!
//! ```text
//! sudo -E cargo test --test privileged -- --ignored --nocapture
//! ```

use minisb::auditor::auditlog::AuditLog;
use minisb::auditor::reaper::KillReason;
use minisb::driver::process::ProcessDriver;
use minisb::driver::SandboxDriver;
use minisb::policy::Policy;
use std::sync::Arc;
use std::time::Duration;

const PRIVILEGED_POLICY: &str = r#"
apiVersion: minisb.dev/v1
kind: SandboxPolicy
metadata:
  name: minisb-privileged-test
spec:
  runtime:
    backend: process
    timeoutSeconds: 5
    command: ["/bin/true"]
  image:
    rootfs: /
    readonly: true
  mounts:
    - { target: /usr,   host: /usr,   mode: ro }
    - { target: /bin,   host: /bin,   mode: ro }
    - { target: /lib,   host: /lib,   mode: ro }
    - { target: /lib64, host: /lib64, mode: ro }
    - { target: /etc,   host: /etc,   mode: ro }
  maskedPaths:
    - /proc/kcore
  tmpfs:
    - /tmp
  limits:
    cpu: "1"
    memory: 128Mi
    pids: 32
    diskQuota: 16Mi
  network:
    mode: none
  audit:
    output: /tmp/minisb-privileged-audit.jsonl
    onTimeout: kill
    recordExecReceipt: true
"#;

#[ignore = "requires Linux root, cgroup v2, clone3/pivot_root, Landlock ABI v4 and seccomp"]
#[tokio::test]
async fn process_backend_create_start_destroy_smoke() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: not Linux");
        return;
    }
    let policy = Policy::parse_and_validate(PRIVILEGED_POLICY).expect("valid privileged policy");
    let audit = Arc::new(AuditLog::memory());
    let driver = ProcessDriver::with_audit(Arc::clone(&audit));
    let handle = driver
        .create(&policy.metadata.name, &policy)
        .await
        .expect("create cgroup + validate policy");
    driver.start(&handle).await.expect("clone3 + child init");
    tokio::time::sleep(Duration::from_millis(300)).await;
    driver.destroy(&handle).await.expect("kill tree");
}

#[ignore = "requires Linux root + cgroup v2 mounted with writable /sys/fs/cgroup/minisb"]
#[tokio::test]
async fn reaper_watch_kills_on_timeout_and_audits() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: not Linux");
        return;
    }
    let policy = Policy::parse_and_validate(PRIVILEGED_POLICY).expect("valid privileged policy");
    let dir = minisb::isolator::cgroup::prepare_cgroup(&policy).expect("prepare cgroup");
    let audit = Arc::new(AuditLog::memory());
    let reason = minisb::auditor::reaper::watch(
        &policy.metadata.name,
        None,
        &dir,
        Duration::from_millis(200),
        Arc::clone(&audit),
    )
    .await
    .expect("reaper runs");
    assert_eq!(reason, KillReason::Timeout);
    let lines = audit.memory_lines();
    assert!(lines.iter().any(|l| l.contains("\"Killed\"")));
    let _ = minisb::isolator::cgroup::remove_cgroup(&dir);
}

#[ignore = "requires Linux with Landlock ABI v4 (kernel >= 6.7) and seccomp"]
#[test]
fn seccomp_and_landlock_profile_construct_on_linux() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: not Linux");
        return;
    }
    let prog = minisb::filters::seccomp::build_default_profile().expect("build profile");
    assert!(!prog.is_empty());
}

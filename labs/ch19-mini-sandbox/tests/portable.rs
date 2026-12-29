//! Portable, non-privileged tests. These run on macOS and Linux alike.

use minisb::auditor::auditlog::{verify_lines, AuditError, AuditEvent, AuditLog, GENESIS};
use minisb::auditor::reaper::{
    parse_cgroup_counter, parse_cgroup_events, parse_psi_some_avg10, CgroupSample, KillReason,
    ReaperAction, ReaperState,
};
use minisb::driver::firecracker::FirecrackerDriver;
use minisb::driver::process::ProcessDriver;
use minisb::driver::schedule;
use minisb::driver::wasmtime::WasmtimeDriver;
use minisb::driver::SandboxDriver;
use minisb::filters::seccomp;
use minisb::policy::validate::PolicyError;
use minisb::policy::Policy;
use minisb::proxy::cred_proxy::substitute_placeholders;
use minisb::proxy::egress::{
    host_matches_suffix, is_forbidden_ip, parse_host_port, parse_url, EgressError, EgressSet,
    HostPort,
};
use minisb::proxy::http::{
    parse_header_lines, parse_request_line, parse_status_line, request_framing,
    response_framing, BodyFraming, Header, HttpError,
};
use minisb::proxy::vault::{env_var_name, CredentialVault, VaultError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

fn sample_policy_text() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policies/code-agent.yaml");
    std::fs::read_to_string(path).expect("sample policy readable")
}

fn sample_policy() -> Policy {
    Policy::parse_and_validate(&sample_policy_text()).expect("sample policy valid")
}

fn validate_errs(yaml: &str) -> Vec<PolicyError> {
    let policy = Policy::from_yaml_str(yaml).expect("yaml parses structurally");
    policy.validate().expect_err("policy must be rejected")
}

fn replace_once(yaml: &str, from: &str, to: &str) -> String {
    assert!(yaml.contains(from), "fixture missing {from:?}");
    yaml.replacen(from, to, 1)
}

// ---------------------------------------------------------------- policy ----

#[test]
fn sample_policy_parses_and_validates() {
    let p = sample_policy();
    assert_eq!(p.metadata.name, "code-agent-run-42");
    assert_eq!(p.spec.mounts.len(), 3);
    assert_eq!(p.spec.limits.pids, 128);
    assert_eq!(p.spec.network.egress.len(), 2);
    assert_eq!(p.spec.credentials.len(), 1);
    assert_eq!(p.spec.credentials[0].match_rule.host_suffix, "pypi.org");
    assert_eq!(p.spec.network.proxy_listen.as_deref(), Some("10.220.0.1:18080"));
}

#[test]
fn policy_rejects_relative_and_noncanonical_mount_paths() {
    let base = sample_policy_text();
    let rel = replace_once(&base, "host: /srv/jobs/42/code", "host: srv/jobs/42/code");
    assert!(validate_errs(&rel)
        .iter()
        .any(|e| matches!(e, PolicyError::RelativeHostPath(_))));

    let dotdot = replace_once(
        &base,
        "host: /srv/jobs/42/code",
        "host: /srv/jobs/42/../escape",
    );
    assert!(validate_errs(&dotdot)
        .iter()
        .any(|e| matches!(e, PolicyError::NonCanonicalHostPath(_))));

    let target_rel = replace_once(&base, "target: /workspace", "target: workspace");
    assert!(validate_errs(&target_rel)
        .iter()
        .any(|e| matches!(e, PolicyError::RelativeTargetPath(_))));
}

#[test]
fn policy_rejects_overlapping_mounts_with_different_modes() {
    let base = sample_policy_text();
    let yaml = replace_once(
        &base,
        "    - { target: /usr,        host: /var/lib/minisb/rootfs/debian-slim-12/usr, mode: ro }",
        "    - { target: /usr,        host: /var/lib/minisb/rootfs/debian-slim-12/usr, mode: ro }\n    - { target: /usr-local,  host: /var/lib/minisb/rootfs/debian-slim-12/usr/local, mode: rw }",
    );
    let errs = validate_errs(&yaml);
    assert!(errs
        .iter()
        .any(|e| matches!(e, PolicyError::OverlappingMounts { .. })));
}

#[test]
fn policy_rejects_limits_over_engine_ceiling() {
    let base = sample_policy_text();
    let huge_pids = replace_once(&base, "pids: 128", "pids: 100000");
    assert!(validate_errs(&huge_pids)
        .iter()
        .any(|e| matches!(e, PolicyError::ExceedsCeiling { field: "pids", .. })));

    let huge_mem = replace_once(&base, "memory: 512Mi", "memory: 1Ti");
    assert!(validate_errs(&huge_mem)
        .iter()
        .any(|e| matches!(e, PolicyError::ExceedsCeiling { field: "memory", .. })));

    let bad_cpu = replace_once(&base, "cpu: \"2\"", "cpu: \"zero\"");
    assert!(validate_errs(&bad_cpu)
        .iter()
        .any(|e| matches!(e, PolicyError::InvalidLimit { field: "cpu", .. })));
}

#[test]
fn policy_rejects_unreachable_credential_and_missing_proxy_mode() {
    let base = sample_policy_text();
    let unreachable = replace_once(&base, "hostSuffix: pypi.org", "hostSuffix: example.com");
    assert!(validate_errs(&unreachable)
        .iter()
        .any(|e| matches!(e, PolicyError::UnreachableCredential(_))));

    // mode: none with any egress is rejected; credentials also require proxy.
    let mut p = sample_policy();
    p.spec.network.mode = minisb::policy::NetworkMode::None;
    let errs = p.validate().expect_err("mode none must reject");
    assert!(errs
        .iter()
        .any(|e| matches!(e, PolicyError::EgressWithModeNone)));
    assert!(errs
        .iter()
        .any(|e| matches!(e, PolicyError::CredentialsWithoutProxy(_))));
}

#[test]
fn policy_rejects_loopback_proxy_listen_and_bad_placeholder() {
    let base = sample_policy_text();
    let loopback = replace_once(
        &base,
        "proxyListen: 10.220.0.1:18080",
        "proxyListen: 127.0.0.1:18080",
    );
    assert!(validate_errs(&loopback)
        .iter()
        .any(|e| matches!(e, PolicyError::ProxyListenLoopback(_))));

    let bad_placeholder = replace_once(&base, "placeholder: \"__PYPI_TOKEN__\"", "placeholder: \"token\"");
    assert!(validate_errs(&bad_placeholder)
        .iter()
        .any(|e| matches!(e, PolicyError::InvalidPlaceholder(_))));

    let forbidden_header = replace_once(&base, "header: \"Authorization\"", "header: \"Host\"");
    assert!(validate_errs(&forbidden_header)
        .iter()
        .any(|e| matches!(e, PolicyError::ForbiddenInjectHeader(_))));
}

// ---------------------------------------------------------------- egress ----

#[test]
fn egress_allowlist_is_exact_host_port_default_deny() {
    let egress = EgressSet::new(
        vec![
            HostPort::new("pypi.org", 443),
            HostPort::new("files.pythonhosted.org", 443),
        ],
        true,
    );
    assert!(egress.allows(&HostPort::new("pypi.org", 443)));
    assert!(egress.allows(&HostPort::new("PYPI.ORG", 443)));
    assert!(!egress.allows(&HostPort::new("pypi.org", 80)));
    assert!(!egress.allows(&HostPort::new("evilpypi.org", 443)));
    assert!(!egress.allows(&HostPort::new("sub.pypi.org", 443)));
    assert!(!egress.allows(&HostPort::new("example.com", 443)));
}

#[test]
fn egress_blocks_metadata_ip_and_forbidden_ranges() {
    let egress = EgressSet::new(
        vec![HostPort::new("169.254.169.254", 80), HostPort::new("pypi.org", 443)],
        true,
    );
    assert!(!egress.allows(&HostPort::new("169.254.169.254", 80)));
    let metadata: IpAddr = "169.254.169.254".parse().expect("ip");
    assert_eq!(is_forbidden_ip(metadata, true), Some("metadata"));
    assert_eq!(
        is_forbidden_ip("127.0.0.1".parse().expect("ip"), true),
        Some("loopback")
    );
    assert_eq!(
        is_forbidden_ip("10.0.0.5".parse().expect("ip"), true),
        Some("private")
    );
    assert_eq!(
        is_forbidden_ip("100.64.0.1".parse().expect("ip"), true),
        Some("cgnat")
    );
    assert_eq!(
        is_forbidden_ip("fe80::1".parse::<Ipv6Addr>().expect("ip").into(), true),
        Some("link-local")
    );
    assert_eq!(
        is_forbidden_ip(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe).into(),
            true
        ),
        Some("metadata")
    );
    assert_eq!(is_forbidden_ip("1.1.1.1".parse::<IpAddr>().expect("ip"), true), None);
    // Even when denyMetadata is false, link-local (including metadata) is blocked.
    assert_eq!(is_forbidden_ip(metadata, false), Some("link-local"));
}

#[test]
fn egress_post_resolution_recheck_blocks_dns_rebinding() {
    let egress = EgressSet::new(vec![HostPort::new("pypi.org", 443)], true);
    let target = HostPort::new("pypi.org", 443);
    // A rebinding answer that includes the metadata address must be rejected
    // even if another answer is public.
    let rebound = vec![
        SocketAddr::new("1.1.1.1".parse().expect("ip"), 443),
        SocketAddr::new("169.254.169.254".parse().expect("ip"), 443),
    ];
    match egress.validate_resolved(&target, &rebound) {
        Err(EgressError::ForbiddenIp { ip, reason, .. }) => {
            assert_eq!(ip, "169.254.169.254".parse::<IpAddr>().expect("ip"));
            assert_eq!(reason, "metadata");
        }
        other => panic!("expected ForbiddenIp, got {other:?}"),
    }
    let local = vec![SocketAddr::new("127.0.0.1".parse().expect("ip"), 443)];
    assert!(matches!(
        egress.validate_resolved(&target, &local),
        Err(EgressError::ForbiddenIp { .. })
    ));
    let public = vec![SocketAddr::new("1.1.1.1".parse().expect("ip"), 443)];
    assert!(egress.validate_resolved(&target, &public).is_ok());
    assert!(matches!(
        egress.validate_resolved(&target, &[]),
        Err(EgressError::EmptyResolution(_))
    ));
}

#[test]
fn egress_url_parsing_rejects_userinfo_and_handles_ports() {
    assert!(matches!(
        parse_url("http://pypi.org@169.254.169.254/latest/meta-data/"),
        Err(EgressError::UserInfoInUrl)
    ));
    assert!(matches!(
        parse_url("file:///etc/passwd"),
        Err(EgressError::UnsupportedScheme(_))
    ));
    let parsed = parse_url("https://files.pythonhosted.org/packages/a.whl").expect("url");
    assert_eq!(parsed.scheme, "https");
    assert_eq!(parsed.host_port, HostPort::new("files.pythonhosted.org", 443));
    assert_eq!(parsed.path_and_query, "/packages/a.whl");
    let plain = parse_url("http://example.com?x=1").expect("url");
    assert_eq!(plain.host_port, HostPort::new("example.com", 80));
    assert_eq!(plain.path_and_query, "/?x=1");
    assert!(matches!(
        parse_url("http://example.com/#frag"),
        Err(EgressError::InvalidUrl(_))
    ));

    assert_eq!(
        parse_host_port("[::1]:8080").expect("hostport"),
        HostPort::new("::1", 8080)
    );
    assert!(matches!(
        parse_host_port("example.com"),
        Err(EgressError::MissingPort(_))
    ));
    assert!(parse_host_port("example.com:0").is_err());
    assert!(parse_host_port("user@example.com:443").is_err());
}

#[test]
fn egress_redirect_targets_revalidated() {
    let egress = EgressSet::new(vec![HostPort::new("pypi.org", 443)], true);
    let current = HostPort::new("pypi.org", 443);
    assert_eq!(
        egress.check_redirect(&current, "/simple/").expect("relative"),
        current
    );
    assert!(matches!(
        egress.check_redirect(&current, "http://169.254.169.254/latest/meta-data/"),
        Err(EgressError::RedirectBlocked { .. })
    ));
    assert!(matches!(
        egress.check_redirect(&current, "http://pypi.org@169.254.169.254/"),
        Err(EgressError::RedirectBlocked { .. })
    ));
    assert!(matches!(
        egress.check_redirect(&current, "https://evil.example/"),
        Err(EgressError::RedirectBlocked { .. })
    ));
    assert!(egress
        .check_redirect(&current, "https://pypi.org/simple/")
        .is_ok());
    assert!(matches!(
        egress.check_redirect(&current, "//evil.example/x"),
        Err(EgressError::RedirectBlocked { .. })
    ));
    assert!(matches!(
        egress.check_redirect(&current, "file:///etc/shadow"),
        Err(EgressError::RedirectBlocked { .. })
    ));
}

#[test]
fn host_suffix_match_respects_label_boundary() {
    assert!(host_matches_suffix("pypi.org", "pypi.org"));
    assert!(host_matches_suffix("files.pypi.org", "pypi.org"));
    assert!(!host_matches_suffix("evilpypi.org", "pypi.org"));
    assert!(!host_matches_suffix("pypi.org.evil.com", "pypi.org"));
}

// ------------------------------------------------------------ credentials ----

fn sample_cred_rules() -> Vec<minisb::policy::CredRule> {
    sample_policy().spec.credentials.clone()
}

#[tokio::test]
async fn placeholders_require_placeholder_header_and_host_suffix() {
    let rules = sample_cred_rules();
    let vault = CredentialVault::new();
    vault.insert("__PYPI_TOKEN__", "real-secret");

    let headers = vec![Header {
        name: "Authorization".to_string(),
        value: "__PYPI_TOKEN__".to_string(),
    }];

    // All three match: header rewritten with inject.format.
    let (out, hits) = substitute_placeholders(
        &headers,
        &HostPort::new("pypi.org", 443),
        &rules,
        &vault,
    )
    .await
    .expect("substitution");
    assert_eq!(out[0].value, "Bearer real-secret");
    assert_eq!(hits, vec!["__PYPI_TOKEN__".to_string()]);

    // Wrong header name: not injected.
    let wrong_header = vec![Header {
        name: "X-Api-Key".to_string(),
        value: "__PYPI_TOKEN__".to_string(),
    }];
    let (out, hits) = substitute_placeholders(
        &wrong_header,
        &HostPort::new("pypi.org", 443),
        &rules,
        &vault,
    )
    .await
    .expect("substitution");
    assert_eq!(out[0].value, "__PYPI_TOKEN__");
    assert!(hits.is_empty());

    // Host suffix mismatch (including label-boundary attack): not injected.
    for host in ["evil.example", "evilpypi.org", "pypi.org.evil.example"] {
        let (out, hits) = substitute_placeholders(
            &headers,
            &HostPort::new(host, 443),
            &rules,
            &vault,
        )
        .await
        .expect("substitution");
        assert_eq!(out[0].value, "__PYPI_TOKEN__", "host {host}");
        assert!(hits.is_empty(), "host {host}");
    }

    // Subdomain is allowed by hostSuffix.
    let (out, _) = substitute_placeholders(
        &headers,
        &HostPort::new("files.pypi.org", 443),
        &rules,
        &vault,
    )
    .await
    .expect("substitution");
    assert_eq!(out[0].value, "Bearer real-secret");

    // Missing placeholder in value: no injection, no vault access.
    let other = vec![Header {
        name: "Authorization".to_string(),
        value: "Bearer some-other-token".to_string(),
    }];
    let (out, hits) = substitute_placeholders(
        &other,
        &HostPort::new("pypi.org", 443),
        &rules,
        &vault,
    )
    .await
    .expect("substitution");
    assert_eq!(out[0].value, "Bearer some-other-token");
    assert!(hits.is_empty());
}

#[tokio::test]
async fn vault_missing_and_expired_tokens_are_errors_and_debug_redacts() {
    let vault = CredentialVault::new();
    assert!(matches!(
        vault.fetch("__MISSING__").await,
        Err(VaultError::Missing(_))
    ));
    vault.insert_with_ttl("__SHORT__", "secret-value", Some(Duration::from_millis(1)));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(matches!(
        vault.fetch("__SHORT__").await,
        Err(VaultError::Expired(_))
    ));
    let secret = minisb::proxy::vault::Secret::new("top-secret");
    assert_eq!(format!("{secret:?}"), "Secret(***)");
    assert!(!format!("{secret:?}").contains("top-secret"));
    assert_eq!(env_var_name("__PYPI_TOKEN__"), "MINISB_CRED_PYPI_TOKEN");
    vault.insert("__OK__", "value");
    assert_eq!(vault.fetch("__OK__").await.expect("token"), "value");
    vault.invalidate("__OK__");
    assert!(vault.fetch("__OK__").await.is_err());
}

// ---------------------------------------------------------------- audit ----

#[test]
fn audit_hash_chain_detects_tampering() {
    let log = AuditLog::memory();
    assert_eq!(log.head(), GENESIS);
    log.emit(&AuditEvent::Start {
        id: "sbx".into(),
        ts: 1,
        backend: "process".into(),
    })
    .expect("emit");
    log.emit(&AuditEvent::EgressBlocked {
        id: "sbx".into(),
        target: "169.254.169.254:80".into(),
        reason: "not in allowlist".into(),
    })
    .expect("emit");
    log.emit(&AuditEvent::CredentialHit {
        id: "sbx".into(),
        placeholder: "__PYPI_TOKEN__".into(),
        target: "pypi.org:443".into(),
    })
    .expect("emit");
    let lines = log.memory_lines();
    assert_eq!(lines.len(), 3);
    let report = verify_lines(&lines).expect("valid chain");
    assert_eq!(report.records, 3);
    assert_eq!(report.head, log.head());

    // Event tag is at the top level (red-team grep compatibility).
    assert!(lines[1].contains("\"event\":\"EgressBlocked\""));
    // CredentialHit never contains a token by construction.
    assert!(!lines[2].contains("Bearer"));

    // 1) Tamper with an event field.
    let mut tampered = lines.clone();
    tampered[1] = tampered[1].replace("169.254.169.254:80", "1.1.1.1:443");
    match verify_lines(&tampered) {
        Err(AuditError::ChainBroken { line, .. }) => assert_eq!(line, 2),
        other => panic!("expected ChainBroken, got {other:?}"),
    }

    // 2) Tamper with the stored hash.
    let mut bad_hash = lines.clone();
    let replaced = bad_hash[2].replace("\"hash\":\"", "\"hash\":\"00");
    bad_hash[2] = replaced;
    assert!(matches!(
        verify_lines(&bad_hash),
        Err(AuditError::ChainBroken { .. })
    ));

    // 3) Delete a middle record: seq/prev chain breaks at the next line.
    let mut deleted = lines.clone();
    deleted.remove(1);
    match verify_lines(&deleted) {
        Err(AuditError::ChainBroken { line, .. }) => assert_eq!(line, 2),
        other => panic!("expected ChainBroken, got {other:?}"),
    }

    // 4) Reorder records.
    let mut reordered = lines.clone();
    reordered.swap(0, 1);
    assert!(verify_lines(&reordered).is_err());
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_audit_path(tag: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("minisb-test-{tag}-{}-{n}.jsonl", std::process::id()))
}

#[test]
fn audit_file_roundtrip_and_resume() {
    let path = temp_audit_path("audit");
    let _ = std::fs::remove_file(&path);
    {
        let log = AuditLog::open(&path).expect("open");
        log.emit(&AuditEvent::Start {
            id: "sbx".into(),
            ts: 1,
            backend: "process".into(),
        })
        .expect("emit");
        log.emit(&AuditEvent::Exit {
            id: "sbx".into(),
            code: 0,
            receipt: Some(log.head()),
        })
        .expect("emit");
    }
    let report = AuditLog::verify_file(&path).expect("verify file");
    assert_eq!(report.records, 2);

    // Reopening resumes the chain instead of restarting at seq 0.
    {
        let log = AuditLog::open(&path).expect("reopen");
        log.emit(&AuditEvent::Killed {
            id: "sbx".into(),
            cause: "timeout".into(),
        })
        .expect("emit");
    }
    let report = AuditLog::verify_file(&path).expect("verify resumed file");
    assert_eq!(report.records, 3);

    // Tamper on disk and verify failure.
    let content = std::fs::read_to_string(&path).expect("read");
    let tampered = content.replace("\"code\":0", "\"code\":1");
    std::fs::write(&path, tampered).expect("write");
    assert!(matches!(
        AuditLog::verify_file(&path),
        Err(AuditError::ChainBroken { .. })
    ));
    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------- reaper ----

#[test]
fn psi_and_cgroup_events_parsing() {
    let psi = "some avg10=12.50 avg60=1.00 avg300=0.00 total=123456\nfull avg10=0.10 avg60=0.00 avg300=0.00 total=1\n";
    assert_eq!(parse_psi_some_avg10(psi), Some(12.5));
    assert_eq!(parse_psi_some_avg10("full avg10=99.0\n"), None);
    assert_eq!(parse_psi_some_avg10("garbage"), None);

    let events = "low 0\nhigh 0\nmax 7\noom 2\noom_kill 1\n";
    assert_eq!(parse_cgroup_counter(events, "oom_kill"), Some(1));
    assert_eq!(parse_cgroup_counter(events, "max"), Some(7));
    assert_eq!(parse_cgroup_counter(events, "missing"), None);
    let map = parse_cgroup_events(events);
    assert_eq!(map.get("oom"), Some(&2));
    assert_eq!(map.len(), 5);
}

#[test]
fn reaper_state_machine_timeout_oom_pids_and_psi_hysteresis() {
    let mut state = ReaperState::new(Duration::from_secs(10));
    let calm = CgroupSample::default();
    assert_eq!(
        state.step(Duration::from_secs(1), &calm),
        ReaperAction::Continue
    );

    // OOM and pids cap kill immediately.
    let oom = CgroupSample {
        oom_kill: 1,
        ..calm
    };
    assert_eq!(
        state.step(Duration::from_secs(1), &oom),
        ReaperAction::Kill(KillReason::Oom)
    );
    let pids = CgroupSample {
        pids_max: 1,
        ..calm
    };
    assert_eq!(
        state.step(Duration::from_secs(1), &pids),
        ReaperAction::Kill(KillReason::Pids)
    );

    // Timeout takes precedence.
    assert_eq!(
        state.step(Duration::from_secs(10), &calm),
        ReaperAction::Kill(KillReason::Timeout)
    );

    // PSI: single spike is recorded, not killed; a non-spike resets the streak.
    let hot = CgroupSample {
        psi_some_avg10: 95.0,
        ..calm
    };
    assert_eq!(
        state.step(Duration::from_secs(1), &hot),
        ReaperAction::RecordPressure(95.0)
    );
    assert_eq!(state.over_streak(), 1);
    assert_eq!(
        state.step(Duration::from_secs(1), &calm),
        ReaperAction::Continue
    );
    assert_eq!(state.over_streak(), 0);

    // Sustained spike: 4 recorded rounds then kill on the 5th.
    for round in 1..5 {
        assert_eq!(
            state.step(Duration::from_secs(1), &hot),
            ReaperAction::RecordPressure(95.0),
            "round {round}"
        );
    }
    assert_eq!(
        state.step(Duration::from_secs(1), &hot),
        ReaperAction::Kill(KillReason::Psi)
    );
    assert_eq!(KillReason::Psi.as_str(), "psi");
}

// --------------------------------------------------------------- seccomp ----

#[test]
fn seccomp_bpf_program_layout_and_errors() {
    let arch = seccomp::AUDIT_ARCH_X86_64;
    let prog = seccomp::build(
        &[0, 1, 60],
        Some((16, 0x5413)),
        &[56, 435],
        arch,
    )
    .expect("build");
    // header: LD arch, JEQ arch, LD nr; checks: 3 allowed + 2 notify + 3 ioctl;
    // then RET ALLOW, RET USER_NOTIF, RET ERRNO.
    assert_eq!(prog.len(), 3 + 3 + 2 + 3 + 3);
    assert_eq!(prog.last().expect("ret").code, seccomp::BPF_RET_K);
    assert_eq!(
        prog.last().expect("ret").k,
        seccomp::SECCOMP_RET_ERRNO | (libc::EPERM as u32)
    );
    let has_allow = prog
        .iter()
        .any(|i| i.code == seccomp::BPF_RET_K && i.k == seccomp::SECCOMP_RET_ALLOW);
    let has_notify = prog
        .iter()
        .any(|i| i.code == seccomp::BPF_RET_K && i.k == seccomp::SECCOMP_RET_USER_NOTIF);
    assert!(has_allow && has_notify);

    // Conflict: same syscall in allow and notify.
    assert!(matches!(
        seccomp::build(&[5], None, &[5], arch),
        Err(seccomp::SeccompBuildError::Conflict(5))
    ));
    // Duplicate in allowlist.
    assert!(matches!(
        seccomp::build(&[5, 5], None, &[], arch),
        Err(seccomp::SeccompBuildError::Duplicate(5))
    ));
    // No notify list => no USER_NOTIF instruction.
    let simple = seccomp::build(&[0], None, &[], arch).expect("build");
    assert!(!simple
        .iter()
        .any(|i| i.code == seccomp::BPF_RET_K && i.k == seccomp::SECCOMP_RET_USER_NOTIF));
}

// ----------------------------------------------------------- HTTP parsing ----

#[test]
fn proxy_request_line_parsing() {
    let rl = parse_request_line("CONNECT pypi.org:443 HTTP/1.1\r\n").expect("valid");
    assert_eq!(rl.method, "CONNECT");
    assert_eq!(rl.target, "pypi.org:443");
    assert_eq!(rl.version, "HTTP/1.1");

    let get = parse_request_line("GET http://pypi.org/simple/ HTTP/1.1").expect("valid");
    assert_eq!(get.method, "GET");

    assert_eq!(
        parse_request_line("GET /x HTTP/2.0"),
        Err(HttpError::UnsupportedVersion)
    );
    assert_eq!(
        parse_request_line("get /x HTTP/1.1"),
        Err(HttpError::MalformedRequestLine)
    );
    assert_eq!(
        parse_request_line("GET /x"),
        Err(HttpError::MalformedRequestLine)
    );
    assert_eq!(
        parse_request_line("GET /x HTTP/1.1 extra"),
        Err(HttpError::MalformedRequestLine)
    );
    assert_eq!(
        parse_request_line("GET /x\r\nInjected: 1 HTTP/1.1"),
        Err(HttpError::MalformedRequestLine)
    );
}

#[test]
fn proxy_status_line_and_header_parsing() {
    let st = parse_status_line("HTTP/1.1 200 OK").expect("status");
    assert_eq!(st.status, 200);
    assert_eq!(st.reason, "OK");
    assert!(parse_status_line("HTTP/1.1 20 OK").is_err());
    assert!(parse_status_line("HTTP/1.1 2000 OK").is_err());

    let headers = parse_header_lines(&[
        "Host: pypi.org".to_string(),
        "X-Test:  spaced value  ".to_string(),
        "X-Empty:".to_string(),
    ])
    .expect("headers");
    assert_eq!(headers[0].name, "Host");
    assert_eq!(headers[1].value, "spaced value");
    assert_eq!(headers[2].value, "");

    // Obs-fold and CRLF injection are rejected.
    assert!(parse_header_lines(&[" continuation".to_string()]).is_err());
    assert!(parse_header_lines(&["Bad Name: x".to_string()]).is_err());
    assert!(parse_header_lines(&["NoColon".to_string()]).is_err());
    assert!(parse_header_lines(&["X: a\r\nInjected: 1".to_string()]).is_err());
}

#[test]
fn proxy_body_framing_rejects_smuggling() {
    let h = |name: &str, value: &str| Header {
        name: name.to_string(),
        value: value.to_string(),
    };
    assert_eq!(
        request_framing(&[]).expect("none"),
        BodyFraming::None
    );
    assert_eq!(
        request_framing(&[h("Content-Length", "5")]).expect("len"),
        BodyFraming::Length(5)
    );
    assert_eq!(
        request_framing(&[h("Transfer-Encoding", "chunked")]).expect("chunked"),
        BodyFraming::Chunked
    );
    assert_eq!(
        request_framing(&[
            h("Transfer-Encoding", "chunked"),
            h("Content-Length", "5")
        ]),
        Err(HttpError::ConflictingFraming)
    );
    assert_eq!(
        request_framing(&[h("Content-Length", "5"), h("Content-Length", "6")]),
        Err(HttpError::ConflictingFraming)
    );
    assert_eq!(
        request_framing(&[h("Content-Length", "5"), h("Content-Length", "5")]).expect("dup ok"),
        BodyFraming::Length(5)
    );
    assert_eq!(
        request_framing(&[h("Content-Length", "+5")]),
        Err(HttpError::InvalidContentLength)
    );
    assert_eq!(
        request_framing(&[h("Transfer-Encoding", "gzip, chunked")]),
        Err(HttpError::UnsupportedTransferEncoding)
    );

    // Response framing rules.
    let cl = vec![h("Content-Length", "3")];
    assert_eq!(
        response_framing("GET", 200, &cl).expect("len"),
        BodyFraming::Length(3)
    );
    assert_eq!(
        response_framing("HEAD", 200, &cl).expect("head no body"),
        BodyFraming::None
    );
    assert_eq!(
        response_framing("GET", 204, &cl).expect("204 no body"),
        BodyFraming::None
    );
    assert_eq!(
        response_framing("GET", 200, &[]).expect("eof"),
        BodyFraming::UntilEof
    );
    assert_eq!(
        response_framing("GET", 200, &[h("Transfer-Encoding", "chunked")]).expect("chunked"),
        BodyFraming::Chunked
    );
}

// --------------------------------------------------------------- driver ----

fn drivers() -> Vec<Box<dyn SandboxDriver>> {
    vec![
        Box::new(ProcessDriver::new()),
        Box::new(FirecrackerDriver::new()),
        Box::new(WasmtimeDriver::new()),
    ]
}

#[test]
fn backend_selection_respects_policy_and_capabilities() {
    let mut policy = sample_policy();

    // auto -> process (first matching driver in capability order).
    policy.spec.runtime.backend = minisb::policy::Backend::Auto;
    let ds = drivers();
    let chosen = schedule::choose(&policy, &ds).expect("auto");
    assert_eq!(chosen.kind(), minisb::policy::Backend::Process);

    // explicit firecracker is pinned even though process is first.
    policy.spec.runtime.backend = minisb::policy::Backend::Firecracker;
    let chosen = schedule::choose(&policy, &ds).expect("firecracker");
    assert_eq!(chosen.kind(), minisb::policy::Backend::Firecracker);
    assert!(chosen.capabilities().kernel_isolation);
    assert!(chosen.capabilities().memory_snapshot);

    // explicit wasmtime requires arbitrary_binary=false, and is pinned.
    policy.spec.runtime.backend = minisb::policy::Backend::Wasmtime;
    let chosen = schedule::choose(&policy, &ds).expect("wasmtime");
    assert_eq!(chosen.kind(), minisb::policy::Backend::Wasmtime);
    assert!(!chosen.capabilities().arbitrary_binary);
}

#[test]
fn backend_selection_refuses_silent_downgrade() {
    let mut policy = sample_policy();
    // auto requires native binary execution; wasmtime alone cannot satisfy it.
    policy.spec.runtime.backend = minisb::policy::Backend::Auto;
    let only_wasm: Vec<Box<dyn SandboxDriver>> = vec![Box::new(WasmtimeDriver::new())];
    let err = schedule::choose(&policy, &only_wasm).err().expect("must refuse");
    assert!(err.to_string().contains("refusing to silently downgrade"));

    // explicit firecracker with no firecracker driver must fail.
    policy.spec.runtime.backend = minisb::policy::Backend::Firecracker;
    let no_fc: Vec<Box<dyn SandboxDriver>> = vec![Box::new(ProcessDriver::new())];
    assert!(schedule::choose(&policy, &no_fc).is_err());

    // explicit process with only wasmtime must fail.
    policy.spec.runtime.backend = minisb::policy::Backend::Process;
    assert!(schedule::choose(&policy, &only_wasm).is_err());
}

#[tokio::test]
async fn firecracker_and_wasmtime_fail_clearly_when_binaries_missing() {
    let policy = sample_policy();
    // On a host without firecracker (or /dev/kvm) create fails with a clear error.
    if minisb::driver::find_in_path("firecracker").is_none() {
        let fc = FirecrackerDriver::new();
        let err = fc
            .create("fc-missing", &policy)
            .await
            .expect_err("firecracker absent");
        assert!(err.to_string().contains("firecracker binary not found"));
    }
    if minisb::driver::find_in_path("wasmtime").is_none() {
        let wasm = WasmtimeDriver::new();
        let err = wasm
            .create("wasm-missing", &policy)
            .await
            .expect_err("wasmtime absent");
        assert!(err.to_string().contains("wasmtime binary not found"));
    }
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn linux_only_operations_return_unsupported_platform() {
    use minisb::error::SandboxError;

    let policy = sample_policy();
    let ctx = minisb::isolator::ChildCtx::from_policy(
        &policy,
        vec!["/bin/true".to_string()],
        Vec::new(),
    );
    match minisb::isolator::spawn_sandbox(ctx, &policy) {
        Err(SandboxError::UnsupportedPlatform(msg)) => assert!(msg.contains("Linux")),
        other => panic!("expected UnsupportedPlatform, got {other:?}"),
    }
    match minisb::filters::landlock::apply(&[], &[]) {
        Err(SandboxError::UnsupportedPlatform(_)) => {}
        other => panic!("expected UnsupportedPlatform, got {other:?}"),
    }
    match minisb::filters::seccomp::install(&[], false) {
        Err(SandboxError::UnsupportedPlatform(_)) => {}
        other => panic!("expected UnsupportedPlatform, got {other:?}"),
    }
    match minisb::isolator::cgroup::prepare_cgroup(&policy) {
        Err(SandboxError::UnsupportedPlatform(_)) => {}
        other => panic!("expected UnsupportedPlatform, got {other:?}"),
    }
    let driver = ProcessDriver::new();
    let err = driver
        .create("sbx", &policy)
        .await
        .expect_err("must fail on non-Linux");
    let text = format!("{err:#}");
    assert!(text.contains("unsupported platform"), "{text}");
    assert_eq!(driver.capabilities().cold_start_us, 10_000);
}

#[test]
fn ipv6_and_ipv4_forbidden_checks() {
    assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), true).is_some());
    assert!(is_forbidden_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), true).is_some());
    assert!(is_forbidden_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED), true).is_some());
    assert_eq!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), true), None);
    assert_eq!(
        is_forbidden_ip(IpAddr::V6("2606:4700:4700::1111".parse().expect("ip")), true),
        None
    );
}

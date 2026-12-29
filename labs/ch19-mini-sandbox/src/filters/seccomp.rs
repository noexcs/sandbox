//! Module 2 (part 2): seccomp-BPF allowlist + user-notification supervisor.
//!
//! The BPF program builder is portable (pure data) and unit-tested on every OS.
//! Installation and the `SECCOMP_IOCTL_NOTIF_*` supervisor are Linux-only.

// `libc::SYS_*` is `c_long`: `i32` on macOS vs `i64` on 64-bit Linux. The
// explicit `as i64` casts keep the same source compiling on both hosts.
#![allow(clippy::unnecessary_cast)]

use crate::error::SandboxError;

#[cfg(target_os = "linux")]
use crate::auditor::auditlog::AuditEvent;
use crate::auditor::auditlog::AuditLog;
use std::sync::Arc;

/// Classic BPF instruction (matches `struct sock_filter` layout).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// `struct sock_fprog` layout for `seccomp(2)`.
#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_JMP_JEQ_K: u16 = 0x15;
pub const BPF_RET_K: u16 = 0x06;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

pub const SECCOMP_SET_MODE_FILTER: u32 = 1;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;

/// `SYS_clone3` is 435 on both x86_64 and aarch64.
pub const SYS_CLONE3_GENERIC: i64 = 435;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeccompBuildError {
    #[error("syscall {0} appears in both the allowlist and the notify list")]
    Conflict(i64),
    #[error("syscall {0} appears twice")]
    Duplicate(i64),
    #[error("jump offset {0} does not fit in u8")]
    JumpTooFar(usize),
}

fn jump(delta: usize) -> Result<u8, SeccompBuildError> {
    u8::try_from(delta).map_err(|_| SeccompBuildError::JumpTooFar(delta))
}

fn check_unique(nrs: &[i64]) -> Result<(), SeccompBuildError> {
    for (i, a) in nrs.iter().enumerate() {
        if nrs.iter().skip(i + 1).any(|b| b == a) {
            return Err(SeccompBuildError::Duplicate(*a));
        }
    }
    Ok(())
}

/// Build the seccomp-BPF program:
/// - `allowed`: unconditional allow.
/// - `ioctl_check = Some((nr, arg0))`: allow `nr` only when `args[0] == arg0`
///   (e.g. `ioctl(TIOCGWINSZ)`).
/// - `notify`: return `SECCOMP_RET_USER_NOTIF` so a supervisor can log the
///   attempt and reply `EPERM` (§19.2 module 2).
/// - everything else: `SECCOMP_RET_ERRNO | EPERM`.
/// - wrong architecture: `SECCOMP_RET_KILL_PROCESS`.
pub fn build(
    allowed: &[i64],
    ioctl_check: Option<(i64, u64)>,
    notify: &[i64],
    arch: u32,
) -> Result<Vec<SockFilter>, SeccompBuildError> {
    let ioctl_nr = ioctl_check.map(|(nr, _)| nr);
    let mut allowed: Vec<i64> = allowed
        .iter()
        .copied()
        .filter(|nr| Some(*nr) != ioctl_nr)
        .collect();
    let notify: Vec<i64> = notify.to_vec();
    if let Some(nr) = ioctl_nr {
        if notify.contains(&nr) {
            return Err(SeccompBuildError::Conflict(nr));
        }
    }
    for nr in &allowed {
        if notify.contains(nr) {
            return Err(SeccompBuildError::Conflict(*nr));
        }
    }
    check_unique(&allowed)?;
    check_unique(&notify)?;
    allowed.shrink_to_fit();

    let n_a = allowed.len();
    let n_n = notify.len();
    let ioctl_instrs = if ioctl_check.is_some() { 3 } else { 0 };
    let allow_idx = 3 + n_a + n_n + ioctl_instrs;
    let (notify_idx, deny_idx) = if n_n > 0 {
        (Some(allow_idx + 1), allow_idx + 2)
    } else {
        (None, allow_idx + 1)
    };

    let mut filters = Vec::with_capacity(deny_idx + 1);
    // Load seccomp_data.arch (offset 4) and verify it.
    filters.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    filters.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: jump(deny_idx - 2)?,
        k: arch,
    });
    // Load seccomp_data.nr (offset 0).
    filters.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    for nr in &allowed {
        let pc = filters.len();
        filters.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: jump(allow_idx - (pc + 1))?,
            jf: 0,
            k: *nr as u32,
        });
    }
    for nr in &notify {
        let pc = filters.len();
        let target = notify_idx.ok_or(SeccompBuildError::JumpTooFar(0))?;
        filters.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: jump(target - (pc + 1))?,
            jf: 0,
            k: *nr as u32,
        });
    }
    if let Some((nr, arg0)) = ioctl_check {
        let pc = filters.len();
        filters.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: jump(deny_idx - (pc + 1))?,
            k: nr as u32,
        });
        // Load the low 32 bits of args[0] (offset 16) and compare.
        filters.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 16,
        });
        filters.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: jump(allow_idx - (pc + 3))?,
            jf: jump(deny_idx - (pc + 3))?,
            k: arg0 as u32,
        });
    }
    debug_assert_eq!(filters.len(), allow_idx);
    filters.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    if notify_idx.is_some() {
        filters.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
        });
    }
    debug_assert_eq!(filters.len(), deny_idx);
    filters.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    });
    Ok(filters)
}

/// Syscalls the sandboxed payload may call: just enough for a dynamically
/// linked binary, file reads/writes on declared mounts, and sockets toward the
/// proxy. `clone`/`fork`/`mount`/`chroot` are deliberately absent.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)] // libc SYS_* is i32 on macOS, i64 on Linux; cast is needed for portability
pub fn default_allowlist() -> Vec<i64> {
    vec![
        libc::SYS_read as i64,
        libc::SYS_write as i64,
        libc::SYS_openat as i64,
        libc::SYS_close as i64,
        libc::SYS_getdents64 as i64,
        libc::SYS_lseek as i64,
        libc::SYS_mmap as i64,
        libc::SYS_munmap as i64,
        libc::SYS_mprotect as i64,
        libc::SYS_brk as i64,
        libc::SYS_rt_sigaction as i64,
        libc::SYS_rt_sigprocmask as i64,
        libc::SYS_rt_sigreturn as i64,
        libc::SYS_readv as i64,
        libc::SYS_writev as i64,
        libc::SYS_execve as i64,
        libc::SYS_exit as i64,
        libc::SYS_exit_group as i64,
        libc::SYS_futex as i64,
        libc::SYS_set_robust_list as i64,
        libc::SYS_get_robust_list as i64,
        libc::SYS_getrandom as i64,
        libc::SYS_clock_gettime as i64,
        libc::SYS_gettimeofday as i64,
        libc::SYS_uname as i64,
        libc::SYS_getuid as i64,
        libc::SYS_getgid as i64,
        libc::SYS_geteuid as i64,
        libc::SYS_getegid as i64,
        libc::SYS_getpid as i64,
        libc::SYS_getppid as i64,
        libc::SYS_gettid as i64,
        libc::SYS_arch_prctl as i64,
        libc::SYS_set_tid_address as i64,
        libc::SYS_newfstatat as i64,
        libc::SYS_fstat as i64,
        libc::SYS_faccessat as i64,
        libc::SYS_readlink as i64,
        libc::SYS_readlinkat as i64,
        libc::SYS_fcntl as i64,
        libc::SYS_dup as i64,
        libc::SYS_dup2 as i64,
        libc::SYS_dup3 as i64,
        libc::SYS_getcwd as i64,
        libc::SYS_madvise as i64,
        libc::SYS_sigaltstack as i64,
        libc::SYS_rseq as i64,
        libc::SYS_ftruncate as i64,
        libc::SYS_statx as i64,
        libc::SYS_pread64 as i64,
        libc::SYS_pwrite64 as i64,
        libc::SYS_prlimit64 as i64,
        libc::SYS_socket as i64,
        libc::SYS_connect as i64,
        libc::SYS_sendto as i64,
        libc::SYS_recvfrom as i64,
        libc::SYS_sendmsg as i64,
        libc::SYS_recvmsg as i64,
        libc::SYS_getsockname as i64,
        libc::SYS_getpeername as i64,
        libc::SYS_setsockopt as i64,
        libc::SYS_getsockopt as i64,
        libc::SYS_poll as i64,
        libc::SYS_ppoll as i64,
        libc::SYS_shutdown as i64,
    ]
}

/// Syscalls that are denied but routed to the user-notification supervisor so
/// each attempt becomes an auditable `SyscallBlocked` event.
#[cfg(target_os = "linux")]
pub fn default_notify_list() -> Vec<i64> {
    let mut notify = vec![
        libc::SYS_clone as i64,
        SYS_CLONE3_GENERIC,
        libc::SYS_unshare as i64,
        libc::SYS_setns as i64,
        libc::SYS_mount as i64,
        libc::SYS_umount2 as i64,
        libc::SYS_pivot_root as i64,
        libc::SYS_chroot as i64,
        libc::SYS_ptrace as i64,
        libc::SYS_reboot as i64,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        notify.push(libc::SYS_fork as i64);
        notify.push(libc::SYS_vfork as i64);
    }
    notify
}

#[cfg(target_os = "linux")]
pub fn audit_arch() -> Result<u32, SandboxError> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(AUDIT_ARCH_X86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(AUDIT_ARCH_AARCH64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(SandboxError::UnsupportedPlatform(
            "seccomp profile supports x86_64 and aarch64 only",
        ))
    }
}

/// Build the default sandbox seccomp program.
#[cfg(target_os = "linux")]
pub fn build_default_profile() -> Result<Vec<SockFilter>, SandboxError> {
    let allowed = default_allowlist();
    let notify = default_notify_list();
    let arch = audit_arch()?;
    let ioctl_check = Some((libc::SYS_ioctl as i64, libc::TIOCGWINSZ as u64));
    build(&allowed, ioctl_check, &notify, arch)
        .map_err(|e| SandboxError::InvalidState(format!("seccomp profile: {e}")))
}

#[cfg(not(target_os = "linux"))]
pub fn build_default_profile() -> Result<Vec<SockFilter>, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "seccomp filter installation requires Linux",
    ))
}

/// Install the BPF filter. With `request_listener = true` returns the user
/// notification fd (`SECCOMP_FILTER_FLAG_NEW_LISTENER`); the caller must keep a
/// supervisor reading it or blocked syscalls will wait forever.
#[cfg(target_os = "linux")]
pub fn install(prog: &[SockFilter], request_listener: bool) -> Result<Option<i32>, SandboxError> {
    if prog.is_empty() {
        return Err(SandboxError::InvalidState("empty seccomp program".into()));
    }
    let len = u16::try_from(prog.len())
        .map_err(|_| SandboxError::InvalidState("seccomp program too large".into()))?;
    let fprog = SockFprog {
        len,
        filter: prog.as_ptr(),
    };
    let flags = if request_listener {
        SECCOMP_FILTER_FLAG_NEW_LISTENER
    } else {
        0
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            flags,
            &fprog as *const SockFprog,
        )
    };
    if rc < 0 {
        return Err(SandboxError::Io(std::io::Error::last_os_error()));
    }
    if request_listener {
        Ok(Some(rc as i32))
    } else {
        Ok(None)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn install(_prog: &[SockFilter], _request_listener: bool) -> Result<Option<i32>, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "seccomp filter installation requires Linux",
    ))
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

#[cfg(target_os = "linux")]
const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = 0xc050_2100;
#[cfg(target_os = "linux")]
const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = 0xc018_2101;

#[cfg(target_os = "linux")]
fn syscall_name(nr: i64) -> &'static str {
    let pairs: &[(i64, &'static str)] = &[
        (libc::SYS_clone as i64, "clone"),
        (SYS_CLONE3_GENERIC, "clone3"),
        (libc::SYS_unshare as i64, "unshare"),
        (libc::SYS_setns as i64, "setns"),
        (libc::SYS_mount as i64, "mount"),
        (libc::SYS_umount2 as i64, "umount2"),
        (libc::SYS_pivot_root as i64, "pivot_root"),
        (libc::SYS_chroot as i64, "chroot"),
        (libc::SYS_ptrace as i64, "ptrace"),
        (libc::SYS_reboot as i64, "reboot"),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_fork as i64, "fork"),
        #[cfg(target_arch = "x86_64")]
        (libc::SYS_vfork as i64, "vfork"),
    ];
    for (candidate, name) in pairs {
        if *candidate == nr {
            return name;
        }
    }
    let others: &[(i64, &'static str)] = &[
        (libc::SYS_openat as i64, "openat"),
        (libc::SYS_execve as i64, "execve"),
        (libc::SYS_ioctl as i64, "ioctl"),
        (libc::SYS_socket as i64, "socket"),
        (libc::SYS_connect as i64, "connect"),
    ];
    for (candidate, name) in others {
        if *candidate == nr {
            return name;
        }
    }
    "unknown"
}

/// Supervisor loop: receive `SECCOMP_RET_USER_NOTIF` notifications, append
/// `SyscallBlocked`, then complete the syscall with `EPERM`.
#[cfg(target_os = "linux")]
pub async fn supervise(
    listener_fd: i32,
    id: String,
    audit: Option<Arc<AuditLog>>,
) -> Result<(), SandboxError> {
    let _ = tokio::task::spawn_blocking(move || supervise_blocking(listener_fd, &id, audit)).await;
    Ok(())
}

#[cfg(target_os = "linux")]
fn supervise_blocking(listener_fd: i32, id: &str, audit: Option<Arc<AuditLog>>) {
    loop {
        let mut notif = SeccompNotif {
            id: 0,
            pid: 0,
            flags: 0,
            data: SeccompData {
                nr: 0,
                arch: 0,
                instruction_pointer: 0,
                args: [0; 6],
            },
        };
        let rc = unsafe { libc::ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &mut notif) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if let Some(log) = &audit {
            let _ = log.emit(&AuditEvent::SyscallBlocked {
                id: id.to_string(),
                syscall: syscall_name(notif.data.nr as i64).to_string(),
                errno: libc::EPERM,
            });
        }
        let mut resp = SeccompNotifResp {
            id: notif.id,
            val: 0,
            error: -libc::EPERM,
            flags: 0,
        };
        let rc = unsafe { libc::ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // ENOENT means the target died before the response; keep serving.
        }
    }
    unsafe {
        libc::close(listener_fd);
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn supervise(
    _listener_fd: i32,
    _id: String,
    _audit: Option<Arc<AuditLog>>,
) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "seccomp user notification requires Linux",
    ))
}

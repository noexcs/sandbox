//! Module 2 (part 1): Landlock filesystem + TCP port rules (§19.2).
//!
//! Implemented with direct `landlock_create_ruleset` / `landlock_add_rule` /
//! `landlock_restrict_self` syscalls so there is no dependency on a helper
//! crate's ABI support table. Network rules require Landlock ABI v4 (Linux 6.7).

use crate::error::SandboxError;
use crate::isolator::AllowPath;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RULE_NET_PORT: u32 = 2;

    // AccessFs bits (ABI v1..v3).
    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13;
    const FS_TRUNCATE: u64 = 1 << 14;

    // AccessNet bits (ABI v4).
    const NET_BIND_TCP: u64 = 1 << 0;
    const NET_CONNECT_TCP: u64 = 1 << 1;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    #[repr(C)]
    struct NetPortAttr {
        allowed_access: u64,
        port: u64,
    }

    fn handled_fs(abi: u32) -> u64 {
        let mut bits = FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM;
        if abi >= 2 {
            bits |= FS_REFER;
        }
        if abi >= 3 {
            bits |= FS_TRUNCATE;
        }
        bits
    }

    fn query_abi() -> Result<u32, SandboxError> {
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc < 0 {
            return Err(SandboxError::BackendUnavailable(format!(
                "Landlock is unavailable (kernel >= 5.13 required): {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(rc as u32)
    }

    fn open_path(path: &Path) -> Result<i32, SandboxError> {
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| SandboxError::InvalidState("landlock path contains NUL".into()))?;
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(SandboxError::InvalidState(format!(
                "landlock: cannot open {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(fd)
    }

    /// Apply filesystem and TCP-connect rules to the calling thread. Must run
    /// after `PR_SET_NO_NEW_PRIVS` and before `execve`.
    pub fn apply(fs_paths: &[AllowPath], net_ports: &[u16]) -> Result<(), SandboxError> {
        let abi = query_abi()?;
        if !net_ports.is_empty() && abi < 4 {
            return Err(SandboxError::BackendUnavailable(
                "Landlock ABI >= 4 (Linux 6.7) is required to enforce TCP port rules".into(),
            ));
        }
        let handled_fs = handled_fs(abi);
        let handled_net = if net_ports.is_empty() {
            0
        } else {
            NET_CONNECT_TCP | NET_BIND_TCP
        };
        let attr = RulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        let attr_size = if abi >= 4 {
            std::mem::size_of::<RulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        };
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                attr_size,
                0u32,
            )
        };
        if ruleset_fd < 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let ruleset_fd = ruleset_fd as i32;

        let ro_access = (FS_EXECUTE | FS_READ_FILE | FS_READ_DIR) & handled_fs;
        let mut rw_access = ro_access
            | FS_WRITE_FILE
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM
            | FS_REFER
            | FS_TRUNCATE;
        rw_access &= handled_fs;

        let mut failed: Option<SandboxError> = None;
        for p in fs_paths {
            let fd = match open_path(&p.guest) {
                Ok(fd) => fd,
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            };
            let access = if p.rw { rw_access } else { ro_access };
            let rule = PathBeneathAttr {
                allowed_access: access,
                parent_fd: fd,
            };
            let rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &rule as *const PathBeneathAttr,
                    0u32,
                )
            };
            let err = if rc < 0 {
                Some(SandboxError::Io(std::io::Error::last_os_error()))
            } else {
                None
            };
            unsafe {
                libc::close(fd);
            }
            if let Some(e) = err {
                failed = Some(e);
                break;
            }
        }

        if failed.is_none() {
            for port in net_ports {
                let rule = NetPortAttr {
                    allowed_access: NET_CONNECT_TCP,
                    port: *port as u64,
                };
                let rc = unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_NET_PORT,
                        &rule as *const NetPortAttr,
                        0u32,
                    )
                };
                if rc < 0 {
                    failed = Some(SandboxError::Io(std::io::Error::last_os_error()));
                    break;
                }
            }
        }

        if failed.is_none() {
            let rc = unsafe {
                libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32)
            };
            if rc < 0 {
                failed = Some(SandboxError::Io(std::io::Error::last_os_error()));
            }
        }

        unsafe {
            libc::close(ruleset_fd);
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::apply;

#[cfg(not(target_os = "linux"))]
pub fn apply(_fs_paths: &[AllowPath], _net_ports: &[u16]) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "Landlock requires Linux",
    ))
}

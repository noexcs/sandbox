//! Sandbox-side initialization order (§19.2 module 1) — order is security:
//! private mounts -> rootfs assembly -> pivot_root -> mask -> close_range ->
//! no_new_privs -> drop capabilities -> Landlock -> seccomp (listener fd sent to
//! parent) -> chdir -> execve.

#[cfg(target_os = "linux")]
mod imp {
    use crate::error::SandboxError;
    use crate::filters::{landlock, seccomp};
    use crate::isolator::ChildCtx;
    use crate::isolator::clone::send_fd;
    use crate::isolator::rootfs;
    use std::ffi::{c_void, CString};

    /// SYS_close_range is 436 on x86_64 and aarch64.
    const SYS_CLOSE_RANGE: libc::c_long = 436;

    fn close_range(first: u32, last: u32) -> Result<(), SandboxError> {
        if first > last {
            return Ok(());
        }
        let rc = unsafe {
            libc::syscall(SYS_CLOSE_RANGE, first as libc::c_uint, last as libc::c_uint, 0u32)
        };
        if rc < 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Close every fd >= 3 except those explicitly kept, using `close_range(2)`
    /// so there is no scan/close TOCTOU window (CVE-2024-21626 class).
    pub fn close_all_fds_except(keep: &[i32]) -> Result<(), SandboxError> {
        let mut kept: Vec<u32> = keep
            .iter()
            .copied()
            .filter(|fd| *fd >= 3)
            .map(|fd| fd as u32)
            .collect();
        kept.sort_unstable();
        kept.dedup();
        let mut from: u32 = 3;
        for k in kept {
            if k > from {
                close_range(from, k - 1)?;
            }
            from = k.saturating_add(1);
        }
        close_range(from, u32::MAX)
    }

    fn set_no_new_privs() -> Result<(), SandboxError> {
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_int = 4;

    /// Drop all capabilities across effective/permitted/inheritable and clear
    /// the ambient set so `execve` cannot re-acquire them.
    fn clear_capabilities() -> Result<(), SandboxError> {
        let hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        let rc = unsafe {
            libc::syscall(
                libc::SYS_capset,
                &hdr as *const CapHeader,
                data.as_ptr() as *const c_void,
            )
        };
        if rc < 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let rc = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            // EINVAL: kernel before ambient caps (4.3); nothing to clear.
            if err.raw_os_error() != Some(libc::EINVAL) {
                return Err(SandboxError::Io(err));
            }
        }
        Ok(())
    }

    fn wait_ack(fd: i32) -> Result<(), SandboxError> {
        let mut b = [0u8; 1];
        loop {
            let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut c_void, 1) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(SandboxError::Io(err));
            }
            if n == 0 || b[0] != 1 {
                return Err(SandboxError::InvalidState(
                    "parent did not acknowledge seccomp listener".into(),
                ));
            }
            return Ok(());
        }
    }

    fn exec_target(ctx: &ChildCtx) -> Result<(), SandboxError> {
        let argv0 = ctx
            .argv
            .first()
            .ok_or_else(|| SandboxError::InvalidState("empty sandbox argv".into()))?;
        let mut c_argv = Vec::with_capacity(ctx.argv.len());
        for arg in &ctx.argv {
            c_argv.push(
                CString::new(arg.as_str())
                    .map_err(|_| SandboxError::InvalidState("argv contains NUL".into()))?,
            );
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|c| c.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut c_env = Vec::with_capacity(ctx.env.len());
        for (k, v) in &ctx.env {
            let joined = format!("{k}={v}");
            c_env.push(
                CString::new(joined)
                    .map_err(|_| SandboxError::InvalidState("env contains NUL".into()))?,
            );
        }
        let mut env_ptrs: Vec<*const libc::c_char> = c_env.iter().map(|c| c.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        let prog = CString::new(argv0.as_str())
            .map_err(|_| SandboxError::InvalidState("argv[0] contains NUL".into()))?;
        unsafe {
            libc::execve(prog.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
        }
        Err(SandboxError::Io(std::io::Error::last_os_error()))
    }

    /// Run the sandbox child sequence; returns only on failure (execve replaces
    /// the process on success). `sync_fd` is used for the listener handshake.
    pub fn child_entry(ctx: &ChildCtx, sync_fd: i32) -> Result<(), SandboxError> {
        // (1) Cut mount propagation to the host.
        rootfs::make_root_private()?;
        // (2) Assemble rootfs: read-only bind + declared mounts + tmpfs.
        rootfs::assemble_rootfs(ctx)?;
        // (3) pivot_root, detach the old root.
        rootfs::pivot_root_into()?;
        // (4) Restricted /proc, /sys, /dev and masked paths.
        rootfs::mount_special_readonly()?;
        rootfs::mask_paths(&ctx.masked_paths)?;

        // (5) Close every inherited fd except stdio and our handshake socket.
        close_all_fds_except(&[sync_fd])?;

        // (6) No New Privs before installing any seccomp filter.
        set_no_new_privs()?;

        // (7) Drop capabilities (effective/permitted/inheritable/ambient).
        clear_capabilities()?;

        // (8) Apply Landlock then seccomp. The seccomp filter returns
        // SECCOMP_RET_USER_NOTIF for dangerous syscalls; send the listener fd
        // to the parent so it can log SyscallBlocked and reply EPERM.
        landlock::apply(&ctx.fs_paths, &ctx.net_ports)?;
        let profile = seccomp::build_default_profile()?;
        let listener_fd = seccomp::install(&profile, true)?.ok_or_else(|| {
            SandboxError::InvalidState("seccomp did not return a listener fd".into())
        })?;
        send_fd(sync_fd, listener_fd).map_err(SandboxError::Io)?;
        unsafe {
            libc::close(listener_fd);
        }
        wait_ack(sync_fd)?;
        unsafe {
            libc::close(sync_fd);
        }

        // (9) chdir then hand off to the target command.
        std::env::set_current_dir(&ctx.cwd).map_err(SandboxError::Io)?;
        exec_target(ctx)
    }
}

#[cfg(target_os = "linux")]
pub use imp::{child_entry, close_all_fds_except};

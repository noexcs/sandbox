//! Rootfs assembly with bind mounts, tmpfs, and `pivot_root(2)` (§19.2 module 1).

#[cfg(target_os = "linux")]
mod imp {
    use crate::error::SandboxError;
    use crate::isolator::ChildCtx;
    use std::ffi::{c_void, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    /// Staging mountpoint for the new root inside the mount namespace.
    pub const STAGING: &str = "/rootfs.new";

    fn cpath(path: &Path) -> Result<CString, SandboxError> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| SandboxError::InvalidState("path contains NUL".into()))
    }

    fn mount_raw(
        source: Option<&Path>,
        target: &Path,
        fstype: Option<&str>,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> Result<(), SandboxError> {
        let c_source = match source {
            Some(p) => Some(cpath(p)?),
            None => None,
        };
        let c_target = cpath(target)?;
        let c_fstype = match fstype {
            Some(s) => Some(
                CString::new(s)
                    .map_err(|_| SandboxError::InvalidState("fstype contains NUL".into()))?,
            ),
            None => None,
        };
        let c_data = match data {
            Some(s) => Some(
                CString::new(s)
                    .map_err(|_| SandboxError::InvalidState("mount data contains NUL".into()))?,
            ),
            None => None,
        };
        let rc = unsafe {
            libc::mount(
                c_source
                    .as_ref()
                    .map(|c| c.as_ptr())
                    .unwrap_or(std::ptr::null()),
                c_target.as_ptr(),
                c_fstype
                    .as_ref()
                    .map(|c| c.as_ptr())
                    .unwrap_or(std::ptr::null()),
                flags,
                c_data
                    .as_ref()
                    .map(|c| c.as_ptr() as *const c_void)
                    .unwrap_or(std::ptr::null()),
            )
        };
        if rc != 0 {
            return Err(SandboxError::InvalidState(format!(
                "mount {} failed: {}",
                target.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    fn bind_mount(source: &Path, target: &Path) -> Result<(), SandboxError> {
        mount_raw(
            Some(source),
            target,
            None,
            (libc::MS_BIND | libc::MS_REC) as libc::c_ulong,
            None,
        )
    }

    fn remount_readonly(target: &Path) -> Result<(), SandboxError> {
        mount_raw(
            None,
            target,
            None,
            (libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_REC) as libc::c_ulong,
            None,
        )
    }

    fn ensure_dir(path: &Path) -> Result<(), SandboxError> {
        std::fs::create_dir_all(path).map_err(SandboxError::Io)
    }

    /// Make all mounts private so nothing propagates back to the host.
    pub fn make_root_private() -> Result<(), SandboxError> {
        mount_raw(
            None,
            Path::new("/"),
            None,
            (libc::MS_REC | libc::MS_PRIVATE) as libc::c_ulong,
            None,
        )
    }

    /// Assemble the new root at `/rootfs.new`.
    pub fn assemble_rootfs(ctx: &ChildCtx) -> Result<(), SandboxError> {
        let staging = PathBuf::from(STAGING);
        ensure_dir(&staging)?;
        bind_mount(&ctx.rootfs, &staging)?;
        if ctx.readonly_rootfs {
            remount_readonly(&staging)?;
        }
        for m in &ctx.mounts {
            let target = staging.join(m.target.strip_prefix("/").unwrap_or(&m.target));
            ensure_dir(&target)?;
            bind_mount(&m.host, &target)?;
            if !m.writable {
                remount_readonly(&target)?;
            }
        }
        for t in &ctx.tmpfs {
            let target = staging.join(t.strip_prefix("/").unwrap_or(t));
            ensure_dir(&target)?;
            mount_raw(
                Some(Path::new("tmpfs")),
                &target,
                Some("tmpfs"),
                (libc::MS_NOSUID | libc::MS_NODEV) as libc::c_ulong,
                Some("mode=1777"),
            )?;
        }
        Ok(())
    }

    /// `pivot_root(2)` into `/rootfs.new` and detach the old root.
    pub fn pivot_root_into() -> Result<(), SandboxError> {
        let new_root = CString::new(STAGING)
            .map_err(|_| SandboxError::InvalidState("staging path".into()))?;
        let old_root_path = format!("{STAGING}/old-root");
        std::fs::create_dir_all(&old_root_path).map_err(SandboxError::Io)?;
        let old_root = CString::new(old_root_path.as_str())
            .map_err(|_| SandboxError::InvalidState("old-root path".into()))?;
        let rc = unsafe { libc::syscall(libc::SYS_pivot_root, new_root.as_ptr(), old_root.as_ptr()) };
        if rc != 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let slash = CString::new("/").map_err(|_| SandboxError::InvalidState("slash".into()))?;
        if unsafe { libc::chdir(slash.as_ptr()) } != 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        make_root_private()?;
        let old = CString::new("/old-root")
            .map_err(|_| SandboxError::InvalidState("old-root".into()))?;
        let rc = unsafe { libc::umount2(old.as_ptr(), libc::MNT_DETACH) };
        if rc != 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        let _ = std::fs::remove_dir("/old-root");
        Ok(())
    }

    /// Mount read-only /proc, /sys and a minimal /dev with /dev/null.
    pub fn mount_special_readonly() -> Result<(), SandboxError> {
        for dir in ["/proc", "/sys", "/dev"] {
            ensure_dir(Path::new(dir))?;
        }
        mount_raw(
            Some(Path::new("proc")),
            Path::new("/proc"),
            Some("proc"),
            (libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC) as libc::c_ulong,
            None,
        )?;
        mount_raw(
            Some(Path::new("sysfs")),
            Path::new("/sys"),
            Some("sysfs"),
            (libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC) as libc::c_ulong,
            None,
        )?;
        mount_raw(
            Some(Path::new("tmpfs")),
            Path::new("/dev"),
            Some("tmpfs"),
            (libc::MS_NOSUID | libc::MS_NOEXEC) as libc::c_ulong,
            Some("mode=0755"),
        )?;
        let dev_null = CString::new("/dev/null")
            .map_err(|_| SandboxError::InvalidState("dev/null".into()))?;
        let rc = unsafe {
            libc::mknod(
                dev_null.as_ptr(),
                libc::S_IFCHR | 0o666,
                libc::makedev(1, 3),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(SandboxError::Io(err));
            }
        }
        Ok(())
    }

    /// Over-mount every existing masked path with `/dev/null`.
    pub fn mask_paths(masked: &[PathBuf]) -> Result<(), SandboxError> {
        let dev_null = Path::new("/dev/null");
        for path in masked {
            if path.exists() {
                bind_mount(dev_null, path)?;
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use imp::{
    assemble_rootfs, make_root_private, mask_paths, mount_special_readonly, pivot_root_into,
};

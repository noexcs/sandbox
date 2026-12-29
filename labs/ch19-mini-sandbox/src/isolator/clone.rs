//! `clone3(2)` with all namespace flags in one call (§19.2 module 1).
//!
//! `stack = 0` means the child runs on a copy-on-write copy of the parent's
//! stack (we do not set `CLONE_VM`), so the child simply continues after the
//! syscall in the `pid == 0` branch and enters `child_entry` directly. The
//! parent writes `setgroups`/`gid_map`/`uid_map` and moves the child into its
//! cgroup before releasing it over a `socketpair`, and later receives the
//! seccomp listener fd over the same socket via `SCM_RIGHTS`.

use crate::error::SandboxError;
use crate::isolator::ChildCtx;
use crate::isolator::SandboxProcess;
use crate::policy::Policy;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::isolator::child::child_entry;
    use crate::isolator::cgroup;
    use std::ffi::c_void;
    use std::io;

    const CLONE_NEWTIME: u64 = 0x0000_0080;
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const CLONE_NEWCGROUP: u64 = 0x0200_0000;
    const CLONE_NEWUTS: u64 = 0x0400_0000;
    const CLONE_NEWIPC: u64 = 0x0800_0000;
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const CLONE_NEWPID: u64 = 0x2000_0000;
    const CLONE_NEWNET: u64 = 0x4000_0000;

    /// SYS_clone3 is 435 on x86_64 and aarch64.
    const SYS_CLONE3: libc::c_long = 435;

    /// All namespaces in one `clone3` call (no "forked but not yet isolated"
    /// window). `CLONE_NEWTIME` requires Linux 5.6, `clone3` 5.3.
    const NS_FLAGS: u64 = CLONE_NEWUSER
        | CLONE_NEWNS
        | CLONE_NEWPID
        | CLONE_NEWNET
        | CLONE_NEWIPC
        | CLONE_NEWUTS
        | CLONE_NEWCGROUP
        | CLONE_NEWTIME;

    #[repr(C)]
    #[derive(Default)]
    struct CloneArgs3 {
        flags: u64,
        pidfd: u64,
        child_tid: u64,
        parent_tid: u64,
        exit_signal: u64,
        stack: u64,
        stack_size: u64,
        tls: u64,
        set_tid: u64,
        set_tid_size: u64,
        cgroup: u64,
    }

    #[repr(C)]
    struct Cmsghdr {
        cmsg_len: usize,
        cmsg_level: i32,
        cmsg_type: i32,
    }

    /// Send one fd over a Unix socket using `SCM_RIGHTS`.
    pub(crate) fn send_fd(sock: i32, fd: i32) -> io::Result<()> {
        let mut payload = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr() as *mut c_void,
            iov_len: 1,
        };
        let mut cbuf = [0u64; 8];
        let cmsg_len = std::mem::size_of::<Cmsghdr>() + std::mem::size_of::<i32>();
        let cmsg_space = 24usize;
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        unsafe {
            let hdr = cbuf.as_mut_ptr() as *mut Cmsghdr;
            (*hdr).cmsg_len = cmsg_len;
            (*hdr).cmsg_level = libc::SOL_SOCKET;
            (*hdr).cmsg_type = libc::SCM_RIGHTS;
            let data_ptr = (cbuf.as_mut_ptr() as *mut u8)
                .add(std::mem::size_of::<Cmsghdr>()) as *mut i32;
            data_ptr.write_unaligned(fd);
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr() as *mut c_void;
            msg.msg_controllen = cmsg_space;
            loop {
                let rc = libc::sendmsg(sock, &msg, 0);
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(());
            }
        }
    }

    /// Receive one fd sent with [`send_fd`].
    pub(crate) fn recv_fd(sock: i32) -> io::Result<i32> {
        let mut payload = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr() as *mut c_void,
            iov_len: 1,
        };
        let mut cbuf = [0u64; 8];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut c_void;
        msg.msg_controllen = 24;
        loop {
            let rc = unsafe { libc::recvmsg(sock, &mut msg, 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sandbox child exited before installing filters",
                ));
            }
            break;
        }
        unsafe {
            let hdr = cbuf.as_ptr() as *const Cmsghdr;
            if (*hdr).cmsg_len < std::mem::size_of::<Cmsghdr>() + std::mem::size_of::<i32>()
                || (*hdr).cmsg_level != libc::SOL_SOCKET
                || (*hdr).cmsg_type != libc::SCM_RIGHTS
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing SCM_RIGHTS control message",
                ));
            }
            let data_ptr = (cbuf.as_ptr() as *const u8).add(std::mem::size_of::<Cmsghdr>())
                as *const i32;
            let fd = data_ptr.read_unaligned();
            if fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid fd received",
                ));
            }
            Ok(fd)
        }
    }

    fn decode_status(status: i32) -> i32 {
        let sig = status & 0x7f;
        if sig == 0 {
            (status >> 8) & 0xff
        } else {
            128 + sig
        }
    }

    /// Blocking waitpid wrapper.
    pub fn wait_pid(pid: i32) -> Result<i32, SandboxError> {
        let mut status: i32 = 0;
        loop {
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(SandboxError::Io(err));
            }
            return Ok(decode_status(status));
        }
    }

    fn write_proc(path: &str, data: &str) -> Result<(), SandboxError> {
        std::fs::write(path, data).map_err(SandboxError::Io)
    }

    fn read_exactly(fd: i32, buf: &mut [u8]) -> io::Result<()> {
        let mut got = 0usize;
        while got < buf.len() {
            let n = unsafe {
                libc::read(
                    fd,
                    buf[got..].as_mut_ptr() as *mut c_void,
                    buf.len() - got,
                )
            };
            if n <= 0 {
                let err = io::Error::last_os_error();
                if n < 0 && err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sync socket closed",
                ));
            }
            got += n as usize;
        }
        Ok(())
    }

    fn write_byte(fd: i32, byte: u8) -> io::Result<()> {
        let b = [byte];
        let n = unsafe { libc::write(fd, b.as_ptr() as *const c_void, 1) };
        if n != 1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Spawn the sandbox. Parent returns once `uid_map`/`gid_map`, cgroup
    /// limits, and the seccomp listener handshake are complete.
    pub fn spawn_sandbox(ctx: ChildCtx, policy: &Policy) -> Result<SandboxProcess, SandboxError> {
        let mut fds = [0i32; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if rc < 0 {
            return Err(SandboxError::Io(io::Error::last_os_error()));
        }
        let parent_sock = fds[0];
        let child_sock = fds[1];

        let mut pidfd: i32 = -1;
        let args = CloneArgs3 {
            flags: NS_FLAGS | (libc::CLONE_PIDFD as u64),
            exit_signal: libc::SIGCHLD as u64,
            pidfd: &mut pidfd as *mut i32 as u64,
            // stack = 0: child runs on a COW copy of the parent's stack.
            stack: 0,
            stack_size: 0,
            ..CloneArgs3::default()
        };

        let raw_pid = unsafe {
            libc::syscall(
                SYS_CLONE3,
                &args as *const CloneArgs3,
                std::mem::size_of::<CloneArgs3>(),
            )
        };
        if raw_pid < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(parent_sock);
                libc::close(child_sock);
            }
            return Err(SandboxError::Io(err));
        }
        let pid = raw_pid as i32;

        if pid == 0 {
            // Child: fresh user/mount/pid/net/ipc/uts/cgroup/time namespaces.
            unsafe {
                libc::close(parent_sock);
            }
            let mut go = [0u8; 1];
            if read_exactly(child_sock, &mut go).is_err() || go[0] != 1 {
                unsafe {
                    libc::_exit(126);
                }
            }
            let code = match child_entry(&ctx, child_sock) {
                Ok(()) => 127,
                Err(_) => 125,
            };
            unsafe {
                libc::close(child_sock);
                libc::_exit(code);
            }
        }

        // Parent.
        unsafe {
            libc::close(child_sock);
        }
        let result: Result<SandboxProcess, SandboxError> = (|| {
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            // setgroups must be denied before writing gid_map as an
            // unprivileged mapping writer.
            write_proc(&format!("/proc/{pid}/setgroups"), "deny")?;
            write_proc(&format!("/proc/{pid}/gid_map"), &format!("0 {gid} 1\n"))?;
            write_proc(&format!("/proc/{pid}/uid_map"), &format!("0 {uid} 1\n"))?;
            cgroup::setup_cgroup(policy, pid)?;

            // Release the child: it proceeds to pivot_root/caps/filters/execve.
            write_byte(parent_sock, 1).map_err(SandboxError::Io)?;
            // Wait for the seccomp listener fd handshake.
            let notify_fd = recv_fd(parent_sock).map_err(SandboxError::Io)?;
            write_byte(parent_sock, 1).map_err(SandboxError::Io)?;
            Ok(SandboxProcess {
                pid,
                pidfd,
                notify_fd,
            })
        })();

        unsafe {
            libc::close(parent_sock);
        }
        if result.is_err() {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                let mut status: i32 = 0;
                libc::waitpid(pid, &mut status, 0);
            }
        }
        result
    }
}

#[cfg(target_os = "linux")]
pub use imp::{spawn_sandbox, wait_pid};

#[cfg(not(target_os = "linux"))]
pub fn spawn_sandbox(
    _ctx: ChildCtx,
    _policy: &Policy,
) -> Result<SandboxProcess, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "clone3 namespace isolation requires Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn wait_pid(_pid: i32) -> Result<i32, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "process wait requires Linux",
    ))
}

#[cfg(target_os = "linux")]
pub(crate) use imp::send_fd;

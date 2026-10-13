//! Terminal / PTY support (`process.terminal`, T016).
//!
//! Spec: `../spec/subsystems/terminal-io.md`. In-container: allocate a PTY,
//! bind it to `/dev/console`, attach it to stdio, and pass the master to the
//! host. Host side: deliver the master over the `--console-socket` or, for a
//! foreground `run`, pump host stdio against the master with SIGWINCH resize.

#![allow(dead_code)]

use crate::error::{CrageError, Result};
use crate::process::{ChildError, ChildResult};
use crate::sys;
use std::os::raw::{c_char, c_void};
use std::sync::atomic::{AtomicI32, Ordering};

const USE_DEVNUL: i32 = -1;

fn child_err(msg: &'static str) -> ChildError {
    ChildError {
        errno: sys::errno(),
        msg,
    }
}

// ---------------------------------------------------------------------------
// Window size
// ---------------------------------------------------------------------------

/// Read the window size of `fd`; `None` if it is not a tty (`ENOTTY`).
pub fn get_winsize(fd: i32) -> Option<sys::WinSize> {
    let mut ws = sys::WinSize::default();
    // SAFETY: `ws` is a valid `winsize` for the duration of the call.
    let r = unsafe { sys::ioctl(fd, sys::TIOCGWINSZ, &mut ws as *mut sys::WinSize) };
    if r < 0 {
        return None;
    }
    Some(ws)
}

/// Set the window size of `fd`; best effort.
pub fn set_winsize(fd: i32, ws: &sys::WinSize) -> bool {
    // SAFETY: `ws` is a valid `winsize` for the duration of the call.
    unsafe { sys::ioctl(fd, sys::TIOCSWINSZ, ws as *const sys::WinSize) >= 0 }
}

/// Copy the window size from `from` to `to`; a no-op if `from` is not a tty.
pub fn copy_winsize(from: i32, to: i32) -> bool {
    match get_winsize(from) {
        Some(ws) if ws.ws_row != 0 || ws.ws_col != 0 => set_winsize(to, &ws),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Console socket (host side)
// ---------------------------------------------------------------------------

/// Connect to the caller-provided console socket (`terminal-io.md` §7.1).
///
/// A leading `@` selects the Linux abstract namespace. The returned fd is
/// owned by the caller. `Q-TTY-1` (connect vs accept) is unresolved; this
/// follows the runc convention (the runtime connects to a bound socket).
pub fn connect_console_socket(path: &str) -> Result<i32> {
    // SAFETY: raw socket creation.
    let fd = unsafe { sys::socket(sys::AF_UNIX, sys::SOCK_STREAM | sys::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(CrageError::new(sys::errno(), "socket(AF_UNIX) failed"));
    }
    // SAFETY: zeroed sockaddr_un is valid.
    let mut addr: sys::SockAddrUn = unsafe { core::mem::zeroed() };
    addr.sun_family = sys::AF_UNIX as u16;
    let len = if let Some(abstract_name) = path.strip_prefix('@') {
        let bytes = abstract_name.as_bytes();
        if bytes.is_empty() || bytes.len() > 107 {
            // SAFETY: closing the fd we just created.
            unsafe { sys::close(fd) };
            return Err(CrageError::new(0, "invalid abstract console socket name"));
        }
        addr.sun_path[1..1 + bytes.len()].copy_from_slice(bytes);
        2 + 1 + bytes.len()
    } else {
        let bytes = path.as_bytes();
        if bytes.is_empty() || bytes.len() > 107 {
            // SAFETY: closing the fd we just created.
            unsafe { sys::close(fd) };
            return Err(CrageError::new(0, "invalid console socket path"));
        }
        addr.sun_path[..bytes.len()].copy_from_slice(bytes);
        // sun_path is NUL-terminated; the zeroed array already holds the NUL.
        2 + bytes.len() + 1
    };
    // SAFETY: `addr` is a valid sockaddr_un of length `len`.
    let r = unsafe { sys::connect(fd, &addr as *const _ as *const c_void, len as u32) };
    if r < 0 {
        let errno = sys::errno();
        // SAFETY: closing the fd we just created.
        unsafe { sys::close(fd) };
        return Err(CrageError::new(
            errno,
            format!("cannot connect to console socket `{path}`"),
        ));
    }
    Ok(fd)
}

/// Send the PTY `master` to the console socket.
pub fn send_master(sock: i32, master: i32) -> Result<()> {
    crate::process::send_fd_message(sock, master)
        .map_err(|e| CrageError::new(e, "cannot send PTY master to console socket"))
}

// ---------------------------------------------------------------------------
// In-container PTY setup
// ---------------------------------------------------------------------------

fn mkdir_if_needed(path: *const c_char) {
    // SAFETY: NUL-terminated path literal.
    let r = unsafe { sys::mkdir(path, 0o755) };
    if r < 0 && sys::errno() != sys::EEXIST {
        // Leave the later mount to surface the errno.
    }
}

fn mount_devpts() -> i32 {
    let source = b"devpts\0";
    let target = b"/dev/pts\0";
    let fstype = b"devpts\0";
    // Prefer a private devpts instance with an accessible ptmx.
    let data = b"newinstance,mode=0620,ptmxmode=0666\0";
    // SAFETY: all pointers are NUL-terminated literals.
    let r = unsafe {
        sys::mount(
            source.as_ptr() as *const c_char,
            target.as_ptr() as *const c_char,
            fstype.as_ptr() as *const c_char,
            0,
            data.as_ptr() as *const c_void,
        )
    };
    if r == 0 {
        return 0;
    }
    // Older kernels reject `ptmxmode`; retry with the base options.
    let data = b"newinstance,mode=0620\0";
    // SAFETY: as above.
    unsafe {
        sys::mount(
            source.as_ptr() as *const c_char,
            target.as_ptr() as *const c_char,
            fstype.as_ptr() as *const c_char,
            0,
            data.as_ptr() as *const c_void,
        )
    }
}

fn pts_path(ptn: u32) -> ([u8; 32], usize) {
    const PREFIX: &[u8] = b"/dev/pts/";
    let mut buf = [0u8; 32];
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut digits = [0u8; 10];
    let mut d = 0;
    let mut v = ptn;
    if v == 0 {
        digits[0] = b'0';
        d = 1;
    } else {
        while v > 0 {
            digits[d] = b'0' + (v % 10) as u8;
            v /= 10;
            d += 1;
        }
    }
    let mut i = PREFIX.len();
    for j in (0..d).rev() {
        buf[i] = digits[j];
        i += 1;
    }
    buf[i] = 0;
    i += 1;
    (buf, i)
}

/// Clear `ONLCR` on `fd` so container newlines are not translated to CRLF.
fn clear_onlcr(fd: i32) {
    let mut tio = sys::Termios::default();
    // SAFETY: `tio` is a valid `termios`.
    if unsafe { sys::tcgetattr(fd, &mut tio as *mut sys::Termios) } < 0 {
        return;
    }
    tio.c_oflag &= !sys::ONLCR;
    // SAFETY: `tio` is a valid `termios`; `TCSANOW` applies immediately.
    unsafe { sys::tcsetattr(fd, sys::TCSANOW, &tio as *const sys::Termios) };
}

/// In-container terminal setup: `setsid`, allocate a PTY, bind `/dev/console`,
/// attach stdio, and pass the master to the host over `pass_fd`.
pub fn open_pty(pass_fd: i32) -> ChildResult<()> {
    // A new session is required before `TIOCSCTTY`.
    if unsafe { sys::setsid() } < 0 {
        return Err(child_err("setsid"));
    }

    mkdir_if_needed(b"/dev\0".as_ptr() as *const c_char);
    mkdir_if_needed(b"/dev/pts\0".as_ptr() as *const c_char);
    if mount_devpts() < 0 {
        return Err(child_err("mount devpts"));
    }

    // Allocate the PTY from the private devpts instance.
    let master = unsafe {
        sys::open(
            b"/dev/pts/ptmx\0".as_ptr() as *const c_char,
            sys::O_RDWR | sys::O_NOCTTY | sys::O_CLOEXEC,
            0,
        )
    };
    if master < 0 {
        return Err(child_err("open /dev/pts/ptmx"));
    }
    let zero: i32 = 0;
    // SAFETY: unlock the pty (TIOCSPTLCK with 0).
    unsafe { sys::ioctl(master, sys::TIOCSPTLCK, &zero as *const i32) };

    let mut ptn: u32 = 0;
    // SAFETY: retrieve the pts number.
    if unsafe { sys::ioctl(master, sys::TIOCGPTN, &mut ptn as *mut u32) } < 0 {
        // SAFETY: closing the master we opened.
        unsafe { sys::close(master) };
        return Err(child_err("TIOCGPTN"));
    }
    let (path, _path_len) = pts_path(ptn);
    let path_ptr = path.as_ptr() as *const c_char;

    // Bind /dev/console to the PTY.
    // SAFETY: unlink an existing placeholder, then symlink.
    unsafe {
        sys::unlink(b"/dev/console\0".as_ptr() as *const c_char);
    }
    // SAFETY: `path` is NUL-terminated.
    if unsafe { sys::symlink(path_ptr, b"/dev/console\0".as_ptr() as *const c_char) } < 0 {
        // EROFS fallback: bind-mount the pty directly onto /dev/console.
        let errno = sys::errno();
        if errno == sys::EROFS {
            // SAFETY: bind mount of the pty device onto /dev/console.
            let r = unsafe {
                sys::mount(
                    path_ptr,
                    b"/dev/console\0".as_ptr() as *const c_char,
                    core::ptr::null(),
                    0x1000,
                    core::ptr::null(),
                )
            };
            if r < 0 {
                // SAFETY: closing the master we opened.
                unsafe { sys::close(master) };
                return Err(child_err("bind /dev/console"));
            }
        } else {
            // SAFETY: closing the master we opened.
            unsafe { sys::close(master) };
            return Err(child_err("symlink /dev/console"));
        }
    }

    // Attach the pty slave to stdio.
    // SAFETY: open the slave for read/write.
    let slave = unsafe { sys::open(path_ptr, sys::O_RDWR | sys::O_CLOEXEC, 0) };
    if slave < 0 {
        // SAFETY: closing the master we opened.
        unsafe { sys::close(master) };
        return Err(child_err("open pty slave"));
    }
    // SAFETY: dup3 the slave onto 0/1/2 (flags 0 => not CLOEXEC).
    unsafe {
        sys::dup3(slave, 0, 0);
        sys::dup3(slave, 1, 0);
        sys::dup3(slave, 2, 0);
    }
    if slave > 2 {
        // SAFETY: close our original slave fd.
        unsafe { sys::close(slave) };
    }

    // Make the pty the controlling terminal of the new session.
    if unsafe { sys::ioctl(0, sys::TIOCSCTTY, 0i32) } < 0 {
        // SAFETY: closing the master we opened.
        unsafe { sys::close(master) };
        return Err(child_err("TIOCSCTTY"));
    }

    // Clear output newline translation.
    clear_onlcr(1);

    // Hand the master to the host, then drop our copy.
    crate::process::send_fd_set(pass_fd, &[(0, master)]).map_err(|e| ChildError {
        errno: e,
        msg: "send pty master",
    })?;
    // SAFETY: close the master copy now owned by the host.
    unsafe { sys::close(master) };
    Ok(())
}

/// Marker for a setup that does not detach stdio to `/dev/null`.
pub const fn keep_stdio() -> i32 {
    USE_DEVNUL
}

// ---------------------------------------------------------------------------
// Host supervision pump
// ---------------------------------------------------------------------------

static PUMP_SIGNAL_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn pump_signal_handler(signal: i32) {
    let fd = PUMP_SIGNAL_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = [signal as u8];
        // SAFETY: async-signal-safe `write` to the self-pipe.
        unsafe {
            sys::write(fd, byte.as_ptr() as *const c_void, 1);
        }
    }
}

fn write_all(fd: i32, mut buf: &[u8]) {
    while !buf.is_empty() {
        // SAFETY: raw write of a valid slice.
        let n = unsafe { sys::write(fd, buf.as_ptr() as *const c_void, buf.len()) };
        if n > 0 {
            buf = &buf[n as usize..];
        } else if n < 0 && sys::errno() == sys::EINTR {
            continue;
        } else {
            break;
        }
    }
}

fn read_some(fd: i32, buf: &mut [u8]) -> isize {
    // SAFETY: raw read into a valid slice.
    unsafe { sys::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) }
}

fn decode_status(status: i32) -> i32 {
    if sys::wifexited(status) {
        sys::wexitstatus(status)
    } else {
        128 + sys::wtermsig(status)
    }
}

/// Non-blocking reap of all descendants; records `child_pid`'s status.
fn reap_children(child_pid: i32, child_status: &mut Option<i32>) {
    loop {
        let mut st = 0i32;
        // SAFETY: reaping our own descendants (subreaper).
        let w = unsafe { sys::waitpid(-1, &mut st, sys::WNOHANG) };
        if w == child_pid {
            *child_status = Some(st);
        }
        if w <= 0 {
            break;
        }
    }
}

/// Signal-driven pump that forwards host stdin/stdout against `master`,
/// propagates window-size changes, and reaps `child_pid`. Returns the payload
/// exit status (`terminal-io.md` §7.3).
pub fn supervise(master: i32, child_pid: i32) -> Result<i32> {
    let mut pipe_fds = [-1i32; 2];
    // SAFETY: `pipe_fds` is a valid two-element array.
    if unsafe { sys::pipe(pipe_fds.as_mut_ptr()) } < 0 {
        return Err(CrageError::new(sys::errno(), "pipe failed"));
    }
    let (sig_r, sig_w) = (pipe_fds[0], pipe_fds[1]);
    PUMP_SIGNAL_FD.store(sig_w, Ordering::Relaxed);
    // SAFETY: installing our own handlers; previous dispositions restored below.
    unsafe {
        sys::signal(
            sys::SIGCHLD,
            pump_signal_handler as extern "C" fn(i32) as usize,
        );
        sys::signal(
            sys::SIGWINCH,
            pump_signal_handler as extern "C" fn(i32) as usize,
        );
    }

    let status = pump_loop(master, child_pid, sig_r);

    PUMP_SIGNAL_FD.store(-1, Ordering::Relaxed);
    // SAFETY: restore default dispositions and close the self-pipe.
    unsafe {
        sys::signal(sys::SIGCHLD, sys::SIG_DFL);
        sys::signal(sys::SIGWINCH, sys::SIG_DFL);
        sys::close(sig_r);
        sys::close(sig_w);
    }
    status.map(decode_status)
}

fn pump_loop(master: i32, child_pid: i32, sig_r: i32) -> Result<i32> {
    const STDOUT: i32 = 1;
    const STDIN: i32 = 0;

    copy_winsize(STDIN, master);

    let mut child_status: Option<i32> = None;
    let mut stdin_open = true;
    let mut master_open = true;

    // The child may have exited before our SIGCHLD handler was installed; reap
    // any such zombie before blocking in `poll`.
    reap_children(child_pid, &mut child_status);

    loop {
        if child_status.is_some() && !master_open {
            break;
        }
        // Guard against a missed SIGCHLD (delivered before installation): the
        // bounded poll timeout re-checks below.
        if child_status.is_none() {
            reap_children(child_pid, &mut child_status);
            if child_status.is_some() && !master_open {
                break;
            }
        }
        let mut fds = [
            sys::PollFd {
                fd: if master_open { master } else { -1 },
                events: sys::POLLIN,
                revents: 0,
            },
            sys::PollFd {
                fd: if stdin_open { STDIN } else { -1 },
                events: sys::POLLIN,
                revents: 0,
            },
            sys::PollFd {
                fd: sig_r,
                events: sys::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is a valid three-element pollfd array.
        let r = unsafe { sys::poll(fds.as_mut_ptr(), 3, 1000) };
        if r < 0 {
            if sys::errno() == sys::EINTR {
                continue;
            }
            return Err(CrageError::new(sys::errno(), "poll failed"));
        }
        if r == 0 {
            // Timeout: loop to re-check the child (missed-SIGCHLD guard).
            continue;
        }

        if fds[2].revents != 0 {
            let mut buf = [0u8; 64];
            let n = read_some(sig_r, &mut buf);
            for &sig in buf.iter().take(n.max(0) as usize) {
                if sig == sys::SIGWINCH as u8 {
                    copy_winsize(STDIN, master);
                } else if sig == sys::SIGCHLD as u8 {
                    reap_children(child_pid, &mut child_status);
                }
            }
        }

        if stdin_open && fds[1].revents & (sys::POLLIN | sys::POLLHUP | sys::POLLERR) != 0 {
            let mut buf = [0u8; 4096];
            let n = read_some(STDIN, &mut buf);
            if n > 0 {
                write_all(master, &buf[..n as usize]);
            } else if n == 0 {
                // EOF: signal the pty line discipline, then stop forwarding.
                write_all(master, &[0x04u8]);
                stdin_open = false;
            } else if sys::errno() != sys::EINTR {
                stdin_open = false;
            }
        }

        if master_open && fds[0].revents & (sys::POLLIN | sys::POLLHUP | sys::POLLERR) != 0 {
            let mut buf = [0u8; 4096];
            let n = read_some(master, &mut buf);
            if n > 0 {
                write_all(STDOUT, &buf[..n as usize]);
            } else if n == 0 {
                master_open = false;
            } else if sys::errno() != sys::EINTR {
                // EIO: the last slave fd closed (hangup).
                master_open = false;
            }
        }
    }

    Ok(child_status.unwrap_or(0))
}

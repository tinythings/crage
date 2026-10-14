//! Container init process creation: clone3/clone, the second sync socket,
//! intermediate processes, pid reporting, and `SCM_RIGHTS` fd passing.
//!
//! Spec: `../spec/subsystems/process-creation.md`, `../spec/CONTRACTS.md` C2,
//! `../spec/KERNEL_INTERFACES.md` §1.1/§2, `../spec/RUST_IMPLEMENTATION.md` §5.
//!
//! Hard rule: everything after `clone` on the child path is **allocation-free
//! and async-signal-safe** — only raw syscalls and stack buffers, and the child
//! terminates via `libc::_exit`, never `std::process::exit`. The child helper
//! functions therefore return the stack-only [`ChildError`] rather than the
//! heap-backed [`crate::error::CrageError`].

#![allow(dead_code)]

use crate::error::{CrageError, Result};
use crate::namespaces::{
    NamespacePlan, CLONE_NEWCGROUP, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWTIME, CLONE_NEWUSER,
};
use crate::sys;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Maximum error message captured from the sync socket (mirrors crun's 1024 cap).
const SYNC_MSG_MAX: usize = 1024;

/// `CMSG_SPACE` for a single fd.
const CMSG_SPACE_FD: usize = 16 + 8;
/// `CMSG_LEN` for a single fd.
const CMSG_LEN_FD: usize = 16 + 4;

/// Child entrypoint. Returns the process exit code.
pub type EntryFn = fn() -> i32;

/// Which clone mechanism to use (test hook; `../spec/KERNEL_INTERFACES.md` §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneStrategy {
    /// `clone3(CLONE_INTO_CGROUP)` when a cgroup dirfd is given, else `clone`.
    Auto,
    /// Force the `clone(2)` fallback path.
    ForceClone,
    /// Force `clone3` even without a cgroup dirfd (test hook).
    ForceClone3,
}

/// A host-side handle to a created init.
pub struct Spawned {
    /// Host pid of the container init.
    pub pid: i32,
    /// Host end of the second sync socket.
    pub sync: SyncSocket,
    /// True when the init was placed in `cgroup_fd` by
    /// `clone3(CLONE_INTO_CGROUP)` (no post-clone move needed).
    pub cgroup_applied: bool,
}

/// Error carried on the allocation-free child path (no heap `String`).
#[derive(Clone, Copy, Debug)]
pub struct ChildError {
    pub errno: i32,
    pub msg: &'static str,
}

pub type ChildResult<T> = core::result::Result<T, ChildError>;

/// Close every inherited descriptor `>= 3` except those listed in `keep`
/// (`libcrun_close_inherited_fds`, `configuration.md` §7.5).
///
/// Linux `close_range(2)` closes the gaps between the (small, sparse) kept
/// descriptors: O(number-of-kept) syscalls, any descriptor number, independent
/// of `RLIMIT_NOFILE`. On kernels without `close_range` a `/proc/self/fd` scan
/// closes the remainder without assuming a fixed upper bound.
///
/// Allocation-free and async-signal-safe (only raw syscalls and stack buffers),
/// so it is valid on the post-`clone`/`fork` child path. Fails closed: if the
/// descriptors cannot be enumerated the child must not continue. `keep` is
/// sorted in place.
pub(crate) fn close_inherited_fds(keep: &mut [i32]) -> ChildResult<()> {
    insertion_sort(keep);
    if close_gaps_with_close_range(keep)? {
        return Ok(());
    }
    close_scan_proc_fd(keep)
}

/// Force the `/proc/self/fd` fallback path (test hook). Sorts `keep` in place.
#[doc(hidden)]
pub fn close_inherited_fds_fallback(keep: &mut [i32]) -> ChildResult<()> {
    insertion_sort(keep);
    close_scan_proc_fd(keep)
}

/// In-place insertion sort (stack only; the keep set is tiny).
fn insertion_sort(v: &mut [i32]) {
    let mut i = 1;
    while i < v.len() {
        let key = v[i];
        let mut j = i;
        while j > 0 && v[j - 1] > key {
            v[j] = v[j - 1];
            j -= 1;
        }
        v[j] = key;
        i += 1;
    }
}

/// `close_range(first, last)` with `flags = 0`. Returns `Ok(false)` when the
/// kernel does not implement `close_range` (caller falls back), `Ok(true)` on
/// success, and `Err` on any other failure (fail closed).
fn close_range(first: u32, last: u32) -> ChildResult<bool> {
    if first > last {
        return Ok(true);
    }
    // SAFETY: `close_range` takes three scalar arguments.
    let r = unsafe { sys::syscall(sys::SYS_CLOSE_RANGE, first as i64, last as i64, 0i64) };
    if r < 0 {
        let errno = sys::errno();
        if errno == sys::ENOSYS || errno == sys::EINVAL {
            return Ok(false);
        }
        return Err(ChildError {
            errno,
            msg: "close_range",
        });
    }
    Ok(true)
}

/// Close `[3, u32::MAX]` minus `keep` by closing the gaps between the sorted
/// keep values. `Ok(false)` means `close_range` is unavailable.
fn close_gaps_with_close_range(keep: &[i32]) -> ChildResult<bool> {
    let mut low: u32 = 3;
    for &k in keep {
        if k < 3 {
            continue;
        }
        let ku = k as u32;
        if ku < low {
            continue;
        }
        if ku > low && !close_range(low, ku - 1)? {
            return Ok(false);
        }
        low = match ku.checked_add(1) {
            Some(v) => v,
            None => return Ok(true),
        };
    }
    close_range(low, u32::MAX)
}

/// Fallback for kernels without `close_range`: enumerate `/proc/self/fd` with
/// raw `getdents64` into a stack buffer and close every descriptor `>= 3` that
/// is neither `keep` nor the directory fd. No fixed maximum; no heap.
fn close_scan_proc_fd(keep: &[i32]) -> ChildResult<()> {
    // SAFETY: fixed NUL-terminated path.
    let dirfd = unsafe {
        sys::open(
            b"/proc/self/fd\0".as_ptr() as *const std::os::raw::c_char,
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_CLOEXEC,
            0,
        )
    };
    if dirfd < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "open /proc/self/fd",
        });
    }
    let mut buf = [0u8; 4096];
    let mut batch = [0i32; 64];
    loop {
        // SAFETY: `buf` is a valid writable buffer; `dirfd` is an open dir.
        let n = unsafe {
            sys::syscall(
                sys::SYS_GETDENTS64,
                dirfd as i64,
                buf.as_mut_ptr() as i64,
                buf.len() as i64,
            )
        };
        if n < 0 {
            let errno = sys::errno();
            if errno == sys::EINTR {
                continue;
            }
            // SAFETY: closing the directory we opened.
            unsafe { sys::close(dirfd) };
            return Err(ChildError {
                errno,
                msg: "getdents64 /proc/self/fd",
            });
        }
        if n == 0 {
            break;
        }
        let total = n as usize;
        let mut off = 0usize;
        let mut bcount = 0usize;
        // `struct linux_dirent64`: d_ino(8) d_off(8) d_reclen(2) d_type(1) name.
        while off + 20 <= total {
            let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
            if reclen < 20 || off + reclen > total {
                break;
            }
            if let Some(fd) = parse_fd(&buf[off + 19..off + reclen]) {
                if fd >= 3 && fd != dirfd && !keep.contains(&fd) {
                    if bcount == batch.len() {
                        close_all(&batch[..bcount]);
                        bcount = 0;
                    }
                    batch[bcount] = fd;
                    bcount += 1;
                }
            }
            off += reclen;
        }
        close_all(&batch[..bcount]);
    }
    // SAFETY: closing the directory we opened.
    unsafe { sys::close(dirfd) };
    Ok(())
}

fn close_all(fds: &[i32]) {
    for &fd in fds {
        // SAFETY: best-effort close of an enumerated descriptor.
        unsafe {
            sys::close(fd);
        }
    }
}

/// Parse a decimal descriptor name; `None` for `.`/`..` or malformed input.
fn parse_fd(name: &[u8]) -> Option<i32> {
    let mut value: i32 = 0;
    let mut any = false;
    for &b in name {
        if b == 0 {
            break;
        }
        if b.is_ascii_digit() {
            value = value.checked_mul(10)?.checked_add((b - b'0') as i32)?;
            any = true;
        } else {
            return None;
        }
    }
    if any {
        Some(value)
    } else {
        None
    }
}

/// Optional per-container child setup applied after namespaces and before the
/// entrypoint. Built in the parent; read (COW) by the child.
#[derive(Default)]
pub struct ContainerSetup {
    /// Rootfs/pivot setup (T008).
    pub rootfs: Option<crate::rootfs::RootfsSetup>,
    /// Capabilities / no_new_privileges / keyring (T010).
    pub credentials: Option<crate::credentials::CredentialSetup>,
    /// User namespace maps / set_id_init / supplementary groups (T018).
    pub userns: Option<crate::userns::UsernsSetup>,
    /// Mounts and masked/read-only paths (T009).
    pub mounts: Option<crate::mounts::MountTable>,
    /// Container init payload (T011): when set, the child runs the OCI payload
    /// after setup instead of the `entry` callback.
    pub init: Option<crate::container::InitSpec>,
    /// C1 sync socket (child end); set by `create` (B004). `None` disables the
    /// mount-ready/setup-done rendezvous.
    pub sync_fd: Option<i32>,
    /// Compiled seccomp filter (T019), applied after capabilities.
    pub seccomp: Option<Vec<crate::seccomp::SockFilter>>,
    /// Flags for the seccomp filter installation.
    pub seccomp_flags: u32,
    /// Terminal setup (T016); `None` for a non-terminal container.
    pub terminal: Option<TerminalSetup>,
}

/// Terminal setup for a `process.terminal` container (T016).
#[derive(Clone, Copy)]
pub struct TerminalSetup {
    /// Child end of the socketpair used to pass the PTY master to the host.
    pub pass_fd: i32,
}

// ---------------------------------------------------------------------------
// Raw helpers (no allocation)
// ---------------------------------------------------------------------------

fn raw_write(fd: i32, buf: &[u8]) -> std::result::Result<(), i32> {
    let mut off = 0;
    while off < buf.len() {
        // SAFETY: `buf[off..]` is a valid readable slice.
        let r = unsafe {
            sys::write(
                fd,
                buf[off..].as_ptr() as *const core::ffi::c_void,
                buf.len() - off,
            )
        };
        if r < 0 {
            let e = sys::errno();
            if e == sys::EINTR {
                continue;
            }
            return Err(e);
        }
        if r == 0 {
            return Err(0);
        }
        off += r as usize;
    }
    Ok(())
}

fn raw_read_exact(fd: i32, buf: &mut [u8]) -> std::result::Result<(), i32> {
    let mut off = 0;
    while off < buf.len() {
        // SAFETY: `buf[off..]` is a valid writable slice.
        let r = unsafe {
            sys::read(
                fd,
                buf[off..].as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() - off,
            )
        };
        if r < 0 {
            let e = sys::errno();
            if e == sys::EINTR {
                continue;
            }
            return Err(e);
        }
        if r == 0 {
            return Err(0);
        }
        off += r as usize;
    }
    Ok(())
}

/// Status read from the sync socket.
enum Status {
    Success,
    Error {
        errno: i32,
        len: usize,
        buf: [u8; SYNC_MSG_MAX],
    },
}

fn recv_status(fd: i32) -> std::result::Result<Status, i32> {
    let mut code = [0u8; 4];
    raw_read_exact(fd, &mut code)?;
    let code = i32::from_ne_bytes(code);
    if code == 0 {
        return Ok(Status::Success);
    }
    let mut size_bytes = [0u8; 8];
    raw_read_exact(fd, &mut size_bytes)?;
    let mut size = u64::from_ne_bytes(size_bytes) as usize;
    if size > SYNC_MSG_MAX {
        size = SYNC_MSG_MAX;
    }
    let mut buf = [0u8; SYNC_MSG_MAX];
    if size > 0 {
        raw_read_exact(fd, &mut buf[..size])?;
    }
    Ok(Status::Error {
        errno: code,
        len: size,
        buf,
    })
}

fn send_status_error(fd: i32, errno: i32, msg: &str) -> std::result::Result<(), i32> {
    raw_write(fd, &errno.to_ne_bytes())?;
    let size = (msg.len() + 1) as u64;
    raw_write(fd, &size.to_ne_bytes())?;
    raw_write(fd, msg.as_bytes())?;
    raw_write(fd, &[0u8])?;
    Ok(())
}

fn send_plain(fd: i32, value: i32) -> std::result::Result<(), i32> {
    raw_write(fd, &value.to_ne_bytes())
}

/// Host-side C1 barrier: wait for an OK token, or propagate the init's error.
pub fn sync_expect(fd: i32) -> Result<()> {
    match recv_status(fd) {
        Ok(Status::Success) => Ok(()),
        Ok(Status::Error { errno, len, buf }) => {
            let msg = String::from_utf8_lossy(&buf[..len]).into_owned();
            Err(CrageError::new(errno, msg))
        }
        Err(e) => Err(CrageError::new(e, "read status from sync socket")),
    }
}

/// Host-side C1 barrier: send OK followed by the hook state JSON payload.
pub fn sync_send_state(fd: i32, state: &[u8]) -> Result<()> {
    send_plain(fd, 0).map_err(|e| CrageError::new(e, "write sync socket"))?;
    raw_write(fd, &(state.len() as u64).to_ne_bytes())
        .map_err(|e| CrageError::new(e, "write sync socket"))?;
    raw_write(fd, state).map_err(|e| CrageError::new(e, "write sync socket"))?;
    Ok(())
}

/// Host-side C1 barrier: abort the init with an error.
pub fn sync_send_error(fd: i32, errno: i32, msg: &str) -> Result<()> {
    send_status_error(fd, errno, msg).map_err(|e| CrageError::new(e, "write sync socket"))
}

/// Child-side C1 barrier: receive OK + the state JSON payload into `buf`.
fn sync_recv_state(fd: i32, buf: &mut [u8]) -> ChildResult<usize> {
    let mut code = [0u8; 4];
    raw_read_exact(fd, &mut code).map_err(|e| ChildError {
        errno: e,
        msg: "sync read",
    })?;
    let code = i32::from_ne_bytes(code);
    if code != 0 {
        // Host aborted: drain the error payload.
        let mut size_bytes = [0u8; 8];
        let _ = raw_read_exact(fd, &mut size_bytes);
        let size = (u64::from_ne_bytes(size_bytes) as usize).min(1024);
        let mut tmp = [0u8; 1024];
        if size > 0 {
            let _ = raw_read_exact(fd, &mut tmp[..size]);
        }
        return Err(ChildError {
            errno: code,
            msg: "host aborted",
        });
    }
    let mut size_bytes = [0u8; 8];
    raw_read_exact(fd, &mut size_bytes).map_err(|e| ChildError {
        errno: e,
        msg: "sync read",
    })?;
    let len = (u64::from_ne_bytes(size_bytes) as usize).min(buf.len());
    if len > 0 {
        raw_read_exact(fd, &mut buf[..len]).map_err(|e| ChildError {
            errno: e,
            msg: "sync read",
        })?;
    }
    Ok(len)
}

// ---------------------------------------------------------------------------
// SCM_RIGHTS fd passing
// ---------------------------------------------------------------------------

#[repr(C)]
struct Iovec {
    iov_base: *mut core::ffi::c_void,
    iov_len: usize,
}

#[repr(C)]
struct Msghdr {
    msg_name: *mut core::ffi::c_void,
    msg_namelen: u32,
    msg_iov: *mut Iovec,
    msg_iovlen: usize,
    msg_control: *mut core::ffi::c_void,
    msg_controllen: usize,
    msg_flags: i32,
}

#[repr(C)]
struct Cmsghdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

fn send_one_fd(fd: i32, index: u32, payload_fd: i32) -> std::result::Result<(), i32> {
    let mut iov = Iovec {
        iov_base: &index as *const u32 as *mut core::ffi::c_void,
        iov_len: 4,
    };
    let mut control = [0u8; CMSG_SPACE_FD];
    // SAFETY: `control` is large enough for a cmsghdr plus one int.
    unsafe {
        let hdr = control.as_mut_ptr() as *mut Cmsghdr;
        (*hdr).cmsg_len = CMSG_LEN_FD;
        (*hdr).cmsg_level = sys::SOL_SOCKET;
        (*hdr).cmsg_type = sys::SCM_RIGHTS;
        *(control.as_mut_ptr().add(16) as *mut i32) = payload_fd;
    }
    let mut msg = Msghdr {
        msg_name: core::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut core::ffi::c_void,
        msg_controllen: CMSG_SPACE_FD,
        msg_flags: 0,
    };
    // SAFETY: `msg` points at valid stack structures for the duration of the call.
    let r = unsafe { sys::sendmsg(fd, &mut msg as *mut Msghdr as *const core::ffi::c_void, 0) };
    if r < 0 {
        return Err(sys::errno());
    }
    Ok(())
}

/// Send `payload_fd` over `fd` with a single-byte data payload (console-socket
/// delivery, `terminal-io.md` §7.1).
pub fn send_fd_message(fd: i32, payload_fd: i32) -> std::result::Result<(), i32> {
    let mut byte = [0u8; 1];
    let mut iov = Iovec {
        iov_base: byte.as_mut_ptr() as *mut core::ffi::c_void,
        iov_len: 1,
    };
    let mut control = [0u8; CMSG_SPACE_FD];
    // SAFETY: `control` is large enough for a cmsghdr plus one int.
    unsafe {
        let hdr = control.as_mut_ptr() as *mut Cmsghdr;
        (*hdr).cmsg_len = CMSG_LEN_FD;
        (*hdr).cmsg_level = sys::SOL_SOCKET;
        (*hdr).cmsg_type = sys::SCM_RIGHTS;
        *(control.as_mut_ptr().add(16) as *mut i32) = payload_fd;
    }
    let msg = Msghdr {
        msg_name: core::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut core::ffi::c_void,
        msg_controllen: CMSG_SPACE_FD,
        msg_flags: 0,
    };
    // SAFETY: `msg` points at valid stack structures for the duration of the call.
    let r = unsafe { sys::sendmsg(fd, &msg as *const Msghdr as *const core::ffi::c_void, 0) };
    if r < 0 {
        return Err(sys::errno());
    }
    Ok(())
}

fn recv_one_fd(fd: i32) -> std::result::Result<(u32, RawFd), i32> {
    let mut payload: u32 = 0;
    let mut iov = Iovec {
        iov_base: &mut payload as *mut u32 as *mut core::ffi::c_void,
        iov_len: 4,
    };
    let mut control = [0u8; CMSG_SPACE_FD];
    let mut msg = Msghdr {
        msg_name: core::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut core::ffi::c_void,
        msg_controllen: CMSG_SPACE_FD,
        msg_flags: 0,
    };
    // SAFETY: `msg` points at valid stack structures.
    let r = unsafe { sys::recvmsg(fd, &mut msg as *mut Msghdr as *mut core::ffi::c_void, 0) };
    if r < 0 {
        return Err(sys::errno());
    }
    // SAFETY: the control buffer was populated by the kernel.
    let (len, level, typ) = unsafe {
        let hdr = control.as_ptr() as *const Cmsghdr;
        ((*hdr).cmsg_len, (*hdr).cmsg_level, (*hdr).cmsg_type)
    };
    if len < CMSG_LEN_FD || level != sys::SOL_SOCKET || typ != sys::SCM_RIGHTS {
        return Err(0);
    }
    // SAFETY: one int fd follows the cmsghdr.
    let received = unsafe { *(control.as_ptr().add(16) as *const i32) };
    Ok((payload, received))
}

/// Send a set of `(index, fd)` entries. An empty slice sends only a zero count.
pub fn send_fd_set(fd: i32, entries: &[(u32, RawFd)]) -> std::result::Result<(), i32> {
    send_plain(fd, entries.len() as i32)?;
    for (index, payload_fd) in entries {
        send_one_fd(fd, *index, *payload_fd)?;
    }
    Ok(())
}

/// Receive a set of `(index, fd)` entries into a caller-provided fixed buffer.
pub fn recv_fd_set(fd: i32, buf: &mut [(u32, RawFd)]) -> std::result::Result<usize, i32> {
    let mut count_bytes = [0u8; 4];
    raw_read_exact(fd, &mut count_bytes)?;
    let count = i32::from_ne_bytes(count_bytes);
    if count < 0 || count as usize > buf.len() {
        return Err(0);
    }
    for slot in buf.iter_mut().take(count as usize) {
        *slot = recv_one_fd(fd)?;
    }
    Ok(count as usize)
}

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

fn socketpair_seqpacket() -> Result<(OwnedFd, OwnedFd)> {
    let mut sv = [-1i32; 2];
    // SAFETY: `sv` is a valid two-element array.
    let r = unsafe {
        sys::socketpair(
            sys::AF_UNIX,
            sys::SOCK_SEQPACKET | sys::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    if r < 0 {
        return Err(CrageError::new(sys::errno(), "socketpair"));
    }
    // SAFETY: both fds were just created and are owned here.
    Ok(unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) })
}

/// Create the C1 sync socketpair (host end, child end) for the lifecycle
/// rendezvous (B004).
pub fn sync_socketpair() -> Result<(OwnedFd, OwnedFd)> {
    socketpair_seqpacket()
}

fn raw_close(fd: i32) {
    // SAFETY: closing an owned fd.
    unsafe {
        sys::close(fd);
    }
}

fn waitpid_ignore_stopped(pid: i32) -> Result<()> {
    let mut status = 0i32;
    loop {
        // SAFETY: `status` is a valid out pointer.
        let r = unsafe { sys::waitpid(pid, &mut status, 0) };
        if r == pid {
            return Ok(());
        }
        if r < 0 && sys::errno() == sys::EINTR {
            continue;
        }
        return Err(CrageError::new(sys::errno(), format!("waitpid `{pid}`")));
    }
}

/// Host end of the second sync socket.
pub struct SyncSocket {
    fd: RawFd,
}

impl SyncSocket {
    fn new(fd: RawFd) -> SyncSocket {
        SyncSocket { fd }
    }

    /// Raw fd (for `recv_fd_set`/`send_fd_set`).
    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    fn send_success(&self) -> Result<()> {
        send_plain(self.fd, 0).map_err(|e| CrageError::new(e, "write to sync socket"))
    }

    fn send_pid(&self, pid: i32) -> Result<()> {
        send_plain(self.fd, pid).map_err(|e| CrageError::new(e, "write pid to sync socket"))
    }

    fn recv_pid(&self) -> Result<i32> {
        let mut buf = [0u8; 4];
        raw_read_exact(self.fd, &mut buf)
            .map_err(|e| CrageError::new(e, "read pid from sync socket"))?;
        Ok(i32::from_ne_bytes(buf))
    }

    fn expect_success(&self) -> Result<()> {
        match recv_status(self.fd) {
            Ok(Status::Success) => Ok(()),
            Ok(Status::Error { errno, len, buf }) => {
                let msg = String::from_utf8_lossy(&buf[..len]).into_owned();
                Err(CrageError::new(errno, msg))
            }
            Err(e) => Err(CrageError::new(e, "read status from sync socket")),
        }
    }

    fn send_fd_set(&self, entries: &[(u32, RawFd)]) -> Result<()> {
        send_fd_set(self.fd, entries).map_err(|e| CrageError::new(e, "send fds"))
    }

    fn recv_fd_set_into(&self, buf: &mut [(u32, RawFd)]) -> Result<usize> {
        recv_fd_set(self.fd, buf).map_err(|e| CrageError::new(e, "receive fds"))
    }
}

impl Drop for SyncSocket {
    fn drop(&mut self) {
        raw_close(self.fd);
    }
}

// ---------------------------------------------------------------------------
// Namespace join fds + userns maps
// ---------------------------------------------------------------------------

fn open_join_fds(plan: &NamespacePlan) -> Result<Vec<std::fs::File>> {
    let mut fds = Vec::with_capacity(plan.joins.len());
    for join in &plan.joins {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .open(&join.path)
            .map_err(|e| {
                CrageError::new(
                    e.raw_os_error().unwrap_or(0),
                    format!("open `{}`", join.path),
                )
            })?;
        fds.push(file);
    }
    Ok(fds)
}

// ---------------------------------------------------------------------------
// Clone
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Default)]
struct CloneArgs {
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

/// Returns `(pid, cgroup_applied)`. `cgroup_applied` is true only when the
/// child was placed in `cgroup_fd` by `clone3(CLONE_INTO_CGROUP)`; on any
/// fallback the caller must move the child into the cgroup itself.
fn clone_process(
    flags: i32,
    cgroup_fd: Option<RawFd>,
    strategy: CloneStrategy,
) -> Result<(i32, bool)> {
    let want_cgroup = cgroup_fd.is_some();
    let try_clone3 = matches!(strategy, CloneStrategy::ForceClone3 | CloneStrategy::Auto)
        && (strategy == CloneStrategy::ForceClone3 || cgroup_fd.is_some());

    if try_clone3 {
        let mut args = CloneArgs {
            exit_signal: sys::SIGCHLD as u64,
            flags: flags as u64,
            ..CloneArgs::default()
        };
        if let Some(fd) = cgroup_fd {
            args.flags |= sys::CLONE_INTO_CGROUP;
            args.cgroup = fd as u64;
        }
        // SAFETY: `args` matches `struct clone_args`; size is exact.
        let pid = unsafe {
            sys::syscall(
                sys::SYS_CLONE3,
                &mut args as *mut CloneArgs,
                core::mem::size_of::<CloneArgs>(),
            ) as i32
        };
        if pid >= 0 {
            return Ok((pid, want_cgroup));
        }
        // Any clone3 error falls back to clone(2).
    }

    // SAFETY: raw clone without CLONE_VM gives the child a COW address space;
    // a NULL stack is therefore safe until the child execs/exits.
    let pid = unsafe {
        sys::syscall(
            sys::SYS_CLONE,
            (flags | sys::SIGCHLD) as i64,
            0i64,
            0i64,
            0i64,
            0i64,
        ) as i32
    };
    if pid < 0 {
        return Err(CrageError::new(sys::errno(), "clone"));
    }
    Ok((pid, false))
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

/// Create the container init and run `entry` in the child.
///
/// Returns the host pid and the host end of the sync socket once the child has
/// completed its setup handshake.
pub fn spawn_init(
    plan: &NamespacePlan,
    cgroup_fd: Option<RawFd>,
    strategy: CloneStrategy,
    entry: EntryFn,
) -> Result<Spawned> {
    spawn_init_with(plan, None, cgroup_fd, strategy, entry)
}

/// Like [`spawn_init`] but applies an optional [`ContainerSetup`] in the child
/// after namespaces and before the entrypoint (T008 rootfs, T010 credentials,
/// T018 userns id-init).
pub fn spawn_init_with(
    plan: &NamespacePlan,
    setup: Option<&ContainerSetup>,
    cgroup_fd: Option<RawFd>,
    strategy: CloneStrategy,
    entry: EntryFn,
) -> Result<Spawned> {
    spawn_init_inner(plan, setup, cgroup_fd, strategy, entry, None)
}

/// Kills and reaps the current container init if the spawn fails.
struct PidGuard {
    pid: i32,
    armed: bool,
}

impl PidGuard {
    fn new(pid: i32) -> PidGuard {
        PidGuard { pid, armed: true }
    }

    fn repoint(&mut self, pid: i32) {
        self.pid = pid;
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PidGuard {
    fn drop(&mut self) {
        if !self.armed || self.pid <= 0 {
            return;
        }
        // SAFETY: best-effort kill of the process we created.
        unsafe {
            sys::kill(self.pid, sys::SIGKILL);
        }
        let mut status = 0i32;
        loop {
            // SAFETY: `status` is a valid out pointer.
            let r = unsafe { sys::waitpid(self.pid, &mut status, 0) };
            if r == self.pid {
                break;
            }
            if r < 0 && sys::errno() == sys::EINTR {
                continue;
            }
            break;
        }
    }
}

#[doc(hidden)]
pub fn spawn_init_inner(
    plan: &NamespacePlan,
    setup: Option<&ContainerSetup>,
    cgroup_fd: Option<RawFd>,
    strategy: CloneStrategy,
    entry: EntryFn,
    mut pid_out: Option<&mut i32>,
) -> Result<Spawned> {
    let join_fds = open_join_fds(plan)?;
    let (host, container) = socketpair_seqpacket()?;
    let host_fd = host.as_raw_fd();
    let container_fd = container.as_raw_fd();
    // Keep the OwnedFd wrappers from closing the raw fds we hand to the child;
    // ownership is managed explicitly below.
    core::mem::forget(host);
    core::mem::forget(container);

    let (pid, cgroup_applied) = clone_process(plan.first_clone_flags, cgroup_fd, strategy)?;
    if let Some(out) = pid_out.as_deref_mut() {
        *out = pid;
    }

    if pid != 0 {
        raw_close(container_fd);
        let mut guard = PidGuard::new(pid);
        let sync = SyncSocket::new(host_fd);
        let mut final_pid = pid;

        if plan.idx_pidns_to_join_immediately.is_some()
            || plan.idx_timens_to_join_immediately.is_some()
        {
            sync.expect_success()?;
            let new_pid = sync.recv_pid()?;
            waitpid_ignore_stopped(pid)?;
            final_pid = new_pid;
            guard.repoint(final_pid);
            if let Some(out) = pid_out.as_deref_mut() {
                *out = final_pid;
            }
            sync.send_success()?;
        }

        if plan.delayed_userns_create {
            sync.expect_success()?;
        }

        if plan.all_namespaces & CLONE_NEWUSER != 0 && plan.userns_index.is_none() {
            crate::userns::write_userns_maps(final_pid, setup.and_then(|s| s.userns.as_ref()))?;
            sync.send_success()?;
        }

        if plan.must_fork {
            sync.expect_success()?;
            let grandchild = sync.recv_pid()?;
            sync.send_success()?;
            waitpid_ignore_stopped(final_pid)?;
            final_pid = grandchild;
            guard.repoint(final_pid);
            if let Some(out) = pid_out.as_deref_mut() {
                *out = final_pid;
            }
        }

        // `prepare_and_send_mounts` equivalent: T007 sends empty sets; T009
        // fills them with the pre-opened mount/device fds.
        sync.send_fd_set(&[])?;
        sync.send_fd_set(&[])?;
        sync.send_fd_set(&[])?;
        sync.expect_success()?;

        guard.disarm();
        drop(join_fds);
        return Ok(Spawned {
            pid: final_pid,
            sync,
            cgroup_applied,
        });
    }

    // ---- child ----
    raw_close(host_fd);
    child_main(plan, setup, &join_fds, SyncSocket::new(container_fd), entry)
}

fn child_fail(sock: &SyncSocket, err: ChildError) -> ! {
    let _ = send_status_error(sock.raw_fd(), err.errno, err.msg);
    // SAFETY: `_exit` never returns and does not run Rust unwinding/`Drop`.
    unsafe { sys::_exit(1) }
}

fn child_main(
    plan: &NamespacePlan,
    setup: Option<&ContainerSetup>,
    join_fds: &[std::fs::File],
    sock: SyncSocket,
    entry: EntryFn,
) -> ! {
    let fd = sock.raw_fd();
    if let Err(e) = child_setup(plan, setup, join_fds, fd) {
        child_fail(&sock, e);
    }
    let code = entry();
    // SAFETY: child path exits via `_exit`, never `std::process::exit`.
    unsafe { sys::_exit(code) }
}

fn child_setup(
    plan: &NamespacePlan,
    setup: Option<&ContainerSetup>,
    join_fds: &[std::fs::File],
    fd: i32,
) -> ChildResult<()> {
    // For the container-init path, open the exec fifo now, while the host
    // filesystem is still reachable (it lives in the state dir, not the rootfs).
    let (fifo_fd, dev_null_fd) = match setup.and_then(|s| s.init.as_ref()) {
        Some(init) => {
            const O_RDONLY: i32 = 0;
            const O_RDWR: i32 = 2;
            const O_NONBLOCK: i32 = 0o4000;
            // SAFETY: raw open on a valid NUL-terminated path.
            let fd = unsafe { sys::open(init.exec_fifo().as_ptr(), O_RDONLY | O_NONBLOCK, 0) };
            if fd < 0 {
                return Err(ChildError {
                    errno: sys::errno(),
                    msg: "open exec.fifo",
                });
            }
            // SAFETY: raw open of the host /dev/null, used to detach std streams.
            let dev_null = unsafe {
                sys::open(
                    b"/dev/null\0".as_ptr() as *const std::os::raw::c_char,
                    O_RDWR,
                    0,
                )
            };
            (fd, dev_null)
        }
        None => (-1, -1),
    };

    // Close inherited descriptors so caller/other-thread fds never leak into the
    // container and no foreign write fd can trigger `ETXTBSY` at `execve`.
    {
        let mut keep = [0i32; 24];
        let mut n = 0;
        keep[n] = fd;
        n += 1;
        for file in join_fds {
            keep[n] = file.as_raw_fd();
            n += 1;
        }
        if fifo_fd >= 0 {
            keep[n] = fifo_fd;
            n += 1;
        }
        if dev_null_fd >= 0 {
            keep[n] = dev_null_fd;
            n += 1;
        }
        if let Some(sync) = setup.and_then(|s| s.sync_fd) {
            keep[n] = sync;
            n += 1;
        }
        if let Some(term) = setup.and_then(|s| s.terminal.as_ref()) {
            keep[n] = term.pass_fd;
            n += 1;
        }
        close_inherited_fds(&mut keep[..n])?;
    }

    // 1. PID/TIME namespaces that must be joined before the user namespace.
    let immediate = plan.idx_pidns_to_join_immediately.is_some()
        || plan.idx_timens_to_join_immediately.is_some();
    if immediate {
        if let Some(i) = plan.idx_pidns_to_join_immediately {
            if unsafe { sys::setns(join_fds[i].as_raw_fd(), CLONE_NEWPID) } < 0 {
                return Err(ChildError {
                    errno: sys::errno(),
                    msg: "setns to target PID namespace",
                });
            }
            raw_close(join_fds[i].as_raw_fd());
        }
        if let Some(i) = plan.idx_timens_to_join_immediately {
            if unsafe { sys::setns(join_fds[i].as_raw_fd(), CLONE_NEWTIME) } < 0 {
                return Err(ChildError {
                    errno: sys::errno(),
                    msg: "setns to target timens",
                });
            }
            raw_close(join_fds[i].as_raw_fd());
        }

        // SAFETY: `fork` is safe in this single-threaded child.
        let new_pid = unsafe { sys::fork() };
        if new_pid < 0 {
            return Err(ChildError {
                errno: sys::errno(),
                msg: "fork",
            });
        }
        if new_pid != 0 {
            // Intermediate: report the final pid and exit immediately.
            if child_send_success(fd).is_err() {
                raw_close(fd);
                unsafe { sys::_exit(1) }
            }
            if send_plain(fd, new_pid).is_err() {
                unsafe { sys::_exit(1) }
            }
            unsafe { sys::_exit(0) }
        }
        child_expect_success(fd)?;
    }

    // 2. First (lenient) join pass.
    child_join_namespaces(plan, join_fds, true)?;

    // 3. User namespace.
    if plan.all_namespaces & CLONE_NEWUSER != 0 {
        if plan.delayed_userns_create {
            if unsafe { sys::unshare(CLONE_NEWUSER) } < 0 {
                return Err(ChildError {
                    errno: sys::errno(),
                    msg: "unshare user namespace",
                });
            }
            child_send_success(fd)?;
        }
        match plan.userns_index {
            None => child_expect_success(fd)?,
            Some(i) => {
                if unsafe { sys::setns(join_fds[i].as_raw_fd(), CLONE_NEWUSER) } < 0 {
                    return Err(ChildError {
                        errno: sys::errno(),
                        msg: "setns to target user namespace",
                    });
                }
            }
        }
        // `set_id_init` (setresuid/gid to the mapped container id) is T018.
        if let Some(userns) = setup.and_then(|s| s.userns.as_ref()) {
            crate::userns::set_id_init(userns)?;
        }
    }

    // 4. Strict join pass.
    child_join_namespaces(plan, join_fds, false)?;

    // 5. Create the remaining namespaces (cgroup and mount are handled later).
    let to_unshare = plan.namespaces_to_unshare & !(CLONE_NEWCGROUP | CLONE_NEWNS);
    if to_unshare != 0 && unsafe { sys::unshare(to_unshare) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "unshare",
        });
    }

    // 6. Fork to enter a created PID/TIME namespace (unshare affects children).
    if plan.must_fork {
        // SAFETY: single-threaded child.
        let new_pid = unsafe { sys::fork() };
        if new_pid < 0 {
            return Err(ChildError {
                errno: sys::errno(),
                msg: "fork",
            });
        }
        if new_pid != 0 {
            if child_send_success(fd).is_err() {
                unsafe { sys::_exit(1) }
            }
            if send_plain(fd, new_pid).is_err() {
                unsafe { sys::_exit(1) }
            }
            unsafe { sys::_exit(0) }
        }
        child_expect_success(fd)?;
    }

    // 7. Bind the rootfs and apply mounts (host fs still reachable; no pivot).
    if let Some(rootfs) = setup.and_then(|s| s.rootfs.as_ref()) {
        crate::rootfs::setup_mount_namespace(rootfs)?;
        if let Some(mounts) = setup.and_then(|s| s.mounts.as_ref()) {
            crate::mounts::apply(mounts, rootfs.as_cstr())?;
        }
    }

    // 8. Report success and receive the mount/device fd sets (C2).
    child_send_success(fd)?;
    child_receive_empty_fd_sets(fd)?;

    // After the C2 handshake the host end is closed; report further failures on
    // the C1 socket (B004) so the parent can abort and clean up.
    let c1 = setup.and_then(|s| s.sync_fd).unwrap_or(-1);
    let mut state = [0u8; 4096];
    let state_len = match child_setup_post(setup, c1, &mut state) {
        Ok(len) => len,
        Err(e) => c1_fail(c1, e),
    };

    // 11. Container init: block on exec.fifo, run startContainer hooks, execve.
    if let Some(init) = setup.and_then(|s| s.init.as_ref()) {
        // With a terminal the pty already owns stdio; do not clobber it with
        // `/dev/null` (`terminal-io.md` §7.2).
        let devnull = if setup.map(|s| s.terminal.is_some()).unwrap_or(false) {
            -1
        } else {
            dev_null_fd
        };
        init.run(fifo_fd, devnull, &state[..state_len]);
    }
    Ok(())
}

fn c1_fail(fd: i32, err: ChildError) -> ! {
    if fd >= 0 {
        let _ = send_status_error(fd, err.errno, err.msg);
    }
    // SAFETY: child exits without unwinding.
    unsafe { sys::_exit(1) }
}

/// Setup after the C2 handshake: C1 rendezvous (host hooks), in-container
/// `createContainer` hooks, the final pivot, groups, credentials, then signal
/// "setup done". Returns the length of the received state JSON.
fn child_setup_post(
    setup: Option<&ContainerSetup>,
    c1: i32,
    state: &mut [u8],
) -> ChildResult<usize> {
    // C1: mounts are ready; wait for the host's go + state JSON.
    let mut state_len = 0;
    if c1 >= 0 {
        send_plain(c1, 0).map_err(|e| ChildError {
            errno: e,
            msg: "sync write",
        })?;
        state_len = sync_recv_state(c1, state)?;
    }

    // `createContainer` hooks run in-container after mounts, before final pivot.
    if let Some(init) = setup.and_then(|s| s.init.as_ref()) {
        if !init.create_container_hooks.is_empty() {
            crate::hooks::run_child_all(
                &init.create_container_hooks,
                &state[..state_len],
                &init.bundle,
            )?;
        }
    }

    // Final pivot.
    if let Some(rootfs) = setup.and_then(|s| s.rootfs.as_ref()) {
        crate::rootfs::finalize_pivot(rootfs)?;
    }

    // Terminal setup (T016): allocate the PTY, bind `/dev/console`, attach
    // stdio, and hand the master to the host. Runs before credentials are
    // dropped so mounting devpts and `TIOCSCTTY` still have privileges.
    if let Some(term) = setup.and_then(|s| s.terminal.as_ref()) {
        crate::terminal::open_pty(term.pass_fd)?;
        if term.pass_fd > 2 {
            // SAFETY: the pass fd is no longer needed after the handoff.
            unsafe { sys::close(term.pass_fd) };
        }
    }

    // 9. Supplementary groups (before credentials so CAP_SETGID is available).
    if let Some(userns) = setup.and_then(|s| s.userns.as_ref()) {
        crate::userns::apply_groups(userns)?;
    }

    // 10. Capabilities / no_new_privileges / keyring, with seccomp ordered per
    // `seccomp.md` §7.5: before caps when `noNewPrivileges == false`, after caps
    // when `noNewPrivileges == true` (so it cannot be bypassed).
    let credentials = setup.and_then(|s| s.credentials.as_ref());
    let seccomp = setup.and_then(|s| s.seccomp.as_ref().map(|p| (p, s.seccomp_flags)));
    let no_new_privs = credentials.map(|c| c.no_new_privs).unwrap_or(false);

    if !no_new_privs {
        if let Some((prog, flags)) = seccomp {
            crate::seccomp::apply(prog, flags)?;
        }
    }
    if let Some(credentials) = credentials {
        crate::credentials::apply(credentials)?;
    }
    if no_new_privs {
        if let Some((prog, flags)) = seccomp {
            crate::seccomp::apply(prog, flags)?;
        }
    }

    // C1: setup complete; the host may publish status.
    if c1 >= 0 {
        send_plain(c1, 0).map_err(|e| ChildError {
            errno: e,
            msg: "sync write",
        })?;
    }
    Ok(state_len)
}

fn child_join_namespaces(
    plan: &NamespacePlan,
    join_fds: &[std::fs::File],
    ignore_errors: bool,
) -> ChildResult<()> {
    for (i, join) in plan.joins.iter().enumerate() {
        if join.kind == crate::namespaces::NamespaceKind::User {
            continue;
        }
        let raw = join_fds[i].as_raw_fd();
        if unsafe { sys::setns(raw, join.flag) } < 0 {
            let errno = sys::errno();
            if ignore_errors {
                continue;
            }
            return Err(ChildError {
                errno,
                msg: "setns",
            });
        }
    }
    Ok(())
}

fn child_send_success(fd: i32) -> ChildResult<()> {
    send_plain(fd, 0).map_err(|e| ChildError {
        errno: e,
        msg: "write to sync socket",
    })
}

fn child_expect_success(fd: i32) -> ChildResult<()> {
    match recv_status(fd) {
        Ok(Status::Success) => Ok(()),
        Ok(Status::Error { .. }) => Err(ChildError {
            errno: 0,
            msg: "peer reported an error",
        }),
        Err(e) => Err(ChildError {
            errno: e,
            msg: "read status from sync socket",
        }),
    }
}

fn child_receive_empty_fd_sets(fd: i32) -> ChildResult<()> {
    let mut buf = [(0u32, -1i32); 64];
    for _ in 0..3 {
        let n = recv_fd_set(fd, &mut buf).map_err(|e| ChildError {
            errno: e,
            msg: "receive fds",
        })?;
        for slot in buf.iter().take(n) {
            raw_close(slot.1);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_fd_over_sync_socket() {
        let mut pipe_fds = [0i32; 2];
        // SAFETY: `pipe_fds` is a valid two-element array.
        assert_eq!(unsafe { sys::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let read_fd = pipe_fds[0];
        let write_fd = pipe_fds[1];

        let (a, b) = socketpair_seqpacket().unwrap();
        let sender = SyncSocket::new(b.as_raw_fd());
        core::mem::forget(b);
        let receiver = SyncSocket::new(a.as_raw_fd());
        core::mem::forget(a);

        sender.send_fd_set(&[(7, read_fd)]).unwrap();
        let mut buf = [(0u32, -1i32); 4];
        let n = receiver.recv_fd_set_into(&mut buf).unwrap();
        assert_eq!(n, 1);
        assert_eq!(buf[0].0, 7);

        // Write through the original fd, read through the transferred fd.
        assert_eq!(
            unsafe { sys::write(write_fd, b"x".as_ptr() as *const core::ffi::c_void, 1) },
            1
        );
        let mut one = [0u8; 1];
        assert_eq!(
            unsafe { sys::read(buf[0].1, one.as_mut_ptr() as *mut core::ffi::c_void, 1) },
            1
        );
        assert_eq!(one[0], b'x');

        raw_close(buf[0].1);
        raw_close(read_fd);
        raw_close(write_fd);
    }

    #[test]
    fn alloc_probe_detects_allocations() {
        crate::alloc_probe::arm();
        let v: Vec<u8> = Vec::with_capacity(16);
        let observed = crate::alloc_probe::disarm();
        drop(v);
        assert!(observed > 0, "alloc probe failed to observe an allocation");
    }

    #[test]
    fn child_handshake_does_not_allocate() {
        // The probe counts only the armed thread; take the best of a few
        // attempts to tolerate a one-time/lazy allocation or a reused thread id.
        let mut best = usize::MAX;
        for _ in 0..5 {
            let (a, b) = socketpair_seqpacket().unwrap();
            let host_fd = b.as_raw_fd();
            core::mem::forget(b);
            let child_fd = a.as_raw_fd();
            core::mem::forget(a);

            let worker = std::thread::spawn(move || {
                let mut code = [0u8; 4];
                raw_read_exact(host_fd, &mut code).unwrap();
                assert_eq!(i32::from_ne_bytes(code), 0);
                for _ in 0..3 {
                    send_fd_set(host_fd, &[]).unwrap();
                }
                raw_close(host_fd);
            });

            crate::alloc_probe::arm();
            let result =
                child_send_success(child_fd).and_then(|()| child_receive_empty_fd_sets(child_fd));
            let allocations = crate::alloc_probe::disarm();
            result.unwrap();
            raw_close(child_fd);
            worker.join().unwrap();

            best = best.min(allocations);
            if best == 0 {
                break;
            }
        }
        assert_eq!(best, 0, "child handshake allocated {best} times");
    }

    #[test]
    fn parse_fd_reads_decimal_names() {
        assert_eq!(parse_fd(b"0\0"), Some(0));
        assert_eq!(parse_fd(b"3\0"), Some(3));
        assert_eq!(parse_fd(b"1024\0"), Some(1024));
        assert_eq!(parse_fd(b"70000\0"), Some(70000));
        assert_eq!(parse_fd(b".\0"), None);
        assert_eq!(parse_fd(b"..\0"), None);
        assert_eq!(parse_fd(b""), None);
        assert_eq!(parse_fd(b"12x\0"), None);
    }

    #[test]
    fn insertion_sort_orders_and_dedups_safely() {
        let mut v = [1024, 3, 7, 3, 65536];
        insertion_sort(&mut v);
        assert_eq!(v, [3, 3, 7, 1024, 65536]);
        let mut empty: [i32; 0] = [];
        insertion_sort(&mut empty);
    }
}

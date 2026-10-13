//! Minimal raw libc/syscall bindings. No external crates.
//!
//! Only the symbols needed by the current task graph are declared. Add new
//! bindings alongside the task that needs them.

// Bindings are added ahead of the tasks that consume them.
#![allow(dead_code)]

use std::ffi::CStr;

extern "C" {
    /// Send a signal to a process.
    pub fn kill(pid: i32, sig: i32) -> i32;
    /// Return the calling process id.
    pub fn getpid() -> i32;
    /// Return the calling process's parent id.
    pub fn getppid() -> i32;
    /// Return the effective user id.
    pub fn geteuid() -> u32;
    /// Return the effective group id.
    pub fn getegid() -> u32;
    /// glibc/musl errno accessor.
    pub fn __errno_location() -> *mut i32;
    /// Return a static description of an errno value.
    fn strerror(errnum: i32) -> *mut std::os::raw::c_char;
    /// Create a FIFO special file with the given mode.
    pub fn mkfifo(pathname: *const std::os::raw::c_char, mode: u32) -> i32;
    /// Return filesystem statistics for the path.
    pub fn statfs(path: *const std::os::raw::c_char, buf: *mut core::ffi::c_void) -> i32;
    /// Raw syscall entry point.
    pub fn syscall(num: i64, ...) -> i64;
    /// Terminate the calling process without running atexit/`Drop` handlers.
    pub fn _exit(status: i32) -> !;
    /// Close a file descriptor.
    pub fn close(fd: i32) -> i32;
    /// Read from a file descriptor.
    pub fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    /// Write to a file descriptor.
    pub fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    /// Fork the calling process.
    pub fn fork() -> i32;
    /// Disassociate parts of the process execution context.
    pub fn unshare(flags: i32) -> i32;
    /// Reassociate a thread with a namespace.
    pub fn setns(fd: i32, nstype: i32) -> i32;
    /// Create a connected pair of sockets.
    pub fn socketpair(domain: i32, ty: i32, protocol: i32, sv: *mut i32) -> i32;
    /// Wait for a child process to change state.
    pub fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    /// Send a message on a socket.
    pub fn sendmsg(fd: i32, msg: *const core::ffi::c_void, flags: i32) -> isize;
    /// Receive a message from a socket.
    pub fn recvmsg(fd: i32, msg: *mut core::ffi::c_void, flags: i32) -> isize;
    /// Suspend execution for microseconds.
    pub fn usleep(usec: u32) -> i32;
    /// Create a pipe.
    pub fn pipe(fds: *mut i32) -> i32;
    /// Mount a filesystem.
    pub fn mount(
        source: *const std::os::raw::c_char,
        target: *const std::os::raw::c_char,
        filesystemtype: *const std::os::raw::c_char,
        flags: u64,
        data: *const core::ffi::c_void,
    ) -> i32;
    /// Unmount a filesystem.
    pub fn umount2(target: *const std::os::raw::c_char, flags: i32) -> i32;
    /// Change the root filesystem.
    pub fn pivot_root(
        new_root: *const std::os::raw::c_char,
        put_old: *const std::os::raw::c_char,
    ) -> i32;
    /// Change the root directory.
    pub fn chroot(path: *const std::os::raw::c_char) -> i32;
    /// Change the working directory.
    pub fn chdir(path: *const std::os::raw::c_char) -> i32;
    /// Change the working directory to an open fd.
    pub fn fchdir(fd: i32) -> i32;
    /// Open a file (mode is only consulted for `O_CREAT`/`O_TMPFILE`).
    pub fn open(pathname: *const std::os::raw::c_char, flags: i32, mode: u32) -> i32;
    /// Set the process capabilities.
    pub fn capset(header: *const core::ffi::c_void, data: *const core::ffi::c_void) -> i32;
    /// Get the process capabilities.
    pub fn capget(header: *mut core::ffi::c_void, data: *mut core::ffi::c_void) -> i32;
    /// Set the real/effective/saved user ids.
    pub fn setresuid(ruid: u32, euid: u32, suid: u32) -> i32;
    /// Set the real/effective/saved group ids.
    pub fn setresgid(rgid: u32, egid: u32, sgid: u32) -> i32;
    /// Set the supplementary group list.
    pub fn setgroups(size: usize, list: *const u32) -> i32;
    /// Get the supplementary group list.
    pub fn getgroups(size: i32, list: *mut u32) -> i32;
    /// Create a directory.
    pub fn mkdir(path: *const std::os::raw::c_char, mode: u32) -> i32;
    /// Create a device node.
    pub fn mknod(
        path: *const std::os::raw::c_char,
        mode: u32,
        dev: u64,
    ) -> i32;
    /// Operation on a process/thread.
    pub fn prctl(option: i32, ...) -> i32;
    /// Execute a program, replacing the current process image.
    pub fn execve(
        pathname: *const std::os::raw::c_char,
        argv: *const *const std::os::raw::c_char,
        envp: *const *const std::os::raw::c_char,
    ) -> i32;
    /// Wait for events on file descriptors.
    pub fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    /// Duplicate a file descriptor onto a fixed number.
    pub fn dup2(oldfd: i32, newfd: i32) -> i32;
    /// Install a signal handler (returns the previous handler, or `SIG_ERR`).
    pub fn signal(signum: i32, handler: usize) -> usize;
    /// Device control (variadic request argument).
    pub fn ioctl(fd: i32, request: u64, ...) -> i32;
    /// Create a session and set the process group id.
    pub fn setsid() -> i32;
    /// Duplicate a file descriptor onto a fixed number with flags.
    pub fn dup3(oldfd: i32, newfd: i32, flags: i32) -> i32;
    /// Create a symbolic link.
    pub fn symlink(target: *const std::os::raw::c_char, linkpath: *const std::os::raw::c_char) -> i32;
    /// Remove a name from the filesystem.
    pub fn unlink(path: *const std::os::raw::c_char) -> i32;
    /// Create an endpoint for communication.
    pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    /// Initiate a connection on a socket.
    pub fn connect(sockfd: i32, addr: *const core::ffi::c_void, addrlen: u32) -> i32;
    /// Manipulate a file descriptor.
    pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    /// Change the size of a file.
    pub fn ftruncate(fd: i32, length: i64) -> i32;
    /// Get a resource limit.
    pub fn getrlimit(resource: i32, rlim: *mut RLimit) -> i32;
    /// Set a resource limit.
    pub fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
    /// Read a clock (`CLOCK_MONOTONIC` for the startup timing instrumentation).
    pub fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    /// Get terminal attributes.
    pub fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
    /// Set terminal attributes.
    pub fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
}

/// `struct termios` (Linux `asm-generic`, 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Termios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 32],
    pub c_ispeed: u32,
    pub c_ospeed: u32,
}

impl Default for Termios {
    fn default() -> Self {
        // SAFETY: all-zero is a valid, inert `termios`.
        unsafe { core::mem::zeroed() }
    }
}

/// `TCSANOW`.
pub const TCSANOW: i32 = 0;
/// `ONLCR` — map NL to CR-NL on output.
pub const ONLCR: u32 = 0o4;

/// `struct winsize`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct WinSize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

/// `struct sockaddr_un`.
#[repr(C)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

/// `SYS_seccomp` on x86_64.
#[cfg(target_arch = "x86_64")]
pub const SYS_SECCOMP: i64 = 317;
/// `SYS_seccomp` on aarch64.
#[cfg(target_arch = "aarch64")]
pub const SYS_SECCOMP: i64 = 277;

/// `SECCOMP_SET_MODE_FILTER`.
pub const SECCOMP_SET_MODE_FILTER: u32 = 1;
/// `SECCOMP_FILTER_FLAG_SPEC_ALLOW`.
pub const SECCOMP_FILTER_FLAG_SPEC_ALLOW: u32 = 4;
/// `PR_SET_NO_NEW_PRIVS`.
pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
/// `PR_GET_SECCOMP`.
pub const PR_GET_SECCOMP: i32 = 21;
/// `EPERM`.
pub const EPERM: i32 = 1;
/// `EINVAL`.
pub const EINVAL: i32 = 22;
/// `ENOSYS`.
pub const ENOSYS: i32 = 38;
/// `EPIPE`.
pub const EPIPE: i32 = 32;

/// `struct pollfd`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

/// `POLLIN`.
pub const POLLIN: i16 = 1;
/// `POLLPRI` (used for `cgroup.events`).
pub const POLLPRI: i16 = 2;
/// `POLLOUT`.
pub const POLLOUT: i16 = 4;
/// `POLLERR`.
pub const POLLERR: i16 = 8;
/// `POLLHUP`.
pub const POLLHUP: i16 = 0x10;

/// `SYS_clone` (x86_64/aarch64 both 56 is x86_64; aarch64 is 220).
#[cfg(target_arch = "x86_64")]
pub const SYS_CLONE: i64 = 56;
/// `SYS_clone` on aarch64.
#[cfg(target_arch = "aarch64")]
pub const SYS_CLONE: i64 = 220;
/// `SYS_clone3` (both x86_64 and aarch64).
pub const SYS_CLONE3: i64 = 435;
/// `SYS_memfd_create` on x86_64.
#[cfg(target_arch = "x86_64")]
pub const SYS_MEMFD_CREATE: i64 = 319;
/// `SYS_memfd_create` on aarch64.
#[cfg(target_arch = "aarch64")]
pub const SYS_MEMFD_CREATE: i64 = 279;
/// `SYS_execveat` on x86_64.
#[cfg(target_arch = "x86_64")]
pub const SYS_EXECVEAT: i64 = 322;
/// `SYS_execveat` on aarch64.
#[cfg(target_arch = "aarch64")]
pub const SYS_EXECVEAT: i64 = 281;
/// `SYS_close_range` (x86_64 and aarch64 are both 436).
pub const SYS_CLOSE_RANGE: i64 = 436;
/// `SYS_openat2` (x86_64 and aarch64 are both 437).
pub const SYS_OPENAT2: i64 = 437;
/// `SYS_getdents64` on x86_64.
#[cfg(target_arch = "x86_64")]
pub const SYS_GETDENTS64: i64 = 217;
/// `SYS_getdents64` on aarch64.
#[cfg(target_arch = "aarch64")]
pub const SYS_GETDENTS64: i64 = 61;
/// `SYS_mount_setattr` (x86_64 and aarch64 are both 442).
pub const SYS_MOUNT_SETATTR: i64 = 442;
/// `MOUNT_ATTR_RDONLY` (`mount_setattr(2)`).
pub const MOUNT_ATTR_RDONLY: u64 = 0x1;
/// `MOUNT_ATTR_NOSUID`.
pub const MOUNT_ATTR_NOSUID: u64 = 0x2;
/// `MOUNT_ATTR_NODEV`.
pub const MOUNT_ATTR_NODEV: u64 = 0x4;
/// `MOUNT_ATTR_NOEXEC`.
pub const MOUNT_ATTR_NOEXEC: u64 = 0x8;
/// `AT_RECURSIVE` for `mount_setattr(2)`.
pub const AT_RECURSIVE: u32 = 0x8000;
/// `AT_FDCWD`.
pub const AT_FDCWD: i32 = -100;

/// `struct mount_attr` (`mount_setattr(2)`, Linux 5.12+).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MountAttr {
    /// Attributes to set.
    pub attr_set: u64,
    /// Attributes to clear.
    pub attr_clr: u64,
    /// Propagation to change to (0 = leave unchanged).
    pub propagation: u64,
    /// Idmapped-mount user namespace fd (0 = none).
    pub userns_fd: u64,
}

/// `mount_setattr(2)` through the raw `syscall` (no libc symbol dependency).
pub fn mount_setattr(
    dirfd: i32,
    path: *const std::os::raw::c_char,
    flags: u32,
    attr: *const MountAttr,
    size: usize,
) -> i64 {
    // SAFETY: scalar arguments plus pointers to caller-owned values.
    unsafe {
        syscall(
            SYS_MOUNT_SETATTR,
            dirfd as i64,
            path as i64,
            flags as i64,
            attr as i64,
            size as i64,
        )
    }
}
/// `CLOSE_RANGE_UNSHARE` (not used; single-threaded after `fork`).
pub const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
/// `CLOSE_RANGE_CLOEXEC` (not used; descriptors are closed, not marked).
pub const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
/// `RLIMIT_NOFILE`.
pub const RLIMIT_NOFILE: i32 = 7;
/// `CLOCK_MONOTONIC`.
pub const CLOCK_MONOTONIC: i32 = 1;
/// `struct timespec`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Timespec {
    /// Seconds.
    pub tv_sec: i64,
    /// Nanoseconds.
    pub tv_nsec: i64,
}
/// `struct rlimit`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RLimit {
    /// Soft limit.
    pub rlim_cur: u64,
    /// Hard limit.
    pub rlim_max: u64,
}

/// `AF_UNIX`.
pub const AF_UNIX: i32 = 1;
/// `SOCK_SEQPACKET`.
pub const SOCK_SEQPACKET: i32 = 5;
/// `SOCK_CLOEXEC` (`O_CLOEXEC`).
pub const SOCK_CLOEXEC: i32 = 0o2000000;
/// `SIGCHLD`.
pub const SIGCHLD: i32 = 17;
/// `SIGKILL`.
pub const SIGKILL: i32 = 9;
/// `SIGHUP`.
pub const SIGHUP: i32 = 1;
/// `SIGINT`.
pub const SIGINT: i32 = 2;
/// `SIGQUIT`.
pub const SIGQUIT: i32 = 3;
/// `SIGUSR1`.
pub const SIGUSR1: i32 = 10;
/// `SIGUSR2`.
pub const SIGUSR2: i32 = 12;
/// `SIGTERM`.
pub const SIGTERM: i32 = 15;
/// `SIGSYS` — delivered for a seccomp KILL action.
pub const SIGSYS: i32 = 31;
/// `SIGWINCH`.
pub const SIGWINCH: i32 = 28;
/// Default signal disposition.
pub const SIG_DFL: usize = 0;

/// `PR_SET_CHILD_SUBREAPER`.
pub const PR_SET_CHILD_SUBREAPER: i32 = 36;
/// `WNOHANG`.
pub const WNOHANG: i32 = 1;
/// `SOL_SOCKET`.
pub const SOL_SOCKET: i32 = 1;
/// `SCM_RIGHTS`.
pub const SCM_RIGHTS: i32 = 1;
/// `CLONE_INTO_CGROUP` (clone3 flags bit 33).
pub const CLONE_INTO_CGROUP: u64 = 0x0000_0002_0000_0000;
/// `EINTR`.
pub const EINTR: i32 = 4;
/// `ECHILD`.
pub const ECHILD: i32 = 10;

/// Exit-status accessor (`WEXITSTATUS`).
pub fn wexitstatus(status: i32) -> i32 {
    (status >> 8) & 0xff
}

/// `WIFEXITED`.
pub fn wifexited(status: i32) -> bool {
    (status & 0x7f) == 0
}

/// `WTERMSIG`.
pub fn wtermsig(status: i32) -> i32 {
    status & 0x7f
}

/// `CGROUP2_SUPER_MAGIC`.
pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
/// `TMPFS_MAGIC`.
pub const TMPFS_MAGIC: i64 = 0x0102_1994;

/// `O_NONBLOCK` for Linux (x86_64/aarch64 share this value).
pub const O_NONBLOCK: i32 = 0o4000;

/// `O_RDONLY`.
pub const O_RDONLY: i32 = 0;
/// `O_WRONLY`.
pub const O_WRONLY: i32 = 1;
/// `O_RDWR`.
pub const O_RDWR: i32 = 2;
/// `O_NOCTTY`.
pub const O_NOCTTY: i32 = 0o400;
/// `O_CLOEXEC`.
pub const O_CLOEXEC: i32 = 0o2000000;
/// `O_DIRECTORY`.
pub const O_DIRECTORY: i32 = 0o200000;

/// `SOCK_STREAM`.
pub const SOCK_STREAM: i32 = 1;
/// `F_SETFL`.
pub const F_SETFL: i32 = 4;
/// `F_SETFD`.
pub const F_SETFD: i32 = 2;
/// `FD_CLOEXEC`.
pub const FD_CLOEXEC: i32 = 1;

/// `TIOCSCTTY` — set the controlling terminal.
pub const TIOCSCTTY: u64 = 0x540E;
/// `TIOCGWINSZ` — get window size.
pub const TIOCGWINSZ: u64 = 0x5413;
/// `TIOCSWINSZ` — set window size.
pub const TIOCSWINSZ: u64 = 0x5414;
/// `TIOCGPTN` — get the pty number.
pub const TIOCGPTN: u64 = 0x8004_5430;
/// `TIOCSPTLCK` — lock/unlock the pty.
pub const TIOCSPTLCK: u64 = 0x4004_5431;

/// `ENOTTY` — inappropriate ioctl.
pub const ENOTTY: i32 = 25;
/// `EIO` — input/output error (pty hangup).
pub const EIO: i32 = 5;
/// `EAGAIN` — resource temporarily unavailable.
pub const EAGAIN: i32 = 11;
/// `EEXIST` — file exists.
pub const EEXIST: i32 = 17;
/// `EROFS` — read-only filesystem.
pub const EROFS: i32 = 30;

/// `ENOENT` — no such file or directory.
pub const ENOENT: i32 = 2;

/// `ENODEV` — no such device.
pub const ENODEV: i32 = 19;

/// `ESRCH` — no such process.
pub const ESRCH: i32 = 3;

/// Current `errno` for the calling thread.
pub fn errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid pointer for the calling thread.
    unsafe { *__errno_location() }
}

/// Human-readable description of an errno value.
pub fn errno_str(errnum: i32) -> String {
    // SAFETY: `strerror` returns a valid NUL-terminated C string for any errno.
    unsafe {
        let ptr = strerror(errnum);
        if ptr.is_null() {
            format!("errno {errnum}")
        } else {
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }
}

/// Filesystem type magic for `path` via `statfs(2)`.
///
/// `struct statfs`'s first field `f_type` is a 64-bit `long` on the supported
/// 64-bit Linux targets; a generously sized buffer is used and the first eight
/// bytes are read, so the remaining layout is irrelevant.
pub fn fs_type(path: &str) -> std::result::Result<i64, i32> {
    let cpath = std::ffi::CString::new(path).map_err(|_| 0)?;
    let mut buf = [0u8; 128];
    // SAFETY: `buf` is large enough for `struct statfs` on the target ABIs.
    let ret = unsafe { statfs(cpath.as_ptr(), buf.as_mut_ptr() as *mut core::ffi::c_void) };
    if ret < 0 {
        return Err(errno());
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&buf[0..8]);
    Ok(i64::from_ne_bytes(magic))
}

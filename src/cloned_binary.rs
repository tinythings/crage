//! Executable isolation: re-execute the runtime from a sealed anonymous memfd
//! so `/proc/self/exe` never exposes the on-disk host binary.
//!
//! Security: `../security/CVE-2019-5736.md` (INV-1/2/3), `../tasks/T025-*`.
//! The process entry point calls [`ensure_cloned_binary`] before any argument
//! parsing or namespace/rootfs work. On the first invocation it copies
//! `/proc/self/exe` into a sealed `memfd_create(2)` object and `execveat(2)`s
//! that object; on the re-executed process it detects the seals and returns.
//! Every later fork (including the container init and `exec` joins) inherits
//! the anonymous image, so a container never sees a writable handle to the host
//! runtime executable.
//!
//! This runs on the host side of the process, before `clone`/`fork`, so normal
//! allocation is permitted (the post-`clone` allocation-free rule does not
//! apply here). It never uses the crun implementation.

use crate::error::{CrageError, Result};
use crate::sys;
use std::ffi::{CString, OsString};
use std::os::raw::c_char;

/// `memfd_create` name; also appears in `/proc/<pid>/exe` for diagnostics.
const CRAGE_MEMFD_NAME: &[u8] = b"crage_cloned:/proc/self/exe\0";

/// `MFD_CLOEXEC` — do not leak the memfd into the executed image.
const MFD_CLOEXEC: u32 = 0x0001;
/// `MFD_ALLOW_SEALING` — permit `F_ADD_SEALS`.
const MFD_ALLOW_SEALING: u32 = 0x0002;

/// `F_ADD_SEALS` (`F_LINUX_SPECIFIC_BASE + 9`).
const F_ADD_SEALS: i32 = 1024 + 9;
/// `F_GET_SEALS` (`F_LINUX_SPECIFIC_BASE + 10`).
const F_GET_SEALS: i32 = 1024 + 10;
/// `F_SEAL_SEAL`.
const F_SEAL_SEAL: i32 = 0x0001;
/// `F_SEAL_SHRINK`.
const F_SEAL_SHRINK: i32 = 0x0002;
/// `F_SEAL_GROW`.
const F_SEAL_GROW: i32 = 0x0004;
/// `F_SEAL_WRITE`.
const F_SEAL_WRITE: i32 = 0x0008;

/// The full seal set applied to the cloned runtime image.
pub const CRAGE_MEMFD_SEALS: i32 = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;

/// `AT_EMPTY_PATH` for `execveat`.
const AT_EMPTY_PATH: i32 = 0x1000;

/// `O_RDONLY`.
const O_RDONLY: i32 = 0;
/// `O_CLOEXEC`.
const O_CLOEXEC: i32 = 0o2000000;

extern "C" {
    /// The live process environment (glibc/Rust runtime export).
    static mut environ: *mut *mut c_char;
}

/// Whether the current process already runs from a sealed cloned image.
///
/// A sealed shmem object (`memfd`) answers `F_GET_SEALS` with the full seal set;
/// a regular on-disk executable does not (`EINVAL`). This is the recursion
/// guard: the re-executed process returns `true` here and proceeds normally.
pub fn is_self_cloned() -> bool {
    // SAFETY: fixed NUL-terminated path; fd is owned and closed here.
    let fd = unsafe {
        sys::open(
            b"/proc/self/exe\0".as_ptr() as *const c_char,
            O_RDONLY | O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: `F_GET_SEALS` takes no variadic argument.
    let seals = unsafe { sys::fcntl(fd, F_GET_SEALS, 0) };
    // SAFETY: closing an owned fd.
    unsafe {
        sys::close(fd);
    }
    seals == CRAGE_MEMFD_SEALS
}

fn memfd_create(name: &[u8], flags: u32) -> i32 {
    // SAFETY: `name` is a valid NUL-terminated byte string.
    unsafe { sys::syscall(sys::SYS_MEMFD_CREATE, name.as_ptr() as i64, flags as i64) as i32 }
}

/// Copy `/proc/self/exe` into `memfd`, byte-for-byte. Closes nothing but `src`.
fn copy_self_into(memfd: i32) -> Result<()> {
    // SAFETY: fixed NUL-terminated path.
    let src = unsafe {
        sys::open(
            b"/proc/self/exe\0".as_ptr() as *const c_char,
            O_RDONLY | O_CLOEXEC,
            0,
        )
    };
    if src < 0 {
        return Err(CrageError::new(sys::errno(), "open /proc/self/exe"));
    }
    let mut buf = [0u8; 65536];
    loop {
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
        let n = unsafe { sys::read(src, buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len()) };
        if n < 0 {
            if sys::errno() == sys::EINTR {
                continue;
            }
            let errno = sys::errno();
            // SAFETY: closing `src`.
            unsafe { sys::close(src) };
            return Err(CrageError::new(errno, "read /proc/self/exe"));
        }
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        let total = n as usize;
        while off < total {
            // SAFETY: `buf[off..total]` is valid for reads.
            let w = unsafe {
                sys::write(
                    memfd,
                    buf[off..].as_ptr() as *const core::ffi::c_void,
                    total - off,
                )
            };
            if w < 0 {
                if sys::errno() == sys::EINTR {
                    continue;
                }
                let errno = sys::errno();
                // SAFETY: closing `src`; `memfd` is closed by the caller.
                unsafe { sys::close(src) };
                return Err(CrageError::new(errno, "write cloned runtime image"));
            }
            off += w as usize;
        }
    }
    // SAFETY: closing `src`.
    unsafe { sys::close(src) };
    Ok(())
}

/// Create a sealed, anonymous copy of the running executable.
///
/// Returns an owned fd. Fails closed (no insecure fallback) if the kernel
/// cannot provide a sealable anonymous file.
fn clone_binary_fd() -> Result<i32> {
    let memfd = memfd_create(CRAGE_MEMFD_NAME, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if memfd < 0 {
        return Err(CrageError::new(
            sys::errno(),
            "memfd_create for executable isolation",
        ));
    }
    if let Err(e) = copy_self_into(memfd) {
        // SAFETY: closing the fd we just created.
        unsafe { sys::close(memfd) };
        return Err(e);
    }
    // SAFETY: `F_ADD_SEALS` takes one variadic int argument.
    let r = unsafe { sys::fcntl(memfd, F_ADD_SEALS, CRAGE_MEMFD_SEALS) };
    if r < 0 {
        let errno = sys::errno();
        // SAFETY: closing the fd we just created.
        unsafe { sys::close(memfd) };
        return Err(CrageError::new(errno, "seal cloned runtime image"));
    }
    Ok(memfd)
}

/// Build a NUL-terminated `argv` from the process arguments, returning both the
/// owned strings (kept alive) and the pointer array passed to `execveat`.
fn build_argv(argv: &[OsString]) -> Result<(Vec<CString>, Vec<*const c_char>)> {
    use std::os::unix::ffi::OsStrExt;
    let mut owned: Vec<CString> = Vec::with_capacity(argv.len());
    for arg in argv {
        owned.push(
            CString::new(arg.as_bytes())
                .map_err(|_| CrageError::new(0, "argv entry contains NUL"))?,
        );
    }
    let mut ptrs: Vec<*const c_char> = owned.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    Ok((owned, ptrs))
}

/// Ensure the process runs from a sealed clone of its executable.
///
/// On the first call this re-executes the runtime from a sealed memfd and never
/// returns. On the re-executed process it detects the seals and returns `Ok`.
/// Any failure to establish isolation is fatal (`Err`), so the caller must exit
/// non-zero rather than continue with the host binary exposed.
pub fn ensure_cloned_binary(argv: &[OsString]) -> Result<()> {
    if is_self_cloned() {
        return Ok(());
    }
    let execfd = clone_binary_fd()?;
    let (_argv_owned, argv_ptrs) = build_argv(argv)?;
    // Pass the live environment through verbatim.
    // SAFETY: `environ` is a valid process-global pointer array for the life of
    // the process; it is only read here.
    let envp = unsafe { environ } as *const *const c_char;
    let empty: &[u8] = b"\0";
    // SAFETY: `execveat` replaces the process image; on success it does not
    // return. All pointers reference live, NUL-terminated storage.
    unsafe {
        sys::syscall(
            sys::SYS_EXECVEAT,
            execfd as i64,
            empty.as_ptr() as i64,
            argv_ptrs.as_ptr() as i64,
            envp as i64,
            AT_EMPTY_PATH as i64,
        );
    }
    // Reaching here means the exec failed: fail closed.
    let errno = sys::errno();
    // SAFETY: closing the fd we created.
    unsafe { sys::close(execfd) };
    Err(CrageError::new(errno, "execveat cloned runtime image"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn test_process_is_not_self_cloned() {
        // The test binary is a regular on-disk executable.
        assert!(!is_self_cloned());
    }

    #[test]
    fn cloned_image_is_sealed_and_anonymous() {
        let fd = clone_binary_fd().expect("clone_binary_fd");
        // SAFETY: `F_GET_SEALS` takes no variadic argument.
        let seals = unsafe { sys::fcntl(fd, F_GET_SEALS, 0) };
        assert_eq!(seals, CRAGE_MEMFD_SEALS, "image must be fully sealed");
        let md = std::fs::metadata(format!("/proc/self/fd/{fd}")).expect("stat memfd");
        assert_eq!(md.nlink(), 0, "cloned image must have no path/hardlink");
        assert!(md.len() > 0, "cloned image must not be empty");
        // SAFETY: closing the owned fd.
        unsafe { sys::close(fd) };
    }
}

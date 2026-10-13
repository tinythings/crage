//! Root filesystem setup and root switch (`pivot_root` / `--no-pivot`).
//!
//! Spec: `../spec/subsystems/rootfs-and-pivot.md`, `../spec/KERNEL_INTERFACES.md`
//! §1.2/§2. Runs on the allocation-free child path: only raw syscalls and
//! pre-built `CString`s.

#![allow(dead_code)]

use crate::error::{CrageError, Result};
use crate::process::{ChildError, ChildResult};
use crate::sys;
use std::ffi::CString;
use std::os::raw::c_char;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// `MS_RDONLY`.
pub const MS_RDONLY: u64 = 1;
/// `MS_BIND`.
pub const MS_BIND: u64 = 1 << 12;
/// `MS_REMOUNT`.
pub const MS_REMOUNT: u64 = 1 << 5;
/// `MS_MOVE`.
pub const MS_MOVE: u64 = 1 << 13;
/// `MS_REC`.
pub const MS_REC: u64 = 1 << 14;
/// `MS_UNBINDABLE`.
pub const MS_UNBINDABLE: u64 = 1 << 17;
/// `MS_PRIVATE`.
pub const MS_PRIVATE: u64 = 1 << 18;
/// `MS_SLAVE`.
pub const MS_SLAVE: u64 = 1 << 19;
/// `MS_SHARED`.
pub const MS_SHARED: u64 = 1 << 20;

/// `MNT_DETACH`.
const MNT_DETACH: i32 = 2;
/// `O_DIRECTORY`.
const O_DIRECTORY: i32 = 0o200000;
/// `O_CLOEXEC`.
const O_CLOEXEC: i32 = 0o2000000;
/// `O_PATH`.
const O_PATH: i32 = 0o10000000;
/// `EINVAL`.
const EINVAL: i32 = 22;

/// Default propagation when `linux.rootfsPropagation` is absent or unknown
/// (`linux.c:4229`).
pub const DEFAULT_PROPAGATION: u64 = MS_REC | MS_PRIVATE;

const ROOT: &[u8] = b"/\0";
const DOT: &[u8] = b".\0";

fn cstr(bytes: &[u8]) -> *const c_char {
    bytes.as_ptr() as *const c_char
}

/// Map an OCI `rootfsPropagation` value to mount flags (`mount_flags.c`).
pub fn parse_propagation(name: &str) -> Option<u64> {
    Some(match name {
        "private" => MS_PRIVATE,
        "rprivate" => MS_REC | MS_PRIVATE,
        "shared" => MS_SHARED,
        "rshared" => MS_REC | MS_SHARED,
        "slave" => MS_SLAVE,
        "rslave" => MS_REC | MS_SLAVE,
        "unbindable" => MS_UNBINDABLE,
        "runbindable" => MS_REC | MS_UNBINDABLE,
        _ => return None,
    })
}

/// Pre-computed rootfs parameters (built in the parent, read by the child).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootfsSetup {
    rootfs: CString,
    readonly: bool,
    propagation: u64,
    no_pivot: bool,
}

impl RootfsSetup {
    /// Canonicalize `rootfs` and resolve `linux.rootfsPropagation`.
    ///
    /// An absent or unrecognized propagation value uses the default
    /// (`MS_REC|MS_PRIVATE`).
    pub fn new(
        rootfs: &Path,
        readonly: bool,
        propagation: Option<&str>,
        no_pivot: bool,
    ) -> Result<RootfsSetup> {
        let resolved = std::fs::canonicalize(rootfs).map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("open `{}`", rootfs.display()),
            )
        })?;
        let rootfs = CString::new(resolved.as_os_str().as_bytes()).map_err(|_| {
            CrageError::new(0, format!("rootfs path contains NUL: `{}`", resolved.display()))
        })?;
        let propagation = propagation
            .and_then(parse_propagation)
            .unwrap_or(DEFAULT_PROPAGATION);
        Ok(RootfsSetup {
            rootfs,
            readonly,
            propagation,
            no_pivot,
        })
    }

    /// Resolved rootfs path.
    pub fn path(&self) -> &Path {
        Path::new(std::str::from_utf8(self.rootfs.as_bytes()).unwrap_or("/"))
    }

    /// Resolved rootfs path as a C string (for mount syscalls).
    pub fn as_cstr(&self) -> &std::ffi::CStr {
        &self.rootfs
    }

    /// Configured propagation flags.
    pub fn propagation(&self) -> u64 {
        self.propagation
    }

    /// Whether `--no-pivot` (`MS_MOVE`+`chroot`) is requested.
    pub fn no_pivot(&self) -> bool {
        self.no_pivot
    }
}

/// Enter a private mount namespace, apply propagation, and bind the rootfs onto
/// itself (`setup_mount_namespace`, `linux.c:4218` classic path).
///
/// The `OPEN_TREE_NAMESPACE` fast path is not implemented (Q-KERNEL-1); the
/// classic path is always used.
pub fn setup_mount_namespace(setup: &RootfsSetup) -> ChildResult<()> {
    // SAFETY: plain syscalls; `setup.rootfs` is a valid NUL-terminated path.
    if unsafe { sys::unshare(crate::namespaces::CLONE_NEWNS) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "unshare mount namespace",
        });
    }
    if unsafe {
        sys::mount(
            std::ptr::null(),
            cstr(ROOT),
            std::ptr::null(),
            setup.propagation,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "set propagation for `/`",
        });
    }
    if unsafe {
        sys::mount(
            setup.rootfs.as_ptr(),
            setup.rootfs.as_ptr(),
            std::ptr::null(),
            MS_BIND | MS_REC,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "bind rootfs onto itself",
        });
    }
    if unsafe {
        sys::mount(
            std::ptr::null(),
            setup.rootfs.as_ptr(),
            std::ptr::null(),
            MS_REC | MS_PRIVATE,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "make parent mount private",
        });
    }
    Ok(())
}

/// Switch root: `pivot_root` (classic) or `MS_MOVE`+`chroot` (`--no-pivot`),
/// then apply `readonly` and `chdir("/")` (`libcrun_finalize_mounts`).
pub fn finalize_pivot(setup: &RootfsSetup) -> ChildResult<()> {
    if setup.no_pivot {
        move_root(setup)?;
    } else {
        do_pivot(setup)?;
    }

    if setup.readonly {
        // Non-recursive read-only attribute change (a writable submount under
        // the rootfs must stay writable). `ENOSYS` (pre-5.12) falls back to
        // the classic remount.
        let applied = match crate::mounts::set_mount_attrs(cstr(ROOT), 0, sys::MOUNT_ATTR_RDONLY) {
            Ok(applied) => applied,
            Err(errno) => {
                return Err(ChildError {
                    errno,
                    msg: "remount rootfs readonly",
                });
            }
        };
        if !applied
            && unsafe {
                sys::mount(
                    std::ptr::null(),
                    cstr(ROOT),
                    std::ptr::null(),
                    MS_REMOUNT | MS_BIND | MS_RDONLY,
                    std::ptr::null(),
                )
            } < 0
        {
            return Err(ChildError {
                errno: sys::errno(),
                msg: "remount rootfs readonly",
            });
        }
    }

    if unsafe { sys::chdir(cstr(ROOT)) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "chdir to newroot",
        });
    }
    Ok(())
}

fn do_pivot(setup: &RootfsSetup) -> ChildResult<()> {
    // SAFETY: all arguments are valid paths/fds.
    let old_root = unsafe { sys::open(cstr(ROOT), O_DIRECTORY | O_PATH | O_CLOEXEC, 0) };
    if old_root < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "open `/`",
        });
    }
    let new_root = unsafe {
        sys::open(
            setup.rootfs.as_ptr(),
            O_DIRECTORY | O_PATH | O_CLOEXEC,
            0,
        )
    };
    if new_root < 0 {
        unsafe { sys::close(old_root) };
        return Err(ChildError {
            errno: sys::errno(),
            msg: "open rootfs",
        });
    }

    if unsafe { sys::fchdir(new_root) } < 0
        || unsafe { sys::pivot_root(cstr(DOT), cstr(DOT)) } < 0
    {
        let errno = sys::errno();
        unsafe {
            sys::close(old_root);
            sys::close(new_root);
        }
        return Err(ChildError {
            errno,
            msg: "pivot_root",
        });
    }

    if unsafe { sys::fchdir(old_root) } < 0
        || unsafe {
            sys::mount(
                std::ptr::null(),
                cstr(DOT),
                std::ptr::null(),
                MS_REC | MS_PRIVATE,
                std::ptr::null(),
            )
        } < 0
    {
        let errno = sys::errno();
        unsafe {
            sys::close(old_root);
            sys::close(new_root);
        }
        return Err(ChildError {
            errno,
            msg: "make old root private",
        });
    }

    // Detach the old root (stacked at the mount point); stop at EINVAL.
    loop {
        let r = unsafe { sys::umount2(cstr(DOT), MNT_DETACH) };
        if r < 0 {
            if sys::errno() == EINVAL {
                break;
            }
            let errno = sys::errno();
            unsafe {
                sys::close(old_root);
                sys::close(new_root);
            }
            return Err(ChildError {
                errno,
                msg: "umount2 oldroot",
            });
        }
    }

    unsafe {
        sys::close(old_root);
        sys::close(new_root);
    }
    Ok(())
}

fn move_root(setup: &RootfsSetup) -> ChildResult<()> {
    // SAFETY: valid path pointers.
    if unsafe { sys::chdir(setup.rootfs.as_ptr()) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "chdir rootfs",
        });
    }
    if unsafe {
        sys::mount(
            setup.rootfs.as_ptr(),
            cstr(ROOT),
            std::ptr::null(),
            MS_MOVE,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "mount MS_MOVE rootfs",
        });
    }
    if unsafe { sys::chroot(cstr(DOT)) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "chroot",
        });
    }
    if unsafe { sys::chdir(cstr(ROOT)) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "chdir to newroot",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propagation_parsing() {
        assert_eq!(parse_propagation("private"), Some(MS_PRIVATE));
        assert_eq!(parse_propagation("rprivate"), Some(MS_REC | MS_PRIVATE));
        assert_eq!(parse_propagation("shared"), Some(MS_SHARED));
        assert_eq!(parse_propagation("rshared"), Some(MS_REC | MS_SHARED));
        assert_eq!(parse_propagation("slave"), Some(MS_SLAVE));
        assert_eq!(parse_propagation("rslave"), Some(MS_REC | MS_SLAVE));
        assert_eq!(parse_propagation("unbindable"), Some(MS_UNBINDABLE));
        assert_eq!(
            parse_propagation("runbindable"),
            Some(MS_REC | MS_UNBINDABLE)
        );
        assert_eq!(parse_propagation("bogus"), None);
    }

    #[test]
    fn defaults_to_rprivate() {
        let tmp = std::env::temp_dir().join("crage-t008-rootfs");
        std::fs::create_dir_all(&tmp).unwrap();
        let setup = RootfsSetup::new(&tmp, false, None, false).unwrap();
        assert_eq!(setup.propagation(), DEFAULT_PROPAGATION);
        assert_eq!(setup.propagation(), MS_REC | MS_PRIVATE);
        assert!(!setup.no_pivot());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn honors_configured_propagation() {
        let tmp = std::env::temp_dir().join("crage-t008-rootfs2");
        std::fs::create_dir_all(&tmp).unwrap();
        let setup = RootfsSetup::new(&tmp, true, Some("rslave"), true).unwrap();
        assert_eq!(setup.propagation(), MS_REC | MS_SLAVE);
        assert!(setup.no_pivot());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

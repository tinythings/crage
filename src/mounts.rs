//! OCI `mounts[]` application, masked/read-only paths, and device/mount flag
//! parsing.
//!
//! Spec: `../spec/subsystems/mounts.md`, `../spec/subsystems/devices-and-console.md`.
//! Mounts are applied in array order on the allocation-free child path using
//! classic `mount(2)` (the new mount API is a later optimization).

#![allow(dead_code)]

use crate::error::{CrageError, Result};
use crate::process::{ChildError, ChildResult};
use crate::spec::{detect_cgroup_mode, CgroupMode};
use crate::sys;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

/// `MS_RDONLY`.
pub const MS_RDONLY: u64 = 1;
/// `MS_NOSUID`.
pub const MS_NOSUID: u64 = 2;
/// `MS_NODEV`.
pub const MS_NODEV: u64 = 4;
/// `MS_NOEXEC`.
pub const MS_NOEXEC: u64 = 8;
/// `MS_SYNCHRONOUS`.
pub const MS_SYNCHRONOUS: u64 = 16;
/// `MS_REMOUNT`.
pub const MS_REMOUNT: u64 = 32;
/// `MS_MANDLOCK`.
pub const MS_MANDLOCK: u64 = 64;
/// `MS_DIRSYNC`.
pub const MS_DIRSYNC: u64 = 128;
/// `MS_NOATIME`.
pub const MS_NOATIME: u64 = 1 << 10;
/// `MS_NODIRATIME`.
pub const MS_NODIRATIME: u64 = 1 << 11;
/// `MS_BIND`.
pub const MS_BIND: u64 = 1 << 12;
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
/// `MS_RELATIME`.
pub const MS_RELATIME: u64 = 1 << 21;
/// `MS_STRICTATIME`.
pub const MS_STRICTATIME: u64 = 1 << 24;

const EEXIST: i32 = 17;
const ENOENT: i32 = 2;
/// `ENOTDIR` (append to non-directory resolved via `O_DIRECTORY`).
const ENOTDIR: i32 = 20;
/// `O_PATH`.
const O_PATH: i32 = 0o10000000;
/// `O_DIRECTORY`.
const O_DIRECTORY: i32 = 0o200000;
/// `O_CLOEXEC`.
const O_CLOEXEC: i32 = 0o2000000;

/// `MS_*` bits with a 1:1 `MOUNT_ATTR_*` equivalent.
const MOUNT_ATTR_MASK: u64 = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;

/// Translate `MS_*` flags into `MOUNT_ATTR_*` bits. `None` when any bit has no
/// `mount_setattr(2)` equivalent; the classic `mount(2)` path handles those.
fn mount_attrs_for(flags: u64) -> Option<u64> {
    if flags & !MOUNT_ATTR_MASK != 0 {
        return None;
    }
    let mut attrs = 0u64;
    if flags & MS_RDONLY != 0 {
        attrs |= sys::MOUNT_ATTR_RDONLY;
    }
    if flags & MS_NOSUID != 0 {
        attrs |= sys::MOUNT_ATTR_NOSUID;
    }
    if flags & MS_NODEV != 0 {
        attrs |= sys::MOUNT_ATTR_NODEV;
    }
    if flags & MS_NOEXEC != 0 {
        attrs |= sys::MOUNT_ATTR_NOEXEC;
    }
    Some(attrs)
}

/// Apply `attr_set` to `target` with `mount_setattr(2)` (Linux 5.12+).
///
/// `Ok(true)`: applied. `Ok(false)`: the kernel does not implement
/// `mount_setattr` (`ENOSYS`) and the caller must fall back to the classic
/// `mount(2)` remount. `Err(errno)`: any other failure, propagated as-is —
/// `EPERM` and `EINVAL` are kernel decisions and are never masked as
/// "unsupported".
pub(crate) fn set_mount_attrs(
    target: *const c_char,
    flags: u32,
    attr_set: u64,
) -> std::result::Result<bool, i32> {
    let attr = sys::MountAttr {
        attr_set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: `target` is a NUL-terminated path and `attr` outlives the call.
    let r = sys::mount_setattr(
        sys::AT_FDCWD,
        target,
        flags,
        &attr,
        std::mem::size_of::<sys::MountAttr>(),
    );
    if r == 0 {
        return Ok(true);
    }
    let errno = sys::errno();
    if errno == sys::ENOSYS {
        return Ok(false);
    }
    Err(errno)
}

/// Classic `mount(2)` bind remount (`MS_REMOUNT | MS_BIND | flags`), used
/// when `mount_setattr(2)` is unavailable or the flags do not map to
/// `MOUNT_ATTR_*` bits.
fn remount_bind_classic(target: *const c_char, flags: u64, data: *const core::ffi::c_void) -> i32 {
    // SAFETY: `target` is NUL-terminated; `data` is the mount entry's data.
    unsafe {
        sys::mount(
            std::ptr::null(),
            target,
            std::ptr::null(),
            MS_REMOUNT | MS_BIND | flags,
            data,
        )
    }
}

/// Parsed mount options (`mounts.md` §7.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedOptions {
    /// Accumulated `MS_*` flags.
    pub flags: u64,
    /// Propagation flags (0 = none).
    pub propagation: u64,
    /// Non-flag tokens, space-joined for the `data` argument.
    pub data: String,
    pub bind: bool,
    pub recursive: bool,
    pub tmpcopyup: bool,
    pub copy_symlink: bool,
    pub src_nofollow: bool,
    pub dest_nofollow: bool,
    pub idmap: bool,
}

impl ParsedOptions {
    fn set(&mut self, set: u64) {
        self.flags |= set;
    }

    fn clear(&mut self, clear: u64) {
        self.flags &= !clear;
    }
}

fn apply_token(parsed: &mut ParsedOptions, token: &str) {
    match token {
        "rw" => parsed.clear(MS_RDONLY),
        "ro" => parsed.set(MS_RDONLY),
        "suid" => parsed.clear(MS_NOSUID),
        "nosuid" => parsed.set(MS_NOSUID),
        "dev" => parsed.clear(MS_NODEV),
        "nodev" => parsed.set(MS_NODEV),
        "exec" => parsed.clear(MS_NOEXEC),
        "noexec" => parsed.set(MS_NOEXEC),
        "sync" => parsed.set(MS_SYNCHRONOUS),
        "async" => parsed.clear(MS_SYNCHRONOUS),
        "dirsync" => parsed.set(MS_DIRSYNC),
        "remount" => parsed.set(MS_REMOUNT),
        "mand" => parsed.set(MS_MANDLOCK),
        "nomand" => parsed.clear(MS_MANDLOCK),
        "atime" => parsed.clear(MS_NOATIME),
        "noatime" => parsed.set(MS_NOATIME),
        "diratime" => parsed.clear(MS_NODIRATIME),
        "nodiratime" => parsed.set(MS_NODIRATIME),
        "relatime" => parsed.set(MS_RELATIME),
        "norelatime" => parsed.clear(MS_RELATIME),
        "strictatime" => parsed.set(MS_STRICTATIME),
        "nostrictatime" => parsed.clear(MS_STRICTATIME),
        "defaults" => {}
        "bind" => {
            parsed.bind = true;
            parsed.set(MS_BIND);
        }
        "rbind" => {
            parsed.bind = true;
            parsed.recursive = true;
            parsed.set(MS_BIND);
        }
        "private" => parsed.propagation = MS_PRIVATE,
        "rprivate" => parsed.propagation = MS_REC | MS_PRIVATE,
        "shared" => parsed.propagation = MS_SHARED,
        "rshared" => parsed.propagation = MS_REC | MS_SHARED,
        "slave" => parsed.propagation = MS_SLAVE,
        "rslave" => parsed.propagation = MS_REC | MS_SLAVE,
        "unbindable" => parsed.propagation = MS_UNBINDABLE,
        "runbindable" => parsed.propagation = MS_REC | MS_UNBINDABLE,
        "tmpcopyup" => parsed.tmpcopyup = true,
        "copy-symlink" => parsed.copy_symlink = true,
        "src-nofollow" => parsed.src_nofollow = true,
        "dest-nofollow" => parsed.dest_nofollow = true,
        "idmap" => parsed.idmap = true,
        // Unknown tokens are filesystem-specific data (mount(2) `data`).
        other => {
            if !parsed.data.is_empty() {
                parsed.data.push(',');
            }
            parsed.data.push_str(other);
        }
    }
}

/// Parse a mount option list. `tmpcopyup` requires a tmpfs and `copy-symlink`
/// is mutually exclusive with the `*-nofollow` options (`mounts.md` §9).
pub fn parse_options(options: &[String]) -> Result<ParsedOptions> {
    let mut parsed = ParsedOptions::default();
    for option in options {
        apply_token(&mut parsed, option);
    }
    if parsed.tmpcopyup && (parsed.flags & MS_BIND) != 0 {
        return Err(CrageError::new(0, "`tmpcopyup` requires a tmpfs mount"));
    }
    if parsed.copy_symlink && (parsed.src_nofollow || parsed.dest_nofollow) {
        return Err(CrageError::new(
            0,
            "`copy-symlink` cannot be combined with `src-nofollow`/`dest-nofollow`",
        ));
    }
    Ok(parsed)
}

/// Default flags/data applied when a mount has no `options` (`mounts.md` §7.2).
pub fn default_flags(destination: &str) -> (u64, &'static str) {
    match destination {
        "/proc" => (0, ""),
        "/sys/fs/cgroup" | "/dev/cgroup" => (MS_NOEXEC | MS_NOSUID | MS_STRICTATIME, "none,name="),
        "/dev" => (MS_NOEXEC | MS_STRICTATIME, "mode=755"),
        "/dev/shm" => (MS_NOEXEC | MS_NOSUID | MS_NODEV, "mode=1777,size=65536k"),
        "/dev/mqueue" => (MS_NOEXEC | MS_NOSUID | MS_NODEV, ""),
        "/dev/pts" => (MS_NOEXEC | MS_NOSUID, "newinstance,ptmxmode=0666,mode=620"),
        "/sys" => (MS_NOEXEC | MS_NOSUID | MS_NODEV, ""),
        _ => (0, ""),
    }
}

/// A mount to apply (pre-built in the parent).
#[derive(Clone, Debug)]
pub struct MountEntry {
    destination: CString,
    source: Option<CString>,
    fstype: Option<CString>,
    flags: u64,
    propagation: u64,
    data: CString,
    bind: bool,
    recursive: bool,
    source_is_dir: bool,
}

/// All mounts plus masked/read-only paths.
#[derive(Clone, Debug, Default)]
pub struct MountTable {
    pub entries: Vec<MountEntry>,
    pub masked_paths: Vec<CString>,
    pub readonly_paths: Vec<CString>,
}

fn to_cstring(value: &str) -> CString {
    CString::new(value).unwrap_or_else(|_| CString::new("").expect("empty is valid"))
}

/// Reject a destination / masked / read-only path that could leave the rootfs:
/// it must be absolute and contain no `..` component. Confinement is lexical
/// (the path is later resolved as `<rootfs>/<path>`); symlink confinement via
/// `RESOLVE_IN_ROOT` is the spec's separate, still-unimplemented facility.
fn validate_confined_path(kind: &str, path: &str) -> Result<()> {
    if !path.starts_with('/') {
        return Err(CrageError::new(
            0,
            format!("{kind} must be absolute: `{path}`"),
        ));
    }
    if path.split('/').any(|component| component == "..") {
        return Err(CrageError::new(
            0,
            format!("{kind} escapes the rootfs: `{path}`"),
        ));
    }
    Ok(())
}

/// Filesystem type and source for an OCI `type: "cgroup"` mount, selected by
/// the host hierarchy mode (`mounts.md` §7.8): `cgroup2` on a unified host,
/// otherwise the config's v1 `cgroup` type/source (`None` keeps them).
fn cgroup_kind_for(mode: CgroupMode) -> Option<&'static str> {
    match mode {
        CgroupMode::Unified => Some("cgroup2"),
        CgroupMode::Hybrid | CgroupMode::Legacy => None,
    }
}

impl MountTable {
    /// Build the table from a config's mounts and path lists.
    pub fn new(
        mounts: &[crate::config::Mount],
        masked_paths: &[String],
        readonly_paths: &[String],
    ) -> Result<MountTable> {
        // `type: "cgroup"` selects the host hierarchy (`mounts.md` §7.8):
        // cgroup2 on a unified host, the config's v1 type elsewhere. Detection
        // runs once and only when a cgroup mount is requested; a detection
        // failure propagates (never silently falls back to v1).
        let cgroup_mode = if mounts.iter().any(|m| m.typ.as_deref() == Some("cgroup")) {
            Some(detect_cgroup_mode()?)
        } else {
            None
        };

        let mut entries = Vec::with_capacity(mounts.len());
        for mount in mounts {
            validate_confined_path("mount destination", &mount.destination)?;
            let (flags, data) = if mount.options.is_empty() {
                let (flags, data) = default_flags(&mount.destination);
                (flags, data.to_owned())
            } else {
                let parsed = parse_options(&mount.options)?;
                (parsed.flags, parsed.data)
            };

            let mut parsed = if mount.options.is_empty() {
                ParsedOptions {
                    flags,
                    data: data.clone(),
                    ..ParsedOptions::default()
                }
            } else {
                parse_options(&mount.options)?
            };
            // A mount with no `type` is a bind mount.
            if mount.typ.is_none() {
                parsed.bind = true;
                parsed.flags |= MS_BIND;
            }
            if parsed.flags & MS_BIND != 0 {
                parsed.bind = true;
            }

            let source_is_dir = match (&mount.source, parsed.bind) {
                (Some(src), true) => std::fs::metadata(src).map(|m| m.is_dir()).unwrap_or(true),
                _ => true,
            };

            // A v2 `cgroup2` mount always uses `cgroup2` as both fstype and
            // source; flags, data, order and bind semantics are preserved.
            let cgroup_kind = if mount.typ.as_deref() == Some("cgroup") && !parsed.bind {
                cgroup_mode.and_then(cgroup_kind_for)
            } else {
                None
            };

            entries.push(MountEntry {
                destination: to_cstring(&mount.destination),
                source: match cgroup_kind {
                    Some(kind) => Some(to_cstring(kind)),
                    None => mount.source.as_deref().map(to_cstring),
                },
                fstype: match cgroup_kind {
                    Some(kind) => Some(to_cstring(kind)),
                    None => mount.typ.as_deref().map(to_cstring),
                },
                flags: parsed.flags,
                propagation: parsed.propagation,
                data: to_cstring(&parsed.data),
                bind: parsed.bind,
                recursive: parsed.recursive,
                source_is_dir,
            });
        }

        for path in masked_paths {
            validate_confined_path("masked path", path)?;
        }
        for path in readonly_paths {
            validate_confined_path("read-only path", path)?;
        }

        Ok(MountTable {
            entries,
            masked_paths: masked_paths.iter().map(|p| to_cstring(p)).collect(),
            readonly_paths: readonly_paths.iter().map(|p| to_cstring(p)).collect(),
        })
    }
}
/// Join `rootfs` + `destination` into `buf`, returning a NUL-terminated view.
fn join_path<'a>(buf: &'a mut [u8], rootfs: &CStr, suffix: &CStr) -> Option<&'a CStr> {
    let root = rootfs.to_bytes();
    let tail = suffix.to_bytes();
    if root.len() + tail.len() + 1 > buf.len() {
        return None;
    }
    buf[..root.len()].copy_from_slice(root);
    buf[root.len()..root.len() + tail.len()].copy_from_slice(tail);
    buf[root.len() + tail.len()] = 0;
    CStr::from_bytes_with_nul(&buf[..root.len() + tail.len() + 1]).ok()
}

/// Create every intermediate directory of `path` — its prefixes ending in `/`
/// — ignoring `EEXIST`. Runs on a stack scratch buffer so the child path stays
/// allocation-free. The caller passes an already-confined `rootfs`-prefixed
/// path, so nothing outside the container root is created.
fn mkdir_intermediates(path: &CStr) -> ChildResult<()> {
    let bytes = path.to_bytes();
    if bytes.len() + 1 > 4096 {
        return Err(ChildError {
            errno: 0,
            msg: "mount destination path too long",
        });
    }
    let mut buf = [0u8; 4096];
    buf[..bytes.len()].copy_from_slice(bytes);
    for i in 1..bytes.len() {
        if bytes[i] == b'/' {
            buf[i] = 0;
            // SAFETY: `buf[..=i]` is NUL-terminated and within bounds.
            let component = unsafe { CStr::from_bytes_with_nul_unchecked(&buf[..=i]) };
            // SAFETY: raw mkdir.
            unsafe {
                sys::mkdir(component.as_ptr(), 0o755);
            }
            buf[i] = b'/';
        }
    }
    Ok(())
}

fn ensure_dir(path: &CStr) -> ChildResult<()> {
    // mkdir -p: every intermediate component (ignoring EEXIST), then the
    // destination directory itself.
    mkdir_intermediates(path)?;
    // SAFETY: `path` is a valid NUL-terminated path.
    let r = unsafe { sys::mkdir(path.as_ptr(), 0o755) };
    if r < 0 && sys::errno() != EEXIST {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "mkdir mount destination",
        });
    }
    Ok(())
}

fn ensure_file(path: &CStr) -> ChildResult<()> {
    const O_WRONLY: i32 = 1;
    const O_CREAT: i32 = 0o100;
    // A file destination can lack its parents entirely (e.g. `/etc` in a
    // minimal pause rootfs); create them, then open/create the file itself.
    mkdir_intermediates(path)?;
    // SAFETY: raw open on a NUL-terminated path.
    let fd = unsafe { sys::open(path.as_ptr(), O_WRONLY | O_CREAT, 0o644) };
    if fd < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "create mount destination",
        });
    }
    // SAFETY: closing the fd we opened.
    unsafe {
        sys::close(fd);
    }
    Ok(())
}

/// Apply all mounts, masked paths, and read-only paths, in order.
///
/// `rootfs` is the not-yet-pivoted rootfs path (mounts are created beneath it).
pub fn apply(table: &MountTable, rootfs: &CStr) -> ChildResult<()> {
    let mut buf = [0u8; 4096];

    for entry in &table.entries {
        let target = join_path(&mut buf, rootfs, &entry.destination).ok_or(ChildError {
            errno: 0,
            msg: "mount destination path too long",
        })?;
        if entry.source_is_dir {
            ensure_dir(target)?;
        } else {
            ensure_file(target)?;
        }

        // SAFETY: all pointers are valid NUL-terminated strings for the call.
        let r = if entry.bind {
            let source = entry
                .source
                .as_ref()
                .map(|s| s.as_ptr())
                .unwrap_or(target.as_ptr());
            let bind_flags = MS_BIND | if entry.recursive { MS_REC } else { 0 };
            let mut r = unsafe {
                sys::mount(
                    source,
                    target.as_ptr(),
                    std::ptr::null(),
                    bind_flags,
                    std::ptr::null(),
                )
            };
            if r == 0 && entry.flags & !MS_BIND != 0 {
                let requested = entry.flags & !MS_BIND;
                // Prefer `mount_setattr(2)` for read-only / nosuid / nodev /
                // noexec: it works in user namespaces where the classic
                // `MS_REMOUNT` path can be denied. It cannot carry mount
                // data, so mounts with data keep the classic remount.
                // `ENOSYS` means the kernel has no `mount_setattr`; any other
                // error is propagated (never masked as "unsupported").
                let attrs = if entry.data.as_bytes().is_empty() {
                    mount_attrs_for(requested).filter(|attrs| *attrs != 0)
                } else {
                    None
                };
                match attrs {
                    Some(attrs) => {
                        let flags = if entry.recursive {
                            sys::AT_RECURSIVE
                        } else {
                            0
                        };
                        match set_mount_attrs(target.as_ptr(), flags, attrs) {
                            Ok(true) => {}
                            Ok(false) => {
                                r = remount_bind_classic(
                                    target.as_ptr(),
                                    requested,
                                    entry.data.as_ptr() as *const core::ffi::c_void,
                                );
                            }
                            Err(errno) => {
                                return Err(ChildError {
                                    errno,
                                    msg: "mount",
                                });
                            }
                        }
                    }
                    None => {
                        r = remount_bind_classic(
                            target.as_ptr(),
                            requested,
                            entry.data.as_ptr() as *const core::ffi::c_void,
                        );
                    }
                }
            }
            if r == 0 && entry.propagation != 0 {
                r = unsafe {
                    sys::mount(
                        std::ptr::null(),
                        target.as_ptr(),
                        std::ptr::null(),
                        entry.propagation,
                        std::ptr::null(),
                    )
                };
            }
            r
        } else {
            let fstype = entry
                .fstype
                .as_ref()
                .map(|f| f.as_ptr())
                .unwrap_or(std::ptr::null());
            let source = entry
                .source
                .as_ref()
                .map(|s| s.as_ptr())
                .unwrap_or(std::ptr::null());
            unsafe {
                sys::mount(
                    source,
                    target.as_ptr(),
                    fstype,
                    entry.flags,
                    entry.data.as_ptr() as *const core::ffi::c_void,
                )
            }
        };
        if r < 0 {
            return Err(ChildError {
                errno: sys::errno(),
                msg: "mount",
            });
        }
    }

    // Masked paths (`mounts.md` §7.6): directories get an empty read-only
    // tmpfs; files are masked by binding a read-only `/dev/null` over them
    // (`linux.c:1352`). Missing targets are skipped.
    for masked in &table.masked_paths {
        let target = join_path(&mut buf, rootfs, masked).ok_or(ChildError {
            errno: 0,
            msg: "masked path too long",
        })?;
        // Distinguish a directory target from a file target without modifying
        // anything: `O_PATH | O_DIRECTORY` succeeds only for directories
        // (`ENOTDIR` means the target exists but is not a directory).
        // SAFETY: raw probe open on a NUL-terminated path.
        let probe = unsafe { sys::open(target.as_ptr(), O_PATH | O_DIRECTORY | O_CLOEXEC, 0) };
        if probe >= 0 {
            // SAFETY: closing the probe fd.
            unsafe {
                sys::close(probe);
            }
            ensure_dir(target)?;
            // SAFETY: raw tmpfs mount.
            let r = unsafe {
                sys::mount(
                    b"tmpfs\0".as_ptr() as *const c_char,
                    target.as_ptr(),
                    b"tmpfs\0".as_ptr() as *const c_char,
                    MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                    b"size=0k\0".as_ptr() as *const core::ffi::c_void,
                )
            };
            if r < 0 && sys::errno() != ENOENT {
                return Err(ChildError {
                    errno: sys::errno(),
                    msg: "mount masked path",
                });
            }
            continue;
        }
        let errno = sys::errno();
        if errno == ENOENT {
            continue;
        }
        if errno != ENOTDIR {
            return Err(ChildError {
                errno,
                msg: "mount masked path",
            });
        }
        // File target: bind the null device over it, then read-only.
        // SAFETY: raw bind of `/dev/null`.
        let r = unsafe {
            sys::mount(
                b"/dev/null\0".as_ptr() as *const c_char,
                target.as_ptr(),
                std::ptr::null(),
                MS_BIND,
                std::ptr::null(),
            )
        };
        if r < 0 {
            let errno = sys::errno();
            if errno == ENOENT {
                continue;
            }
            return Err(ChildError {
                errno,
                msg: "mount masked path",
            });
        }
        match set_mount_attrs(target.as_ptr(), 0, sys::MOUNT_ATTR_RDONLY) {
            Ok(true) => {}
            Ok(false) => {
                if remount_bind_classic(target.as_ptr(), MS_RDONLY, std::ptr::null()) < 0 {
                    return Err(ChildError {
                        errno: sys::errno(),
                        msg: "mount masked path",
                    });
                }
            }
            Err(errno) => {
                return Err(ChildError {
                    errno,
                    msg: "mount masked path",
                });
            }
        }
    }

    // Read-only paths: bind the target onto itself and remount read-only.
    for readonly in &table.readonly_paths {
        let target = join_path(&mut buf, rootfs, readonly).ok_or(ChildError {
            errno: 0,
            msg: "readonly path too long",
        })?;
        // SAFETY: raw bind + remount.
        let r = unsafe {
            sys::mount(
                target.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                MS_BIND | MS_REC,
                std::ptr::null(),
            )
        };
        if r < 0 && sys::errno() != ENOENT {
            return Err(ChildError {
                errno: sys::errno(),
                msg: "bind readonly path",
            });
        }
        if r == 0 {
            // Recursive read-only attribute change; `ENOSYS` (pre-5.12)
            // falls back to the classic remount below.
            let applied =
                match set_mount_attrs(target.as_ptr(), sys::AT_RECURSIVE, sys::MOUNT_ATTR_RDONLY) {
                    Ok(applied) => applied,
                    Err(errno) => {
                        return Err(ChildError {
                            errno,
                            msg: "remount readonly path",
                        });
                    }
                };
            if !applied {
                let rr = unsafe {
                    sys::mount(
                        std::ptr::null(),
                        target.as_ptr(),
                        std::ptr::null(),
                        MS_REMOUNT | MS_BIND | MS_RDONLY | MS_REC,
                        std::ptr::null(),
                    )
                };
                if rr < 0 {
                    return Err(ChildError {
                        errno: sys::errno(),
                        msg: "remount readonly path",
                    });
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flag_tokens() {
        let parsed = parse_options(&[
            "ro".to_owned(),
            "nosuid".to_owned(),
            "nodev".to_owned(),
            "noexec".to_owned(),
        ])
        .unwrap();
        assert_eq!(parsed.flags, MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC);
        assert_eq!(parsed.data, "");
    }

    #[test]
    fn rw_clears_ro_and_ro_sets_it() {
        let parsed = parse_options(&["ro".to_owned(), "rw".to_owned()]).unwrap();
        assert_eq!(parsed.flags, 0);
        let parsed = parse_options(&["rw".to_owned(), "ro".to_owned()]).unwrap();
        assert_eq!(parsed.flags, MS_RDONLY);
    }

    #[test]
    fn bind_and_rbind() {
        let parsed = parse_options(&["bind".to_owned()]).unwrap();
        assert!(parsed.bind);
        assert!(!parsed.recursive);
        assert_eq!(parsed.flags, MS_BIND);
        let parsed = parse_options(&["rbind".to_owned(), "rprivate".to_owned()]).unwrap();
        assert!(parsed.bind);
        assert!(parsed.recursive);
        assert_eq!(parsed.propagation, MS_REC | MS_PRIVATE);
    }

    #[test]
    fn unknown_tokens_become_data() {
        let parsed = parse_options(&[
            "nosuid".to_owned(),
            "size=65536k".to_owned(),
            "mode=1777".to_owned(),
        ])
        .unwrap();
        assert_eq!(parsed.flags, MS_NOSUID);
        assert_eq!(parsed.data, "size=65536k,mode=1777");
    }

    #[test]
    fn default_flags_table() {
        assert_eq!(default_flags("/proc").0, 0);
        assert_eq!(default_flags("/dev").0, MS_NOEXEC | MS_STRICTATIME);
        assert_eq!(default_flags("/dev").1, "mode=755");
        assert_eq!(
            default_flags("/dev/shm").0,
            MS_NOEXEC | MS_NOSUID | MS_NODEV
        );
        assert_eq!(
            default_flags("/dev/pts").1,
            "newinstance,ptmxmode=0666,mode=620"
        );
        assert_eq!(default_flags("/other").0, 0);
    }

    #[test]
    fn tmpcopyup_requires_tmpfs() {
        assert!(parse_options(&["tmpcopyup".to_owned(), "bind".to_owned()]).is_err());
        assert!(parse_options(&["tmpcopyup".to_owned()]).is_ok());
    }

    #[test]
    fn copy_symlink_conflicts_with_nofollow() {
        assert!(parse_options(&["copy-symlink".to_owned(), "src-nofollow".to_owned()]).is_err());
        assert!(parse_options(&["copy-symlink".to_owned()]).is_ok());
    }

    #[test]
    fn cgroup_kind_follows_mode() {
        assert_eq!(cgroup_kind_for(CgroupMode::Unified), Some("cgroup2"));
        assert_eq!(cgroup_kind_for(CgroupMode::Hybrid), None);
        assert_eq!(cgroup_kind_for(CgroupMode::Legacy), None);
    }

    /// CB-B006: the K3s workload `/sys/fs/cgroup` mount (`type: "cgroup"`)
    /// must become a `cgroup2` mount on a unified host and keep the v1 type
    /// on hybrid/legacy hosts, with flags and data unchanged.
    #[test]
    fn k3s_cgroup_mount_follows_detected_mode() {
        let mount = crate::config::Mount {
            destination: "/sys/fs/cgroup".to_owned(),
            typ: Some("cgroup".to_owned()),
            source: Some("cgroup".to_owned()),
            options: ["nosuid", "noexec", "nodev", "relatime", "ro"]
                .map(str::to_owned)
                .to_vec(),
        };
        let table = MountTable::new(&[mount], &[], &[]).unwrap();
        let entry = &table.entries[0];
        assert_eq!(
            entry.flags,
            MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RELATIME
        );
        assert_eq!(entry.data.to_str().unwrap(), "");
        let fstype = entry.fstype.as_ref().unwrap().to_str().unwrap();
        let source = entry.source.as_ref().unwrap().to_str().unwrap();
        match detect_cgroup_mode().unwrap() {
            CgroupMode::Unified => {
                assert_eq!(fstype, "cgroup2");
                assert_eq!(source, "cgroup2");
            }
            CgroupMode::Hybrid | CgroupMode::Legacy => {
                assert_eq!(fstype, "cgroup");
                assert_eq!(source, "cgroup");
            }
        }
    }

    #[test]
    fn non_cgroup_mount_is_unchanged() {
        let mount = crate::config::Mount {
            destination: "/proc".to_owned(),
            typ: Some("proc".to_owned()),
            source: Some("proc".to_owned()),
            options: Vec::new(),
        };
        let table = MountTable::new(&[mount], &[], &[]).unwrap();
        let entry = &table.entries[0];
        assert_eq!(entry.fstype.as_ref().unwrap().to_str().unwrap(), "proc");
        assert_eq!(entry.source.as_ref().unwrap().to_str().unwrap(), "proc");
    }
}

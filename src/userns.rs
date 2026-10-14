//! User namespace creation/join, uid/gid mapping, `setgroups` control, and
//! `set_id_init`.
//!
//! Spec: `../spec/subsystems/user-namespaces.md`,
//! `../spec/subsystems/namespaces.md` §7.5. The parent writes the maps
//! (`write_id_map`, `linux.c:4723`); the child applies `set_id_init`
//! (`linux.c:6357`) and supplementary groups allocation-free.
//!
//! `format_default_id_mapping` (`OPEN_QUESTIONS.md#Q-USERNS-1`) is not fully
//! specified; CRAGE uses the documented fallback single mapping
//! `0 -> host, size 1`.

#![allow(dead_code)]

use crate::config::IdMapping;
use crate::error::{CrageError, Result};
use crate::process::{ChildError, ChildResult};
use crate::sys;
use std::os::raw::c_char;

/// Resolved user-namespace parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsernsSetup {
    pub uid_mappings: Vec<IdMapping>,
    pub gid_mappings: Vec<IdMapping>,
    pub container_uid: u32,
    pub container_gid: u32,
    pub additional_gids: Vec<u32>,
    /// `run.oci.keep_original_groups` annotation value, if present.
    pub keep_original_groups: Option<String>,
    /// Test hook: skip `newuidmap`/`newgidmap` and use the direct-write path.
    pub skip_idmap_helpers: bool,
}

/// Format mappings as the newuidmap/newgidmap / `*_map` wire format.
pub fn format_mappings(mappings: &[IdMapping]) -> String {
    let mut out = String::new();
    for m in mappings {
        out.push_str(&format!("{} {} {}\n", m.container_id, m.host_id, m.size));
    }
    out
}

fn is_single(mappings: &[IdMapping], host_id: u32, container_id: u32) -> bool {
    mappings.is_empty()
        || (mappings.len() == 1
            && mappings[0].size == 1
            && mappings[0].container_id == container_id
            && mappings[0].host_id == host_id)
}

fn run_helper(helper: &str, pid: i32, map: &str) -> std::result::Result<(), String> {
    let mut command = std::process::Command::new(helper);
    command.arg(pid.to_string());
    for token in map.split_whitespace() {
        command.arg(token);
    }
    match command.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("`{helper}` exited with status {status}")),
        Err(e) => Err(format!("cannot run `{helper}`: {e}")),
    }
}

/// Opt-in userns-mapping diagnostics (`CRAGE_DEBUG_USERNS=1`). Off by default;
/// only runs on the parent (CLI) side, before the payload exec.
fn userns_debug(args: std::fmt::Arguments) {
    if std::env::var_os("CRAGE_DEBUG_USERNS").is_some() {
        eprintln!("CRAGE_USERNS {args}");
    }
}

fn userns_debug_on() -> bool {
    std::env::var_os("CRAGE_DEBUG_USERNS").is_some()
}

fn read_trim(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|e| format!("<err {}>", e.raw_os_error().unwrap_or(0)))
}

/// Snapshot the target process's identity, id-map/setgroups state, caps and
/// parentage, so a `setgroups`/map failure can be attributed without assuming
/// PID reuse or a pre-existing `gid_map`. Best-effort; never fails.
fn proc_state(pid: i32) -> String {
    let base = format!("/proc/{pid}");
    if !std::path::Path::new(&base).exists() {
        return format!("/proc/{pid} absent");
    }
    let status = std::fs::read_to_string(format!("{base}/status")).unwrap_or_default();
    let field = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()))
            .unwrap_or_default()
    };
    let stat = std::fs::read_to_string(format!("{base}/stat")).unwrap_or_default();
    // starttime is field 22; fields after the (possibly space-bearing) comm
    // field resume at index 0 in the remainder after the last ')'.
    let starttime = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest.split_whitespace().nth(19).unwrap_or("?").to_string())
        .unwrap_or_else(|| "?".to_string());
    format!(
        "name={} ppid={} nspid={} capeff={} starttime={} setgroups={:?} gid_map={:?} uid_map={:?}",
        field("Name:"),
        field("PPid:"),
        field("NSpid:"),
        field("CapEff:"),
        starttime,
        read_trim(&format!("{base}/setgroups")),
        read_trim(&format!("{base}/gid_map")),
        read_trim(&format!("{base}/uid_map")),
    )
}

fn deny_setgroups(pid: i32) -> Result<()> {
    if userns_debug_on() {
        userns_debug(format_args!(
            "deny_setgroups pid={pid} self={} before: {}",
            std::process::id(),
            proc_state(pid)
        ));
    }
    let res = std::fs::write(format!("/proc/{pid}/setgroups"), b"deny");
    if userns_debug_on() {
        userns_debug(format_args!(
            "deny_setgroups pid={pid} errno={:?} after: {}",
            res.as_ref().err().map(|e| e.raw_os_error().unwrap_or(0)),
            proc_state(pid)
        ));
    }
    res.map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("write to `/proc/{pid}/setgroups`"),
        )
    })
}

fn write_id_map(
    pid: i32,
    map_name: &str,
    helper: &str,
    map: &str,
    mappings: &[IdMapping],
    host_id: u32,
    container_id: u32,
    skip_if_setgroups_denied: bool,
    skip_helper: bool,
    deny_already_done: &mut bool,
) -> Result<()> {
    // Rootless: prefer the setuid helper for multi-range maps; a single mapping
    // is written directly (avoids spawning a helper unnecessarily).
    if unsafe { sys::geteuid() } != 0 && !skip_helper && !is_single(mappings, host_id, container_id)
    {
        match run_helper(helper, pid, map) {
            Ok(()) => return Ok(()),
            Err(reason) => {
                crate::log::warning(format_args!("{reason}; falling back to direct map write"));
            }
        }
    }

    let path = format!("/proc/{pid}/{map_name}");
    let first = std::fs::write(&path, map);
    userns_debug(format_args!(
        "write_id_map {map_name} pid={pid} map={:?} -> {:?}",
        map.trim(),
        first.as_ref().err().map(|e| e.raw_os_error().unwrap_or(0))
    ));
    match first {
        Ok(()) => Ok(()),
        Err(_) if is_single(mappings, host_id, container_id) => {
            if !skip_if_setgroups_denied || !*deny_already_done {
                deny_setgroups(pid)?;
                *deny_already_done = true;
            }
            let single = format!("{container_id} {host_id} 1\n");
            std::fs::write(&path, single).map_err(|e| {
                CrageError::new(
                    e.raw_os_error().unwrap_or(0),
                    format!("write_id_map `{map_name}`"),
                )
            })
        }
        Err(e) => Err(CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("write_id_map `{map_name}`"),
        )),
    }
}

/// Write `uid_map`/`gid_map` for `pid`.
///
/// REQUIRED order: `gid_map` before `uid_map` (`linux.c:4837`/`:4844`). With no
/// configured mappings, a single mapping `0 -> host` is used
/// (`format_default_id_mapping` fallback).
pub fn write_userns_maps(pid: i32, setup: Option<&UsernsSetup>) -> Result<()> {
    // SAFETY: `geteuid`/`getegid` are always safe.
    let (host_uid, host_gid) = unsafe { (sys::geteuid(), sys::getegid()) };
    let empty: &[IdMapping] = &[];
    let (uid_mappings, gid_mappings, container_uid, container_gid) = match setup {
        Some(s) => (
            s.uid_mappings.as_slice(),
            s.gid_mappings.as_slice(),
            s.container_uid,
            s.container_gid,
        ),
        None => (empty, empty, 0, 0),
    };

    let uid_map = if uid_mappings.is_empty() {
        format!("0 {host_uid} 1\n")
    } else {
        format_mappings(uid_mappings)
    };
    let gid_map = if gid_mappings.is_empty() {
        format!("0 {host_gid} 1\n")
    } else {
        format_mappings(gid_mappings)
    };

    userns_debug(format_args!(
        "write_userns_maps pid={pid} self={} ppid={} euid={} egid={} uid_map={:?} gid_map={:?}",
        std::process::id(),
        unsafe { sys::getppid() },
        host_uid,
        host_gid,
        uid_map.trim(),
        gid_map.trim()
    ));
    let mut deny_done = false;
    let skip_helper = setup.map(|s| s.skip_idmap_helpers).unwrap_or(false);
    write_id_map(
        pid,
        "gid_map",
        "newgidmap",
        &gid_map,
        gid_mappings,
        host_gid,
        container_gid,
        false,
        skip_helper,
        &mut deny_done,
    )?;
    write_id_map(
        pid,
        "uid_map",
        "newuidmap",
        &uid_map,
        uid_mappings,
        host_uid,
        container_uid,
        true,
        skip_helper,
        &mut deny_done,
    )?;
    Ok(())
}

fn root_mapped(mappings: &[IdMapping]) -> bool {
    mappings.iter().any(|m| m.container_id == 0)
}

/// `set_id_init` (`linux.c:6357`): set the mapped container uid/gid.
///
/// If a mapping exists but does not map container root, the configured
/// `process.user.uid`/`gid` is used instead.
pub fn set_id_init(setup: &UsernsSetup) -> ChildResult<()> {
    let mut uid = 0u32;
    let mut gid = 0u32;
    if !setup.uid_mappings.is_empty() && !root_mapped(&setup.uid_mappings) {
        uid = setup.container_uid;
    }
    if !setup.gid_mappings.is_empty() && !root_mapped(&setup.gid_mappings) {
        gid = setup.container_gid;
    }
    if unsafe { sys::setresgid(gid, gid, gid) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "setresgid",
        });
    }
    if unsafe { sys::setresuid(uid, uid, uid) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "setresuid",
        });
    }
    Ok(())
}

/// Pure decision for `can_setgroups` (`linux.c:4619`).
///
/// `setgroups_content` is the trimmed content of `/proc/self/setgroups` (or
/// `None` if the file does not exist).
pub fn can_setgroups_from(
    setgroups_content: Option<&str>,
    keep_original_groups: Option<&str>,
    deny_setgroups_done: bool,
) -> bool {
    if deny_setgroups_done {
        return false;
    }
    if let Some(annotation) = keep_original_groups {
        return annotation == "0";
    }
    match setgroups_content {
        Some(content) => !content.starts_with("deny"),
        None => true,
    }
}

/// Read `/proc/self/setgroups` and decide whether `setgroups` may be used.
///
/// Allocation-free: runs on the child path (reads into a stack buffer).
pub fn can_setgroups(setup: &UsernsSetup) -> bool {
    // An explicit annotation short-circuits (anything but "0" skips setgroups).
    if let Some(annotation) = setup.keep_original_groups.as_deref() {
        return annotation == "0";
    }
    // SAFETY: raw open/read/close of a fixed NUL-terminated path.
    let fd = unsafe { sys::open(b"/proc/self/setgroups\0".as_ptr() as *const c_char, 0, 0) };
    if fd < 0 {
        // File missing: the kernel does not gate setgroups.
        return true;
    }
    let mut buf = [0u8; 32];
    // SAFETY: reading into a stack buffer.
    let n = unsafe { sys::read(fd, buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len()) };
    // SAFETY: closing the fd we opened.
    unsafe {
        sys::close(fd);
    }
    if n <= 0 {
        return true;
    }
    !buf[..n as usize].starts_with(b"deny")
}

/// Apply supplementary groups (`libcrun_container_setgroups`, `linux.c:4660`).
///
/// Called in the child after receiving fds; skipped when `setgroups` is denied.
pub fn apply_groups(setup: &UsernsSetup) -> ChildResult<()> {
    if setup.additional_gids.is_empty() {
        return Ok(());
    }
    if !can_setgroups(setup) {
        return Ok(());
    }
    if unsafe { sys::setgroups(setup.additional_gids.len(), setup.additional_gids.as_ptr()) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "setgroups",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapping(container_id: u32, host_id: u32, size: u32) -> IdMapping {
        IdMapping {
            container_id,
            host_id,
            size,
        }
    }

    #[test]
    fn formats_mappings() {
        let maps = [mapping(0, 1000, 1), mapping(1, 100000, 65536)];
        assert_eq!(format_mappings(&maps), "0 1000 1\n1 100000 65536\n");
    }

    #[test]
    fn single_mapping_detection() {
        assert!(is_single(&[], 1000, 0));
        assert!(is_single(&[mapping(0, 1000, 1)], 1000, 0));
        assert!(!is_single(&[mapping(0, 1000, 2)], 1000, 0));
        assert!(!is_single(&[mapping(0, 999, 1)], 1000, 0));
        assert!(!is_single(
            &[mapping(0, 1000, 1), mapping(1, 2, 1)],
            1000,
            0
        ));
    }

    #[test]
    fn can_setgroups_rules() {
        // Already denied wins.
        assert!(!can_setgroups_from(Some("allow"), None, true));
        // keep_original_groups annotation: only "0" keeps the ability.
        assert!(can_setgroups_from(None, Some("0"), false));
        assert!(!can_setgroups_from(None, Some("1"), false));
        // /proc content.
        assert!(!can_setgroups_from(Some("deny"), None, false));
        assert!(can_setgroups_from(Some("allow"), None, false));
        // File missing -> allowed.
        assert!(can_setgroups_from(None, None, false));
    }

    #[test]
    fn root_mapping_detection() {
        assert!(root_mapped(&[mapping(0, 1000, 1)]));
        assert!(!root_mapped(&[mapping(1, 1000, 1)]));
    }
}

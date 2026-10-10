//! cgroup v2 (unified) management via the cgroupfs manager.
//!
//! Spec: `../spec/subsystems/cgroups.md` §7.1–7.6, §7.9, §7.10. This is the
//! cgroupfs slice: mode detection, path selection, placement, freeze/thaw,
//! process enumeration, and destroy. v1 and the systemd manager are T024.
//! Resource controllers are T015.

#![allow(dead_code)]

use crate::error::{CrageError, Result};
use crate::spec::{detect_cgroup_mode, CgroupMode};
use crate::sys;
use std::path::{Path, PathBuf};

/// The v2 hierarchy root for the detected mode (`cgroups.md` §7.1).
fn v2_root(mode: CgroupMode) -> Result<&'static str> {
    match mode {
        CgroupMode::Unified => Ok("/sys/fs/cgroup"),
        CgroupMode::Hybrid => Ok("/sys/fs/cgroup/unified"),
        CgroupMode::Legacy => Err(CrageError::new(
            0,
            "cgroup v1 (legacy) is not supported yet",
        )),
    }
}

/// The caller's current `0::` cgroup path (`/proc/self/cgroup`).
fn current_cgroup() -> Result<String> {
    let content = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| CrageError::new(e.raw_os_error().unwrap_or(0), "read `/proc/self/cgroup`"))?;
    for line in content.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            return Ok(path.to_owned());
        }
    }
    Ok("/".to_owned())
}

fn write_file(path: &Path, data: &str) -> Result<()> {
    std::fs::write(path, data).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("write `{}`", path.display()),
        )
    })
}

/// A cgroupfs v2 cgroup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cgroup {
    /// Absolute cgroup directory.
    pub path: PathBuf,
}

impl Cgroup {
    /// Resolve and create the cgroup directory (`make_cgroup_path` + `mkdir`).
    ///
    /// Hybrid mode is rejected when the v2 hierarchy exposes controllers
    /// (`cgroups.md` §7.4).
    pub fn create(cgroups_path: Option<&str>, id: &str, mode: CgroupMode) -> Result<Cgroup> {
        if mode == CgroupMode::Hybrid {
            let controllers =
                std::fs::read_to_string("/sys/fs/cgroup/unified/cgroup.controllers")
                    .unwrap_or_default();
            if !controllers.trim().is_empty() {
                return Err(CrageError::new(
                    0,
                    "cgroups in hybrid mode not supported, drop all controllers from cgroupv2",
                ));
            }
        }

        let root = v2_root(mode)?;
        let current = current_cgroup()?;
        let current = current.trim_start_matches('/');
        let path = match cgroups_path {
            Some(p) if p.starts_with('/') => PathBuf::from(root).join(p.trim_start_matches('/')),
            Some(p) => PathBuf::from(root).join(current).join(p),
            None => PathBuf::from(root).join(current).join(id),
        };

        std::fs::create_dir_all(&path).map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("create cgroup `{}`", path.display()),
            )
        })?;
        Ok(Cgroup { path })
    }

    /// Whether the container may continue when cgroup creation fails
    /// (`can_ignore_cgroup_enter_errors`, `cgroups.md` §7.4): rootless, no
    /// explicit `cgroupsPath`, and not the systemd manager.
    pub fn can_ignore_errors(cgroups_path: Option<&str>) -> bool {
        // SAFETY: `geteuid` is always safe.
        let rootless = unsafe { sys::geteuid() } != 0;
        rootless && cgroups_path.is_none()
    }

    /// Move `pid` into this cgroup (`cgroup.procs`).
    pub fn enter(&self, pid: i32) -> Result<()> {
        write_file(&self.path.join("cgroup.procs"), &format!("{pid}\n"))
    }

    /// Freeze or thaw the cgroup (`cgroup.freeze`).
    pub fn freeze(&self, frozen: bool) -> Result<()> {
        write_file(
            &self.path.join("cgroup.freeze"),
            if frozen { "1" } else { "0" },
        )
    }

    /// Whether the cgroup is frozen.
    pub fn is_frozen(&self) -> Result<bool> {
        let content = std::fs::read_to_string(self.path.join("cgroup.freeze")).map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("read `{}`", self.path.join("cgroup.freeze").display()),
            )
        })?;
        Ok(content.trim() == "1")
    }

    /// PIDs currently in the cgroup.
    pub fn processes(&self) -> Result<Vec<i32>> {
        let content = std::fs::read_to_string(self.path.join("cgroup.procs")).map_err(|e| {
            CrageError::new(e.raw_os_error().unwrap_or(0), "read cgroup.procs")
        })?;
        Ok(content
            .lines()
            .filter_map(|l| l.trim().parse::<i32>().ok())
            .collect())
    }

    /// Kill all processes (best effort) and remove the cgroup directory.
    pub fn destroy(&self) -> Result<()> {
        // `cgroup.kill` asks the kernel to kill the whole subtree.
        let _ = std::fs::write(self.path.join("cgroup.kill"), "1");
        if let Ok(pids) = self.processes() {
            for pid in pids {
                // SAFETY: best-effort SIGKILL of a cgroup member.
                unsafe {
                    sys::kill(pid, sys::SIGKILL);
                }
            }
        }
        match std::fs::remove_dir(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("remove cgroup `{}`", self.path.display()),
            )),
        }
    }
}

/// Detect the cgroup mode (thin re-export for callers).
pub fn mode() -> Result<CgroupMode> {
    detect_cgroup_mode()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_root_selection() {
        assert_eq!(v2_root(CgroupMode::Unified).unwrap(), "/sys/fs/cgroup");
        assert_eq!(v2_root(CgroupMode::Hybrid).unwrap(), "/sys/fs/cgroup/unified");
        assert!(v2_root(CgroupMode::Legacy).is_err());
    }

    #[test]
    fn ignore_policy_requires_rootless_without_path() {
        // This environment is non-root, so an explicit path is never ignorable.
        assert!(!Cgroup::can_ignore_errors(Some("/explicit")));
        // No path: ignorable iff rootless.
        let rootless = unsafe { sys::geteuid() } != 0;
        assert_eq!(Cgroup::can_ignore_errors(None), rootless);
    }
}

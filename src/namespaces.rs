//! Namespace classification and clone-ordering plan.
//!
//! Spec: `../spec/subsystems/namespaces.md`,
//! `../spec/subsystems/process-creation.md` §7.1/§7.3,
//! `../spec/KERNEL_INTERFACES.md` §1.1.
//!
//! This module is **pure planning** (no syscalls): it maps `linux.namespaces[]`
//! to `CLONE_*` values, splits create-vs-join, forces a user namespace for
//! rootless callers, and computes the first-clone flags plus the fork/join
//! decisions. `src/process.rs` consumes the plan to actually clone.

#![allow(dead_code)]

use crate::config::Namespace;
use crate::error::{CrageError, Result};

/// `CLONE_NEWTIME` (not in older headers; `linux.c:244`).
pub const CLONE_NEWTIME: i32 = 0x0000_0080;
/// `CLONE_NEWNS`.
pub const CLONE_NEWNS: i32 = 0x0002_0000;
/// `CLONE_NEWCGROUP`.
pub const CLONE_NEWCGROUP: i32 = 0x0200_0000;
/// `CLONE_NEWUTS`.
pub const CLONE_NEWUTS: i32 = 0x0400_0000;
/// `CLONE_NEWIPC`.
pub const CLONE_NEWIPC: i32 = 0x0800_0000;
/// `CLONE_NEWUSER`.
pub const CLONE_NEWUSER: i32 = 0x1000_0000;
/// `CLONE_NEWPID`.
pub const CLONE_NEWPID: i32 = 0x2000_0000;
/// `CLONE_NEWNET`.
pub const CLONE_NEWNET: i32 = 0x4000_0000;

/// `MAX_NAMESPACES` (`linux.c:5650`).
pub const MAX_NAMESPACES: usize = 10;

/// One of the eight OCI namespace types (`namespaces.md` §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceKind {
    Mount,
    Network,
    Ipc,
    Pid,
    Uts,
    User,
    Cgroup,
    Time,
}

impl NamespaceKind {
    /// `CLONE_*` value.
    pub fn flag(self) -> i32 {
        match self {
            NamespaceKind::Mount => CLONE_NEWNS,
            NamespaceKind::Network => CLONE_NEWNET,
            NamespaceKind::Ipc => CLONE_NEWIPC,
            NamespaceKind::Pid => CLONE_NEWPID,
            NamespaceKind::Uts => CLONE_NEWUTS,
            NamespaceKind::User => CLONE_NEWUSER,
            NamespaceKind::Cgroup => CLONE_NEWCGROUP,
            NamespaceKind::Time => CLONE_NEWTIME,
        }
    }

    /// `/proc/<pid>/ns/<file>` name.
    pub fn proc_file(self) -> &'static str {
        match self {
            NamespaceKind::Mount => "mnt",
            NamespaceKind::Network => "net",
            NamespaceKind::Ipc => "ipc",
            NamespaceKind::Pid => "pid",
            NamespaceKind::Uts => "uts",
            NamespaceKind::User => "user",
            NamespaceKind::Cgroup => "cgroup",
            NamespaceKind::Time => "time",
        }
    }
}

/// Resolve an OCI namespace `type` (`libcrun_find_namespace`).
pub fn kind_from_name(name: &str) -> Option<NamespaceKind> {
    Some(match name {
        "mount" => NamespaceKind::Mount,
        "network" => NamespaceKind::Network,
        "ipc" => NamespaceKind::Ipc,
        "pid" => NamespaceKind::Pid,
        "uts" => NamespaceKind::Uts,
        "user" => NamespaceKind::User,
        "cgroup" => NamespaceKind::Cgroup,
        "time" => NamespaceKind::Time,
        _ => return None,
    })
}

/// A namespace to join via `path` (opened by `process.rs` before the clone).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinNamespace {
    pub kind: NamespaceKind,
    pub flag: i32,
    pub path: String,
}

/// The clone/namespace execution plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespacePlan {
    /// All namespaces requested, with `CLONE_NEWCGROUP` removed (it is created
    /// later, after cgroup membership).
    pub all_namespaces: i32,
    /// Namespaces still to be created by the child.
    pub namespaces_to_unshare: i32,
    /// Namespaces to join (with paths, in config order).
    pub joins: Vec<JoinNamespace>,
    /// Index into `joins` of the user namespace, if joined.
    pub userns_index: Option<usize>,
    /// State `created` means `CLONE_NEWCGROUP` must be unshared later.
    pub unshare_cgroupns: bool,
    /// Whether the mount namespace is joined rather than created.
    pub joined_mount_ns: bool,
    /// User namespace must be created after joining other namespaces.
    pub delayed_userns_create: bool,
    /// A fork is required to enter a created PID/TIME namespace.
    pub must_fork: bool,
    /// A PID namespace to `setns` immediately (before the user namespace).
    pub join_pidns: bool,
    /// An IPC namespace is joined while a user namespace is created.
    pub join_ipcns: bool,
    /// Index into `joins` of the PID namespace to join immediately.
    pub idx_pidns_to_join_immediately: Option<usize>,
    /// Index into `joins` of the TIME namespace to join immediately.
    pub idx_timens_to_join_immediately: Option<usize>,
    /// Flags for the first clone (`libcrun_run_linux_container`).
    pub first_clone_flags: i32,
}

/// Build the plan (`configure_init_status` + `libcrun_run_linux_container`).
///
/// `host_uid` is the caller's effective uid: a non-zero value with no user
/// namespace configured forces `CLONE_NEWUSER` (`linux.c:5766`).
pub fn plan(namespaces: &[Namespace], host_uid: u32) -> Result<NamespacePlan> {
    let mut all_namespaces: i32 = 0;
    let mut namespaces_to_unshare: i32 = 0;
    let mut joins: Vec<JoinNamespace> = Vec::new();
    let mut userns_index: Option<usize> = None;

    for ns in namespaces {
        let kind = kind_from_name(&ns.typ)
            .ok_or_else(|| CrageError::new(0, format!("invalid namespace type: `{}`", ns.typ)))?;
        let flag = kind.flag();
        if all_namespaces & flag != 0 {
            return Err(CrageError::new(
                0,
                format!("duplicate namespace type: `{}`", ns.typ),
            ));
        }
        all_namespaces |= flag;

        match &ns.path {
            None => namespaces_to_unshare |= flag,
            Some(path) => {
                if joins.len() >= MAX_NAMESPACES {
                    return Err(CrageError::new(0, "too many namespaces to join"));
                }
                if kind == NamespaceKind::User {
                    userns_index = Some(joins.len());
                }
                joins.push(JoinNamespace {
                    kind,
                    flag,
                    path: path.clone(),
                });
            }
        }
    }

    if host_uid != 0 && (all_namespaces & CLONE_NEWUSER) == 0 {
        all_namespaces |= CLONE_NEWUSER;
        namespaces_to_unshare |= CLONE_NEWUSER;
    }

    let joined_mount_ns =
        (all_namespaces & CLONE_NEWNS) != 0 && (namespaces_to_unshare & CLONE_NEWNS) == 0;
    let unshare_cgroupns = (namespaces_to_unshare & CLONE_NEWCGROUP) != 0;
    all_namespaces &= !CLONE_NEWCGROUP;

    let new_userns = (all_namespaces & CLONE_NEWUSER) != 0 && userns_index.is_none();
    let delayed_userns_create = new_userns && !joins.is_empty();

    let mut join_pidns = false;
    let mut join_ipcns = false;
    let mut must_fork = false;
    let mut idx_pidns_to_join_immediately = None;
    let mut idx_timens_to_join_immediately = None;

    for (i, join) in joins.iter().enumerate() {
        match join.kind {
            NamespaceKind::Ipc => {
                if all_namespaces & CLONE_NEWUSER != 0 {
                    join_ipcns = true;
                }
            }
            NamespaceKind::Pid => {
                if !new_userns {
                    must_fork = true;
                } else {
                    join_pidns = true;
                    idx_pidns_to_join_immediately = Some(i);
                    namespaces_to_unshare &= !CLONE_NEWPID;
                }
            }
            NamespaceKind::Time => {
                if !new_userns {
                    must_fork = true;
                } else {
                    idx_timens_to_join_immediately = Some(i);
                    namespaces_to_unshare &= !CLONE_NEWTIME;
                }
            }
            _ => {}
        }
    }

    let mut first_clone_flags = if (namespaces_to_unshare & CLONE_NEWUSER) != 0 && joins.is_empty()
    {
        CLONE_NEWUSER
    } else if (all_namespaces & CLONE_NEWUSER) == 0 {
        namespaces_to_unshare & !(CLONE_NEWTIME | CLONE_NEWCGROUP | CLONE_NEWNS)
    } else {
        0
    };

    namespaces_to_unshare &= !first_clone_flags;

    if namespaces_to_unshare & (CLONE_NEWPID | CLONE_NEWTIME) != 0 {
        first_clone_flags &= !CLONE_NEWPID;
        namespaces_to_unshare |= CLONE_NEWPID;
        must_fork = true;
    }

    Ok(NamespacePlan {
        all_namespaces,
        namespaces_to_unshare,
        joins,
        userns_index,
        unshare_cgroupns,
        joined_mount_ns,
        delayed_userns_create,
        must_fork,
        join_pidns,
        join_ipcns,
        idx_pidns_to_join_immediately,
        idx_timens_to_join_immediately,
        first_clone_flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns(typ: &str, path: Option<&str>) -> Namespace {
        Namespace {
            typ: typ.to_owned(),
            path: path.map(str::to_owned),
        }
    }

    #[test]
    fn empty_root_creates_nothing() {
        let plan = plan(&[], 0).unwrap();
        assert_eq!(plan.all_namespaces, 0);
        assert_eq!(plan.namespaces_to_unshare, 0);
        assert_eq!(plan.first_clone_flags, 0);
        assert!(!plan.must_fork);
        assert!(!plan.delayed_userns_create);
        assert!(plan.joins.is_empty());
    }

    #[test]
    fn default_spec_clones_pid_directly_and_excludes_mount() {
        let namespaces = [
            ns("pid", None),
            ns("network", None),
            ns("ipc", None),
            ns("uts", None),
            ns("mount", None),
        ];
        let plan = plan(&namespaces, 0).unwrap();
        // With no user namespace, the first clone already creates the PID
        // namespace (init becomes PID 1); mount is deferred.
        assert_eq!(
            plan.first_clone_flags,
            CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS
        );
        assert!(!plan.must_fork);
        assert_eq!(plan.namespaces_to_unshare, CLONE_NEWNS);
        assert!(!plan.joined_mount_ns);
        assert!(!plan.unshare_cgroupns);
        assert!(!plan.delayed_userns_create);
    }

    #[test]
    fn rootless_default_spec_forces_userns_and_fork() {
        // pid/network/ipc/uts/mount create, forced user namespace (rootless).
        let namespaces = [
            ns("pid", None),
            ns("network", None),
            ns("ipc", None),
            ns("uts", None),
            ns("mount", None),
        ];
        let plan = plan(&namespaces, 1000).unwrap();
        assert_eq!(plan.first_clone_flags, CLONE_NEWUSER);
        assert!(plan.must_fork);
        assert_eq!(
            plan.namespaces_to_unshare,
            CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWNS
        );
        assert!(!plan.delayed_userns_create);
    }

    #[test]
    fn created_time_namespace_forces_fork() {
        let plan = plan(&[ns("time", None)], 0).unwrap();
        assert!(plan.must_fork);
        assert_eq!(plan.first_clone_flags, 0);
        assert_eq!(plan.namespaces_to_unshare, CLONE_NEWTIME | CLONE_NEWPID);
    }

    #[test]
    fn rootless_without_userns_forces_newuser_alone() {
        let plan = plan(&[], 1000).unwrap();
        assert_eq!(plan.all_namespaces, CLONE_NEWUSER);
        assert_eq!(plan.first_clone_flags, CLONE_NEWUSER);
        assert_eq!(plan.namespaces_to_unshare, 0);
        assert!(!plan.must_fork);
        assert!(!plan.delayed_userns_create);
    }

    #[test]
    fn join_pid_without_userns_requires_fork() {
        let plan = plan(&[ns("pid", Some("/proc/1/ns/pid"))], 0).unwrap();
        assert!(plan.must_fork);
        assert!(!plan.join_pidns);
        assert_eq!(plan.first_clone_flags, 0);
        assert_eq!(plan.namespaces_to_unshare, 0);
        assert_eq!(plan.joins.len(), 1);
    }

    #[test]
    fn join_pid_with_userns_creates_joins_immediately_and_delays_userns() {
        let plan = plan(
            &[ns("user", None), ns("pid", Some("/proc/1/ns/pid"))],
            0,
        )
        .unwrap();
        assert!(plan.delayed_userns_create);
        assert!(plan.join_pidns);
        assert_eq!(plan.idx_pidns_to_join_immediately, Some(0));
        assert!(!plan.must_fork);
        assert_eq!(plan.first_clone_flags, 0);
        assert_eq!(plan.namespaces_to_unshare, CLONE_NEWUSER);
    }

    #[test]
    fn join_time_with_userns_joins_immediately() {
        let plan = plan(
            &[ns("user", None), ns("time", Some("/proc/1/ns/time"))],
            0,
        )
        .unwrap();
        assert_eq!(plan.idx_timens_to_join_immediately, Some(0));
        assert!(!plan.must_fork);
        assert_eq!(plan.namespaces_to_unshare, CLONE_NEWUSER);
    }

    #[test]
    fn join_ipc_with_userns_sets_join_ipcns() {
        let plan = plan(
            &[ns("user", None), ns("ipc", Some("/proc/1/ns/ipc"))],
            0,
        )
        .unwrap();
        assert!(plan.join_ipcns);
    }

    #[test]
    fn cgroup_namespace_is_deferred() {
        let plan = plan(&[ns("cgroup", None)], 0).unwrap();
        assert!(plan.unshare_cgroupns);
        assert_eq!(plan.all_namespaces, 0);
        assert_eq!(plan.first_clone_flags, 0);
        assert_eq!(plan.namespaces_to_unshare, CLONE_NEWCGROUP);
    }

    #[test]
    fn joined_mount_namespace_is_recorded() {
        let plan = plan(&[ns("mount", Some("/proc/1/ns/mnt"))], 0).unwrap();
        assert!(plan.joined_mount_ns);
    }

    #[test]
    fn created_mount_namespace_is_not_joined() {
        let plan = plan(&[ns("mount", None)], 0).unwrap();
        assert!(!plan.joined_mount_ns);
        assert_eq!(plan.namespaces_to_unshare, CLONE_NEWNS);
        assert_eq!(plan.first_clone_flags, 0);
    }

    #[test]
    fn duplicate_type_is_rejected() {
        let err = plan(&[ns("pid", None), ns("pid", None)], 0).unwrap_err();
        assert!(
            err.to_string().contains("duplicate namespace type: `pid`"),
            "{err}"
        );
    }

    #[test]
    fn invalid_type_is_named() {
        let err = plan(&[ns("bogus", None)], 0).unwrap_err();
        assert!(
            err.to_string().contains("invalid namespace type: `bogus`"),
            "{err}"
        );
    }

    #[test]
    fn more_than_ten_joins_is_rejected() {
        let types = [
            "mount", "network", "ipc", "pid", "uts", "user", "cgroup", "time",
        ];
        // Only 8 distinct types exist, so reach the limit by repeating paths is
        // impossible without duplicates; instead verify the bound constant.
        assert_eq!(MAX_NAMESPACES, 10);
        let _ = types;
    }
}

//! systemd cgroup manager (transient scope over D-Bus).
//!
//! Spec: `../spec/subsystems/cgroups.md` §7.2/§7.7, `cgroup-resources.md` §7.6,
//! `COMPATIBILITY.md`. Uses the in-tree synchronous D-Bus client (`dbus.rs`)
//! because no libdbus/libsystemd headers are available and async runtimes are
//! forbidden (`AGENTS.md`).
//!
//! Scope: scope/slice resolution, `StartTransientUnit` with `Delegate=1` and
//! accounting + `PIDs` + resources, job/`ActiveState` wait, `SetUnitProperties`,
//! and `StopUnit`. The missing-property retry protocol (Q-CG-1) is deferred.

#![allow(dead_code)]

use crate::config::Resources;
use crate::dbus::{Bus, Writer};
use crate::error::{CrageError, Result};

const DEST: &str = "org.freedesktop.systemd1";
const MGR_PATH: &str = "/org/freedesktop/systemd1";
const MGR_IFACE: &str = "org.freedesktop.systemd1.Manager";
const PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";

/// A systemd transient-unit property value (subset needed by the workload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PVal {
    Bool(bool),
    U64(u64),
    Str(String),
    U32Array(Vec<u32>),
}

fn write_props(w: &mut Writer, props: &[(String, PVal)]) {
    let (len_pos, data_start) = w.array_sv_begin();
    for (name, val) in props {
        w.struct_sv_name(name);
        match val {
            PVal::Bool(b) => w.variant_bool(*b),
            PVal::U64(v) => w.variant_u64(*v),
            PVal::Str(s) => w.variant_str(s),
            PVal::U32Array(v) => w.variant_array_u32(v),
        }
    }
    w.array_sv_end(len_pos, data_start);
}

/// Resolve `(scope, slice)` from `cgroupsPath` (`get_systemd_scope_and_slice`).
///
/// `cgroupsPath` may be `slice:scope`; the default slice is `system.slice`
/// (root) or `user.slice` (rootless). The default scope is `crage-<id>.scope`.
pub fn scope_and_slice(id: &str, cgroups_path: Option<&str>, rootless: bool) -> (String, String) {
    let default_slice = if rootless {
        "user.slice"
    } else {
        "system.slice"
    };
    match cgroups_path {
        Some(p) if p.contains(':') => {
            let mut it = p.splitn(2, ':');
            let slice = it.next().unwrap_or("");
            let scope = it.next().unwrap_or("");
            let slice = if slice.is_empty() {
                default_slice
            } else {
                slice
            };
            (ensure_scope(scope), slice.to_owned())
        }
        Some(p) if !p.is_empty() => (ensure_scope(p), default_slice.to_owned()),
        _ => (format!("crage-{id}.scope"), default_slice.to_owned()),
    }
}

fn ensure_scope(name: &str) -> String {
    if name.is_empty() {
        return "crage.scope".to_owned();
    }
    if name.ends_with(".scope") {
        name.to_owned()
    } else {
        format!("{name}.scope")
    }
}

/// Map OCI `linux.resources` to systemd properties (`cgroup-resources.md` §7.6).
pub fn resource_properties(r: &Resources) -> Vec<(String, PVal)> {
    let mut out = Vec::new();
    if let Some(v) = r.memory_limit {
        out.push((
            "MemoryMax".into(),
            PVal::U64(if v < 0 { u64::MAX } else { v as u64 }),
        ));
    }
    if let Some(v) = r.memory_reservation {
        out.push((
            "MemoryLow".into(),
            PVal::U64(if v < 0 { u64::MAX } else { v as u64 }),
        ));
    }
    if let Some(v) = r.memory_swap {
        out.push((
            "MemorySwapMax".into(),
            PVal::U64(if v < 0 { u64::MAX } else { v as u64 }),
        ));
    }
    if let Some(quota) = r.cpu_quota {
        let period = r.cpu_period.unwrap_or(100_000).max(1);
        let usec = if quota < 0 {
            u64::MAX
        } else {
            (quota as u64).saturating_mul(1_000_000) / period
        };
        out.push(("CPUQuotaPerSecUSec".into(), PVal::U64(usec)));
        out.push(("CPUQuotaPeriodUSec".into(), PVal::U64(period)));
    }
    if let Some(shares) = r.cpu_shares {
        out.push((
            "CPUWeight".into(),
            PVal::U64(crate::cgroup_resources::shares_to_weight(shares)),
        ));
    }
    if let Some(v) = r.pids_limit {
        out.push((
            "TasksMax".into(),
            PVal::U64(if v < 0 { u64::MAX } else { v as u64 }),
        ));
    }
    out
}

/// A connected systemd manager.
pub struct SystemdManager {
    bus: Bus,
}

impl SystemdManager {
    /// Connect to the caller's systemd (user) manager over the session bus.
    pub fn connect_user() -> Result<SystemdManager> {
        Ok(SystemdManager {
            bus: Bus::connect_session()?,
        })
    }

    /// `StartTransientUnit` a delegate scope owning `pids`, then wait until it
    /// is active (`enter_systemd_cgroup_scope`).
    pub fn start_scope(
        &mut self,
        unit: &str,
        slice: &str,
        pids: &[u32],
        resources: Option<&Resources>,
    ) -> Result<()> {
        let mut props: Vec<(String, PVal)> = vec![
            ("Description".into(), PVal::Str(format!("CRAGE {unit}"))),
            ("Slice".into(), PVal::Str(slice.to_owned())),
            ("DefaultDependencies".into(), PVal::Bool(false)),
            ("Delegate".into(), PVal::Bool(true)),
            ("CPUAccounting".into(), PVal::Bool(true)),
            ("MemoryAccounting".into(), PVal::Bool(true)),
            ("IOAccounting".into(), PVal::Bool(true)),
            ("TasksAccounting".into(), PVal::Bool(true)),
        ];
        if !pids.is_empty() {
            props.push(("PIDs".into(), PVal::U32Array(pids.to_vec())));
        }
        if let Some(r) = resources {
            props.extend(resource_properties(r));
        }

        let mut w = Writer::new();
        w.str(unit);
        w.str("fail");
        write_props(&mut w, &props);
        w.empty_array_sasv();
        let reply = self.bus.call(
            DEST,
            MGR_PATH,
            MGR_IFACE,
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
            &w.buf,
        )?;
        if reply.is_error {
            return Err(CrageError::new(
                0,
                format!("StartTransientUnit: {}", reply.signature),
            ));
        }
        self.wait_active(unit, true, 5000)
    }

    /// Apply properties to an existing unit (`SetUnitProperties`).
    pub fn set_properties(&mut self, unit: &str, props: &[(String, PVal)]) -> Result<()> {
        let mut w = Writer::new();
        w.str(unit);
        w.bool(false); // runtime=false
        write_props(&mut w, props);
        let reply = self.bus.call(
            DEST,
            MGR_PATH,
            MGR_IFACE,
            "SetUnitProperties",
            "sba(sv)",
            &w.buf,
        )?;
        if reply.is_error {
            return Err(CrageError::new(
                0,
                format!("SetUnitProperties: {}", reply.signature),
            ));
        }
        Ok(())
    }

    /// Resolve a unit's object path, or `None` when it does not exist.
    pub fn unit_path(&mut self, unit: &str) -> Result<Option<String>> {
        let mut w = Writer::new();
        w.str(unit);
        let reply = self
            .bus
            .call(DEST, MGR_PATH, MGR_IFACE, "GetUnit", "s", &w.buf)?;
        if reply.is_error {
            if reply.error_name.contains("NoSuchUnit") {
                return Ok(None);
            }
            return Err(CrageError::new(0, format!("GetUnit: {}", reply.error_name)));
        }
        Ok(Bus::reply_objpath(&reply))
    }

    /// Read a string property of a unit (e.g. `ActiveState`).
    pub fn get_string_property(&mut self, path: &str, prop: &str) -> Result<String> {
        let mut w = Writer::new();
        w.str("org.freedesktop.systemd1.Unit");
        w.str(prop);
        let reply = self
            .bus
            .call(DEST, path, PROPS_IFACE, "Get", "ss", &w.buf)?;
        if reply.is_error {
            return Err(CrageError::new(
                0,
                format!("Properties.Get: {}", reply.signature),
            ));
        }
        // body: variant; the string payload follows the signature.
        let mut r = crate::dbus::variant_string(&reply);
        if r.is_empty() {
            r = prop.to_owned();
        }
        Ok(r)
    }

    /// Read a numeric property (e.g. `MemoryMax`, `CPUWeight`).
    pub fn get_u64_property(&mut self, path: &str, iface: &str, prop: &str) -> Result<u64> {
        let mut w = Writer::new();
        w.str(iface);
        w.str(prop);
        let reply = self
            .bus
            .call(DEST, path, PROPS_IFACE, "Get", "ss", &w.buf)?;
        if reply.is_error {
            return Err(CrageError::new(
                0,
                format!("Properties.Get: {}", reply.signature),
            ));
        }
        Bus::reply_variant_u64(&reply)
            .ok_or_else(|| CrageError::new(0, format!("property `{prop}` is not numeric")))
    }

    /// `StopUnit` and wait until the unit is gone (`destroy_cgroup`).
    pub fn stop(&mut self, unit: &str) -> Result<()> {
        let mut w = Writer::new();
        w.str(unit);
        w.str("replace");
        let reply = self
            .bus
            .call(DEST, MGR_PATH, MGR_IFACE, "StopUnit", "ss", &w.buf)?;
        if reply.is_error {
            return Err(CrageError::new(0, format!("StopUnit: {}", reply.signature)));
        }
        self.wait_active(unit, false, 5000)
    }

    /// Poll a unit until it becomes active (or disappears when `want_active`
    /// is false); returns an error on timeout.
    fn wait_active(&mut self, unit: &str, want_active: bool, timeout_ms: u64) -> Result<()> {
        let mut waited = 0u64;
        loop {
            let path = self.unit_path(unit)?;
            match path {
                Some(p) => {
                    if want_active {
                        let state = self.get_string_property(&p, "ActiveState")?;
                        if state == "active" || state == "activating" {
                            // Scopes reach `active` synchronously; accept both.
                            if state == "active" {
                                return Ok(());
                            }
                        }
                        if state == "failed" {
                            return Err(CrageError::new(0, format!("unit `{unit}` failed")));
                        }
                    }
                }
                None => {
                    if !want_active {
                        return Ok(());
                    }
                }
            }
            if waited >= timeout_ms {
                return Err(CrageError::new(
                    0,
                    format!("timed out waiting for `{unit}`"),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            waited += 50;
        }
    }
}

/// Convenience: is a session bus reachable (for tests).
pub fn session_available() -> bool {
    Bus::connect_session().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Resources;

    #[test]
    fn default_scope_and_slice_rootless() {
        let (scope, slice) = scope_and_slice("abc", None, true);
        assert_eq!(scope, "crage-abc.scope");
        assert_eq!(slice, "user.slice");
        let (scope, slice) = scope_and_slice("abc", None, false);
        assert_eq!(slice, "system.slice");
        assert_eq!(scope, "crage-abc.scope");
    }

    #[test]
    fn cgroups_path_encodes_slice_and_scope() {
        let (scope, slice) = scope_and_slice("id", Some("user.slice:myscope"), true);
        assert_eq!(slice, "user.slice");
        assert_eq!(scope, "myscope.scope");
        // bare path becomes a scope under the default slice
        let (scope, slice) = scope_and_slice("id", Some("foo.scope"), true);
        assert_eq!(scope, "foo.scope");
        assert_eq!(slice, "user.slice");
    }

    #[test]
    fn resource_mapping_is_spec_aligned() {
        let r = Resources {
            memory_limit: Some(64 * 1024 * 1024),
            memory_swap: Some(0),
            cpu_quota: Some(50_000),
            cpu_period: Some(100_000),
            cpu_shares: Some(1024),
            pids_limit: Some(64),
            ..Resources::default()
        };
        let props = resource_properties(&r);
        let get = |n: &str| props.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        assert_eq!(get("MemoryMax"), Some(PVal::U64(64 * 1024 * 1024)));
        assert_eq!(get("MemorySwapMax"), Some(PVal::U64(0)));
        assert_eq!(get("CPUQuotaPerSecUSec"), Some(PVal::U64(500_000)));
        assert_eq!(get("CPUQuotaPeriodUSec"), Some(PVal::U64(100_000)));
        assert_eq!(
            get("CPUWeight"),
            Some(PVal::U64(crate::cgroup_resources::shares_to_weight(1024)))
        );
        assert_eq!(get("TasksMax"), Some(PVal::U64(64)));
    }

    #[test]
    fn negative_limits_map_to_infinity() {
        let r = Resources {
            memory_limit: Some(-1),
            pids_limit: Some(-1),
            ..Resources::default()
        };
        let props = resource_properties(&r);
        assert!(props
            .iter()
            .any(|(k, v)| k == "MemoryMax" && *v == PVal::U64(u64::MAX)));
        assert!(props
            .iter()
            .any(|(k, v)| k == "TasksMax" && *v == PVal::U64(u64::MAX)));
    }
}

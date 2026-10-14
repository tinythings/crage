//! `crage state CONTAINER`.
//!
//! Spec: `../spec/subsystems/state-persistence.md` §7.3–7.4,
//! `../spec/STATE_MACHINE.md` §1, `../spec/CONTRACTS.md` C3.
//! Emits the OCI `state` JSON on stdout (`container.c:3619`).
//!
//! Annotations are not included: they require parsing `config.json`, which the
//! task forbids on the `state` path unless needed.

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::error::{CrageError, Result};
use crate::json;
use crate::liveness;
use crate::status::{self, Status};
use std::io::Write;

/// OCI state JSON version emitted by `state` (matches crun `container.c:3622`).
const OCI_CONFIG_VERSION: &str = "1.0.0";

/// Execute `state CONTAINER`. Arity is enforced by the dispatcher.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let id = scanned.positionals()[0]
        .to_str()
        .ok_or_else(|| CrageError::usage("container id is not valid UTF-8"))?;

    let run_dir = status::resolve_run_dir(global.root.as_deref());
    let container = status::read_status(&run_dir, id)?;
    let info = liveness::state_string(&run_dir, id, &container)?;

    let document = state_json(id, &info, &container);

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    out.write_all(document.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .map_err(|e| CrageError::new(e.raw_os_error().unwrap_or(0), "write state"))?;
    Ok(0)
}

/// Build the OCI `state` JSON document (pretty-printed).
fn state_json(id: &str, info: &liveness::StateInfo, status: &Status) -> String {
    let pid = if info.running { status.pid } else { 0 };
    let mut fields: Vec<String> = Vec::with_capacity(9);
    fields.push(format!(
        "\"ociVersion\": {}",
        json::quote(OCI_CONFIG_VERSION)
    ));
    fields.push(format!("\"id\": {}", json::quote(id)));
    fields.push(format!("\"pid\": {pid}"));
    fields.push(format!("\"status\": {}", json::quote(info.state)));
    fields.push(format!("\"bundle\": {}", json::quote(&status.bundle)));
    fields.push(format!("\"rootfs\": {}", json::quote(&status.rootfs)));
    fields.push(format!("\"created\": {}", json::quote(&status.created)));
    if !status.scope.is_empty() {
        fields.push(format!("\"systemd-scope\": {}", json::quote(&status.scope)));
    }
    if let Some(owner) = &status.owner {
        fields.push(format!("\"owner\": {}", json::quote(owner)));
    }
    let body = fields
        .iter()
        .map(|field| format!("  {field}"))
        .collect::<Vec<_>>()
        .join(",\n");
    format!("{{\n{body}\n}}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> Status {
        Status {
            pid: 4242,
            process_start_time: 10,
            cgroup_path: String::new(),
            scope: String::new(),
            rootfs: "/rootfs".to_owned(),
            systemd_cgroup: false,
            bundle: "/bundle".to_owned(),
            created: "2026-10-09T00:00:00Z".to_owned(),
            owner: None,
            detached: false,
            external_descriptors: None,
        }
    }

    #[test]
    fn running_state_includes_pid() {
        let info = liveness::StateInfo {
            state: "running",
            running: true,
        };
        let doc = state_json("demo", &info, &status());
        let value = json::parse(&doc).unwrap();
        assert_eq!(value.get("ociVersion").unwrap().as_str(), Some("1.0.0"));
        assert_eq!(value.get("id").unwrap().as_str(), Some("demo"));
        assert_eq!(value.get("pid").unwrap().as_i64(), Some(4242));
        assert_eq!(value.get("status").unwrap().as_str(), Some("running"));
        assert!(value.get("systemd-scope").is_none());
        assert!(value.get("owner").is_none());
    }

    #[test]
    fn stopped_state_zeroes_pid() {
        let info = liveness::StateInfo {
            state: "stopped",
            running: false,
        };
        let doc = state_json("demo", &info, &status());
        let value = json::parse(&doc).unwrap();
        assert_eq!(value.get("pid").unwrap().as_i64(), Some(0));
        assert_eq!(value.get("status").unwrap().as_str(), Some("stopped"));
    }

    #[test]
    fn scope_and_owner_are_optional() {
        let mut st = status();
        st.scope = "crage-demo.scope".to_owned();
        st.owner = Some("1000".to_owned());
        let info = liveness::StateInfo {
            state: "created",
            running: true,
        };
        let doc = state_json("demo", &info, &st);
        let value = json::parse(&doc).unwrap();
        assert_eq!(
            value.get("systemd-scope").unwrap().as_str(),
            Some("crage-demo.scope")
        );
        assert_eq!(value.get("owner").unwrap().as_str(), Some("1000"));
    }
}

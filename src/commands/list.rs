//! `crage list` — enumerate containers (`cli.md` §2.2, `state-persistence.md` §7.6).

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::error::{CrageError, Result};
use crate::{json, liveness, status};
use std::io::Write;

fn write_err(e: std::io::Error) -> CrageError {
    CrageError::new(e.raw_os_error().unwrap_or(0), "write `list` output")
}

/// Execute `list`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let run_dir = status::resolve_run_dir(global.root.as_deref());
    let mut rows: Vec<(String, i32, String, String, String, String)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&run_dir) {
        for entry in entries.flatten() {
            let id = entry.file_name().to_string_lossy().into_owned();
            let dir = entry.path();
            if !dir.is_dir() || !dir.join(status::STATUS_FILE).exists() {
                continue;
            }
            let Ok(st) = status::read_status(&run_dir, &id) else {
                continue;
            };
            let state = liveness::state_string(&run_dir, &id, &st)
                .map(|i| i.state.to_string())
                .unwrap_or_else(|_| "unknown".to_owned());
            let pid = if state == "stopped" { 0 } else { st.pid };
            rows.push((
                id,
                pid,
                state,
                st.bundle,
                st.created,
                st.owner.unwrap_or_default(),
            ));
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    let quiet = scanned.has("quiet");
    let format = scanned
        .value("format")
        .map(|s| s.to_string_lossy().into_owned());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    if quiet {
        for row in &rows {
            writeln!(out, "{}", row.0).map_err(write_err)?;
        }
    } else if format.as_deref() == Some("json") {
        let mut items = Vec::with_capacity(rows.len());
        for (id, pid, state, bundle, created, owner) in &rows {
            let owner_json = if owner.is_empty() {
                "null".to_owned()
            } else {
                json::quote(owner)
            };
            items.push(format!(
                "{{\"id\":{},\"pid\":{pid},\"status\":{},\"bundle\":{},\"created\":{},\"owner\":{owner_json}}}",
                json::quote(id),
                json::quote(state),
                json::quote(bundle),
                json::quote(created),
            ));
        }
        writeln!(out, "[{}]", items.join(",")).map_err(write_err)?;
    } else {
        writeln!(out, "NAME\tPID\tSTATUS\tBUNDLE\tCREATED\tOWNER").map_err(write_err)?;
        for (id, pid, state, bundle, created, owner) in &rows {
            writeln!(out, "{id}\t{pid}\t{state}\t{bundle}\t{created}\t{owner}")
                .map_err(write_err)?;
        }
    }
    Ok(0)
}

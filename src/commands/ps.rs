//! `crage ps` — list the PIDs in the container cgroup (`cli.md` §2.2).

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::cgroups;
use crate::error::{CrageError, Result};
use crate::status;
use std::io::Write;
use std::path::PathBuf;

/// Execute `ps`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let id = lifecycle::id_from(scanned)?;
    let run_dir = status::resolve_run_dir(global.root.as_deref());
    let st = status::read_status(&run_dir, &id)?;
    let pids = if st.cgroup_path.is_empty() {
        Vec::new()
    } else {
        cgroups::Cgroup {
            path: PathBuf::from(&st.cgroup_path),
        }
        .processes()
        .unwrap_or_default()
    };

    let format = scanned
        .value("format")
        .map(|s| s.to_string_lossy().into_owned());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let write_err = |e: std::io::Error| {
        CrageError::new(e.raw_os_error().unwrap_or(0), "write `ps` output")
    };
    if format.as_deref() == Some("json") {
        let items: Vec<String> = pids.iter().map(|p| p.to_string()).collect();
        writeln!(out, "[{}]", items.join(",")).map_err(write_err)?;
    } else {
        writeln!(out, "PID").map_err(write_err)?;
        for pid in &pids {
            writeln!(out, "{pid}").map_err(write_err)?;
        }
    }
    Ok(0)
}

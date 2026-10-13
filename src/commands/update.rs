//! `crage update` — apply `linux.resources` to a running container.
//!
//! Spec: `cli.md` §2.4, `cgroup-resources.md`. Uses the cgroup-resources layer
//! (T015). Requires the resource controllers to be delegated.

use crate::cgroup_resources;
use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::config;
use crate::error::{CrageError, Result};
use crate::status;
use std::path::Path;

fn parse_int(scanned: &Scanned, long: &str) -> Result<Option<i64>> {
    match scanned.value(long) {
        None => Ok(None),
        Some(v) => v
            .to_string_lossy()
            .parse::<i64>()
            .map(Some)
            .map_err(|_| CrageError::usage(format!("invalid `--{long}` value"))),
    }
}

fn parse_str(scanned: &Scanned, long: &str) -> Option<String> {
    scanned
        .value(long)
        .map(|s| s.to_string_lossy().into_owned())
}

fn resources_from_flags(scanned: &Scanned) -> Result<config::Resources> {
    Ok(config::Resources {
        memory_limit: parse_int(scanned, "memory")?,
        memory_reservation: parse_int(scanned, "memory-reservation")?,
        memory_swap: parse_int(scanned, "memory-swap")?,
        cpu_quota: parse_int(scanned, "cpu-quota")?,
        cpu_period: parse_int(scanned, "cpu-period")?.map(|n| n.max(0) as u64),
        cpu_shares: parse_int(scanned, "cpu-share")?.map(|n| n.max(0) as u64),
        cpu_burst: parse_int(scanned, "cpu-burst")?.map(|n| n.max(0) as u64),
        cpu_idle: parse_int(scanned, "cpu-idle")?,
        pids_limit: parse_int(scanned, "pids-limit")?,
        cpuset_cpus: parse_str(scanned, "cpuset-cpus"),
        cpuset_mems: parse_str(scanned, "cpuset-mems"),
        unified: Vec::new(),
    })
}

/// Execute `update`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let id = lifecycle::id_from(scanned)?;
    let run_dir = status::resolve_run_dir(global.root.as_deref());
    let st = status::read_status(&run_dir, &id)?;
    if st.cgroup_path.is_empty() {
        return Err(CrageError::new(
            0,
            "cannot update a container without a cgroup",
        ));
    }

    let resources = if let Some(file) = scanned.value("resources") {
        let path = Path::new(file);
        let content = std::fs::read_to_string(path).map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("cannot read `{}`", path.display()),
            )
        })?;
        config::resources_from_json(&content, &path.display().to_string())?
    } else {
        resources_from_flags(scanned)?
    };

    cgroup_resources::apply(Path::new(&st.cgroup_path), &resources)?;
    Ok(0)
}

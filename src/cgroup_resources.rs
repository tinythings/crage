//! OCI `linux.resources` -> cgroup v2 control files.
//!
//! Spec: `../spec/subsystems/cgroup-resources.md` §7.2. Writes are sequential
//! with no rollback (crun parity); `unified` is written last (highest
//! precedence). Resource controllers must be delegated for writes to succeed.

#![allow(dead_code)]

use crate::config::Resources;
use crate::error::{CrageError, Result};
use std::path::Path;

/// cgroup v1 `cpu.shares` (2..262144) -> v2 `cpu.weight` (1..10000).
pub fn shares_to_weight(shares: u64) -> u64 {
    if shares <= 2 {
        1
    } else if shares >= 262144 {
        10000
    } else {
        1 + (shares - 2) * 9999 / 262142
    }
}

fn memory_value(bytes: i64) -> String {
    if bytes < 0 {
        "max".to_owned()
    } else {
        bytes.to_string()
    }
}

fn write_control(dir: &Path, file: &str, value: &str) -> Result<()> {
    if file.contains('/') || file.contains("..") {
        return Err(CrageError::new(0, format!("invalid cgroup file `{file}`")));
    }
    std::fs::write(dir.join(file), value).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("write cgroup `{file}`"),
        )
    })
}

/// The minimum accepted memory limit; a smaller non-negative value is rejected
/// (`check_memory_before_update`).
pub const MEMORY_LIMIT_TOO_LOW: i64 = 1024 * 1024;

/// Apply resources under an existing cgroup directory.
pub fn apply(cgroup: &Path, r: &Resources) -> Result<()> {
    if let Some(limit) = r.memory_limit {
        if limit >= 0 && limit < MEMORY_LIMIT_TOO_LOW {
            return Err(CrageError::new(0, "memory limit is too low"));
        }
        write_control(cgroup, "memory.max", &memory_value(limit))?;
    }
    if let Some(v) = r.memory_reservation {
        write_control(cgroup, "memory.low", &memory_value(v))?;
    }
    if let Some(v) = r.memory_swap {
        write_control(cgroup, "memory.swap.max", &memory_value(v))?;
    }
    if r.cpu_quota.is_some() || r.cpu_period.is_some() {
        let quota = r.cpu_quota.unwrap_or(-1);
        let period = r.cpu_period.unwrap_or(100_000);
        let quota_str = if quota < 0 {
            "max".to_owned()
        } else {
            quota.to_string()
        };
        write_control(cgroup, "cpu.max", &format!("{quota_str} {period}"))?;
    }
    if let Some(shares) = r.cpu_shares {
        write_control(cgroup, "cpu.weight", &shares_to_weight(shares).to_string())?;
    }
    if let Some(burst) = r.cpu_burst {
        write_control(cgroup, "cpu.max.burst", &burst.to_string())?;
    }
    if let Some(idle) = r.cpu_idle {
        write_control(cgroup, "cpu.idle", &idle.to_string())?;
    }
    if let Some(limit) = r.pids_limit {
        let value = if limit < 0 {
            "max".to_owned()
        } else {
            limit.to_string()
        };
        write_control(cgroup, "pids.max", &value)?;
    }
    if let Some(cpus) = &r.cpuset_cpus {
        write_control(cgroup, "cpuset.cpus", cpus)?;
    }
    if let Some(mems) = &r.cpuset_mems {
        write_control(cgroup, "cpuset.mems", mems)?;
    }

    // `unified` overrides, written last (`cgroup-resources.md` §7.2).
    for (file, value) in &r.unified {
        write_control(cgroup, file, value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_to_weight_mapping() {
        assert_eq!(shares_to_weight(0), 1);
        assert_eq!(shares_to_weight(2), 1);
        assert_eq!(shares_to_weight(1024), 1 + (1022 * 9999) / 262142);
        assert_eq!(shares_to_weight(262144), 10000);
        assert_eq!(shares_to_weight(1_000_000), 10000);
    }

    #[test]
    fn memory_value_formatting() {
        assert_eq!(memory_value(-1), "max");
        assert_eq!(memory_value(0), "0");
        assert_eq!(memory_value(1 << 30), "1073741824");
    }

    #[test]
    fn too_low_memory_is_rejected() {
        let r = Resources {
            memory_limit: Some(4096),
            ..Resources::default()
        };
        let err = apply(Path::new("/nonexistent"), &r).unwrap_err();
        assert!(err.to_string().contains("too low"), "{err}");
    }

    #[test]
    fn invalid_unified_file_is_rejected() {
        let r = Resources {
            unified: vec![("../escape".to_owned(), "1".to_owned())],
            ..Resources::default()
        };
        let err = apply(Path::new("/nonexistent"), &r).unwrap_err();
        assert!(err.to_string().contains("invalid cgroup file"), "{err}");
    }
}

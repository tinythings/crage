//! Container liveness probing and state-string resolution.
//!
//! Spec: `../spec/STATE_MACHINE.md` §1, `../spec/subsystems/state-persistence.md`
//! §7.4. State is derived from kernel/filesystem facts (pid + start-time,
//! `exec.fifo` presence, cgroup freezer), never from a stored counter.
//!
//! Cgroup-freezer pause detection is T014; until then a live container without
//! the fifo is reported `running` (never `paused`) and that gap is recorded.

use crate::error::{CrageError, Result};
use crate::status::{self, Status};
use crate::sys;
use std::path::Path;

/// `/proc/<pid>/stat` fields used for identity and state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidStat {
    /// Process state character (field 3); `'\0'` if the process is gone.
    pub state: char,
    /// Start time (field 22); `0` if the process is gone.
    pub start_time: u64,
}

/// Read `/proc/<pid>/stat` field 3 (state) and field 22 (start time).
///
/// Mirrors `read_pid_stat` (`status.c:166`): a missing process yields the zeroed
/// stat, an unreadable process yields state `'X'`, and a malformed stat is an
/// error.
pub fn read_pid_stat(pid: i32) -> Result<PidStat> {
    let path = format!("/proc/{pid}/stat");
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PidStat {
                state: '\0',
                start_time: 0,
            })
        }
        Err(_) => {
            return Ok(PidStat {
                state: 'X',
                start_time: 0,
            })
        }
    };

    // The comm field (field 2) may contain spaces and parentheses; the fields
    // after it begin at the last ')'.
    let after = raw
        .rfind(')')
        .map(|i| &raw[i + 1..])
        .ok_or_else(|| CrageError::new(0, "could not read process state"))?;
    let mut fields = after.split_whitespace();
    let state = fields
        .next()
        .and_then(|s| s.chars().next())
        .ok_or_else(|| CrageError::new(0, "could not read process state"))?;

    // fields[0] = state, fields[1] = ppid, ... fields[19] = starttime.
    let start_time = fields
        .nth(18)
        .ok_or_else(|| CrageError::new(0, "could not read process start time"))?
        .parse::<u64>()
        .map_err(|_| CrageError::new(0, "parse process start time"))?;

    Ok(PidStat { state, start_time })
}

/// `libcrun_check_pid_valid` (`status.c:702`): with a zero start time the pid is
/// trusted without a `/proc` check (legacy); otherwise the start time must match
/// and the process must not be a zombie/dead (`Z`/`X`).
pub fn check_pid_valid(pid: i32, process_start_time: u64) -> Result<bool> {
    if process_start_time == 0 {
        return Ok(true);
    }
    let st = read_pid_stat(pid)?;
    Ok(process_start_time == st.start_time && st.state != 'Z' && st.state != 'X')
}

/// `libcrun_is_container_running` (`status.c:722`): `kill(pid, 0)` first; any
/// error other than `ESRCH` fails the query rather than reporting stopped.
pub fn is_container_running(pid: i32, process_start_time: u64) -> Result<bool> {
    // SAFETY: `kill` with signal 0 only performs the existence/permission check.
    let ret = unsafe { sys::kill(pid, 0) };
    if ret < 0 {
        let errno = sys::errno();
        if errno != sys::ESRCH {
            return Err(CrageError::new(errno, "kill"));
        }
        return Ok(false);
    }
    check_pid_valid(pid, process_start_time)
}

/// Resolved container state and whether the init process is live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateInfo {
    /// OCI state string: `creating|created|running|paused|stopped`.
    pub state: &'static str,
    /// Whether the init process is alive.
    pub running: bool,
}

/// Resolve the state string (`libcrun_get_container_state_string`,
/// `container.c:3535`).
///
/// Precedence: stopped < created (fifo present) < paused < running. Pause is
/// probed via the cgroup freezer (T014); a live container whose cgroup is gone
/// is reported `stopped` (`STATE_MACHINE.md` §1).
pub fn state_string(run_dir: &Path, id: &str, status: &Status) -> Result<StateInfo> {
    let running = is_container_running(status.pid, status.process_start_time)?;
    let has_fifo = if running {
        status::has_exec_fifo(run_dir, id)?
    } else {
        false
    };

    if !running {
        return Ok(StateInfo {
            state: "stopped",
            running: false,
        });
    }
    if has_fifo {
        return Ok(StateInfo {
            state: "created",
            running: true,
        });
    }

    // No fifo: probe the cgroup freezer for `paused`.
    if !status.cgroup_path.is_empty() {
        let cgroup = crate::cgroups::Cgroup {
            path: std::path::PathBuf::from(&status.cgroup_path),
        };
        match cgroup.is_frozen() {
            Ok(true) => {
                return Ok(StateInfo {
                    state: "paused",
                    running: true,
                })
            }
            Ok(false) => {}
            Err(e) => {
                // cgroup gone => stopped even though the process is alive.
                if e.errno == crate::sys::ENOENT || e.errno == crate::sys::ENODEV {
                    return Ok(StateInfo {
                        state: "stopped",
                        running: true,
                    });
                }
            }
        }
    }

    Ok(StateInfo {
        state: "running",
        running: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut path = std::env::temp_dir();
            path.push(format!("crage-liveness-test-{}-{}", std::process::id(), n));
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn status_for(pid: i32, start_time: u64) -> Status {
        Status {
            pid,
            process_start_time: start_time,
            rootfs: "/r".to_owned(),
            bundle: "/b".to_owned(),
            created: "t".to_owned(),
            ..Status::default()
        }
    }

    fn a_dead_pid() -> i32 {
        let pid_max = std::fs::read_to_string("/proc/sys/kernel/pid_max")
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(4_194_304);
        pid_max
    }

    #[test]
    fn current_process_is_running_with_real_start_time() {
        let pid = std::process::id() as i32;
        let st = read_pid_stat(pid).unwrap();
        assert_ne!(st.start_time, 0);
        assert!(is_container_running(pid, st.start_time).unwrap());
    }

    #[test]
    fn legacy_zero_start_time_is_running() {
        let pid = std::process::id() as i32;
        assert!(is_container_running(pid, 0).unwrap());
    }

    #[test]
    fn reused_pid_start_time_mismatch_is_stopped() {
        let pid = std::process::id() as i32;
        let st = read_pid_stat(pid).unwrap();
        assert!(!is_container_running(pid, st.start_time + 1).unwrap());
    }

    #[test]
    fn dead_pid_is_stopped() {
        assert!(!is_container_running(a_dead_pid(), 12345).unwrap());
    }

    #[test]
    fn zombie_is_stopped() {
        // Spawn a process that exits immediately but is not reaped, so it stays
        // a zombie while the test runs.
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;

        let mut start_time = 0;
        for _ in 0..500 {
            let st = read_pid_stat(pid).unwrap();
            if st.state == 'Z' && st.start_time != 0 {
                start_time = st.start_time;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_ne!(start_time, 0, "child never became a zombie");

        // kill(pid,0) on a zombie succeeds; the Z state makes it stopped.
        assert!(!is_container_running(pid, start_time).unwrap());

        let _ = child.wait();
    }

    #[test]
    fn missing_exec_fifo_is_running() {
        let tmp = TempDir::new();
        std::fs::create_dir(status::container_dir(tmp.path(), "demo")).unwrap();
        let pid = std::process::id() as i32;
        let info = state_string(tmp.path(), "demo", &status_for(pid, 0)).unwrap();
        assert_eq!(info.state, "running");
        assert!(info.running);
    }

    #[test]
    fn exec_fifo_present_is_created() {
        let tmp = TempDir::new();
        std::fs::create_dir(status::container_dir(tmp.path(), "demo")).unwrap();
        let fd = status::create_exec_fifo(tmp.path(), "demo").unwrap();
        let pid = std::process::id() as i32;
        let info = state_string(tmp.path(), "demo", &status_for(pid, 0)).unwrap();
        assert_eq!(info.state, "created");
        drop(fd);
    }

    #[test]
    fn dead_pid_state_is_stopped() {
        let tmp = TempDir::new();
        std::fs::create_dir(status::container_dir(tmp.path(), "demo")).unwrap();
        let info = state_string(tmp.path(), "demo", &status_for(a_dead_pid(), 999)).unwrap();
        assert_eq!(info.state, "stopped");
        assert!(!info.running);
    }
}

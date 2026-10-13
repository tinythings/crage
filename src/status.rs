//! On-disk container state: run directory, id validation, `status` JSON,
//! `exec.fifo`, and pid files.
//!
//! Spec: `../spec/subsystems/state-persistence.md`,
//! `../spec/CONTRACTS.md` C3/C4/C5. Liveness/state-string logic is T004 and
//! deliberately absent here.

#![allow(dead_code)]

use crate::error::{CrageError, Result};
use crate::json::{self, JsonValue};
use crate::sys;
use std::ffi::{CString, OsStr};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Persisted status file name.
pub const STATUS_FILE: &str = "status";
/// Transient status publish target (renamed onto `status`).
pub const STATUS_TMP_FILE: &str = "status.tmp";
/// Copied config file name inside the state dir.
pub const CONFIG_FILE: &str = "config.json";
/// Create/start barrier fifo name.
pub const EXEC_FIFO: &str = "exec.fifo";

/// The `status` JSON schema (`../spec/subsystems/state-persistence.md` §3.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub pid: i32,
    /// `/proc/<pid>/stat` field 22; `0` = legacy (`../spec/CONTRACTS.md` C3).
    pub process_start_time: u64,
    pub cgroup_path: String,
    pub scope: String,
    pub rootfs: String,
    pub systemd_cgroup: bool,
    pub bundle: String,
    pub created: String,
    pub owner: Option<String>,
    pub detached: bool,
    pub external_descriptors: Option<String>,
}

impl Status {
    /// Serialize to the pretty-printed status JSON.
    pub fn to_json(&self) -> String {
        let mut fields: Vec<String> = Vec::with_capacity(11);
        fields.push(format!("\"pid\": {}", self.pid));
        fields.push(format!(
            "\"process-start-time\": {}",
            self.process_start_time
        ));
        fields.push(format!(
            "\"cgroup-path\": {}",
            json::quote(&self.cgroup_path)
        ));
        fields.push(format!("\"scope\": {}", json::quote(&self.scope)));
        fields.push(format!("\"rootfs\": {}", json::quote(&self.rootfs)));
        fields.push(format!("\"systemd-cgroup\": {}", self.systemd_cgroup));
        fields.push(format!("\"bundle\": {}", json::quote(&self.bundle)));
        fields.push(format!("\"created\": {}", json::quote(&self.created)));
        if let Some(owner) = &self.owner {
            fields.push(format!("\"owner\": {}", json::quote(owner)));
        }
        fields.push(format!("\"detached\": {}", self.detached));
        if let Some(ext) = &self.external_descriptors {
            fields.push(format!("\"external_descriptors\": {}", json::quote(ext)));
        }
        let body = fields
            .iter()
            .map(|field| format!("  {field}"))
            .collect::<Vec<_>>()
            .join(",\n");
        format!("{{\n{body}\n}}")
    }

    /// Parse a status JSON document. `source` names the file for error text.
    ///
    /// Required keys: `pid`, `cgroup-path`, `rootfs`, `bundle`, `created`.
    /// Optional keys default: `process-start-time`=0, `scope`="",
    /// `systemd-cgroup`=false, `detached`=false, `owner`/`external_descriptors`=None.
    pub fn from_json(input: &str, source: &str) -> Result<Status> {
        let value = json::parse(input)
            .map_err(|e| CrageError::new(0, format!("parse error in `{source}`: {e}")))?;
        if !matches!(value, JsonValue::Object(_)) {
            return Err(CrageError::new(
                0,
                format!("parse error in `{source}`: expected JSON object"),
            ));
        }

        let pid = required_int(&value, "pid", source)? as i32;
        let process_start_time = match value.get("process-start-time") {
            None => 0,
            Some(v) => v.as_i64().ok_or_else(|| {
                CrageError::new(
                    0,
                    format!("`process-start-time` is not a numeric value in `{source}`"),
                )
            })? as u64,
        };

        Ok(Status {
            pid,
            process_start_time,
            cgroup_path: required_str(&value, "cgroup-path", source)?,
            scope: optional_str(&value, "scope").unwrap_or_default(),
            rootfs: required_str(&value, "rootfs", source)?,
            systemd_cgroup: value
                .get("systemd-cgroup")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            bundle: required_str(&value, "bundle", source)?,
            created: required_str(&value, "created", source)?,
            owner: optional_str(&value, "owner"),
            detached: value
                .get("detached")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            external_descriptors: optional_str(&value, "external_descriptors"),
        })
    }
}

fn required_int(value: &JsonValue, key: &str, source: &str) -> Result<i64> {
    match value.get(key) {
        None => Err(CrageError::new(0, format!("`{key}` missing in `{source}`"))),
        Some(v) => v.as_i64().ok_or_else(|| {
            CrageError::new(0, format!("`{key}` is not a numeric value in `{source}`"))
        }),
    }
}

fn required_str(value: &JsonValue, key: &str, source: &str) -> Result<String> {
    match value.get(key) {
        None => Err(CrageError::new(0, format!("`{key}` missing in `{source}`"))),
        Some(v) => v
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| CrageError::new(0, format!("`{key}` is not a string in `{source}`"))),
    }
}

fn optional_str(value: &JsonValue, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
}

/// Select the run directory: `--root`, else `$XDG_RUNTIME_DIR/crage`, else
/// `/run/crage` (`../spec/subsystems/state-persistence.md` §7.1). The `crage`
/// name (vs crun's `crun`) is the T003 product decision recorded for B000.
pub fn run_dir(root: Option<&OsStr>, xdg_runtime_dir: Option<&OsStr>) -> PathBuf {
    if let Some(root) = root {
        return PathBuf::from(root);
    }
    if let Some(xdg) = xdg_runtime_dir {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("crage");
        }
    }
    PathBuf::from("/run/crage")
}

/// Resolve the run directory from the environment.
pub fn resolve_run_dir(root: Option<&OsStr>) -> PathBuf {
    run_dir(root, std::env::var_os("XDG_RUNTIME_DIR").as_deref())
}

/// Create `path` (mode 0700), tolerating an already-existing directory.
pub fn ensure_run_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot create state directory `{}`", path.display()),
        )),
    }
}

/// Validate a container id (`validate_id`, `../spec/CONTRACTS.md` C4).
pub fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() {
        return Err(CrageError::new(0, "empty container ID"));
    }
    if id.starts_with('.') {
        return Err(CrageError::new(0, format!("invalid container ID `{id}`")));
    }
    for c in id.chars() {
        if !(c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '.' | '-')) {
            return Err(CrageError::new(
                0,
                format!("invalid character `{c}` in the container ID `{id}`"),
            ));
        }
    }
    Ok(())
}

/// `<run>/<id>`.
pub fn container_dir(run_dir: &Path, id: &str) -> PathBuf {
    run_dir.join(id)
}

/// `<run>/<id>/status`.
pub fn status_path(run_dir: &Path, id: &str) -> PathBuf {
    container_dir(run_dir, id).join(STATUS_FILE)
}

/// `<run>/<id>/exec.fifo`.
pub fn exec_fifo_path(run_dir: &Path, id: &str) -> PathBuf {
    container_dir(run_dir, id).join(EXEC_FIFO)
}

/// Atomically publish `status`: write `status.tmp` (0700, truncated) then
/// `rename` onto `status` (`../spec/subsystems/state-persistence.md` §7.2).
pub fn write_status(run_dir: &Path, id: &str, status: &Status) -> Result<()> {
    validate_id(id)?;
    let dir = container_dir(run_dir, id);
    let tmp = dir.join(STATUS_TMP_FILE);
    let final_path = dir.join(STATUS_FILE);
    let data = status.to_json();

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .open(&tmp)
        .map_err(|e| CrageError::new(e.raw_os_error().unwrap_or(0), "cannot open status file"))?;
    file.write_all(data.as_bytes())
        .map_err(|e| CrageError::new(e.raw_os_error().unwrap_or(0), "cannot write status file"))?;
    drop(file);

    std::fs::rename(&tmp, &final_path)
        .map_err(|e| CrageError::new(e.raw_os_error().unwrap_or(0), "cannot rename status file"))
}

/// Read `<run>/<id>/status`. A missing status with a missing state directory is
/// "container does not exist" (`../spec/subsystems/state-persistence.md` §7.3).
pub fn read_status(run_dir: &Path, id: &str) -> Result<Status> {
    validate_id(id)?;
    let dir = container_dir(run_dir, id);
    let path = dir.join(STATUS_FILE);
    match std::fs::read_to_string(&path) {
        Ok(data) => Status::from_json(&data, &path.display().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !dir.exists() {
                Err(CrageError::new(
                    sys::ENOENT,
                    format!("container `{id}` does not exist"),
                ))
            } else {
                Err(CrageError::new(
                    e.raw_os_error().unwrap_or(0),
                    format!("cannot read status file `{}`", path.display()),
                ))
            }
        }
        Err(e) => Err(CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot read status file `{}`", path.display()),
        )),
    }
}

/// Create `<run>/<id>/exec.fifo` (0600) and open an `O_NONBLOCK` read end
/// (`libcrun_status_create_exec_fifo`).
pub fn create_exec_fifo(run_dir: &Path, id: &str) -> Result<OwnedFd> {
    validate_id(id)?;
    let path = exec_fifo_path(run_dir, id);
    let cpath = to_cstring(&path)?;

    // SAFETY: `cpath` is a valid NUL-terminated path.
    if unsafe { sys::mkfifo(cpath.as_ptr(), 0o600) } < 0 {
        return Err(CrageError::new(sys::errno(), "mkfifo"));
    }

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_NONBLOCK)
        .open(&path)
        .map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("cannot open pipe `{}`", path.display()),
            )
        })?;
    Ok(file.into())
}

/// Open `<run>/<id>/exec.fifo` for writing, unlink it, and write one byte
/// (`libcrun_status_write_exec_fifo`).
pub fn write_exec_fifo(run_dir: &Path, id: &str) -> Result<()> {
    validate_id(id)?;
    let path = exec_fifo_path(run_dir, id);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("cannot open `{}`", path.display()),
            )
        })?;
    std::fs::remove_file(&path).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("unlink `{}`", path.display()),
        )
    })?;
    file.write_all(&[0])
        .map_err(|e| CrageError::new(e.raw_os_error().unwrap_or(0), "write to exec.fifo"))
}

/// Whether `<run>/<id>/exec.fifo` exists (`libcrun_status_has_read_exec_fifo`).
pub fn has_exec_fifo(run_dir: &Path, id: &str) -> Result<bool> {
    validate_id(id)?;
    Ok(exec_fifo_path(run_dir, id).exists())
}

/// Write `pid` (no trailing newline, mode 0700) to `path`.
pub fn write_pid_file(path: &Path, pid: i32) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .open(path)
        .map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("cannot open pid file `{}`", path.display()),
            )
        })?;
    write!(file, "{pid}").map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot write pid file `{}`", path.display()),
        )
    })
}

/// Write `pid` atomically (temporary file + `rename`, mode 0700).
///
/// `exec --pid-file` is read by containerd-shim-runc-v2, which must never
/// observe an empty or partial pid file: the target is published only by the
/// final `rename`, and the temporary file is removed on any failure.
pub fn write_pid_file_atomic(path: &Path, pid: i32) -> Result<()> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let Some(name) = path.file_name() else {
        return Err(CrageError::new(
            0,
            format!("invalid pid file path `{}`", path.display()),
        ));
    };
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    let tmp = parent.join(tmp_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&tmp)
        .map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("cannot open pid file `{}`", tmp.display()),
            )
        })?;
    let result = file
        .write_all(pid.to_string().as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot write pid file `{}`", tmp.display()),
        ));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot publish pid file `{}`", path.display()),
        ));
    }
    Ok(())
}

fn to_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| CrageError::new(0, format!("path contains NUL: `{}`", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut path = std::env::temp_dir();
            path.push(format!("crage-status-test-{}-{}", std::process::id(), n));
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample_status() -> Status {
        Status {
            pid: 4242,
            process_start_time: 987654321,
            cgroup_path: "/sys/fs/cgroup/crage/demo".to_owned(),
            scope: "crage-demo.scope".to_owned(),
            rootfs: "/var/lib/crage/demo/rootfs".to_owned(),
            systemd_cgroup: true,
            bundle: "/var/lib/crage/demo".to_owned(),
            created: "2026-10-09T00:00:00Z".to_owned(),
            owner: Some("1000".to_owned()),
            detached: true,
            external_descriptors: Some("fd:3".to_owned()),
        }
    }

    #[test]
    fn status_round_trips() {
        let tmp = TempDir::new();
        let run = tmp.path();
        std::fs::create_dir(container_dir(run, "demo")).unwrap();

        let status = sample_status();
        write_status(run, "demo", &status).unwrap();
        assert!(!container_dir(run, "demo").join(STATUS_TMP_FILE).exists());

        let read = read_status(run, "demo").unwrap();
        assert_eq!(read, status);
    }

    #[test]
    fn status_optional_fields_default() {
        let json = r#"{
            "pid": 1,
            "cgroup-path": "",
            "rootfs": "/r",
            "bundle": "/b",
            "created": "t"
        }"#;
        let status = Status::from_json(json, "status").unwrap();
        assert_eq!(status.pid, 1);
        assert_eq!(status.process_start_time, 0);
        assert_eq!(status.scope, "");
        assert!(!status.systemd_cgroup);
        assert!(!status.detached);
        assert_eq!(status.owner, None);
        assert_eq!(status.external_descriptors, None);
    }

    #[test]
    fn missing_required_key_errors_with_name() {
        let json = r#"{"pid": 1, "cgroup-path": "", "bundle": "/b", "created": "t"}"#;
        let err = Status::from_json(json, "status").unwrap_err();
        assert!(
            err.to_string().contains("`rootfs` missing in `status`"),
            "{err}"
        );
    }

    #[test]
    fn wrong_type_required_key_errors() {
        let json =
            r#"{"pid": "x", "cgroup-path": "", "rootfs": "/r", "bundle": "/b", "created": "t"}"#;
        let err = Status::from_json(json, "status").unwrap_err();
        assert!(
            err.to_string().contains("`pid` is not a numeric value"),
            "{err}"
        );
    }

    #[test]
    fn malformed_json_names_the_source() {
        let err = Status::from_json("{ nope", "status").unwrap_err();
        assert!(err.to_string().contains("parse error in `status`"), "{err}");
    }

    #[test]
    fn status_tmp_is_truncated_on_rewrite() {
        let tmp = TempDir::new();
        let run = tmp.path();
        std::fs::create_dir(container_dir(run, "demo")).unwrap();

        let mut big = sample_status();
        big.owner = Some("x".repeat(4096));
        big.rootfs = "R".repeat(4096);
        write_status(run, "demo", &big).unwrap();

        let small = Status {
            pid: 1,
            rootfs: "/r".to_owned(),
            ..Status::default()
        };
        write_status(run, "demo", &small).unwrap();

        let raw = std::fs::read_to_string(status_path(run, "demo")).unwrap();
        assert!(!raw.contains('R'), "leftover bytes from previous write");
        assert!(!raw.contains("4096"));
        assert_eq!(read_status(run, "demo").unwrap(), small);
    }

    #[test]
    fn invalid_ids_are_rejected() {
        for id in ["", "..", ".", ".hidden", "a/b", "a\0b"] {
            assert!(validate_id(id).is_err(), "expected `{id}` to be rejected");
        }
        for id in ["a", "A1", "a_b+c.d-e", "0"] {
            assert!(validate_id(id).is_ok(), "expected `{id}` to be accepted");
        }
    }

    #[test]
    fn run_dir_selection() {
        assert_eq!(
            run_dir(Some(OsStr::new("/custom")), Some(OsStr::new("/xdg"))),
            PathBuf::from("/custom")
        );
        assert_eq!(
            run_dir(None, Some(OsStr::new("/xdg"))),
            PathBuf::from("/xdg/crage")
        );
        assert_eq!(
            run_dir(None, Some(OsStr::new(""))),
            PathBuf::from("/run/crage")
        );
        assert_eq!(run_dir(None, None), PathBuf::from("/run/crage"));
    }

    #[test]
    fn ensure_run_dir_creates_and_tolerates_existing() {
        let tmp = TempDir::new();
        let run = tmp.path().join("nested/run");
        ensure_run_dir(&run).unwrap();
        assert!(run.is_dir());
        ensure_run_dir(&run).unwrap();
    }

    #[test]
    fn write_exec_fifo_unblocks_reader() {
        let tmp = TempDir::new();
        let run = tmp.path();
        std::fs::create_dir(container_dir(run, "demo")).unwrap();

        // Create and immediately release the O_NONBLOCK read end so the writer
        // and the blocking reader rendezvous.
        let fd = create_exec_fifo(run, "demo").unwrap();
        assert!(has_exec_fifo(run, "demo").unwrap());
        drop(fd);

        let path = exec_fifo_path(run, "demo");
        let reader = std::thread::spawn(move || {
            let mut file = std::fs::File::open(&path).unwrap();
            let mut byte = [0u8; 1];
            use std::io::Read;
            file.read_exact(&mut byte).unwrap();
            byte[0]
        });

        write_exec_fifo(run, "demo").unwrap();
        assert_eq!(reader.join().unwrap(), 0);
        assert!(!has_exec_fifo(run, "demo").unwrap());
    }

    #[test]
    fn write_pid_file_writes_pid() {
        let tmp = TempDir::new();
        let path = tmp.path().join("demo.pid");
        write_pid_file(&path, 31337).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "31337");
    }

    #[test]
    fn write_pid_file_atomic_publishes_complete_file() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new();
        let path = tmp.path().join("exec.pid");
        write_pid_file_atomic(&path, 4242).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "4242");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "pid file mode");
        assert!(
            !tmp.path().join(".exec.pid").exists(),
            "temporary pid file left behind"
        );

        // A later exec must atomically replace the previous pid.
        write_pid_file_atomic(&path, 7).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "7");

        // Failure before publication must create neither the target nor a
        // temporary file.
        let missing = tmp.path().join("missing/exec.pid");
        let err = write_pid_file_atomic(&missing, 1).unwrap_err();
        assert!(err.to_string().contains("pid file"), "{err}");
        assert!(!missing.exists());
    }

    #[test]
    fn read_status_missing_container_reports_not_exist() {
        let tmp = TempDir::new();
        let err = read_status(tmp.path(), "absent").unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");
    }

    #[test]
    fn artifact_permissions_match_contract() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new();
        let run = tmp.path().join("run");
        ensure_run_dir(&run).unwrap();
        let dir_mode = std::fs::metadata(&run).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "run dir mode");

        let dir = container_dir(&run, "demo");
        std::fs::create_dir(&dir).unwrap();

        write_status(&run, "demo", &sample_status()).unwrap();
        let status_mode = std::fs::metadata(status_path(&run, "demo"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(status_mode, 0o700, "status mode");

        let fd = create_exec_fifo(&run, "demo").unwrap();
        let fifo_mode = std::fs::metadata(exec_fifo_path(&run, "demo"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(fifo_mode, 0o600, "fifo mode");
        drop(fd);

        let pid_path = run.join("demo.pid");
        write_pid_file(&pid_path, 7).unwrap();
        let pid_mode = std::fs::metadata(&pid_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(pid_mode, 0o700, "pid file mode");
    }
}

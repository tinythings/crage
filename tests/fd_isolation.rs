//! File-descriptor inheritance/cleanup regression tests (T027).
//!
//! These verify, against a real OCI container, that the container init and its
//! payload inherit exactly the intended descriptors — including descriptors
//! numbered above 1024 — and that no host descriptor leaks in.
//!
//! Bounded, disposable, and using `CARGO_TARGET_TMPDIR` (never `/tmp`).

use crage::sys;
use std::os::raw::c_char;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

const BIN: &str = env!("CARGO_BIN_EXE_crage");
const BUSYBOX: &str = "/bin/busybox";

/// Serialize the tests: they raise `RLIMIT_NOFILE` process-wide.
static SERIAL: Mutex<()> = Mutex::new(());

struct Workspace {
    dir: PathBuf,
}

impl Workspace {
    fn new(name: &str) -> Workspace {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Workspace { dir }
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn busybox_available() -> bool {
    Path::new(BUSYBOX).exists()
}

/// Write a minimal rootless bundle; returns (bundle_dir, run_dir).
///
/// `with_proc` adds a private PID namespace and a `/proc` mount (needed for a
/// payload to read `/proc/self/fd`); mounting `proc` without a new PID
/// namespace is `EPERM` in a rootless user namespace.
fn make_bundle(ws: &Workspace, name: &str, args_json: &str, with_proc: bool) -> (PathBuf, PathBuf) {
    let bundle = ws.dir.join(name);
    let rootfs = bundle.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::copy(BUSYBOX, rootfs.join("busybox")).unwrap();
    let (mounts, namespaces) = if with_proc {
        (
            r#"[{"destination":"/proc","type":"proc","source":"proc"}]"#,
            r#"[{"type":"user"},{"type":"mount"},{"type":"pid"}]"#,
        )
    } else {
        (r#"[]"#, r#"[{"type":"user"},{"type":"mount"}]"#)
    };
    let config = format!(
        r#"{{"ociVersion":"1.0.0","process":{{"terminal":false,"user":{{"uid":0,"gid":0}},"args":{args_json},"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}},"root":{{"path":"rootfs","readonly":false}},"mounts":{mounts},"linux":{{"namespaces":{namespaces}}}}}"#
    );
    std::fs::write(bundle.join("config.json"), config).unwrap();
    let run = ws.dir.join(format!("{name}-run"));
    (bundle, run)
}

fn raise_nofile() {
    // SAFETY: plain rlimit syscalls; raising the soft limit to the hard limit
    // for this process only (never system-wide).
    unsafe {
        let mut rl = sys::RLimit::default();
        if sys::getrlimit(sys::RLIMIT_NOFILE, &mut rl) == 0 {
            rl.rlim_cur = rl.rlim_max;
            let _ = sys::setrlimit(sys::RLIMIT_NOFILE, &rl);
        }
    }
}

/// Create non-CLOEXEC descriptors at exactly `targets` in the forked child,
/// before it execs `crage`.
unsafe fn inject_fds(targets: &[i32]) {
    let src = sys::open(b"/dev/null\0".as_ptr() as *const c_char, sys::O_RDONLY, 0);
    if src < 0 {
        return;
    }
    for &t in targets {
        sys::dup2(src, t);
    }
    if !targets.contains(&src) {
        sys::close(src);
    }
}

fn parse_pid(stdout: &[u8]) -> i32 {
    let s = String::from_utf8_lossy(stdout);
    s.split("\"pid\"")
        .nth(1)
        .and_then(|r| r.split(':').nth(1))
        .and_then(|r| {
            r.trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

fn list_fds(pid: i32) -> Vec<i32> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for e in rd.flatten() {
            if let Ok(n) = e.file_name().to_string_lossy().parse::<i32>() {
                v.push(n);
            }
        }
    }
    v.sort_unstable();
    v
}

fn state_pid(run: &Path, id: &str) -> i32 {
    let out = Command::new(BIN)
        .arg("--root")
        .arg(run)
        .arg("state")
        .arg(id)
        .output()
        .expect("state");
    parse_pid(&out.stdout)
}

/// The `created` init must not inherit injected fds at 3 / 1024 / 1025 / 4096 /
/// 65536, while keeping 0/1/2 and its synchronization descriptors (proven by a
/// successful `start`+`delete`).
#[test]
fn created_init_drops_injected_descriptors() {
    if !busybox_available() {
        eprintln!("skipping: {BUSYBOX} not available");
        return;
    }
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    raise_nofile();

    let ws = Workspace::new("fd-init");
    let (bundle, run) = make_bundle(&ws, "b", r#"["/busybox","sleep","30"]"#, false);
    let injected: [i32; 5] = [3, 1024, 1025, 4096, 65536];

    let mut cmd = Command::new(BIN);
    cmd.arg("--root")
        .arg(&run)
        .arg("create")
        .arg("-b")
        .arg(&bundle)
        .arg("fd1");
    // SAFETY: `inject_fds` only calls async-signal-safe raw syscalls.
    unsafe {
        cmd.pre_exec(move || {
            inject_fds(&injected);
            Ok(())
        });
    }
    let out = cmd.output().expect("spawn crage create");
    assert!(out.status.success(), "create failed: {out:?}");

    let pid = state_pid(&run, "fd1");
    assert!(pid > 0, "no init pid");
    let fds = list_fds(pid);
    for t in injected {
        assert!(!fds.contains(&t), "fd {t} leaked into init: {fds:?}");
    }
    for f in [0, 1, 2] {
        assert!(fds.contains(&f), "stdio fd {f} missing: {fds:?}");
    }

    // Synchronization descriptors survived: the lifecycle still completes.
    assert!(Command::new(BIN)
        .arg("--root")
        .arg(&run)
        .arg("start")
        .arg("fd1")
        .status()
        .unwrap()
        .success());
    assert!(Command::new(BIN)
        .arg("--root")
        .arg(&run)
        .arg("delete")
        .arg("-f")
        .arg("fd1")
        .status()
        .unwrap()
        .success());
}

/// Descriptor visibility inside a real container payload: the payload lists its
/// own `/proc/self/fd` into the (host-visible, writable) rootfs.
#[test]
fn payload_does_not_see_injected_descriptors() {
    if !busybox_available() {
        eprintln!("skipping: {BUSYBOX} not available");
        return;
    }
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    raise_nofile();

    let ws = Workspace::new("fd-payload");
    let (bundle, run) = make_bundle(
        &ws,
        "p",
        r#"["/busybox","sh","-c","/busybox ls /proc/self/fd > /fdlist.txt 2>&1"]"#,
        true,
    );
    let injected: [i32; 4] = [1024, 1025, 4096, 65536];

    let mut cmd = Command::new(BIN);
    cmd.arg("--root")
        .arg(&run)
        .arg("run")
        .arg("-b")
        .arg(&bundle)
        .arg("fd2");
    // SAFETY: see above.
    unsafe {
        cmd.pre_exec(move || {
            inject_fds(&injected);
            Ok(())
        });
    }
    let out = cmd.output().expect("spawn crage run");
    assert!(out.status.success(), "run failed: {out:?}");

    let listing = std::fs::read_to_string(bundle.join("rootfs").join("fdlist.txt"))
        .expect("payload did not write /fdlist.txt");
    let fds: Vec<i32> = listing
        .split_whitespace()
        .filter_map(|s| s.parse::<i32>().ok())
        .collect();
    for t in injected {
        assert!(!fds.contains(&t), "fd {t} visible in payload: {listing:?}");
    }
    assert!(
        fds.contains(&0) && fds.contains(&1) && fds.contains(&2),
        "stdio missing: {listing:?}"
    );
    // Only stdio plus the transient directory fd of `ls` may be present.
    assert!(
        fds.iter().all(|f| *f <= 3),
        "unexpected payload descriptors: {listing:?}"
    );
}

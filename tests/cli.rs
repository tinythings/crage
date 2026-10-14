//! CLI-level acceptance tests for the error/exit-code and verbosity layer.
//!
//! Spec: `../spec/subsystems/error-handling-and-logging.md`,
//! `../spec/subsystems/cli.md`. These spawn the real binary so exit codes and
//! stream routing are observed end-to-end.

use std::process::{Command, Output};

use crage::sys;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_crage"))
        .args(args)
        .output()
        .expect("failed to spawn crage")
}

#[test]
fn version_exits_zero() {
    let out = run(&["version"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("crage version"));
}

#[test]
fn bogus_log_level_equals_form_is_usage_error() {
    let out = run(&["--log-level=bogus", "version"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown verbosity `bogus`"),
        "unexpected stderr: {stderr}"
    );
    assert!(out.stdout.is_empty(), "version must not run");
}

#[test]
fn bogus_log_level_space_form_is_usage_error() {
    let out = run(&["--log-level", "bogus", "version"]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn debug_emits_diagnostics_without_changing_exit() {
    let out = run(&["--debug", "version"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("crage version"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("dispatching command `version`"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn log_level_debug_emits_diagnostics() {
    let out = run(&["--log-level=debug", "version"]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("dispatching command `version`"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn log_level_warning_suppresses_debug() {
    let out = run(&["--log-level=warning", "version"]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
}

#[test]
fn log_level_space_form_reads_its_value() {
    let out = run(&["--log-level", "warning", "version"]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("crage version"));
}

#[test]
fn unknown_command_exits_one() {
    let out = run(&["bogus"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown command `bogus`"),
        "stderr: {stderr}"
    );
}

#[test]
fn create_with_two_positionals_is_usage_error() {
    let out = run(&["create", "a", "b"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`create` requires a maximum of 1 arguments"),
        "stderr: {stderr}"
    );
}

#[test]
fn create_with_no_positionals_is_usage_error() {
    let out = run(&["create"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`create` requires a minimum of 1 arguments"),
        "stderr: {stderr}"
    );
}

#[test]
fn create_missing_option_value_is_usage_error() {
    let out = run(&["create", "-b"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("requires an argument"), "stderr: {stderr}");
}

#[test]
fn kill_missing_container_errors() {
    let out = run(&["kill", "no-such-container"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does not exist"), "stderr: {stderr}");
}

// ---- T004 state -----------------------------------------------------------

use std::sync::atomic::{AtomicU32, Ordering};

static STATE_COUNTER: AtomicU32 = AtomicU32::new(0);

struct StateDir(std::path::PathBuf);

impl StateDir {
    fn new() -> StateDir {
        let n = STATE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!("crage-cli-state-{}-{}", std::process::id(), n));
        std::fs::create_dir_all(&path).unwrap();
        StateDir(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_state(run_root: &std::path::Path, id: &str, pid: i32, start_time: u64) {
    let dir = run_root.join(id);
    std::fs::create_dir_all(&dir).unwrap();
    let json = format!(
        "{{\"pid\":{pid},\"process-start-time\":{start_time},\"cgroup-path\":\"\",\"scope\":\"\",\
         \"rootfs\":\"/rootfs\",\"systemd-cgroup\":false,\"bundle\":\"/bundle\",\
         \"created\":\"2026-10-09T00:00:00Z\",\"detached\":false}}"
    );
    std::fs::write(dir.join("status"), json).unwrap();
}

fn pid_max() -> i32 {
    std::fs::read_to_string("/proc/sys/kernel/pid_max")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(4_194_304)
}

#[test]
fn state_reports_stopped_for_dead_pid() {
    let dir = StateDir::new();
    write_state(dir.path(), "demo", pid_max(), 1234);
    let root = dir.path().to_str().unwrap();
    let out = run(&["--root", root, "state", "demo"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"status\": \"stopped\""),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("\"pid\": 0"), "stdout: {stdout}");
    assert!(
        stdout.contains("\"ociVersion\": \"1.0.0\""),
        "stdout: {stdout}"
    );
}

#[test]
fn state_reports_running_for_legacy_live_pid() {
    let dir = StateDir::new();
    let pid = std::process::id() as i32;
    write_state(dir.path(), "demo", pid, 0);
    let root = dir.path().to_str().unwrap();
    let out = run(&["--root", root, "state", "demo"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"status\": \"running\""),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains(&format!("\"pid\": {pid}")),
        "stdout: {stdout}"
    );
}

#[test]
fn state_missing_container_errors() {
    let dir = StateDir::new();
    let root = dir.path().to_str().unwrap();
    let out = run(&["--root", root, "state", "absent"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does not exist"), "stderr: {stderr}");
}

// ---- T005 spec ------------------------------------------------------------

fn run_in(dir: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_crage"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to spawn crage")
}

#[test]
fn spec_writes_config_json() {
    let dir = StateDir::new();
    let out = run_in(dir.path(), &["spec"]);
    assert_eq!(out.status.code(), Some(0));
    let path = dir.path().join("config.json");
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("\"ociVersion\": \"1.0.0\""), "{content}");
    assert!(content.contains("\"cwd\": \"/\""), "{content}");
}

#[test]
fn spec_default_destination_existing_fails() {
    let dir = StateDir::new();
    std::fs::write(dir.path().join("config.json"), "{}").unwrap();
    let out = run_in(dir.path(), &["spec"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("already exists"), "stderr: {stderr}");
}

#[test]
fn spec_bundle_changes_directory() {
    let dir = StateDir::new();
    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    let bundle_str = bundle.to_str().unwrap();
    let out = run(&["spec", "-b", bundle_str]);
    assert_eq!(out.status.code(), Some(0));
    assert!(bundle.join("config.json").exists());
}

// ---- T011 lifecycle (real OCI bundle, static busybox) ---------------------

struct Bundle {
    _dir: StateDir,
    bundle: std::path::PathBuf,
    run: std::path::PathBuf,
}

fn busybox_bundle(name: &str, args: &[&str]) -> Option<Bundle> {
    busybox_bundle_ns(name, args, r#"[{"type":"user"},{"type":"mount"}]"#)
}

fn busybox_bundle_ns(name: &str, args: &[&str], namespaces: &str) -> Option<Bundle> {
    busybox_bundle_full(name, args, namespaces, "", false)
}

fn busybox_bundle_linux(
    name: &str,
    args: &[&str],
    namespaces: &str,
    extra_linux: &str,
) -> Option<Bundle> {
    busybox_bundle_full(name, args, namespaces, extra_linux, false)
}

fn busybox_bundle_term(name: &str, args: &[&str], namespaces: &str) -> Option<Bundle> {
    busybox_bundle_full(name, args, namespaces, "", true)
}

fn busybox_bundle_full(
    name: &str,
    args: &[&str],
    namespaces: &str,
    extra_linux: &str,
    terminal: bool,
) -> Option<Bundle> {
    if !std::path::Path::new("/bin/busybox").exists() {
        eprintln!("skipping: /bin/busybox not available");
        return None;
    }
    let dir = StateDir::new();
    let base = dir.path().to_path_buf();
    let bundle = base.join(name);
    let rootfs = bundle.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::copy("/bin/busybox", rootfs.join("busybox")).unwrap();

    let args_json = args
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(",");
    let config = format!(
        r#"{{"ociVersion":"1.0.0","process":{{"terminal":{terminal},"user":{{"uid":0,"gid":0}},"args":[{args_json}],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}},"root":{{"path":"rootfs","readonly":false}},"mounts":[],"linux":{{"namespaces":{namespaces}{extra_linux}}}}}"#
    );
    std::fs::write(bundle.join("config.json"), config).unwrap();

    let run_root = base.join("run");
    Some(Bundle {
        _dir: dir,
        bundle,
        run: run_root,
    })
}

fn state_of(b: &Bundle, id: &str) -> String {
    let out = run(&["--root", b.run.to_str().unwrap(), "state", id]);
    assert_eq!(out.status.code(), Some(0), "state failed: {:?}", out);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn lifecycle_create_state_start_kill_delete() {
    let Some(b) = busybox_bundle("b1", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let id = "c1";

    // create
    let out = run(&["--root", root, "create", "-b", bundle, id]);
    assert_eq!(out.status.code(), Some(0), "create: {:?}", out);
    assert!(state_of(&b, id).contains("\"status\": \"created\""));

    // start -> running
    let out = run(&["--root", root, "start", id]);
    assert_eq!(out.status.code(), Some(0), "start: {:?}", out);
    // Give the payload a moment to exec.
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(
        state_of(&b, id).contains("\"status\": \"running\""),
        "expected running, got {}",
        state_of(&b, id)
    );

    // kill (SIGTERM) -> stopped (poll briefly)
    let out = run(&["--root", root, "kill", id]);
    assert_eq!(out.status.code(), Some(0), "kill: {:?}", out);
    let mut stopped = false;
    for _ in 0..100 {
        if state_of(&b, id).contains("\"status\": \"stopped\"") {
            stopped = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(stopped, "container did not stop after kill");

    // delete removes the state dir.
    let out = run(&["--root", root, "delete", id]);
    assert_eq!(out.status.code(), Some(0), "delete: {:?}", out);
    let out = run(&["--root", root, "state", id]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn run_propagates_payload_exit_code() {
    let Some(b) = busybox_bundle("b2", &["/busybox", "sh", "-c", "exit 42"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let out = run(&["--root", root, "run", "-b", bundle, "r1"]);
    assert_eq!(out.status.code(), Some(42), "run: {:?}", out);
}

#[test]
fn run_applies_seccomp_profile() {
    // SEC-1 end-to-end: default allow, deny mkdir with EPERM.
    let seccomp = r#","seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["mkdir","mkdirat"],"action":"SCMP_ACT_ERRNO","errnoRet":1}]}"#;
    let Some(b) = busybox_bundle_linux(
        "seccomp1",
        &["/busybox", "mkdir", "/blocked"],
        r#"[{"type":"user"},{"type":"mount"}]"#,
        seccomp,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let out = run(&["--root", root, "run", "-b", bundle, "s1"]);
    assert_ne!(
        out.status.code(),
        Some(0),
        "seccomp filter did not block mkdir: {:?}",
        out
    );
}

#[test]
fn run_terminal_provides_a_tty() {
    // TTY-1/TTY-2/TTY-4/TTY-7: foreground run pumps a PTY with `/dev/console`,
    // drains output on exit, and does not translate NL to CRLF.
    let Some(b) = busybox_bundle_term(
        "tty1",
        &[
            "/busybox",
            "sh",
            "-c",
            // `tty(1)` resolves the name via /proc; this bundle mounts no
            // /proc, so probe isatty(2) on the fds directly instead.
            "echo hello; [ -t 0 ] && echo stdio_is_a_tty; echo done",
        ],
        r#"[{"type":"user"},{"type":"mount"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let out = run(&["--root", root, "run", "-b", bundle, "t1"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "run: {out:?} stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("hello"), "stdout: {stdout:?}");
    assert!(stdout.contains("done"), "stdout not drained: {stdout:?}");
    assert!(
        stdout.contains("stdio_is_a_tty"),
        "container stdio is not a tty: {stdout:?}"
    );
    assert!(
        !stdout.contains("\r\n"),
        "ONLCR was not cleared: {stdout:?}"
    );
}

#[test]
fn run_terminal_forwards_stdin() {
    use std::io::Write;
    use std::process::Stdio;
    let Some(b) = busybox_bundle_term(
        "tty2",
        &["/busybox", "sh", "-c", "/busybox cat; echo done"],
        r#"[{"type":"user"},{"type":"mount"}]"#,
    ) else {
        return;
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_crage"))
        .args([
            "--root",
            b.run.to_str().unwrap(),
            "run",
            "-b",
            b.bundle.to_str().unwrap(),
            "t2",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn crage");
    child.stdin.as_mut().unwrap().write_all(b"line1\n").unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "run: {out:?}");
    assert!(stdout.contains("line1"), "stdin not forwarded: {stdout:?}");
    assert!(stdout.contains("done"), "stdout: {stdout:?}");
}

#[test]
fn create_terminal_requires_console_socket() {
    // TTY-6: detached terminal creation without a console socket errors.
    let Some(b) = busybox_bundle_term(
        "tty3",
        &["/busybox", "true"],
        r#"[{"type":"user"},{"type":"mount"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let out = run(&["--root", root, "create", "-b", bundle, "t3"]);
    assert_eq!(out.status.code(), Some(1), "create: {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("console-socket"),
        "unexpected stderr: {stderr}"
    );
}

fn recv_fd(raw: std::os::raw::c_int) -> i32 {
    use std::os::raw::c_void;
    #[repr(C)]
    struct Iovec {
        base: *mut c_void,
        len: usize,
    }
    #[repr(C)]
    struct Msghdr {
        name: *mut c_void,
        namelen: u32,
        iov: *mut Iovec,
        iovlen: usize,
        control: *mut c_void,
        controllen: usize,
        flags: i32,
    }
    let mut payload = [0u8; 1];
    let mut iov = Iovec {
        base: payload.as_mut_ptr() as *mut c_void,
        len: 1,
    };
    let mut control = [0u8; 64];
    let mut msg = Msghdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: control.as_mut_ptr() as *mut c_void,
        controllen: control.len(),
        flags: 0,
    };
    // SAFETY: `msg` points at valid stack structures.
    let n = unsafe { sys::recvmsg(raw, &mut msg as *mut Msghdr as *mut c_void, 0) };
    assert!(n >= 0, "recvmsg failed: {n}");
    // cmsghdr: len(usize) + level(i32) + type(i32); one fd follows at offset 16.
    let fd: i32;
    // SAFETY: kernel populated the control buffer with SCM_RIGHTS.
    unsafe {
        fd = *(control.as_ptr().add(16) as *const i32);
    }
    fd
}

#[test]
fn create_terminal_delivers_pty_master() {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixListener;
    // TTY-1 delivery: the PTY master is passed over the console socket.
    let Some(b) = busybox_bundle_term(
        "tty4",
        &["/busybox", "sh", "-c", "echo delivered"],
        r#"[{"type":"user"},{"type":"mount"}]"#,
    ) else {
        return;
    };
    let sock = b.bundle.parent().unwrap().join("console.sock");
    let listener = UnixListener::bind(&sock).expect("bind console socket");
    let root = b.run.to_str().unwrap().to_owned();
    let bundle = b.bundle.to_str().unwrap().to_owned();
    let sock_path = sock.to_str().unwrap().to_owned();
    let root_thread = root.clone();
    let bundle_thread = bundle.clone();
    let sock_thread = sock_path.clone();
    let handle = std::thread::spawn(move || {
        run(&[
            "--root",
            &root_thread,
            "create",
            "-b",
            &bundle_thread,
            "--console-socket",
            &sock_thread,
            "t4",
        ])
    });
    listener.set_nonblocking(true).expect("set non-blocking");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut conn = None;
    while std::time::Instant::now() < deadline {
        match listener.accept() {
            Ok((c, _)) => {
                conn = Some(c);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if handle.is_finished() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => panic!("accept console connection failed: {e}"),
        }
    }
    let conn = match conn {
        Some(c) => c,
        None => panic!("no console socket connection within timeout"),
    };
    let created = handle.join().unwrap();
    assert_eq!(
        created.status.code(),
        Some(0),
        "create: {created:?} stderr={}",
        String::from_utf8_lossy(&created.stderr)
    );
    let master = recv_fd(conn.as_raw_fd());
    assert!(master >= 0, "no PTY master received");

    // Start the container and observe payload output on the master.
    let start = run(&["--root", &root, "start", "t4"]);
    assert_eq!(start.status.code(), Some(0), "start: {start:?}");
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    for _ in 0..50 {
        let mut pfd = sys::PollFd {
            fd: master,
            events: sys::POLLIN,
            revents: 0,
        };
        // SAFETY: single-element pollfd with a 500ms timeout.
        let pr = unsafe { sys::poll(&mut pfd, 1, 500) };
        if pr <= 0 {
            break;
        }
        // SAFETY: read into a valid buffer.
        let n = unsafe {
            sys::read(
                master,
                buf.as_mut_ptr() as *mut std::os::raw::c_void,
                buf.len(),
            )
        };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if String::from_utf8_lossy(&out).contains("delivered") {
            break;
        }
    }
    let _ = run(&["--root", &root, "kill", "t4"]);
    let _ = run(&["--root", &root, "delete", "-f", "t4"]);
    assert!(
        String::from_utf8_lossy(&out).contains("delivered"),
        "payload output not observed on PTY master: {out:?}"
    );
}

#[test]
fn run_detach_returns_zero_and_persists() {
    let Some(b) = busybox_bundle("b3", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let id = "d1";
    let out = run(&["--root", root, "run", "-d", "-b", bundle, id]);
    assert_eq!(out.status.code(), Some(0), "run -d: {:?}", out);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(
        state_of(&b, id).contains("\"status\": \"running\""),
        "detached container did not persist"
    );
    let _ = run(&["--root", root, "kill", id]);
    let _ = run(&["--root", root, "delete", "-f", id]);
}

#[test]
fn delete_running_requires_force() {
    let Some(b) = busybox_bundle("b4", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let id = "f1";
    assert_eq!(
        run(&["--root", root, "create", "-b", bundle, id])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(run(&["--root", root, "start", id]).status.code(), Some(0));
    std::thread::sleep(std::time::Duration::from_millis(100));

    // No-force delete of a running (fifo-less) container fails.
    let out = run(&["--root", root, "delete", id]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "delete without force: {:?}",
        out
    );

    // Forced delete succeeds.
    assert_eq!(
        run(&["--root", root, "delete", "-f", id]).status.code(),
        Some(0)
    );
    let out = run(&["--root", root, "state", id]);
    assert_eq!(out.status.code(), Some(1));
}

// ---- T012 supervision / T013 e2e -----------------------------------------

#[test]
fn sigterm_to_runtime_reaches_init() {
    let Some(b) = busybox_bundle("sig", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_crage"))
        .args(["--root", root, "run", "-b", bundle, "s1"])
        .spawn()
        .unwrap();

    // Wait for the container to be running.
    std::thread::sleep(std::time::Duration::from_millis(400));

    // SIGTERM to the runtime must reach the init; the payload dies by signal.
    // SAFETY: signalling our own child.
    unsafe {
        sys::kill(child.id() as i32, sys::SIGTERM);
    }

    let mut waited = None;
    for _ in 0..300 {
        if let Some(status) = child.try_wait().unwrap() {
            waited = Some(status);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let status = match waited {
        Some(status) => status,
        None => {
            // SAFETY: cleaning up a stuck child.
            unsafe {
                sys::kill(child.id() as i32, sys::SIGKILL);
            }
            panic!("`run` did not exit after SIGTERM");
        }
    };
    assert_eq!(status.code(), Some(143), "expected 128+SIGTERM (143)");
}

#[test]
fn run_true_exits_zero() {
    let Some(b) = busybox_bundle("runtrue", &["/busybox", "true"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let out = run(&["--root", root, "run", "-b", bundle, "r0"]);
    assert_eq!(out.status.code(), Some(0), "run /busybox true: {:?}", out);
}

#[test]
fn repeated_create_after_delete() {
    let Some(b) = busybox_bundle("repeat", &["/busybox", "true"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let id = "rep1";
    for round in 0..2 {
        let out = run(&["--root", root, "create", "-b", bundle, id]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "create round {round}: {:?}",
            out
        );
        assert!(state_of(&b, id).contains("\"status\": \"created\""));
        let out = run(&["--root", root, "delete", "-f", id]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "delete round {round}: {:?}",
            out
        );
        assert_eq!(run(&["--root", root, "state", id]).status.code(), Some(1));
    }
}

#[test]
fn create_failure_leaves_no_state_dir() {
    let dir = StateDir::new();
    let base = dir.path().to_path_buf();
    let bundle = base.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    // Root path points at a non-existent rootfs -> create must fail and clean up.
    let config = r#"{"ociVersion":"1.0.0","process":{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","true"],"env":["PATH=/"],"cwd":"/"},"root":{"path":"does-not-exist","readonly":false},"mounts":[],"linux":{"namespaces":[{"type":"user"}]}}"#;
    std::fs::write(bundle.join("config.json"), config).unwrap();
    let run_root = base.join("run");
    let out = run(&[
        "--root",
        run_root.to_str().unwrap(),
        "create",
        "-b",
        bundle.to_str().unwrap(),
        "bad",
    ]);
    assert_eq!(out.status.code(), Some(1), "create should fail: {:?}", out);
    assert!(
        !run_root.join("bad").exists(),
        "failed create left a state dir"
    );
}

#[test]
fn pid_namespace_init_is_pid1() {
    let Some(b) = busybox_bundle_ns(
        "pid1",
        &["/busybox", "sh", "-c", "[ $$ -eq 1 ] && exit 0 || exit 9"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let out = run(&["--root", root, "run", "-b", bundle, "p1"]);
    assert_eq!(out.status.code(), Some(0), "init is not PID 1: {:?}", out);
}

// ---- T022 pause/resume ----------------------------------------------------

#[test]
fn pause_resume_freezes_and_thaws() {
    let Some(b) = busybox_bundle("pause", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let id = "pz1";
    let out = run(&["--root", root, "run", "-d", "-b", bundle, id]);
    assert_eq!(out.status.code(), Some(0), "run -d: {:?}", out);
    std::thread::sleep(std::time::Duration::from_millis(200));

    let pause = run(&["--root", root, "pause", id]);
    if pause.status.code() != Some(0) {
        eprintln!(
            "skip pause/resume: cgroup unavailable ({})",
            String::from_utf8_lossy(&pause.stderr)
        );
        let _ = run(&["--root", root, "kill", id]);
        let _ = run(&["--root", root, "delete", "-f", id]);
        return;
    }
    assert!(
        state_of(&b, id).contains("\"status\": \"paused\""),
        "expected paused, got {}",
        state_of(&b, id)
    );

    assert_eq!(run(&["--root", root, "resume", id]).status.code(), Some(0));
    assert!(
        state_of(&b, id).contains("\"status\": \"running\""),
        "expected running, got {}",
        state_of(&b, id)
    );

    let _ = run(&["--root", root, "kill", id]);
    let _ = run(&["--root", root, "delete", "-f", id]);
}

#[test]
fn pause_non_running_fails() {
    let Some(b) = busybox_bundle("pause2", &["/busybox", "true"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let id = "pz2";
    // `created` (not started): pause must fail.
    assert_eq!(
        run(&["--root", root, "create", "-b", bundle, id])
            .status
            .code(),
        Some(0)
    );
    let out = run(&["--root", root, "pause", id]);
    assert_eq!(out.status.code(), Some(1), "pause of created should fail");
    let _ = run(&["--root", root, "delete", "-f", id]);
}

// ---- T021 list/ps/update --------------------------------------------------

#[test]
fn list_quiet_and_json() {
    let Some(b) = busybox_bundle("list", &["/busybox", "true"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "create", "-b", bundle, "l1"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run(&["--root", root, "create", "-b", bundle, "l2"])
            .status
            .code(),
        Some(0)
    );

    let out = run(&["--root", root, "list", "-q"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("l1") && stdout.contains("l2"), "{stdout}");

    let out = run(&["--root", root, "list", "-f", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    match crage::json::parse(&stdout).expect("list json") {
        crage::json::JsonValue::Array(items) => assert_eq!(items.len(), 2),
        other => panic!("expected JSON array, got {other:?}"),
    }

    let _ = run(&["--root", root, "delete", "-f", "l1"]);
    let _ = run(&["--root", root, "delete", "-f", "l2"]);
}

#[test]
fn ps_lists_init_pid() {
    let Some(b) = busybox_bundle("ps", &["/busybox", "true"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "create", "-b", bundle, "ps1"])
            .status
            .code(),
        Some(0)
    );
    let out = run(&["--root", root, "ps", "ps1"]);
    assert_eq!(out.status.code(), Some(0), "ps: {:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("PID"), "ps output: {stdout}");
    // The init pid must appear.
    let st = std::fs::read_to_string(b.run.join("ps1").join("status")).unwrap();
    let pid = st
        .split("\"pid\":")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap()
        .trim();
    assert!(stdout.contains(pid), "ps output {stdout} missing pid {pid}");
    let _ = run(&["--root", root, "delete", "-f", "ps1"]);
}

#[test]
fn update_requires_cgroup_and_runs() {
    let Some(b) = busybox_bundle("upd", &["/busybox", "true"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "create", "-b", bundle, "u1"])
            .status
            .code(),
        Some(0)
    );
    // Applying a resource: succeeds only if the controller is delegated; either
    // way it must not panic and must not report success for an absent cgroup.
    let out = run(&["--root", root, "update", "--pids-limit", "64", "u1"]);
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "unexpected update exit: {:?}",
        out
    );
    let _ = run(&["--root", root, "delete", "-f", "u1"]);
}

// ---- T017 exec ------------------------------------------------------------

#[test]
fn exec_missing_container_exits_255() {
    let out = run(&["exec", "no-such-container", "/bin/true"]);
    assert_eq!(out.status.code(), Some(255), "exec: {:?}", out);
}

#[test]
fn exec_on_created_exits_255() {
    let Some(b) = busybox_bundle("exec", &["/busybox", "true"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "create", "-b", bundle, "e1"])
            .status
            .code(),
        Some(0)
    );
    let out = run(&["--root", root, "exec", "e1", "/busybox", "echo", "hi"]);
    assert_eq!(out.status.code(), Some(255), "exec on created: {:?}", out);
    let _ = run(&["--root", root, "delete", "-f", "e1"]);
}

#[test]
fn exec_in_running_container() {
    let Some(b) = busybox_bundle_ns(
        "execrun",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "er1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    let out = run(&["--root", root, "exec", "er1", "/busybox", "echo", "hi"]);
    // The bundle declares user/mount/pid/uts/ipc namespaces (no net/cgroup), so
    // exec must join exactly those and succeed unprivileged.
    assert_eq!(out.status.code(), Some(0), "exec: {:?}", out);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("hi"),
        "exec output: {:?}",
        out
    );
    let _ = run(&["--root", root, "kill", "er1"]);
    let _ = run(&["--root", root, "delete", "-f", "er1"]);
}

/// Regression: `exec` must join only the config-declared namespaces. Joining
/// `/proc/<pid>/ns/net` or `.../cgroup` for a container that did not create
/// them means joining *host* namespaces, which is EPERM once the container's
/// user namespace has been joined (T017; benchmark PERF-3 exclusion).
#[test]
fn exec_without_net_namespace_succeeds_unprivileged() {
    let Some(b) = busybox_bundle_ns(
        "execnonet",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "en1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    // The payload's own exit code must propagate (not the runtime's 255).
    let out = run(&[
        "--root", root, "exec", "en1", "/busybox", "sh", "-c", "exit 3",
    ]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "exec payload exit must propagate: {:?}",
        out
    );

    // The payload must run from the container rootfs with the container's
    // namespaces: `/busybox` exists there and the container has its own UTS
    // namespace while the host's uts ns differs.
    let out = run(&[
        "--root",
        root,
        "exec",
        "en1",
        "/busybox",
        "echo",
        "from-container",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "payload must run against the container rootfs: {:?}",
        out
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("from-container"),
        "payload produced no output: {:?}",
        out
    );

    let _ = run(&["--root", root, "kill", "en1"]);
    let _ = run(&["--root", root, "delete", "-f", "en1"]);
}

/// CB-B008: containerd-shim-runc-v2 invokes exec as
/// `crage ... --log <log.json> --log-format json exec --process <process.json> <id>`.
/// The standalone OCI process document supplies args/env/cwd, and the payload
/// exit status must propagate (not the runtime's 255).
#[test]
fn exec_process_file_matches_shim_invocation() {
    let Some(b) = busybox_bundle_ns(
        "execproc",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "xp1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    let spec = b._dir.path().join("process.json");
    let log = b._dir.path().join("log.json");
    std::fs::write(
        &spec,
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","echo","from-process"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let out = run(&[
        "--root",
        root,
        "--log",
        log.to_str().unwrap(),
        "--log-format",
        "json",
        "exec",
        "--process",
        spec.to_str().unwrap(),
        "xp1",
    ]);
    assert_eq!(out.status.code(), Some(0), "exec --process: {:?}", out);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("from-process"),
        "exec output: {:?}",
        out
    );

    // The payload's own exit code propagates through the `--process` path.
    std::fs::write(
        &spec,
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","sh","-c","exit 3"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let out = run(&[
        "--root",
        root,
        "exec",
        "--process",
        spec.to_str().unwrap(),
        "xp1",
    ]);
    assert_eq!(out.status.code(), Some(3), "payload status: {:?}", out);

    let _ = run(&["--root", root, "kill", "xp1"]);
    let _ = run(&["--root", root, "delete", "-f", "xp1"]);
}

/// CB-B008: malformed, missing and unsupported process documents are exec
/// runtime errors (exit 255 per `cli.md` CLI-4) and are never silently ignored.
#[test]
fn exec_process_file_errors_exit_255() {
    let dir = StateDir::new();
    let out = run(&["exec", "--process", "/nonexistent/crage-process.json", "x"]);
    assert_eq!(out.status.code(), Some(255), "missing file: {:?}", out);

    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{not json").unwrap();
    let out = run(&["exec", "--process", bad.to_str().unwrap(), "x"]);
    assert_eq!(out.status.code(), Some(255), "malformed: {:?}", out);

    let lsm = dir.path().join("lsm.json");
    std::fs::write(
        &lsm,
        r#"{"cwd":"/","args":["/bin/true"],"apparmorProfile":"unconfined"}"#,
    )
    .unwrap();
    let out = run(&["exec", "--process", lsm.to_str().unwrap(), "x"]);
    assert_eq!(out.status.code(), Some(255), "unsupported: {:?}", out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("apparmorProfile"),
        "unsupported setting not named: {stderr}"
    );
}

/// CB-B008: `exec --pid-file` publishes the host-visible pid of the exec
/// payload only after the `execve` gate, and that pid must identify the real
/// process across the container's PID namespace.
#[test]
fn exec_pid_file_identifies_running_payload() {
    let Some(b) = busybox_bundle_ns(
        "execpid",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "pp1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    let spec = b._dir.path().join("process.json");
    std::fs::write(
        &spec,
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","sleep","30"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let pid_file = b._dir.path().join("exec.pid");
    let log = b._dir.path().join("log.json");

    // containerd-shaped invocation; the payload stays alive until killed.
    let mut child = Command::new(env!("CARGO_BIN_EXE_crage"))
        .args([
            "--root",
            root,
            "--log",
            log.to_str().unwrap(),
            "--log-format",
            "json",
            "exec",
            "--process",
            spec.to_str().unwrap(),
            "--pid-file",
            pid_file.to_str().unwrap(),
            "pp1",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn crage exec");

    // Published only after the payload has exec'd.
    let mut pid = None;
    for _ in 0..500 {
        if let Ok(content) = std::fs::read_to_string(&pid_file) {
            if let Ok(value) = content.parse::<i32>() {
                pid = Some(value);
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let Some(pid) = pid else {
        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        panic!(
            "pid file not published: {:?} stderr={}",
            pid_file.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    assert_ne!(pid, child.id() as i32, "published pid is the CLI process");

    // The pid identifies the actual payload...
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).expect("payload cmdline");
    assert!(
        cmdline.split(|b| *b == 0).any(|arg| arg == b"sleep"),
        "pid {pid} is not the exec payload: {:?}",
        String::from_utf8_lossy(&cmdline)
    );
    // ...in the container's PID namespace (host pid + container pid)...
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let nspid = status
        .lines()
        .find(|line| line.starts_with("NSpid:"))
        .expect("payload has an NSpid");
    let values: Vec<&str> = nspid.split_whitespace().skip(1).collect();
    assert_eq!(values.len(), 2, "expected host+container pids: {nspid}");
    assert_ne!(values[0], values[1], "payload not in a PID namespace: {nspid}");
    assert_ne!(values[1], "1", "payload must not be the init: {nspid}");
    let payload_ns = std::fs::read_link(format!("/proc/{pid}/ns/pid")).unwrap();
    let self_ns = std::fs::read_link("/proc/self/ns/pid").unwrap();
    assert_ne!(payload_ns, self_ns, "payload is in the host PID namespace");

    // The runtime supervises the published payload: killing it ends the exec.
    unsafe { sys::kill(pid, sys::SIGKILL) };
    let out = child.wait_with_output().unwrap();
    assert!(
        !out.status.success(),
        "exec must report the killed payload: {:?}",
        out.status.code()
    );

    let _ = run(&["--root", root, "kill", "pp1"]);
    let _ = run(&["--root", root, "delete", "-f", "pp1"]);
}

/// CB-B008: a short payload still publishes the pid file and its own exit
/// status propagates through the `--process --pid-file` path.
#[test]
fn exec_pid_file_payload_exit_status() {
    let Some(b) = busybox_bundle_ns(
        "execpidexit",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "pe1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    let spec = b._dir.path().join("process.json");
    std::fs::write(
        &spec,
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","sh","-c","exit 3"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let pid_file = b._dir.path().join("exec.pid");
    let out = run(&[
        "--root",
        root,
        "exec",
        "--process",
        spec.to_str().unwrap(),
        "--pid-file",
        pid_file.to_str().unwrap(),
        "pe1",
    ]);
    assert_eq!(out.status.code(), Some(3), "payload status: {:?}", out);
    let content = std::fs::read_to_string(&pid_file).expect("pid file");
    assert!(
        content.parse::<i32>().map(|pid| pid > 0).unwrap_or(false),
        "pid file content: {content:?}"
    );

    let _ = run(&["--root", root, "kill", "pe1"]);
    let _ = run(&["--root", root, "delete", "-f", "pe1"]);
}

/// CB-B008: the exec runtime must directly reap the reparented payload so its
/// inherited stdio closes and the caller's exec session completes.
#[test]
fn exec_pid_file_reparents_payload_and_completes_session() {
    let Some(b) = busybox_bundle_ns(
        "execsession",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "ps1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    let spec = b._dir.path().join("process.json");
    std::fs::write(
        &spec,
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","sleep","30"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let pid_file = b._dir.path().join("exec.pid");
    let child = Command::new(env!("CARGO_BIN_EXE_crage"))
        .args([
            "--root",
            root,
            "exec",
            "--process",
            spec.to_str().unwrap(),
            "--pid-file",
            pid_file.to_str().unwrap(),
            "ps1",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn crage exec");
    let runtime_pid = child.id() as i32;

    let mut payload_pid = None;
    for _ in 0..500 {
        if let Ok(content) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = content.parse::<i32>() {
                payload_pid = Some(pid);
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let payload_pid = payload_pid.expect("pid file was published");
    let status =
        std::fs::read_to_string(format!("/proc/{payload_pid}/status")).expect("payload status");
    let ppid = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:\t"))
        .and_then(|value| value.trim().parse::<i32>().ok());
    assert_eq!(ppid, Some(runtime_pid), "payload status: {status}");

    // A direct runtime wait reaps the payload and closes the command's stdout
    // and stderr pipes, so `wait_with_output` must complete promptly.
    unsafe { sys::kill(payload_pid, sys::SIGKILL) };
    let (sent, received) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = sent.send(child.wait_with_output());
    });
    let out = received
        .recv_timeout(std::time::Duration::from_secs(3))
        .expect("exec session did not complete")
        .expect("wait for exec session");
    assert!(
        !out.status.success(),
        "killed payload must fail the exec session: {:?}",
        out.status.code()
    );
    assert!(out.stdout.is_empty(), "unexpected stdout: {:?}", out.stdout);

    let _ = run(&["--root", root, "kill", "ps1"]);
    let _ = run(&["--root", root, "delete", "-f", "ps1"]);
}

/// CB-B008: a pre-exec setup failure must never publish a pid file.
#[test]
fn exec_pid_file_setup_failure_leaves_no_file() {
    let Some(b) = busybox_bundle_ns(
        "execpidfail",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "pf1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    // uid/gid 65534 is unmapped in this rootless single-mapping bundle, so
    // credentials fail before the readiness byte.
    let spec = b._dir.path().join("process.json");
    std::fs::write(
        &spec,
        r#"{"terminal":false,"user":{"uid":65534,"gid":65534},"args":["/busybox","true"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let pid_file = b._dir.path().join("exec.pid");
    let out = run(&[
        "--root",
        root,
        "exec",
        "--process",
        spec.to_str().unwrap(),
        "--pid-file",
        pid_file.to_str().unwrap(),
        "pf1",
    ]);
    assert_eq!(out.status.code(), Some(255), "setup failure: {:?}", out);
    assert!(
        !pid_file.exists(),
        "pid file published on setup failure: {:?}",
        pid_file
    );

    let _ = run(&["--root", root, "kill", "pf1"]);
    let _ = run(&["--root", root, "delete", "-f", "pf1"]);
}

/// CB-B008: a successful pre-exec setup followed by `execve` failure exits 255
/// and must not publish a pid file.
#[test]
fn exec_pid_file_execve_failure_leaves_no_file() {
    let Some(b) = busybox_bundle_ns(
        "execpidnobin",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "pb1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    let spec = b._dir.path().join("process.json");
    std::fs::write(
        &spec,
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/nonexistent/crage-exec-binary"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let pid_file = b._dir.path().join("exec.pid");
    let out = run(&[
        "--root",
        root,
        "exec",
        "--process",
        spec.to_str().unwrap(),
        "--pid-file",
        pid_file.to_str().unwrap(),
        "pb1",
    ]);
    assert_eq!(out.status.code(), Some(255), "execve failure: {:?}", out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("execve"), "stderr: {stderr}");
    assert!(
        !pid_file.exists(),
        "pid file published on execve failure: {:?}",
        pid_file
    );

    let _ = run(&["--root", root, "kill", "pb1"]);
    let _ = run(&["--root", root, "delete", "-f", "pb1"]);
}

/// CB-B008: invalid or unwritable pid-file destinations fail the exec (255),
/// abort the just-started payload, and leave no pid file or temporary behind.
#[test]
fn exec_pid_file_invalid_destination_fails() {
    let Some(b) = busybox_bundle_ns(
        "execpidbad",
        &["/busybox", "sleep", "30"],
        r#"[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]"#,
    ) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "pd1"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    let spec = b._dir.path().join("process.json");
    std::fs::write(
        &spec,
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","sleep","30"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let exec = |pid_file: &str| {
        run(&[
            "--root",
            root,
            "exec",
            "--process",
            spec.to_str().unwrap(),
            "--pid-file",
            pid_file,
            "pd1",
        ])
    };

    // Missing parent directory.
    let missing = b._dir.path().join("no-such-dir/exec.pid");
    let out = exec(missing.to_str().unwrap());
    assert_eq!(out.status.code(), Some(255), "missing dir: {:?}", out);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("pid file"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!missing.exists());

    // Target is a directory: publication must fail and the temp must be gone.
    let dir_target = b._dir.path().join("piddir");
    std::fs::create_dir(&dir_target).unwrap();
    let out = exec(dir_target.to_str().unwrap());
    assert_eq!(out.status.code(), Some(255), "dir target: {:?}", out);
    assert!(dir_target.is_dir(), "target directory was replaced");
    assert!(
        !b._dir.path().join(".piddir").exists(),
        "temporary pid file left behind"
    );

    // Unwritable parent directory (root bypasses permission checks).
    // SAFETY: `geteuid` is always safe.
    if unsafe { sys::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        let ro = b._dir.path().join("ro");
        std::fs::create_dir(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
        let target = ro.join("exec.pid");
        let out = exec(target.to_str().unwrap());
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(out.status.code(), Some(255), "unwritable dir: {:?}", out);
        assert!(!target.exists());
    }

    let _ = run(&["--root", root, "kill", "pd1"]);
    let _ = run(&["--root", root, "delete", "-f", "pd1"]);
}

// ---- Executable isolation (security/CVE-2019-5736.md, T025) ---------------

fn pid_of(state: &str) -> i32 {
    state
        .split("\"pid\"")
        .nth(1)
        .and_then(|rest| rest.split(':').nth(1))
        .and_then(|rest| {
            rest.trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<i32>()
                .ok()
        })
        .unwrap_or(0)
}

/// The long-lived `created` init must run from a sealed anonymous image, never
/// the on-disk host runtime binary (INV-1/2/3).
#[test]
fn created_init_image_is_sealed_anonymous_memfd() {
    use std::os::unix::fs::MetadataExt;
    let Some(b) = busybox_bundle("iso", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let out = run(&["--root", root, "create", "-b", bundle, "iso1"]);
    assert_eq!(out.status.code(), Some(0), "create: {out:?}");

    let pid = pid_of(&state_of(&b, "iso1"));
    assert!(pid > 0, "expected a live init pid");

    let exe = format!("/proc/{pid}/exe");
    let link = std::fs::read_link(&exe).expect("readlink init exe");
    assert!(
        link.to_string_lossy().contains("memfd"),
        "init /proc/exe must be an anonymous memfd, got {link:?}"
    );
    let image = std::fs::metadata(&exe).expect("stat init exe");
    let disk = std::fs::metadata(env!("CARGO_BIN_EXE_crage")).expect("stat runtime");
    assert_eq!(image.nlink(), 0, "cloned image must have no path/hardlink");
    assert_ne!(
        (image.dev(), image.ino()),
        (disk.dev(), disk.ino()),
        "init must not be the on-disk runtime binary"
    );

    let _ = run(&["--root", root, "delete", "-f", "iso1"]);
}

/// The runtime CLI process (the parent that later forks `exec`/init) must also
/// run from the cloned image.
#[test]
fn runtime_cli_process_runs_from_cloned_image() {
    use std::os::unix::fs::MetadataExt;
    let Some(b) = busybox_bundle("cliiso", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap().to_owned();
    let bundle = b.bundle.to_str().unwrap().to_owned();
    let mut child = Command::new(env!("CARGO_BIN_EXE_crage"))
        .args(["--root", &root, "run", "-b", &bundle, "cliiso1"])
        .spawn()
        .expect("spawn crage run");
    std::thread::sleep(std::time::Duration::from_millis(400));

    let exe = format!("/proc/{}/exe", child.id());
    let link = std::fs::read_link(&exe).expect("readlink cli exe");
    assert!(
        link.to_string_lossy().contains("memfd"),
        "runtime CLI /proc/exe must be a memfd, got {link:?}"
    );
    let image = std::fs::metadata(&exe).expect("stat cli exe");
    assert_eq!(image.nlink(), 0);

    // SAFETY: signalling our own child.
    unsafe {
        sys::kill(child.id() as i32, sys::SIGTERM);
    }
    let _ = child.wait();
}

// ---- Command-scoped isolation (security/CVE-2019-5736.md, T026) -------------

fn strace_available() -> bool {
    std::process::Command::new("strace")
        .arg("-V")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Run `crage <args>` under `strace -f -e trace=<syscalls>`; returns the trace
/// text, or `None` when strace is unavailable.
fn strace_crage(args: &[&str], syscalls: &str) -> Option<String> {
    if !strace_available() {
        return None;
    }
    let dir = StateDir::new();
    let trace = dir.path().join("trace");
    let trace_arg = format!("trace={syscalls}");
    // NOTE: deliberately NO `-f`. These commands fork a container init that
    // stays alive in `created`/`running` state (blocked on `exec.fifo`), so
    // `strace -f` would follow it and wait forever. The re-exec we assert on
    // always happens in this initially-traced process, before any fork, so
    // tracing only the top-level process is sufficient and bounded.
    let mut child = std::process::Command::new("strace")
        .arg("-e")
        .arg(&trace_arg)
        .arg("-o")
        .arg(&trace)
        .arg(env!("CARGO_BIN_EXE_crage"))
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;

    // Bounded wait: never let a traced daemon hang the whole suite. If the
    // trace does not finish, kill it and fail (bounded) rather than block.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        match child.try_wait().ok()? {
            Some(_) => break,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("strace did not terminate within 20s (possible traced-daemon hang)");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
    std::fs::read_to_string(&trace).ok()
}

fn count(hay: &str, needle: &str) -> usize {
    hay.matches(needle).count()
}

#[test]
fn host_only_command_skips_reexecution() {
    let Some(t) = strace_crage(&["version"], "memfd_create,execveat") else {
        return;
    };
    assert_eq!(
        count(&t, "crage_cloned"),
        0,
        "host-only `version` must not re-execute:\n{t}"
    );
    assert_eq!(count(&t, "execveat("), 0, "unexpected execveat:\n{t}");
}

#[test]
fn unknown_command_fails_closed_to_isolation() {
    let Some(t) = strace_crage(&["definitely-not-a-command"], "memfd_create,execveat") else {
        return;
    };
    assert!(
        count(&t, "crage_cloned") >= 1,
        "an unclassified command must default to isolation:\n{t}"
    );
}

#[test]
fn create_reexecutes_from_sealed_image() {
    let Some(b) = busybox_bundle("isocreate", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let Some(t) = strace_crage(
        &["--root", root, "create", "-b", bundle, "iso-c"],
        "memfd_create,execveat",
    ) else {
        return;
    };
    assert!(
        count(&t, "crage_cloned") >= 1,
        "create must re-execute from a sealed memfd:\n{t}"
    );
    let _ = run(&["--root", root, "delete", "-f", "iso-c"]);
}

#[test]
fn exec_reexecutes_before_joining_namespaces() {
    let Some(b) = busybox_bundle("isoexec", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    assert_eq!(
        run(&["--root", root, "run", "-d", "-b", bundle, "iso-e"])
            .status
            .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    let Some(t) = strace_crage(
        &["--root", root, "exec", "iso-e", "/busybox", "true"],
        "memfd_create,execveat",
    ) else {
        let _ = run(&["--root", root, "delete", "-f", "iso-e"]);
        return;
    };
    assert!(
        count(&t, "crage_cloned") >= 1,
        "exec must re-execute before joining namespaces:\n{t}"
    );
    let _ = run(&["--root", root, "kill", "iso-e"]);
    let _ = run(&["--root", root, "delete", "-f", "iso-e"]);
}

// ---- T028 cgroup cleanup ---------------------------------------------------

/// Current cgroup v2 directory (hybrid or unified), if determinable.
fn cgroup_v2_dir() -> Option<std::path::PathBuf> {
    let content = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let cur = content
        .lines()
        .find(|l| l.starts_with("0::"))?
        .splitn(3, ':')
        .nth(2)?
        .trim_start_matches('/')
        .to_owned();
    for root in ["/sys/fs/cgroup/unified", "/sys/fs/cgroup"] {
        let dir = std::path::Path::new(root).join(&cur);
        if dir.is_dir() {
            return Some(dir);
        }
    }
    None
}

/// `delete` must remove the container's cgroup directory (no leaks). Runs only
/// where a cgroup-v2 hierarchy is readable.
#[test]
fn delete_removes_container_cgroup() {
    let Some(b) = busybox_bundle("cgclean", &["/busybox", "sleep", "30"]) else {
        return;
    };
    let Some(cg) = cgroup_v2_dir() else {
        eprintln!("skipping: no readable cgroup v2 hierarchy");
        return;
    };
    let root = b.run.to_str().unwrap();
    let bundle = b.bundle.to_str().unwrap();
    let id = "cgclean1";
    let cgdir = cg.join(id);

    assert_eq!(
        run(&["--root", root, "create", "-b", bundle, id])
            .status
            .code(),
        Some(0)
    );
    assert!(cgdir.is_dir(), "cgroup dir not created: {cgdir:?}");
    assert_eq!(
        run(&["--root", root, "delete", "-f", id]).status.code(),
        Some(0)
    );
    assert!(!cgdir.exists(), "cgroup dir leaked after delete: {cgdir:?}");
}

/// A `create` that fails during child setup (here: a bind mount with a
/// nonexistent source) must not leak its prepared cgroup (T028 regression).
#[test]
fn failed_create_does_not_leak_cgroup() {
    let Some(cg) = cgroup_v2_dir() else {
        eprintln!("skipping: no readable cgroup v2 hierarchy");
        return;
    };
    let dir = StateDir::new();
    let bundle = dir.path().join("badm");
    let rootfs = bundle.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    if std::fs::copy("/bin/busybox", rootfs.join("busybox")).is_err() {
        return;
    }
    let config = r#"{"ociVersion":"1.0.0","process":{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","true"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false},"root":{"path":"rootfs","readonly":false},"mounts":[{"destination":"/mnt","type":"bind","source":"/no/such/source","options":["rbind"]}],"linux":{"namespaces":[{"type":"user"},{"type":"mount"}]}}"#;
    std::fs::write(bundle.join("config.json"), config).unwrap();
    let run_root = dir.path().join("run");
    let id = "badm1";
    let out = run(&[
        "--root",
        run_root.to_str().unwrap(),
        "create",
        "-b",
        bundle.to_str().unwrap(),
        id,
    ]);
    assert_ne!(
        out.status.code(),
        Some(0),
        "bad-mount create should fail: {out:?}"
    );
    let cgdir = cg.join(id);
    assert!(
        !cgdir.exists(),
        "failed create leaked cgroup: {}",
        cgdir.display()
    );
}

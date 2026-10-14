//! Detached exec contract with an external child subreaper, matching the
//! containerd-shim ownership and wait model.

use crage::sys;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct TestBundle {
    root: std::path::PathBuf,
    bundle: std::path::PathBuf,
    run: std::path::PathBuf,
}

impl TestBundle {
    fn new() -> Option<Self> {
        if !std::path::Path::new("/bin/busybox").exists() {
            eprintln!("skipping: /bin/busybox not available");
            return None;
        }
        let root = std::env::temp_dir().join(format!("crage-detached-exec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bundle = root.join("bundle");
        let rootfs = bundle.join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::create_dir_all(rootfs.join("tmp")).unwrap();
        std::fs::copy("/bin/busybox", rootfs.join("busybox")).unwrap();
        std::fs::write(
            bundle.join("config.json"),
            r#"{"ociVersion":"1.0.0","process":{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","sleep","30"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false},"root":{"path":"rootfs","readonly":false},"mounts":[{"destination":"/proc","type":"proc","source":"proc"}],"linux":{"namespaces":[{"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]}}"#,
        )
        .unwrap();
        Some(Self {
            run: root.join("run"),
            root,
            bundle,
        })
    }

    fn invoke(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_crage"))
            .args(args)
            .output()
            .expect("spawn crage")
    }

    fn start_container(&self) {
        let root = self.run.to_str().unwrap();
        let bundle = self.bundle.to_str().unwrap();
        let out = self.invoke(&["--root", root, "run", "-d", "-b", bundle, "d1"]);
        assert_eq!(out.status.code(), Some(0), "start container: {out:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

impl Drop for TestBundle {
    fn drop(&mut self) {
        let root = self.run.to_str().unwrap_or_default();
        let _ = self.invoke(&["--root", root, "kill", "d1"]);
        let _ = self.invoke(&["--root", root, "delete", "-f", "d1"]);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct ChildSubreaper;

impl ChildSubreaper {
    fn enable() -> Self {
        // SAFETY: numeric PR_SET_CHILD_SUBREAPER arguments.
        let result =
            unsafe { sys::prctl(sys::PR_SET_CHILD_SUBREAPER, 1usize, 0usize, 0usize, 0usize) };
        assert_eq!(result, 0, "set test process as child subreaper");
        Self
    }
}

impl Drop for ChildSubreaper {
    fn drop(&mut self) {
        // SAFETY: clear the process-wide subreaper setting after all children
        // created by this test have been reaped.
        unsafe {
            sys::prctl(sys::PR_SET_CHILD_SUBREAPER, 0usize, 0usize, 0usize, 0usize);
        }
    }
}

struct ExecGuard {
    child: Child,
    payload: Option<i32>,
}

impl Drop for ExecGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.payload {
            // SAFETY: this is the PID published by this test's exec invocation.
            unsafe { sys::kill(pid, sys::SIGKILL) };
        }
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(pid) = self.payload {
            let mut raw = 0;
            // SAFETY: reap only this test's payload if it was adopted here.
            unsafe { sys::waitpid(pid, &mut raw, 0) };
        }
    }
}

fn spawn_exec(
    bundle: &TestBundle,
    process_file: &std::path::Path,
    pid_file: &std::path::Path,
) -> Child {
    Command::new(env!("CARGO_BIN_EXE_crage"))
        .args([
            "--root",
            bundle.run.to_str().unwrap(),
            "exec",
            "--detach",
            "--process",
            process_file.to_str().unwrap(),
            "--pid-file",
            pid_file.to_str().unwrap(),
            "d1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn detached crage exec")
}

fn await_pid_file(child: &mut Child, path: &std::path::Path) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                return pid;
            }
        }
        if let Some(status) = child.try_wait().expect("poll runtime") {
            panic!("detached runtime exited before publishing pid: {status:?}");
        }
        assert!(
            Instant::now() < deadline,
            "detached exec pid file not published"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_runtime_before_payload(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll runtime exit") {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "detached runtime waited for the payload to exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn reap_adopted_children() {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut status = 0;
        // SAFETY: this test is the child subreaper and reaps only its children.
        let pid = unsafe { sys::waitpid(-1, &mut status, sys::WNOHANG) };
        if pid > 0 {
            continue;
        }
        if pid < 0 && sys::errno() == sys::ECHILD {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "an intermediate child remained alive"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn assert_detached_failure(bundle: &TestBundle, file_name: &str, process_json: &str) {
    let process_file = bundle.root.join(format!("{file_name}.json"));
    let pid_file = bundle.root.join(format!("{file_name}.pid"));
    std::fs::write(&process_file, process_json).unwrap();
    let mut child = spawn_exec(bundle, &process_file, &pid_file);
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll failed detached exec") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("detached setup/execve failure did not return");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(255), "failure status: {status:?}");
    assert!(
        !pid_file.exists(),
        "pid file published on failed detached exec"
    );
    reap_adopted_children();
}

#[test]
fn detached_exec_returns_publishes_pid_and_leaves_exit_to_external_reaper() {
    let Some(bundle) = TestBundle::new() else {
        return;
    };
    bundle.start_container();

    // Enable the subreaper only after the detached init has been started. This
    // process now models containerd-shim receiving the exec payload on orphaning.
    let subreaper = ChildSubreaper::enable();
    let process_file = bundle.root.join("detached-process.json");
    std::fs::write(
        &process_file,
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/busybox","sh","-c","exec > /tmp/fd-report; i=3; while [ $i -lt 64 ]; do if [ -e /proc/self/fd/$i ]; then echo $i; fi; i=$((i+1)); done; /busybox sleep 5; exit 42"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    )
    .unwrap();
    let pid_file = bundle.root.join("detached.pid");
    let mut guard = ExecGuard {
        child: spawn_exec(&bundle, &process_file, &pid_file),
        payload: None,
    };

    let payload = await_pid_file(&mut guard.child, &pid_file);
    guard.payload = Some(payload);
    let runtime_status = wait_runtime_before_payload(&mut guard.child, Duration::from_secs(2));
    assert_eq!(runtime_status.code(), Some(0), "detached runtime status");

    let status = std::fs::read_to_string(format!("/proc/{payload}/status"))
        .expect("published payload is still running");
    assert!(
        status.lines().any(|line| {
            line.strip_prefix("PPid:\t")
                .and_then(|value| value.trim().parse::<i32>().ok())
                == Some(std::process::id() as i32)
        }),
        "payload was not reparented to the external child subreaper: {status}"
    );
    let fd_report = bundle.root.join("bundle/rootfs/tmp/fd-report");
    let fd_report = std::fs::read_to_string(fd_report).expect("payload fd report");
    assert!(
        fd_report.trim().is_empty(),
        "payload inherited synchronization descriptors: {fd_report:?}"
    );

    let mut raw = 0;
    // The pid-file payload is still our child and has not been reaped by CRAGE.
    assert_eq!(unsafe { sys::waitpid(payload, &mut raw, sys::WNOHANG) }, 0);

    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        // SAFETY: wait for the exact payload adopted from the detached runtime.
        let result = unsafe { sys::waitpid(payload, &mut raw, sys::WNOHANG) };
        if result == payload {
            break;
        }
        assert!(
            result == 0 || (result < 0 && sys::errno() == sys::EINTR),
            "external wait did not observe payload {payload}: errno {}",
            sys::errno()
        );
        assert!(
            Instant::now() < deadline,
            "payload never produced an exit event"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    guard.payload = None;
    assert!(sys::wifexited(raw));
    assert_eq!(sys::wexitstatus(raw), 42);
    assert!(guard.child.try_wait().unwrap().is_some());

    // All runtime intermediates were reaped by CRAGE; after reaping the payload
    // there must be no extra child or zombie left with the shim-like supervisor.
    reap_adopted_children();

    assert_detached_failure(
        &bundle,
        "setup-failure",
        r#"{"terminal":false,"user":{"uid":65534,"gid":65534},"args":["/busybox","true"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    );
    assert_detached_failure(
        &bundle,
        "execve-failure",
        r#"{"terminal":false,"user":{"uid":0,"gid":0},"args":["/no/such/crage-payload"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}"#,
    );

    drop(subreaper);
}

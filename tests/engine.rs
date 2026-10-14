//! Single-threaded engine test runner.
//!
//! `clone`/`fork` must not be performed from libtest's multithreaded harness:
//! the forked child can inherit a lock held by another thread and deadlock,
//! and a single stuck handshake would then hang unrelated tests. This target is
//! `harness = false`, so `main` runs every case sequentially in one thread.

use crage::config::{Config, IdMapping, Mount, Namespace};
use crage::process::{
    spawn_init, spawn_init_inner, spawn_init_with, CloneStrategy, ContainerSetup, EntryFn, Spawned,
};
use crage::{
    cgroups, container, credentials, liveness, mounts, namespaces, rootfs, status, sys, userns,
};
use std::io::Write;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let mut path = std::env::temp_dir();
        path.push(format!("crage-engine-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&path);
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

fn entry_sleep_exit() -> i32 {
    // SAFETY: `usleep` is a plain libc call.
    unsafe {
        sys::usleep(50_000);
    }
    42
}

fn entry_userns_euid_check() -> i32 {
    // SAFETY: `usleep`/`geteuid` are plain libc calls.
    unsafe {
        sys::usleep(50_000);
        if sys::geteuid() == 0 {
            42
        } else {
            7
        }
    }
}

fn raw_open(path: &[u8], flags: i32, mode: u32) -> i32 {
    // SAFETY: raw open on a NUL-terminated literal.
    unsafe { sys::open(path.as_ptr() as *const std::os::raw::c_char, flags, mode) }
}

fn read_all(path: &[u8], buf: &mut [u8]) -> usize {
    let fd = raw_open(path, 0, 0);
    if fd < 0 {
        return 0;
    }
    // SAFETY: raw read into a valid buffer.
    let n = unsafe { sys::read(fd, buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len()) };
    // SAFETY: closing the probe fd.
    unsafe {
        sys::close(fd);
    }
    if n < 0 {
        0
    } else {
        n as usize
    }
}

fn parse_triple(bytes: &[u8]) -> Option<(u32, u32, u32)> {
    let s = core::str::from_utf8(bytes).ok()?;
    let mut it = s.split_whitespace();
    Some((
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    ))
}

fn spawn_and_wait(
    plan: &namespaces::NamespacePlan,
    strategy: CloneStrategy,
    entry: EntryFn,
) -> i32 {
    let Spawned { pid, sync, .. } = spawn_init(plan, None, strategy, entry).unwrap();
    assert!(pid > 0, "expected a positive pid, got {pid}");
    // SAFETY: `kill(pid, 0)` only probes existence.
    assert_eq!(unsafe { sys::kill(pid, 0) }, 0, "reported pid is not live");
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid, "waitpid did not return the reported pid");
    drop(sync);
    sys::wexitstatus(status)
}

fn wait_reaped(pid: i32) -> bool {
    for _ in 0..500 {
        // SAFETY: probing our own child's existence.
        if unsafe { sys::kill(pid, 0) } < 0 && sys::errno() == sys::ESRCH {
            return true;
        }
        // SAFETY: plain libc sleep.
        unsafe {
            sys::usleep(1000);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// process::tests (forking cases)
// ---------------------------------------------------------------------------

fn t_spawns_trivial_init_and_reports_live_pid() {
    let plan = namespaces::plan(&[], 0).unwrap();
    assert_eq!(
        spawn_and_wait(&plan, CloneStrategy::Auto, entry_sleep_exit),
        42
    );
}

fn t_forced_clone_fallback_spawns() {
    let plan = namespaces::plan(&[], 0).unwrap();
    assert_eq!(
        spawn_and_wait(&plan, CloneStrategy::ForceClone, entry_sleep_exit),
        42
    );
}

fn t_forced_clone3_spawns() {
    let plan = namespaces::plan(&[], 0).unwrap();
    assert_eq!(
        spawn_and_wait(&plan, CloneStrategy::ForceClone3, entry_sleep_exit),
        42
    );
}

fn t_user_namespace_maps_privilege_boundary() {
    let ns = [Namespace {
        typ: "user".to_owned(),
        path: None,
    }];
    let plan = namespaces::plan(&ns, 0).unwrap();
    assert_eq!(plan.first_clone_flags, namespaces::CLONE_NEWUSER);
    assert_eq!(
        spawn_and_wait(&plan, CloneStrategy::Auto, entry_userns_euid_check),
        42,
        "init is not uid 0 in its own user namespace"
    );
}

fn t_failed_child_is_cleaned_up() {
    // SAFETY: `geteuid` is always safe.
    if unsafe { sys::geteuid() } == 0 {
        eprintln!("skipping failed_child_is_cleaned_up: running as root");
        return;
    }
    let ns = [Namespace {
        typ: "time".to_owned(),
        path: None,
    }];
    let plan = namespaces::plan(&ns, 0).unwrap();
    assert!(plan.must_fork);
    let mut pid = -1i32;
    let result = spawn_init_inner(
        &plan,
        None,
        None,
        CloneStrategy::Auto,
        entry_sleep_exit,
        Some(&mut pid),
    );
    assert!(result.is_err(), "expected the child to fail setup");
    assert!(pid > 0, "expected the child pid to be reported");
    assert!(wait_reaped(pid), "failed child {pid} was not killed/reaped");
}

fn t_rootfs_pivot_isolates_and_switches_root() {
    let base = TempDir::new("rootfs");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(&rootfs_dir).unwrap();
    std::fs::write(rootfs_dir.join("crage-t008-marker"), b"x").unwrap();

    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        ..ContainerSetup::default()
    };
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_rootfs_isolation,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(
        sys::wexitstatus(status),
        0,
        "rootfs/pivot isolation check failed (3=missing marker, 4=host root leaked)"
    );
    drop(sync);
}

fn entry_rootfs_isolation() -> i32 {
    let marker = raw_open(b"/crage-t008-marker\0", 0, 0);
    if marker < 0 {
        return 3;
    }
    // SAFETY: closing the probe fd.
    unsafe {
        sys::close(marker);
    }
    let host = raw_open(b"/etc\0", 0, 0);
    if host >= 0 {
        // SAFETY: closing the probe fd.
        unsafe {
            sys::close(host);
        }
        return 4;
    }
    0
}

fn entry_rootfs_readonly() -> i32 {
    let isolation = entry_rootfs_isolation();
    if isolation != 0 {
        return isolation;
    }
    const O_WRONLY: i32 = 1;
    const O_CREAT: i32 = 0o100;
    let fd = raw_open(b"/crage-t008-new\0", O_WRONLY | O_CREAT, 0o644);
    if fd >= 0 {
        // SAFETY: closing the fd we just created.
        unsafe {
            sys::close(fd);
        }
        return 5;
    }
    0
}

fn t_no_pivot_still_isolates() {
    let base = TempDir::new("nopivot");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(&rootfs_dir).unwrap();
    std::fs::write(rootfs_dir.join("crage-t008-marker"), b"x").unwrap();
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, true).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        ..ContainerSetup::default()
    };
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_rootfs_isolation,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(
        sys::wexitstatus(status),
        0,
        "--no-pivot isolation check failed"
    );
    drop(sync);
}

fn t_rootfs_readonly_is_enforced() {
    let base = TempDir::new("ro");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(&rootfs_dir).unwrap();
    std::fs::write(rootfs_dir.join("crage-t008-marker"), b"x").unwrap();
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, true, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        ..ContainerSetup::default()
    };
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_rootfs_readonly,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(sys::wexitstatus(status), 0, "readonly rootfs not enforced");
    drop(sync);
}

fn entry_capabilities() -> i32 {
    let caps = match credentials::capget_current() {
        Ok(caps) => caps,
        Err(_) => return 1,
    };
    if caps.effective & (1 << 10) == 0 {
        return 2;
    }
    if caps.effective & 1 != 0 {
        return 3;
    }
    if credentials::cap_bounding_read(10) != 1 {
        return 4;
    }
    if credentials::cap_bounding_read(0) != 0 {
        return 5;
    }
    if credentials::get_no_new_privs() != 1 {
        return 6;
    }
    0
}

fn t_credentials_are_applied() {
    let ns = [Namespace {
        typ: "user".to_owned(),
        path: None,
    }];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let bit = 1u64 << 10; // CAP_NET_BIND_SERVICE
    let setup = ContainerSetup {
        credentials: Some(credentials::CredentialSetup {
            caps: credentials::CapSets {
                bounding: bit,
                effective: bit,
                permitted: bit,
                inheritable: bit,
                ambient: bit,
            },
            uid: 0,
            gid: 0,
            no_new_privs: true,
            keyring: None,
            no_new_keyring: true,
        }),
        ..ContainerSetup::default()
    };
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_capabilities,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(
        sys::wexitstatus(status),
        0,
        "credential check failed (2..6)"
    );
    drop(sync);
}

use std::sync::atomic::{AtomicU32, Ordering};

static HOST_UID: AtomicU32 = AtomicU32::new(0);
static HOST_GID: AtomicU32 = AtomicU32::new(0);

fn entry_userns_single_map() -> i32 {
    let host_uid = HOST_UID.load(Ordering::Relaxed);
    let host_gid = HOST_GID.load(Ordering::Relaxed);
    let mut buf = [0u8; 64];
    let n = read_all(b"/proc/self/uid_map\0", &mut buf);
    match parse_triple(&buf[..n]) {
        Some((0, host, 1)) if host == host_uid => {}
        _ => return 2,
    }
    let n = read_all(b"/proc/self/gid_map\0", &mut buf);
    match parse_triple(&buf[..n]) {
        Some((0, host, 1)) if host == host_gid => {}
        _ => return 3,
    }
    if host_uid != 0 {
        let n = read_all(b"/proc/self/setgroups\0", &mut buf);
        if !buf[..n].starts_with(b"deny") {
            return 4;
        }
    }
    0
}

fn entry_userns_groups() -> i32 {
    let mut groups = [0u32; 16];
    // SAFETY: `groups` is a valid writable buffer.
    let n = unsafe { sys::getgroups(groups.len() as i32, groups.as_mut_ptr()) };
    if n < 0 {
        return 2;
    }
    if groups[..n as usize].contains(&1) {
        0
    } else {
        3
    }
}

fn t_userns_single_map_denies_setgroups() {
    HOST_UID.store(unsafe { sys::geteuid() }, Ordering::SeqCst);
    HOST_GID.store(unsafe { sys::getegid() }, Ordering::SeqCst);
    let ns = [Namespace {
        typ: "user".to_owned(),
        path: None,
    }];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let setup = ContainerSetup {
        userns: Some(userns::UsernsSetup {
            skip_idmap_helpers: true,
            ..Default::default()
        }),
        ..ContainerSetup::default()
    };
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_userns_single_map,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(
        sys::wexitstatus(status),
        0,
        "userns single-map check failed"
    );
    drop(sync);
}

fn current_user_name() -> Option<String> {
    let uid = unsafe { sys::geteuid() };
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 3 && fields[2].parse::<u32>().ok() == Some(uid) {
                return Some(fields[0].to_owned());
            }
        }
    }
    let out = std::process::Command::new("id").arg("-un").output().ok()?;
    let name = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn subid_range(path: &str, name: &str) -> Option<(u32, u32)> {
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 3 && fields[0] == name {
            return Some((fields[1].parse().ok()?, fields[2].parse().ok()?));
        }
    }
    None
}

fn t_userns_helper_maps_multi_range_and_groups() {
    // Environment/helper-dependent: skip (do not fail) when the helpers cannot
    // map the requested ranges (kernel/user policy), matching the spec's
    // "skip if helpers are unavailable".
    let name = match current_user_name() {
        Some(name) => name,
        None => {
            eprintln!("skip userns multi-range: no user name");
            return;
        }
    };
    let (uid_start, uid_count) = match subid_range("/etc/subuid", &name) {
        Some(range) => range,
        None => {
            eprintln!("skip userns multi-range: no /etc/subuid range");
            return;
        }
    };
    let (gid_start, gid_count) = match subid_range("/etc/subgid", &name) {
        Some(range) => range,
        None => {
            eprintln!("skip userns multi-range: no /etc/subgid range");
            return;
        }
    };
    if uid_count < 1 || gid_count < 1 {
        eprintln!("skip userns multi-range: subid range too small");
        return;
    }
    let host_uid = unsafe { sys::geteuid() };
    let host_gid = unsafe { sys::getegid() };
    let setup = ContainerSetup {
        userns: Some(userns::UsernsSetup {
            uid_mappings: vec![
                IdMapping {
                    container_id: 0,
                    host_id: host_uid,
                    size: 1,
                },
                IdMapping {
                    container_id: 1,
                    host_id: uid_start,
                    size: 1,
                },
            ],
            gid_mappings: vec![
                IdMapping {
                    container_id: 0,
                    host_id: host_gid,
                    size: 1,
                },
                IdMapping {
                    container_id: 1,
                    host_id: gid_start,
                    size: 1,
                },
            ],
            additional_gids: vec![1],
            ..Default::default()
        }),
        ..ContainerSetup::default()
    };
    let ns = [Namespace {
        typ: "user".to_owned(),
        path: None,
    }];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let result = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_userns_groups,
    );
    let spawned = match result {
        Ok(spawned) => spawned,
        Err(e) => {
            eprintln!("skip userns multi-range: helper denied the mapping ({e})");
            return;
        }
    };
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(spawned.pid, &mut status, 0) };
    assert_eq!(r, spawned.pid);
    assert_eq!(
        sys::wexitstatus(status),
        0,
        "multi-range/groups check failed"
    );
    drop(spawned.sync);
}

const O_WRONLY: i32 = 1;
const O_CREAT: i32 = 0o100;

fn open_rw(path: &[u8]) -> i32 {
    raw_open(path, O_WRONLY | O_CREAT, 0o644)
}

fn entry_mounts() -> i32 {
    let fd = open_rw(b"/mnt/crage-mnt\0");
    if fd < 0 {
        return 2;
    }
    // SAFETY: closing the probe fd.
    unsafe {
        sys::close(fd);
    }
    let mut buf = [0u8; 64];
    let n = read_all(b"/bind\0", &mut buf);
    if &buf[..n] != b"hello" {
        return 3;
    }
    let masked = raw_open(b"/masked/secret\0", 0, 0);
    if masked >= 0 {
        // SAFETY: closing the probe fd.
        unsafe {
            sys::close(masked);
        }
        return 4;
    }
    let ro = open_rw(b"/ro/crage-ro\0");
    if ro >= 0 {
        // SAFETY: closing the probe fd.
        unsafe {
            sys::close(ro);
        }
        return 5;
    }
    0
}

/// Read `/bind` (must be `hello`) and fail to open it for writing.
fn entry_readonly_bind_probe() -> i32 {
    let mut buf = [0u8; 64];
    let n = read_all(b"/bind\0", &mut buf);
    if &buf[..n] != b"hello" {
        return 2;
    }
    let fd = open_rw(b"/bind\0");
    if fd >= 0 {
        // SAFETY: closing the fd we opened.
        unsafe {
            sys::close(fd);
        }
        return 3;
    }
    0
}

/// Rootfs must be read-only while a writable submount stays writable.
fn entry_ro_rootfs_submount() -> i32 {
    let root = open_rw(b"/crage-ro-new\0");
    if root >= 0 {
        // SAFETY: closing the fd we opened.
        unsafe {
            sys::close(root);
        }
        return 2;
    }
    let mnt = open_rw(b"/mnt/crage-rw\0");
    if mnt < 0 {
        return 3;
    }
    // SAFETY: closing the fd we opened.
    unsafe {
        sys::close(mnt);
    }
    0
}

/// K3s-style file bind: read `/etc/resolv.conf` and write through the bind.
fn entry_file_bind_probe() -> i32 {
    let mut buf = [0u8; 64];
    let n = read_all(b"/etc/resolv.conf\0", &mut buf);
    if &buf[..n] != b"nameserver 1.1.1.1\n" {
        return 2;
    }
    const O_WRONLY: i32 = 1;
    const O_TRUNC: i32 = 0o1000;
    let fd = raw_open(b"/etc/resolv.conf\0", O_WRONLY | O_TRUNC, 0);
    if fd < 0 {
        return 3;
    }
    let msg = b"container-wrote\n";
    // SAFETY: raw write from a static buffer.
    let w = unsafe { sys::write(fd, msg.as_ptr() as *const core::ffi::c_void, msg.len()) };
    // SAFETY: closing the fd we opened.
    unsafe {
        sys::close(fd);
    }
    if w != msg.len() as isize {
        return 4;
    }
    0
}

/// Read the nested and the pre-existing file destinations.
fn entry_file_destinations_probe() -> i32 {
    let mut buf = [0u8; 64];
    let n = read_all(b"/a/b/c/d.conf\0", &mut buf);
    if &buf[..n] != b"nested" {
        return 2;
    }
    let n = read_all(b"/etc/resolv.conf\0", &mut buf);
    if &buf[..n] != b"existing" {
        return 3;
    }
    0
}

/// Read a file bind created behind a relative symlinked parent.
fn entry_symlinked_parent_probe() -> i32 {
    let mut buf = [0u8; 64];
    let n = read_all(b"/var/log/app.conf\0", &mut buf);
    if &buf[..n] != b"symlinked" {
        return 2;
    }
    0
}

/// Masked file/directory probes: `/secret` is masked with `/dev/null` (opens,
/// reads EOF); `/maskdir/secret` is gone (empty tmpfs over the directory).
fn entry_masked_probe() -> i32 {
    let fd = raw_open(b"/maskdir/secret\0", 0, 0);
    if fd >= 0 {
        // SAFETY: closing the probe fd.
        unsafe {
            sys::close(fd);
        }
        return 2;
    }
    let fd = raw_open(b"/secret\0", 0, 0);
    if fd < 0 {
        return 3;
    }
    let mut buf = [0u8; 32];
    // SAFETY: raw read into a valid buffer.
    let n = unsafe { sys::read(fd, buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len()) };
    // SAFETY: closing the fd we opened.
    unsafe {
        sys::close(fd);
    }
    if n != 0 {
        return 4;
    }
    0
}

/// CB-B006: after pivot, `/sys/fs/cgroup` must be a read-only `cgroup2`
/// mount (`statfs` magic + `ST_RDONLY`). Allocation-free (stack buffer).
fn entry_cgroup2_mount_probe() -> i32 {
    let mut buf = [0u8; 128];
    // SAFETY: `buf` is large enough for `struct statfs` on the target ABIs.
    let ret = unsafe {
        sys::statfs(
            b"/sys/fs/cgroup\0".as_ptr() as *const std::os::raw::c_char,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
        )
    };
    if ret < 0 {
        return 2;
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&buf[0..8]);
    if i64::from_ne_bytes(magic) != sys::CGROUP2_SUPER_MAGIC {
        return 3;
    }
    let mut fflags = [0u8; 8];
    fflags.copy_from_slice(&buf[8..16]);
    if i64::from_ne_bytes(fflags) & 1 == 0 {
        return 4;
    }
    0
}

fn t_mounts_tmpfs_bind_masked_and_readonly() {
    let base = TempDir::new("mounts");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(rootfs_dir.join("masked")).unwrap();
    std::fs::create_dir_all(rootfs_dir.join("ro")).unwrap();
    std::fs::create_dir_all(rootfs_dir.join("mnt")).unwrap();
    std::fs::write(rootfs_dir.join("masked/secret"), b"s").unwrap();
    let hello = base.path().join("hello.txt");
    std::fs::write(&hello, b"hello").unwrap();

    let mount_list = [
        Mount {
            destination: "/mnt".to_owned(),
            typ: Some("tmpfs".to_owned()),
            source: Some("tmpfs".to_owned()),
            options: vec![
                "nosuid".to_owned(),
                "nodev".to_owned(),
                "mode=755".to_owned(),
            ],
        },
        Mount {
            destination: "/bind".to_owned(),
            typ: None,
            source: Some(hello.to_str().unwrap().to_owned()),
            options: vec!["bind".to_owned(), "ro".to_owned()],
        },
    ];
    let table =
        mounts::MountTable::new(&mount_list, &["/masked".to_owned()], &["/ro".to_owned()]).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let Spawned { pid, sync, .. } =
        spawn_init_with(&plan, Some(&setup), None, CloneStrategy::Auto, entry_mounts).unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(sys::wexitstatus(status), 0, "mounts check failed");
    drop(sync);
}

fn t_mounts_readonly_bind_keeps_source_writable() {
    let base = TempDir::new("robind");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(&rootfs_dir).unwrap();
    let hello = base.path().join("hello.txt");
    std::fs::write(&hello, b"hello").unwrap();
    let mount_list = [Mount {
        destination: "/bind".to_owned(),
        typ: None,
        source: Some(hello.to_str().unwrap().to_owned()),
        options: vec!["bind".to_owned(), "ro".to_owned()],
    }];
    let table = mounts::MountTable::new(&mount_list, &[], &[]).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_readonly_bind_probe,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(sys::wexitstatus(status), 0, "read-only bind probe failed");
    drop(sync);
    // The read-only remount must not change the source mount: the host file
    // is still writable with the same content.
    std::fs::write(&hello, b"rewritten").expect("source mount kept writable");
    assert_eq!(std::fs::read(&hello).unwrap(), b"rewritten");
}

fn t_rootfs_readonly_keeps_submount_writable() {
    let base = TempDir::new("ro-submount");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(rootfs_dir.join("mnt")).unwrap();
    std::fs::write(rootfs_dir.join("crage-ro-marker"), b"x").unwrap();
    let mount_list = [Mount {
        destination: "/mnt".to_owned(),
        typ: Some("tmpfs".to_owned()),
        source: Some("tmpfs".to_owned()),
        options: vec![
            "nosuid".to_owned(),
            "nodev".to_owned(),
            "mode=755".to_owned(),
        ],
    }];
    let table = mounts::MountTable::new(&mount_list, &[], &[]).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, true, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_ro_rootfs_submount,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(
        sys::wexitstatus(status),
        0,
        "read-only rootfs/submount probe failed"
    );
    drop(sync);
}

fn t_mounts_file_destination_creates_missing_parents() {
    // K3s pause regression: the rootfs has `/pause` but no `/etc`; the runtime
    // must create `/etc/resolv.conf` before binding.
    let base = TempDir::new("file-dest");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(&rootfs_dir).unwrap();
    std::fs::write(rootfs_dir.join("pause"), b"pause").unwrap();
    let resolv = base.path().join("resolv.conf");
    std::fs::write(&resolv, b"nameserver 1.1.1.1\n").unwrap();
    let mount_list = [Mount {
        destination: "/etc/resolv.conf".to_owned(),
        typ: None,
        source: Some(resolv.to_str().unwrap().to_owned()),
        options: vec!["bind".to_owned()],
    }];
    let table = mounts::MountTable::new(&mount_list, &[], &[]).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_file_bind_probe,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(sys::wexitstatus(status), 0, "file bind probe failed");
    drop(sync);
    // The destination file was created inside the rootfs...
    assert!(
        rootfs_dir.join("etc/resolv.conf").is_file(),
        "destination file was not created"
    );
    // ...and the write went through to the bound host source.
    assert_eq!(std::fs::read(&resolv).unwrap(), b"container-wrote\n");
}

fn t_mounts_file_destination_nested_and_existing() {
    let base = TempDir::new("file-dest2");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(rootfs_dir.join("etc")).unwrap();
    std::fs::write(rootfs_dir.join("etc/resolv.conf"), b"old").unwrap();
    let nested = base.path().join("nested.conf");
    std::fs::write(&nested, b"nested").unwrap();
    let existing = base.path().join("existing.conf");
    std::fs::write(&existing, b"existing").unwrap();
    let mount_list = [
        Mount {
            destination: "/a/b/c/d.conf".to_owned(),
            typ: None,
            source: Some(nested.to_str().unwrap().to_owned()),
            options: vec!["bind".to_owned()],
        },
        Mount {
            destination: "/etc/resolv.conf".to_owned(),
            typ: None,
            source: Some(existing.to_str().unwrap().to_owned()),
            options: vec!["bind".to_owned()],
        },
    ];
    let table = mounts::MountTable::new(&mount_list, &[], &[]).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_file_destinations_probe,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(sys::wexitstatus(status), 0, "file destination probe failed");
    drop(sync);
    assert!(
        rootfs_dir.join("a/b/c/d.conf").is_file(),
        "nested file missing"
    );
    assert!(
        rootfs_dir.join("etc/resolv.conf").is_file(),
        "pre-existing destination removed"
    );
}

fn t_mounts_file_destination_symlinked_parent() {
    let base = TempDir::new("file-dest-link");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(rootfs_dir.join("usr/var")).unwrap();
    std::os::unix::fs::symlink("usr/var", rootfs_dir.join("var")).unwrap();
    let src = base.path().join("app.conf");
    std::fs::write(&src, b"symlinked").unwrap();
    let mount_list = [Mount {
        destination: "/var/log/app.conf".to_owned(),
        typ: None,
        source: Some(src.to_str().unwrap().to_owned()),
        options: vec!["bind".to_owned()],
    }];
    let table = mounts::MountTable::new(&mount_list, &[], &[]).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_symlinked_parent_probe,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(sys::wexitstatus(status), 0, "symlinked parent probe failed");
    drop(sync);
    // Created through the relative symlink, still inside the rootfs.
    assert!(
        rootfs_dir.join("usr/var/log/app.conf").is_file(),
        "file not created through the symlinked parent"
    );
}

fn t_mounts_masked_file_and_directory() {
    // MNT-5 / CB-B005 regression: a regular-file masked path (`/proc/kcore`
    // under K3s) must be masked with `/dev/null`, not a tmpfs, while a
    // directory masked path keeps the empty tmpfs. A missing masked path is
    // skipped.
    let base = TempDir::new("masked");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(rootfs_dir.join("maskdir")).unwrap();
    std::fs::write(rootfs_dir.join("maskdir/secret"), b"dir-secret").unwrap();
    std::fs::write(rootfs_dir.join("secret"), b"file-secret").unwrap();
    let table = mounts::MountTable::new(
        &[],
        &[
            "/maskdir".to_owned(),
            "/secret".to_owned(),
            "/missing".to_owned(),
        ],
        &[],
    )
    .unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_masked_probe,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(sys::wexitstatus(status), 0, "masked path probe failed");
    drop(sync);
    // Masking must not modify the rootfs sources.
    assert_eq!(
        std::fs::read(rootfs_dir.join("secret")).unwrap(),
        b"file-secret"
    );
    assert_eq!(
        std::fs::read(rootfs_dir.join("maskdir/secret")).unwrap(),
        b"dir-secret"
    );
}

/// CB-B006 kernel verification: on a unified host the K3s workload
/// `/sys/fs/cgroup` mount (`type: "cgroup"`) must mount as read-only
/// `cgroup2`. Requires root because a fresh `cgroup2` mount is created in the
/// initial user namespace; rootless environments skip with a reason.
fn t_mounts_cgroup2_mount_on_unified_host() {
    if !matches!(
        crage::spec::detect_cgroup_mode(),
        Ok(crage::spec::CgroupMode::Unified)
    ) {
        eprintln!("skip cgroup2 mount test: host cgroup mode is not unified");
        return;
    }
    // SAFETY: `geteuid` is always safe.
    if unsafe { sys::geteuid() } != 0 {
        eprintln!(
            "skip cgroup2 mount test: requires root (uid 0); cgroup2 is mounted \
             in the initial user namespace"
        );
        return;
    }
    let base = TempDir::new("k3s-cgroup");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(rootfs_dir.join("sys/fs/cgroup")).unwrap();
    let mount_list = [Mount {
        destination: "/sys/fs/cgroup".to_owned(),
        typ: Some("cgroup".to_owned()),
        source: Some("cgroup".to_owned()),
        options: ["nosuid", "noexec", "nodev", "relatime", "ro"]
            .map(str::to_owned)
            .to_vec(),
    }];
    let table = mounts::MountTable::new(&mount_list, &[], &[]).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    // A mount namespace only (no user namespace): the mount happens in the
    // initial user namespace, as in the K3s rootful workload case.
    let ns = [Namespace {
        typ: "mount".to_owned(),
        path: None,
    }];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let Spawned { pid, sync, .. } = spawn_init_with(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_cgroup2_mount_probe,
    )
    .unwrap();
    let mut status = 0i32;
    // SAFETY: `status` is a valid out pointer.
    let r = unsafe { sys::waitpid(pid, &mut status, 0) };
    assert_eq!(r, pid);
    assert_eq!(sys::wexitstatus(status), 0, "cgroup2 mount probe failed");
    drop(sync);
}

fn t_mounts_destination_escape_is_rejected() {
    let make = |destination: &str| {
        let mount_list = [Mount {
            destination: destination.to_owned(),
            typ: None,
            source: Some("/tmp/nonexistent".to_owned()),
            options: vec!["bind".to_owned()],
        }];
        mounts::MountTable::new(&mount_list, &[], &[])
    };
    assert!(make("/../escape").is_err(), "`..` destination accepted");
    assert!(
        make("/a/../../escape").is_err(),
        "nested `..` destination accepted"
    );
    assert!(
        make("relative/path").is_err(),
        "relative destination accepted"
    );
    // Masked and read-only paths share the same confinement rule.
    assert!(mounts::MountTable::new(&[], &["/../masked".to_owned()], &[]).is_err());
    assert!(mounts::MountTable::new(&[], &[], &["/a/../../ro".to_owned()]).is_err());
}

fn t_mount_failure_is_cleaned_up() {
    let base = TempDir::new("mountfail");
    let rootfs_dir = base.path().join("rootfs");
    std::fs::create_dir_all(&rootfs_dir).unwrap();
    let mount_list = [Mount {
        destination: "/bind".to_owned(),
        typ: None,
        source: Some("/nonexistent/crage/source".to_owned()),
        options: vec!["bind".to_owned()],
    }];
    let table = mounts::MountTable::new(&mount_list, &[], &[]).unwrap();
    let rootfs_setup = rootfs::RootfsSetup::new(&rootfs_dir, false, None, false).unwrap();
    let setup = ContainerSetup {
        rootfs: Some(rootfs_setup),
        mounts: Some(table),
        ..ContainerSetup::default()
    };
    let ns = [
        Namespace {
            typ: "user".to_owned(),
            path: None,
        },
        Namespace {
            typ: "mount".to_owned(),
            path: None,
        },
    ];
    let plan = namespaces::plan(&ns, 0).unwrap();
    let mut pid = -1i32;
    let result = spawn_init_inner(
        &plan,
        Some(&setup),
        None,
        CloneStrategy::Auto,
        entry_sleep_exit,
        Some(&mut pid),
    );
    assert!(result.is_err(), "expected the mount to fail");
    assert!(pid > 0);
    assert!(wait_reaped(pid), "failed child {pid} was not cleaned up");
}

// ---------------------------------------------------------------------------
// container::tests (forking cases)
// ---------------------------------------------------------------------------

struct Fixture {
    _td: TempDir,
    bundle: std::path::PathBuf,
    config_path: std::path::PathBuf,
    run_root: std::path::PathBuf,
    id: String,
}

fn fixture(name: &str, args: &[&str]) -> Option<Fixture> {
    if !std::path::Path::new("/bin/busybox").exists() {
        eprintln!("skip: /bin/busybox not available");
        return None;
    }
    let td = TempDir::new(&format!("t011-{name}"));
    let base = td.path().to_path_buf();
    let rootfs_dir = base.join("rootfs");
    std::fs::create_dir_all(&rootfs_dir).unwrap();
    std::fs::copy("/bin/busybox", rootfs_dir.join("busybox")).unwrap();

    let args_json = args
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(",");
    let config = format!(
        r#"{{"ociVersion":"1.0.0","process":{{"terminal":false,"user":{{"uid":0,"gid":0}},"args":[{args_json}],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}},"root":{{"path":"rootfs","readonly":false}},"mounts":[],"linux":{{"namespaces":[{{"type":"user"}},{{"type":"mount"}}]}}}}"#
    );
    let config_path = base.join("config.json");
    std::fs::write(&config_path, config).unwrap();
    let run_root = base.join("run");
    Some(Fixture {
        _td: td,
        bundle: base,
        config_path,
        run_root,
        id: format!("e2e-{name}"),
    })
}

fn ctx(f: &Fixture, detach: bool) -> container::Context {
    container::context(
        f.id.clone(),
        f.bundle.clone(),
        f.config_path.clone(),
        Some(f.run_root.clone().into_os_string()),
        false,
        None,
        false,
        detach,
    )
}

fn t_lifecycle_create_state_start_wait_delete() {
    let Some(f) = fixture("lifecycle", &["/busybox", "sh", "-c", "exit 42"]) else {
        return;
    };
    let config = Config::load_file(&f.config_path).unwrap();
    let c = ctx(&f, true);
    let pid = container::create(&c, &config).unwrap();
    assert!(pid > 0);

    let dir = status::container_dir(&f.run_root, &c.id);
    assert!(dir.join(status::EXEC_FIFO).exists(), "exec.fifo missing");
    let info = liveness::state_string(
        &f.run_root,
        &c.id,
        &status::read_status(&f.run_root, &c.id).unwrap(),
    )
    .unwrap();
    assert_eq!(info.state, "created");

    container::start(&c).unwrap();
    let mut st = 0i32;
    // SAFETY: waiting on our own child.
    let r = unsafe { sys::waitpid(pid, &mut st, 0) };
    assert_eq!(r, pid);
    assert_eq!(
        sys::wexitstatus(st),
        42,
        "payload exit status not propagated"
    );

    container::delete(&c, true).unwrap();
    assert!(!dir.exists(), "state dir not removed by delete");
}

fn t_run_returns_payload_exit_code() {
    let Some(f) = fixture("run", &["/busybox", "sh", "-c", "exit 7"]) else {
        return;
    };
    let config = Config::load_file(&f.config_path).unwrap();
    let c = ctx(&f, false);
    assert_eq!(container::run(&c, &config).unwrap(), 7);
    let _ = container::delete(&c, true);
}

fn t_duplicate_create_fails_and_leaves_no_state() {
    let Some(f) = fixture("dup", &["/busybox", "true"]) else {
        return;
    };
    let config = Config::load_file(&f.config_path).unwrap();
    let c = ctx(&f, true);
    let _pid = container::create(&c, &config).unwrap();
    let err = container::create(&c, &config).unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err}");
    let _ = container::delete(&c, true);
    assert!(!status::container_dir(&f.run_root, &c.id).exists());
}

fn t_cgroup_placement_freeze_destroy() {
    let Some(f) = fixture("cgroup", &["/busybox", "true"]) else {
        return;
    };
    let config = Config::load_file(&f.config_path).unwrap();
    let c = ctx(&f, true);
    let pid = container::create(&c, &config).unwrap();

    let st = status::read_status(&f.run_root, &c.id).unwrap();
    if st.cgroup_path.is_empty() {
        eprintln!("skip cgroup test: cgroup setup was ignored (unavailable)");
        let _ = container::delete(&c, true);
        return;
    }
    let cg = cgroups::Cgroup {
        path: std::path::PathBuf::from(&st.cgroup_path),
    };
    assert!(
        cg.path.is_dir(),
        "cgroup dir missing: {}",
        cg.path.display()
    );
    assert!(
        cg.processes().unwrap().contains(&pid),
        "init pid not in cgroup.procs"
    );

    // Freeze / thaw observable via cgroup.freeze.
    cg.freeze(true).unwrap();
    assert!(cg.is_frozen().unwrap(), "cgroup did not freeze");
    cg.freeze(false).unwrap();
    assert!(!cg.is_frozen().unwrap(), "cgroup did not thaw");

    // Delete destroys the cgroup.
    container::delete(&c, true).unwrap();
    let mut gone = false;
    for _ in 0..200 {
        if !cg.path.exists() {
            gone = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(gone, "cgroup not removed by delete: {}", cg.path.display());
}

fn setup_hook_bundle(
    name: &str,
    hooks_json: &str,
) -> Option<(
    TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
)> {
    if !std::path::Path::new("/bin/busybox").exists() {
        eprintln!("skip: /bin/busybox not available");
        return None;
    }
    let td = TempDir::new(name);
    let base = td.path().to_path_buf();
    let rootfs = base.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::copy("/bin/busybox", rootfs.join("busybox")).unwrap();
    let config = format!(
        r#"{{"ociVersion":"1.0.0","process":{{"terminal":false,"user":{{"uid":0,"gid":0}},"args":["/busybox","true"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}},"root":{{"path":"rootfs","readonly":false}},"mounts":[],"hooks":{hooks_json},"linux":{{"namespaces":[{{"type":"user"}},{{"type":"mount"}}]}}}}"#
    );
    let config_path = base.join("config.json");
    std::fs::write(&config_path, config).unwrap();
    let run_root = base.join("run");
    Some((td, base, config_path, run_root))
}

fn t_hooks_fire_in_all_phases() {
    if !std::path::Path::new("/bin/busybox").exists() {
        eprintln!("skip: /bin/busybox not available");
        return;
    }
    let td = TempDir::new("t020-phases");
    let base = td.path().to_path_buf();
    let rootfs = base.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::copy("/bin/busybox", rootfs.join("busybox")).unwrap();

    let host_log = base.join("host-hooks");
    let host = host_log.display().to_string();
    let hooks = format!(
        r#"{{"prestart":[{{"path":"/bin/sh","args":["/bin/sh","-c","echo prestart >> {host}"]}}],"createRuntime":[{{"path":"/bin/sh","args":["/bin/sh","-c","echo createRuntime >> {host}"]}}],"createContainer":[{{"path":"/bin/sh","args":["/bin/sh","-c","echo createContainer >> {host}"]}}],"startContainer":[{{"path":"/busybox","args":["/busybox","sh","-c","echo startContainer >> /container-hooks"]}}],"poststart":[{{"path":"/bin/sh","args":["/bin/sh","-c","echo poststart >> {host}"]}}],"poststop":[{{"path":"/bin/sh","args":["/bin/sh","-c","echo poststop >> {host}"]}}]}}"#
    );
    let config = format!(
        r#"{{"ociVersion":"1.0.0","process":{{"terminal":false,"user":{{"uid":0,"gid":0}},"args":["/busybox","true"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}},"root":{{"path":"rootfs","readonly":false}},"mounts":[],"hooks":{hooks},"linux":{{"namespaces":[{{"type":"user"}},{{"type":"mount"}}]}}}}"#
    );
    let config_path = base.join("config.json");
    std::fs::write(&config_path, config).unwrap();
    let run_root = base.join("run");

    let c = container::context(
        "hooks-phases".to_owned(),
        base.clone(),
        config_path.clone(),
        Some(run_root.clone().into_os_string()),
        false,
        None,
        false,
        true,
    );
    let cfg = Config::load_file(&config_path).unwrap();
    let pid = container::create(&c, &cfg).unwrap();
    container::start(&c).unwrap();
    let mut st = 0i32;
    // SAFETY: reaping our own child.
    unsafe {
        sys::waitpid(pid, &mut st, 0);
    }
    container::delete(&c, true).unwrap();

    let log = std::fs::read_to_string(&host_log).unwrap_or_default();
    for phase in [
        "prestart",
        "createRuntime",
        "createContainer",
        "poststart",
        "poststop",
    ] {
        assert!(log.contains(phase), "host hooks missing {phase}: {log}");
    }
    let sc = std::fs::read_to_string(rootfs.join("container-hooks")).unwrap_or_default();
    assert!(
        sc.contains("startContainer"),
        "startContainer did not run: {sc}"
    );
}

fn t_hook_timeout_is_enforced() {
    let host = std::env::temp_dir().join(format!("crage-hook-timeout-{}", std::process::id()));
    let host = host.display().to_string();
    let hooks = format!(
        r#"{{"prestart":[{{"path":"/bin/sh","args":["/bin/sh","-c","sleep 30"],"timeout":1}}]}}"#
    );
    let Some((_td, _base, config_path, run_root)) = setup_hook_bundle("t020-timeout", &hooks)
    else {
        return;
    };
    let _ = host;
    let base = config_path.parent().unwrap().to_path_buf();
    let c = container::context(
        "hooks-timeout".to_owned(),
        base.clone(),
        config_path.clone(),
        Some(run_root.clone().into_os_string()),
        false,
        None,
        false,
        true,
    );
    let cfg = Config::load_file(&config_path).unwrap();
    let start = std::time::Instant::now();
    let err = container::create(&c, &cfg).unwrap_err();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "hook timeout not enforced"
    );
    assert!(!err.to_string().is_empty());
    assert!(
        !status::container_dir(&run_root, "hooks-timeout").exists(),
        "failed create left a state dir"
    );
}

fn t_hook_stdin_and_output_redirection() {
    if !std::path::Path::new("/bin/sh").exists() {
        eprintln!("skip: /bin/sh not available");
        return;
    }
    let td = TempDir::new("t020-stdin");
    let base = td.path().to_path_buf();
    let rootfs = base.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    if !std::path::Path::new("/bin/busybox").exists() {
        eprintln!("skip: /bin/busybox not available");
        return;
    }
    std::fs::copy("/bin/busybox", rootfs.join("busybox")).unwrap();

    let stdin_capture = base.join("stdin.json");
    let stdout_capture = base.join("hook-stdout");
    let config = format!(
        r#"{{"ociVersion":"1.0.0","process":{{"terminal":false,"user":{{"uid":0,"gid":0}},"args":["/busybox","true"],"env":["PATH=/"],"cwd":"/","noNewPrivileges":false}},"root":{{"path":"rootfs","readonly":false}},"mounts":[],"hooks":{{"prestart":[{{"path":"/bin/sh","args":["/bin/sh","-c","cat > {stdin}; echo redirected"]}}]}},"annotations":{{"run.oci.hooks.stdout":"{stdout}"}},"linux":{{"namespaces":[{{"type":"user"}},{{"type":"mount"}}]}}}}"#,
        stdin = stdin_capture.display(),
        stdout = stdout_capture.display(),
    );
    let config_path = base.join("config.json");
    std::fs::write(&config_path, config).unwrap();
    let run_root = base.join("run");
    let c = container::context(
        "hooks-stdin".to_owned(),
        base.clone(),
        config_path.clone(),
        Some(run_root.clone().into_os_string()),
        false,
        None,
        false,
        true,
    );
    let cfg = Config::load_file(&config_path).unwrap();
    let _pid = container::create(&c, &cfg).unwrap();
    let _ = container::delete(&c, true);

    // Hook stdin must be valid OCI state JSON.
    let stdin_json = std::fs::read_to_string(&stdin_capture).unwrap_or_default();
    let value = crage::json::parse(&stdin_json).expect("hook stdin is not valid JSON");
    assert_eq!(value.get("ociVersion").unwrap().as_str(), Some("1.0.0"));
    assert_eq!(value.get("id").unwrap().as_str(), Some("hooks-stdin"));
    assert_eq!(value.get("status").unwrap().as_str(), Some("created"));
    assert!(value.get("pid").is_some());

    // run.oci.hooks.stdout redirection.
    let stdout = std::fs::read_to_string(&stdout_capture).unwrap_or_default();
    assert!(
        stdout.contains("redirected"),
        "hook stdout not redirected: {stdout}"
    );
}

fn t_seccomp_blocks_syscall() {
    use crage::config::{Seccomp, SeccompSyscall};
    let sec = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        syscalls: vec![SeccompSyscall {
            names: vec!["getpid".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(sys::EPERM as u32),
            args: Vec::new(),
        }],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();

    // SAFETY: fork a child that installs the filter and probes getpid.
    let pid = unsafe { sys::fork() };
    if pid == 0 {
        if crage::seccomp::apply(&prog, crage::seccomp::flags_from_spec(&[]).unwrap()).is_err() {
            // SAFETY: child exits.
            unsafe { sys::_exit(101) }
        }
        // Probe with the raw syscall: glibc's `getpid()` wrapper returns -1
        // without setting errno, so it cannot observe `SECCOMP_RET_ERRNO`.
        // SAFETY: raw getpid (39 on x86_64) must be blocked with EPERM.
        let r = unsafe { sys::syscall(39) } as i32;
        let e = sys::errno();
        // SAFETY: child exits.
        unsafe { sys::_exit(if r == -1 && e == sys::EPERM { 0 } else { 1 }) }
    }
    let mut st = 0i32;
    // SAFETY: waiting on our own child.
    unsafe {
        sys::waitpid(pid, &mut st, 0);
    }
    assert!(
        sys::wifexited(st) && sys::wexitstatus(st) == 0,
        "seccomp filter did not block getpid with EPERM (status={st})"
    );
}

fn t_seccomp_allow_overrides_default_deny() {
    use crage::config::{Seccomp, SeccompSyscall};
    // Default deny, but explicitly allow getpid: SEC-2.
    let sec = Seccomp {
        default_action: "SCMP_ACT_ERRNO".to_owned(),
        default_errno: Some(sys::EPERM as u32),
        syscalls: vec![
            SeccompSyscall {
                names: vec!["getpid".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                args: Vec::new(),
                ..SeccompSyscall::default()
            },
            // The probe's result must be observable through `_exit`; without
            // these, a correct default-deny filter kills the test child before
            // it can report whether getpid was allowed.
            SeccompSyscall {
                names: vec!["exit".to_owned(), "exit_group".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            },
        ],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();
    let pid = unsafe { sys::fork() };
    if pid == 0 {
        if crage::seccomp::apply(&prog, crage::seccomp::flags_from_spec(&[]).unwrap()).is_err() {
            unsafe { sys::_exit(101) }
        }
        // SAFETY: raw getpid must be allowed through the filter.
        let r = unsafe { sys::syscall(39) } as i32;
        unsafe { sys::_exit(if r > 0 { 0 } else { 1 }) }
    }
    let mut st = 0i32;
    unsafe {
        sys::waitpid(pid, &mut st, 0);
    }
    assert!(
        sys::wifexited(st) && sys::wexitstatus(st) == 0,
        "per-syscall ALLOW did not override the default deny (status={st})"
    );
}

fn t_seccomp_errno_ret_respected() {
    use crage::config::{Seccomp, SeccompSyscall};
    const EACCES: i32 = 13;
    // Default allow, block getpid with errno 13: SEC-4.
    let sec = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        syscalls: vec![SeccompSyscall {
            names: vec!["getpid".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(EACCES as u32),
            args: Vec::new(),
        }],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();
    let pid = unsafe { sys::fork() };
    if pid == 0 {
        if crage::seccomp::apply(&prog, crage::seccomp::flags_from_spec(&[]).unwrap()).is_err() {
            unsafe { sys::_exit(101) }
        }
        // SAFETY: raw getpid must fail with the configured errno.
        let r = unsafe { sys::syscall(39) } as i32;
        let e = sys::errno();
        unsafe { sys::_exit(if r == -1 && e == EACCES { 0 } else { 1 }) }
    }
    let mut st = 0i32;
    unsafe {
        sys::waitpid(pid, &mut st, 0);
    }
    assert!(
        sys::wifexited(st) && sys::wexitstatus(st) == 0,
        "seccomp errnoRet was not respected (status={st})"
    );
}

fn t_seccomp_arg_filters() {
    use crage::config::{Seccomp, SeccompArg, SeccompSyscall};
    const EACCES: i32 = 13;
    const ESRCH: i32 = 3;
    // SEC-3: enforce argument comparisons on a live kernel. Kill probes use
    // signal 0 and pids above `pid_max`, so an *unfiltered* probe returns
    // `ESRCH` and a *filtered* one returns the configured `EACCES`.
    let sc = |op: &str, value: u64, value_two: u64| SeccompSyscall {
        names: vec!["kill".to_owned()],
        action: "SCMP_ACT_ERRNO".to_owned(),
        errno: Some(EACCES as u32),
        args: vec![SeccompArg {
            index: 0,
            value,
            value_two,
            op: op.to_owned(),
        }],
    };
    let sec = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        syscalls: vec![
            // EQ: pid 0x1234567 only.
            sc("SCMP_CMP_EQ", 0x1234567, 0),
            // MASKED_EQ: `value` is the mask, `valueTwo` the datum.
            sc("SCMP_CMP_MASKED_EQ", 0x7f00_0000, 0x2300_0000),
        ],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();
    let pid = unsafe { sys::fork() };
    if pid == 0 {
        if crage::seccomp::apply(&prog, crage::seccomp::flags_from_spec(&[]).unwrap()).is_err() {
            // SAFETY: child exits.
            unsafe { sys::_exit(101) }
        }
        // SAFETY: raw kill with signal 0 never delivers a signal.
        let probe = |p: i32| -> i32 { unsafe { sys::kill(p, 0) } };
        // EQ match -> EACCES.
        let r = probe(0x1234567);
        if !(r == -1 && sys::errno() == EACCES) {
            unsafe { sys::_exit(1) }
        }
        // EQ mismatch -> the syscall runs -> ESRCH.
        let r = probe(0x1234568);
        if !(r == -1 && sys::errno() == ESRCH) {
            unsafe { sys::_exit(2) }
        }
        // MASKED_EQ match (0x23456789 & 0x7f000000 == 0x23000000) -> EACCES.
        let r = probe(0x2345_6789);
        if !(r == -1 && sys::errno() == EACCES) {
            unsafe { sys::_exit(3) }
        }
        // MASKED_EQ mismatch -> the syscall runs -> ESRCH.
        let r = probe(0x2445_6789);
        if !(r == -1 && sys::errno() == ESRCH) {
            unsafe { sys::_exit(4) }
        }
        // SAFETY: child exits.
        unsafe { sys::_exit(0) }
    }
    let mut st = 0i32;
    unsafe {
        sys::waitpid(pid, &mut st, 0);
    }
    assert!(
        sys::wifexited(st) && sys::wexitstatus(st) == 0,
        "seccomp argument filters were not enforced (status={st})"
    );
}

#[cfg(target_arch = "x86_64")]
fn t_seccomp_native_ipc_argument_filter_is_enforced() {
    use crage::config::{Seccomp, SeccompArg, SeccompSyscall};

    // x86_64's direct `semget(key, nsems, semflg)` syscall.  This is not the
    // i386 `ipc` multiplexer covered by the separate i386 fixture.
    const SYS_SEMGET: i64 = 64;
    const EACCES: i32 = 13;
    const EINVAL: i32 = 22;
    const ENOSYS: i32 = 38;
    const EPERM: i32 = 1;

    // IPC_PRIVATE with a negative nsems has no side effect and Linux rejects
    // it with EINVAL.  Establish that baseline before adding our filter.  A
    // disabled SysV-IPC implementation or an outer sandbox denial cannot
    // demonstrate the allowed branch, so report that genuine limitation.
    let baseline = unsafe { sys::syscall(SYS_SEMGET, 0i64, -1i64, 0i64) };
    let baseline_errno = sys::errno();
    if baseline == -1 && matches!(baseline_errno, ENOSYS | EPERM | EACCES) {
        eprintln!(
            "skip native IPC seccomp probe: direct semget unavailable or blocked by the environment (errno={baseline_errno})"
        );
        return;
    }
    assert!(
        baseline == -1 && baseline_errno == EINVAL,
        "native semget baseline is not the expected EINVAL (result={baseline}, errno={baseline_errno})"
    );

    let sec = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        syscalls: vec![SeccompSyscall {
            names: vec!["semget".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(EACCES as u32),
            // Reject only nsems == 0.  The allowed probe below uses -1, which
            // must reach the kernel and retain its baseline EINVAL result.
            args: vec![SeccompArg {
                index: 1,
                value: 0,
                value_two: 0,
                op: "SCMP_CMP_EQ".to_owned(),
            }],
        }],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();
    let flags = crage::seccomp::flags_from_spec(&[]).unwrap();
    let pid = unsafe { sys::fork() };
    assert!(pid >= 0, "fork native IPC seccomp probe");
    if pid == 0 {
        if crage::seccomp::apply(&prog, flags).is_err() {
            unsafe { sys::_exit(101) }
        }

        // Mismatched condition: the native syscall must run and return the
        // kernel's baseline EINVAL rather than the filter's EACCES.
        let allowed = unsafe { sys::syscall(SYS_SEMGET, 0i64, -1i64, 0i64) };
        if !(allowed == -1 && sys::errno() == EINVAL) {
            unsafe { sys::_exit(1) }
        }

        // Matching condition: the filter must intercept it before the kernel
        // observes the otherwise-invalid call.
        let denied = unsafe { sys::syscall(SYS_SEMGET, 0i64, 0i64, 0i64) };
        unsafe {
            sys::_exit(if denied == -1 && sys::errno() == EACCES {
                0
            } else {
                2
            })
        }
    }
    let mut status = 0i32;
    unsafe {
        sys::waitpid(pid, &mut status, 0);
    }
    assert!(
        sys::wifexited(status) && sys::wexitstatus(status) == 0,
        "native IPC semget argument condition was not enforced (status={status})"
    );
}

#[cfg(not(target_arch = "x86_64"))]
fn t_seccomp_native_ipc_argument_filter_is_enforced() {
    eprintln!("skip native IPC seccomp probe: implemented for x86_64 direct semget only");
}

fn t_seccomp_ne_filter_is_enforced() {
    use crage::config::{Seccomp, SeccompArg, SeccompSyscall};
    const EACCES: i32 = 13;
    const ESRCH: i32 = 3;
    // This is a live-kernel regression for BPF_JA encoding.  The matching
    // value must execute (and fail with ESRCH for the nonexistent pid), while
    // every nonmatching value must receive the configured seccomp errno.
    let sec = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        syscalls: vec![SeccompSyscall {
            names: vec!["kill".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(EACCES as u32),
            args: vec![SeccompArg {
                index: 0,
                value: 0x1234_567,
                value_two: 0,
                op: "SCMP_CMP_NE".to_owned(),
            }],
        }],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();
    let pid = unsafe { sys::fork() };
    if pid == 0 {
        if crage::seccomp::apply(&prog, crage::seccomp::flags_from_spec(&[]).unwrap()).is_err() {
            unsafe { sys::_exit(101) }
        }
        // SAFETY: signal 0 never sends a signal; both pids are intentionally
        // outside the normal pid range and should otherwise report ESRCH.
        let r = unsafe { sys::kill(0x1234_567, 0) };
        if !(r == -1 && sys::errno() == ESRCH) {
            unsafe { sys::_exit(1) }
        }
        let r = unsafe { sys::kill(0x1234_568, 0) };
        unsafe {
            sys::_exit(if r == -1 && sys::errno() == EACCES {
                0
            } else {
                2
            })
        }
    }
    let mut st = 0i32;
    unsafe {
        sys::waitpid(pid, &mut st, 0);
    }
    assert!(
        sys::wifexited(st) && sys::wexitstatus(st) == 0,
        "SCMP_CMP_NE was not enforced by the live kernel (status={st})"
    );
}

fn t_seccomp_blocks_previously_unmapped_syscall() {
    use crage::config::{Seccomp, SeccompSyscall};
    const EACCES: i32 = 13;
    let sec = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        syscalls: vec![SeccompSyscall {
            names: vec!["openat2".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(EACCES as u32),
            ..SeccompSyscall::default()
        }],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();
    let pid = unsafe { sys::fork() };
    if pid == 0 {
        if crage::seccomp::apply(&prog, crage::seccomp::flags_from_spec(&[]).unwrap()).is_err() {
            unsafe { sys::_exit(101) }
        }
        // An unfiltered openat2 with a null pathname would reach the kernel and
        // fail with EFAULT.  EACCES proves the generated filter matched first.
        let r = unsafe { sys::syscall(sys::SYS_OPENAT2, sys::AT_FDCWD as i64, 0i64, 0i64, 0i64) };
        unsafe {
            sys::_exit(if r == -1 && sys::errno() == EACCES {
                0
            } else {
                1
            })
        }
    }
    let mut st = 0i32;
    unsafe {
        sys::waitpid(pid, &mut st, 0);
    }
    assert!(
        sys::wifexited(st) && sys::wexitstatus(st) == 0,
        "known syscall openat2 was not blocked by its deny rule (status={st})"
    );
}

#[cfg(target_arch = "x86_64")]
fn t_seccomp_x32_is_killed_unless_selected() {
    use crage::config::{Seccomp, SeccompSyscall};
    const EACCES: i32 = 13;
    const X32_GETPID: i64 = 0x4000_0000 | 39;

    // x32 reports the same audit architecture as x86_64. A profile which does
    // not select SCMP_ARCH_X32 must therefore inspect nr's x32 marker and kill
    // it instead of accidentally returning the native default ALLOW.
    let unselected = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&unselected, false).unwrap();
    let flags = crage::seccomp::flags_from_spec(&[]).unwrap();
    let pid = unsafe { sys::fork() };
    assert!(pid >= 0, "fork x32-unselected probe");
    if pid == 0 {
        if crage::seccomp::apply(&prog, flags).is_err() {
            unsafe { sys::_exit(101) }
        }
        // The filter runs before kernel x32 ABI dispatch, so this is observable
        // even on a host without userspace x32 support.
        unsafe {
            sys::syscall(X32_GETPID);
            sys::_exit(1)
        }
    }
    let mut status = 0i32;
    unsafe {
        sys::waitpid(pid, &mut status, 0);
    }
    assert!(
        !sys::wifexited(status) && sys::wtermsig(status) == sys::SIGSYS,
        "unselected x32 syscall bypassed the filter (status={status})"
    );

    let selected = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        architectures: vec!["SCMP_ARCH_X32".to_owned()],
        syscalls: vec![SeccompSyscall {
            names: vec!["getpid".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(EACCES as u32),
            ..SeccompSyscall::default()
        }],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&selected, false).unwrap();
    let pid = unsafe { sys::fork() };
    assert!(pid >= 0, "fork x32-selected probe");
    if pid == 0 {
        if crage::seccomp::apply(&prog, flags).is_err() {
            unsafe { sys::_exit(101) }
        }
        let r = unsafe { sys::syscall(X32_GETPID) };
        unsafe {
            sys::_exit(if r == -1 && sys::errno() == EACCES {
                0
            } else {
                2
            })
        }
    }
    let mut status = 0i32;
    unsafe {
        sys::waitpid(pid, &mut status, 0);
    }
    assert!(
        sys::wifexited(status) && sys::wexitstatus(status) == 0,
        "selected x32 syscall did not use its x32 rule block (status={status})"
    );
}

#[cfg(not(target_arch = "x86_64"))]
fn t_seccomp_x32_is_killed_unless_selected() {
    eprintln!("skip x32 seccomp probe: only applicable to x86_64");
}

#[cfg(target_arch = "x86_64")]
fn build_i386_seccomp_probe(
    dir: &std::path::Path,
    fixture: &str,
    expected_unfiltered_exit: i32,
) -> Option<std::path::PathBuf> {
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/i386_seccomp_probe.S");
    let source = source.with_file_name(fixture);
    let stem = fixture.strip_suffix(".S").unwrap_or(fixture);
    let object = dir.join(format!("{stem}.o"));
    let probe = dir.join(stem);
    let assembled = match std::process::Command::new("as")
        .args(["--32", "-o"])
        .arg(&object)
        .arg(&source)
        .status()
    {
        Ok(status) => status.success(),
        Err(error) => {
            eprintln!("skip i386 seccomp fixture `{fixture}`: cannot run assembler: {error}");
            return None;
        }
    };
    if !assembled {
        eprintln!("skip i386 seccomp fixture `{fixture}`: assembler rejected the fixture");
        return None;
    }
    let linked = match std::process::Command::new("ld")
        .args(["-m", "elf_i386", "-o"])
        .arg(&probe)
        .arg(&object)
        .status()
    {
        Ok(status) => status.success(),
        Err(error) => {
            eprintln!("skip i386 seccomp fixture `{fixture}`: cannot run linker: {error}");
            return None;
        }
    };
    if !linked {
        eprintln!("skip i386 seccomp fixture `{fixture}`: linker rejected the fixture");
        return None;
    }
    match std::process::Command::new(&probe).status() {
        Ok(status) if status.code() == Some(expected_unfiltered_exit) => Some(probe),
        Ok(status) => {
            eprintln!(
                "skip i386 seccomp fixture `{fixture}`: host cannot execute the unfiltered fixture as expected (status={status})"
            );
            None
        }
        Err(error) => {
            eprintln!("skip i386 seccomp fixture `{fixture}`: cannot execute fixture: {error}");
            None
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn t_seccomp_i386_profile_is_enforced() {
    use crage::config::{Seccomp, SeccompSyscall};
    use std::os::unix::ffi::OsStrExt;

    let td = TempDir::new("seccomp-i386");
    let Some(probe) = build_i386_seccomp_probe(td.path(), "i386_seccomp_probe.S", 2) else {
        return;
    };
    let path = std::ffi::CString::new(probe.as_os_str().as_bytes()).unwrap();
    let argv = [path.as_ptr(), std::ptr::null()];
    let flags = crage::seccomp::flags_from_spec(&[]).unwrap();

    // A real i386 binary has AUDIT_ARCH_I386. Without an explicit compat ABI
    // selection it must be killed, rather than inheriting the native profile's
    // default ALLOW action.
    let unselected = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        ..Seccomp::default()
    };
    let unselected_prog = crage::seccomp::compile(&unselected, false).unwrap();
    let pid = unsafe { sys::fork() };
    assert!(pid >= 0, "fork unselected i386 seccomp probe");
    if pid == 0 {
        if crage::seccomp::apply(&unselected_prog, flags).is_err() {
            unsafe { sys::_exit(101) }
        }
        unsafe {
            sys::execve(path.as_ptr(), argv.as_ptr(), std::ptr::null());
            sys::_exit(102)
        }
    }
    let mut status = 0i32;
    unsafe {
        sys::waitpid(pid, &mut status, 0);
    }
    assert!(
        !sys::wifexited(status) && sys::wtermsig(status) == sys::SIGSYS,
        "unselected i386 architecture bypassed the filter (status={status})"
    );

    let sec = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        architectures: vec!["SCMP_ARCH_X86".to_owned()],
        syscalls: vec![SeccompSyscall {
            // The static fixture uses the legacy i386 socketcall selector,
            // which must be covered by a `socket` rule as libseccomp does.
            names: vec!["socket".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(13),
            ..SeccompSyscall::default()
        }],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();
    let pid = unsafe { sys::fork() };
    assert!(pid >= 0, "fork i386 seccomp probe");
    if pid == 0 {
        if crage::seccomp::apply(&prog, flags).is_err() {
            unsafe { sys::_exit(101) }
        }
        unsafe {
            sys::execve(path.as_ptr(), argv.as_ptr(), std::ptr::null());
            sys::_exit(102)
        }
    }
    let mut status = 0i32;
    unsafe {
        sys::waitpid(pid, &mut status, 0);
    }
    assert!(
        sys::wifexited(status) && sys::wexitstatus(status) == 0,
        "i386 socketcall(SYS_SOCKET) was not blocked with EACCES (status={status})"
    );

    // The inverse profile must allow only socketcall(SYS_SOCKET=1). The fixture
    // exits 2 when its socket call reaches the kernel; that distinguishes this
    // from the preceding default-ALLOW deny case, where it exits 0 on EACCES.
    let sec = Seccomp {
        default_action: "SCMP_ACT_ERRNO".to_owned(),
        default_errno: Some(1),
        architectures: vec!["SCMP_ARCH_X86".to_owned()],
        syscalls: vec![
            SeccompSyscall {
                names: vec!["socket".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            },
            // Permit the x86_64 parent to exec the i386 fixture and the
            // fixture itself to exit after its socketcall result.
            SeccompSyscall {
                names: vec![
                    "execve".to_owned(),
                    "exit".to_owned(),
                    "exit_group".to_owned(),
                ],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            },
        ],
        ..Seccomp::default()
    };
    let prog = crage::seccomp::compile(&sec, false).unwrap();
    let pid = unsafe { sys::fork() };
    assert!(pid >= 0, "fork selected i386 socketcall allow probe");
    if pid == 0 {
        if crage::seccomp::apply(&prog, flags).is_err() {
            unsafe { sys::_exit(101) }
        }
        unsafe {
            sys::execve(path.as_ptr(), argv.as_ptr(), std::ptr::null());
            sys::_exit(102)
        }
    }
    let mut status = 0i32;
    unsafe {
        sys::waitpid(pid, &mut status, 0);
    }
    assert!(
        sys::wifexited(status) && sys::wexitstatus(status) == 2,
        "selected i386 socketcall(SYS_SOCKET) was not allowed (status={status})"
    );
}

#[cfg(target_arch = "x86_64")]
fn t_seccomp_i386_ipc_selectors_are_enforced() {
    use crage::config::{Seccomp, SeccompSyscall};
    use std::os::unix::ffi::OsStrExt;

    let td = TempDir::new("seccomp-i386-ipc");
    let Some(probe) = build_i386_seccomp_probe(td.path(), "i386_ipc_seccomp_probe.S", 22) else {
        return;
    };
    let path = std::ffi::CString::new(probe.as_os_str().as_bytes()).unwrap();
    let argv = [path.as_ptr(), std::ptr::null()];
    let flags = crage::seccomp::flags_from_spec(&[]).unwrap();
    let run = |sec: &Seccomp| -> i32 {
        let prog = crage::seccomp::compile(sec, false).unwrap();
        let pid = unsafe { sys::fork() };
        assert!(pid >= 0, "fork i386 IPC seccomp probe");
        if pid == 0 {
            if crage::seccomp::apply(&prog, flags).is_err() {
                unsafe { sys::_exit(101) }
            }
            unsafe {
                sys::execve(path.as_ptr(), argv.as_ptr(), std::ptr::null());
                sys::_exit(102)
            }
        }
        let mut status = 0i32;
        unsafe {
            sys::waitpid(pid, &mut status, 0);
        }
        assert!(
            sys::wifexited(status),
            "i386 IPC probe did not exit normally (status={status})"
        );
        sys::wexitstatus(status)
    };

    // The fixture invokes unversioned, version 1, and IPC_64-versioned SEMGET.
    // All must receive EACCES under default ALLOW plus a semget deny rule.
    let deny = Seccomp {
        default_action: "SCMP_ACT_ALLOW".to_owned(),
        architectures: vec!["SCMP_ARCH_X86".to_owned()],
        syscalls: vec![SeccompSyscall {
            names: vec!["semget".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(13),
            ..SeccompSyscall::default()
        }],
        ..Seccomp::default()
    };
    assert_eq!(
        run(&deny),
        13,
        "versioned i386 ipc(SEMGET) bypassed the default-ALLOW deny rule"
    );

    // Conversely, the same selector must reach the kernel under default DENY
    // when semget is explicitly allowed. The fixture reports kernel EINVAL as
    // exit 22 for its deliberately invalid semget arguments.
    let allow = Seccomp {
        default_action: "SCMP_ACT_ERRNO".to_owned(),
        default_errno: Some(13),
        architectures: vec!["SCMP_ARCH_X86".to_owned()],
        syscalls: vec![
            SeccompSyscall {
                names: vec!["semget".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            },
            SeccompSyscall {
                names: vec![
                    "execve".to_owned(),
                    "exit".to_owned(),
                    "exit_group".to_owned(),
                ],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            },
        ],
        ..Seccomp::default()
    };
    assert_eq!(
        run(&allow),
        22,
        "versioned i386 ipc(SEMGET) was not allowed under default DENY"
    );

    // A different IPC selector is not covered by the semget allow rule.
    let unrelated = Seccomp {
        default_action: "SCMP_ACT_ERRNO".to_owned(),
        default_errno: Some(13),
        architectures: vec!["SCMP_ARCH_X86".to_owned()],
        syscalls: vec![
            SeccompSyscall {
                names: vec!["semop".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            },
            SeccompSyscall {
                names: vec![
                    "execve".to_owned(),
                    "exit".to_owned(),
                    "exit_group".to_owned(),
                ],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            },
        ],
        ..Seccomp::default()
    };
    assert_eq!(
        run(&unrelated),
        13,
        "unrelated i386 IPC selector was allowed by semop's rule"
    );
}

#[cfg(not(target_arch = "x86_64"))]
fn t_seccomp_i386_profile_is_enforced() {
    eprintln!("skip i386 seccomp probe: only applicable to x86_64");
}

#[cfg(not(target_arch = "x86_64"))]
fn t_seccomp_i386_ipc_selectors_are_enforced() {
    eprintln!("skip i386 IPC seccomp probe: only applicable to x86_64");
}

fn open_host_pty_master() -> i32 {
    // SAFETY: raw open of the host ptmx.
    let fd = unsafe {
        sys::open(
            b"/dev/ptmx\0".as_ptr() as *const std::os::raw::c_char,
            sys::O_RDWR | sys::O_NOCTTY | sys::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return -1;
    }
    let zero: i32 = 0;
    // SAFETY: unlock the new pty.
    unsafe { sys::ioctl(fd, sys::TIOCSPTLCK, &zero as *const i32) };
    fd
}

fn t_terminal_winsize_copy() {
    let a = open_host_pty_master();
    let b = open_host_pty_master();
    assert!(a >= 0 && b >= 0, "cannot allocate host ptys");
    let ws = sys::WinSize {
        ws_row: 40,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    assert!(crage::terminal::set_winsize(a, &ws));
    // TTY-3: the size of one terminal propagates to the other.
    assert!(crage::terminal::copy_winsize(a, b));
    let got = crage::terminal::get_winsize(b).expect("pty has a size");
    assert_eq!((got.ws_row, got.ws_col), (40, 100));
    // SAFETY: close the ptys we opened.
    unsafe {
        sys::close(a);
        sys::close(b);
    }
}

fn t_systemd_transient_scope() {
    if !crage::systemd::session_available() {
        eprintln!("skip: no D-Bus session bus (systemd user manager unavailable)");
        return;
    }
    use crage::systemd::{scope_and_slice, PVal, SystemdManager};

    let mut child = std::process::Command::new("/bin/busybox")
        .args(["sleep", "30"])
        .spawn()
        .or_else(|_| std::process::Command::new("sleep").arg("30").spawn())
        .expect("spawn helper process");

    let id = format!("t024-{}", std::process::id());
    let (unit, slice) = scope_and_slice(&id, None, true);
    let mut mgr = SystemdManager::connect_user().expect("connect to systemd user manager");
    let _ = mgr.stop(&unit); // clean any stale unit

    mgr.start_scope(&unit, &slice, &[child.id()], None)
        .expect("StartTransientUnit");

    let path = mgr
        .unit_path(&unit)
        .expect("GetUnit")
        .expect("scope exists after start");
    let state = mgr
        .get_string_property(&path, "ActiveState")
        .expect("read ActiveState");
    assert_eq!(state, "active", "transient scope is not active");

    // CR-10: resource properties are applied to the scope.
    mgr.set_properties(
        &unit,
        &[("MemoryMax".to_string(), PVal::U64(64 * 1024 * 1024))],
    )
    .expect("SetUnitProperties");
    let got = mgr
        .get_u64_property(&path, "org.freedesktop.systemd1.Scope", "MemoryMax")
        .expect("read MemoryMax");
    assert_eq!(got, 64 * 1024 * 1024, "MemoryMax not applied");

    // Destroy stops the unit.
    mgr.stop(&unit).expect("StopUnit");
    assert!(
        mgr.unit_path(&unit).expect("GetUnit").is_none(),
        "unit still present after stop"
    );

    let _ = child.kill();
    let _ = child.wait();
}

/// The `/proc/self/fd` fallback must close arbitrary (sparse, high) descriptors
/// while preserving the keep set and stdio. Runs in a forked child (single
/// threaded harness) so it cannot disturb the test process.
fn t_fd_fallback_closes_sparse_high_fds() {
    const F_GETFD: i32 = 1;
    /// Highest descriptor the probe creates; `dup2` needs a soft limit above it.
    const HIGH_FD: u64 = 4096;
    /// Child exit code for "the environment cannot provide the required limit".
    const ENV_LIMITATION: i32 = 4;
    // SAFETY: single-threaded harness.
    let pid = unsafe { sys::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        // SAFETY: child path; raw syscalls only.
        unsafe {
            // The probe needs descriptors up to `HIGH_FD`. A default soft
            // `RLIMIT_NOFILE` of 1024 would make `dup2` fail with `EBADF` and
            // turn this into a misleading cleanup failure. Raise the soft
            // limit to the minimum required value (never above the hard limit)
            // and report an explicit environment limitation otherwise.
            let mut rl = sys::RLimit::default();
            if sys::getrlimit(sys::RLIMIT_NOFILE, &mut rl) != 0 || rl.rlim_max < HIGH_FD + 1 {
                sys::_exit(ENV_LIMITATION);
            }
            if rl.rlim_cur < HIGH_FD + 1 {
                rl.rlim_cur = HIGH_FD + 1;
                if sys::setrlimit(sys::RLIMIT_NOFILE, &rl) != 0 {
                    sys::_exit(ENV_LIMITATION);
                }
            }
            let src = sys::open(
                b"/dev/null\0".as_ptr() as *const std::os::raw::c_char,
                sys::O_RDONLY,
                0,
            );
            if src < 0 {
                sys::_exit(2);
            }
            for t in [100i32, 1024, 1025, 4096] {
                sys::dup2(src, t);
            }
            let mut keep = [1024i32];
            let ok = crage::process::close_inherited_fds_fallback(&mut keep).is_ok();
            let open = |fd: i32| sys::fcntl(fd, F_GETFD, 0) >= 0;
            let good = ok
                && !open(100)
                && open(1024)
                && !open(1025)
                && !open(4096)
                && open(0)
                && open(1)
                && open(2);
            sys::_exit(if good { 0 } else { 3 });
        }
    }
    let mut status = 0i32;
    let r = loop {
        let r = unsafe { sys::waitpid(pid, &mut status, 0) };
        if r == pid {
            break r;
        }
        if r < 0 && sys::errno() == sys::EINTR {
            continue;
        }
        break r;
    };
    assert_eq!(r, pid, "waitpid");
    if sys::wifexited(status) && sys::wexitstatus(status) == ENV_LIMITATION {
        panic!(
            "environment limitation: RLIMIT_NOFILE hard limit is below {} and cannot \
             provide the sparse high descriptors this test needs",
            HIGH_FD + 1
        );
    }
    assert!(
        sys::wifexited(status) && sys::wexitstatus(status) == 0,
        "fallback fd cleanup failed (status={status})"
    );
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------
macro_rules! run_tests {
    ($($t:ident),* $(,)?) => {{
        let mut failures = 0usize;
        $(
            print!("test {} ... ", stringify!($t));
            let _ = std::io::stdout().flush();
            match std::panic::catch_unwind(|| $t()) {
                Ok(()) => println!("ok"),
                Err(_) => {
                    println!("FAILED");
                    failures += 1;
                }
            }
        )*
        failures
    }};
}

fn main() {
    let failures = run_tests!(
        t_spawns_trivial_init_and_reports_live_pid,
        t_forced_clone_fallback_spawns,
        t_forced_clone3_spawns,
        t_user_namespace_maps_privilege_boundary,
        t_failed_child_is_cleaned_up,
        t_rootfs_pivot_isolates_and_switches_root,
        t_no_pivot_still_isolates,
        t_rootfs_readonly_is_enforced,
        t_credentials_are_applied,
        t_userns_single_map_denies_setgroups,
        t_userns_helper_maps_multi_range_and_groups,
        t_mounts_tmpfs_bind_masked_and_readonly,
        t_mounts_readonly_bind_keeps_source_writable,
        t_rootfs_readonly_keeps_submount_writable,
        t_mounts_file_destination_creates_missing_parents,
        t_mounts_file_destination_nested_and_existing,
        t_mounts_file_destination_symlinked_parent,
        t_mounts_masked_file_and_directory,
        t_mounts_cgroup2_mount_on_unified_host,
        t_mounts_destination_escape_is_rejected,
        t_mount_failure_is_cleaned_up,
        t_lifecycle_create_state_start_wait_delete,
        t_run_returns_payload_exit_code,
        t_duplicate_create_fails_and_leaves_no_state,
        t_cgroup_placement_freeze_destroy,
        t_hooks_fire_in_all_phases,
        t_hook_timeout_is_enforced,
        t_hook_stdin_and_output_redirection,
        t_seccomp_blocks_syscall,
        t_seccomp_allow_overrides_default_deny,
        t_seccomp_errno_ret_respected,
        t_seccomp_arg_filters,
        t_seccomp_native_ipc_argument_filter_is_enforced,
        t_seccomp_ne_filter_is_enforced,
        t_seccomp_blocks_previously_unmapped_syscall,
        t_seccomp_x32_is_killed_unless_selected,
        t_seccomp_i386_profile_is_enforced,
        t_seccomp_i386_ipc_selectors_are_enforced,
        t_terminal_winsize_copy,
        t_systemd_transient_scope,
        t_fd_fallback_closes_sparse_high_fds,
    );
    if failures > 0 {
        eprintln!("{failures} engine test(s) failed");
        std::process::exit(1);
    }
    println!("all engine tests passed");
}

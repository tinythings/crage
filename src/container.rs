//! Container lifecycle engine: `create`, `start`, `run`, `kill`, `delete`.
//!
//! Spec: `../spec/subsystems/lifecycle.md`, `../spec/ARCHITECTURE.md` §3,
//! `../spec/STATE_MACHINE.md`. This is the first working OCI lifecycle: the
//! init completes setup, blocks on `exec.fifo` (`created`), `start` unblocks it
//! (`running`), and the payload is `execve`d.
//!
//! Simplifications vs. crun 1.30.1 (recorded as gaps, not verified behavior):
//! the first sync socket's four barriers are replaced by the second socket's
//! setup handshake; `create`/`run` do not fork the CLI; cgroups, hooks, terminal
//! and supervision are absent (T012/T014/T016/T020).

#![allow(dead_code)]

use crate::config::Config;
use crate::error::{CrageError, Result};
use crate::liveness;
use crate::log;
use crate::namespaces;
use crate::process::{spawn_init_with, CloneStrategy, ContainerSetup};
use crate::status::{self, Status};
use crate::{cgroups, credentials, mounts, rootfs, sys, userns};
use std::ffi::{CString, OsStr};
use std::os::fd::AsRawFd;
use std::os::raw::c_char;
use std::path::{Path, PathBuf};

/// Pre-computed init payload (built in the parent, `execve`d after pivot).
pub struct InitSpec {
    exec: CString,
    cwd: CString,
    exec_fifo: CString,
    /// Absolute bundle path (hook working directory).
    pub bundle: CString,
    /// Hooks that run in-container after mounts, before the final pivot (T020).
    pub create_container_hooks: Vec<crate::hooks::Hook>,
    /// Hooks that run in-container after the fifo release, before exec (T020).
    pub start_container_hooks: Vec<crate::hooks::Hook>,
    // CString buffers kept alive so the pointer arrays stay valid.
    _args: Vec<CString>,
    argv: Vec<*const c_char>,
    _envs: Vec<CString>,
    envp: Vec<*const c_char>,
}

impl InitSpec {
    /// Build from the OCI `process` block and the state-dir `exec.fifo` path.
    pub fn new(
        args: &[String],
        env: &[String],
        cwd: &str,
        exec_fifo: &Path,
        bundle: &Path,
        create_container_hooks: Vec<crate::hooks::Hook>,
        start_container_hooks: Vec<crate::hooks::Hook>,
    ) -> Result<InitSpec> {
        if args.is_empty() {
            return Err(CrageError::new(0, "executable path not specified"));
        }
        let exec = CString::new(args[0].as_bytes())
            .map_err(|_| CrageError::new(0, "argv[0] contains NUL"))?;
        let cwd =
            CString::new(cwd.as_bytes()).map_err(|_| CrageError::new(0, "cwd contains NUL"))?;
        let exec_fifo = CString::new(exec_fifo.as_os_str().as_encoded_bytes())
            .map_err(|_| CrageError::new(0, "exec.fifo path contains NUL"))?;
        let bundle = CString::new(bundle.as_os_str().as_encoded_bytes())
            .map_err(|_| CrageError::new(0, "bundle path contains NUL"))?;

        let args_c: Vec<CString> = args
            .iter()
            .map(|a| CString::new(a.as_bytes()).unwrap_or_default())
            .collect();
        let mut argv: Vec<*const c_char> = args_c.iter().map(|c| c.as_ptr()).collect();
        argv.push(std::ptr::null());

        let envs_c: Vec<CString> = env
            .iter()
            .map(|e| CString::new(e.as_bytes()).unwrap_or_default())
            .collect();
        let mut envp: Vec<*const c_char> = envs_c.iter().map(|c| c.as_ptr()).collect();
        envp.push(std::ptr::null());

        Ok(InitSpec {
            exec,
            cwd,
            exec_fifo,
            bundle,
            create_container_hooks,
            start_container_hooks,
            _args: args_c,
            argv,
            _envs: envs_c,
            envp,
        })
    }

    pub fn exec_fifo(&self) -> &CString {
        &self.exec_fifo
    }

    /// The child blocks on `fifo_fd` until `start`, runs `startContainer` hooks,
    /// then `execve`s the payload. Never returns. `dev_null_fd` is a pre-opened
    /// host `/dev/null` used to detach std streams.
    pub fn run(&self, fifo_fd: i32, dev_null_fd: i32, state: &[u8]) -> ! {
        // Detach std streams before blocking so the runtime CLI's pipes are
        // released while the container is `created` (no container devices yet).
        // SAFETY: raw dup2/close.
        unsafe {
            if dev_null_fd >= 0 {
                sys::dup2(dev_null_fd, 0);
                sys::dup2(dev_null_fd, 1);
                sys::dup2(dev_null_fd, 2);
                if dev_null_fd > 2 {
                    sys::close(dev_null_fd);
                }
            }
        }

        // Wait for `start` to write the fifo (poll avoids a busy loop).
        let mut pfd = sys::PollFd {
            fd: fifo_fd,
            events: sys::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: `pfd` is a valid single-element pollfd array.
            let r = unsafe { sys::poll(&mut pfd, 1, -1) };
            if r > 0 {
                break;
            }
            if r < 0 && sys::errno() == sys::EINTR {
                continue;
            }
            // SAFETY: child exits with the conventional "not found" code.
            unsafe { sys::_exit(127) }
        }
        let mut byte = [0u8; 1];
        // SAFETY: raw read.
        unsafe {
            sys::read(fifo_fd, byte.as_mut_ptr() as *mut core::ffi::c_void, 1);
            sys::close(fifo_fd);
        }

        // `startContainer` hooks run in-container after the fifo release, before
        // exec (`hooks.md` §7.1).
        if !self.start_container_hooks.is_empty() {
            if crate::hooks::run_child_all(&self.start_container_hooks, state, &self.bundle)
                .is_err()
            {
                // SAFETY: in-container hook failure aborts the init.
                unsafe { sys::_exit(1) }
            }
        }

        // SAFETY: `cwd`/`exec`/pointer arrays are valid COW memory; std streams
        // were redirected above.
        unsafe {
            sys::chdir(self.cwd.as_ptr());
            sys::execve(self.exec.as_ptr(), self.argv.as_ptr(), self.envp.as_ptr());
            sys::_exit(127)
        }
    }
}

/// Per-invocation lifecycle context.
pub struct Context {
    pub id: String,
    pub bundle: PathBuf,
    pub config_path: PathBuf,
    pub root: Option<std::ffi::OsString>,
    pub no_pivot: bool,
    pub pid_file: Option<PathBuf>,
    pub keep: bool,
    pub detach: bool,
    /// `--console-socket` for `process.terminal` containers (T016).
    pub console_socket: Option<PathBuf>,
}

impl Context {
    fn run_dir(&self) -> PathBuf {
        status::resolve_run_dir(self.root.as_deref())
    }
}

fn now_string() -> String {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs().to_string(),
        Err(_) => "0".to_owned(),
    }
}

fn resolve_rootfs(bundle: &Path, config: &Config) -> Result<PathBuf> {
    let root = config
        .root
        .as_ref()
        .ok_or_else(|| CrageError::new(0, "invalid config file, no `root` block specified"))?;
    let path = Path::new(&root.path);
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        bundle.join(path)
    })
}

/// Build the child [`ContainerSetup`] from the config.
pub fn build_setup(
    config: &Config,
    bundle: &Path,
    rootfs_path: &Path,
    no_pivot: bool,
    exec_fifo: &Path,
) -> Result<ContainerSetup> {
    let process = config
        .process
        .as_ref()
        .ok_or_else(|| CrageError::new(0, "block `process` not found"))?;

    let propagation = config
        .linux
        .as_ref()
        .and_then(|l| l.rootfs_propagation.as_deref());
    let rootfs_setup = rootfs::RootfsSetup::new(
        rootfs_path,
        config.root.as_ref().map(|r| r.readonly).unwrap_or(false),
        propagation,
        no_pivot,
    )?;

    let (masked, readonly) = match &config.linux {
        Some(l) => (l.masked_paths.clone(), l.readonly_paths.clone()),
        None => (Vec::new(), Vec::new()),
    };
    let mount_table =
        mounts::MountTable::new(config.mounts.as_deref().unwrap_or(&[]), &masked, &readonly)?;

    let caps = credentials::parse_capabilities(&process.capabilities)?;
    let credentials = credentials::CredentialSetup {
        caps,
        uid: process.user.uid,
        gid: process.user.gid,
        no_new_privs: process.no_new_privileges,
        keyring: None,
        no_new_keyring: false,
    };

    let linux = config.linux.clone().unwrap_or_default();
    let userns = userns::UsernsSetup {
        uid_mappings: linux.uid_mappings.clone(),
        gid_mappings: linux.gid_mappings.clone(),
        container_uid: process.user.uid,
        container_gid: process.user.gid,
        additional_gids: process.user.additional_gids.clone(),
        keep_original_groups: config
            .annotation("run.oci.keep_original_groups")
            .map(str::to_owned),
        skip_idmap_helpers: false,
    };

    let create_container_hooks = crate::hooks::build_all(&config.hooks.create_container)?;
    let start_container_hooks = crate::hooks::build_all(&config.hooks.start_container)?;
    let init = InitSpec::new(
        &process.args,
        &process.env,
        &process.cwd,
        exec_fifo,
        bundle,
        create_container_hooks,
        start_container_hooks,
    )?;

    let strict_unknown = config
        .annotation("run.oci.seccomp_fail_unknown_syscall")
        .is_some();
    let (seccomp, seccomp_flags) = match config.linux.as_ref().and_then(|l| l.seccomp.as_ref()) {
        Some(sec) => (
            Some(crate::seccomp::compile(sec, strict_unknown)?),
            crate::seccomp::flags_from_spec(&sec.flags)?,
        ),
        None => (None, 0),
    };

    Ok(ContainerSetup {
        rootfs: Some(rootfs_setup),
        credentials: Some(credentials),
        userns: Some(userns),
        mounts: Some(mount_table),
        init: Some(init),
        sync_fd: None,
        seccomp,
        seccomp_flags,
        terminal: None,
    })
}

fn dummy_entry() -> i32 {
    0
}

/// Removes a partially-created state directory unless disarmed.
struct StateDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StateDirGuard {
    fn new(path: PathBuf) -> StateDirGuard {
        StateDirGuard { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StateDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Destroys the container cgroup unless disarmed.
struct CgroupGuard {
    cgroup: Option<cgroups::Cgroup>,
    armed: bool,
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Some(cgroup) = &self.cgroup {
                let _ = cgroup.destroy();
            }
        }
    }
}

/// Create the container cgroup **before** `clone` and open its `O_PATH` dirfd,
/// so `clone3(CLONE_INTO_CGROUP)` can place the init in it at birth (spec
/// `process-creation.md` §7.2) — avoiding the post-clone `cgroup.procs`
/// migration. Used only on the direct-placement path; the default path uses
/// [`setup_cgroup`] after `clone`. Honors the rootless ignore policy; returns
/// the cgroup (if any) and the dirfd to pass to `spawn_init_with`.
fn prepare_cgroup(
    config: &Config,
    id: &str,
) -> Result<(Option<cgroups::Cgroup>, Option<std::os::fd::RawFd>)> {
    let cgroups_path = config
        .linux
        .as_ref()
        .and_then(|l| l.cgroups_path.as_deref());
    let cgroup =
        match cgroups::mode().and_then(|mode| cgroups::Cgroup::create(cgroups_path, id, mode)) {
            Ok(cgroup) => cgroup,
            Err(e) => {
                if cgroups::Cgroup::can_ignore_errors(cgroups_path) {
                    log::warning(format_args!("cgroup setup skipped: {e}"));
                    return Ok((None, None));
                }
                return Err(e);
            }
        };
    let dirfd = match cgroup.open_dirfd() {
        Ok(fd) => Some(fd),
        Err(e) => {
            log::warning(format_args!(
                "cgroup dirfd unavailable; init will be moved after clone: {e}"
            ));
            None
        }
    };
    Ok((Some(cgroup), dirfd))
}

/// Create the container cgroup **after** `clone` (the previously-verified
/// ordering; no direct placement). The caller moves the init into it via
/// [`enter_cgroup_fallback`]. Honors the rootless ignore policy.
fn setup_cgroup(config: &Config, id: &str) -> Result<Option<cgroups::Cgroup>> {
    let cgroups_path = config
        .linux
        .as_ref()
        .and_then(|l| l.cgroups_path.as_deref());
    match cgroups::mode().and_then(|mode| cgroups::Cgroup::create(cgroups_path, id, mode)) {
        Ok(cgroup) => Ok(Some(cgroup)),
        Err(e) if cgroups::Cgroup::can_ignore_errors(cgroups_path) => {
            log::warning(format_args!("cgroup setup skipped: {e}"));
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Fallback when `CLONE_INTO_CGROUP` was not used: move the init into the
/// cgroup (`cgroup.procs`). Kills the init on a non-ignorable failure.
fn enter_cgroup_fallback(config: &Config, cgroup: &cgroups::Cgroup, pid: i32) -> Result<()> {
    let cgroups_path = config
        .linux
        .as_ref()
        .and_then(|l| l.cgroups_path.as_deref());
    if let Err(e) = cgroup.enter(pid) {
        if cgroups::Cgroup::can_ignore_errors(cgroups_path) {
            log::warning(format_args!("cgroup enter skipped: {e}"));
            return Ok(());
        }
        // SAFETY: best-effort kill + reap of the freshly-created init.
        unsafe {
            sys::kill(pid, sys::SIGKILL);
            let mut status = 0i32;
            sys::waitpid(pid, &mut status, 0);
        }
        return Err(e);
    }
    Ok(())
}

/// Closes an owned raw fd on drop.
struct FdGuard(i32);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: closing an fd we own.
            unsafe {
                sys::close(self.0);
            }
        }
    }
}

/// Kill and reap a container init (best effort).
fn kill_init(pid: i32) {
    // SAFETY: best-effort kill + reap of a child/descendant.
    unsafe {
        sys::kill(pid, sys::SIGKILL);
        let mut status = 0i32;
        sys::waitpid(pid, &mut status, 0);
    }
}

/// B004 host side: rendezvous with the init between mounts and final pivot,
/// run `prestart`/`createRuntime` hooks, then wait for setup completion.
fn host_prestart_sync(
    ctx: &Context,
    config: &Config,
    fd: i32,
    pid: i32,
    rootfs: &Path,
) -> Result<()> {
    // 1. The init reports mounts are ready (host fs still reachable).
    crate::process::sync_expect(fd)?;

    // 2. Build the OCI state JSON (status `created`).
    let state = crate::hooks::state_json(
        &ctx.id,
        pid,
        &rootfs.display().to_string(),
        &ctx.bundle.display().to_string(),
        "created",
        config.annotations(),
    );

    // 3. Host hooks.
    let out = FdGuard(crate::hooks::open_output(
        config.annotation("run.oci.hooks.stdout"),
    )?);
    let err = FdGuard(crate::hooks::open_output(
        config.annotation("run.oci.hooks.stderr"),
    )?);
    let cwd = CString::new(ctx.bundle.as_os_str().as_encoded_bytes())
        .map_err(|_| CrageError::new(0, "bundle path contains NUL"))?;
    let prestart = crate::hooks::build_all(&config.hooks.prestart)?;
    let create_runtime = crate::hooks::build_all(&config.hooks.create_runtime)?;
    crate::hooks::run_host_all(&prestart, state.as_bytes(), &cwd, out.0, err.0, false)?;
    crate::hooks::run_host_all(&create_runtime, state.as_bytes(), &cwd, out.0, err.0, false)?;

    // 4. Tell the init to continue, delivering the state JSON for its hooks.
    crate::process::sync_send_state(fd, state.as_bytes())?;
    // 5. Wait until all setup (pivot, groups, credentials) has completed.
    crate::process::sync_expect(fd)?;
    Ok(())
}

/// Build the state JSON for a host hook at `status`.
fn host_hook_state(
    ctx: &Context,
    config: &Config,
    pid: i32,
    rootfs: &Path,
    status: &str,
) -> String {
    crate::hooks::state_json(
        &ctx.id,
        pid,
        &rootfs.display().to_string(),
        &ctx.bundle.display().to_string(),
        status,
        config.annotations(),
    )
}

/// `create`: set up state, spawn the init, publish the status; the init blocks
/// on `exec.fifo` (state `created`). Returns the init host pid.
pub fn create(ctx: &Context, config: &Config) -> Result<i32> {
    let (pid, master) = create_inner(ctx, config)?;
    if let Some(master) = master {
        // The `create` command always detaches and requires a console socket,
        // so no master should reach here; avoid leaking it if it does.
        // SAFETY: closing an fd we own.
        unsafe { sys::close(master) };
    }
    Ok(pid)
}

fn create_inner(ctx: &Context, config: &Config) -> Result<(i32, Option<i32>)> {
    config.validate_for_create(false)?;
    status::validate_id(&ctx.id)?;
    crate::timing::mark("create_begin");

    let terminal = config.process.as_ref().map(|p| p.terminal).unwrap_or(false);
    if terminal && ctx.detach && ctx.console_socket.is_none() {
        return Err(CrageError::new(
            0,
            "process.terminal requires --console-socket when detaching",
        ));
    }

    let run_dir = ctx.run_dir();
    status::ensure_run_dir(&run_dir)?;
    let dir = status::container_dir(&run_dir, &ctx.id);
    if dir.exists() {
        return Err(CrageError::new(
            0,
            format!("container `{}` already exists", ctx.id),
        ));
    }
    std::fs::create_dir(&dir).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot create state directory for `{}`", ctx.id),
        )
    })?;
    // Any failure from here on removes the partial state directory.
    let mut guard = StateDirGuard::new(dir.clone());

    // Copy the config verbatim into the state dir.
    let raw = std::fs::read(&ctx.config_path).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot read `{}`", ctx.config_path.display()),
        )
    })?;
    std::fs::write(dir.join(status::CONFIG_FILE), raw)
        .map_err(|e| CrageError::new(e.raw_os_error().unwrap_or(0), "cannot copy config file"))?;

    // Create the exec fifo before the init can open it.
    let fifo = status::exec_fifo_path(&run_dir, &ctx.id);
    drop(status::create_exec_fifo(&run_dir, &ctx.id)?);

    let rootfs_path = resolve_rootfs(&ctx.bundle, config)?;
    let (c1_host, c1_child) = crate::process::sync_socketpair()?;
    let c1_host_fd = c1_host.as_raw_fd();
    let mut setup = build_setup(config, &ctx.bundle, &rootfs_path, ctx.no_pivot, &fifo)?;
    setup.sync_fd = Some(c1_child.as_raw_fd());

    // Terminal (T016): a dedicated socketpair carries the PTY master from the
    // init to the host (`terminal-io.md` §7.1).
    let (term_host, term_child) = if terminal {
        let (h, c) = crate::process::sync_socketpair()?;
        setup.terminal = Some(crate::process::TerminalSetup {
            pass_fd: c.as_raw_fd(),
        });
        (Some(h), Some(c))
    } else {
        (None, None)
    };

    let plan = namespaces::plan(
        config
            .linux
            .as_ref()
            .map(|l| l.namespaces.as_slice())
            .unwrap_or(&[]),
        unsafe { sys::geteuid() },
    )?;

    // Prefer `clone3(CLONE_INTO_CGROUP)` direct placement when the detected
    // cgroup-v2 state permits it: the cgroup must be creatable and its `O_PATH`
    // dirfd openable from the invoking context (delegation). The support probe
    // is behavioral — no distro or kernel-version checks:
    //   - cgroup create failure follows the existing ignore policy (rootless
    //     without `cgroupsPath`) or fails closed;
    //   - a missing dirfd falls back to the post-clone `cgroup.procs` move;
    //   - a `clone3`/`CLONE_INTO_CGROUP` error falls back to `clone(2)` and the
    //     post-clone move (`clone_process`); the fallback only *retries* on the
    //     migration path — it does not repair post-clone mapping/placement
    //     failures.
    // Historical context: a full benchmark once reproduced an intermittent
    // `write /proc/<pid>/setgroups: EPERM` with direct placement
    // (`tasks/REGRESSIONS.md` R005/R007). The exact trigger remains
    // unidentified; the heavily polluted cgroup subtree observed then is fixed
    // (R006) and the condition has not reproduced since under the mixed-runtime
    // benchmark or concurrent stress. T028 stays DIAGNOSED for this residual
    // risk.
    //
    // `CRAGE_NO_CINTO=1` disables direct placement (diagnostics / operational
    // rollback); direct placement is otherwise preferred.
    let use_cinto = std::env::var_os("CRAGE_NO_CINTO").is_none();

    // Direct placement needs the cgroup dirfd before `clone`; the default path
    // creates the cgroup after `clone` (`setup_cgroup`), its T027 ordering.
    let (cgroup, cgroup_fd) = if use_cinto {
        prepare_cgroup(config, &ctx.id)?
    } else {
        (None, None)
    };
    if use_cinto {
        crate::timing::mark("cgroup_mkdir");
    }
    // Own the cgroup immediately so any failure below — including a failed
    // spawn — destroys it via the guard and cannot leak it.
    let mut cgroup_guard = CgroupGuard {
        cgroup,
        armed: true,
    };

    let spawned = match spawn_init_with(
        &plan,
        Some(&setup),
        cgroup_fd,
        CloneStrategy::Auto,
        dummy_entry,
    ) {
        Ok(spawned) => spawned,
        Err(e) => {
            if let Some(fd) = cgroup_fd {
                // SAFETY: closing the cgroup dirfd we opened.
                unsafe { sys::close(fd) };
            }
            // `cgroup_guard` drops here and destroys the prepared cgroup.
            return Err(e);
        }
    };
    if let Some(fd) = cgroup_fd {
        // SAFETY: closing the cgroup dirfd we opened.
        unsafe { sys::close(fd) };
    }
    drop(c1_child);
    drop(term_child);
    let pid = spawned.pid;
    crate::timing::mark("create_spawn");

    if use_cinto {
        // If direct placement was not applied, move the init into the cgroup.
        if let Some(cg) = cgroup_guard.cgroup.as_ref() {
            if !spawned.cgroup_applied {
                enter_cgroup_fallback(config, cg, pid)?;
            }
        }
    } else {
        // Default: create + enter the cgroup after `clone` (T027 ordering).
        cgroup_guard.cgroup = setup_cgroup(config, &ctx.id)?;
        crate::timing::mark("cgroup_mkdir");
        if let Some(cg) = cgroup_guard.cgroup.as_ref() {
            enter_cgroup_fallback(config, cg, pid)?;
        }
    }
    crate::timing::mark("cgroup_enter");
    let cgroup_path = cgroup_guard
        .cgroup
        .as_ref()
        .map(|c| c.path.display().to_string())
        .unwrap_or_default();

    // B004: mount-ready/setup-done rendezvous and host hooks (`prestart`,
    // `createRuntime`) before publishing status.
    if let Err(e) = host_prestart_sync(ctx, config, c1_host_fd, pid, &rootfs_path) {
        kill_init(pid);
        return Err(e);
    }
    crate::timing::mark("create_sync");
    drop(c1_host);

    // Terminal (T016): receive the PTY master from the init, then either hand
    // it to the console socket (detached / socket provided) or return it to a
    // foreground `run` for pumping.
    let mut master = None;
    if let Some(host) = term_host.as_ref() {
        let mut buf = [(0u32, -1i32); 1];
        let n = match crate::process::recv_fd_set(host.as_raw_fd(), &mut buf) {
            Ok(n) if n == 1 && buf[0].1 >= 0 => n,
            Ok(_) => {
                kill_init(pid);
                return Err(CrageError::new(0, "init did not deliver a PTY master"));
            }
            Err(e) => {
                kill_init(pid);
                return Err(CrageError::new(e, "cannot receive PTY master from init"));
            }
        };
        let _ = n;
        let m = buf[0].1;
        // Carry the host terminal's initial window size into the container.
        crate::terminal::copy_winsize(0, m);
        if let Some(path) = &ctx.console_socket {
            let path = path
                .to_str()
                .ok_or_else(|| CrageError::new(0, "console socket path is not valid UTF-8"))?;
            let sock = crate::terminal::connect_console_socket(path)?;
            let result = crate::terminal::send_master(sock, m);
            // SAFETY: close the console socket and our master copy.
            unsafe {
                sys::close(sock);
                sys::close(m);
            }
            if let Err(e) = result {
                kill_init(pid);
                return Err(e);
            }
        } else {
            master = Some(m);
        }
    }

    let start_time = liveness::read_pid_stat(pid)
        .map(|s| s.start_time)
        .unwrap_or(0);
    let st = Status {
        pid,
        process_start_time: start_time,
        cgroup_path,
        scope: String::new(),
        rootfs: rootfs_path.display().to_string(),
        systemd_cgroup: false,
        bundle: ctx.bundle.display().to_string(),
        created: now_string(),
        owner: None,
        detached: ctx.detach,
        external_descriptors: None,
    };
    status::write_status(&run_dir, &ctx.id, &st)?;
    crate::timing::mark("create_status");
    if let Some(pid_file) = &ctx.pid_file {
        status::write_pid_file(pid_file, pid)?;
    }
    cgroup_guard.armed = false;
    guard.disarm();
    log::debug(format_args!("created container `{}` pid {pid}", ctx.id));
    crate::timing::mark("create_end");
    Ok((pid, master))
}

/// `start`: unblock the init by writing `exec.fifo`, then run `poststart`.
pub fn start(ctx: &Context) -> Result<()> {
    let run_dir = ctx.run_dir();
    let st = status::read_status(&run_dir, &ctx.id)?;
    if !liveness::is_container_running(st.pid, st.process_start_time)? {
        return Err(CrageError::new(0, "container is not running"));
    }
    if !status::has_exec_fifo(&run_dir, &ctx.id)? {
        return Err(CrageError::new(0, "container is not in `created` state"));
    }
    status::write_exec_fifo(&run_dir, &ctx.id)?;

    // `poststart` (host, status `running`).
    if let Ok(config) = Config::load_file(&run_dir.join(&ctx.id).join(status::CONFIG_FILE)) {
        if !config.hooks.poststart.is_empty() {
            let state = host_hook_state(ctx, &config, st.pid, Path::new(&st.rootfs), "running");
            let out = FdGuard(crate::hooks::open_output(
                config.annotation("run.oci.hooks.stdout"),
            )?);
            let err = FdGuard(crate::hooks::open_output(
                config.annotation("run.oci.hooks.stderr"),
            )?);
            let cwd = CString::new(ctx.bundle.as_os_str().as_encoded_bytes())
                .map_err(|_| CrageError::new(0, "bundle path contains NUL"))?;
            let hooks = crate::hooks::build_all(&config.hooks.poststart)?;
            crate::hooks::run_host_all(&hooks, state.as_bytes(), &cwd, out.0, err.0, false)?;
        }
    }
    Ok(())
}

/// `run`: create + start; foreground waits and returns the payload exit status.
pub fn run(ctx: &Context, config: &Config) -> Result<i32> {
    crate::timing::mark("run_begin");
    // Become a subreaper *before* creating so a `must_fork` PID-namespace
    // grandchild is reparented to us and can be reaped here.
    crate::signals::set_subreaper();

    let (pid, master) = create_inner(ctx, config)?;
    crate::timing::mark("run_after_create");
    if let Err(e) = start(ctx) {
        if let Some(m) = master {
            // SAFETY: closing an fd we own.
            unsafe { sys::close(m) };
        }
        let run_dir = ctx.run_dir();
        let _ = std::fs::remove_dir_all(status::container_dir(&run_dir, &ctx.id));
        return Err(e);
    }
    crate::timing::mark("run_after_start");
    if ctx.detach {
        return Ok(0);
    }

    // Foreground supervision (`signals-supervision.md`): forward host signals
    // to the init and capture its exit status.
    crate::signals::install(pid);

    // Terminal pump mode: the runtime owns the PTY master and proxies stdio.
    if let Some(master) = master {
        let result = crate::terminal::supervise(master, pid);
        // SAFETY: the pump owned the master; close it after.
        unsafe { sys::close(master) };
        // Reap any remaining descendants (subreaper) until there are none left.
        loop {
            let mut status = 0i32;
            // SAFETY: non-blocking reap.
            let r = unsafe { sys::waitpid(-1, &mut status, sys::WNOHANG) };
            if r <= 0 {
                break;
            }
        }
        crate::signals::restore();
        return result;
    }

    // The init is a direct child, or a reparented grandchild when a PID
    // namespace forced a `must_fork`; wait for any descendant and match `pid`.
    let mut main_status = None;
    loop {
        let mut status = 0i32;
        // SAFETY: reaping our own children/descendants.
        let r = unsafe { sys::waitpid(-1, &mut status, 0) };
        if r > 0 {
            if r == pid {
                main_status = Some(status);
                break;
            }
            continue;
        }
        if r < 0 && sys::errno() == sys::EINTR {
            continue;
        }
        break;
    }

    // Reap any remaining descendants (subreaper) until there are none left.
    loop {
        let mut status = 0i32;
        // SAFETY: non-blocking reap.
        let r = unsafe { sys::waitpid(-1, &mut status, sys::WNOHANG) };
        if r <= 0 {
            break;
        }
    }
    crate::signals::restore();
    crate::timing::mark("run_after_wait");
    Ok(main_status.map(crate::signals::exit_code).unwrap_or(1))
}

/// Parse a signal argument (`str2sig` subset). Defaults to `SIGTERM`.
pub fn parse_signal(name: &str) -> Result<i32> {
    let upper = name.trim().to_ascii_uppercase();
    let value = match upper.as_str() {
        "SIGTERM" | "TERM" => 15,
        "SIGKILL" | "KILL" => 9,
        "SIGINT" | "INT" => 2,
        "SIGHUP" | "HUP" => 1,
        "SIGQUIT" | "QUIT" => 3,
        "SIGUSR1" | "USR1" => 10,
        "SIGUSR2" | "USR2" => 12,
        "SIGSTOP" | "STOP" => 19,
        "SIGCONT" | "CONT" => 18,
        _ => {
            return upper
                .parse::<i32>()
                .map_err(|_| CrageError::new(0, format!("invalid signal `{name}`")))
        }
    };
    Ok(value)
}

/// `kill`: signal the container init.
pub fn kill(ctx: &Context, signal: i32) -> Result<()> {
    let run_dir = ctx.run_dir();
    let st = status::read_status(&run_dir, &ctx.id)?;
    // SAFETY: raw signal.
    if unsafe { sys::kill(st.pid, signal) } < 0 {
        let errno = sys::errno();
        if errno != sys::ESRCH {
            return Err(CrageError::new(errno, "kill"));
        }
    }
    Ok(())
}

/// Resolve the cgroup of a `running` container, or error (`cgroups.md` §7.9).
fn running_cgroup(ctx: &Context) -> Result<cgroups::Cgroup> {
    let run_dir = ctx.run_dir();
    let st = status::read_status(&run_dir, &ctx.id)?;
    if !liveness::is_container_running(st.pid, st.process_start_time)? {
        return Err(CrageError::new(0, "container is not running"));
    }
    if status::has_exec_fifo(&run_dir, &ctx.id)? {
        return Err(CrageError::new(0, "container is not running"));
    }
    if st.cgroup_path.is_empty() {
        return Err(CrageError::new(
            0,
            "cannot pause/resume a container without a cgroup",
        ));
    }
    Ok(cgroups::Cgroup {
        path: PathBuf::from(&st.cgroup_path),
    })
}

/// `pause`: freeze the container cgroup (`STATE_MACHINE.md` §2.3).
pub fn pause(ctx: &Context) -> Result<()> {
    running_cgroup(ctx)?.freeze(true)
}

/// `resume`: thaw the container cgroup.
pub fn resume(ctx: &Context) -> Result<()> {
    running_cgroup(ctx)?.freeze(false)
}

fn ns_flag(name: &str) -> i32 {
    use crate::namespaces::*;
    match name {
        "user" => CLONE_NEWUSER,
        "ipc" => CLONE_NEWIPC,
        "uts" => CLONE_NEWUTS,
        "net" => CLONE_NEWNET,
        "cgroup" => CLONE_NEWCGROUP,
        "mnt" => CLONE_NEWNS,
        "pid" => CLONE_NEWPID,
        _ => 0,
    }
}

/// `exec`: run a process in an existing container's namespaces (`lifecycle.md` §7.8).
///
/// Runtime errors (join/exec setup) return `Err` and the CLI maps them to exit
/// 255; the exec'd process's own exit status is returned on success.
///
/// Only the namespaces declared by the container's `config.json` are joined.
/// Joining every namespace visible under `/proc/<pid>/ns/*` is wrong: namespaces
/// the container did not request (e.g. `net`/`cgroup` in a bundle without them)
/// resolve to mount-points owned by the *host* user namespace, and after
/// `setns(CLONE_NEWUSER)` the process cannot re-acquire `CAP_SYS_ADMIN` in the
/// ancestor user namespace — the kernel returns `EPERM`. This is what made
/// rootless `exec` fail against the benchmark bundle.
pub fn exec(
    ctx: &Context,
    config: &crate::config::Config,
    process: &crate::config::Process,
) -> Result<i32> {
    let run_dir = ctx.run_dir();
    let st = status::read_status(&run_dir, &ctx.id)?;
    if !liveness::is_container_running(st.pid, st.process_start_time)? {
        return Err(CrageError::new(0, "container is not running"));
    }
    if status::has_exec_fifo(&run_dir, &ctx.id)? {
        return Err(CrageError::new(0, "container is not running"));
    }
    if !st.cgroup_path.is_empty() {
        let cg = cgroups::Cgroup {
            path: PathBuf::from(&st.cgroup_path),
        };
        if cg.is_frozen().unwrap_or(false) {
            return Err(CrageError::new(0, "container is paused"));
        }
    }

    // Join only the namespaces the container declares, in config order (the
    // container command runs with `user` first and `pid` last; `process-creation.md`
    // §7.5). A declared namespace with an explicit `path` joins that path;
    // otherwise the container init's namespace is used.
    let mut ns: Vec<(i32, CString, std::fs::File)> = Vec::new();
    if let Some(linux) = config.linux.as_ref() {
        for entry in &linux.namespaces {
            let flag = ns_flag_config(&entry.typ);
            if flag == 0 {
                continue;
            }
            let path = if let Some(p) = entry.path.as_deref() {
                std::borrow::Cow::Borrowed(p)
            } else {
                // The kernel names the mount namespace `mnt` (`/proc/<pid>/ns/mnt`),
                // while the OCI type is `mount`.
                let ns_name = if entry.typ == "mount" {
                    "mnt"
                } else {
                    &entry.typ
                };
                std::borrow::Cow::Owned(format!("/proc/{}/ns/{}", st.pid, ns_name))
            };
            let Ok(path_c) = CString::new(path.as_bytes()) else {
                continue;
            };
            if let Ok(file) = std::fs::File::open(path.as_ref()) {
                ns.push((flag, path_c, file));
            }
        }
    }

    if process.args.is_empty() {
        return Err(CrageError::new(0, "executable path not specified"));
    }
    let args: Vec<CString> = process
        .args
        .iter()
        .map(|a| CString::new(a.as_bytes()).unwrap_or_default())
        .collect();
    let mut argv: Vec<*const c_char> = args.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());
    let envs: Vec<CString> = process
        .env
        .iter()
        .map(|e| CString::new(e.as_bytes()).unwrap_or_default())
        .collect();
    let mut envp: Vec<*const c_char> = envs.iter().map(|c| c.as_ptr()).collect();
    envp.push(std::ptr::null());
    let cwd = CString::new(if process.cwd.is_empty() {
        "/"
    } else {
        &process.cwd
    })
    .unwrap_or_default();
    let exec = args[0].clone();

    // Exec process security fields (`lifecycle.md` §7.8): the same credential
    // model as the container init (T010) is applied in the grandchild. These
    // fields were previously accepted but silently ignored for `exec`.
    let caps = credentials::parse_capabilities(&process.capabilities)?;
    let credential_setup = credentials::CredentialSetup {
        caps,
        uid: process.user.uid,
        gid: process.user.gid,
        no_new_privs: process.no_new_privileges,
        keyring: None,
        no_new_keyring: false,
    };
    let group_setup = userns::UsernsSetup {
        uid_mappings: Vec::new(),
        gid_mappings: Vec::new(),
        container_uid: process.user.uid,
        container_gid: process.user.gid,
        additional_gids: process.user.additional_gids.clone(),
        keep_original_groups: config
            .annotation("run.oci.keep_original_groups")
            .map(str::to_owned),
        skip_idmap_helpers: false,
    };

    // Error pipe: the child reports setup/`execve` failures (errno + stage) so
    // the CLI can print a diagnostic instead of a silent 255. It also carries
    // the `execve` success gate: the write end is `FD_CLOEXEC`, so EOF with no
    // record means the payload `execve` succeeded.
    let (err_read, err_write) = {
        let fds = set_cloexec_pipe()?;
        (fds[0], fds[1])
    };
    // Readiness pipe: the grandchild signals successful pre-exec setup (chdir,
    // groups, credentials). It is NOT an `execve` guarantee. A grandchild that
    // dies early closes the write end, so the intermediate's blocking read
    // gets EOF instead of hanging.
    let (ready_read, ready_write) = {
        let fds = set_cloexec_pipe()?;
        (fds[0], fds[1])
    };
    // Pid pipe: the intermediate forwards the payload's host-visible pid (the
    // fork return value in the caller's pid namespace). EOF means setup never
    // completed, so no pid may be published.
    let (pid_read, pid_write) = {
        let fds = set_cloexec_pipe()?;
        (fds[0], fds[1])
    };

    // Foreground exec supervises/reaps the payload. Detached exec must leave
    // the payload to the calling shim's child subreaper so its wait monitor can
    // observe the host-visible PID published below.
    if !ctx.detach {
        crate::signals::set_subreaper();
    }

    // SAFETY: single-threaded caller.
    let pid = unsafe { sys::fork() };
    if pid < 0 {
        unsafe {
            for fd in [
                err_read,
                err_write,
                ready_read,
                ready_write,
                pid_read,
                pid_write,
            ] {
                sys::close(fd);
            }
        }
        return Err(CrageError::new(sys::errno(), "fork"));
    }
    if pid == 0 {
        unsafe {
            sys::close(err_read);
            sys::close(pid_read);
        }
        // Child: drop inherited host descriptors before entering the container
        // namespaces, keeping only the namespace descriptors used by the
        // `setns` calls below plus the pipe ends needed by the intermediate and
        // grandchild (readiness, pid, error). All are `O_CLOEXEC` and are
        // released at `execve` or on exit.
        let mut keep = [0i32; 24];
        let mut n = 0usize;
        for fd in [err_write, ready_read, ready_write, pid_write] {
            keep[n] = fd;
            n += 1;
        }
        for (_, _, file) in &ns {
            if n < keep.len() {
                keep[n] = file.as_raw_fd();
                n += 1;
            }
        }
        if crate::process::close_inherited_fds(&mut keep[..n]).is_err() {
            let _ = report_exec_failure(err_write, 0, b"", 0);
            // SAFETY: `exec` runtime failure code (spec/subsystems/cli.md).
            unsafe { sys::_exit(255) }
        }
        // Child: join namespaces, then fork so a joined PID namespace applies.
        for (flag, path, file) in &ns {
            // SAFETY: setns with a valid ns fd. Joining must succeed; on
            // failure the exec'd process would otherwise run in the host
            // namespaces, so abort with the exec runtime code.
            if unsafe { sys::setns(file.as_raw_fd(), *flag) } < 0 {
                let _ = report_exec_failure(err_write, sys::errno(), path.as_bytes(), *flag);
                unsafe { sys::_exit(255) }
            }
        }
        // SAFETY: single-threaded.
        let inner = unsafe { sys::fork() };
        if inner < 0 {
            let _ = report_exec_failure(err_write, sys::errno(), b"fork", 0);
            unsafe { sys::_exit(255) }
        }
        if inner != 0 {
            // Intermediate: wait for pre-exec readiness, then forward the
            // payload's host-visible pid. Closing `err_write` here is what lets
            // the parent interpret EOF as the `execve` gate; a grandchild that
            // dies before signaling closes the readiness pipe instead.
            unsafe {
                sys::close(ready_write);
            }
            let mut byte = [0u8; 1];
            let ready = read_blocking(ready_read, &mut byte) == Some(1);
            unsafe {
                sys::close(ready_read);
            }
            if ready {
                let _ = write_all(pid_write, &inner.to_le_bytes());
            }
            unsafe {
                sys::close(pid_write);
                sys::close(err_write);
            }
            // SAFETY: the runtime parent is a subreaper and directly waits for
            // `inner` after this namespace-joining helper exits.
            unsafe { sys::_exit(0) }
        }
        // Grandchild: apply the exec process's security context, signal
        // pre-exec readiness, then run the command. Every failure is reported
        // on the error pipe; the readiness byte is not an `execve` guarantee.
        unsafe {
            sys::close(ready_read);
            sys::close(pid_write);
        }
        if unsafe { sys::chdir(cwd.as_ptr()) } < 0 {
            let _ = report_exec_failure(err_write, sys::errno(), b"chdir", 0);
            unsafe { sys::_exit(255) }
        }
        if let Err(e) = userns::apply_groups(&group_setup) {
            let _ = report_exec_failure(err_write, e.errno, e.msg.as_bytes(), 0);
            unsafe { sys::_exit(255) }
        }
        if let Err(e) = credentials::apply(&credential_setup) {
            let _ = report_exec_failure(err_write, e.errno, e.msg.as_bytes(), 0);
            unsafe { sys::_exit(255) }
        }
        if write_all(ready_write, &[0]) != 1 {
            let _ = report_exec_failure(err_write, sys::errno(), b"ready", 0);
            unsafe { sys::_exit(255) }
        }
        unsafe {
            sys::close(ready_write);
        }
        // SAFETY: valid COW strings; on success `execve` replaces the image and
        // closes the CLOEXEC error pipe, which is the parent's success gate.
        unsafe {
            sys::execve(exec.as_ptr(), argv.as_ptr(), envp.as_ptr());
            let errno = sys::errno();
            let _ = report_exec_failure(err_write, errno, b"execve", 0);
            sys::_exit(127)
        }
    }
    // Parent: drop the child-only ends so the reads below see EOF at the right
    // moments (`err_write` closes on `execve` via `FD_CLOEXEC`).
    unsafe {
        for fd in [err_write, ready_read, ready_write, pid_write] {
            sys::close(fd);
        }
    }

    // The parent must not block on the payload's lifetime before publishing the
    // pid file, so read both signals first: the pid message (setup completed)
    // and the failure record / EOF (the execve gate).
    let payload = read_pid_message(pid_read);
    unsafe { sys::close(pid_read) };
    let failure = read_exec_failure_blocking(err_read);
    unsafe { sys::close(err_read) };

    // Publish only after the execve gate: a pid message plus no failure record
    // (EOF from the CLOEXEC write end) is confirmed successful execution.
    // Setup and `execve` failures never produce a pid file.
    let publish_error = match (&failure, payload) {
        (None, Some(payload_pid)) => match &ctx.pid_file {
            Some(path) => match status::write_pid_file_atomic(path, payload_pid) {
                Ok(()) => None,
                Err(e) => {
                    // Abort the just-started payload: a runtime must not leave
                    // an unmanaged process when its pid file cannot be
                    // published.
                    unsafe {
                        sys::kill(payload_pid, sys::SIGKILL);
                    }
                    Some(e)
                }
            },
            None => None,
        },
        _ => None,
    };

    // Reap the namespace-joining intermediate first. Its exit reparents the
    // payload to this subreaper, making the runtime the direct supervisor.
    let mut intermediate_status = 0i32;
    loop {
        // SAFETY: waiting on our own child (the intermediate).
        let r = unsafe { sys::waitpid(pid, &mut intermediate_status, 0) };
        if r == pid {
            break;
        }
        if r < 0 && sys::errno() == sys::EINTR {
            continue;
        }
        return Err(CrageError::new(sys::errno(), "waitpid"));
    }

    // Reap the payload (or the setup-failing grandchild) after reparenting.
    // This is also the point at which the exec session's stdio writers are
    // definitively gone.
    let mut payload_status = 0i32;
    let waited_payload = if ctx.detach {
        None
    } else if let Some(payload_pid) = payload {
        loop {
            // SAFETY: `payload_pid` was reparented to this subreaper.
            let r = unsafe { sys::waitpid(payload_pid, &mut payload_status, 0) };
            if r == payload_pid {
                break Some(true);
            }
            if r < 0 && sys::errno() == sys::EINTR {
                continue;
            }
            break Some(false);
        }
    } else {
        loop {
            // SAFETY: setup failure closes the error pipe only as the
            // reparented grandchild exits.
            let r = unsafe { sys::waitpid(-1, &mut payload_status, 0) };
            if r > 0 {
                break Some(true);
            }
            if r < 0 && sys::errno() == sys::EINTR {
                continue;
            }
            break Some(false);
        }
    };

    if let Some((errno, what, ns_flag)) = failure {
        let stage = if ns_flag != 0 { "join" } else { "setup" };
        return Err(CrageError::new(
            errno,
            format!("exec: {stage} `{what}` failed"),
        ));
    }
    if let Some(e) = publish_error {
        return Err(e);
    }
    if payload.is_none() {
        return Err(CrageError::new(
            0,
            "exec child exited before completing setup",
        ));
    }
    if ctx.detach {
        // The PID file is published only after the execve success gate, and the
        // intermediate has been reaped. The payload is now adopted by the
        // external child subreaper; do not consume its exit notification.
        return Ok(0);
    }
    if waited_payload != Some(true) {
        return Err(CrageError::new(sys::errno(), "waitpid payload"));
    }
    Ok(crate::signals::exit_code(payload_status))
}

/// Map an OCI namespace `type` to its `CLONE_*` flag; 0 when unknown.
fn ns_flag_config(typ: &str) -> i32 {
    use crate::namespaces::*;
    match typ {
        "user" => CLONE_NEWUSER,
        "ipc" => CLONE_NEWIPC,
        "uts" => CLONE_NEWUTS,
        "net" => CLONE_NEWNET,
        "cgroup" => CLONE_NEWCGROUP,
        "mount" | "mnt" => CLONE_NEWNS,
        "pid" => CLONE_NEWPID,
        _ => 0,
    }
}

/// Create a pipe with `FD_CLOEXEC` on both ends. Reads block; every read in
/// the exec path terminates because all write-end holders close the fd, exec
/// (`FD_CLOEXEC`), or die.
fn set_cloexec_pipe() -> Result<[i32; 2]> {
    let mut fds = [0i32; 2];
    // SAFETY: valid out pointer.
    if unsafe { sys::pipe(fds.as_mut_ptr()) } < 0 {
        return Err(CrageError::new(sys::errno(), "pipe"));
    }
    let mut fail_errno = 0;
    for fd in fds {
        // SAFETY: `fcntl(F_SETFD)` on a fresh fd; errors are fatal here so the
        // fds cannot leak into the payload.
        if unsafe { sys::fcntl(fd, sys::F_SETFD, sys::FD_CLOEXEC) } < 0 {
            fail_errno = sys::errno();
            break;
        }
    }
    if fail_errno != 0 {
        unsafe {
            sys::close(fds[0]);
            sys::close(fds[1]);
        }
        return Err(CrageError::new(fail_errno, "fcntl on exec pipe"));
    }
    Ok(fds)
}

/// Child side of the exec error pipe: write the errno, the text length and the
/// text. Async-signal-safe: only raw syscalls, no allocation. A no-op when the
/// pipe is already gone (`EPIPE` is ignored).
fn report_exec_failure(fd: i32, errno: i32, what: &[u8], flag: i32) -> isize {
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&errno.to_le_bytes());
    header[4..8].copy_from_slice(&(what.len() as u32).to_le_bytes());
    let mut wrote = write_all(fd, &header);
    if wrote >= 0 {
        if !what.is_empty() {
            wrote = write_all(fd, what);
        }
        if wrote >= 0 {
            wrote = write_all(fd, &flag.to_le_bytes());
        }
    }
    wrote
}

fn write_all(fd: i32, buf: &[u8]) -> isize {
    let mut off = 0usize;
    while off < buf.len() {
        let n = unsafe {
            sys::write(
                fd,
                buf[off..].as_ptr() as *const core::ffi::c_void,
                buf.len() - off,
            )
        };
        if n < 0 {
            if sys::errno() == sys::EINTR {
                continue;
            }
            return -1;
        }
        off += n as usize;
    }
    off as isize
}

/// Blocking raw read into `buf`; loops on `EINTR`. Returns `Some(0)` on EOF
/// (all write ends closed) and `None` on any other error.
fn read_blocking(fd: i32, buf: &mut [u8]) -> Option<usize> {
    loop {
        // SAFETY: `buf` is a valid writable buffer.
        let n = unsafe {
            sys::read(
                fd,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len(),
            )
        };
        if n >= 0 {
            return Some(n as usize);
        }
        if sys::errno() == sys::EINTR {
            continue;
        }
        return None;
    }
}

/// Parent side: block until the intermediate forwards the payload pid or the
/// pid pipe closes (`None`: setup never completed).
fn read_pid_message(fd: i32) -> Option<i32> {
    let mut buf = [0u8; 4];
    let mut off = 0usize;
    while off < buf.len() {
        match read_blocking(fd, &mut buf[off..]) {
            Some(0) | None => return None,
            Some(n) => off += n,
        }
    }
    Some(i32::from_le_bytes(buf))
}

/// Parent side: block until a complete failure record arrives or the error
/// pipe reaches EOF. EOF with no record is the `execve` success gate: the
/// grandchild's `FD_CLOEXEC` write end closed when the payload image replaced
/// it. The last record field is the namespace flag (`0` for setup stages).
fn read_exec_failure_blocking(fd: i32) -> Option<(i32, String, i32)> {
    let mut buf = [0u8; 300];
    let mut len = 0usize;
    loop {
        if len >= 8 {
            let text_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
            if len >= 8 + text_len + 4 {
                break;
            }
        }
        if len >= buf.len() {
            break;
        }
        match read_blocking(fd, &mut buf[len..]) {
            Some(0) | None => break,
            Some(n) => len += n,
        }
    }
    if len < 12 {
        return None;
    }
    let errno = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let text_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if len < 8 + text_len + 4 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[8..8 + text_len]).into_owned();
    let flag = i32::from_le_bytes([
        buf[8 + text_len],
        buf[8 + text_len + 1],
        buf[8 + text_len + 2],
        buf[8 + text_len + 3],
    ]);
    Some((errno, text, flag))
}

/// `delete`: remove the state directory, killing a running init unless stopped.
pub fn delete(ctx: &Context, force: bool) -> Result<()> {
    let run_dir = ctx.run_dir();
    let dir = status::container_dir(&run_dir, &ctx.id);

    let status = match status::read_status(&run_dir, &ctx.id) {
        Ok(st) => Some(st),
        Err(e) => {
            if !force || !dir.exists() {
                return Err(e);
            }
            None
        }
    };

    if let Some(st) = &status {
        let running = liveness::is_container_running(st.pid, st.process_start_time)?;
        let has_fifo = status::has_exec_fifo(&run_dir, &ctx.id)?;
        if running {
            // `created` (fifo present) is auto-promoted to force; `running`
            // without the fifo is rejected unless `--force`.
            if !has_fifo && !force {
                return Err(CrageError::new(
                    0,
                    "the container is not in `created` or `stopped` state",
                ));
            }
            // SAFETY: kill the init.
            unsafe {
                sys::kill(st.pid, sys::SIGKILL);
            }
            let mut s = 0i32;
            // SAFETY: best-effort reap of our direct child.
            unsafe {
                sys::waitpid(st.pid, &mut s, 0);
            }
        }

        // Destroy the container cgroup (T014): kill members then remove it.
        if !st.cgroup_path.is_empty() {
            let cgroup = cgroups::Cgroup {
                path: PathBuf::from(&st.cgroup_path),
            };
            if let Err(e) = cgroup.destroy() {
                log::warning(format_args!("cgroup destroy failed: {e}"));
            }
        }

        // `poststop` (host, status `stopped`, best-effort).
        if let Ok(config) = Config::load_file(&dir.join(status::CONFIG_FILE)) {
            if !config.hooks.poststop.is_empty() {
                let state = host_hook_state(ctx, &config, st.pid, Path::new(&st.rootfs), "stopped");
                let out = FdGuard(crate::hooks::open_output(
                    config.annotation("run.oci.hooks.stdout"),
                )?);
                let err = FdGuard(crate::hooks::open_output(
                    config.annotation("run.oci.hooks.stderr"),
                )?);
                if let Ok(cwd) = CString::new(ctx.bundle.as_os_str().as_encoded_bytes()) {
                    if let Ok(hooks) = crate::hooks::build_all(&config.hooks.poststop) {
                        let _ = crate::hooks::run_host_all(
                            &hooks,
                            state.as_bytes(),
                            &cwd,
                            out.0,
                            err.0,
                            true,
                        );
                    }
                }
            }
        }
    }

    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("cannot delete state directory for `{}`", ctx.id),
            )
        })?;
    }
    Ok(())
}

/// Build a context from a bundle/config/id.
pub fn context(
    id: String,
    bundle: PathBuf,
    config_path: PathBuf,
    root: Option<std::ffi::OsString>,
    no_pivot: bool,
    pid_file: Option<PathBuf>,
    keep: bool,
    detach: bool,
) -> Context {
    Context {
        id,
        bundle,
        config_path,
        root,
        no_pivot,
        pid_file,
        keep,
        detach,
        console_socket: None,
    }
}

/// Convenience for tests/CLI: `OsStr` -> `String`.
pub fn os_to_string(value: &OsStr) -> Result<String> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| CrageError::new(0, "value is not valid UTF-8"))
}

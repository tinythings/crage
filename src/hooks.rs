//! OCI lifecycle hooks (`../spec/subsystems/hooks.md`).
//!
//! Six phases: `prestart`/`createRuntime`/`poststart`/`poststop` run in the
//! runtime host process; `createContainer`/`startContainer` run inside the
//! container init. Hook commands are pre-built in the parent; the state JSON is
//! built by the parent and delivered to the child over the C1 sync socket (so
//! the in-container path stays allocation-free).

#![allow(dead_code)]

use crate::config::Hook as ConfigHook;
use crate::error::{CrageError, Result};
use crate::process::{ChildError, ChildResult};
use crate::sys;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

/// A pre-built hook command.
pub struct Hook {
    /// Original path (for diagnostics).
    pub path_str: String,
    path: CString,
    argv: Vec<*const c_char>,
    envp: Vec<*const c_char>,
    /// Timeout in seconds.
    pub timeout: Option<u64>,
    // Keep the CString buffers alive; the pointer arrays point into them.
    _keep: Vec<CString>,
}

impl Hook {
    /// Build a hook. `args` defaults to `[path]` when the config omits it
    /// (`hooks.md` §7.3).
    pub fn build(h: &ConfigHook) -> Result<Hook> {
        if h.path.is_empty() {
            return Err(CrageError::new(0, "hook path is empty"));
        }
        let path = CString::new(h.path.as_bytes())
            .map_err(|_| CrageError::new(0, "hook path contains NUL"))?;
        let args: Vec<String> = if h.args.is_empty() {
            vec![h.path.clone()]
        } else {
            h.args.clone()
        };
        // NOTE: `CString::as_ptr` returns the heap buffer pointer, which is
        // stable even if the owning `Vec` reallocates; keep the CStrings alive.
        let mut keep: Vec<CString> = Vec::new();
        for a in &args {
            keep.push(CString::new(a.as_bytes()).unwrap_or_default());
        }
        let mut argv: Vec<*const c_char> = keep.iter().map(|c| c.as_ptr()).collect();
        argv.push(std::ptr::null());

        let env_start = keep.len();
        for e in &h.env {
            keep.push(CString::new(e.as_bytes()).unwrap_or_default());
        }
        let mut envp: Vec<*const c_char> = keep[env_start..].iter().map(|c| c.as_ptr()).collect();
        envp.push(std::ptr::null());

        Ok(Hook {
            path_str: h.path.clone(),
            path,
            argv,
            envp,
            timeout: h.timeout,
            _keep: keep,
        })
    }
}

/// Build a list of hooks.
pub fn build_all(hooks: &[ConfigHook]) -> Result<Vec<Hook>> {
    hooks.iter().map(Hook::build).collect()
}

/// Build the OCI state JSON written to a hook's stdin (`hooks.md` §7.2).
pub fn state_json(
    id: &str,
    pid: i32,
    rootfs: &str,
    bundle: &str,
    status: &str,
    annotations: &[(String, String)],
) -> String {
    let mut ann = String::from("{");
    for (i, (k, v)) in annotations.iter().enumerate() {
        if i > 0 {
            ann.push(',');
        }
        ann.push_str(&format!(
            "{}:{}",
            crate::json::quote(k),
            crate::json::quote(v)
        ));
    }
    ann.push('}');
    format!(
        "{{\"ociVersion\":\"1.0.0\",\"id\":{},\"pid\":{pid},\"root\":{},\"bundle\":{},\"status\":{},\"annotations\":{ann}}}",
        crate::json::quote(id),
        crate::json::quote(rootfs),
        crate::json::quote(bundle),
        crate::json::quote(status),
    )
}

/// Run a hook process; returns `Ok(())` on exit 0, else the errno-ish code.
///
/// `state` is written to the hook's stdin; `out_fd`/`err_fd` (< 0 = inherit)
/// replace stdout/stderr; `cwd` is the working directory (best effort).
fn run_raw(
    hook: &Hook,
    state: &[u8],
    cwd: &CStr,
    out_fd: i32,
    err_fd: i32,
) -> std::result::Result<(), i32> {
    let mut pipe_in = [0i32; 2];
    // SAFETY: `pipe_in` is a valid two-element array.
    if unsafe { sys::pipe(pipe_in.as_mut_ptr()) } < 0 {
        return Err(sys::errno());
    }

    // SAFETY: single-threaded caller.
    let pid = unsafe { sys::fork() };
    if pid < 0 {
        // SAFETY: closing the pipe fds.
        unsafe {
            sys::close(pipe_in[0]);
            sys::close(pipe_in[1]);
        }
        return Err(sys::errno());
    }

    if pid == 0 {
        // Hook child: wire up stdin/stdout/stderr, drop every other inherited
        // descriptor, then exec so the hook sees only stdio.
        // SAFETY: raw fd manipulation.
        unsafe {
            sys::dup2(pipe_in[0], 0);
            if out_fd >= 0 {
                sys::dup2(out_fd, 1);
            }
            if err_fd >= 0 {
                sys::dup2(err_fd, 2);
            }
            sys::close(pipe_in[0]);
            sys::close(pipe_in[1]);
        }
        let mut keep: [i32; 0] = [];
        if crate::process::close_inherited_fds(&mut keep).is_err() {
            // SAFETY: child exits without unwinding.
            unsafe { sys::_exit(127) }
        }
        // SAFETY: valid COW pointers; exec replaces the image.
        unsafe {
            if !cwd.to_bytes().is_empty() {
                sys::chdir(cwd.as_ptr());
            }
            sys::execve(hook.path.as_ptr(), hook.argv.as_ptr(), hook.envp.as_ptr());
            sys::_exit(127);
        }
    }

    // Parent: feed the state JSON, then wait (with optional timeout).
    // SAFETY: closing the read end in the parent.
    unsafe {
        sys::close(pipe_in[0]);
    }
    let mut off = 0;
    while off < state.len() {
        // SAFETY: raw write to the pipe.
        let n = unsafe {
            sys::write(
                pipe_in[1],
                state[off..].as_ptr() as *const core::ffi::c_void,
                state.len() - off,
            )
        };
        if n < 0 {
            if sys::errno() == sys::EINTR {
                continue;
            }
            break;
        }
        off += n as usize;
    }
    // SAFETY: closing the write end signals EOF to the hook.
    unsafe {
        sys::close(pipe_in[1]);
    }

    let deadline = hook
        .timeout
        .map(|secs| std::time::Instant::now() + std::time::Duration::from_secs(secs));
    loop {
        let mut status = 0i32;
        // SAFETY: waiting on our hook child.
        let r = unsafe { sys::waitpid(pid, &mut status, sys::WNOHANG) };
        if r == pid {
            if sys::wifexited(status) && sys::wexitstatus(status) == 0 {
                return Ok(());
            }
            return Err(if sys::wifexited(status) {
                sys::wexitstatus(status).max(1)
            } else {
                128 + sys::wtermsig(status)
            });
        }
        if r < 0 {
            if sys::errno() == sys::EINTR {
                continue;
            }
            return Err(sys::errno());
        }
        if let Some(deadline) = deadline {
            if std::time::Instant::now() >= deadline {
                // SAFETY: killing the timed-out hook and reaping it.
                unsafe {
                    sys::kill(pid, sys::SIGKILL);
                    sys::waitpid(pid, &mut status, 0);
                }
                return Err(1);
            }
        }
        // SAFETY: short sleep before polling again.
        unsafe {
            sys::usleep(1000);
        }
    }
}

/// Run one host-side hook.
pub fn run_host(hook: &Hook, state: &[u8], cwd: &CStr, out_fd: i32, err_fd: i32) -> Result<()> {
    run_raw(hook, state, cwd, out_fd, err_fd).map_err(|code| {
        CrageError::new(
            0,
            format!("error running `{}` hook (exit code: {code})", hook.path_str),
        )
    })
}

/// Run one in-container hook (allocation-free on the error path).
pub fn run_child(hook: &Hook, state: &[u8], cwd: &CStr) -> ChildResult<()> {
    run_raw(hook, state, cwd, -1, -1).map_err(|_| ChildError {
        errno: 0,
        msg: "hook failed",
    })
}

/// Run a batch of hooks. `keep_going` (poststop) warns instead of failing.
pub fn run_host_all(
    hooks: &[Hook],
    state: &[u8],
    cwd: &CStr,
    out_fd: i32,
    err_fd: i32,
    keep_going: bool,
) -> Result<()> {
    for hook in hooks {
        if let Err(e) = run_host(hook, state, cwd, out_fd, err_fd) {
            if keep_going {
                crate::log::warning(format_args!("{e}"));
            } else {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Run a batch of in-container hooks.
pub fn run_child_all(hooks: &[Hook], state: &[u8], cwd: &CStr) -> ChildResult<()> {
    for hook in hooks {
        run_child(hook, state, cwd)?;
    }
    Ok(())
}

/// Open the annotation-configured hook output files
/// (`run.oci.hooks.stdout`/`stderr`, `hooks.md` §7.4).
pub fn open_output(annotation: Option<&str>) -> Result<i32> {
    match annotation {
        None => Ok(-1),
        Some(path) => {
            use std::os::unix::fs::OpenOptionsExt;
            let file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .append(true)
                .mode(0o700)
                .open(path)
                .map_err(|e| {
                    CrageError::new(
                        e.raw_os_error().unwrap_or(0),
                        format!("cannot open hook output `{path}`"),
                    )
                })?;
            use std::os::fd::IntoRawFd;
            Ok(file.into_raw_fd())
        }
    }
}

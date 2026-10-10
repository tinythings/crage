//! Signal forwarding and exit-status capture for the foreground supervisor.
//!
//! Spec: `../spec/subsystems/signals-supervision.md`. This is a minimal
//! synchronous supervisor: host signals (except `SIGCHLD`/`SIGWINCH`) are
//! forwarded to the container init; the init's exit status is captured as
//! `WEXITSTATUS` or `128 + WTERMSIG`.

use crate::sys;
use std::sync::atomic::{AtomicI32, Ordering};

static INIT_PID: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(signum: i32) {
    let pid = INIT_PID.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: async-signal-safe `kill`; best effort.
        unsafe {
            sys::kill(pid, signum);
        }
    }
}

const FORWARDED: [i32; 6] = [
    sys::SIGHUP,
    sys::SIGINT,
    sys::SIGQUIT,
    sys::SIGTERM,
    sys::SIGUSR1,
    sys::SIGUSR2,
];

/// Install forwarding handlers targeting `init_pid`.
pub fn install(init_pid: i32) {
    INIT_PID.store(init_pid, Ordering::SeqCst);
    for sig in FORWARDED {
        // SAFETY: `forward` is a valid `extern "C"` signal handler.
        unsafe {
            sys::signal(sig, forward as *const () as usize);
        }
    }
}

/// Restore default signal dispositions.
pub fn restore() {
    INIT_PID.store(0, Ordering::SeqCst);
    for sig in FORWARDED {
        // SAFETY: resetting to the default disposition.
        unsafe {
            sys::signal(sig, sys::SIG_DFL);
        }
    }
}

/// Set `PR_SET_CHILD_SUBREAPER` so orphaned descendants are reaped here.
pub fn set_subreaper() {
    // SAFETY: `prctl` with numeric arguments; failure is non-fatal.
    unsafe {
        sys::prctl(sys::PR_SET_CHILD_SUBREAPER, 1usize, 0usize, 0usize, 0usize);
    }
}

/// Map a raw `wait` status to the runtime exit code (`signals-supervision.md` §7.4).
pub fn exit_code(status: i32) -> i32 {
    if sys::wifexited(status) {
        sys::wexitstatus(status)
    } else {
        128 + sys::wtermsig(status)
    }
}

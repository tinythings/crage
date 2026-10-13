//! Opt-in startup-latency instrumentation (T028).
//!
//! Enabled by `CRAGE_TIMING=1`; when unset it costs one relaxed atomic load per
//! call and changes no behavior. Emits `CRAGE_TIMING <label> <delta_ns>` lines to
//! stderr for the parent (CLI) process only — never from the post-`clone` child
//! path. Uses `CLOCK_MONOTONIC`.

use crate::sys;
use std::sync::atomic::{AtomicBool, Ordering};

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Last mark timestamp (ns). The CLI is single-threaded.
static mut LAST: i64 = 0;

fn now_ns() -> i64 {
    let mut ts = sys::Timespec::default();
    // SAFETY: `ts` is a valid out-pointer for `clock_gettime`.
    unsafe {
        sys::clock_gettime(sys::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec * 1_000_000_000 + ts.tv_nsec
}

/// Read `CRAGE_TIMING` once (call from `main`).
pub fn init() {
    ENABLED.store(
        std::env::var_os("CRAGE_TIMING").is_some(),
        Ordering::Relaxed,
    );
}

/// Whether timing is enabled.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Record a stage boundary; prints the nanoseconds since the previous mark.
pub fn mark(label: &str) {
    if !enabled() {
        return;
    }
    let t = now_ns();
    // SAFETY: single-threaded CLI; `LAST` is only touched here.
    let delta = unsafe {
        let prev = LAST;
        LAST = t;
        if prev == 0 {
            0
        } else {
            t - prev
        }
    };
    eprintln!("CRAGE_TIMING {label} {delta}");
}

/// Reset the mark origin (used at the start of a lifecycle command).
pub fn reset() {
    if enabled() {
        // SAFETY: single-threaded CLI.
        unsafe {
            LAST = now_ns();
        }
    }
}

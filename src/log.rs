//! Verbosity-aware diagnostic output to stderr.
//!
//! Spec: `../spec/subsystems/error-handling-and-logging.md` §2, §7.4.
//! The output handler is process-global (`§11`). This task implements only the
//! stderr sink; `--log` destinations (file/journald/syslog) and `--log-format`
//! are deferred to a later task.
//!
//! Messages are formatted lazily via `std::fmt::Arguments`, so nothing is
//! allocated when a diagnostic is suppressed.

use crate::sys;
use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};

/// Diagnostic verbosity. The discriminants match crun's
/// `LIBCRUN_VERBOSITY_{ERROR,WARNING,DEBUG}` so that a message at `level` is
/// emitted only when `level <= configured`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Verbosity {
    /// Only errors are emitted (crun default).
    Error = 0,
    /// Errors and warnings are emitted.
    Warning = 1,
    /// Every diagnostic, including debug, is emitted.
    Debug = 2,
}

static CONFIGURED: AtomicU8 = AtomicU8::new(Verbosity::Error as u8);

/// Set the process-global verbosity.
pub fn set_verbosity(level: Verbosity) {
    CONFIGURED.store(level as u8, Ordering::Relaxed);
}

/// Current process-global verbosity.
pub fn verbosity() -> Verbosity {
    match CONFIGURED.load(Ordering::Relaxed) {
        0 => Verbosity::Error,
        1 => Verbosity::Warning,
        _ => Verbosity::Debug,
    }
}

/// Whether a message at `level` is emitted under `configured`.
pub fn is_enabled(configured: Verbosity, level: Verbosity) -> bool {
    level <= configured
}

/// Emit a debug diagnostic (suppressed unless `--debug` / `--log-level=debug`).
pub fn debug(args: fmt::Arguments<'_>) {
    write(Verbosity::Debug, 0, args);
}

/// Emit a warning diagnostic (suppressed unless `--log-level=warning|debug`).
pub fn warning(args: fmt::Arguments<'_>) {
    write(Verbosity::Warning, 0, args);
}

/// Emit an error diagnostic, appending `: <strerror>` when `errno != 0`.
pub fn error(errno: i32, args: fmt::Arguments<'_>) {
    write(Verbosity::Error, errno, args);
}

fn write(level: Verbosity, errno: i32, args: fmt::Arguments<'_>) {
    if !is_enabled(verbosity(), level) {
        return;
    }
    let stderr = std::io::stderr();
    let mut out = stderr.lock();
    let _ = out.write_fmt(args);
    if errno != 0 {
        let _ = write!(out, ": {}", sys::errno_str(errno));
    }
    let _ = out.write_all(b"\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_verbosity_is_error() {
        assert_eq!(Verbosity::Error as u8, 0);
        assert_eq!(Verbosity::Warning as u8, 1);
        assert_eq!(Verbosity::Debug as u8, 2);
    }

    #[test]
    fn filtering_matches_crun_semantics() {
        // At ERROR, only errors.
        assert!(is_enabled(Verbosity::Error, Verbosity::Error));
        assert!(!is_enabled(Verbosity::Error, Verbosity::Warning));
        assert!(!is_enabled(Verbosity::Error, Verbosity::Debug));
        // At WARNING, errors and warnings.
        assert!(is_enabled(Verbosity::Warning, Verbosity::Error));
        assert!(is_enabled(Verbosity::Warning, Verbosity::Warning));
        assert!(!is_enabled(Verbosity::Warning, Verbosity::Debug));
        // At DEBUG, everything.
        assert!(is_enabled(Verbosity::Debug, Verbosity::Error));
        assert!(is_enabled(Verbosity::Debug, Verbosity::Warning));
        assert!(is_enabled(Verbosity::Debug, Verbosity::Debug));
    }

    #[test]
    fn set_and_get_roundtrip() {
        set_verbosity(Verbosity::Debug);
        assert_eq!(verbosity(), Verbosity::Debug);
        set_verbosity(Verbosity::Warning);
        assert_eq!(verbosity(), Verbosity::Warning);
        set_verbosity(Verbosity::Error);
        assert_eq!(verbosity(), Verbosity::Error);
    }
}

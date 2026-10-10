//! Error type and process exit mapping.
//!
//! Spec: `../spec/subsystems/error-handling-and-logging.md`.
//! The runtime distinguishes ordinary command errors (exit 1) from `exec`
//! runtime errors (exit 255) — see `../spec/subsystems/cli.md`.

use std::fmt;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, CrageError>;

/// Exit code used for `exec` runtime failures (spec/subsystems/cli.md).
pub const EXIT_EXEC_FAILURE: u8 = 255;

/// A runtime error carrying an errno-like status and a human message.
#[derive(Debug)]
pub struct CrageError {
    /// errno-like status; `0` for logical errors that have no errno.
    pub errno: i32,
    /// Whether this error occurred while handling the `exec` command.
    pub exec: bool,
    /// Human-readable message (without the errno suffix).
    pub message: String,
}

impl CrageError {
    /// Create an error with an explicit errno.
    pub fn new(errno: i32, message: impl Into<String>) -> Self {
        CrageError {
            errno,
            exec: false,
            message: message.into(),
        }
    }

    /// A usage / argument error (`exit 1`).
    pub fn usage(message: impl Into<String>) -> Self {
        CrageError::new(0, message)
    }

    /// A not-yet-implemented marker; never a valid final state.
    pub fn unimplemented(what: &str) -> Self {
        CrageError::new(0, format!("`{what}` is not implemented yet"))
    }

    /// Mark this error as belonging to the `exec` command path.
    #[allow(dead_code)]
    pub fn as_exec(mut self) -> Self {
        self.exec = true;
        self
    }

    /// Process exit code for this error.
    pub fn exit_code(&self) -> u8 {
        if self.exec {
            EXIT_EXEC_FAILURE
        } else {
            1
        }
    }
}

impl fmt::Display for CrageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.errno != 0 {
            write!(f, "{}: {}", self.message, crate::sys::errno_str(self.errno))
        } else {
            write!(f, "{}", self.message)
        }
    }
}

impl std::error::Error for CrageError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_error_exits_one() {
        let err = CrageError::usage("bad arguments");
        assert_eq!(err.errno, 0);
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn errno_error_exits_one() {
        let err = CrageError::new(2, "open failed");
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn exec_error_exits_255() {
        let err = CrageError::new(0, "exec failed").as_exec();
        assert!(err.exec);
        assert_eq!(err.exit_code(), EXIT_EXEC_FAILURE);
        assert_eq!(EXIT_EXEC_FAILURE, 255);
    }

    #[test]
    fn exec_errno_error_exits_255() {
        let err = CrageError::new(2, "exec failed").as_exec();
        assert_eq!(err.exit_code(), 255);
    }

    #[test]
    fn display_omits_errno_suffix_for_logical_error() {
        let err = CrageError::usage("logical failure");
        assert_eq!(err.to_string(), "logical failure");
    }

    #[test]
    fn display_appends_errno_suffix() {
        let err = CrageError::new(2, "open failed");
        let expected = format!("open failed: {}", crate::sys::errno_str(2));
        assert_eq!(err.to_string(), expected);
        assert!(err.to_string().starts_with("open failed: "));
    }
}

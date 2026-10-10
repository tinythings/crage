//! `crage version` / `crage --version`.
//!
//! Spec: `../spec/subsystems/cli.md`. Advertise only features that are
//! actually implemented (`../spec/CONTRACTS.md` C6).

use std::io::Write;

/// Print build identity to stdout.
pub fn print() {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let _ = writeln!(out, "crage version {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        out,
        "commit: {}",
        option_env!("CRAGE_COMMIT").unwrap_or("unknown")
    );
    let _ = writeln!(out, "spec: 1.0.0");
}

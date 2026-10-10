//! CRAGE — Container Runtime And Guard Engine (binary entry point).
//!
//! See `lib.rs` for the library and `../spec/` for the behavioral contract.

use crage::cli;
use crage::log;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    crage::timing::init();

    // Executable isolation is command-scoped and applied inside `cli::run`
    // (security/CVE-2019-5736.md, T026): only create/run/exec re-execute from a
    // sealed anonymous image; host-only commands skip it.
    match cli::run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            log::error(err.errno, format_args!("crage: {}", err.message));
            ExitCode::from(err.exit_code())
        }
    }
}

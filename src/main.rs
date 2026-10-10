//! CRAGE — Container Runtime And Guard Engine (binary entry point).
//!
//! See `lib.rs` for the library and `../spec/` for the behavioral contract.

use crage::cli;
use crage::log;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    match cli::run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            log::error(err.errno, format_args!("crage: {}", err.message));
            ExitCode::from(err.exit_code())
        }
    }
}

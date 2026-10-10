//! Command implementations, argument validation, and dispatch.
//!
//! Spec: `../spec/subsystems/cli.md`. Global options are parsed in `crate::cli`;
//! this module resolves the subcommand, validates its arguments, and routes to
//! the command body. Bodies land in their own tasks; unimplemented ones return
//! an explicit error rather than silently succeeding.

pub mod args;
pub mod create;
pub mod delete;
pub mod exec;
pub mod kill;
pub mod lifecycle;
pub mod list;
pub mod pause;
pub mod ps;
pub mod run;
pub mod resume;
pub mod spec;
pub mod start;
pub mod state;
pub mod update;
pub mod version;

use crate::cli::Global;
use crate::error::{CrageError, Result};
use args::Command;
use std::ffi::OsString;

/// Whether the subcommand `name` must run from a sealed cloned image.
///
/// This is the single source of truth for command-scoped executable isolation
/// (`security/CVE-2019-5736.md`). Commands not recognized here — including any
/// future command — require isolation, so a new command cannot silently bypass
/// the protection.
pub fn requires_executable_isolation(name: &str) -> bool {
    Command::from_name(name)
        .map(Command::requires_isolation)
        .unwrap_or(true)
}

/// Dispatch a subcommand. `argv` excludes the global options and the command
/// name itself.
pub fn dispatch(global: &Global, cmd: &str, argv: &[OsString]) -> Result<u8> {
    let command = Command::from_name(cmd)
        .ok_or_else(|| CrageError::usage(format!("unknown command `{cmd}`")))?;

    let scanned = args::scan(argv, command.options())?;
    command.check_arity(&scanned)?;

    match command {
        Command::Version => {
            version::print();
            Ok(0)
        }
        Command::State => state::run(global, &scanned),
        Command::Spec => spec::run(global, &scanned),
        Command::Create => create::run(global, &scanned),
        Command::Run => run::run(global, &scanned),
        Command::Start => start::run(global, &scanned),
        Command::Kill => kill::run(global, &scanned),
        Command::Delete => delete::run(global, &scanned),
        Command::Pause => pause::run(global, &scanned),
        Command::Resume => resume::run(global, &scanned),
        Command::List => list::run(global, &scanned),
        Command::Ps => ps::run(global, &scanned),
        Command::Update => update::run(global, &scanned),
        Command::Exec => exec::run(global, &scanned),
        other => Err(CrageError::unimplemented(other.name())),
    }
}

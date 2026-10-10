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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_commands_require_isolation() {
        for name in ["create", "run", "exec"] {
            assert!(
                requires_executable_isolation(name),
                "`{name}` must require executable isolation"
            );
        }
    }

    #[test]
    fn host_only_commands_skip_isolation() {
        for name in [
            "state", "spec", "list", "ps", "start", "kill", "delete", "pause", "resume",
            "update", "version",
        ] {
            assert!(
                !requires_executable_isolation(name),
                "`{name}` is host-only and must not require isolation"
            );
        }
    }

    #[test]
    fn unknown_command_defaults_to_isolation() {
        // A new/unclassified command must fail closed.
        for name in ["frobnicate", "mounts", "features", ""] {
            assert!(
                requires_executable_isolation(name),
                "unclassified command `{name}` must default to requiring isolation"
            );
        }
    }

    #[test]
    fn only_create_run_exec_are_isolated_among_implemented() {
        // Guards against a new enum variant silently becoming exempt: every
        // variant other than the host-only allowlist must require isolation.
        let host_only = [
            Command::State,
            Command::Spec,
            Command::List,
            Command::Ps,
            Command::Start,
            Command::Kill,
            Command::Delete,
            Command::Pause,
            Command::Resume,
            Command::Update,
            Command::Version,
        ];
        for v in [
            Command::Create,
            Command::Run,
            Command::Exec,
            Command::Features,
            Command::Mounts,
        ] {
            assert!(v.requires_isolation(), "{v:?} must require isolation");
            assert!(!host_only.contains(&v));
        }
    }
}

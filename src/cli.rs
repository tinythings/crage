//! Global option parsing and command dispatch.
//!
//! Spec: `../spec/subsystems/cli.md`, `../spec/CONTRACTS.md`.
//! Exit codes: `../spec/subsystems/cli.md`.

use crate::commands;
use crate::error::{CrageError, Result};
use crate::log::{self, Verbosity};
use std::ffi::OsString;

/// Parsed global options, shared by all commands.
#[derive(Debug, Default)]
pub struct Global {
    /// State root (`--root`); defaults are resolved by the state subsystem.
    pub root: Option<OsString>,
    /// `--debug` / `--log-level=debug`.
    pub debug: bool,
    /// `--systemd-cgroup` / `--cgroup-manager=systemd`.
    pub systemd_cgroup: bool,
    /// `--cgroup-manager=disabled` (`--force-no-cgroup`).
    pub force_no_cgroup: bool,
    /// `--log` destination.
    pub log: Option<OsString>,
    /// `--log-format`.
    pub log_format: Option<OsString>,
}

/// Parse `args` and execute the requested command.
///
/// `args[0]` is the program name. Returns the process exit code.
pub fn run(args: &[OsString]) -> Result<u8> {
    let mut global = Global::default();
    let mut i = 1;

    // Global options come before the subcommand.
    while i < args.len() {
        let arg = &args[i];
        let s = arg.to_string_lossy();

        if s == "--" {
            i += 1;
            break;
        }
        if !s.starts_with('-') {
            break;
        }

        match s.as_ref() {
            "-v" | "-V" | "--version" => {
                commands::version::print();
                return Ok(0);
            }
            "--debug" => {
                global.debug = true;
                log::set_verbosity(Verbosity::Debug);
            }
            "--systemd-cgroup" => global.systemd_cgroup = true,
            "--rootless" => { /* accepted and ignored, per spec */ }
            "--root" => {
                i += 1;
                global.root = Some(value_arg(args, i, "--root")?);
            }
            "--cgroup-manager" => {
                i += 1;
                let v = value_arg(args, i, "--cgroup-manager")?;
                apply_cgroup_manager(&mut global, &v.to_string_lossy())?;
            }
            "--log" => {
                i += 1;
                global.log = Some(value_arg(args, i, "--log")?);
            }
            "--log-format" => {
                i += 1;
                let v = value_arg(args, i, "--log-format")?;
                apply_log_format(&mut global, &v.to_string_lossy())?;
            }
            "--log-level" => {
                i += 1;
                let v = value_arg(args, i, "--log-level")?;
                apply_verbosity(&mut global, &v.to_string_lossy())?;
            }
            _ if s.starts_with("--cgroup-manager=") => {
                apply_cgroup_manager(&mut global, &s["--cgroup-manager=".len()..])?;
            }
            _ if s.starts_with("--log-format=") => {
                apply_log_format(&mut global, &s["--log-format=".len()..])?;
            }
            _ if s.starts_with("--log-level=") => {
                apply_verbosity(&mut global, &s["--log-level=".len()..])?;
            }
            _ if s.starts_with("--log=") => {
                global.log = Some(OsString::from(&s["--log=".len()..]));
            }
            _ if s.starts_with("--root=") => {
                global.root = Some(OsString::from(&s["--root=".len()..]));
            }
            _ => {
                return Err(CrageError::usage(format!("unknown option `{s}`")));
            }
        }
        i += 1;
    }

    let Some(cmd) = args.get(i) else {
        return Err(CrageError::usage("please specify a command"));
    };
    let cmd = cmd.to_string_lossy().into_owned();
    let rest = &args[i + 1..];

    // Command-scoped executable isolation (security/CVE-2019-5736.md, T026).
    // Only commands whose call path can enter container-controlled namespaces
    // (create/run/exec) re-execute from a sealed anonymous image; host-only
    // commands skip it. Unknown/new commands fail closed. On the already-cloned
    // process this returns immediately; on the first invocation it replaces the
    // image and never returns.
    if commands::requires_executable_isolation(&cmd) {
        crate::cloned_binary::ensure_cloned_binary(args)?;
    }

    log::debug(format_args!("dispatching command `{cmd}`"));
    commands::dispatch(&global, &cmd, rest)
}

/// Fetch the value at `args[i]` for a global option, or report a usage error.
///
/// Callers increment `i` to point at the value before calling (the loop then
/// advances past it).
fn value_arg(args: &[OsString], i: usize, option: &str) -> Result<OsString> {
    args.get(i)
        .cloned()
        .ok_or_else(|| CrageError::usage(format!("`{option}` requires an argument")))
}

/// Apply a `--cgroup-manager` value (`../spec/subsystems/cli.md` §2.1).
fn apply_cgroup_manager(global: &mut Global, value: &str) -> Result<()> {
    match value {
        "systemd" => global.systemd_cgroup = true,
        "cgroupfs" => global.systemd_cgroup = false,
        "disabled" => global.force_no_cgroup = true,
        other => {
            return Err(CrageError::usage(format!(
                "unknown cgroup manager `{other}`"
            )))
        }
    }
    Ok(())
}

/// Validate and store a `--log-format` value (`text|json`).
fn apply_log_format(global: &mut Global, value: &str) -> Result<()> {
    match value {
        "text" | "json" => {
            global.log_format = Some(OsString::from(value));
            Ok(())
        }
        other => Err(CrageError::usage(format!(
            "unknown log format `{other}` specified"
        ))),
    }
}

/// Apply a `--log-level` value to the global verbosity.
///
/// Spec: `../spec/subsystems/error-handling-and-logging.md` §2; unknown values
/// are a usage error (`../spec/subsystems/cli.md` §9).
fn apply_verbosity(global: &mut Global, value: &str) -> Result<()> {
    match value {
        "error" => log::set_verbosity(Verbosity::Error),
        "warning" => log::set_verbosity(Verbosity::Warning),
        "debug" => {
            global.debug = true;
            log::set_verbosity(Verbosity::Debug);
        }
        other => {
            return Err(CrageError::usage(format!(
                "unknown verbosity `{other}` specified"
            )))
        }
    }
    Ok(())
}

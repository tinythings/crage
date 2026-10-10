//! Shared helpers for the lifecycle commands (`create`/`run`/`start`/`kill`/
//! `delete`).
//!
//! Spec: `../spec/subsystems/lifecycle.md`, `../spec/subsystems/configuration.md` §7.

use crate::cli::Global;
use crate::commands::args::{resolve_create_paths, Scanned};
use crate::config::Config;
use crate::container::{self, Context};
use crate::error::{CrageError, Result};
use std::path::PathBuf;

/// The container id (first positional).
pub fn id_from(scanned: &Scanned) -> Result<String> {
    scanned.positionals()[0]
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| CrageError::usage("container id is not valid UTF-8"))
}

/// Resolve bundle/config/config file, load the config, and build the context
/// for `create`/`run`.
pub fn create_context_and_config(
    global: &Global,
    scanned: &Scanned,
    detach: bool,
) -> Result<(Context, Config)> {
    let cwd = std::env::current_dir()
        .map_err(|e| CrageError::new(e.raw_os_error().unwrap_or(0), "getcwd failed"))?;
    let paths = resolve_create_paths(scanned, &cwd)?;

    // Relative rootfs/mount sources and the default `config.json` resolve
    // against the bundle (`configuration.md` §7.3).
    std::env::set_current_dir(&paths.bundle).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("chdir `{}` failed", paths.bundle.display()),
        )
    })?;

    let config_path = if paths.config.is_absolute() {
        paths.config.clone()
    } else {
        paths.bundle.join(&paths.config)
    };
    let config = Config::load_file(&config_path)?;

    let mut ctx = container::context(
        id_from(scanned)?,
        paths.bundle,
        config_path,
        global.root.clone(),
        scanned.has("no-pivot"),
        paths.pid_file,
        scanned.has("keep"),
        detach,
    );
    ctx.console_socket = scanned.value("console-socket").map(PathBuf::from);
    Ok((ctx, config))
}

/// Minimal context for commands that only need the id and state root.
pub fn simple_context(global: &Global, id: String) -> Context {
    container::context(
        id,
        PathBuf::new(),
        PathBuf::new(),
        global.root.clone(),
        false,
        None,
        false,
        false,
    )
}

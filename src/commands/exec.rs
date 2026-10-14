//! `crage exec` — run a process in an existing container (`cli.md` §2.3).
//!
//! Runtime errors exit 255 (`EXIT_EXEC_FAILURE`); the exec'd process's own exit
//! code is propagated otherwise.

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::config::Config;
use crate::container;
use crate::error::{CrageError, Result};
use crate::status;

/// Execute `exec`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let id = lifecycle::id_from(scanned)?;
    let run_dir = status::resolve_run_dir(global.root.as_deref());

    // Inherit the container's process security fields and its namespace list
    // from the persisted config (required to join the right namespaces).
    let config = Config::load_file(&run_dir.join(&id).join(status::CONFIG_FILE)).ok();
    let mut process = config
        .as_ref()
        .and_then(|c| c.process.clone())
        .unwrap_or_default();

    let positionals = scanned.positionals();
    if positionals.len() >= 2 {
        process.args = positionals[1..]
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
    } else if let Some(path) = scanned.value("process") {
        // containerd-shim-runc-v2 invokes `exec --process <process.json> <id>`;
        // the standalone OCI process document supplies args/env/cwd and the
        // security fields applied by `container::exec`. Load failures and
        // unsupported settings are exec runtime errors (exit 255).
        process = crate::config::load_exec_process(std::path::Path::new(path))
            .map_err(CrageError::as_exec)?;
    } else {
        return Err(CrageError::usage("`exec` requires a command"));
    }
    // Inherit the runtime environment when the config provides none.
    if process.env.is_empty() {
        process.env = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    }

    let mut ctx = lifecycle::simple_context(global, id);
    ctx.detach = scanned.has("detach");
    // `--pid-file` is the OCI exec pid contract used by
    // containerd-shim-runc-v2: the host-visible pid of the exec payload is
    // published only after the `execve` success gate (`lifecycle.md` §7.8).
    ctx.pid_file = scanned
        .value("pid-file")
        .map(std::path::PathBuf::from);
    let result = match config.as_ref() {
        Some(config) => container::exec(&ctx, config, &process),
        // No persisted config (corrupt/missing): exec cannot know which
        // namespaces to join, so fail closed instead of guessing.
        None => Err(CrageError::new(
            0,
            "container config.json is missing or unreadable",
        )),
    };
    match result {
        Ok(code) => Ok(code as u8),
        Err(e) => {
            crate::log::error(e.errno, format_args!("crage: {}", e.message));
            Ok(255)
        }
    }
}

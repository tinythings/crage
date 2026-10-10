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

    // Inherit the container's process security fields from the persisted config.
    let mut process = Config::load_file(&run_dir.join(&id).join(status::CONFIG_FILE))
        .ok()
        .and_then(|c| c.process)
        .unwrap_or_default();

    let positionals = scanned.positionals();
    if positionals.len() >= 2 {
        process.args = positionals[1..]
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
    } else if scanned.has("process") {
        return Err(CrageError::new(0, "exec --process is not implemented yet"));
    } else {
        return Err(CrageError::usage("`exec` requires a command"));
    }
    // Inherit the runtime environment when the config provides none.
    if process.env.is_empty() {
        process.env = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    }

    let ctx = lifecycle::simple_context(global, id);
    match container::exec(&ctx, &process) {
        Ok(code) => Ok(code as u8),
        Err(e) => {
            crate::log::error(e.errno, format_args!("crage: {}", e.message));
            Ok(255)
        }
    }
}

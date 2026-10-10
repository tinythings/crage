//! `crage run CONTAINER` — create + start in one; returns the payload exit code.

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::container;
use crate::error::Result;

/// Execute `run`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let detach = scanned.has("detach");
    let (ctx, config) = lifecycle::create_context_and_config(global, scanned, detach)?;
    let code = container::run(&ctx, &config)?;
    Ok(code as u8)
}

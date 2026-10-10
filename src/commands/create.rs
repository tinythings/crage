//! `crage create CONTAINER` — spawn the init and publish status (`created`).

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::container;
use crate::error::Result;

/// Execute `create`. `create` always detaches (`lifecycle.md` §7.3).
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let (ctx, config) = lifecycle::create_context_and_config(global, scanned, true)?;
    container::create(&ctx, &config)?;
    Ok(0)
}

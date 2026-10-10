//! `crage kill CONTAINER [SIGNAL]` — signal the container init.

use crate::cli::Global;
use crate::commands::args::{kill_signal, Scanned};
use crate::commands::lifecycle;
use crate::container;
use crate::error::Result;

/// Execute `kill`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let ctx = lifecycle::simple_context(global, lifecycle::id_from(scanned)?);
    let signal = container::parse_signal(kill_signal(scanned.positionals()))?;
    container::kill(&ctx, signal)?;
    Ok(0)
}

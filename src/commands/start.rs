//! `crage start CONTAINER` — unblock the init via `exec.fifo` (`running`).

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::container;
use crate::error::Result;

/// Execute `start`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let ctx = lifecycle::simple_context(global, lifecycle::id_from(scanned)?);
    container::start(&ctx)?;
    Ok(0)
}

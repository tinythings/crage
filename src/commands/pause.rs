//! `crage pause CONTAINER` — freeze the container cgroup.

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::container;
use crate::error::Result;

/// Execute `pause`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let ctx = lifecycle::simple_context(global, lifecycle::id_from(scanned)?);
    container::pause(&ctx)?;
    Ok(0)
}

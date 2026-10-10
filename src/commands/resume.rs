//! `crage resume CONTAINER` — thaw the container cgroup.

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::container;
use crate::error::Result;

/// Execute `resume`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let ctx = lifecycle::simple_context(global, lifecycle::id_from(scanned)?);
    container::resume(&ctx)?;
    Ok(0)
}

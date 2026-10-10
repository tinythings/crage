//! `crage delete CONTAINER` — remove the container state directory.

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::commands::lifecycle;
use crate::container;
use crate::error::Result;

/// Execute `delete`.
pub fn run(global: &Global, scanned: &Scanned) -> Result<u8> {
    let ctx = lifecycle::simple_context(global, lifecycle::id_from(scanned)?);
    container::delete(&ctx, scanned.has("force"))?;
    Ok(0)
}

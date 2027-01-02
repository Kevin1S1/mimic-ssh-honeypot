mod digest;
mod hostkey;
mod limiter;
mod scp;
mod sftp;
mod ssh;

use crate::config::Config;
use anyhow::Result;
use std::sync::Arc;

/// How many bytes one packet of a transfer may fill or move on the async worker.
const MAX_INLINE_COST: usize = 1024 * 1024;

/// The bytes written to extend `data` to `end`: the gap before the new part is
/// filled with zeros, and a full buffer moves as a whole.
fn growth_cost(data: &Vec<u8>, end: u64) -> usize {
    let end = usize::try_from(end).unwrap_or(usize::MAX);
    let moved = if end > data.capacity() { data.len() } else { 0 };
    end.saturating_sub(data.len()).saturating_add(moved)
}

pub async fn run(config: Config) -> Result<()> {
    crate::logging::spawn_retention_reaper(&config.logging);
    ssh::serve(Arc::new(config)).await
}

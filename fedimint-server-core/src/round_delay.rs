//! Fedi: override of this guardian's AlephBFT round delay.
//!
//! A guardian's `broadcast_round_delay_ms` in its local config is the least
//! time between two units it creates, 50 ms by default. Units then follow each
//! other as fast as the guardians' round trips allow, a few per second, and a
//! guardian sends each of its peers every unit, whether it carries items or
//! not. A longer delay sends fewer units, at the cost of ordering latency: an
//! item is ordered a few rounds after the unit that carries it. Which delay a
//! guardian uses is its own choice: a round still completes once units of a
//! threshold of guardians arrive, so guardians with different delays agree.
//!
//! The session of a federation has a fixed number of rounds, so the delay also
//! stretches sessions; the process driving `fedimintd` raises its session
//! timeout to match. That process sets the override through
//! `fedimint_server::config::driven::Features`; without it the local config
//! applies.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The override in milliseconds, 0 for none.
static OVERRIDE_MS: AtomicU64 = AtomicU64::new(0);

/// The round delay that replaces the local config's, if any.
pub fn round_delay() -> Option<Duration> {
    match OVERRIDE_MS.load(Ordering::Relaxed) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    }
}

/// Set or clear the override; returns the previous one. It applies to the next
/// unit this guardian creates.
pub fn set_round_delay(delay: Option<Duration>) -> Option<Duration> {
    let ms = delay.map_or(0, |delay| {
        u64::try_from(delay.as_millis()).unwrap_or(u64::MAX).max(1)
    });
    match OVERRIDE_MS.swap(ms, Ordering::Relaxed) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    }
}

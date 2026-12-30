// SPDX-License-Identifier: GPL-3.0-only

use crate::lease::{renew_backoff_secs, retry_backoff_secs};

/// Tracks when the next retransmission is due, in seconds on a monotonic clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacerState {
    last_tx_secs: Option<u64>,
    next_retry_secs: u64,
}

impl PacerState {
    /// A pacer that is due at once.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_tx_secs: None,
            next_retry_secs: 0,
        }
    }

    /// True if no packet has been sent yet or at least `next_retry_secs` have
    /// elapsed since `last_tx_secs`.
    #[must_use]
    pub const fn due(&self, now_secs: u64) -> bool {
        match self.last_tx_secs {
            None => true,
            Some(last) => now_secs.saturating_sub(last) >= self.next_retry_secs,
        }
    }

    /// Record a transmission at `now_secs` and schedule the RFC 2131 backoff.
    pub fn record_tx(&mut self, now_secs: u64, attempt: u8, jitter_byte: u8) {
        self.last_tx_secs = Some(now_secs);
        self.next_retry_secs = retry_backoff_secs(attempt, jitter_byte);
    }

    /// Record a `RENEWING` / `REBINDING` transmission at `now_secs` and schedule
    /// the RFC 2131 Section 4.4.5 half-remaining-time backoff (60s floor).
    pub fn record_renew_tx(&mut self, now_secs: u64, remaining_secs: u64) {
        self.last_tx_secs = Some(now_secs);
        self.next_retry_secs = renew_backoff_secs(remaining_secs);
    }

    /// Seconds remaining until `now_secs` reaches the next retransmission deadline.
    #[must_use]
    pub const fn secs_until_due(&self, now_secs: u64) -> u64 {
        match self.last_tx_secs {
            None => 0,
            Some(last) => self
                .next_retry_secs
                .saturating_sub(now_secs.saturating_sub(last)),
        }
    }

    /// Reset pacing so the next state entry transmits immediately.
    pub fn reset(&mut self) {
        self.last_tx_secs = None;
        self.next_retry_secs = 0;
    }
}

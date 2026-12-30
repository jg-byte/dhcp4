// SPDX-License-Identifier: GPL-3.0-only

use std::time::{Duration, Instant};

use super::{ConflictBackoff, DECLINE_HOLD_OFF};

#[test]
fn brief_bindings_and_link_changes_do_not_bypass_conflict_backoff() {
    let mut backoff = ConflictBackoff::default();
    let mut now = Instant::now();
    for n in 0..=u8::MAX {
        // Alternate an unsuccessful probe with a claim after binding.
        if n % 2 != 0 {
            backoff.bound(now);
            now += Duration::from_secs(1);
        }
        backoff.unbound(now);
        let delay = backoff.decline(now);
        assert_eq!(delay.as_secs(), [10, 20, 40, 80][usize::from(n.min(3))]);
        backoff.unbound(now);
        assert_eq!(backoff.remaining(now), Some(delay));
        now += delay;
        assert_eq!(backoff.remaining(now), None);
    }
    // Renewals preserve the start of a continuous period of ownership.
    backoff.bound(now);
    backoff.bound(now + Duration::from_secs(30));
    now += ConflictBackoff::RATE_LIMIT_INTERVAL;
    backoff.unbound(now);
    assert_eq!(backoff.decline(now), DECLINE_HOLD_OFF);
}

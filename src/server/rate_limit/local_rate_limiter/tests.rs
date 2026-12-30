// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
use std::time::Duration;

use super::{Gcra, LocalRateLimiter};
use crate::server::clock;

#[test]
fn a_client_rejection_preserves_the_pool_budget() {
    use super::RateLimiter;

    let interval = Duration::from_millis(15);
    let client_burst = NonZeroU32::new(2).expect("the client can send two packets");
    let pool_burst = NonZeroU32::new(3).expect("the pool has one more packet than the client");
    let client = Gcra::new(interval, client_burst).expect("two intervals fit in a duration");
    let pool = Gcra::new(interval, pool_burst).expect("three intervals fit in a duration");
    let mut limiter = LocalRateLimiter::new(client, pool);
    let busy = [0x02, 0, 0, 0, 0, 1];
    let other = [0x02, 0, 0, 0, 0, 2];
    let now = clock::secs(1);
    for _ in 0..client_burst.get() {
        assert!(limiter.admit(busy, now));
    }
    assert!(!limiter.admit(busy, now));
    assert!(limiter.admit(other, now), "the pool has one packet left");
    assert!(!limiter.admit(other, now), "the pool burst is exhausted");
}

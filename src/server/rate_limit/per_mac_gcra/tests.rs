// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
use std::time::Duration;

use super::{Gcra, PerMacGcra};
use crate::server::{MonoTime, clock};

const INTERVAL: Duration = Duration::from_millis(250);
const BURST: NonZeroU32 = NonZeroU32::new(2).expect("the test needs a two-packet burst");

#[test]
fn a_used_template_still_starts_each_bucket_full() {
    let mut template =
        Gcra::new(Duration::from_secs(1), NonZeroU32::MIN).expect("one interval fits");
    assert!(template.allow(clock::secs(2)));
    let mut buckets = PerMacGcra::new(template);
    let mac = [2; 6];
    assert!(buckets.allow(mac, clock::secs(0)));
    assert!(!buckets.allow(mac, clock::secs(0)));
    assert!(buckets.allow(mac, clock::secs(1)));
}

fn exhaust(limiter: &mut PerMacGcra, mac: [u8; 6], now: MonoTime) {
    for _ in 0..BURST.get() {
        assert!(limiter.allow(mac, now), "initial burst refused for {mac:?}");
    }
    assert!(!limiter.allow(mac, now), "burst exceeded for {mac:?}");
}

#[test]
fn colliding_addresses_share_a_budget_until_idle() {
    let template = Gcra::new(INTERVAL, BURST).expect("two intervals fit in a duration");
    let idle_after = INTERVAL * BURST.get();
    let client = [0x02, 0, 0, 0, 0, 1];
    // Flipping the high bit of the last octet preserves the low six hash bits.
    let colliding = [0x02, 0, 0, 0, 0, 0x81];
    let independent = [0x02, 0, 0, 0, 0, 2];
    for start in [
        Duration::ZERO,
        Duration::from_secs(1),
        Duration::MAX.saturating_sub(idle_after),
        Duration::MAX,
    ] {
        let now = MonoTime::new(start);
        let mut limiter = PerMacGcra::new(template);
        exhaust(&mut limiter, client, now);
        assert!(!limiter.allow(colliding, now), "a busy bucket is shared");
        exhaust(&mut limiter, independent, now);
        if let Some(idle) = start.checked_add(idle_after) {
            exhaust(&mut limiter, colliding, MonoTime::new(idle));
        }
    }
}

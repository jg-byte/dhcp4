// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
use std::time::Duration;

use super::{Gcra, LocalRateLimiter, PerMacGcra, RateLimiter};
use crate::server::{MonoTime, clock};

/// Each client gets its own budget, and all clients together share the
/// pool's; a request refused by its client's budget does not use the pool's.
#[test]
fn local_limiter_paces_each_client_and_the_whole_pool() {
    const EMISSION: Duration = Duration::from_millis(15);
    const PER_MAC: NonZeroU32 = NonZeroU32::new(2).unwrap();
    const POOL: NonZeroU32 = NonZeroU32::new(3).unwrap();
    let mut limiter = LocalRateLimiter::new(
        Gcra::new(EMISSION, PER_MAC).unwrap(),
        Gcra::new(EMISSION, POOL).unwrap(),
    );
    let busy = [0x02, 0, 0, 0, 0, 1];
    let other = [0x02, 0, 0, 0, 0, 2];
    let now = clock::secs(1);
    for _ in 0..PER_MAC.get() {
        assert!(limiter.admit(busy, now));
    }
    assert!(!limiter.admit(busy, now));
    for _ in PER_MAC.get()..POOL.get() {
        assert!(limiter.admit(other, now));
    }
    assert!(!limiter.admit(other, now));
}

/// A caller may have already used the template budget before handing it over.
#[test]
fn a_used_template_still_starts_each_bucket_full() {
    let mut template = Gcra::new(Duration::from_secs(1), NonZeroU32::MIN).unwrap();
    assert!(template.allow(clock::secs(2)));
    let mut buckets = PerMacGcra::new(template);
    let mac = [2; 6];
    assert!(buckets.allow(mac, clock::secs(0)));
    assert!(!buckets.allow(mac, clock::secs(0)));
    assert!(buckets.allow(mac, clock::secs(1)));
}

/// MACs in different buckets never share a budget, and MACs in one bucket
/// share its budget until it is idle, from any start time including the end
/// of the clock.
#[test]
fn per_mac_buckets_isolate_and_collide_as_documented() {
    const EMISSION: Duration = Duration::from_millis(250);
    const BURST: NonZeroU32 = NonZeroU32::new(2).unwrap();
    let limiter = Gcra::new(EMISSION, BURST).unwrap();
    let idle_after = EMISSION * BURST.get();
    let m1 = [0x02, 0, 0, 0, 0, 1];
    // The 64-bucket policy uses the low six bits of the hash. Changing
    // only the high bit of the last octet preserves those bits.
    let same = [0x02, 0, 0, 0, 0, 0x81];
    let other = [0x02, 0, 0, 0, 0, 2];
    let exhaust = |pm: &mut PerMacGcra, mac, now| {
        for _ in 0..BURST.get() {
            assert!(pm.allow(mac, now));
        }
        assert!(!pm.allow(mac, now));
    };
    for start in [
        Duration::ZERO,
        Duration::from_secs(1),
        Duration::MAX.checked_sub(idle_after).unwrap(),
        Duration::MAX,
    ] {
        let now = MonoTime::new(start);
        let mut pm = PerMacGcra::new(limiter);
        exhaust(&mut pm, m1, now);
        exhaust(&mut pm, other, now);

        let mut pm = PerMacGcra::new(limiter);
        exhaust(&mut pm, m1, now);
        assert!(!pm.allow(same, now), "a busy bucket is shared");
        if let Some(idle) = start.checked_add(idle_after) {
            exhaust(&mut pm, same, MonoTime::new(idle));
        }
    }
}

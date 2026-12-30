// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
use std::time::Duration;

use super::{Gcra, LocalRateLimiter, MonoTime, PerMacGcra, RateLimiter};
use crate::server::clock;

/// From any start time, including the end of the clock, the limiter admits
/// its burst at once and then one packet per emission interval, and refuses a
/// configuration whose burst does not fit in a `Duration`.
#[test]
fn gcra_enforces_smooth_pacing() {
    const EMISSION: Duration = Duration::from_millis(15);
    const BURST: NonZeroU32 = NonZeroU32::new(2).unwrap();
    let limiter = Gcra::new(EMISSION, BURST).unwrap();
    let just_short = EMISSION.checked_sub(Duration::from_nanos(1)).unwrap();
    for start in [
        Duration::from_secs(1),
        Duration::MAX.checked_sub(EMISSION).unwrap(),
        Duration::MAX,
    ] {
        let at = |elapsed: Duration| MonoTime::new(start.saturating_add(elapsed));
        let mut g = limiter;
        for _ in 0..BURST.get() {
            assert!(g.allow(at(Duration::ZERO)));
        }
        assert!(!g.allow(at(Duration::ZERO)), "burst exceeded at {start:?}");
        if start.checked_add(EMISSION).is_some() {
            assert!(!g.allow(at(just_short)));
            assert!(g.allow(at(EMISSION)));
        }
    }
    assert!(Gcra::new(Duration::MAX, NonZeroU32::MIN).is_some());
    assert!(Gcra::new(Duration::MAX, BURST).is_none());
}

/// An arrival stamped earlier than the latest one is charged as if it came
/// at the latest, so an out-of-order clock cannot reopen the budget.
#[test]
fn gcra_charges_late_stamped_arrivals_at_the_latest_time() {
    const EMISSION: Duration = Duration::from_millis(15);
    const BURST: NonZeroU32 = NonZeroU32::new(2).unwrap();
    let latest = clock::secs(1);
    let mut g = Gcra::new(EMISSION, BURST).unwrap();
    assert!(g.allow(latest));
    assert!(g.allow(MonoTime::default()));
    assert!(!g.allow(latest));
}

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
    let mut others = (2u8..=u8::MAX)
        .map(|b| [0x02, 0, 0, 0, b, 1])
        .filter(|&m| PerMacGcra::bucket(m) != PerMacGcra::bucket(busy));
    let now = clock::secs(1);
    for _ in 0..PER_MAC.get() {
        assert!(limiter.admit(busy, now));
    }
    assert!(!limiter.admit(busy, now));
    for _ in PER_MAC.get()..POOL.get() {
        assert!(limiter.admit(others.next().unwrap(), now));
    }
    assert!(!limiter.admit(others.next().unwrap(), now));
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
    let b1 = PerMacGcra::bucket(m1);
    let mut candidates = (2u8..=u8::MAX).map(|b| [0x02, 0, 0, 0, b, 1]);
    let same = candidates
        .clone()
        .find(|&m| PerMacGcra::bucket(m) == b1)
        .expect("a colliding MAC among the candidates");
    let other = candidates
        .find(|&m| PerMacGcra::bucket(m) != b1)
        .expect("a MAC in another bucket");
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

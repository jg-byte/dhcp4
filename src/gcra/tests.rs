// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::{BucketedGcra, Gcra};

/// From any start time, including the end of the clock, the limiter admits
/// its burst at once and then one event per emission interval, and refuses a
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
        let at = |elapsed: Duration| start.saturating_add(elapsed);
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
    let latest = Duration::from_secs(1);
    let mut g = Gcra::new(EMISSION, BURST).unwrap();
    assert!(g.allow(latest));
    assert!(g.allow(Duration::ZERO));
    assert!(!g.allow(latest));
}

#[test]
fn keys_share_capacity_only_when_their_buckets_collide() {
    let interval = Duration::from_secs(1);
    let mut template = Gcra::new(interval, NonZeroU32::MIN).unwrap();
    assert!(template.allow(Duration::ZERO));

    let mut shared = BucketedGcra::<1>::new(template);
    assert!(shared.allow(b"first", Duration::ZERO));
    assert!(!shared.allow(b"second", Duration::ZERO));
    assert!(shared.allow(b"second", interval));

    let mut split = BucketedGcra::<2>::new(template);
    assert!(split.allow(b"key-0", Duration::ZERO));
    assert!(split.allow(b"key-1", Duration::ZERO));
    assert!(!split.allow(b"key-0", Duration::ZERO));
}

// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::Budget;

/// Nanoseconds in one second, the bound of `Duration`'s sub-second part.
const NANOS_PER_SEC: u32 = 1_000_000_000;

/// Any `Duration`.
fn any_duration() -> Duration {
    Duration::new(kani::any(), kani::any_where(|n: &u32| *n < NANOS_PER_SEC))
}

/// With a burst of two, from any start time including the end of the clock,
/// exactly two back-to-back events conform, and the next conforms once one
/// emission interval has passed.
#[kani::proof]
fn gcra_enforces_burst() {
    const EMISSION: Duration = Duration::from_millis(15);
    const BURST: NonZeroU32 = NonZeroU32::new(2).expect("the proof uses a two-event burst");
    let mut budget =
        Budget::new(EMISSION, BURST).expect("two emission intervals fit in a duration");
    let start = any_duration();
    for _ in 0..BURST.get() {
        assert!(budget.allow(start));
    }
    assert!(!budget.allow(start));
    let arrival = any_duration();
    kani::assume(arrival >= start);
    assert_eq!(
        budget.allow(arrival),
        arrival.saturating_sub(start) >= EMISSION
    );
    kani::cover!(start == Duration::MAX, "burst at the end of the clock");
}

/// No arithmetic overflow for any emission interval and burst over any three
/// arrivals, including arrivals at the end of the clock and out of order.
#[kani::proof]
fn gcra_never_overflows() {
    let Some(mut budget) = Budget::new(any_duration(), kani::any()) else {
        return;
    };
    for _ in 0..3 {
        let _ = budget.allow(any_duration());
    }
}

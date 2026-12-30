// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::Budget;

const NANOS_PER_SECOND: u32 = 1_000_000_000;

fn any_duration() -> Duration {
    // Keep the subsecond part in range even when the seconds are at u64::MAX.
    let nanos = kani::any_where(|nanos: &u32| *nanos < NANOS_PER_SECOND);
    Duration::new(kani::any(), nanos)
}

/// A full burst consumes all capacity, even at the end of the clock.
/// The next event requires at least one interval.
#[kani::proof]
fn gcra_enforces_burst() {
    const INTERVAL: Duration = Duration::from_millis(15);
    const BURST: NonZeroU32 = NonZeroU32::new(2).expect("the proof uses a two-event burst");
    let mut budget = Budget::new(INTERVAL, BURST).expect("two intervals fit in a duration");
    let start = any_duration();
    for _ in 0..BURST.get() {
        assert!(budget.allow(start));
    }
    assert!(!budget.allow(start));
    let arrival = any_duration();
    kani::assume(arrival >= start);
    assert_eq!(
        budget.allow(arrival),
        arrival.saturating_sub(start) >= INTERVAL
    );
    kani::cover!(start == Duration::MAX, "burst at the end of the clock");
}

/// Three arrivals in any order cannot overflow a valid budget.
#[kani::proof]
fn gcra_never_overflows() {
    let Some(mut budget) = Budget::new(any_duration(), kani::any()) else {
        return;
    };
    for _ in 0..3 {
        let _ = budget.allow(any_duration());
    }
}

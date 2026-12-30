// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::Budget;

const INTERVAL: Duration = Duration::from_millis(15);
const BURST: NonZeroU32 = NonZeroU32::new(2).expect("the test needs two consecutive arrivals");

#[test]
fn a_full_burst_requires_one_interval_before_the_next_event() {
    let last_start = Duration::MAX.saturating_sub(INTERVAL);
    let just_short = INTERVAL.saturating_sub(Duration::from_nanos(1));
    for start in [Duration::from_secs(1), last_start, Duration::MAX] {
        let mut budget = Budget::new(INTERVAL, BURST).expect("two intervals fit in a duration");
        for _ in 0..BURST.get() {
            assert!(budget.allow(start), "initial burst refused at {start:?}");
        }
        assert!(!budget.allow(start), "burst exceeded at {start:?}");
        if let Some(next) = start.checked_add(INTERVAL) {
            assert!(!budget.allow(start.saturating_add(just_short)));
            assert!(budget.allow(next), "budget did not recover at {next:?}");
        }
    }
}

#[test]
fn a_zero_interval_admits_every_event() {
    let mut budget = Budget::new(Duration::ZERO, BURST).expect("a zero interval always fits");
    for _ in 0..=BURST.get() {
        assert!(budget.allow(Duration::ZERO));
    }
}

#[test]
fn burst_duration_must_fit_the_clock() {
    assert!(Budget::new(Duration::MAX, NonZeroU32::MIN).is_some());
    assert!(Budget::new(Duration::MAX, BURST).is_none());
}

#[test]
fn an_earlier_timestamp_cannot_restore_spent_capacity() {
    let mut budget = Budget::new(INTERVAL, BURST).expect("two intervals fit in a duration");
    let latest = Duration::from_secs(1);
    assert!(budget.allow(latest));
    assert!(budget.allow(Duration::ZERO));
    assert!(!budget.allow(latest));
}

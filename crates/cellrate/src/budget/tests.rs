// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::{Budget, Quota, Rejection};

const INTERVAL: Duration = Duration::from_millis(15);
const BURST: NonZeroU32 = NonZeroU32::new(2).expect("the test needs two consecutive arrivals");

#[test]
fn a_full_burst_requires_one_interval_before_the_next_event() {
    let last_start = Duration::MAX.saturating_sub(INTERVAL);
    let just_short = INTERVAL.saturating_sub(Duration::from_nanos(1));
    for start in [Duration::from_secs(1), last_start, Duration::MAX] {
        let mut budget =
            Budget::new(Quota::new(INTERVAL, BURST).expect("two intervals fit in a duration"));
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
    let mut budget =
        Budget::new(Quota::new(Duration::ZERO, BURST).expect("a zero interval always fits"));
    for _ in 0..=BURST.get() {
        assert!(budget.allow(Duration::ZERO));
    }
}

#[test]
fn burst_duration_must_fit_the_clock() {
    assert!(Quota::new(Duration::MAX, NonZeroU32::MIN).is_some());
    assert!(Quota::new(Duration::MAX, BURST).is_none());
}

#[test]
fn an_earlier_timestamp_cannot_restore_spent_capacity() {
    let mut budget =
        Budget::new(Quota::new(INTERVAL, BURST).expect("two intervals fit in a duration"));
    let latest = Duration::from_secs(1);
    assert!(budget.allow(latest));
    assert!(budget.allow(Duration::ZERO));
    assert!(!budget.allow(latest));
}

#[test]
fn a_backward_sample_includes_clock_catch_up_in_the_retry_delay() {
    let mut budget = Budget::new(Quota::new(INTERVAL, BURST).expect("two intervals fit"));
    budget.try_charge(INTERVAL, BURST).expect("initial burst");
    let before = budget;
    let delay = INTERVAL * BURST.get();
    assert_eq!(
        budget.try_charge(Duration::ZERO, NonZeroU32::MIN),
        Err(Rejection::RetryAfter(delay))
    );
    assert_eq!(budget, before);
    assert!(budget.allow(delay));
}

#[test]
fn a_retry_can_land_on_the_final_tick_but_never_wrap() {
    let mut budget = Budget::new(Quota::new(INTERVAL, BURST).expect("two intervals fit"));
    let start = Duration::MAX.saturating_sub(INTERVAL);
    budget.try_charge(start, BURST).expect("initial burst");
    assert_eq!(
        budget.check(start, NonZeroU32::MIN),
        Err(Rejection::RetryAfter(INTERVAL))
    );
    assert!(budget.allow(Duration::MAX));
    assert_eq!(
        budget.check(Duration::MAX, NonZeroU32::MIN),
        Err(Rejection::ClockExhausted)
    );
}

#[test]
fn charges_and_refunds_are_bounded_at_the_largest_interval() {
    let quota = Quota::new(Duration::MAX, NonZeroU32::MIN).expect("one interval fits");
    let mut budget = Budget::new(quota);
    let now = Duration::ZERO;
    assert_eq!(
        budget.try_charge(now, NonZeroU32::MAX),
        Err(Rejection::ExceedsBurst)
    );
    assert!(budget.allow(now));
    budget.refund(now, NonZeroU32::MAX);
    assert!(budget.allow(now));
    assert!(!budget.allow(now));
}

#[test]
fn shrinking_a_quota_does_not_forgive_outstanding_time() {
    let mut budget = Budget::new(Quota::new(INTERVAL, BURST).expect("two intervals fit"));
    let now = Duration::ZERO;
    budget.try_charge(now, BURST).expect("initial burst");
    budget.set_quota(
        now,
        Quota::new(INTERVAL, NonZeroU32::MIN).expect("one interval fits"),
    );
    assert!(!budget.allow(INTERVAL));
    budget.refund(INTERVAL, NonZeroU32::MIN);
    assert!(budget.allow(INTERVAL));
}

#[test]
fn a_permanent_rejection_overrides_a_delay_and_leaves_the_group_unchanged() {
    let quota = Quota::new(INTERVAL, BURST).expect("two intervals fit");
    let mut first = Budget::new(quota);
    let mut second = Budget::new(Quota::new(INTERVAL, NonZeroU32::MIN).expect("one interval fits"));
    let now = Duration::ZERO;
    assert!(first.allow(now));
    let before = [first, second];
    assert_eq!(
        Budget::try_charge_all([&mut first, &mut second], now, BURST),
        Err(Rejection::ExceedsBurst)
    );
    assert_eq!([first, second], before);
}

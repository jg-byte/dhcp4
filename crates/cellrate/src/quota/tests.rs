// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::{InvalidQuota, NANOS_PER_SECOND, Quota};
use crate::Budget;

#[test]
fn a_fractional_interval_never_earns_credit_early() {
    let quota = Quota::try_new_per_second(3).expect("three units fit");
    let mut budget = Budget::new(quota);
    for _ in 0..3 {
        assert!(budget.allow(Duration::ZERO));
    }
    assert!(!budget.allow(Duration::from_nanos(333_333_333)));
    assert!(budget.allow(Duration::from_nanos(333_333_334)));
}

#[test]
fn changing_the_burst_preserves_the_sustained_rate() {
    let quota = Quota::try_new_per_second(100)
        .expect("valid rate")
        .with_burst(1)
        .expect("one unit fits");
    let mut budget = Budget::new(quota);
    assert!(budget.allow(Duration::ZERO));
    assert!(!budget.allow(Duration::from_millis(9)));
    assert!(budget.allow(Duration::from_millis(10)));
}

#[test]
fn invalid_rates_never_silently_disable_limiting() {
    assert_eq!(Quota::try_new_per_second(0), Err(InvalidQuota::ZeroRate));
    assert_eq!(
        Quota::try_new_per_second(NANOS_PER_SECOND + 1),
        Err(InvalidQuota::RateTooHigh)
    );
    let quota = Quota::try_new_per_second(NANOS_PER_SECOND).expect("one unit per nanosecond");
    assert_eq!(quota.with_burst(0), Err(InvalidQuota::ZeroBurst));
    let slow = Quota::new(Duration::MAX, NonZeroU32::MIN).expect("one interval fits");
    assert_eq!(slow.with_burst(2), Err(InvalidQuota::BurstOverflow));
}

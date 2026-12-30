// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
use std::sync::Barrier;
use std::thread;
use std::time::Duration;

use super::{Quota, RateLimiter, Rejection};

const ONE: NonZeroU32 = NonZeroU32::MIN;
const INTERVAL: Duration = Duration::from_secs(3600);

#[test]
fn empty_charges_and_refunds_are_rejected_without_spending() {
    let limiter = RateLimiter::try_new_per_second(10).expect("valid rate");
    assert_eq!(limiter.try_charge(0), Err(Rejection::ZeroCost));
    assert_eq!(limiter.try_refund(0), Err(Rejection::ZeroCost));
    assert_eq!(limiter.try_charge(10), Ok(()));
}

#[test]
fn contending_workers_share_one_burst() {
    const WORKERS: usize = 8;
    let burst = NonZeroU32::new(3).expect("fewer permits than workers");
    let quota = Quota::new(INTERVAL, burst).expect("three hours fit");
    let shared = RateLimiter::new(quota);
    let start = Barrier::new(WORKERS);
    let admitted = thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..WORKERS {
            workers.push(scope.spawn(|| {
                start.wait();
                shared.allow().expect("contention waits for the lock")
            }));
        }
        let mut total = 0;
        for worker in workers {
            total += u32::from(worker.join().expect("worker completed"));
        }
        total
    });
    assert_eq!(admitted, burst.get());
}

#[test]
fn group_updates_preserve_outstanding_charges() {
    let quota = Quota::new(INTERVAL, ONE).expect("one hour fits");
    let shared = RateLimiter::new_with_quotas([quota, quota]);
    shared.try_charge(1).expect("initial burst");
    shared
        .try_set_quotas([quota, quota])
        .expect("exclusive access");
    assert!(matches!(
        shared.try_charge(1),
        Err(Rejection::RetryAfter(_))
    ));
    shared.try_refund(1).expect("exclusive access");
    shared.try_charge(1).expect("both budgets were refunded");
}

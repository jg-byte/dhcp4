// SPDX-License-Identifier: GPL-3.0-only

use core::future;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use crate::{self as cellrate, Budget, Quota, Rejection};

fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    let mut context = Context::from_waker(Waker::noop());
    pin!(future).poll(&mut context)
}

#[test]
fn cancelling_a_wait_spends_no_capacity() {
    let interval = Duration::from_millis(10);
    let quota = Quota::new(interval, NonZeroU32::MIN).expect("one interval fits");
    let mut budget = Budget::new(quota);
    assert!(budget.allow(Duration::ZERO));
    let before = budget;
    let request = cellrate::retry(
        || budget.try_charge(Duration::ZERO, NonZeroU32::MIN),
        async |reason| {
            assert_eq!(reason, Rejection::RetryAfter(interval));
            future::pending().await
        },
    );
    assert!(poll_once(request).is_pending());
    assert_eq!(budget, before);
    assert!(budget.allow(interval));
}

#[test]
fn a_wait_can_stop_or_retry_and_permanent_failures_never_wait() {
    let delay = Rejection::RetryAfter(Duration::from_nanos(1));
    let mut attempts = [Err(delay), Ok(())].into_iter();
    let success = cellrate::retry(
        || attempts.next().expect("only two attempts"),
        async |_| ControlFlow::Continue(()),
    );
    assert_eq!(poll_once(success), Poll::Ready(Ok(())));
    let stop = cellrate::retry(|| Err(delay), async |_| ControlFlow::Break(()));
    assert_eq!(poll_once(stop), Poll::Ready(Err(delay)));
    for reason in [
        Rejection::ExceedsBurst,
        Rejection::Full,
        Rejection::ClockExhausted,
    ] {
        let request = cellrate::retry(|| Err(reason), async |_| panic!("cannot retry {reason}"));
        assert_eq!(poll_once(request), Poll::Ready(Err(reason)));
    }
}

#[cfg(feature = "std")]
#[test]
fn contention_can_retry_but_poison_is_terminal() {
    let mut attempts = [Rejection::Contended, Rejection::Poisoned].into_iter();
    let request = cellrate::retry(
        || Err(attempts.next().expect("only two attempts")),
        async |reason| {
            assert_eq!(reason, Rejection::Contended);
            ControlFlow::Continue(())
        },
    );
    assert_eq!(poll_once(request), Poll::Ready(Err(Rejection::Poisoned)));
}

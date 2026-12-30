// SPDX-License-Identifier: GPL-3.0-only

use core::future;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use crate::{self as cellrate, Budget, Quota, Rejection};
#[cfg(feature = "std")]
use crate::{RateLimiter, Sharded};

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

#[cfg(feature = "std")]
fn unexpected_wait(delay: Duration) -> future::Ready<()> {
    panic!("an immediate decision requested a delay of {delay:?}");
}

#[cfg(feature = "std")]
#[test]
fn workers_can_move_pending_requests_between_threads() {
    fn require_send(_: impl Future + Send) {}

    let quota = Quota::try_new_per_second(100).expect("valid rate");
    let limiter = RateLimiter::new(quota);
    let keys = Sharded::<_, 2, 4>::new(quota);
    require_send(async move {
        limiter.acquire(1, |_| future::pending()).await?;
        keys.acquire(42, 1, |_| future::pending()).await
    });
}

#[cfg(feature = "std")]
#[test]
fn contention_uses_the_callers_timer_before_retrying() {
    let mut attempts = [Err(Rejection::Contended), Ok(())].into_iter();
    let mut waited = false;
    let request = super::acquire(
        || attempts.next().expect("only two attempts"),
        |delay| {
            assert!(!delay.is_zero(), "contending workers must back off");
            waited = true;
            future::ready(())
        },
    );
    assert_eq!(poll_once(request), Poll::Ready(Ok(())));
    assert!(waited);
}

#[cfg(feature = "std")]
#[test]
fn immediate_decisions_finish_on_the_first_poll() {
    let quota = Quota::new(Duration::from_secs(3600), NonZeroU32::MIN).expect("one hour fits");
    let limiter = RateLimiter::new(quota);
    assert_eq!(
        poll_once(limiter.acquire(0, unexpected_wait)),
        Poll::Ready(Err(Rejection::ZeroCost))
    );
    assert_eq!(
        poll_once(limiter.acquire(2, unexpected_wait)),
        Poll::Ready(Err(Rejection::ExceedsBurst))
    );
    assert_eq!(
        poll_once(limiter.acquire(1, unexpected_wait)),
        Poll::Ready(Ok(()))
    );
    assert_eq!(limiter.allow(), Ok(false));

    let keys = Sharded::<_, 1, 1>::new(quota);
    assert_eq!(
        poll_once(keys.acquire(1, 1, unexpected_wait)),
        Poll::Ready(Ok(()))
    );
    assert_eq!(
        poll_once(keys.acquire(2, 1, unexpected_wait)),
        Poll::Ready(Err(Rejection::Full))
    );
}

#[cfg(feature = "std")]
#[test]
fn a_wait_releases_the_lock_and_rechecks_capacity() {
    let interval = Duration::from_secs(3600);
    let quota = Quota::new(interval, NonZeroU32::MIN).expect("one hour fits");
    let limiter = RateLimiter::new(quota);
    limiter.try_charge(1).expect("initial burst");
    let mut waits = 0;
    let request = limiter.acquire(1, |delay| {
        assert!(!delay.is_zero() && delay <= interval);
        waits += 1;
        assert_eq!(waits, 1, "a refund should admit the next attempt");
        limiter
            .try_refund(1)
            .expect("the caller can use the lock while waiting");
        future::ready(())
    });
    assert_eq!(poll_once(request), Poll::Ready(Ok(())));
    assert_eq!(waits, 1);
    assert_eq!(limiter.allow(), Ok(false));
}

#[cfg(feature = "std")]
#[test]
fn cancelling_a_keyed_wait_preserves_the_unspent_unit() {
    let burst = NonZeroU32::new(2).expect("two units");
    let quota = Quota::new(Duration::from_secs(3600), burst).expect("two hours fit");
    let keys = Sharded::<_, 1, 1>::new(quota);
    assert_eq!(keys.allow(1), Ok(true));
    let request = keys.acquire(1, 2, |_| future::pending());
    assert!(poll_once(request).is_pending());
    assert_eq!(keys.allow(1), Ok(true));
    assert_eq!(keys.allow(1), Ok(false));
}

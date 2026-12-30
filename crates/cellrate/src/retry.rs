// SPDX-License-Identifier: GPL-3.0-only

use core::ops::ControlFlow;
#[cfg(feature = "std")]
use core::time::Duration;

use super::Rejection;

/// Retry a single atomic admission attempt using the caller's wait policy.
///
/// On a finite delay or lock contention, `wait` decides whether to sleep,
/// yield, or stop. Return [`ControlFlow::Continue`] after yielding to try
/// again, or [`ControlFlow::Break`] to return the rejection. An immediately
/// ready wait can spin if the clock does not advance.
///
/// Each attempt must sample time afresh. A rejected attempt must leave all
/// budgets uncharged. Dropping the future during a wait cancels the retry.
/// There are no reservations or queue ordering guarantees.
///
/// This example waits for quota delays of up to one second per attempt.
///
/// ```
/// use std::num::NonZeroU32;
/// use std::ops::ControlFlow;
/// use std::time::{Duration, Instant};
///
/// use cellrate::{Budget, Rejection};
///
/// async fn admit<Sleep: Future<Output = ()>>(
///     budget: &mut Budget,
///     origin: Instant,
///     sleep: impl Fn(Duration) -> Sleep,
/// ) -> Result<(), Rejection> {
///     cellrate::retry(
///         || budget.try_charge(origin.elapsed(), NonZeroU32::MIN),
///         async |reason| {
///             if let Rejection::RetryAfter(delay) = reason && delay <= Duration::from_secs(1) {
///                 sleep(delay).await;
///                 return ControlFlow::Continue(());
///             }
///             ControlFlow::Break(())
///         },
///     ).await
/// }
/// ```
///
/// # Errors
///
/// Returns the last rejection when the caller stops or the failure has no
/// automatic retry policy. Full tables and poisoned locks fail immediately.
pub async fn retry<Wait: Future<Output = ControlFlow<()>>>(
    mut attempt: impl FnMut() -> Result<(), Rejection>,
    mut wait: impl FnMut(Rejection) -> Wait,
) -> Result<(), Rejection> {
    loop {
        let Err(reason) = attempt() else {
            return Ok(());
        };
        match reason {
            Rejection::RetryAfter(_) => {}
            #[cfg(feature = "std")]
            Rejection::Contended => {}
            Rejection::ExceedsBurst | Rejection::ClockExhausted | Rejection::Full => {
                return Err(reason);
            }
            #[cfg(feature = "std")]
            Rejection::Poisoned | Rejection::ZeroCost => return Err(reason),
        }
        if wait(reason).await.is_break() {
            return Err(reason);
        }
    }
}

#[cfg(feature = "std")]
pub(super) async fn acquire<Sleep: Future<Output = ()>>(
    attempt: impl FnMut() -> Result<(), Rejection>,
    mut sleep: impl FnMut(Duration) -> Sleep,
) -> Result<(), Rejection> {
    // Lock contention gives no quota deadline. Yield to other workers
    // without spinning or tying the caller to an executor.
    const CONTENTION_BACKOFF: Duration = Duration::from_millis(1);
    retry(attempt, |reason| {
        let delay = if let Rejection::RetryAfter(delay) = reason {
            delay
        } else {
            // Only lock contention reaches the wait policy without a delay.
            CONTENTION_BACKOFF
        };
        let timer = sleep(delay);
        async move {
            timer.await;
            ControlFlow::Continue(())
        }
    })
    .await
}

#[cfg(test)]
mod tests;

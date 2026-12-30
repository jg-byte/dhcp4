// SPDX-License-Identifier: GPL-3.0-only

use core::ops::ControlFlow;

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
/// This example waits at most once and leaves the timer to its caller.
///
/// ```
/// use std::num::NonZeroU32;
/// use std::ops::ControlFlow;
/// use std::time::{Duration, Instant};
///
/// use cellrate::{Budget, Rejection};
///
/// async fn admit(
///     budget: &mut Budget,
///     origin: Instant,
///     mut sleep: impl AsyncFnMut(Duration),
/// ) -> Result<(), Rejection> {
///     let mut waited = false;
///     cellrate::retry(
///         || budget.try_charge(origin.elapsed(), NonZeroU32::MIN),
///         async |reason| {
///             if let Rejection::RetryAfter(delay) = reason && !waited {
///                 waited = true;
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
pub async fn retry(
    mut attempt: impl FnMut() -> Result<(), Rejection>,
    mut wait: impl AsyncFnMut(Rejection) -> ControlFlow<()>,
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
            Rejection::Poisoned => return Err(reason),
        }
        if wait(reason).await.is_break() {
            return Err(reason);
        }
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: GPL-3.0-only

use core::error::Error;
use core::fmt::{self, Display, Formatter};
use core::time::Duration;

/// Why a charge failed. No capacity was spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// The minimum delay from the supplied time if no other changes occur.
    RetryAfter(Duration),
    /// The cost exceeds a full burst under the current quota.
    ExceedsBurst,
    /// The earliest retry would be beyond [`Duration::MAX`] from the clock origin.
    ClockExhausted,
    /// Every slot in the selected table is in use by another key.
    Full,
    /// A charge or refund must account for at least one unit.
    #[cfg(feature = "std")]
    ZeroCost,
    /// Another thread owns the selected lock. The quota has not been checked.
    #[cfg(feature = "std")]
    Contended,
    /// An earlier operation panicked while holding this lock. Replace the limiter.
    #[cfg(feature = "std")]
    Poisoned,
}

impl Display for Rejection {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::RetryAfter(delay) => write!(formatter, "retry after {delay:?}"),
            Self::ExceedsBurst => formatter.write_str("cost exceeds the burst limit"),
            Self::ClockExhausted => formatter.write_str("retry time exceeds the clock range"),
            Self::Full => formatter.write_str("no idle slot for a new key"),
            #[cfg(feature = "std")]
            Self::ZeroCost => formatter.write_str("cost must be positive"),
            #[cfg(feature = "std")]
            Self::Contended => formatter.write_str("rate limiter is busy"),
            #[cfg(feature = "std")]
            Self::Poisoned => formatter
                .write_str("a previous operation panicked while holding the rate limiter lock"),
        }
    }
}

impl Error for Rejection {}

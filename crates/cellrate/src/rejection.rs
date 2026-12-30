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
}

impl Display for Rejection {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::RetryAfter(delay) => write!(formatter, "retry after {delay:?}"),
            Self::ExceedsBurst => formatter.write_str("cost exceeds the burst limit"),
            Self::ClockExhausted => formatter.write_str("retry time exceeds the clock range"),
            Self::Full => formatter.write_str("no idle slot for a new key"),
        }
    }
}

impl Error for Rejection {}

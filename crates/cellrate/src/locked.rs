// SPDX-License-Identifier: GPL-3.0-only

use std::sync::{Mutex, TryLockError};
use std::time::{Duration, Instant};

use super::Rejection;

/// One clock origin and one serialization point. Only the limiter can run
/// an operation under this lock. The guard never crosses an await point.
#[derive(Debug)]
pub(super) struct Locked<T> {
    origin: Instant,
    state: Mutex<State<T>>,
}

#[derive(Debug)]
struct State<T> {
    value: T,
    latest: Duration,
}

impl<T> Locked<T> {
    pub(super) fn new(value: T) -> Self {
        Self {
            origin: Instant::now(),
            state: Mutex::new(State {
                value,
                latest: Duration::ZERO,
            }),
        }
    }

    pub(super) fn try_update(
        &self,
        update: impl FnOnce(&mut T, Duration) -> Result<(), Rejection>,
    ) -> Result<(), Rejection> {
        let mut state = self.state.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Rejection::Contended,
            TryLockError::Poisoned(_) => Rejection::Poisoned,
        })?;
        let now = state.latest.max(self.origin.elapsed());
        state.latest = now;
        update(&mut state.value, now)
    }
}

#[cfg(test)]
mod tests;

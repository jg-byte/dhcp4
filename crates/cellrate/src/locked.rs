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
    #[must_use]
    pub(super) fn new(value: T) -> Self {
        Self {
            origin: Instant::now(),
            state: Mutex::new(State {
                value,
                latest: Duration::ZERO,
            }),
        }
    }

    pub(super) fn allow(
        &self,
        charge: impl FnOnce(&mut T, Duration) -> Result<(), Rejection>,
    ) -> Result<bool, Rejection> {
        let mut state = self.state.lock().map_err(|_| Rejection::Poisoned)?;
        match state.update(self.origin, charge) {
            Ok(()) => Ok(true),
            Err(Rejection::RetryAfter(_)) => Ok(false),
            Err(reason) => Err(reason),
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
        state.update(self.origin, update)
    }
}

impl<T> State<T> {
    fn update(
        &mut self,
        origin: Instant,
        operation: impl FnOnce(&mut T, Duration) -> Result<(), Rejection>,
    ) -> Result<(), Rejection> {
        self.latest = self.latest.max(origin.elapsed());
        operation(&mut self.value, self.latest)
    }
}

#[cfg(test)]
mod tests;

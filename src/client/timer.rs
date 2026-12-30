// SPDX-License-Identifier: GPL-3.0-only

//! Timer transitions have access to a phase, never to a mutable lease.
//! The caller supplies randomness only when a new transaction starts.

use std::time::Duration;

use super::{
    AcquireState, ClientRequest, LeasePhase, MAX_REBOOT_RETRIES, MAX_REQUEST_RETRIES, RenewTarget,
    State, TransactionId,
};
use crate::lease::Lease;

/// External signals for [`Session::on_timer`](super::Session::on_timer).
/// Both can occur on one wakeup. The default checks only the session's own
/// deadlines and starts acquisition if the session is new.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerInput {
    /// The retransmission timer has fired.
    pub retry_due: bool,
    /// Request early renewal of a bound lease.
    pub manual_renewal: bool,
}

impl TimerInput {
    /// A scheduled retransmission with no manual request.
    pub const RETRY: Self = Self {
        retry_due: true,
        manual_renewal: false,
    };
}

/// Time since the first REQUEST that established the current binding.
#[derive(Clone, Copy)]
pub(super) struct LeaseAge(Duration);

impl LeaseAge {
    #[cfg(any(test, kani))]
    pub(super) const fn from_secs(secs: u64) -> Self {
        Self(Duration::from_secs(secs))
    }

    pub(super) const fn elapsed(duration: Duration) -> Self {
        Self(duration)
    }

    fn until(self, secs: u32) -> Duration {
        Duration::from_secs(u64::from(secs)).saturating_sub(self.0)
    }
}

impl State {
    pub(super) fn timeout(self, age: LeaseAge, retry: Duration) -> Duration {
        match self {
            Self::Acquiring(AcquireState::Init | AcquireState::InitReboot { .. }) => Duration::ZERO,
            Self::Acquiring(_) => retry,
            Self::Leased(state) => {
                let timers = state.lease.timers;
                match state.phase {
                    LeasePhase::Bound => age.until(timers.t1_secs()),
                    LeasePhase::Renewing { .. } => age.until(timers.t2_secs()).min(retry),
                    LeasePhase::Rebinding { .. } => age.until(timers.lease_secs()).min(retry),
                }
            }
        }
    }
}

#[must_use]
pub(super) enum Tick {
    Wait,
    Restart,
    Expired,
    Send(ClientRequest),
}

impl AcquireState {
    pub(super) fn tick<E>(
        &mut self,
        due: bool,
        fresh: impl FnOnce() -> Result<TransactionId, E>,
    ) -> Result<Tick, E> {
        let request = match *self {
            Self::Init => {
                let xid = fresh()?;
                *self = Self::Selecting { xid, attempt: 0 };
                ClientRequest::Discover { xid, attempt: 0 }
            }
            Self::InitReboot { ip } => {
                let xid = fresh()?;
                *self = Self::Rebooting {
                    xid,
                    ip,
                    attempt: 0,
                };
                ClientRequest::RebootRequest {
                    xid,
                    ip,
                    attempt: 0,
                }
            }
            _ if !due => return Ok(Tick::Wait),
            Self::Selecting {
                xid,
                ref mut attempt,
            } => {
                *attempt = attempt.saturating_add(1);
                ClientRequest::Discover {
                    xid,
                    attempt: *attempt,
                }
            }
            Self::Requesting {
                xid,
                offer,
                ref mut attempt,
            } => {
                if *attempt >= MAX_REQUEST_RETRIES {
                    return Ok(Tick::Restart);
                }
                *attempt += 1;
                ClientRequest::Request {
                    xid,
                    offer,
                    attempt: *attempt,
                }
            }
            Self::Rebooting {
                xid,
                ip,
                ref mut attempt,
            } => {
                if *attempt >= MAX_REBOOT_RETRIES {
                    return Ok(Tick::Restart);
                }
                *attempt += 1;
                ClientRequest::RebootRequest {
                    xid,
                    ip,
                    attempt: *attempt,
                }
            }
        };
        Ok(Tick::Send(request))
    }
}

impl LeasePhase {
    pub(super) fn tick<E>(
        &mut self,
        lease: Lease,
        age: LeaseAge,
        input: TimerInput,
        fresh: impl FnOnce() -> Result<TransactionId, E>,
    ) -> Result<Tick, E> {
        let timers = lease.timers;
        let elapsed = age.0.as_secs();
        let remaining = u64::from(timers.lease_secs()).saturating_sub(elapsed);
        if remaining == 0 {
            return Ok(Tick::Expired);
        }
        let rebind = elapsed >= u64::from(timers.t2_secs());
        let (xid, attempt) = match *self {
            Self::Bound if input.manual_renewal || elapsed >= u64::from(timers.t1_secs()) => {
                (fresh()?, 0)
            }
            Self::Renewing { xid, .. } if rebind => (xid, 0),
            Self::Renewing { xid, attempt } | Self::Rebinding { xid, attempt }
                if input.retry_due =>
            {
                (xid, attempt.saturating_add(1))
            }
            _ => return Ok(Tick::Wait),
        };

        let (target, remaining_secs) = if rebind || matches!(self, Self::Rebinding { .. }) {
            *self = Self::Rebinding { xid, attempt };
            (RenewTarget::Broadcast, remaining)
        } else {
            *self = Self::Renewing { xid, attempt };
            (
                RenewTarget::Unicast(lease.server_id),
                u64::from(timers.t2_secs()) - elapsed,
            )
        };
        Ok(Tick::Send(ClientRequest::Renew {
            xid,
            ciaddr: lease.ip,
            target,
            remaining_secs,
            attempt,
        }))
    }
}

// SPDX-License-Identifier: GPL-3.0-only

//! Arbitrary starting states for exhaustive tests and Kani. These helpers
//! observe the production timer and reply decisions without installing a
//! lease or constructing a running session.

use std::convert::Infallible;
use std::time::Duration;

use super::{
    AcquireState, ClientConfig, ClientRequest, LeaseAge, LeasePhase, LeaseState, Offer, State,
    Tick, TimerInput, TransactionId,
};
use crate::lease::{Lease, UnicastIpv4};
use crate::wire::Packet;

impl State {
    /// The starting state, without a lease.
    pub(super) const INIT: Self = Self::Acquiring(AcquireState::Init);

    /// The state that asks for `ip` again after a restart.
    #[must_use]
    pub(super) const fn init_reboot(ip: UnicastIpv4) -> Self {
        Self::Acquiring(AcquireState::InitReboot { ip })
    }

    /// The state that waits for offers.
    #[must_use]
    pub(super) const fn selecting(xid: u32, attempt: u8) -> Self {
        Self::Acquiring(AcquireState::Selecting {
            xid: TransactionId::new(xid),
            attempt,
        })
    }

    /// The state that waits for `offer` to be confirmed.
    #[must_use]
    pub(super) const fn requesting(xid: u32, offer: Offer, attempt: u8) -> Self {
        Self::Acquiring(AcquireState::Requesting {
            xid: TransactionId::new(xid),
            offer,
            attempt,
        })
    }

    /// The state that waits for `ip` to be confirmed after a restart.
    #[must_use]
    pub(super) const fn rebooting(xid: u32, ip: UnicastIpv4, attempt: u8) -> Self {
        Self::Acquiring(AcquireState::Rebooting {
            xid: TransactionId::new(xid),
            ip,
            attempt,
        })
    }

    /// The state that holds a new lease.
    #[must_use]
    pub(super) const fn bound(lease: Lease) -> Self {
        Self::Leased(LeaseState {
            lease,
            phase: LeasePhase::Bound,
        })
    }

    /// The state that renews `lease` with the server that granted it.
    #[must_use]
    pub(super) const fn renewing(xid: u32, lease: Lease, attempt: u8) -> Self {
        Self::Leased(LeaseState {
            lease,
            phase: LeasePhase::Renewing {
                xid: TransactionId::new(xid),
                attempt,
            },
        })
    }

    /// The state that asks any server to extend `lease`.
    #[must_use]
    pub(super) const fn rebinding(xid: u32, lease: Lease, attempt: u8) -> Self {
        Self::Leased(LeaseState {
            lease,
            phase: LeasePhase::Rebinding {
                xid: TransactionId::new(xid),
                attempt,
            },
        })
    }

    /// True if the client currently holds an active lease.
    #[must_use]
    pub(super) const fn is_leased(&self) -> bool {
        matches!(self, Self::Leased(_))
    }

    /// Pure RFC 2131 Section 4.4 timer/retransmission step.
    ///
    /// Enforces immediate lease expiry (`lease_elapsed_secs >= lease.timers.lease_secs()`)
    /// from *any* lease-holding state (`Bound`, `Renewing`, or `Rebinding`) so a
    /// stalled or suspended router never transmits or retains an expired IP.
    #[must_use]
    pub(super) fn on_tick(
        self,
        lease_elapsed_secs: u64,
        retransmit_due: bool,
        fresh_xid: u32,
    ) -> (Self, Action) {
        self.tick(
            LeaseAge::from_secs(lease_elapsed_secs),
            TimerInput {
                retry_due: retransmit_due,
                manual_renewal: false,
            },
            fresh_xid,
        )
    }

    fn tick(mut self, age: LeaseAge, input: TimerInput, fresh_xid: u32) -> (Self, Action) {
        let fresh = || Ok::<_, Infallible>(TransactionId::new(fresh_xid));
        let Ok(tick) = match &mut self {
            Self::Acquiring(state) => state.tick(input.retry_due, fresh),
            Self::Leased(state) => state.phase.tick(state.lease, age, input, fresh),
        };
        match tick {
            Tick::Wait => (self, Action::None),
            Tick::Restart => (Self::INIT, Action::None),
            Tick::Expired => (Self::INIT, Action::Deconfig),
            Tick::Send(request) => (self, Action::Send(request)),
        }
    }

    /// Start an early renewal of a bound lease. Preserve the original T2
    /// and expiry deadlines. An exchange already in progress keeps its XID
    /// and retry schedule.
    #[must_use]
    pub(super) fn on_renew(self, lease_elapsed_secs: u64, fresh_xid: u32) -> (Self, Action) {
        match self {
            Self::Acquiring(_) => (self, Action::None),
            Self::Leased(_) => self.tick(
                LeaseAge::from_secs(lease_elapsed_secs),
                TimerInput {
                    retry_due: false,
                    manual_renewal: true,
                },
                fresh_xid,
            ),
        }
    }

    /// Seconds until the next timer/retransmission step (`0` means act immediately).
    #[must_use]
    pub(super) fn next_timeout_secs(&self, lease_elapsed_secs: u64, pacer_wait_secs: u64) -> u64 {
        self.timeout(
            LeaseAge::from_secs(lease_elapsed_secs),
            Duration::from_secs(pacer_wait_secs),
        )
        .as_secs()
    }

    pub(super) fn on_packet(self, cfg: &ClientConfig<'_>, packet: &Packet) -> (Self, Action) {
        use super::reply::Response;

        match self.receive(cfg, packet) {
            Response::Ignore => (self, Action::None),
            Response::Select(state, request) => (Self::Acquiring(state), Action::Send(request)),
            Response::Grant(lease) => (Self::bound(lease), Action::ApplyLease(lease)),
            Response::Reject => (Self::INIT, Action::Deconfig),
        }
    }
}

/// Unified side effect returned by every [`State`] transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    /// Nothing to do.
    None,
    /// Send this request.
    Send(ClientRequest),
    /// Set this lease on the interface.
    ApplyLease(Lease),
    /// Remove any lease from the interface.
    Deconfig,
}

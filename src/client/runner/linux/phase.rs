// SPDX-License-Identifier: GPL-3.0-only

//! Keep the committed assignment across renewals. An exchange begins at
//! discovery, INIT-REBOOT or renewal, and ends at binding or restart.

use std::io;
use std::time::{Duration, Instant};

use super::super::{AppliedLease, MtuOverride};
use crate::client::{
    AcquireState, Action, ClientConfig, ClientRequest, LeasePhase, LeaseState, PacerState, State,
};
use crate::lease::{Lease, LeaseDeadline, Mtu, UnicastIpv4};
use crate::wire::Packet;

pub(super) enum Phase {
    Acquiring(AcquireState),
    Leased(LeaseState, AppliedLease),
}

impl Phase {
    pub(super) fn start(previous: Option<UnicastIpv4>) -> Self {
        Self::Acquiring(previous.map_or(AcquireState::Init, |ip| AcquireState::InitReboot { ip }))
    }

    pub(super) fn bound(mut lease: Lease, applied: AppliedLease) -> Self {
        // Renewals may omit the MTU. Only retain the one actually applied.
        lease.mtu = applied.mtu.map(|m| m.active);
        Self::Leased(
            LeaseState {
                lease,
                phase: LeasePhase::Bound,
            },
            applied,
        )
    }

    pub(super) fn state(&self) -> State {
        match *self {
            Self::Acquiring(state) => State::Acquiring(state),
            Self::Leased(state, _) => State::Leased(state),
        }
    }

    /// Starting a request must leave the committed assignment intact.
    pub(super) fn prepare_send(&mut self, next: State) -> io::Result<()> {
        match (self, next) {
            (Self::Acquiring(state), State::Acquiring(next)) => *state = next,
            (Self::Leased(state, _), State::Leased(next)) => *state = next,
            _ => return Err(io::Error::other("DHCP send changed lease ownership")),
        }
        Ok(())
    }

    pub(super) fn applied(&self) -> Option<AppliedLease> {
        match *self {
            Self::Acquiring(_) => None,
            Self::Leased(_, applied) => Some(applied),
        }
    }

    pub(super) fn lease_elapsed(&self, now: Duration) -> u64 {
        let Self::Leased(state, applied) = self else {
            return 0;
        };
        let lifetime = Duration::from_secs(u64::from(state.lease.timers.lease_secs()));
        lifetime
            .saturating_sub(applied.expires_at.remaining(now))
            .as_secs()
    }

    pub(super) fn timeout(&self, now: Duration, retry_secs: u64) -> Duration {
        let secs = self
            .state()
            .next_timeout_secs(self.lease_elapsed(now), retry_secs);
        let wait = Duration::from_secs(secs);
        self.applied()
            .map_or(wait, |a| wait.min(a.expires_at.remaining(now)))
    }

    pub(super) fn on_packet(
        &self,
        cfg: &ClientConfig<'_>,
        packet: &Packet,
        now: Duration,
    ) -> (State, Action) {
        // A readable socket can wake poll after the current lease expired.
        if self
            .applied()
            .is_some_and(|a| a.expires_at.boot_time() <= now)
        {
            return (State::INIT, Action::Deconfig);
        }
        self.state().on_packet(cfg, packet)
    }
}

/// Protocol timestamps use boot time, including suspend. The retransmission
/// pacer uses monotonic time and retains its epoch between transactions.
pub(super) struct Exchange {
    first_discover: Option<Duration>,
    discover_secs: u16,
    first_request: Option<Duration>,
    epoch: Instant,
    pacer: PacerState,
}

impl Exchange {
    pub(super) fn new(epoch: Instant) -> Self {
        Self {
            first_discover: None,
            discover_secs: 0,
            first_request: None,
            epoch,
            pacer: PacerState::new(),
        }
    }

    pub(super) fn reset(&mut self) {
        *self = Self::new(self.epoch);
    }

    pub(super) fn retry_secs(&self, now: Instant) -> u64 {
        self.pacer
            .secs_until_due(now.duration_since(self.epoch).as_secs())
    }

    pub(super) fn record_tx(&mut self, now: Instant, attempt: u8, jitter: u8) {
        self.pacer
            .record_tx(now.duration_since(self.epoch).as_secs(), attempt, jitter);
    }

    pub(super) fn record_renewal(&mut self, now: Instant, remaining_secs: u64) {
        self.pacer
            .record_renew_tx(now.duration_since(self.epoch).as_secs(), remaining_secs);
    }

    pub(super) fn secs(&mut self, request: ClientRequest, now: Duration) -> u16 {
        let elapsed =
            |start| u16::try_from(now.saturating_sub(start).as_secs()).unwrap_or(u16::MAX);
        if matches!(request, ClientRequest::Discover { .. }) {
            self.discover_secs = elapsed(*self.first_discover.get_or_insert(now));
            return self.discover_secs;
        }
        // A reply cannot distinguish retries sharing an XID. Anchor the lease
        // at the first REQUEST, including when renewal runs into rebinding.
        let start = *self.first_request.get_or_insert(now);
        match request {
            // RFC 2131 section 3.1 requires the last DISCOVER's secs for relays.
            ClientRequest::Request { .. } => self.discover_secs,
            _ => elapsed(start),
        }
    }

    pub(super) fn assignment(
        &self,
        lease: Lease,
        baseline: Option<Mtu>,
    ) -> io::Result<Option<AppliedLease>> {
        let Some(start) = self.first_request else {
            return Ok(None);
        };
        let lifetime = Duration::from_secs(u64::from(lease.timers.lease_secs()));
        let expires_at = LeaseDeadline::from_boot_time(start.saturating_add(lifetime))
            .ok_or_else(|| io::Error::other("invalid lease expiry"))?;
        let mtu = lease
            .mtu
            .zip(baseline)
            .filter(|(active, restore)| active.is_wan_safe() && restore.is_wan_safe())
            .map(|(active, restore)| MtuOverride { active, restore });
        Ok(Some(AppliedLease {
            expires_at,
            ip: lease.ip,
            prefix_len: lease.prefix_len,
            gateway: lease.gateway,
            mtu,
        }))
    }
}

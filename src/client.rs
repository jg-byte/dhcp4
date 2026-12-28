// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 client state machine (RFC 2131 Section 4.4).

#[cfg(target_os = "linux")]
pub mod runner;

use crate::lease::{
    Ipv4Cidr, Lease, UnicastIpv4, lease_conflicts_with_cidrs, renew_backoff_secs,
    retry_backoff_secs, validate_lease,
};
use crate::wire::{ClientId, MessageType, OP_BOOTREPLY, Packet};

/// Maximum `DHCPREQUEST` retries before returning to `Init` (RFC 2131 Section 4.4.1).
pub const MAX_REQUEST_RETRIES: u8 = 5;
/// Maximum `INIT-REBOOT` retries before falling back to `Init` discovery.
pub const MAX_REBOOT_RETRIES: u8 = 2;

/// Tracks when the next retransmission is due, in seconds on a monotonic clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacerState {
    last_tx_secs: Option<u64>,
    next_retry_secs: u64,
}

impl PacerState {
    /// A pacer that is due at once.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_tx_secs: None,
            next_retry_secs: 0,
        }
    }

    /// True if no packet has been sent yet or at least `next_retry_secs` have
    /// elapsed since `last_tx_secs`.
    #[must_use]
    pub const fn due(&self, now_secs: u64) -> bool {
        match self.last_tx_secs {
            None => true,
            Some(last) => now_secs.saturating_sub(last) >= self.next_retry_secs,
        }
    }

    /// Record a transmission at `now_secs` and schedule the RFC 2131 backoff.
    pub fn record_tx(&mut self, now_secs: u64, attempt: u8, jitter_byte: u8) {
        self.last_tx_secs = Some(now_secs);
        self.next_retry_secs = retry_backoff_secs(attempt, jitter_byte);
    }

    /// Record a `RENEWING` / `REBINDING` transmission at `now_secs` and schedule
    /// the RFC 2131 Section 4.4.5 half-remaining-time backoff (60s floor).
    pub fn record_renew_tx(&mut self, now_secs: u64, remaining_secs: u64) {
        self.last_tx_secs = Some(now_secs);
        self.next_retry_secs = renew_backoff_secs(remaining_secs);
    }

    /// Seconds remaining until `now_secs` reaches the next retransmission deadline.
    #[must_use]
    pub const fn secs_until_due(&self, now_secs: u64) -> u64 {
        match self.last_tx_secs {
            None => 0,
            Some(last) => self
                .next_retry_secs
                .saturating_sub(now_secs.saturating_sub(last)),
        }
    }

    /// Reset pacing so the next state entry transmits immediately.
    pub fn reset(&mut self) {
        self.last_tx_secs = None;
        self.next_retry_secs = 0;
    }
}

/// Uncommitted server offer held during [`AcquireState::Requesting`].
/// Distinct from [`Lease`] so an un-ACKed offer cannot be applied to an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The address offered.
    pub ip: UnicastIpv4,
    /// The server that offered it.
    pub server_id: UnicastIpv4,
}

/// Destination for a `RENEWING` (unicast) or `REBINDING` (broadcast) `DHCPREQUEST`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenewTarget {
    /// The server that granted the lease, for renewing.
    Unicast(UnicastIpv4),
    /// Any server on the network, for rebinding.
    Broadcast,
}

/// Pre-lease acquisition states (`Init`/`InitReboot` -> `Selecting`/`Rebooting` -> `Requesting`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquireState {
    /// No lease and nothing sent.
    Init,
    /// About to ask for an address held before a restart.
    InitReboot {
        /// The address held before.
        ip: UnicastIpv4,
    },
    /// Waiting for offers.
    Selecting {
        /// Transaction ID.
        xid: u32,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// Waiting for the server to confirm an offer.
    Requesting {
        /// Transaction ID.
        xid: u32,
        /// The offer requested.
        offer: Offer,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// Waiting for a server to confirm the address held before a restart.
    Rebooting {
        /// Transaction ID.
        xid: u32,
        /// The address held before.
        ip: UnicastIpv4,
        /// Retry number, from 0.
        attempt: u8,
    },
}

/// Active lease sub-phase (`Bound` -> `Renewing` -> `Rebinding`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeasePhase {
    /// The lease is in use and not yet due for renewal.
    Bound,
    /// Past T1: asking the server that granted the lease to extend it.
    Renewing {
        /// Transaction ID.
        xid: u32,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// Past T2: asking any server to extend the lease.
    Rebinding {
        /// Transaction ID.
        xid: u32,
        /// Retry number, from 0.
        attempt: u8,
    },
}

/// Leased client state pairing a validated [`Lease`] with its [`LeasePhase`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseState {
    /// The lease held.
    pub lease: Lease,
    /// How far the lease has progressed.
    pub phase: LeasePhase,
}

/// RFC 2131 client state, partitioned into pre-lease acquisition and active lease phases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Without a lease.
    Acquiring(AcquireState),
    /// With a lease.
    Leased(LeaseState),
}

impl State {
    /// The starting state, without a lease.
    pub const INIT: Self = Self::Acquiring(AcquireState::Init);

    /// The state that asks for `ip` again after a restart.
    #[must_use]
    pub const fn init_reboot(ip: UnicastIpv4) -> Self {
        Self::Acquiring(AcquireState::InitReboot { ip })
    }

    /// The state that waits for offers.
    #[must_use]
    pub const fn selecting(xid: u32, attempt: u8) -> Self {
        Self::Acquiring(AcquireState::Selecting { xid, attempt })
    }

    /// The state that waits for `offer` to be confirmed.
    #[must_use]
    pub const fn requesting(xid: u32, offer: Offer, attempt: u8) -> Self {
        Self::Acquiring(AcquireState::Requesting {
            xid,
            offer,
            attempt,
        })
    }

    /// The state that waits for `ip` to be confirmed after a restart.
    #[must_use]
    pub const fn rebooting(xid: u32, ip: UnicastIpv4, attempt: u8) -> Self {
        Self::Acquiring(AcquireState::Rebooting { xid, ip, attempt })
    }

    /// The state that holds a new lease.
    #[must_use]
    pub const fn bound(lease: Lease) -> Self {
        Self::Leased(LeaseState {
            lease,
            phase: LeasePhase::Bound,
        })
    }

    /// The state that renews `lease` with the server that granted it.
    #[must_use]
    pub const fn renewing(xid: u32, lease: Lease, attempt: u8) -> Self {
        Self::Leased(LeaseState {
            lease,
            phase: LeasePhase::Renewing { xid, attempt },
        })
    }

    /// The state that asks any server to extend `lease`.
    #[must_use]
    pub const fn rebinding(xid: u32, lease: Lease, attempt: u8) -> Self {
        Self::Leased(LeaseState {
            lease,
            phase: LeasePhase::Rebinding { xid, attempt },
        })
    }

    /// Return the active lease if the client is currently in `Bound`, `Renewing`, or `Rebinding`.
    #[must_use]
    pub const fn lease(&self) -> Option<Lease> {
        match *self {
            Self::Leased(leased) => Some(leased.lease),
            Self::Acquiring(_) => None,
        }
    }

    /// True if the client currently holds an active lease.
    #[must_use]
    pub const fn is_leased(&self) -> bool {
        matches!(self, Self::Leased(_))
    }

    /// Return the active transaction ID when waiting on a server reply (`Selecting`,
    /// `Requesting`, `Rebooting`, `Renewing`, or `Rebinding`).
    #[must_use]
    pub const fn active_xid(&self) -> Option<u32> {
        match *self {
            Self::Acquiring(
                AcquireState::Selecting { xid, .. }
                | AcquireState::Requesting { xid, .. }
                | AcquireState::Rebooting { xid, .. },
            )
            | Self::Leased(LeaseState {
                phase: LeasePhase::Renewing { xid, .. } | LeasePhase::Rebinding { xid, .. },
                ..
            }) => Some(xid),
            Self::Acquiring(AcquireState::Init | AcquireState::InitReboot { .. })
            | Self::Leased(LeaseState {
                phase: LeasePhase::Bound,
                ..
            }) => None,
        }
    }

    /// Pure RFC 2131 transition on a validated [`ServerReply`].
    #[must_use]
    pub fn on_reply(self, reply: ServerReply) -> (Self, Action) {
        match (self, reply) {
            (Self::Acquiring(AcquireState::Selecting { xid, .. }), ServerReply::Offer(offer)) => (
                Self::requesting(xid, offer, 0),
                Action::Send(ClientRequest::Request {
                    xid,
                    offer,
                    attempt: 0,
                }),
            ),
            (Self::Acquiring(AcquireState::Requesting { offer, .. }), ServerReply::Ack(lease))
                if lease.ip == offer.ip && lease.server_id == offer.server_id =>
            {
                (Self::bound(lease), Action::ApplyLease(lease))
            }
            (Self::Acquiring(AcquireState::Rebooting { ip, .. }), ServerReply::Ack(lease))
                if lease.ip == ip =>
            {
                (Self::bound(lease), Action::ApplyLease(lease))
            }
            (
                Self::Leased(LeaseState {
                    lease: old,
                    phase: LeasePhase::Renewing { .. },
                }),
                ServerReply::Ack(lease),
            ) if crate::resilience::renewal_reply_matches(
                lease.ip == old.ip,
                lease.server_id == old.server_id,
                false,
            ) =>
            {
                (Self::bound(lease), Action::ApplyLease(lease))
            }
            (
                Self::Leased(LeaseState {
                    lease: old,
                    phase: LeasePhase::Rebinding { .. },
                }),
                ServerReply::Ack(lease),
            ) if crate::resilience::renewal_reply_matches(
                lease.ip == old.ip,
                lease.server_id == old.server_id,
                true,
            ) =>
            {
                (Self::bound(lease), Action::ApplyLease(lease))
            }
            (
                Self::Acquiring(AcquireState::Requesting { offer, .. }),
                ServerReply::Nak { server_id },
            ) if server_id == offer.server_id => (Self::INIT, Action::Deconfig),
            (Self::Acquiring(AcquireState::Rebooting { .. }), ServerReply::Nak { .. }) => {
                (Self::INIT, Action::Deconfig)
            }
            (
                Self::Leased(LeaseState {
                    lease,
                    phase: LeasePhase::Renewing { .. },
                }),
                ServerReply::Nak { server_id },
            ) if server_id == lease.server_id => (Self::INIT, Action::Deconfig),
            (
                Self::Leased(LeaseState {
                    phase: LeasePhase::Rebinding { .. },
                    ..
                }),
                ServerReply::Nak { .. },
            ) => (Self::INIT, Action::Deconfig),
            _ => (self, Action::None),
        }
    }

    /// Validate `pkt` against `cfg` and advance the client state machine.
    #[must_use]
    pub fn on_packet(self, cfg: &ClientConfig<'_>, pkt: &Packet) -> (Self, Action) {
        let Some(xid) = self.active_xid() else {
            return (self, Action::None);
        };
        let Some(reply) = ServerReply::parse(pkt, xid, cfg) else {
            return (self, Action::None);
        };
        let mut reply = reply;
        if let (Self::Leased(old), ServerReply::Ack(lease)) = (self, &mut reply) {
            if pkt.router.is_none() {
                lease.gateway = old.lease.gateway;
            }
            if pkt.subnet_mask.is_none() {
                lease.prefix_len = old.lease.prefix_len;
            }
            if pkt.mtu.is_none() {
                lease.mtu = old.lease.mtu;
            }
            if lease_conflicts_with_cidrs(lease, cfg.deny_cidrs) {
                return (self, Action::None);
            }
        }
        // Renewals can omit Option 3. Check only after merging retained options.
        if cfg.require_gateway
            && matches!(reply, ServerReply::Ack(lease) if lease.gateway.is_none())
        {
            return (self, Action::None);
        }
        self.on_reply(reply)
    }

    /// Pure RFC 2131 Section 4.4 timer/retransmission step.
    ///
    /// Enforces immediate lease expiry (`lease_elapsed_secs >= lease.timers.lease_secs()`)
    /// from *any* lease-holding state (`Bound`, `Renewing`, or `Rebinding`) so a
    /// stalled or suspended router never transmits or retains an expired IP.
    #[must_use]
    pub fn on_tick(
        self,
        lease_elapsed_secs: u64,
        retransmit_due: bool,
        fresh_xid: u32,
    ) -> (Self, Action) {
        match self {
            Self::Acquiring(acq) => tick_acquiring(acq, retransmit_due, fresh_xid),
            Self::Leased(leased) => {
                tick_leased(leased, lease_elapsed_secs, retransmit_due, fresh_xid, false)
            }
        }
    }

    /// Start an early renewal of a bound lease. Preserve the original T2
    /// and expiry deadlines. An exchange already in progress keeps its XID
    /// and retry schedule.
    #[must_use]
    pub fn on_renew(self, lease_elapsed_secs: u64, fresh_xid: u32) -> (Self, Action) {
        match self {
            Self::Acquiring(_) => (self, Action::None),
            Self::Leased(leased) => tick_leased(leased, lease_elapsed_secs, false, fresh_xid, true),
        }
    }

    /// Seconds until the next timer/retransmission step (`0` means act immediately).
    #[must_use]
    pub fn next_timeout_secs(&self, lease_elapsed_secs: u64, pacer_wait_secs: u64) -> u64 {
        match *self {
            Self::Acquiring(AcquireState::Init | AcquireState::InitReboot { .. }) => 0,
            Self::Acquiring(
                AcquireState::Selecting { .. }
                | AcquireState::Requesting { .. }
                | AcquireState::Rebooting { .. },
            ) => pacer_wait_secs,
            Self::Leased(LeaseState { lease, phase }) => {
                let to_expiry =
                    u64::from(lease.timers.lease_secs()).saturating_sub(lease_elapsed_secs);
                match phase {
                    LeasePhase::Bound => u64::from(lease.timers.t1_secs())
                        .saturating_sub(lease_elapsed_secs)
                        .min(to_expiry),
                    LeasePhase::Renewing { .. } => pacer_wait_secs.min(
                        u64::from(lease.timers.t2_secs())
                            .saturating_sub(lease_elapsed_secs)
                            .min(to_expiry),
                    ),
                    LeasePhase::Rebinding { .. } => pacer_wait_secs.min(to_expiry),
                }
            }
        }
    }

    /// Handle physical carrier loss: drop any lease and reset to `Init`.
    #[must_use]
    pub fn on_carrier_down(self) -> (Self, Action) {
        match self {
            Self::Leased(_) => (Self::INIT, Action::Deconfig),
            Self::Acquiring(_) => (Self::INIT, Action::None),
        }
    }

    /// Handle graceful shutdown (`SIGTERM`/`SIGINT`): send `DHCPRELEASE` and clear
    /// the interface when holding a lease (RFC 2131 Section 4.4.6).
    #[must_use]
    pub fn on_shutdown(self) -> (Self, Action) {
        match self {
            Self::Leased(leased) => (Self::INIT, Action::ReleaseAndDeconfig(leased.lease)),
            Self::Acquiring(_) => (Self::INIT, Action::None),
        }
    }
}

/// Static client identity and subnet policy evaluated at the packet ingress boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientConfig<'a> {
    /// Hardware address requests are sent for.
    pub mac: [u8; 6],
    /// Client identifier sent to the server and expected back.
    pub client_id: Option<&'a ClientId>,
    /// Refuse a lease that names no router.
    pub require_gateway: bool,
    /// Networks a lease must not overlap.
    pub deny_cidrs: &'a [Ipv4Cidr],
}

impl<'a> ClientConfig<'a> {
    /// A configuration for `mac` with no client identifier or other policy.
    #[must_use]
    pub const fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            client_id: None,
            require_gateway: false,
            deny_cidrs: &[],
        }
    }

    /// Set the client identifier.
    #[must_use]
    pub const fn with_client_id(mut self, client_id: Option<&'a ClientId>) -> Self {
        self.client_id = client_id;
        self
    }

    /// Set the networks a lease must not overlap.
    #[must_use]
    pub const fn with_deny_cidrs(mut self, deny_cidrs: &'a [Ipv4Cidr]) -> Self {
        self.deny_cidrs = deny_cidrs;
        self
    }
}

/// Validated inbound server response (wire, RFC 6842 identity, and CIDR policy boundary).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerReply {
    /// `DHCPOFFER`: an address the client may request.
    Offer(Offer),
    /// `DHCPACK`: a lease granted or extended.
    Ack(Lease),
    /// `DHCPNAK`: the request was refused.
    Nak {
        /// The server that refused it.
        server_id: UnicastIpv4,
    },
}

impl ServerReply {
    /// Validate wire reply, `expected_xid`, `cfg.mac`, Option 61 echo (RFC 6842),
    /// lease invariants, and `cfg.deny_cidrs` once at the ingress boundary.
    #[must_use]
    pub fn parse(pkt: &Packet, expected_xid: u32, cfg: &ClientConfig<'_>) -> Option<Self> {
        if !crate::resilience::reply_envelope_matches(
            pkt.op == OP_BOOTREPLY,
            pkt.mac == cfg.mac,
            pkt.xid == expected_xid,
        ) {
            return None;
        }
        if let (Some(expected), Some(got)) = (cfg.client_id, pkt.client_id.as_ref())
            && got != expected
        {
            return None;
        }
        match pkt.msg_type {
            MessageType::Offer => {
                let offered = validate_lease(pkt, expected_xid, cfg.mac, None)
                    .ok()
                    .filter(|l| !lease_conflicts_with_cidrs(l, cfg.deny_cidrs))?;
                Some(Self::Offer(Offer {
                    ip: offered.ip,
                    server_id: offered.server_id,
                }))
            }
            MessageType::Ack => {
                let lease = validate_lease(pkt, expected_xid, cfg.mac, None)
                    .ok()
                    .filter(|l| !lease_conflicts_with_cidrs(l, cfg.deny_cidrs))?;
                Some(Self::Ack(lease))
            }
            MessageType::Nak => {
                let server_id = pkt.server_id.and_then(UnicastIpv4::new)?;
                Some(Self::Nak { server_id })
            }
            _ => None,
        }
    }
}

/// Outbound client DHCPv4 request emitted by [`State`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientRequest {
    /// `DHCPDISCOVER`: ask servers for offers.
    Discover {
        /// Transaction ID.
        xid: u32,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// `DHCPREQUEST`: ask for an offered address.
    Request {
        /// Transaction ID.
        xid: u32,
        /// The offer requested.
        offer: Offer,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// RFC 2131 Section 3.2 `INIT-REBOOT` broadcast `DHCPREQUEST` (with `Requested-IP`, no `Server-Id`).
    RebootRequest {
        /// Transaction ID.
        xid: u32,
        /// The address held before a restart.
        ip: UnicastIpv4,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// Renew (`RenewTarget::Unicast(server_id)`) or rebind (`RenewTarget::Broadcast`)
    /// `DHCPREQUEST` with `ciaddr = lease.ip`.
    Renew {
        /// Transaction ID.
        xid: u32,
        /// The leased address, which the request is sent from.
        ciaddr: UnicastIpv4,
        /// Where to send the request.
        target: RenewTarget,
        /// Seconds left in this phase, used to space out retries.
        remaining_secs: u64,
        /// Retry number, from 0.
        attempt: u8,
    },
}

/// Unified side effect returned by every [`State`] transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing to do.
    None,
    /// Send this request.
    Send(ClientRequest),
    /// Set this lease on the interface.
    ApplyLease(Lease),
    /// Send `DHCPRELEASE` for this lease, then remove it from the interface.
    ReleaseAndDeconfig(Lease),
    /// Remove any lease from the interface.
    Deconfig,
}

fn renew_action(
    xid: u32,
    lease: Lease,
    target: RenewTarget,
    remaining_secs: u64,
    attempt: u8,
) -> Action {
    Action::Send(ClientRequest::Renew {
        xid,
        ciaddr: lease.ip,
        target,
        remaining_secs,
        attempt,
    })
}

fn tick_acquiring(state: AcquireState, retransmit_due: bool, fresh_xid: u32) -> (State, Action) {
    match state {
        AcquireState::Init => (
            State::selecting(fresh_xid, 0),
            Action::Send(ClientRequest::Discover {
                xid: fresh_xid,
                attempt: 0,
            }),
        ),
        AcquireState::InitReboot { ip } => (
            State::rebooting(fresh_xid, ip, 0),
            Action::Send(ClientRequest::RebootRequest {
                xid: fresh_xid,
                ip,
                attempt: 0,
            }),
        ),
        AcquireState::Selecting { xid, attempt } if retransmit_due => {
            let next = attempt.saturating_add(1);
            (
                State::selecting(xid, next),
                Action::Send(ClientRequest::Discover { xid, attempt: next }),
            )
        }
        AcquireState::Requesting {
            xid,
            offer,
            attempt,
        } if retransmit_due => {
            if attempt >= MAX_REQUEST_RETRIES {
                (State::INIT, Action::None)
            } else {
                let next = attempt.saturating_add(1);
                (
                    State::requesting(xid, offer, next),
                    Action::Send(ClientRequest::Request {
                        xid,
                        offer,
                        attempt: next,
                    }),
                )
            }
        }
        AcquireState::Rebooting { xid, ip, attempt } if retransmit_due => {
            if attempt >= MAX_REBOOT_RETRIES {
                (State::INIT, Action::None)
            } else {
                let next = attempt.saturating_add(1);
                (
                    State::rebooting(xid, ip, next),
                    Action::Send(ClientRequest::RebootRequest {
                        xid,
                        ip,
                        attempt: next,
                    }),
                )
            }
        }
        _ => (State::Acquiring(state), Action::None),
    }
}

fn tick_leased(
    state: LeaseState,
    lease_elapsed_secs: u64,
    retransmit_due: bool,
    fresh_xid: u32,
    manual: bool,
) -> (State, Action) {
    let lease = state.lease;
    if lease_elapsed_secs >= u64::from(lease.timers.lease_secs()) {
        return (State::INIT, Action::Deconfig);
    }
    let remaining_to_t2 = u64::from(lease.timers.t2_secs()).saturating_sub(lease_elapsed_secs);
    let remaining_to_expiry =
        u64::from(lease.timers.lease_secs()).saturating_sub(lease_elapsed_secs);
    match state.phase {
        LeasePhase::Bound if lease_elapsed_secs >= u64::from(lease.timers.t2_secs()) => (
            State::rebinding(fresh_xid, lease, 0),
            renew_action(
                fresh_xid,
                lease,
                RenewTarget::Broadcast,
                remaining_to_expiry,
                0,
            ),
        ),
        LeasePhase::Bound if manual || lease_elapsed_secs >= u64::from(lease.timers.t1_secs()) => (
            State::renewing(fresh_xid, lease, 0),
            renew_action(
                fresh_xid,
                lease,
                RenewTarget::Unicast(lease.server_id),
                remaining_to_t2,
                0,
            ),
        ),
        LeasePhase::Renewing { xid, .. }
            if lease_elapsed_secs >= u64::from(lease.timers.t2_secs()) =>
        {
            (
                State::rebinding(xid, lease, 0),
                renew_action(xid, lease, RenewTarget::Broadcast, remaining_to_expiry, 0),
            )
        }
        LeasePhase::Renewing { xid, attempt } if retransmit_due => {
            let next = attempt.saturating_add(1);
            (
                State::renewing(xid, lease, next),
                renew_action(
                    xid,
                    lease,
                    RenewTarget::Unicast(lease.server_id),
                    remaining_to_t2,
                    next,
                ),
            )
        }
        LeasePhase::Rebinding { xid, attempt } if retransmit_due => {
            let next = attempt.saturating_add(1);
            (
                State::rebinding(xid, lease, next),
                renew_action(
                    xid,
                    lease,
                    RenewTarget::Broadcast,
                    remaining_to_expiry,
                    next,
                ),
            )
        }
        _ => (State::Leased(state), Action::None),
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

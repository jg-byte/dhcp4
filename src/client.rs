// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 client state machine (RFC 2131 Section 4.4).
//!
//! Start a [`Session`] and drive it with timer events and decoded packets.
//! Its [`Phase`] is an observation. Only [`Pending::install`] can establish
//! or replace a binding.
//!
//! Intermediate state and parsed reply types are private. Library users
//! cannot manufacture a binding or skip validation by injecting a reply.
//!
//! ```compile_fail,E0603
//! use dhcp4::client::State;
//! ```
//!
//! ```compile_fail,E0603
//! use dhcp4::client::ServerReply;
//! ```

mod reply;
#[cfg(target_os = "linux")]
pub mod runner;
mod session;
mod timer;

pub use session::{
    AppliedLease, BootTime, InstallPolicy, Pending, Phase, Received, Session, Start, Timer,
    Transmission,
};
pub use timer::TimerInput;
use timer::{LeaseAge, Tick};

use crate::lease::{Ipv4Cidr, Lease, UnicastIpv4, renew_backoff_secs, retry_backoff_secs};
use crate::wire::ClientId;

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

/// Identity of one DHCP exchange, shared by retries and by renewal and
/// rebinding. Every 32-bit value, including zero, is a valid wire XID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransactionId(u32);

impl TransactionId {
    /// Start with the value supplied by the transport's random source.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The value to put in the BOOTP header.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Uncommitted server offer held during [`Phase::Requesting`].
/// Distinct from [`Lease`] so an un-ACKed offer cannot be applied to an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
enum AcquireState {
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
        xid: TransactionId,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// Waiting for the server to confirm an offer.
    Requesting {
        /// Transaction ID.
        xid: TransactionId,
        /// The offer requested.
        offer: Offer,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// Waiting for a server to confirm the address held before a restart.
    Rebooting {
        /// Transaction ID.
        xid: TransactionId,
        /// The address held before.
        ip: UnicastIpv4,
        /// Retry number, from 0.
        attempt: u8,
    },
}

/// Active lease sub-phase (`Bound` -> `Renewing` -> `Rebinding`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeasePhase {
    /// The lease is in use and not yet due for renewal.
    Bound,
    /// Past T1: asking the server that granted the lease to extend it.
    Renewing {
        /// Transaction ID.
        xid: TransactionId,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// Past T2: asking any server to extend the lease.
    Rebinding {
        /// Transaction ID.
        xid: TransactionId,
        /// Retry number, from 0.
        attempt: u8,
    },
}

/// Leased client state pairing a validated [`Lease`] with its [`LeasePhase`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LeaseState {
    /// The lease held.
    lease: Lease,
    /// How far the lease has progressed.
    phase: LeasePhase,
}

/// RFC 2131 client state, partitioned into pre-lease acquisition and active lease phases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Without a lease.
    Acquiring(AcquireState),
    /// With a lease.
    Leased(LeaseState),
}

#[cfg(any(target_os = "linux", test))]
impl State {
    /// Return the active lease if the client is currently in `Bound`, `Renewing`, or `Rebinding`.
    #[must_use]
    const fn lease(&self) -> Option<Lease> {
        match *self {
            Self::Leased(leased) => Some(leased.lease),
            Self::Acquiring(_) => None,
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
enum ServerReply {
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

/// Outbound client DHCPv4 request emitted by [`Session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientRequest {
    /// `DHCPDISCOVER`: ask servers for offers.
    #[non_exhaustive]
    Discover {
        /// Transaction ID.
        xid: TransactionId,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// `DHCPREQUEST`: ask for an offered address.
    #[non_exhaustive]
    Request {
        /// Transaction ID.
        xid: TransactionId,
        /// The offer requested.
        offer: Offer,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// RFC 2131 Section 3.2 `INIT-REBOOT` broadcast `DHCPREQUEST` (with `Requested-IP`, no `Server-Id`).
    #[non_exhaustive]
    RebootRequest {
        /// Transaction ID.
        xid: TransactionId,
        /// The address held before a restart.
        ip: UnicastIpv4,
        /// Retry number, from 0.
        attempt: u8,
    },
    /// Renew (`RenewTarget::Unicast(server_id)`) or rebind (`RenewTarget::Broadcast`)
    /// `DHCPREQUEST` with `ciaddr = lease.ip`.
    #[non_exhaustive]
    Renew {
        /// Transaction ID.
        xid: TransactionId,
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

impl ClientRequest {
    /// Encode this transition without performing I/O. The state determines
    /// which of ciaddr, Requested IP and Server Identifier are present.
    #[must_use]
    pub fn encode(
        self,
        mac: [u8; 6],
        secs: u16,
        identity: &crate::wire::ClientIdentity<'_>,
        prl: &[u8],
    ) -> ([u8; crate::wire::MAX_PACKET_LEN], usize) {
        use std::net::Ipv4Addr;

        use crate::wire::{encode_discover, encode_request};

        let (xid, ciaddr, requested, server) = match self {
            Self::Discover { xid, .. } => {
                return encode_discover(xid.get(), mac, secs, identity, prl);
            }
            Self::Request { xid, offer, .. } => (
                xid,
                Ipv4Addr::UNSPECIFIED,
                Some(offer.ip.get()),
                Some(offer.server_id.get()),
            ),
            Self::RebootRequest { xid, ip, .. } => {
                (xid, Ipv4Addr::UNSPECIFIED, Some(ip.get()), None)
            }
            Self::Renew { xid, ciaddr, .. } => (xid, ciaddr.get(), None, None),
        };
        encode_request(
            xid.get(),
            mac,
            secs,
            ciaddr,
            requested,
            server,
            identity,
            prl,
        )
    }
}

#[cfg(any(test, kani))]
mod testing;
#[cfg(any(test, kani))]
use testing::Action;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

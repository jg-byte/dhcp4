// SPDX-License-Identifier: GPL-3.0-only

//! Derive the transaction and its reply policy together. An ACK and a
//! NAK for the same request must obey the same server selection rules.

use super::{
    AcquireState, ClientConfig, ClientRequest, LeasePhase, LeaseState, Offer, ServerReply, State,
    TransactionId,
};
use crate::lease::{Lease, UnicastIpv4, lease_conflicts_with_cidrs, validate_lease};
use crate::wire::{MessageType, OP_BOOTREPLY, Packet};

struct Waiting {
    id: TransactionId,
    expected: Expected,
}

enum Expected {
    Offer,
    Confirmation {
        ip: UnicastIpv4,
        server: Option<UnicastIpv4>,
    },
}

impl State {
    const fn waiting(self) -> Option<Waiting> {
        let (id, expected) = match self {
            Self::Acquiring(AcquireState::Init | AcquireState::InitReboot { .. })
            | Self::Leased(LeaseState {
                phase: LeasePhase::Bound,
                ..
            }) => return None,
            Self::Acquiring(AcquireState::Selecting { xid, .. }) => (xid, Expected::Offer),
            Self::Acquiring(AcquireState::Requesting { xid, offer, .. }) => (
                xid,
                Expected::Confirmation {
                    ip: offer.ip,
                    server: Some(offer.server_id),
                },
            ),
            Self::Acquiring(AcquireState::Rebooting { xid, ip, .. }) => {
                (xid, Expected::Confirmation { ip, server: None })
            }
            Self::Leased(LeaseState {
                phase: LeasePhase::Renewing { xid, .. },
                lease,
            }) => (
                xid,
                Expected::Confirmation {
                    ip: lease.ip,
                    server: Some(lease.server_id),
                },
            ),
            Self::Leased(LeaseState {
                phase: LeasePhase::Rebinding { xid, .. },
                lease,
            }) => (
                xid,
                Expected::Confirmation {
                    ip: lease.ip,
                    server: None,
                },
            ),
        };
        Some(Waiting { id, expected })
    }

    /// The current transaction ID, if this phase is waiting for a reply.
    #[must_use]
    pub(super) const fn transaction_id(&self) -> Option<TransactionId> {
        match self.waiting() {
            Some(waiting) => Some(waiting.id),
            None => None,
        }
    }

    pub(super) fn receive(self, cfg: &ClientConfig<'_>, pkt: &Packet) -> Response {
        let Some(waiting) = self.waiting() else {
            return Response::Ignore;
        };
        let Some(mut reply) = ServerReply::parse(pkt, waiting.id.get(), cfg) else {
            return Response::Ignore;
        };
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
                return Response::Ignore;
            }
        }
        // Renewals can omit Option 3. Check only after merging retained options.
        if cfg.require_gateway
            && matches!(reply, ServerReply::Ack(lease) if lease.gateway.is_none())
        {
            return Response::Ignore;
        }
        waiting.accept(reply)
    }
}

impl Waiting {
    fn accept(self, reply: ServerReply) -> Response {
        match (self.expected, reply) {
            (Expected::Offer, ServerReply::Offer(offer)) => {
                let xid = self.id;
                Response::Select(
                    AcquireState::Requesting {
                        xid,
                        offer,
                        attempt: 0,
                    },
                    ClientRequest::Request {
                        xid,
                        offer,
                        attempt: 0,
                    },
                )
            }
            (Expected::Confirmation { ip, server }, ServerReply::Ack(lease))
                if ip == lease.ip && server.is_none_or(|id| id == lease.server_id) =>
            {
                Response::Grant(lease)
            }
            (Expected::Confirmation { server, .. }, ServerReply::Nak { server_id })
                if server.is_none_or(|id| id == server_id) =>
            {
                Response::Reject
            }
            _ => Response::Ignore,
        }
    }
}

/// A validated ACK proposes a lease. The running client must install it
/// successfully before committing the new binding.
pub(super) enum Response {
    Ignore,
    Select(AcquireState, ClientRequest),
    Grant(Lease),
    Reject,
}

impl ServerReply {
    /// Validate wire reply, `expected_xid`, `cfg.mac`, Option 61 echo (RFC 6842),
    /// lease invariants, and `cfg.deny_cidrs` once at the ingress boundary.
    #[must_use]
    fn parse(pkt: &Packet, expected_xid: u32, cfg: &ClientConfig<'_>) -> Option<Self> {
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

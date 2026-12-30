// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use crate::lease::UnicastIpv4;
use crate::server::transaction::Target;
use crate::server::{
    Allocation, Assign, AuthorizedRelay, Client, Decision, MonoTime, Pool, RateLimiter, Reply,
    ReplyDecision, ReplyTarget,
};
use crate::wire::{FLAG_BROADCAST, MessageType, OP_BOOTREQUEST, Packet};

/// Only these combinations of options 50, 54 and ciaddr are DHCPREQUESTs.
#[derive(Clone, Copy)]
pub(in crate::server::protocol) enum RequestState {
    Selecting(Ipv4Addr),
    InitReboot(Ipv4Addr),
    RenewOrRebind(UnicastIpv4),
}

pub(super) enum Operation {
    Discover(Option<Ipv4Addr>),
    Request(RequestState),
    Release(UnicastIpv4),
    Decline(Ipv4Addr),
    Inform(UnicastIpv4),
}

impl Operation {
    pub(super) fn for_pool<L>(pool: &Pool<L>, pkt: &Packet) -> Option<Self> {
        if pkt.op != OP_BOOTREQUEST
            || pkt
                .server_id
                .is_some_and(|id| id != pool.cfg.server_id.get())
        {
            return None;
        }
        let ciaddr = pkt.ciaddr;
        match (
            pkt.msg_type,
            pkt.server_id,
            pkt.requested_ip,
            ciaddr.is_unspecified(),
        ) {
            (MessageType::Discover, None, hint, true) => Some(Self::Discover(hint)),
            (MessageType::Request, Some(_), Some(ip), true) => {
                Some(Self::Request(RequestState::Selecting(ip)))
            }
            (MessageType::Request, None, Some(ip), true) => {
                Some(Self::Request(RequestState::InitReboot(ip)))
            }
            (MessageType::Request, None, None, false) => Some(Self::Request(
                RequestState::RenewOrRebind(UnicastIpv4::new(ciaddr)?),
            )),
            (MessageType::Release, Some(_), None, false) => {
                Some(Self::Release(UnicastIpv4::new(ciaddr)?))
            }
            (MessageType::Decline, Some(_), Some(ip), true) => Some(Self::Decline(ip)),
            (MessageType::Inform, None, None, false) => {
                Some(Self::Inform(UnicastIpv4::new(ciaddr)?))
            }
            _ => None,
        }
    }
}

/// The client identifier and the MAC have different roles for reserved addresses.
impl From<&Packet> for Client {
    fn from(pkt: &Packet) -> Self {
        Self {
            mac: pkt.mac,
            id: pkt.client_id,
        }
    }
}

/// A direct request for a remote network cannot enter the allocation
/// path. Even a fixed reservation needs a live binding for this renewal.
pub(super) enum Remote {
    Renew(super::routing::ActiveBinding),
    Release(UnicastIpv4),
    Inform(UnicastIpv4),
}

pub(super) enum Access {
    Local(Operation),
    Relayed(AuthorizedRelay, Operation),
    Remote(Remote),
}

impl Access {
    pub(super) fn local<L>(pool: &Pool<L>, operation: Operation) -> Option<Self> {
        if let Operation::Inform(ip) = operation
            && !pool.cfg.subnet.cidr().contains_host(ip.get())
        {
            return None;
        }
        Some(Self::Local(operation))
    }
}

/// A successful admission cannot be applied to another pool, another
/// packet, or another point in time. Applying it consumes the borrow.
pub(in crate::server) struct Admitted<'request, L> {
    pub(super) pool: &'request mut Pool<L>,
    pub(super) packet: &'request Packet,
    pub(super) now: MonoTime,
    pub(super) access: Access,
}

impl<'request, L> Admitted<'request, L> {
    /// Without sender metadata only locally attached clients are eligible.
    pub(in crate::server::protocol) fn local(
        pool: &'request mut Pool<L>,
        pkt: &'request Packet,
        now: MonoTime,
    ) -> Option<Self> {
        if !pkt.giaddr.is_unspecified()
            || pkt.relay_agent_info.is_some()
            || !pool.cfg.server_on_link()
        {
            return None;
        }
        let access = Access::local(pool, Operation::for_pool(pool, pkt)?)?;
        Some(Self {
            pool,
            packet: pkt,
            now,
            access,
        })
    }

    pub(in crate::server) fn decide(self, assign: Assign) -> Option<Decision>
    where
        L: RateLimiter,
    {
        self.decide_into(assign, Target::Live)
    }

    pub(in crate::server) fn decide_into(
        self,
        assign: Assign,
        target: Target<'_>,
    ) -> Option<Decision>
    where
        L: RateLimiter,
    {
        if !self.pool.limiter.admit(self.packet.mac, self.now) {
            return None;
        }
        self.apply(assign, target)
    }

    pub(in crate::server::protocol) fn apply(
        self,
        assign: Assign,
        target: Target<'_>,
    ) -> Option<Decision> {
        let Self {
            pool,
            packet,
            now,
            access,
        } = self;
        let client = Client::from(packet);
        let (operation, relay, assign) = match access {
            Access::Local(op) => (op, None, assign),
            // ARP probing can only observe the local link.
            Access::Relayed(relay, op) => (op, Some(relay.gateway()), Assign::Directly),
            Access::Remote(request) => {
                return request.apply(pool, &client, now, packet.flags, target);
            }
        };
        let reply = match operation {
            Operation::Discover(hint) => match pool.allocate_offer(&client, hint, now, assign)? {
                Allocation::Offer(ip) => Reply::Offer(ip),
                Allocation::Probe(ip, id) => return Some(Decision::Probe(ip, id)),
            },
            Operation::Request(state) => pool.step_request(state, &client, assign, now, target)?,
            Operation::Release(ip) => {
                pool.release_to(&client, ip.get(), now, target);
                return None;
            }
            Operation::Decline(ip) => {
                pool.decline_to(&client, ip, now, target);
                return None;
            }
            Operation::Inform(_) => Reply::InformAck,
        };
        let target = match (relay, reply) {
            (Some(gateway), _) => ReplyTarget::Relay(gateway),
            (None, Reply::Nak | Reply::Offer(_)) => ReplyTarget::Broadcast,
            (None, Reply::LeaseAck(_) | Reply::InformAck) => {
                UnicastIpv4::new(packet.ciaddr).map_or(ReplyTarget::Broadcast, ReplyTarget::Unicast)
            }
        };
        let flags = if reply == Reply::Nak {
            packet.flags | FLAG_BROADCAST
        } else {
            packet.flags
        };
        Some(Decision::Reply(ReplyDecision {
            target,
            flags,
            reply,
        }))
    }
}

// SPDX-License-Identifier: GPL-3.0-only

//! Select a pool on the receiving interface. The transport supplies the
//! actual sender separately from the fields the packet claims.

use super::admitted::{Access, Admitted, Operation, Remote, RequestState};
use crate::lease::UnicastIpv4;
use crate::server::transaction::Target;
use crate::server::{
    Client, Decision, Lease, MonoTime, Origin, Pool, Reply, ReplyDecision, ReplyTarget,
};
use crate::wire::{DHCP_CLIENT_PORT, Packet};

/// Can only be created for this client's live lease. The enclosing
/// admission keeps the pool exclusively borrowed until it is consumed.
pub(super) struct ActiveBinding(UnicastIpv4);

impl Remote {
    fn admit<L>(pool: &Pool<L>, pkt: &Packet, origin: Origin, now: MonoTime) -> Option<Self> {
        if pkt.ciaddr.is_unspecified() || *origin.source.ip() != pkt.ciaddr {
            return None;
        }
        match Operation::for_pool(pool, pkt)? {
            Operation::Request(RequestState::RenewOrRebind(ip)) => {
                let slot = &pool.slots[pool.index_of(ip.get())?];
                let Lease::Bound(binding) = slot.active(now) else {
                    return None;
                };
                binding
                    .is(&Client::from(pkt))
                    .then_some(Self::Renew(ActiveBinding(ip)))
            }
            Operation::Release(ip) => Some(Self::Release(ip)),
            Operation::Inform(ip) => Some(Self::Inform(ip)),
            _ => None,
        }
    }

    pub(super) fn apply<L>(
        self,
        pool: &mut Pool<L>,
        client: &Client,
        now: MonoTime,
        flags: u16,
        target: Target<'_>,
    ) -> Option<Decision> {
        let (ip, reply) = match self {
            Self::Renew(ActiveBinding(ip)) => {
                if !pool.bind_to(client, ip.get(), now, target) {
                    return None;
                }
                (ip, Reply::LeaseAck(ip.get()))
            }
            Self::Release(ip) => {
                // Retired claims can also be released by their holder.
                pool.release_to(client, ip.get(), now, target);
                return None;
            }
            Self::Inform(ip) => (ip, Reply::InformAck),
        };
        Some(Decision::Reply(ReplyDecision {
            target: ReplyTarget::Unicast(ip),
            reply,
            flags,
        }))
    }
}

/// A relay takes precedence over ciaddr, including during rebinding.
/// Disjoint subnets identify returning clients even with a shared server ID.
pub(in crate::server) fn route<'a, L>(
    pools: &'a mut [Pool<L>],
    pkt: &'a Packet,
    origin: Origin,
    now: MonoTime,
) -> Option<(usize, Admitted<'a, L>)> {
    let (index, pool, access) = if pkt.giaddr.is_unspecified() {
        if origin.source.port() != DHCP_CLIENT_PORT
            || origin.hops != 0
            || pkt.relay_agent_info.is_some()
        {
            return None;
        }
        let index = if pkt.ciaddr.is_unspecified() {
            0
        } else {
            pools
                .iter()
                .position(|p| p.cfg.subnet.cidr().contains_host(pkt.ciaddr))?
        };
        let pool = pools.get_mut(index)?;
        let access = if index == 0 && pool.cfg.server_on_link() {
            Access::local(pool, Operation::for_pool(pool, pkt)?)?
        } else {
            Access::Remote(Remote::admit(pool, pkt, origin, now)?)
        };
        (index, pool, access)
    } else {
        let (index, pool, relay) = pools.iter_mut().enumerate().find_map(|(index, pool)| {
            let relay = pool
                .cfg
                .authorize_relay(origin.source, pkt.giaddr, origin.hops)?;
            Some((index, pool, relay))
        })?;
        let access = Access::Relayed(relay, Operation::for_pool(pool, pkt)?);
        (index, pool, access)
    };
    Some((
        index,
        Admitted {
            pool,
            packet: pkt,
            now,
            access,
        },
    ))
}

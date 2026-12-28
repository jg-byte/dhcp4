// SPDX-License-Identifier: GPL-3.0-only

//! Client-advertised names live only in the inventory of one interface.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::server::{Decision, Lease, MonoTime, Pool, Reply, ReplyDecision};
use crate::wire::{Hostname, MessageType, Packet, UnicastMac};

// Pools on an interface have disjoint subnets. Their order is fixed at
// startup, and reservation reloads change owners in place without moving
// slots. These indices let us check the binding without storing another ID.
struct Entry {
    pool: usize,
    slot: usize,
    name: Hostname,
}

#[derive(Default)]
pub(super) struct ClientNames(BTreeMap<Ipv4Addr, Entry>);

impl ClientNames {
    pub(super) fn get(&self, ip: Ipv4Addr) -> Option<&Hostname> {
        self.0.get(&ip).map(|entry| &entry.name)
    }

    pub(super) fn prune<L>(&mut self, pools: &[Pool<L>], now: MonoTime) {
        self.0.retain(|_, entry| {
            matches!(
                pools[entry.pool].slots[entry.slot].active(now),
                Lease::Bound(_)
            )
        });
    }

    // Check the old binding before the pool replaces it. A client ID can
    // move to another MAC, and a reserved MAC can change client IDs.
    pub(super) fn renewal<L>(
        &self,
        pools: &[Pool<L>],
        pkt: &Packet,
        now: MonoTime,
    ) -> Option<Ipv4Addr> {
        if pkt.msg_type != MessageType::Request {
            return None;
        }
        let ip = pkt.requested_ip.unwrap_or(pkt.ciaddr);
        let entry = self.0.get(&ip)?;
        let Lease::Bound(binding) = pools[entry.pool].slots[entry.slot].active(now) else {
            return None;
        };
        (binding.client.mac == pkt.mac && binding.client.id == pkt.client_id).then_some(ip)
    }

    // A changed holder loses the old name even if saving the new lease fails.
    pub(super) fn prepare_ack<L>(
        &mut self,
        pool: &Pool<L>,
        decision: Option<Decision>,
        renewal: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        let Decision::Reply(ReplyDecision {
            reply: Reply::LeaseAck(ip),
            ..
        }) = decision?
        else {
            return None;
        };
        if !pool.config().preserve_client_name {
            return None;
        }
        if renewal != Some(ip) {
            self.0.remove(&ip);
        }
        Some(ip)
    }

    // Only learn a new name once the ACK can be sent.
    pub(super) fn record<L>(
        &mut self,
        pools: &[Pool<L>],
        pool: usize,
        ip: Ipv4Addr,
        mac: [u8; 6],
        name: &str,
    ) {
        if UnicastMac::new(mac).is_some()
            && let Some(name) = Hostname::parse(name)
            && let Some(slot) = pools[pool].index_of(ip)
        {
            self.0.insert(ip, Entry { pool, slot, name });
        }
    }
}

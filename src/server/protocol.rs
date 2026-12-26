// SPDX-License-Identifier: GPL-3.0-only

//! Interpret one DHCP message, update the pool and select a reply or probe.

use std::net::Ipv4Addr;

use super::{
    Action, Allocation, Assign, Client, Decision, Lease, LeaseEvent, MonoTime, PendingOffer, Pool,
    ProbeOutcome, RateLimiter, Reply, ReplyDecision, ReplyTarget, is_valid_subnet_host,
};
use crate::lease::{UnicastIpv4, is_usable_unicast_ipv4};
use crate::wire::{
    FLAG_BROADCAST, MAX_PACKET_LEN, MessageType, OP_BOOTREQUEST, OPT_DNS_SERVER, OPT_DOMAIN_NAME,
    OPT_MTU, OPT_NTP_SERVER, OPT_ROUTER, OPT_V4_DNR, Option82, Packet, ReplyOptions, encode_reply,
};

enum RequestState {
    Selecting(Ipv4Addr),
    InitReboot(Ipv4Addr),
    RenewOrRebind(Ipv4Addr),
}

impl RequestState {
    fn parse(pkt: &Packet) -> Option<Self> {
        match (pkt.server_id, pkt.requested_ip, pkt.ciaddr.is_unspecified()) {
            (Some(_), Some(ip), true) => Some(Self::Selecting(ip)),
            (None, Some(ip), true) => Some(Self::InitReboot(ip)),
            (None, None, false) => Some(Self::RenewOrRebind(pkt.ciaddr)),
            _ => None,
        }
    }
}

impl Reply {
    pub(super) fn wire_fields<'a, L>(
        self,
        pool: &'a Pool<L>,
        pkt: &'a Packet,
    ) -> (Ipv4Addr, ReplyOptions<'a>) {
        let cfg = &pool.cfg;
        let (msg_type, ip, lease_time) = match self {
            Self::Offer(ip) => (MessageType::Offer, ip, Some(cfg.lease_secs.get())),
            Self::LeaseAck(ip) => (MessageType::Ack, ip, Some(cfg.lease_secs.get())),
            Self::InformAck => (MessageType::Ack, Ipv4Addr::UNSPECIFIED, None),
            Self::Nak => (MessageType::Nak, Ipv4Addr::UNSPECIFIED, None),
        };
        let mut opts = ReplyOptions {
            msg_type,
            lease_time,
            client_id: pkt.client_id.as_ref(),
            server_id: cfg.server_id.get(),
            relay_agent_info: pkt.relay_agent_info.as_ref().map(Option82::as_bytes),
            giaddr: pkt.giaddr,
            subnet_mask: None,
            router: None,
            dns_servers: &[],
            ntp_servers: &[],
            domain_name: None,
            mtu: None,
            dnr: None,
        };
        if self != Self::Nak {
            let wants = |code: u8| pkt.param_req_list.is_none_or(|prl| prl.contains(code));
            opts.subnet_mask = Some(cfg.subnet_mask.to_mask());
            if wants(OPT_ROUTER) {
                opts.router = cfg.router.map(UnicastIpv4::get);
            }
            if wants(OPT_DNS_SERVER) {
                opts.dns_servers = &pool.dns_wire;
            }
            if wants(OPT_NTP_SERVER) {
                opts.ntp_servers = &pool.ntp_wire;
            }
            if wants(OPT_DOMAIN_NAME) {
                opts.domain_name = cfg.domain_name.as_ref();
            }
            if wants(OPT_MTU) {
                opts.mtu = cfg.mtu;
            }
            if wants(OPT_V4_DNR) {
                opts.dnr = cfg.dnr.as_ref();
            }
        }
        (ip, opts)
    }
}

impl<L: RateLimiter> Pool<L> {
    /// Apply admission once, including when a direct request requires probing.
    pub(super) fn dispatch(
        &mut self,
        pkt: &Packet,
        now: MonoTime,
        assign: Assign,
    ) -> Option<Action> {
        if pkt.op != OP_BOOTREQUEST || !self.limiter.admit(pkt.mac, now) {
            return None;
        }
        let decision = self.step(pkt, now, assign)?;
        Some(self.respond(decision, pkt))
    }

    /// Handle an incoming client DHCPv4 packet at `now` and return `(target, packet, len)`.
    pub fn handle(
        &mut self,
        pkt: &Packet,
        now: MonoTime,
    ) -> Option<(ReplyTarget, [u8; MAX_PACKET_LEN], usize)> {
        match self.dispatch(pkt, now, Assign::Directly)? {
            Action::Reply(target, raw, len) => Some((target, raw, len)),
            Action::Probe(_) => None,
        }
    }

    /// [`Self::handle`] with conflict probing: a direct client's DISCOVER for a
    /// fresh address returns [`Action::Probe`] instead of an offer. The address
    /// is held for [`super::PROBE_HOLD`]. Report the outcome with
    /// [`Self::finish_probe`].
    ///
    /// An address the client already holds is offered again without probing,
    /// and a DISCOVER repeated while its address is probed is not answered. A
    /// reservation binds nothing by itself: a reserved client without a
    /// binding gets no ACK for INIT-REBOOT or renewal, so it falls back to
    /// DISCOVER and its address is probed like any other. Relayed requests
    /// are never probed: the relay's segment is not this one.
    pub fn handle_probed(&mut self, pkt: &Packet, now: MonoTime) -> Option<Action> {
        self.dispatch(pkt, now, Assign::AfterProbe)
    }
}

impl<L> Pool<L> {
    fn remember_name(&mut self, ip: Ipv4Addr, pkt: &Packet, client: &Client, now: MonoTime) {
        let Some(hostname) = pkt.hostname.filter(|_| self.cfg.preserve_client_name) else {
            return;
        };
        let Some(idx) = self.index_of(ip) else { return };
        let binding = match &mut self.slots[idx].lease {
            Lease::Probing(p) => &mut p.binding,
            Lease::Offered(b) => b,
            Lease::Bound(b) if pkt.msg_type == MessageType::Request => b,
            _ => return,
        };
        if binding.client != *client {
            return;
        }
        binding.hostname = Some(hostname);
        if pkt.msg_type == MessageType::Discover
            && self
                .pending_name_expiry
                .is_none_or(|first| binding.lifetime.remaining(now) < first.remaining(now))
        {
            self.pending_name_expiry = Some(binding.lifetime);
        }
    }

    fn step_request(
        &mut self,
        pkt: &Packet,
        client: &Client,
        (target, relay_target): (ReplyTarget, Option<ReplyTarget>),
        assign: Assign,
        now: MonoTime,
    ) -> Option<ReplyDecision> {
        let reservation = match assign {
            Assign::Directly => self.reserved_ip_for_mac(pkt.mac),
            Assign::AfterProbe => None,
        };
        let bound = self
            .find_client(client, now)
            .filter(|&idx| matches!(self.slots[idx].lease, Lease::Bound(_)))
            .map(|idx| self.ip_of(idx))
            .or(reservation);
        let (ip, acceptable) = match RequestState::parse(pkt)? {
            // SELECTING (including retransmission after a lost ACK).
            RequestState::Selecting(ip) => (
                ip,
                self.index_of(ip).is_some_and(|idx| {
                    let slot = &self.slots[idx];
                    slot.held_by(client, now)
                        || (slot.is_reserved_owner(client)
                            && matches!(slot.active(now), Lease::Offered(_) | Lease::Bound(_)))
                }),
            ),
            // INIT-REBOOT: wrong network -> NAK, unknown client on this network -> silence.
            RequestState::InitReboot(ip) => {
                let mask = u32::from(self.cfg.subnet_mask.to_mask());
                let on_link = u32::from(ip) & mask == u32::from(self.cfg.server_id.get()) & mask;
                if on_link && bound.is_none() {
                    return None;
                }
                (ip, on_link && bound == Some(ip))
            }
            // RENEWING or REBINDING: extend only a known binding.
            RequestState::RenewOrRebind(ip) => (ip, bound? == ip),
        };
        if acceptable && self.commit(client, ip, now) {
            self.remember_name(ip, pkt, client, now);
            Some(ReplyDecision {
                target,
                reply: Reply::LeaseAck(ip),
                flags: pkt.flags,
            })
        } else {
            Some(ReplyDecision {
                target: relay_target.unwrap_or(ReplyTarget::Broadcast),
                reply: Reply::Nak,
                flags: pkt.flags | FLAG_BROADCAST,
            })
        }
    }

    /// Exercise direct DHCP transitions without rate limiting or wire encoding.
    #[cfg(test)]
    pub(super) fn step_pool(&mut self, pkt: &Packet, now: MonoTime) -> Option<ReplyDecision> {
        match self.step(pkt, now, Assign::Directly)? {
            Decision::Reply(decision) => Some(decision),
            Decision::Probe(..) => None,
        }
    }

    /// Apply the configured probe policy to direct clients. The server
    /// cannot probe a remote segment, so relayed clients skip probing.
    pub(super) fn step(&mut self, pkt: &Packet, now: MonoTime, assign: Assign) -> Option<Decision> {
        if pkt.op != OP_BOOTREQUEST {
            return None;
        }
        if pkt
            .server_id
            .is_some_and(|srv| srv != self.cfg.server_id.get())
        {
            return None;
        }
        // RFC 2131 Section 4.1: a relayed request is answered only through a
        // gateway this pool's relays name, a usable unicast address, and every
        // reply goes back to that relay agent on UDP port 67. Who sent it is
        // checked before the pool sees it (`PoolConfig::admits_relay`).
        if !crate::resilience::relay_metadata_allowed(
            pkt.giaddr.is_unspecified(),
            self.cfg.relays_through(pkt.giaddr),
        ) {
            return None;
        }
        let relay_address = UnicastIpv4::new(pkt.giaddr);
        let relay_target = relay_address.map(ReplyTarget::Relay);

        // RFC 2131 Section 4.1: a nonzero ciaddr takes precedence over the broadcast bit.
        let target = relay_target.unwrap_or_else(|| {
            if let Some(uc) = (!pkt.ciaddr.is_unspecified())
                .then(|| UnicastIpv4::new(pkt.ciaddr))
                .flatten()
            {
                ReplyTarget::Unicast(uc)
            } else {
                ReplyTarget::Broadcast
            }
        });

        let client = Client {
            mac: pkt.mac,
            id: pkt.client_id,
        };
        let assign = match relay_target {
            None => assign,
            Some(_) => Assign::Directly,
        };
        let decision = match pkt.msg_type {
            MessageType::Discover => {
                let allocation = self.allocate_offer(&client, pkt.requested_ip, now, assign)?;
                let (Allocation::Offer(ip) | Allocation::Probe(ip, _)) = allocation;
                self.remember_name(ip, pkt, &client, now);
                return Some(match allocation {
                    Allocation::Offer(ip) => Decision::Reply(ReplyDecision {
                        target: relay_target.unwrap_or(ReplyTarget::Broadcast),
                        reply: Reply::Offer(ip),
                        flags: pkt.flags,
                    }),
                    Allocation::Probe(ip, id) => Decision::Probe(ip, id),
                });
            }
            MessageType::Request => {
                self.step_request(pkt, &client, (target, relay_target), assign, now)
            }
            MessageType::Release => {
                // RFC 2131 Section 4.3.4: only release if ciaddr matches the client's bound IP.
                if pkt.server_id.is_some() && pkt.requested_ip.is_none() {
                    self.release(&client, pkt.ciaddr, now);
                }
                None
            }
            MessageType::Decline => {
                if let (Some(_), Some(ip), true) =
                    (pkt.server_id, pkt.requested_ip, pkt.ciaddr.is_unspecified())
                {
                    let _ = self.decline(&client, ip, now);
                }
                None
            }
            MessageType::Inform
                if relay_target.map_or_else(
                    || {
                        is_valid_subnet_host(
                            pkt.ciaddr,
                            self.cfg.server_id.get(),
                            self.cfg.subnet_mask,
                        )
                    },
                    |_| is_usable_unicast_ipv4(pkt.ciaddr),
                ) =>
            {
                Some(ReplyDecision {
                    target,
                    reply: Reply::InformAck,
                    flags: pkt.flags,
                })
            }
            _ => None,
        };
        decision.map(Decision::Reply)
    }

    fn encode(&self, d: ReplyDecision, pkt: &Packet) -> (ReplyTarget, [u8; MAX_PACKET_LEN], usize) {
        let (yiaddr, opts) = d.reply.wire_fields(self, pkt);
        let (raw, len) = encode_reply(pkt.xid, d.flags, pkt.mac, yiaddr, &opts);
        (d.target, raw, len)
    }

    fn respond(&self, decision: Decision, pkt: &Packet) -> Action {
        match decision {
            Decision::Reply(d) => {
                let (target, raw, len) = self.encode(d, pkt);
                Action::Reply(target, raw, len)
            }
            Decision::Probe(addr, id) => Action::Probe(PendingOffer {
                pool: self.id,
                id,
                addr,
                packet: Packet {
                    hostname: pkt.hostname.filter(|_| self.cfg.preserve_client_name),
                    ..*pkt
                },
            }),
        }
    }

    /// Finish `offer`, whose probe ended with `outcome`:
    ///
    /// * [`ProbeOutcome::NoConflict`]: offer its address to the client.
    /// * [`ProbeOutcome::Conflict`]: quarantine the address for
    ///   [`super::DECLINE_QUARANTINE`] and choose another for the client, which may
    ///   need probing too.
    /// * [`ProbeOutcome::Failed`]: free the address and offer nothing, since
    ///   nothing is known about it; the client's next DISCOVER starts over.
    ///
    /// An offer another pool made changes nothing here. Nor does one whose
    /// probe no longer holds its address (it expired, or the client took
    /// another address): it is stale.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "taking the offer finishes it, so it cannot be finished twice"
    )]
    pub fn finish_probe(
        &mut self,
        offer: PendingOffer,
        outcome: ProbeOutcome,
        now: MonoTime,
    ) -> Option<Action> {
        let PendingOffer {
            pool,
            id,
            addr,
            packet,
        } = offer;
        if pool != self.id {
            return None;
        }
        let idx = self.index_of(addr)?;
        self.slots[idx].on(LeaseEvent::ProbeFinished { id, outcome }, now)?;
        match outcome {
            ProbeOutcome::NoConflict => {
                let offer = ReplyDecision {
                    target: ReplyTarget::Broadcast,
                    reply: Reply::Offer(addr),
                    flags: packet.flags,
                };
                Some(self.respond(Decision::Reply(offer), &packet))
            }
            ProbeOutcome::Conflict => {
                self.dirty = true;
                let decision = self.step(&packet, now, Assign::AfterProbe)?;
                Some(self.respond(decision, &packet))
            }
            ProbeOutcome::Failed => None,
        }
    }
}

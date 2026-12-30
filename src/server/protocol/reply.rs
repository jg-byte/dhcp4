// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use super::admission::{Admitted, RequestState};
use crate::lease::UnicastIpv4;
use crate::server::transaction::Target;
use crate::server::{
    Action, Assign, Client, Decision, Lease, LeaseEvent, MonoTime, Origin, PendingOffer, Pool,
    ProbeOutcome, RateLimiter, Reply, ReplyDecision, ReplyTarget,
};
use crate::wire::{
    self, MAX_PACKET_LEN, MessageType, OPT_DNS_SERVER, OPT_DOMAIN_NAME, OPT_MTU, OPT_NTP_SERVER,
    OPT_ROUTER, OPT_V4_DNR, Option82, Packet, ReplyOptions,
};

impl Reply {
    pub(in crate::server) fn wire_fields<'a, L>(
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
            opts.subnet_mask = Some(cfg.subnet.prefix().to_mask());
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
    /// Handle a packet with its actual transport sender and relay hop count.
    /// Uses the same admission rules as a single-pool daemon interface.
    /// Remote unicast renewals require a live binding for the sender.
    #[must_use]
    pub fn handle_from(
        &mut self,
        pkt: &Packet,
        origin: Origin,
        now: MonoTime,
        assign: Assign,
    ) -> Option<Action> {
        let (_, request) = super::route(std::slice::from_mut(self), pkt, origin, now)?;
        let decision = request.decide(assign)?;
        Some(self.respond(decision, pkt))
    }

    /// Handle a directly attached client and return `(target, packet, len)`.
    /// Relayed packets and remote pools require [`Self::handle_from`].
    #[must_use]
    pub fn handle(
        &mut self,
        pkt: &Packet,
        now: MonoTime,
    ) -> Option<(ReplyTarget, [u8; MAX_PACKET_LEN], usize)> {
        let decision = Admitted::local(self, pkt, now)?.decide(Assign::Directly)?;
        match self.respond(decision, pkt) {
            Action::Reply(target, raw, len) => Some((target, raw, len)),
            Action::Probe(_) => None,
        }
    }

    /// [`Self::handle`] with conflict probing: a direct client's DISCOVER for a
    /// fresh address returns [`Action::Probe`] instead of an offer. The address
    /// is held for [`crate::server::PROBE_HOLD`]. Report the outcome with
    /// [`Self::finish_probe`].
    ///
    /// An address the client already holds is offered again without probing,
    /// and a DISCOVER repeated while its address is probed is not answered. A
    /// reservation binds nothing by itself: a reserved client without a
    /// binding gets no ACK for INIT-REBOOT or renewal, so it falls back to
    /// DISCOVER and its address is probed like any other. Use [`Self::handle_from`]
    /// for relayed requests. Their segment is beyond the reach of local probes.
    #[must_use]
    pub fn handle_probed(&mut self, pkt: &Packet, now: MonoTime) -> Option<Action> {
        let decision = Admitted::local(self, pkt, now)?.decide(Assign::AfterProbe)?;
        Some(self.respond(decision, pkt))
    }
}

impl<L> Pool<L> {
    pub(super) fn step_request(
        &mut self,
        state: RequestState,
        client: &Client,
        assign: Assign,
        now: MonoTime,
        target: Target<'_>,
    ) -> Option<Reply> {
        let reserved = self.reserved_ip_for_mac(client.mac);
        if self.cfg.reservations_only && reserved.is_none() {
            return None;
        }
        let reservation = match assign {
            Assign::Directly => reserved,
            Assign::AfterProbe => None,
        };
        let bound = self
            .find_client(client, now)
            .filter(|&idx| matches!(self.slots[idx].lease, Lease::Bound(_)))
            .map(|idx| self.ip_of(idx))
            .or(reservation);
        let (ip, acceptable) = match state {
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
                let on_link = self.cfg.subnet.cidr().contains(ip);
                if on_link && bound.is_none() {
                    return None;
                }
                (ip, on_link && bound == Some(ip))
            }
            // RENEWING or REBINDING: extend only a known binding.
            RequestState::RenewOrRebind(ip) => (ip.get(), bound? == ip.get()),
        };
        if acceptable && self.bind_to(client, ip, now, target) {
            Some(Reply::LeaseAck(ip))
        } else {
            Some(Reply::Nak)
        }
    }

    /// Exercise direct DHCP transitions without rate limiting or wire encoding.
    #[cfg(test)]
    pub(in crate::server) fn step_pool(
        &mut self,
        pkt: &Packet,
        now: MonoTime,
    ) -> Option<ReplyDecision> {
        match self.step(pkt, now, Assign::Directly)? {
            Decision::Reply(decision) => Some(decision),
            Decision::Probe(..) => None,
        }
    }

    /// A probe retry has already passed rate limiting.
    pub(in crate::server) fn step(
        &mut self,
        pkt: &Packet,
        now: MonoTime,
        assign: Assign,
    ) -> Option<Decision> {
        Admitted::local(self, pkt, now)?.apply(assign, Target::Live)
    }

    fn encode(&self, d: ReplyDecision, pkt: &Packet) -> (ReplyTarget, [u8; MAX_PACKET_LEN], usize) {
        let (yiaddr, opts) = d.reply.wire_fields(self, pkt);
        let (raw, len) = wire::encode_reply(pkt.xid, d.flags, pkt.mac, yiaddr, &opts);
        (d.target, raw, len)
    }

    pub(in crate::server) fn respond(&self, decision: Decision, pkt: &Packet) -> Action {
        match decision {
            Decision::Reply(d) => {
                let (target, raw, len) = self.encode(d, pkt);
                Action::Reply(target, raw, len)
            }
            Decision::Probe(addr, id) => Action::Probe(PendingOffer {
                pool: self.id,
                id,
                addr,
                packet: *pkt,
            }),
        }
    }

    /// Finish `offer`, whose probe ended with `outcome`:
    ///
    /// * [`ProbeOutcome::NoConflict`]: offer its address to the client.
    /// * [`ProbeOutcome::Conflict`]: quarantine the address for
    ///   [`crate::server::DECLINE_QUARANTINE`] and choose another for the client, which may
    ///   need probing too.
    /// * [`ProbeOutcome::Failed`]: free the address and offer nothing, since
    ///   nothing is known about it; the client's next DISCOVER starts over.
    ///
    /// An offer another pool made changes nothing here. Nor does one whose
    /// probe no longer holds its address (it expired, or the client took
    /// another address): it is stale.
    #[must_use]
    pub fn finish_probe(
        &mut self,
        offer: PendingOffer,
        outcome: ProbeOutcome,
        now: MonoTime,
    ) -> Option<Action> {
        let next = self.resolve_probe(offer, outcome, now, Target::Live)?;
        self.after_probe(next, now)
    }

    pub(in crate::server) fn resolve_probe(
        &mut self,
        offer: PendingOffer,
        outcome: ProbeOutcome,
        now: MonoTime,
        mut target: Target<'_>,
    ) -> Option<ProbeDecision> {
        if offer.pool != self.id {
            return None;
        }
        let idx = self.index_of(offer.addr)?;
        let next = self.slots[idx].transition(
            LeaseEvent::ProbeFinished {
                id: offer.id,
                outcome,
            },
            now,
        )?;
        match outcome {
            ProbeOutcome::Conflict => {
                target.set(self, idx, &next);
                Some(ProbeDecision::Retry(offer))
            }
            ProbeOutcome::NoConflict => {
                self.slots[idx].lease = next;
                Some(ProbeDecision::Offer(offer))
            }
            ProbeOutcome::Failed => {
                self.slots[idx].lease = next;
                self.allocation_failed();
                None
            }
        }
    }

    pub(in crate::server) fn after_probe(
        &mut self,
        next: ProbeDecision,
        now: MonoTime,
    ) -> Option<Action> {
        match next {
            ProbeDecision::Offer(offer) => {
                let reply = ReplyDecision {
                    target: ReplyTarget::Broadcast,
                    reply: Reply::Offer(offer.addr),
                    flags: offer.packet.flags,
                };
                Some(self.respond(Decision::Reply(reply), &offer.packet))
            }
            ProbeDecision::Retry(offer) => {
                let decision = self.step(&offer.packet, now, Assign::AfterProbe)?;
                Some(self.respond(decision, &offer.packet))
            }
        }
    }
}

/// A conflict can start a new allocation only after its quarantine commits.
pub(in crate::server) enum ProbeDecision {
    Offer(PendingOffer),
    Retry(PendingOffer),
}

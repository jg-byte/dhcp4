// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use super::{
    Action, AddressState, Allocation, Assign, Binding, Client, DECLINE_QUARANTINE,
    DEFAULT_RELAY_HOPS, Decision, Lease, LeaseEvent, Lifetime, MAX_POOL_SIZE, MAX_RELAY_HOPS,
    MonoTime, OFFER_HOLD, Origin, PROBE_HOLD, PendingOffer, Pool, PoolConfig, PoolError, Probe,
    ProbeId, ProbeOutcome, RateLimiter, Relay, Reply, ReplyDecision, ReplyTarget, ReservationError,
    Slot, clock, persistence, protocol, rate_limit,
};
use crate::lease::{MAX_LEASE_SECS, MIN_LEASE_SECS, UnicastIpv4};
use crate::wire::{
    self, DnrOption, DomainName, FLAG_BROADCAST, MessageType, Mtu, OPT_DNS_SERVER, OPT_DOMAIN_NAME,
    OPT_MTU, OPT_NTP_SERVER, OPT_ROUTER, OPT_V4_DNR, Option82, Packet,
};
use crate::{netlink, test_support};

/// The last point the clock can represent.
const END_OF_CLOCK: MonoTime = MonoTime::new(Duration::MAX);

fn uip(a: u8, b: u8, c: u8, d: u8) -> UnicastIpv4 {
    UnicastIpv4::new(Ipv4Addr::new(a, b, c, d)).unwrap()
}

fn req(mac: [u8; 6], msg_type: MessageType, requested_ip: Option<Ipv4Addr>) -> Packet {
    Packet {
        requested_ip,
        ..test_support::client_packet(mac, msg_type)
    }
}

#[test]
fn enforces_reservations_quarantine_and_option_omission() {
    let pinned_mac = [2, 0, 0, 0, 0, 0xaa];
    let pinned_ip = Ipv4Addr::new(10, 0, 10, 10);
    let other_mac = [2, 0, 0, 0, 0, 0xbb];

    let mut pool = Pool::new(PoolConfig {
        server_id: uip(10, 0, 10, 1).into(),
        subnet: "10.0.10.0/24".parse().unwrap(),
        pool_start: uip(10, 0, 10, 10),
        pool_end: uip(10, 0, 10, 12),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: None,
        dns_servers: vec![],
        ntp_servers: vec![uip(10, 0, 10, 1)],
        domain_name: None,
        mtu: Mtu::new(1500),
        dnr: None,
        relays: vec![],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![test_support::reservation(pinned_mac, uip(10, 0, 10, 10))],
    })
    .unwrap();

    // Unknown INIT-REBOOT client on the correct subnet: silence, not a NAK.
    assert!(
        pool.handle(
            &req(other_mac, MessageType::Request, Some(pinned_ip)),
            clock::millis(10_000),
        )
        .is_none()
    );

    let (_, off, olen) = pool
        .handle(
            &req(other_mac, MessageType::Discover, Some(pinned_ip)),
            clock::millis(10_050),
        )
        .unwrap();
    assert!(!wire::has_option(&off[..olen], OPT_ROUTER));
    assert!(!wire::has_option(&off[..olen], OPT_DNS_SERVER));
    let offered = wire::decode(&off[..olen]).unwrap().yiaddr;
    assert_eq!(offered, Ipv4Addr::new(10, 0, 10, 11));

    // Forged Decline from another MAC must not quarantine other_mac's offered IP.
    let mut decline = req(pinned_mac, MessageType::Decline, Some(offered));
    decline.server_id = Some(pool.config().server_id.get());
    assert_eq!(pool.handle(&decline, clock::millis(10_080)), None);
    // Legitimate Decline from other_mac quarantines .11 so next discover gets .12.
    assert!(!pool.take_dirty());
    decline.mac = other_mac;
    assert_eq!(pool.handle(&decline, clock::millis(10_100)), None);
    assert!(pool.take_dirty());
    let mut restored = Pool::new(pool.config().clone()).unwrap();
    assert_eq!(
        restored.load_leases_aged(
            &pool.dump_leases(clock::secs(10)),
            clock::secs(0),
            Duration::from_secs(5)
        ),
        1
    );
    assert_eq!(
        restored.dump_leases(clock::secs(0)),
        format!("declined {offered} 595\n")
    );
    pool = restored;
    let (_, off2, olen2) = pool
        .handle(
            &req(other_mac, MessageType::Discover, Some(offered)),
            clock::millis(20_000),
        )
        .unwrap();
    assert_eq!(
        wire::decode(&off2[..olen2]).unwrap().yiaddr,
        Ipv4Addr::new(10, 0, 10, 12)
    );
}

/// [`test_pool`]'s relay: it sends from 198.51.100.7 for clients behind 192.0.2.2.
fn relay() -> Relay {
    Relay {
        source: uip(198, 51, 100, 7),
        gateway: uip(192, 0, 2, 2),
    }
}

fn relay_origin(source: UnicastIpv4) -> Origin {
    Origin {
        source: SocketAddrV4::new(source.get(), 67),
        hops: 1,
    }
}

fn via_relay(pool: &mut Pool, pkt: &Packet, now: MonoTime) -> Option<ReplyDecision> {
    let (_, request) = protocol::route(
        std::slice::from_mut(pool),
        pkt,
        relay_origin(relay().source),
        now,
    )?;
    match request.decide(Assign::Directly)? {
        Decision::Reply(reply) => Some(reply),
        Decision::Probe(..) => panic!("remote probe"),
    }
}

fn test_pool() -> Pool {
    Pool::new(PoolConfig {
        server_id: uip(192, 0, 2, 1).into(),
        subnet: "192.0.2.0/24".parse().unwrap(),
        pool_start: uip(192, 0, 2, 10),
        pool_end: uip(192, 0, 2, 12),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: None,
        dns_servers: vec![],
        ntp_servers: vec![],
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: vec![relay()],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![],
    })
    .unwrap()
}

#[test]
fn exclusions_apply_to_requests_probes_reload_and_saved_leases() {
    let (_, cfg) = super::parse_pool_spec(
        "iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h,start=192.0.2.1,end=192.0.2.6,\
         router=192.0.2.3,exclude=192.0.2.6,exclude=192.0.2.3,exclude=192.0.2.1,exclude=192.0.2.4",
    )
    .unwrap();
    let addr = |n| Ipv4Addr::new(192, 0, 2, n);
    let mut pool = Pool::try_new(cfg).unwrap();
    assert_eq!(
        pool.config().allocatable().collect::<Vec<_>>(),
        [addr(2)..=addr(2), addr(5)..=addr(5)]
    );
    assert_eq!(
        pool.addresses(clock::secs(0))
            .map(|v| v.addr)
            .collect::<Vec<_>>(),
        [addr(2), addr(5)]
    );
    let mac = [2, 0, 0, 0, 0, 1];
    let client = Client::from(mac);
    for n in [1, 3, 4, 6] {
        assert!(!pool.owns_ip(addr(n)));
        assert!(!pool.commit(&client, addr(n), clock::secs(0)));
        assert!(
            pool.set_reservations(
                vec![test_support::reservation(mac, uip(192, 0, 2, n))],
                clock::secs(0)
            )
            .is_err()
        );
    }
    let saved = "02:00:00:00:00:01 192.0.2.4 30\n";
    assert_eq!(pool.load_leases(saved, clock::secs(0)), 1);
    assert_eq!(pool.dump_leases(clock::secs(0)), saved);
    assert_eq!(pool.find_client(&client, clock::secs(1)), None);
    let pkt = req(mac, MessageType::Discover, Some(addr(4)));
    let Some(Action::Probe(a)) = pool.handle_probed(&pkt, clock::secs(1)) else {
        panic!()
    };
    assert_eq!(a.addr(), addr(2));
    let Some(Action::Probe(b)) = pool.finish_probe(a, ProbeOutcome::Conflict, clock::secs(2))
    else {
        panic!()
    };
    assert_eq!(b.addr(), addr(5));
    assert!(
        pool.finish_probe(b, ProbeOutcome::Conflict, clock::secs(3))
            .is_none()
    );
    assert!(pool.invariant_holds(clock::secs(3)));
    assert_eq!(pool.addresses(clock::secs(31)).count(), 2);
}

#[test]
fn reservation_reload_and_probe_policy_agree_on_eligible_addresses() {
    let mut cfg = test_pool().cfg;
    let ip = |n| uip(192, 0, 2, n);
    cfg.reservations_only = true;
    cfg.exclusions.insert(ip(11).get());
    let fixed = test_support::reservation([2, 0, 0, 0, 0, 1], ip(20));
    cfg.reservations = vec![fixed];
    let mut pool = Pool::try_new(cfg).unwrap();
    for n in 9..=21 {
        let address = ip(n);
        let eligible = matches!(n, 10 | 12 | 20);
        assert_eq!(pool.cfg.may_assign(address), eligible);
        assert_eq!(
            pool.cfg
                .probe_ranges(true)
                .any(|r| r.contains(&address.get())),
            eligible
        );
        assert_eq!(pool.owns_ip(address.get()), n == 20);
    }

    let reserve = |n| vec![fixed, test_support::reservation([2, 0, 0, 0, 0, 2], ip(n))];
    assert!(pool.set_reservations(reserve(11), clock::secs(0)).is_err());
    pool.set_reservations(reserve(12), clock::secs(0)).unwrap();
    assert!(pool.owns_ip(ip(12).get()));
    assert!(!pool.owns_ip(ip(11).get()));
}

#[test]
fn reservations_only_enforces_ownership_across_restart_and_live_changes() {
    let mut cfg = test_pool().cfg;
    cfg.reservations_only = true;
    let owner = [2, 0, 0, 0, 0, 1];
    let other = [2, 0, 0, 0, 0, 2];
    let pinned = uip(192, 0, 2, 12);
    let old = uip(192, 0, 2, 11);
    cfg.reservations = vec![test_support::reservation(owner, pinned)];
    let mut pool = Pool::try_new(cfg).unwrap();
    assert_eq!(pool.addresses(clock::secs(0)).count(), 1);
    assert_eq!(
        pool.load_leases("02:00:00:00:00:02 192.0.2.11 30\n", clock::secs(0)),
        1
    );
    let unknown = req(other, MessageType::Discover, Some(old.get()));
    let renew = Packet {
        ciaddr: old.get(),
        ..req(other, MessageType::Request, None)
    };
    for pkt in [unknown, renew] {
        assert!(pool.step_pool(&pkt, clock::secs(1)).is_none());
    }
    let relayed = Packet {
        giaddr: relay().gateway.get(),
        ..unknown
    };
    assert!(via_relay(&mut pool, &relayed, clock::secs(1)).is_none());
    assert!(!pool.commit(&Client::from(other), old.get(), clock::secs(31)));
    let known = req(owner, MessageType::Discover, Some(old.get()));
    assert_eq!(
        pool.step_pool(&known, clock::secs(31)).unwrap().reply,
        Reply::Offer(pinned.get())
    );
    assert!(pool.commit(&Client::from(owner), pinned.get(), clock::secs(32)));
    assert!(matches!(
        pool.set_reservations(vec![], clock::secs(33)),
        Err(ReservationError::Conflict { .. })
    ));
    pool.release(&Client::from(owner), pinned.get(), clock::secs(34));
    pool.set_reservations(vec![test_support::reservation(other, old)], clock::secs(35))
        .unwrap();
    assert!(pool.step_pool(&known, clock::secs(36)).is_none());
    assert_eq!(
        pool.step_pool(&unknown, clock::secs(36)).unwrap().reply,
        Reply::Offer(old.get())
    );
    assert!(pool.invariant_holds(clock::secs(36)));
}

#[test]
fn injected_limiter_charges_requests_once_and_never_charges_probe_results() {
    #[derive(Default)]
    struct Gate {
        allow: bool,
        arrivals: Vec<([u8; 6], MonoTime)>,
    }

    impl rate_limit::RateLimiter for Gate {
        fn admit(&mut self, mac: [u8; 6], now: MonoTime) -> bool {
            self.arrivals.push((mac, now));
            self.allow
        }
    }

    let mut pool =
        Pool::try_with_rate_limiter(test_pool().config().clone(), Gate::default()).unwrap();
    let direct = req([2; 6], MessageType::Discover, None);
    let probed = req([4; 6], MessageType::Discover, None);
    let reply = Packet {
        op: crate::wire::OP_BOOTREPLY,
        ..direct
    };
    assert!(pool.handle(&reply, clock::secs(0)).is_none());
    assert!(pool.handle(&direct, clock::secs(1)).is_none());
    assert!(pool.handle_probed(&probed, clock::secs(2)).is_none());
    assert!(
        pool.addresses(clock::secs(2))
            .all(|a| a.state == AddressState::Free)
    );

    pool.limiter.allow = true;
    assert!(pool.handle(&direct, clock::secs(3)).is_some());
    let Some(Action::Probe(first)) = pool.handle_probed(&probed, clock::secs(4)) else {
        panic!("expected the second client to need a probe");
    };
    let Some(Action::Probe(next)) =
        pool.finish_probe(first, ProbeOutcome::Conflict, clock::secs(5))
    else {
        panic!("expected another candidate after a conflict");
    };
    assert!(matches!(
        pool.finish_probe(next, ProbeOutcome::NoConflict, clock::secs(6)),
        Some(Action::Reply(..))
    ));
    assert_eq!(
        pool.limiter.arrivals,
        [
            (direct.mac, clock::secs(1)),
            (probed.mac, clock::secs(2)),
            (direct.mac, clock::secs(3)),
            (probed.mac, clock::secs(4)),
        ]
    );
}

#[test]
fn pool_rejects_lease_durations_outside_client_wake_policy() {
    let mut cfg = test_pool().config().clone();
    cfg.lease_secs = NonZeroU32::new(MIN_LEASE_SECS - 1).unwrap();
    assert!(Pool::new(cfg.clone()).is_none());
    cfg.lease_secs = NonZeroU32::new(MIN_LEASE_SECS).unwrap();
    assert!(Pool::new(cfg.clone()).is_some());
    cfg.lease_secs = NonZeroU32::new(MAX_LEASE_SECS).unwrap();
    assert!(Pool::new(cfg.clone()).is_some());
    cfg.lease_secs = NonZeroU32::new(MAX_LEASE_SECS + 1).unwrap();
    assert!(Pool::new(cfg).is_none());
}

#[test]
fn lease_events_preserve_deadlines_and_reject_illegal_transitions() {
    use LeaseEvent::{Bind, Decline, Offer, ProbeFinished, Release, Restore, Supersede};
    let probe = |client, id| LeaseEvent::Probe { client, id };
    let finished = |id, outcome| ProbeFinished { id, outcome };
    let mut slot = Slot::FREE;
    let owner = &[2; 6].into();
    let other = &[4; 6].into();
    let lifetime = Lifetime::new(clock::secs(2), Duration::from_secs(88));
    assert!(slot.on(Offer(owner), clock::secs(0)).is_some());
    assert!(slot.on(Release(owner), clock::secs(1)).is_none());
    assert!(slot.on(Bind(other, lifetime), clock::secs(1)).is_none());
    assert!(slot.on(Bind(owner, lifetime), clock::secs(2)).is_some());
    assert!(slot.on(Offer(owner), clock::secs(3)).is_some());
    assert!(matches!(slot.active(clock::secs(89)), Lease::Bound(b) if b.lifetime == lifetime));
    assert!(slot.on(Decline(owner), clock::secs(89)).is_some());
    let end = 89 + DECLINE_QUARANTINE.as_secs();
    for event in [
        Offer(owner),
        probe(owner, probe_id(0)),
        Bind(owner, lifetime),
        Restore {
            client: owner,
            lifetime: Lifetime::new(clock::secs(end), Duration::from_secs(1)),
            eligible: true,
        },
        finished(probe_id(0), ProbeOutcome::NoConflict),
        finished(probe_id(0), ProbeOutcome::Conflict),
        finished(probe_id(0), ProbeOutcome::Failed),
        Release(owner),
        Supersede(owner),
        Decline(owner),
    ] {
        assert!(slot.on(event, clock::secs(end - 1)).is_none(), "{event:?}");
    }
    assert!(slot.on(Offer(other), clock::secs(end)).is_some());
    assert!(slot.held_by(other, clock::secs(end)));

    // A probe ends only by its own ID, and only once.
    let mut slot = Slot::FREE;
    let (id, other_id) = (probe_id(0), probe_id(1));
    assert!(slot.on(probe(owner, id), clock::secs(0)).is_some());
    for event in [
        finished(other_id, ProbeOutcome::NoConflict),
        finished(other_id, ProbeOutcome::Conflict),
        finished(other_id, ProbeOutcome::Failed),
        probe(owner, other_id),
        probe(other, other_id),
        Offer(owner),
        Decline(owner),
        Release(owner),
    ] {
        assert!(slot.on(event, clock::secs(1)).is_none(), "{event:?}");
    }
    let offered = slot.on(finished(id, ProbeOutcome::NoConflict), clock::secs(1));
    assert!(matches!(offered, Some(Lease::Offered(b)) if b.is(owner)));
    assert!(
        slot.on(finished(id, ProbeOutcome::NoConflict), clock::secs(1))
            .is_none()
    );
}

#[test]
fn request_states_require_the_right_evidence_before_extending_a_lease() {
    let mut pool = test_pool();
    let ip = pool.config().pool_start.get();
    let mut pkt = req([2; 6], MessageType::Request, Some(ip));
    assert!(pool.step_pool(&pkt, clock::secs(0)).is_none()); // Unknown INIT-REBOOT.
    pkt.requested_ip = Some(Ipv4Addr::new(198, 51, 100, 1));
    let nak = pool.step_pool(&pkt, clock::secs(0)).unwrap();
    assert_eq!(
        (nak.reply, nak.target),
        (Reply::Nak, ReplyTarget::Broadcast)
    );

    pkt.requested_ip = Some(ip);
    pkt.msg_type = MessageType::Discover;
    assert_eq!(
        pool.step_pool(&pkt, clock::secs(1)).unwrap().reply,
        Reply::Offer(ip)
    );
    pkt.msg_type = MessageType::Request;
    assert!(pool.step_pool(&pkt, clock::secs(2)).is_none()); // Offer is not a bound lease.
    pkt.server_id = Some(Ipv4Addr::new(192, 0, 2, 2));
    assert!(pool.step_pool(&pkt, clock::secs(2)).is_none()); // Selected another server.
    pkt.server_id = Some(pool.config().server_id.get());
    assert_eq!(
        pool.step_pool(&pkt, clock::secs(3)).unwrap().reply,
        Reply::LeaseAck(ip)
    );
    assert_eq!(
        pool.step_pool(&pkt, clock::secs(3)).unwrap().reply,
        Reply::LeaseAck(ip)
    ); // Lost ACK.
    pkt.server_id = None;
    assert_eq!(
        pool.step_pool(&pkt, clock::secs(4)).unwrap().reply,
        Reply::LeaseAck(ip)
    );
    pkt.requested_ip = Some(pool.config().pool_end.get());
    assert_eq!(
        pool.step_pool(&pkt, clock::secs(5)).unwrap().reply,
        Reply::Nak
    );
    pkt.giaddr = Ipv4Addr::new(192, 0, 2, 2);
    let nak = via_relay(&mut pool, &pkt, clock::secs(5)).unwrap();
    assert_eq!(
        nak.target,
        ReplyTarget::Relay(UnicastIpv4::new(pkt.giaddr).unwrap())
    );
    assert_ne!(nak.flags & FLAG_BROADCAST, 0);
    pkt.giaddr = Ipv4Addr::UNSPECIFIED;
    pkt.ciaddr = ip;
    assert!(pool.step_pool(&pkt, clock::secs(6)).is_none()); // Mixed state.
    pkt.requested_ip = None;
    let renewal = pool.step_pool(&pkt, clock::secs(7)).unwrap();
    assert_eq!(
        (renewal.reply, renewal.target),
        (
            Reply::LeaseAck(ip),
            ReplyTarget::Unicast(UnicastIpv4::new(ip).unwrap())
        )
    );
    assert!(pool.step_pool(&pkt, clock::secs(3607)).is_none());
}

/// The pool compares clients only for equality, so one holder and an
/// attacker that is either the reservation owner or a third client cover
/// every case.
#[test]
fn reserved_ips_stay_reserved_and_only_the_holder_can_decline() {
    let reserved_mac = [0x02, 0, 0, 0, 0, 0x99];
    let reserved_ip = uip(192, 0, 2, 10);
    let other_mac = [0x02, 0, 0, 0, 0, 0x01];
    for attacker_mac in [reserved_mac, [0x02, 0, 0, 0, 0, 0x02]] {
        let mut cfg = test_pool().config().clone();
        cfg.pool_end = uip(192, 0, 2, 11);
        cfg.reservations
            .push(test_support::reservation(reserved_mac, reserved_ip));
        let mut pool = Pool::new(cfg).unwrap();
        let other: Client = other_mac.into();
        let attacker: Client = attacker_mac.into();

        assert!(!pool.commit(&other, reserved_ip.get(), clock::secs(10)));
        let Some(Allocation::Offer(offered)) = pool.allocate_offer(
            &other,
            Some(reserved_ip.get()),
            clock::secs(10),
            Assign::Directly,
        ) else {
            panic!("no offer");
        };
        assert_ne!(offered, reserved_ip.get());

        assert!(!pool.decline(&attacker, offered, clock::secs(10)));
        assert!(!pool.decline(&attacker, reserved_ip.get(), clock::secs(10)));
        assert!(pool.decline(&other, offered, clock::secs(10)));
        assert!(!pool.commit(&other, offered, clock::secs(20)));
    }
}

/// DHCPRELEASE names its lease in `ciaddr` and DHCPDECLINE in option 50
/// (RFC 2131 Sections 4.3.3 and 4.3.4). Either acts only on the sender's own
/// live lease at that address.
#[test]
fn release_and_decline_act_only_on_the_senders_named_lease() {
    let mut pool = test_pool();
    let server = pool.config().server_id.get();
    let (a, b, c) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]);
    let bind = |pool: &mut Pool, mac: [u8; 6], now| {
        let discover = req(mac, MessageType::Discover, None);
        let Reply::Offer(ip) = pool.step_pool(&discover, now).unwrap().reply else {
            panic!("no offer for {mac:?}");
        };
        let mut request = req(mac, MessageType::Request, Some(ip));
        request.server_id = Some(server);
        assert_eq!(
            pool.step_pool(&request, now).unwrap().reply,
            Reply::LeaseAck(ip)
        );
        ip
    };
    let release = |mac, ciaddr| {
        let mut pkt = req(mac, MessageType::Release, None);
        pkt.ciaddr = ciaddr;
        pkt.server_id = Some(server);
        pkt
    };
    let decline = |mac, ip| {
        let mut pkt = req(mac, MessageType::Decline, Some(ip));
        pkt.server_id = Some(server);
        pkt
    };
    let state = |pool: &Pool, ip, now| pool.slots[pool.index_of(ip).unwrap()].active(now);

    let ip_a = bind(&mut pool, a, clock::secs(0));
    let ip_b = bind(&mut pool, b, clock::secs(0));
    let (bound_a, bound_b) = (
        state(&pool, ip_a, clock::secs(0)),
        state(&pool, ip_b, clock::secs(0)),
    );

    // A decline with `ciaddr` set, and either message without a server ID.
    let mut decline_with_ciaddr = decline(a, ip_a);
    decline_with_ciaddr.ciaddr = ip_a;
    let mut anonymous_decline = decline(a, ip_a);
    anonymous_decline.server_id = None;
    let mut anonymous_release = release(a, ip_a);
    anonymous_release.server_id = None;
    // Then each message naming another client's address, or from another client.
    let ignored = [
        decline_with_ciaddr,
        anonymous_decline,
        anonymous_release,
        release(a, ip_b),
        decline(a, ip_b),
        release(b, ip_a),
        decline(b, ip_a),
    ];
    for pkt in &ignored {
        assert!(pool.step_pool(pkt, clock::secs(10)).is_none());
    }
    assert_eq!(state(&pool, ip_a, clock::secs(10)), bound_a);
    assert_eq!(state(&pool, ip_b, clock::secs(10)), bound_b);

    // A released lease cannot then be declined.
    assert!(pool.step_pool(&release(a, ip_a), clock::secs(20)).is_none());
    assert_eq!(state(&pool, ip_a, clock::secs(20)), Lease::Free);
    assert!(pool.step_pool(&decline(a, ip_a), clock::secs(21)).is_none());
    assert_eq!(state(&pool, ip_a, clock::secs(21)), Lease::Free);

    // Nor can an expired one.
    let expired = pool.config().lease_duration().as_secs();
    assert!(
        pool.step_pool(&decline(b, ip_b), clock::secs(expired))
            .is_none()
    );
    assert_eq!(state(&pool, ip_b, clock::secs(expired)), Lease::Free);

    // The holder declines after the ACK when its address check finds a conflict.
    let ip_c = bind(&mut pool, c, clock::secs(4000));
    assert!(
        pool.step_pool(&decline(c, ip_c), clock::secs(4001))
            .is_none()
    );
    assert!(matches!(
        state(&pool, ip_c, clock::secs(4001)),
        Lease::Quarantined(_)
    ));
}

const OWNER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x99];

/// The reservation owner and three other clients.
fn four_clients() -> [Client; 4] {
    [
        OWNER,
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 2],
        [2, 0, 0, 0, 0, 3],
    ]
    .map(Client::from)
}

/// Slots in the enumerated pool: the reserved `.10`, then `.11` and `.12`.
const SLOTS: usize = 3;

/// Every slot's address, then an address outside the pool, and 0.0.0.0.
const NAMED_IPS: [Ipv4Addr; 5] = [
    Ipv4Addr::new(192, 0, 2, 10),
    Ipv4Addr::new(192, 0, 2, 11),
    Ipv4Addr::new(192, 0, 2, 12),
    Ipv4Addr::new(192, 0, 2, 99),
    Ipv4Addr::UNSPECIFIED,
];

/// The ID of a probe in slot `slot` of an enumerated state, distinct for
/// each slot, as a pool never issues an ID twice. IDs from `SLOTS` on are
/// the pool's to issue next.
fn probe_id(slot: usize) -> ProbeId {
    ProbeId(NonZeroU64::new(7 + u64::try_from(slot).unwrap()).unwrap())
}

/// An offer the pool made for `client`'s DISCOVER of `addr`, under probe `id`.
/// The offer `pool` would have made `client` while probing `addr` as `id`.
fn pending<L>(pool: &Pool<L>, client: &Client, addr: Ipv4Addr, id: ProbeId) -> PendingOffer {
    PendingOffer {
        pool: pool.id,
        id,
        addr,
        packet: discover_from(client),
    }
}

/// A second copy of `offer`, which only a forger, or a buggy caller holding
/// on to its bytes, could make.
fn forged_copy(offer: &PendingOffer) -> PendingOffer {
    PendingOffer {
        pool: offer.pool,
        id: offer.id,
        addr: offer.addr,
        packet: offer.packet,
    }
}

/// The client holding `lease` at `now` (probing, offered or bound), if any.
fn live_holder(lease: &Lease, now: MonoTime) -> Option<Client> {
    if let Lease::Probing(Probe { binding: b, .. }) | Lease::Offered(b) | Lease::Bound(b) = lease
        && !b.lifetime.passed(now)
    {
        return Some(b.client);
    }
    None
}

/// The client `lease` was offered or bound to at `now`, if any: a lease the
/// client has been told about, unlike one still being probed.
fn offered_or_bound_to(lease: &Lease, now: MonoTime) -> Option<Client> {
    if let Lease::Offered(b) | Lease::Bound(b) = lease
        && !b.lifetime.passed(now)
    {
        return Some(b.client);
    }
    None
}

/// Whether `lease` is a live probe for `client` at `now`.
fn probing_for(lease: &Lease, client: &Client, now: MonoTime) -> bool {
    matches!(
        lease,
        Lease::Probing(p) if !p.binding.lifetime.passed(now) && p.binding.client == *client
    )
}

/// A live quarantine or displaced binding prevents all new claims.
fn withheld(lease: &Lease, now: MonoTime) -> bool {
    matches!(lease, Lease::Retired(Binding { lifetime, .. }) | Lease::Quarantined(lifetime) if !lifetime.passed(now))
}

/// The pool's invariant: only the owner holds the reserved slot (`.10`), the
/// owner holds no other, and no client holds two.
fn slots_valid(leases: &[Lease; SLOTS], now: MonoTime) -> bool {
    let holders = leases.map(|lease| live_holder(&lease, now));
    holders.iter().enumerate().all(|(i, holder)| {
        holder.is_none_or(|c| (c.mac == OWNER) == (i == 0))
            && holders[i + 1..]
                .iter()
                .all(|other| holder.is_none() || other != holder)
    })
}

/// These transitions run after admission. Avoid cloning the per-MAC budgets
/// for every case and catch any accidental second charge.
#[derive(Clone)]
struct NoAdmission;

impl RateLimiter for NoAdmission {
    fn admit(&mut self, _: [u8; 6], _: MonoTime) -> bool {
        panic!("lease transitions must not charge the rate limiter")
    }
}

/// Every valid state of a pool with the reserved `.10` and dynamic `.11` and
/// `.12`, from each slot the next-fit scan may start at, early on and at the
/// end of the clock. A slot can be free, probing, offered, bound, retired or
/// quarantined. A binding belongs to the owner or one of three other clients; the time
/// elapsed since it started is just short of, equal to, or just past its
/// length. The pool compares clients only for equality and elapsed time only
/// against a lifetime's length, so these classes cover every state.
fn every_pool_state(mut check: impl FnMut(&Pool<NoAdmission>, MonoTime)) {
    const LENGTH: Duration = Duration::from_secs(10);
    const TICK: Duration = Duration::from_nanos(1);
    let mut cfg = test_pool().config().clone();
    cfg.reservations
        .push(test_support::reservation(OWNER, uip(192, 0, 2, 10)));
    let base = Pool::try_with_rate_limiter(cfg, NoAdmission).unwrap();
    assert_eq!(base.slots.len(), SLOTS);
    for since_origin in [Duration::from_secs(1_000), Duration::MAX] {
        let now = MonoTime::new(since_origin);
        let mut leases = vec![Lease::Free];
        for elapsed in [LENGTH.checked_sub(TICK).unwrap(), LENGTH, LENGTH + TICK] {
            let lifetime = Lifetime::new(
                MonoTime::new(since_origin.checked_sub(elapsed).unwrap()),
                LENGTH,
            );
            leases.push(Lease::Quarantined(lifetime));
            for client in four_clients() {
                let binding = Binding { client, lifetime };
                leases.extend([
                    Lease::Probing(Probe {
                        binding,
                        id: probe_id(0),
                    }),
                    Lease::Offered(binding),
                    Lease::Bound(binding),
                    Lease::Retired(binding),
                ]);
            }
        }
        for &first in &leases {
            for &second in &leases {
                for &third in &leases {
                    let state = [first, second, third];
                    if !slots_valid(&state, now) {
                        continue;
                    }
                    for next_free in 0..SLOTS {
                        let mut pool = base.clone();
                        let slots = pool.slots.iter_mut().zip(state).enumerate();
                        for (i, (slot, lease)) in slots {
                            slot.lease = match lease {
                                Lease::Probing(p) => Lease::Probing(Probe {
                                    id: probe_id(i),
                                    ..p
                                }),
                                other => other,
                            };
                        }
                        pool.next_free = next_free;
                        pool.next_probe = probe_id(SLOTS);
                        check(&pool, now);
                    }
                }
            }
        }
    }
}

fn leases<L>(pool: &Pool<L>) -> [Lease; SLOTS] {
    std::array::from_fn(|i| pool.slots[i].lease)
}

/// Release and decline from every pool state against an exact
/// specification: each acts only on the sender's own live lease at the
/// named address.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn release_and_decline_match_their_specification_in_every_state() {
    every_pool_state(|start, now| {
        let before = leases(start);
        for client in &four_clients() {
            let addresses = NAMED_IPS.iter().enumerate();
            for (named, &ip) in addresses {
                let mut pool = start.clone();
                pool.release(client, ip, now);
                let mut released = before;
                if let Some(Lease::Bound(b) | Lease::Retired(b)) = before.get(named)
                    && !b.lifetime.passed(now)
                    && b.client == *client
                {
                    released[named] = Lease::Free;
                }
                assert_eq!(
                    leases(&pool),
                    released,
                    "release {client:?} {ip} from {before:?} at {now:?}"
                );

                let mut pool = start.clone();
                let declined = pool.decline(client, ip, now);
                // Only an address the client was told about can be declined.
                let holds =
                    before.get(named).and_then(|l| offered_or_bound_to(l, now)) == Some(*client);
                assert_eq!(
                    declined, holds,
                    "decline {client:?} {ip} from {before:?} at {now:?}"
                );
                let mut expected = before;
                if holds {
                    expected[named] = Lease::Quarantined(Lifetime::new(now, DECLINE_QUARANTINE));
                }
                assert_eq!(
                    leases(&pool),
                    expected,
                    "decline {client:?} {ip} from {before:?} at {now:?}"
                );
            }
        }
    });
}

/// Restoring a saved lease from every pool state against its specification:
/// every unexpired grant for a free address protects it for the saved
/// time, capped at the server maximum. Only eligible clients may renew.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn restore_matches_its_specification_in_every_state() {
    every_pool_state(|start, now| {
        if start.next_free != 0 {
            return; // Restoring never reads the next-fit cursor.
        }
        let before = leases(start);
        let lease = start.config().lease_duration();
        let tick = Duration::from_nanos(1);
        let limit = Duration::from_secs(u64::from(MAX_LEASE_SECS));
        let saved_times = [Duration::ZERO, tick, lease, lease + tick, Duration::MAX];
        for client in &four_clients() {
            let owner = client.mac == OWNER;
            let holds_one = before.iter().any(|l| live_holder(l, now) == Some(*client));
            let addresses = NAMED_IPS.iter().enumerate();
            for (named, &ip) in addresses {
                let free = named < SLOTS
                    && live_holder(&before[named], now).is_none()
                    && !withheld(&before[named], now);
                let eligible = (named == 0) == owner && !holds_one;
                for saved in saved_times {
                    let allowed = free && !saved.is_zero();
                    let context = format_args!(
                        "restore {client:?} {ip} {saved:?} from {before:?} at {now:?}"
                    );
                    let mut pool = start.clone();
                    let claim = persistence::Claim::new(Some(client), saved, now);
                    let withdrawn = named == SLOTS && !saved.is_zero();
                    assert_eq!(
                        pool.restore_claim(ip, claim, now),
                        allowed || withdrawn,
                        "{context}"
                    );
                    assert_eq!(pool.withdrawn.contains_key(&ip), withdrawn, "{context}");
                    let mut expected = before;
                    if allowed {
                        let binding = Binding {
                            client: *client,
                            lifetime: Lifetime::new(now, saved.min(limit)),
                        };
                        expected[named] = if eligible {
                            Lease::Bound(binding)
                        } else {
                            Lease::Retired(binding)
                        };
                    }
                    assert_eq!(leases(&pool), expected, "{context}");
                }
            }
        }
    });
}

/// A client is identified by its client identifier (option 61) when it sends
/// one, and otherwise by its hardware address; the two never match.
#[test]
fn clients_are_keyed_by_identifier_or_hardware_address() {
    let ids = [
        None,
        crate::wire::ClientId::from_bytes(&[1, 1]),
        crate::wire::ClientId::from_bytes(&[1, 2]),
    ];
    let clients: Vec<Client> = [1, 2]
        .into_iter()
        .flat_map(|last| {
            ids.map(|id| Client {
                mac: [2, 0, 0, 0, 0, last],
                id,
            })
        })
        .collect();
    for a in &clients {
        for b in &clients {
            let same = match (&a.id, &b.id) {
                (Some(x), Some(y)) => x.as_bytes() == y.as_bytes(),
                (None, None) => a.mac == b.mac,
                _ => false,
            };
            assert_eq!(a.key() == b.key(), same, "{a:?} {b:?}");
            let slot = Slot {
                lease: Lease::Bound(Binding {
                    client: *a,
                    lifetime: Lifetime::new(clock::secs(0), Duration::from_secs(1)),
                }),
                ..Slot::FREE
            };
            assert_eq!(slot.held_by(b, clock::secs(0)), same, "{a:?} {b:?}");
        }
    }
}

/// A pool answers a relayed request, through the relay, only for a gateway
/// one of its relays names: not another address in its network, not one of
/// the edges of the excluded ranges, and nothing when it lists no relays.
#[test]
fn relayed_requests_are_answered_only_through_listed_gateways() {
    let edges = [
        [0, 0, 0, 1],
        [1, 0, 0, 0],
        [10, 255, 255, 255],
        [127, 0, 0, 1],
        [169, 254, 0, 0],
        [192, 0, 2, 0],
        [192, 0, 2, 1],
        [192, 0, 2, 3],
        [192, 0, 2, 255],
        [198, 51, 100, 7],
        [224, 0, 0, 0],
        [255, 255, 255, 255],
    ];
    let ask = |cfg: &PoolConfig, giaddr: Ipv4Addr| {
        let mut pkt = req([2, 0, 0, 0, 0, 1], MessageType::Discover, None);
        pkt.giaddr = giaddr;
        via_relay(&mut Pool::new(cfg.clone()).unwrap(), &pkt, clock::secs(0)).map(|d| d.target)
    };
    let listed = test_pool().config().clone();
    assert_eq!(
        ask(&listed, relay().gateway.get()),
        Some(ReplyTarget::Relay(relay().gateway))
    );
    for octets in edges {
        assert_eq!(ask(&listed, Ipv4Addr::from(octets)), None, "{octets:?}");
    }
    let unlisted = PoolConfig {
        relays: Vec::new(),
        ..listed
    };
    assert_eq!(ask(&unlisted, relay().gateway.get()), None);
}

/// Only the relays a pool lists are admitted, each exactly as listed: from
/// its source on UDP port 67, naming its own gateway, within the hop limit.
#[test]
fn relays_are_admitted_only_as_listed() {
    let cfg = test_pool().config().clone();
    let from = |ip: Ipv4Addr, port| SocketAddrV4::new(ip, port);
    let (source, gateway) = (relay().source.get(), relay().gateway.get());
    assert!(cfg.admits_relay(from(source, 67), gateway, 1));
    assert!(cfg.admits_relay(from(source, 67), gateway, DEFAULT_RELAY_HOPS));
    for (sender, giaddr, hops, why) in [
        (from(source, 68), gateway, 1, "another port"),
        (from(source, 1067), gateway, 1, "an RFC 8357 port"),
        (
            from(gateway, 67),
            gateway,
            1,
            "from its own giaddr, unlisted",
        ),
        (
            from(Ipv4Addr::new(198, 51, 100, 8), 67),
            gateway,
            1,
            "an unlisted source",
        ),
        (
            from(source, 67),
            Ipv4Addr::new(192, 0, 2, 3),
            1,
            "another gateway",
        ),
        (
            from(source, 67),
            gateway,
            DEFAULT_RELAY_HOPS + 1,
            "too many hops",
        ),
    ] {
        assert!(!cfg.admits_relay(sender, giaddr, hops), "admitted {why}");
    }
    let far = PoolConfig {
        relay_hops: MAX_RELAY_HOPS,
        ..cfg.clone()
    };
    assert!(far.admits_relay(from(source, 67), gateway, MAX_RELAY_HOPS));
    let none = PoolConfig {
        relays: Vec::new(),
        ..cfg
    };
    assert!(!none.admits_relay(from(source, 67), gateway, 1));
}

#[test]
fn valid_range_endpoints_cannot_span_an_unusable_block() {
    let (_, mut cfg) = super::parse_pool_spec(
        "iface=lan,server=10.0.0.1,cidr=192.88.0.0/16,lease=1h,\
         start=192.88.98.251,end=192.88.100.5,relay=10.0.0.2=192.88.0.1",
    )
    .unwrap();
    assert_eq!(
        Pool::try_new(cfg.clone()).err(),
        Some(PoolError::UnusableAddress(Ipv4Addr::new(192, 88, 99, 0)))
    );
    cfg.pool_end = uip(192, 88, 98, 255);
    assert!(Pool::try_new(cfg).is_ok());
}

/// A pool may hold `MAX_POOL_SIZE` addresses and no more, counting reservations
/// outside its range.
#[test]
fn pool_size_stops_at_its_limit() {
    let start = uip(10, 0, 1, 0);
    let reserved = test_support::reservation([2, 0, 0, 0, 0, 1], uip(10, 0, 0, 2));
    let with = |size: usize, reservations| {
        let last = u32::from(start.get()) + u32::try_from(size).unwrap() - 1;
        Pool::try_new(PoolConfig {
            server_id: uip(10, 0, 0, 1).into(),
            subnet: "10.0.0.0/16".parse().unwrap(),
            pool_start: start,
            pool_end: UnicastIpv4::new(last.into()).unwrap(),
            relays: vec![],
            reservations,
            ..test_pool().config().clone()
        })
        .map(|pool| pool.slots.len())
    };
    assert_eq!(with(MAX_POOL_SIZE, vec![]), Ok(MAX_POOL_SIZE));
    assert_eq!(with(MAX_POOL_SIZE + 1, vec![]), Err(PoolError::Capacity));
    assert_eq!(with(MAX_POOL_SIZE - 1, vec![reserved]), Ok(MAX_POOL_SIZE));
    assert_eq!(
        with(MAX_POOL_SIZE, vec![reserved]),
        Err(PoolError::Capacity)
    );
}

/// A relay's gateway must be a host of the pool's network other than the
/// server, listed once, and the hop limit within RFC 1542's.
#[test]
fn relay_configuration_is_checked() {
    let cfg = test_pool().config().clone();
    let with = |relays: Vec<Relay>, relay_hops| {
        Pool::try_new(PoolConfig {
            relays,
            relay_hops,
            ..cfg.clone()
        })
        .err()
    };
    let through = |gateway| Relay { gateway, ..relay() };
    for gateway in [uip(192, 0, 2, 1), uip(192, 0, 2, 255), uip(198, 51, 100, 7)] {
        assert_eq!(
            with(vec![through(gateway)], DEFAULT_RELAY_HOPS),
            Some(PoolError::Host("relay gateway", gateway))
        );
    }
    assert_eq!(
        with(vec![relay(), relay()], DEFAULT_RELAY_HOPS),
        Some(PoolError::DuplicateRelay(relay().source, relay().gateway))
    );
    assert_eq!(with(vec![relay(), through(uip(192, 0, 2, 3))], 1), None);
    for hops in [0, MAX_RELAY_HOPS + 1] {
        assert_eq!(with(vec![relay()], hops), Some(PoolError::RelayHops));
    }
    assert_eq!(with(Vec::new(), MAX_RELAY_HOPS), None);
}

/// Optional reply options are sent exactly when configured and requested
/// (all are requested when the client sends no list), for every pair of
/// requested codes; the subnet mask is always sent.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn reply_options_follow_configuration_and_request_list() {
    let bare = test_pool().config().clone();
    let mut full = bare.clone();
    full.router = Some(full.server_id.address());
    full.dns_servers = vec![full.server_id.address()];
    full.ntp_servers = vec![full.server_id.address()];
    full.domain_name = Some(DomainName::parse("lan").unwrap());
    full.mtu = Mtu::new(1500);
    full.dnr = DnrOption::encode(
        1,
        &DomainName::parse("dns").unwrap(),
        &[full.server_id.get()],
        &[],
    );
    let lists = std::iter::once(None).chain((0..=u8::MAX).flat_map(|a| {
        (0..=u8::MAX).map(move |b| Some(crate::wire::ParamReqList::EMPTY.with(a).with(b)))
    }));
    let pools = [bare, full].map(|cfg| Pool::new(cfg).unwrap());
    let offered = Reply::Offer(Ipv4Addr::new(192, 0, 2, 10));
    for prl in lists {
        let mut pkt = req([2, 0, 0, 0, 0, 1], MessageType::Discover, None);
        pkt.param_req_list = prl;
        let wants = |code: u8| prl.is_none_or(|p| p.contains(code));
        for pool in &pools {
            let cfg = pool.config();
            let (_, opts) = offered.wire_fields(pool, &pkt);
            assert!(opts.subnet_mask.is_some());
            assert_eq!(
                opts.router.is_some(),
                cfg.router.is_some() && wants(OPT_ROUTER)
            );
            assert_eq!(
                !opts.dns_servers.is_empty(),
                !cfg.dns_servers.is_empty() && wants(OPT_DNS_SERVER)
            );
            assert_eq!(
                !opts.ntp_servers.is_empty(),
                !cfg.ntp_servers.is_empty() && wants(OPT_NTP_SERVER)
            );
            assert_eq!(
                opts.domain_name.is_some(),
                cfg.domain_name.is_some() && wants(OPT_DOMAIN_NAME)
            );
            assert_eq!(opts.mtu.is_some(), cfg.mtu.is_some() && wants(OPT_MTU));
            assert_eq!(opts.dnr.is_some(), cfg.dnr.is_some() && wants(OPT_V4_DNR));
        }
    }
}

/// Commit from every pool state against an exact specification, and
/// offer against the properties it must keep: an offered address is held by
/// the client, only the owner gets the reserved address, nothing else
/// changes, and an address is offered (the requested one if usable) whenever
/// the client holds none and one is usable. With probing, a fresh address is
/// held for probing instead of offered, an address the client was offered or
/// bound is offered again, and one already being probed is not answered.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn offer_and_commit_match_their_specification_in_every_state() {
    every_pool_state(|start, now| {
        let before = leases(start);
        let lease = start.config().lease_duration();
        for client in &four_clients() {
            let owner = client.mac == OWNER;
            let held = (0..SLOTS).find(|&i| live_holder(&before[i], now) == Some(*client));
            let probing = held.is_some_and(|i| probing_for(&before[i], client, now));
            // A slot this client may take: free (or lapsed), and not reserved
            // for someone else.
            let usable = |i: usize| {
                live_holder(&before[i], now).is_none()
                    && !withheld(&before[i], now)
                    && (i == 0) == owner
            };

            let addresses = NAMED_IPS.iter().enumerate();
            for (named, &ip) in addresses {
                // Commit: binds the named slot if the client may hold it (an
                // address still being probed was never offered), and frees the
                // client's other live slot.
                let mut pool = start.clone();
                let committed = pool.commit(client, ip, now);
                let may_bind = named < SLOTS
                    && (named == 0) == owner
                    && (usable(named) || (held == Some(named) && !probing));
                assert_eq!(
                    committed, may_bind,
                    "commit {client:?} {ip} from {before:?} at {now:?}"
                );
                let mut expected = before;
                if may_bind {
                    expected[named] = Lease::Bound(Binding {
                        client: *client,
                        lifetime: Lifetime::new(now, lease),
                    });
                    if let Some(other) = held.filter(|&i| i != named) {
                        expected[other] = Lease::Free;
                    }
                }
                assert_eq!(
                    leases(&pool),
                    expected,
                    "commit {client:?} {ip} from {before:?} at {now:?}"
                );
            }

            // Test a DISCOVER without a requested address once per client and state.
            let requested_addresses = NAMED_IPS.map(Some).into_iter().chain([None]).enumerate();
            for (named, requested) in requested_addresses {
                for discovery in [Assign::Directly, Assign::AfterProbe] {
                    let probe = discovery == Assign::AfterProbe;
                    let mut pool = start.clone();
                    let allocation = pool.allocate_offer(client, requested, now, discovery);
                    let after = leases(&pool);
                    let context = format_args!(
                        "offer {client:?} {requested:?} probe={probe} from {before:?} at {now:?}"
                    );
                    assert!(slots_valid(&after, now), "{context}: {after:?}");
                    let (ip, id) = match allocation {
                        Some(Allocation::Offer(ip)) => (Some(ip), None),
                        Some(Allocation::Probe(ip, id)) => (Some(ip), Some(id)),
                        None => (None, None),
                    };
                    let probed = id.is_some();
                    let issued = probe_id(SLOTS + usize::from(probed));
                    assert_eq!(pool.next_probe, issued, "{context}");
                    if let Some(i) =
                        ip.and_then(|o| NAMED_IPS[..SLOTS].iter().position(|&a| a == o))
                    {
                        assert_eq!(i == 0, owner, "{context}");
                        assert_eq!(live_holder(&after[i], now), Some(*client), "{context}");
                        // Probing holds exactly the fresh addresses; a held one is offered.
                        assert_eq!(probed, probe && held.is_none(), "{context}");
                        assert_eq!(probing_for(&after[i], client, now), probed, "{context}");
                        if let Some(id) = id {
                            assert_eq!(id, probe_id(SLOTS), "{context}");
                            assert_eq!(
                                after[i],
                                Lease::Probing(Probe {
                                    binding: Binding {
                                        client: *client,
                                        lifetime: Lifetime::new(now, PROBE_HOLD),
                                    },
                                    id,
                                }),
                                "{context}"
                            );
                        }
                        let other_slots = (0..SLOTS).filter(|&j| j != i);
                        for j in other_slots {
                            assert_eq!(after[j], before[j], "{context}");
                        }
                        if held.is_none() && requested.is_some() && named < SLOTS && usable(named) {
                            assert_eq!(i, named, "{context}: requested address not honoured");
                        }
                    } else {
                        assert!(allocation.is_none(), "{context}: {allocation:?}");
                        assert_eq!(after, before, "{context}");
                        assert!(
                            probing || (held.is_none() && !(0..SLOTS).any(usable)),
                            "{context}: refused"
                        );
                    }
                }
            }
        }
    });
}

/// A DISCOVER from `client` that a probe can be reported for.
fn discover_from(client: &Client) -> Packet {
    Packet {
        client_id: client.id,
        ..req(client.mac, MessageType::Discover, None)
    }
}

/// Finishing a probe from every pool state against its specification, for
/// every offer a pool could have made: only the live probe the offer names
/// is affected. No conflict offers its address, a conflict quarantines it and
/// starts over with the next address, and a failure frees it and answers
/// nothing.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn finishing_a_probe_matches_its_specification_in_every_state() {
    every_pool_state(|start, now| {
        let before = leases(start);
        for client in &four_clients() {
            let addresses = NAMED_IPS.iter().enumerate();
            for (named, &ip) in addresses {
                // This slot's probe, another slot's, and one never issued.
                for id in [
                    probe_id(named),
                    probe_id((named + 1) % SLOTS),
                    probe_id(SLOTS),
                ] {
                    let probe = before
                        .get(named)
                        .filter(|l| matches!(l, Lease::Probing(p) if p.id == id));
                    let live = probe.is_some_and(|l| probing_for(l, client, now));
                    if probe.is_some_and(|l| live_holder(l, now).is_some()) && !live {
                        continue; // Another client's live probe: no pool made this offer.
                    }
                    for outcome in [
                        ProbeOutcome::NoConflict,
                        ProbeOutcome::Conflict,
                        ProbeOutcome::Failed,
                    ] {
                        let context = format_args!(
                            "{outcome:?} {id:?} {client:?} {ip} from {before:?} at {now:?}"
                        );
                        let mut pool = start.clone();
                        if live {
                            // The same offer, made by another pool.
                            let foreign = pending(start, client, ip, id);
                            assert_eq!(pool.finish_probe(foreign, outcome, now), None, "{context}");
                            assert_eq!(leases(&pool), before, "{context}");
                        }
                        let offer = pending(&pool, client, ip, id);
                        let action = pool.finish_probe(offer, outcome, now);
                        let after = leases(&pool);
                        assert!(slots_valid(&after, now), "{context}: {after:?}");
                        if !live {
                            assert_eq!(action, None, "{context}");
                            assert_eq!(after, before, "{context}");
                            assert!(pool.pending.is_empty(), "{context}");
                            continue;
                        }
                        let mut expected = before;
                        match outcome {
                            ProbeOutcome::NoConflict => {
                                expected[named] = Lease::Offered(Binding {
                                    client: *client,
                                    lifetime: Lifetime::new(now, OFFER_HOLD),
                                });
                                let Some(Action::Reply(target, raw, len)) = action else {
                                    panic!("{context}: {action:?}");
                                };
                                assert_eq!(target, ReplyTarget::Broadcast, "{context}");
                                let offer = wire::decode(&raw[..len]).unwrap();
                                assert_eq!(offer.msg_type, MessageType::Offer, "{context}");
                                assert_eq!(offer.yiaddr, ip, "{context}");
                            }
                            ProbeOutcome::Failed => {
                                expected[named] = Lease::Free;
                                assert_eq!(action, None, "{context}");
                            }
                            ProbeOutcome::Conflict => {
                                // Then as a probing DISCOVER from the quarantined state.
                                let mut quarantined = start.clone();
                                quarantined.slots[named].lease =
                                    Lease::Quarantined(Lifetime::new(now, DECLINE_QUARANTINE));
                                let next = quarantined.step(
                                    &discover_from(client),
                                    now,
                                    Assign::AfterProbe,
                                );
                                expected = leases(&quarantined);
                                assert!(!pool.pending.is_empty(), "{context}");
                                match (action, next) {
                                    (Some(Action::Probe(offer)), Some(Decision::Probe(a, i))) => {
                                        assert_eq!((offer.addr, offer.id), (a, i), "{context}");
                                        assert_ne!(a, ip, "{context}: probed it again");
                                        assert_eq!(offer.packet, discover_from(client));
                                    }
                                    (None, None) => {}
                                    other => panic!("{context}: {other:?}"),
                                }
                            }
                        }
                        assert_eq!(after, expected, "{context}");
                    }
                }
            }
        }
    });
}

/// Leases, offers and quarantines started at or near the end of the clock
/// keep their full length: live at the last representable moment, and saved
/// and restored with their whole remaining time.
#[test]
fn lifetimes_at_the_end_of_the_clock_keep_their_full_length() {
    let mut pool = test_pool();
    let lease = pool.config().lease_duration();
    let committed_early = lease / 2;
    let [a, b, c] = [[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]].map(Client::from);
    let [ip_a, ip_b, ip_c] = [10, 11, 12].map(|last| Ipv4Addr::new(192, 0, 2, last));

    let end = END_OF_CLOCK;
    assert!(pool.commit(
        &a,
        ip_a,
        MonoTime::new(Duration::MAX.checked_sub(committed_early).unwrap())
    ));
    assert_eq!(
        pool.allocate_offer(&b, Some(ip_b), end, Assign::Directly),
        Some(Allocation::Offer(ip_b))
    );
    assert!(pool.commit(&c, ip_c, end));
    assert!(pool.decline(&c, ip_c, end));
    for (ip, client) in [(ip_a, a), (ip_b, b)] {
        assert!(pool.slots[pool.index_of(ip).unwrap()].held_by(&client, end));
    }
    assert!(matches!(
        pool.slots[pool.index_of(ip_c).unwrap()].active(end),
        Lease::Quarantined(_)
    ));

    let left = lease.checked_sub(committed_early).unwrap().as_secs();
    let snapshot = pool.dump_leases(end);
    assert!(
        snapshot.contains(&format!("02:00:00:00:00:01 {ip_a} {left}")),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(&format!("declined {ip_c} {}", DECLINE_QUARANTINE.as_secs())),
        "{snapshot}"
    );

    let mut restored = test_pool();
    assert_eq!(restored.load_leases(&snapshot, clock::secs(0)), 2);
    let slot = restored.slots[restored.index_of(ip_a).unwrap()];
    assert!(slot.held_by(&a, clock::secs(left - 1)) && !slot.held_by(&a, clock::secs(left)));
}

#[test]
fn reserved_addresses_stay_quarantined_even_outside_dynamic_range() {
    for last in [10, 90] {
        let ip = uip(192, 0, 2, last);
        let mac = [2; 6];
        let mut cfg = test_pool().config().clone();
        cfg.reservations.push(test_support::reservation(mac, ip));
        let mut pool = Pool::new(cfg).unwrap();
        let discover = req(mac, MessageType::Discover, None);
        assert_eq!(
            pool.step_pool(&discover, clock::secs(0)).unwrap().reply,
            Reply::Offer(ip.get())
        );
        let mut decline = req(mac, MessageType::Decline, Some(ip.get()));
        decline.server_id = Some(pool.config().server_id.get());
        assert!(pool.step_pool(&decline, clock::secs(1)).is_none());
        assert!(pool.step_pool(&discover, clock::secs(600)).is_none());
        let reboot = req(mac, MessageType::Request, Some(ip.get()));
        assert_eq!(
            pool.step_pool(&reboot, clock::secs(600)).unwrap().reply,
            Reply::Nak
        );
        assert_eq!(
            pool.step_pool(&discover, clock::secs(601)).unwrap().reply,
            Reply::Offer(ip.get())
        );
    }
}

#[test]
fn option61_keys_bindings_independently_of_chaddr_across_restart() {
    let mut pool = test_pool();
    let mut p = req([2; 6], MessageType::Discover, None);
    let mut ips = Vec::new();
    for id in [Some(&[0, 1][..]), Some(&[0, 2][..]), None] {
        p.client_id = id.map(|bytes| crate::wire::ClientId::from_bytes(bytes).unwrap());
        p.msg_type = MessageType::Discover;
        p.server_id = None;
        p.requested_ip = None;
        let (_, raw, len) = pool.handle(&p, clock::millis(0)).unwrap();
        let offer = wire::decode(&raw[..len]).unwrap();
        assert_eq!(offer.client_id, p.client_id);
        assert!(!ips.contains(&offer.yiaddr));
        ips.push(offer.yiaddr);
        p.msg_type = MessageType::Request;
        p.requested_ip = Some(offer.yiaddr);
        p.server_id = Some(pool.config().server_id.get());
        assert_eq!(
            pool.step_pool(&p, clock::secs(1)).unwrap().reply,
            Reply::LeaseAck(offer.yiaddr)
        );
    }
    let mut restarted = test_pool();
    assert_eq!(
        restarted.load_leases(&pool.dump_leases(clock::secs(2)), clock::secs(0)),
        3
    );
    p.server_id = None;
    p.requested_ip = None;
    p.mac = [4; 6];
    p.ciaddr = ips[0];
    p.client_id = crate::wire::ClientId::from_bytes(&[0, 1]);
    assert_eq!(
        restarted.step_pool(&p, clock::secs(1)).unwrap().reply,
        Reply::LeaseAck(ips[0])
    );
    p.client_id = crate::wire::ClientId::from_bytes(&[0, 2]);
    p.server_id = Some(restarted.config().server_id.get());
    p.msg_type = MessageType::Release;
    restarted.step_pool(&p, clock::secs(2));
    assert_eq!(restarted.dump_leases(clock::secs(2)).lines().count(), 3);
    p.ciaddr = ips[1];
    restarted.step_pool(&p, clock::secs(3));
    assert_eq!(restarted.dump_leases(clock::secs(3)).lines().count(), 2);
}

#[test]
fn inform_returns_configuration_without_allocating_or_extending_a_lease() {
    let mut pool = test_pool();
    let mut inform = req([2; 6], MessageType::Inform, None);
    inform.ciaddr = pool.config().pool_end.get();
    let (target, raw, len) = pool.handle(&inform, clock::millis(0)).unwrap();
    let ack = wire::decode(&raw[..len]).unwrap();
    assert_eq!(
        target,
        ReplyTarget::Unicast(UnicastIpv4::new(inform.ciaddr).unwrap())
    );
    assert_eq!(ack.msg_type, MessageType::Ack);
    assert_eq!(ack.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(ack.lease_time, None);
    assert_eq!(
        ack.subnet_mask,
        Some(pool.config().subnet.prefix().to_mask())
    );
    assert!(!pool.take_dirty());

    let (_, raw, len) = pool
        .handle(
            &req(
                inform.mac,
                MessageType::Request,
                Some(Ipv4Addr::new(198, 51, 100, 1)),
            ),
            clock::millis(1000),
        )
        .unwrap();
    let nak = wire::decode(&raw[..len]).unwrap();
    assert_eq!(nak.msg_type, MessageType::Nak);
    assert_eq!(nak.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(nak.lease_time, None);
    assert_eq!(nak.subnet_mask, None);
}

#[test]
fn restore_skips_invalid_records_and_withholds_reservation_conflicts() {
    let pinned_mac = [2, 0, 0, 0, 0, 0xaa];
    let pinned_ip = uip(10, 0, 10, 10);
    let cfg = PoolConfig {
        server_id: uip(10, 0, 10, 1).into(),
        subnet: "10.0.10.0/24".parse().unwrap(),
        pool_start: uip(10, 0, 10, 10),
        pool_end: uip(10, 0, 10, 12),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: Some(uip(10, 0, 10, 1)),
        dns_servers: vec![],
        ntp_servers: vec![],
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: vec![],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![test_support::reservation(pinned_mac, pinned_ip)],
    };
    let mut pool = Pool::new(cfg.clone()).unwrap();
    let m1 = [2, 0, 0, 0, 0, 1];
    assert!(pool.commit(&m1.into(), Ipv4Addr::new(10, 0, 10, 11), clock::secs(100)));
    let dump = pool.dump_leases(clock::secs(100));

    let mut restored = Pool::new(cfg).unwrap();
    // Mix a valid dump with expired, corrupt and displaced leases.
    let mixed = format!(
        "{dump}02:00:00:00:00:02 10.0.10.12 0\n02:00:00:00:00:03 10.0.10.10 9999\ngarbage line\n"
    );
    assert_eq!(restored.load_leases(&mixed, clock::secs(0)), 2);
    assert_eq!(
        restored.dump_leases(clock::secs(0)),
        format!("{dump}02:00:00:00:00:03 10.0.10.10 9999\n")
    );
    assert!(
        restored
            .allocate_offer(
                &pinned_mac.into(),
                None,
                clock::secs(9998),
                Assign::Directly
            )
            .is_none()
    );
    let mut aged = Pool::new(pool.cfg.clone()).unwrap();
    assert_eq!(
        aged.load_leases_aged(&dump, clock::secs(0), Duration::from_secs(10)),
        1
    );
    assert_eq!(
        aged.dump_leases(clock::secs(0)),
        pool.dump_leases(clock::secs(110))
    );
    let mut expired = Pool::new(pool.cfg.clone()).unwrap();
    assert_eq!(
        expired.load_leases_aged(&dump, clock::secs(0), Duration::from_secs(u64::MAX)),
        0
    );
}

#[test]
fn echoes_option82_emits_dnr_and_isolates_noisy_mac() {
    use crate::wire::{DnrOption, DomainName, OPT_RELAY_AGENT_INFO, OPT_V4_DNR};

    let adn = DomainName::parse("dns.home.arpa").unwrap();
    let dnr = DnrOption::encode(1, &adn, &[Ipv4Addr::new(10, 0, 10, 1)], &[]).unwrap();
    let mut pool = Pool::new(PoolConfig {
        server_id: uip(10, 0, 10, 1).into(),
        subnet: "10.0.10.0/24".parse().unwrap(),
        pool_start: uip(10, 0, 10, 10),
        pool_end: uip(10, 0, 10, 12),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: Some(uip(10, 0, 10, 1)),
        dns_servers: vec![uip(10, 0, 10, 1)],
        ntp_servers: vec![],
        domain_name: None,
        mtu: None,
        dnr: Some(dnr),
        relays: vec![Relay {
            source: uip(10, 0, 9, 2),
            gateway: uip(10, 0, 10, 2),
        }],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![],
    })
    .unwrap();

    // Option 82 with Circuit-ID sub-option (code 1, len 3, "p01") + RFC 2131 giaddr relay.
    let opt82 = Option82::from_bytes(&[1, 3, b'p', b'0', b'1']).unwrap();
    let mut disc = req([2, 0, 0, 0, 0, 1], MessageType::Discover, None);
    disc.relay_agent_info = Some(opt82);
    disc.giaddr = Ipv4Addr::new(10, 0, 10, 2);
    let source = relay_origin(uip(10, 0, 9, 2));
    assert!(pool.handle(&disc, clock::millis(1_000)).is_none());
    let Some(Action::Reply(target, raw, len)) =
        pool.handle_from(&disc, source, clock::millis(1_000), Assign::Directly)
    else {
        panic!("missing relayed offer")
    };
    assert_eq!(
        target,
        ReplyTarget::Relay(UnicastIpv4::new(Ipv4Addr::new(10, 0, 10, 2)).unwrap())
    );
    assert!(wire::has_option(&raw[..len], OPT_V4_DNR));
    assert!(wire::has_option(&raw[..len], OPT_RELAY_AGENT_INFO));
    let decoded = wire::decode(&raw[..len]).unwrap();
    assert_eq!(decoded.giaddr, Ipv4Addr::new(10, 0, 10, 2));
    assert_eq!(
        decoded.relay_agent_info.as_ref().map(Option82::as_bytes),
        Some(opt82.as_bytes())
    );

    // Spoofed loopback giaddr reflection must be dropped.
    let mut spoof = req([2, 0, 0, 0, 0, 3], MessageType::Discover, None);
    spoof.giaddr = Ipv4Addr::LOCALHOST;
    assert!(
        pool.handle_from(&spoof, source, clock::millis(1_000), Assign::Directly)
            .is_none()
    );

    // Noisy MAC floods past its per-MAC burst; peer MAC is still served at the same timestamp.
    for _ in 0..20 {
        let _ = pool.handle_from(&disc, source, clock::millis(1_000), Assign::Directly);
    }
    assert!(
        pool.handle_from(&disc, source, clock::millis(1_000), Assign::Directly)
            .is_none()
    );
    let peer = req([2, 0, 0, 0, 0, 2], MessageType::Discover, None);
    assert!(pool.handle(&peer, clock::millis(1_000)).is_some());
}

#[test]
fn rejects_path_traversal_ifaces_bad_subnets_and_preserves_bound_reserved_lease() {
    for bad in [
        "",
        ".",
        "..",
        "../etc/shadow",
        "a/b",
        "eth0\0x",
        "0123456789abcdef",
    ] {
        assert!(!netlink::is_valid_iface_name(bad), "accepted {bad:?}");
    }
    assert!(netlink::is_valid_iface_name("vlan10"));
    assert!(netlink::is_valid_iface_name("br-lan.20"));

    // Reservation outside the /24 subnet must be rejected by Pool::new.
    let bad_cfg = PoolConfig {
        server_id: uip(10, 0, 10, 1).into(),
        subnet: "10.0.10.0/24".parse().unwrap(),
        pool_start: uip(10, 0, 10, 10),
        pool_end: uip(10, 0, 10, 20),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: None,
        dns_servers: vec![],
        ntp_servers: vec![],
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: vec![],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![test_support::reservation(
            [2, 0, 0, 0, 0, 0xaa],
            uip(10, 0, 99, 10),
        )],
    };
    assert!(Pool::new(bad_cfg).is_none());

    // Reserved client sending Discover while Bound must keep its Bound lease;
    // Discover itself must not mark dirty.
    let pinned_mac = [2, 0, 0, 0, 0, 0xaa];
    let pinned_ip = uip(10, 0, 10, 10);
    let mut pool = Pool::new(PoolConfig {
        server_id: uip(10, 0, 10, 1).into(),
        subnet: "10.0.10.0/24".parse().unwrap(),
        pool_start: uip(10, 0, 10, 10),
        pool_end: uip(10, 0, 10, 12),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: None,
        dns_servers: vec![],
        ntp_servers: vec![],
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: vec![],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![test_support::reservation(pinned_mac, pinned_ip)],
    })
    .unwrap();
    assert!(pool.commit(&pinned_mac.into(), pinned_ip.get(), clock::secs(100)));
    assert!(pool.take_dirty());
    let _ = pool.handle(
        &req(pinned_mac, MessageType::Discover, None),
        clock::millis(200_000),
    );
    assert!(!pool.take_dirty());
    assert_ne!(pool.dump_leases(clock::secs(200)), "");
}

/// A saved remaining time rounds up to whole seconds, so a restored lease
/// never ends before the client expects.
#[test]
fn saved_lease_times_round_up_to_whole_seconds() {
    let mut pool = test_pool();
    let client = Client::from([2, 0, 0, 0, 0, 1]);
    let ip = pool.config().pool_start.get();
    let lease = pool.config().lease_duration();
    let half_second = Duration::from_millis(500);
    assert!(pool.commit(&client, ip, MonoTime::default()));
    let left = lease.checked_sub(half_second).unwrap();
    assert_eq!(
        pool.dump_leases(MonoTime::new(half_second)),
        format!("02:00:00:00:00:01 {ip} {}\n", left.as_secs() + 1)
    );
}

#[test]
fn shutdown_flush_decays_persisted_lease_ttls_accurately() {
    let mac = [0x02, 0, 0, 0, 0, 0x42];
    let ip = Ipv4Addr::new(192, 0, 2, 10);
    let mut pool = test_pool();
    assert!(pool.commit(&mac.into(), ip, clock::secs(0)));
    assert!(pool.take_dirty());
    assert!(!pool.take_dirty());

    // Even with dirty == false, flushing at t = 2400 records 1200s remaining TTL.
    let flushed = pool.dump_leases(clock::secs(2_400));
    let mut restarted = test_pool();
    assert_eq!(restarted.load_leases(&flushed, clock::secs(0)), 1);

    let mut renew = req(mac, MessageType::Request, None);
    renew.ciaddr = ip;
    assert_eq!(
        restarted
            .step_pool(&renew, clock::secs(1_199))
            .unwrap()
            .reply,
        Reply::LeaseAck(ip)
    );
    // Without renewal at 1199, a fresh restarted instance has expired at 1200.
    let mut restarted2 = test_pool();
    assert_eq!(restarted2.load_leases(&flushed, clock::secs(0)), 1);
    assert!(restarted2.step_pool(&renew, clock::secs(1_200)).is_none());
}

#[test]
fn server_filters_optional_reply_fields_by_client_param_req_list() {
    use crate::wire::{
        DomainName, OPT_DOMAIN_NAME, OPT_MTU, OPT_NTP_SERVER, OPT_SUBNET_MASK, OPT_V4_DNR,
        ParamReqList,
    };

    let srv_ip = uip(10, 0, 10, 1);
    let domain = DomainName::parse("home.arpa").unwrap();
    let dnr = DnrOption::encode(1, &domain, &[srv_ip.get()], &[]).unwrap();
    let mut pool = Pool::new(PoolConfig {
        server_id: srv_ip.into(),
        subnet: "10.0.10.0/24".parse().unwrap(),
        pool_start: uip(10, 0, 10, 10),
        pool_end: uip(10, 0, 10, 12),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: Some(srv_ip),
        dns_servers: vec![srv_ip],
        ntp_servers: vec![srv_ip],
        domain_name: Some(domain),
        mtu: Mtu::new(1500),
        dnr: Some(dnr),
        relays: vec![],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![],
    })
    .unwrap();

    let mac_filtered = [0x02, 0, 0, 0, 0, 0x61];
    let mut disc_filtered = req(mac_filtered, MessageType::Discover, None);
    disc_filtered.param_req_list = Some(ParamReqList::EMPTY.with(OPT_ROUTER).with(OPT_DNS_SERVER));
    let (_, off_raw, off_len) = pool.handle(&disc_filtered, clock::millis(1_000)).unwrap();
    let off = &off_raw[..off_len];
    assert!(wire::has_option(off, OPT_SUBNET_MASK));
    assert!(wire::has_option(off, OPT_ROUTER));
    assert!(wire::has_option(off, OPT_DNS_SERVER));
    assert!(!wire::has_option(off, OPT_NTP_SERVER));
    assert!(!wire::has_option(off, OPT_DOMAIN_NAME));
    assert!(!wire::has_option(off, OPT_MTU));
    assert!(!wire::has_option(off, OPT_V4_DNR));

    // When Option 55 is absent, all configured pool options are emitted.
    let mac_all = [0x02, 0, 0, 0, 0, 0x62];
    let disc_all = req(mac_all, MessageType::Discover, None);
    let (_, all_raw, all_len) = pool.handle(&disc_all, clock::millis(2_000)).unwrap();
    let all = &all_raw[..all_len];
    for opt in [
        OPT_SUBNET_MASK,
        OPT_ROUTER,
        OPT_DNS_SERVER,
        OPT_NTP_SERVER,
        OPT_DOMAIN_NAME,
        OPT_MTU,
        OPT_V4_DNR,
    ] {
        assert!(wire::has_option(all, opt), "missing option {opt}");
    }
}

#[test]
fn reserved_mac_reclaims_static_ip_across_option61_changes() {
    use crate::wire::ClientId;

    let res_mac = [0x02, 0, 0, 0, 0, 0xaa];
    let res_ip = Ipv4Addr::new(192, 0, 2, 10);
    let mut pool = Pool::new(PoolConfig {
        server_id: uip(192, 0, 2, 1).into(),
        subnet: "192.0.2.0/24".parse().unwrap(),
        pool_start: uip(192, 0, 2, 10),
        pool_end: uip(192, 0, 2, 12),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: None,
        dns_servers: vec![],
        ntp_servers: vec![],
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: vec![],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![test_support::reservation(res_mac, uip(192, 0, 2, 10))],
    })
    .unwrap();
    let cid_a = ClientId::from_bytes(&[1, 0xaa, 0xbb]).unwrap();
    let cid_b = ClientId::from_bytes(&[1, 0xcc, 0xdd]).unwrap();
    let srv_id = pool.config().server_id.get();

    // 1. Bind reserved MAC with ClientId A.
    let mut disc_a = req(res_mac, MessageType::Discover, None);
    disc_a.client_id = Some(cid_a);
    assert_eq!(
        pool.step_pool(&disc_a, clock::secs(1)).unwrap().reply,
        Reply::Offer(res_ip)
    );
    let mut req_a = req(res_mac, MessageType::Request, Some(res_ip));
    req_a.server_id = Some(srv_id);
    req_a.client_id = Some(cid_a);
    assert_eq!(
        pool.step_pool(&req_a, clock::secs(2)).unwrap().reply,
        Reply::LeaseAck(res_ip)
    );

    // 2. While lease A is still active, same reserved MAC switches to ClientId B
    //    (e.g. PXE -> OS or dual-boot) and reclaims its reserved static IP cleanly.
    let mut disc_b = req(res_mac, MessageType::Discover, None);
    disc_b.client_id = Some(cid_b);
    assert_eq!(
        pool.step_pool(&disc_b, clock::secs(3)).unwrap().reply,
        Reply::Offer(res_ip)
    );
    let mut req_b = req(res_mac, MessageType::Request, Some(res_ip));
    req_b.server_id = Some(srv_id);
    req_b.client_id = Some(cid_b);
    assert_eq!(
        pool.step_pool(&req_b, clock::secs(4)).unwrap().reply,
        Reply::LeaseAck(res_ip)
    );
    assert!(pool.dump_leases(clock::secs(4)).contains("01ccdd"));

    // 3. Stale ClientId A cannot release or decline ClientId B's reclaimed lease.
    let mut stale_release = req(res_mac, MessageType::Release, None);
    stale_release.ciaddr = res_ip;
    stale_release.server_id = Some(srv_id);
    stale_release.client_id = Some(cid_a);
    assert!(pool.step_pool(&stale_release, clock::secs(5)).is_none());
    let mut dec_a = req(res_mac, MessageType::Decline, Some(res_ip));
    dec_a.server_id = Some(srv_id);
    dec_a.client_id = Some(cid_a);
    assert!(pool.step_pool(&dec_a, clock::secs(5)).is_none());
    assert!(pool.dump_leases(clock::secs(5)).contains("01ccdd"));

    // 4. Same reserved MAC omitting Option 61 also reclaims 192.0.2.10.
    let disc_none = req(res_mac, MessageType::Discover, None);
    assert_eq!(
        pool.step_pool(&disc_none, clock::secs(6)).unwrap().reply,
        Reply::Offer(res_ip)
    );
    let mut req_none = req(res_mac, MessageType::Request, Some(res_ip));
    req_none.server_id = Some(srv_id);
    assert_eq!(
        pool.step_pool(&req_none, clock::secs(7)).unwrap().reply,
        Reply::LeaseAck(res_ip)
    );
    assert_eq!(
        pool.dump_leases(clock::secs(7)).trim(),
        "02:00:00:00:00:aa 192.0.2.10 3600"
    );

    // 5. Dynamic slots still enforce strict Option 61 isolation across IDs.
    let dyn_mac = [0x02, 0, 0, 0, 0, 0xbb];
    let mut dyn_disc_a = req(dyn_mac, MessageType::Discover, None);
    dyn_disc_a.client_id = Some(cid_a);
    let Reply::Offer(dyn_ip_a) = pool.step_pool(&dyn_disc_a, clock::secs(10)).unwrap().reply else {
        panic!("expected dynamic offer for ClientId A");
    };
    let mut dyn_req_a = req(dyn_mac, MessageType::Request, Some(dyn_ip_a));
    dyn_req_a.server_id = Some(srv_id);
    dyn_req_a.client_id = Some(cid_a);
    assert_eq!(
        pool.step_pool(&dyn_req_a, clock::secs(11)).unwrap().reply,
        Reply::LeaseAck(dyn_ip_a)
    );

    let mut dyn_disc_b = req(dyn_mac, MessageType::Discover, None);
    dyn_disc_b.client_id = Some(cid_b);
    let Reply::Offer(dyn_ip_b) = pool.step_pool(&dyn_disc_b, clock::secs(12)).unwrap().reply else {
        panic!("expected dynamic offer for ClientId B");
    };
    assert_ne!(dyn_ip_b, dyn_ip_a);
}

#[test]
fn dump_and_load_leases_persists_declined_quarantine_and_clamps_ttl() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let other_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
    let cfg = || PoolConfig {
        server_id: uip(192, 0, 2, 1).into(),
        subnet: "192.0.2.0/24".parse().unwrap(),
        pool_start: uip(192, 0, 2, 10),
        pool_end: uip(192, 0, 2, 15),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: None,
        dns_servers: vec![],
        ntp_servers: vec![],
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: vec![],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![],
    };
    let mut pool = Pool::new(cfg()).unwrap();
    let srv_id = pool.config().server_id.get();

    // Offer, bind, then DECLINE an address to quarantine it.
    let Reply::Offer(ip) = pool
        .step_pool(&req(mac, MessageType::Discover, None), clock::secs(10))
        .unwrap()
        .reply
    else {
        panic!("expected offer");
    };
    let mut r = req(mac, MessageType::Request, Some(ip));
    r.server_id = Some(srv_id);
    assert_eq!(
        pool.step_pool(&r, clock::secs(11)).unwrap().reply,
        Reply::LeaseAck(ip)
    );

    let mut dec = req(mac, MessageType::Decline, Some(ip));
    dec.server_id = Some(srv_id);
    assert!(pool.step_pool(&dec, clock::secs(12)).is_none());

    let dumped = pool.dump_leases(clock::secs(12));
    assert_eq!(
        dumped.trim(),
        format!("declined {ip} {}", DECLINE_QUARANTINE.as_secs())
    );

    // Reloading into a fresh pool keeps the IP quarantined (not re-offered) and ages its TTL.
    let mut restored = Pool::new(cfg()).unwrap();
    let snapshot = format!(
        "declined {ip} 9999\ndeclined 192.0.2.11 300 extra_token\n02:aa:bb:cc:dd:02 192.0.2.12 500\ndeclined 192.0.2.12 300\n"
    );
    assert_eq!(
        restored.load_leases_aged(&snapshot, clock::secs(100), Duration::from_secs(50)),
        2
    );

    // Clamped to DECLINE_QUARANTINE, and bound 192.0.2.12 was not overwritten.
    let redumped = restored.dump_leases(clock::secs(100));
    assert!(redumped.contains(&format!("declined {ip} {}", DECLINE_QUARANTINE.as_secs())));
    assert!(redumped.contains("02:aa:bb:cc:dd:02 192.0.2.12 450"));
    assert!(!redumped.contains("192.0.2.11"));

    // Quarantined IP is not offered to another client while quarantine is active.
    let Reply::Offer(offered) = restored
        .step_pool(
            &req(other_mac, MessageType::Discover, None),
            clock::secs(101),
        )
        .unwrap()
        .reply
    else {
        panic!("expected offer");
    };
    assert_ne!(offered, ip);
}

#[test]
fn exhausted_pool_keeps_leases_until_expiry_and_ignores_foreign_servers() {
    let mut pool = test_pool();
    let client = |n: u8| -> Client { [2, 0, 0, 0, 0, n].into() };
    for n in 1..=3 {
        assert!(pool.commit(&client(n), Ipv4Addr::new(192, 0, 2, 9 + n), clock::secs(0)));
    }
    let late = client(4);
    // An exhausted pool refuses rather than evicting an active lease.
    assert!(
        pool.allocate_offer(&late, None, clock::secs(100), Assign::Directly)
            .is_none()
    );
    // A release from another client cannot free someone else's lease.
    pool.release(&late, Ipv4Addr::new(192, 0, 2, 10), clock::secs(100));
    assert!(
        pool.allocate_offer(&late, None, clock::secs(100), Assign::Directly)
            .is_none()
    );
    // Once the leases expire, a slot can be reclaimed.
    let expired = pool.config().lease_duration().as_secs();
    assert!(
        pool.allocate_offer(&late, None, clock::secs(expired), Assign::Directly)
            .is_some()
    );
    // A request addressed to another DHCP server is ignored (RFC 2131 Section 4.3.2).
    let mut foreign = req(
        [2, 0, 0, 0, 0, 4],
        MessageType::Request,
        Some(Ipv4Addr::new(192, 0, 2, 10)),
    );
    foreign.server_id = Some(Ipv4Addr::new(192, 0, 2, 2));
    assert!(pool.step_pool(&foreign, clock::secs(expired)).is_none());
}

/// A direct DISCOVER for a fresh address is held for probing, not offered; a
/// repeated DISCOVER waits; a REQUEST for the probed address is refused; and
/// a probe that observes no conflict offers it.
#[test]
fn a_probed_address_is_offered_only_once_its_probe_observes_no_conflict() {
    let mut pool = test_pool();
    let mac = [2, 0, 0, 0, 0, 1];
    let discover = req(mac, MessageType::Discover, None);
    let Some(Action::Probe(offer)) = pool.handle_probed(&discover, clock::secs(10)) else {
        panic!("a fresh address was not probed");
    };
    let ip = offer.addr();
    assert_eq!(offer.mac(), mac);
    assert!(pool.handle_probed(&discover, clock::secs(11)).is_none());

    let request = Packet {
        server_id: Some(pool.config().server_id.get()),
        ..req(mac, MessageType::Request, Some(ip))
    };
    let Some(Action::Reply(_, raw, len)) = pool.handle_probed(&request, clock::secs(11)) else {
        panic!("a request for a probed address was not refused");
    };
    assert_eq!(
        wire::decode(&raw[..len]).unwrap().msg_type,
        MessageType::Nak
    );

    let Some(Action::Reply(target, raw, len)) =
        pool.finish_probe(offer, ProbeOutcome::NoConflict, clock::secs(12))
    else {
        panic!("a probe with no conflict was not offered");
    };
    let reply = wire::decode(&raw[..len]).unwrap();
    assert_eq!(
        (target, reply.msg_type, reply.yiaddr, reply.xid),
        (ReplyTarget::Broadcast, MessageType::Offer, ip, discover.xid)
    );
    // Offered now: a repeated DISCOVER is offered the same address, unprobed.
    let Some(Action::Reply(_, raw, len)) = pool.handle_probed(&discover, clock::secs(13)) else {
        panic!("an offered address was not offered again");
    };
    assert_eq!(wire::decode(&raw[..len]).unwrap().yiaddr, ip);
    assert!(!pool.take_dirty(), "an offer changed the saved table");
}

/// A conflict quarantines the address, saved with the table, and the next
/// address is probed; a failed probe frees the address and offers nothing;
/// outcomes for a probe that ended are ignored.
#[test]
fn conflicts_quarantine_and_failures_offer_nothing() {
    let mut pool = test_pool();
    let discover = req([2, 0, 0, 0, 0, 1], MessageType::Discover, None);
    let Some(Action::Probe(first)) = pool.handle_probed(&discover, clock::secs(10)) else {
        panic!("not probed");
    };
    let late = forged_copy(&first);
    let Some(Action::Probe(second)) =
        pool.finish_probe(first, ProbeOutcome::Conflict, clock::secs(11))
    else {
        panic!("the next address was not probed");
    };
    assert_ne!(late.addr(), second.addr());
    assert_ne!(late.id(), second.id());
    assert!(pool.take_dirty());
    assert!(
        pool.dump_leases(clock::secs(11))
            .contains(&late.addr().to_string()),
        "the quarantine is not saved"
    );
    // The conflicting address's probe has ended: a second outcome does nothing.
    for outcome in [
        ProbeOutcome::NoConflict,
        ProbeOutcome::Conflict,
        ProbeOutcome::Failed,
    ] {
        assert_eq!(
            pool.finish_probe(forged_copy(&late), outcome, clock::secs(11)),
            None
        );
    }

    let (addr, late) = (second.addr(), forged_copy(&second));
    assert_eq!(
        pool.finish_probe(second, ProbeOutcome::Failed, clock::secs(12)),
        None
    );
    assert_eq!(
        pool.slots[pool.index_of(addr).unwrap()].active(clock::secs(12)),
        Lease::Free
    );
    assert_eq!(
        pool.finish_probe(late, ProbeOutcome::NoConflict, clock::secs(12)),
        None,
        "an outcome after the probe failed was not ignored"
    );

    // A probe with no outcome lapses after PROBE_HOLD.
    let Some(Action::Probe(offer)) = pool.handle_probed(&discover, clock::secs(20)) else {
        panic!("not probed");
    };
    let lapsed = MonoTime::new(Duration::from_secs(20) + PROBE_HOLD);
    assert_eq!(
        pool.finish_probe(offer, ProbeOutcome::NoConflict, lapsed),
        None
    );
}

/// Each conflict quarantines only the address its probe named, and moves on
/// to the next; once every address has conflicted, the client is offered nothing.
#[test]
fn each_conflict_quarantines_only_its_own_address() {
    let mut pool = test_pool();
    let discover = req([2, 0, 0, 0, 0, 1], MessageType::Discover, None);
    let Some(Action::Probe(mut offer)) = pool.handle_probed(&discover, clock::secs(10)) else {
        panic!("not probed");
    };
    let mut conflicted = vec![offer.addr()];
    while let Some(action) = pool.finish_probe(offer, ProbeOutcome::Conflict, clock::secs(11)) {
        let Action::Probe(next) = action else {
            panic!("offered after a conflict: {action:?}");
        };
        assert!(
            !conflicted.contains(&next.addr()),
            "{} probed twice",
            next.addr()
        );
        let slots = pool.slots.iter().enumerate();
        for (idx, slot) in slots {
            let ip = pool.ip_of(idx);
            match slot.active(clock::secs(11)) {
                Lease::Quarantined(_) => assert!(conflicted.contains(&ip), "{ip}"),
                Lease::Probing(_) => assert_eq!(ip, next.addr()),
                Lease::Free => assert!(!conflicted.contains(&ip) && ip != next.addr(), "{ip}"),
                other => panic!("{ip}: {other:?}"),
            }
        }
        conflicted.push(next.addr());
        offer = next;
    }
    assert_eq!(conflicted.len(), pool.slots.len());
    assert!(
        pool.slots
            .iter()
            .all(|slot| matches!(slot.active(clock::secs(11)), Lease::Quarantined(_)))
    );
}

/// A probe that lapsed and was started again for the same client and address
/// is a different probe: the first one's late outcome cannot finish it.
#[test]
fn a_late_outcome_cannot_finish_a_newer_probe_of_the_same_address() {
    let mut pool = test_pool();
    let ip = Ipv4Addr::new(192, 0, 2, 11);
    let discover = req([2, 0, 0, 0, 0, 1], MessageType::Discover, Some(ip));
    let Some(Action::Probe(old)) = pool.handle_probed(&discover, clock::secs(10)) else {
        panic!("not probed");
    };
    assert_eq!(old.addr(), ip);
    let later = MonoTime::new(Duration::from_secs(10) + PROBE_HOLD);
    let Some(Action::Probe(new)) = pool.handle_probed(&discover, later) else {
        panic!("not probed again");
    };
    assert_eq!(new.addr(), ip);
    assert_ne!(old.id(), new.id());
    for outcome in [
        ProbeOutcome::NoConflict,
        ProbeOutcome::Conflict,
        ProbeOutcome::Failed,
    ] {
        let mut pool = pool.clone();
        assert_eq!(pool.finish_probe(forged_copy(&old), outcome, later), None);
        assert!(matches!(
            pool.slots[pool.index_of(ip).unwrap()].lease,
            Lease::Probing(p) if p.id == new.id()
        ));
    }
    assert!(matches!(
        pool.finish_probe(new, ProbeOutcome::NoConflict, later),
        Some(Action::Reply(..))
    ));
}

/// Assigning after probes, a reservation binds nothing by itself: a reserved
/// client without a binding is not acknowledged for INIT-REBOOT or renewal,
/// and gets its address through a probed DISCOVER. Assigning directly, the
/// reservation counts as its binding, as it always has.
#[test]
fn a_reservation_alone_binds_nothing_when_assigning_after_probes() {
    let owner = [2, 0, 0, 0, 0, 0x99];
    let reserved = uip(192, 0, 2, 11);
    let mut cfg = test_pool().config().clone();
    cfg.reservations
        .push(test_support::reservation(owner, reserved));
    let server_id = cfg.server_id.get();
    let init_reboot = req(owner, MessageType::Request, Some(reserved.get()));
    let renew = Packet {
        ciaddr: reserved.get(),
        ..req(owner, MessageType::Request, None)
    };

    for request in [init_reboot, renew] {
        let mut direct = Pool::new(cfg.clone()).unwrap();
        let (_, raw, len) = direct.handle(&request, clock::secs(10)).unwrap();
        assert_eq!(
            wire::decode(&raw[..len]).unwrap().msg_type,
            MessageType::Ack
        );

        let mut probed = Pool::new(cfg.clone()).unwrap();
        assert_eq!(probed.handle_probed(&request, clock::secs(10)), None);
        assert!(!probed.take_dirty());
    }

    let mut probed = Pool::new(cfg).unwrap();
    let discover = req(owner, MessageType::Discover, None);
    let Some(Action::Probe(offer)) = probed.handle_probed(&discover, clock::secs(10)) else {
        panic!("the reserved address was not probed");
    };
    let address = offer.addr();
    assert_eq!(address, reserved.get());
    assert!(matches!(
        probed.finish_probe(offer, ProbeOutcome::NoConflict, clock::secs(11)),
        Some(Action::Reply(..))
    ));
    let select = Packet {
        server_id: Some(server_id),
        ..req(owner, MessageType::Request, Some(address))
    };
    let Some(Action::Reply(_, raw, len)) = probed.handle_probed(&select, clock::secs(12)) else {
        panic!("no answer to SELECTING");
    };
    assert_eq!(
        wire::decode(&raw[..len]).unwrap().msg_type,
        MessageType::Ack
    );
    // Bound now: it renews without probing.
    let Some(Action::Reply(_, raw, len)) = probed.handle_probed(
        &Packet {
            ciaddr: address,
            ..req(owner, MessageType::Request, None)
        },
        clock::secs(13),
    ) else {
        panic!("no answer to a renewal");
    };
    assert_eq!(
        wire::decode(&raw[..len]).unwrap().msg_type,
        MessageType::Ack
    );
}

/// Relayed clients are on another segment, which cannot be probed from here:
/// they are offered at once. So is a client renewing its binding.
#[test]
fn relayed_and_bound_clients_are_not_probed() {
    let mut pool = test_pool();
    let relayed = Packet {
        giaddr: Ipv4Addr::new(192, 0, 2, 2),
        ..req([2, 0, 0, 0, 0, 1], MessageType::Discover, None)
    };
    assert!(matches!(
        pool.handle_from(
            &relayed,
            relay_origin(relay().source),
            clock::secs(10),
            Assign::AfterProbe
        ),
        Some(Action::Reply(ReplyTarget::Relay(_), ..))
    ));

    let client = Client::from([2, 0, 0, 0, 0, 2]);
    let ip = Ipv4Addr::new(192, 0, 2, 12);
    assert!(pool.commit(&client, ip, clock::secs(10)));
    let discover = req(client.mac, MessageType::Discover, None);
    let Some(Action::Reply(_, raw, len)) = pool.handle_probed(&discover, clock::secs(11)) else {
        panic!("a bound client was probed");
    };
    assert_eq!(wire::decode(&raw[..len]).unwrap().yiaddr, ip);
}

/// Two pools alike, down to the probe IDs they issue, each probing the same
/// address for the same client: each offer is finished only by its own pool,
/// and a clone is another pool.
#[test]
fn an_offer_is_finished_only_by_the_pool_that_made_it() {
    let probe = |pool: &mut Pool| {
        let discover = req([2, 0, 0, 0, 0, 1], MessageType::Discover, None);
        match pool.handle_probed(&discover, clock::secs(10)) {
            Some(Action::Probe(offer)) => offer,
            other => panic!("not probed: {other:?}"),
        }
    };
    let (mut a, mut b) = (test_pool(), test_pool());
    let (from_a, from_b) = (probe(&mut a), probe(&mut b));
    assert_eq!((from_a.id(), from_a.addr()), (from_b.id(), from_b.addr()));
    assert_ne!(from_a.pool(), from_b.pool());

    let (a_before, b_before) = (leases(&a), leases(&b));
    assert_eq!(
        a.finish_probe(from_b, ProbeOutcome::NoConflict, clock::secs(11)),
        None
    );
    assert_eq!(
        b.finish_probe(from_a, ProbeOutcome::Conflict, clock::secs(11)),
        None
    );
    assert_eq!((leases(&a), leases(&b)), (a_before, b_before));
    assert!(a.pending.is_empty() && b.pending.is_empty());

    let mut original = test_pool();
    let offer = probe(&mut original);
    let mut clone = original.clone();
    assert_ne!(clone.id, original.id);
    assert_eq!(
        clone.finish_probe(
            forged_copy(&offer),
            ProbeOutcome::NoConflict,
            clock::secs(11)
        ),
        None
    );
    assert!(matches!(
        original.finish_probe(offer, ProbeOutcome::NoConflict, clock::secs(11)),
        Some(Action::Reply(..))
    ));
}

#[test]
fn reload_preserves_pending_probes_offers_and_quarantines() {
    let mut pool = test_pool();
    let owner = [2, 0, 0, 0, 0, 1];
    let other = [2, 0, 0, 0, 0, 2];
    let discover = req(owner, MessageType::Discover, None);
    let Some(Action::Probe(pending)) = pool.handle_probed(&discover, clock::secs(0)) else {
        panic!("expected a probe");
    };
    let addr = pending.addr();
    let ip = UnicastIpv4::new(addr).unwrap();
    let conflict = |pool: &mut Pool, now, state| {
        let before = pool.config().clone();
        let Err(ReservationError::Conflict {
            address,
            state: actual,
            remaining,
        }) = pool.set_reservations(vec![test_support::reservation(other, ip)], now)
        else {
            panic!("expected a conflict with {state:?}")
        };
        assert_eq!((address, actual), (addr, state));
        assert!(!remaining.is_zero());
        assert_eq!(pool.config(), &before);
    };
    conflict(&mut pool, clock::secs(1), AddressState::Probing);
    pool.set_reservations(vec![test_support::reservation(owner, ip)], clock::secs(1))
        .unwrap();
    assert!(matches!(
        pool.finish_probe(pending, ProbeOutcome::NoConflict, clock::secs(2)),
        Some(Action::Reply(..))
    ));
    conflict(&mut pool, clock::secs(3), AddressState::Offered);
    pool.set_reservations(vec![], clock::secs(3)).unwrap();
    assert!(pool.decline(
        &Client {
            mac: owner,
            id: None
        },
        addr,
        clock::secs(4)
    ));
    conflict(&mut pool, clock::secs(5), AddressState::Quarantined);
    pool.set_reservations(vec![test_support::reservation(other, ip)], clock::secs(604))
        .unwrap();
}

#[test]
fn reload_updates_policy_in_place_without_moving_a_binding() {
    let mut pool = test_pool();
    let mac = [2, 0, 0, 0, 0, 1];
    let ip = pool.config().pool_start;
    let client = Client::from(mac);
    assert!(pool.commit(&client, ip.get(), clock::secs(0)));
    assert!(pool.take_dirty());
    let slots = pool.slots.as_ptr();
    let lease = pool.slots[0].lease;
    let before = pool.dump_leases(clock::secs(1));

    // A free target still conflicts when the proposed owner is bound elsewhere.
    assert!(matches!(
        pool.set_reservations(
            vec![test_support::reservation(mac, pool.config().pool_end)],
            clock::secs(1)
        ),
        Err(ReservationError::Conflict {
            state: AddressState::Bound,
            ..
        })
    ));
    assert_eq!(pool.config().reservations, []);
    for reservations in [vec![test_support::reservation(mac, ip)], vec![]] {
        pool.set_reservations(reservations, clock::secs(1)).unwrap();
        assert_eq!(pool.slots.as_ptr(), slots);
        assert_eq!(pool.slots[0].lease, lease);
        assert_eq!(pool.dump_leases(clock::secs(1)), before);
        assert!(!pool.take_dirty());
    }
    assert!(pool.commit(&client, ip.get(), clock::secs(2)));
    pool.release(&client, ip.get(), clock::secs(3));
    pool.set_reservations(
        vec![test_support::reservation(mac, pool.config().pool_end)],
        clock::secs(3),
    )
    .unwrap();
}

#[test]
fn reload_preserves_fixed_addresses_and_retired_claims() {
    let mut cfg = test_pool().config().clone();
    let fixed = test_support::reservation([2, 0, 0, 0, 0, 1], uip(192, 0, 2, 50));
    let owner = test_support::reservation([2, 0, 0, 0, 0, 2], cfg.pool_start);
    cfg.reservations = vec![fixed, owner];
    let mut pool = Pool::new(cfg).unwrap();
    assert_eq!(
        pool.load_leases("02:00:00:00:00:03 192.0.2.10 60\n", clock::secs(0)),
        1
    );
    assert!(matches!(pool.slots[0].lease, Lease::Retired(_)));
    for invalid in [
        vec![owner],
        vec![
            owner,
            test_support::reservation([2, 0, 0, 0, 0, 4], fixed.ip),
        ],
    ] {
        assert_eq!(
            pool.set_reservations(invalid, clock::secs(1)),
            Err(ReservationError::RequiresRestart)
        );
    }
    assert!(matches!(
        pool.set_reservations(vec![fixed], clock::secs(1)),
        Err(ReservationError::Conflict {
            state: AddressState::Quarantined,
            ..
        })
    ));
    pool.set_reservations(vec![fixed], clock::secs(60)).unwrap();
    assert_eq!(pool.config().reservations, [fixed]);
}

// SPDX-License-Identifier: GPL-3.0-only

//! Stateful end-to-end fuzzing of the DHCP server: arbitrary pool
//! configurations (1..=16 slots, reservations inside and outside the range,
//! relay on/off, every optional server option) driven by long sequences of
//! wire packets - structured client requests and raw bytes - through
//! `decode -> Pool::handle_from -> encode_reply`, with time advancing and live reservation changes.
//!
//! Complements Kani's `pool_invariant_is_inductive_over_all_transitions`,
//! which is exhaustive but over two fixed 2-slot layouts.
//!
//! After every step:
//! * `Pool::invariant_holds` (the same oracle the Kani proofs use);
//! * every reply decodes, echoes xid / MAC / giaddr / Option 82 (verbatim) and
//!   ClientId (when it fits), carries our ServerId, goes to the relay iff the
//!   request was relayed, and Offer/Ack addresses belong to this pool;
//!
//! and at the end, persisting and reloading the lease table into a fresh pool
//! restores every bound lease exactly (`dump -> load -> dump` is identity).
//! An arbitrary lease file is loaded at start-up too.

#![no_main]

mod common;

use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::time::Duration;

use arbitrary::Arbitrary;
use dhcp4::lease::{MIN_LEASE_SECS, UnicastIpv4};
use dhcp4::server::{
    Action, Assign, DEFAULT_RELAY_HOPS, MonoTime, Origin, Pool, PoolConfig, Relay, ReplyTarget,
    Reservation,
};
use dhcp4::wire::{
    self, DnrOption, DomainName, HEADER_LEN, HLEN_ETHERNET, HTYPE_ETHERNET, MAGIC_COOKIE,
    MessageType, Mtu, OP_BOOTREPLY, OP_BOOTREQUEST, OPT_CLIENT_ID, OPT_END, OPT_MESSAGE_TYPE,
    OPT_RELAY_AGENT_INFO, OPT_REQUESTED_IP, OPT_SERVER_ID,
};
use libfuzzer_sys::fuzz_target;

const MAX_EVENTS: usize = 256;
const SERVER: [u8; 4] = [10, 0, 30, 1];

#[derive(Debug, Arbitrary)]
struct CfgIn {
    span: u8,
    reservations: Vec<(u8, u8)>,
    reservations_only: bool,
    exclude: Option<u8>,
    /// A relay whose source and gateway are this address on the /24.
    relay: Option<u8>,
    lease_secs: u16,
    router: bool,
    dns: u8,
    domain: bool,
    mtu: bool,
    dnr: bool,
}

#[derive(Debug, Arbitrary)]
enum IpSel {
    /// An address on the server's /24 (`10.0.30.2..=10.0.30.61`).
    Local(u8),
    Raw([u8; 4]),
    Zero,
}

#[derive(Debug, Arbitrary)]
enum SrvSel {
    Ours,
    Other([u8; 4]),
}

#[derive(Debug, Arbitrary)]
struct Req {
    xid: u32,
    flags: u16,
    mac: u8,
    client_id: Option<u8>,
    msg: u8,
    ciaddr: IpSel,
    requested: Option<IpSel>,
    server_id: Option<SrvSel>,
    giaddr: Option<[u8; 4]>,
    opt82: Option<Vec<(u8, Vec<u8>)>>,
}

#[derive(Debug, Arbitrary)]
enum Event {
    /// Advance the monotonic clock by this many milliseconds.
    Advance(u32),
    Request(Req),
    Raw(Vec<u8>),
    Reload(Vec<(u8, u8)>),
}

#[derive(Debug, Arbitrary)]
struct Input {
    cfg: CfgIn,
    lease_file: Option<String>,
    events: Vec<Event>,
}

fn local(off: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 30, 2 + off % 60)
}

/// A handful of MACs so clients collide, renew, and contend for slots.
fn mac(sel: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, sel / 8 % 2, sel % 8]
}

fn ip(sel: &IpSel) -> Ipv4Addr {
    match sel {
        IpSel::Local(o) => local(*o),
        IpSel::Raw(b) => Ipv4Addr::from(*b),
        IpSel::Zero => Ipv4Addr::UNSPECIFIED,
    }
}

fn uip(ip: Ipv4Addr) -> UnicastIpv4 {
    UnicastIpv4::new(ip).unwrap()
}

fn build_cfg(c: &CfgIn) -> Option<PoolConfig> {
    let span = 1 + c.span % 16;
    let mut reservations: Vec<Reservation> = Vec::new();
    let candidates = c.reservations.iter().take(4);
    for &(m, o) in candidates {
        let (m, r) = (mac(m), local(o));
        if r != Ipv4Addr::from(SERVER)
            && reservations
                .iter()
                .all(|entry| entry.mac.get() != m && entry.ip.get() != r)
        {
            reservations.push(Reservation::try_new(m, uip(r)).ok()?);
        }
    }
    let srv = uip(Ipv4Addr::from(SERVER));
    let adn = DomainName::parse("dns.home.arpa")?;
    Some(PoolConfig {
        server_id: srv.into(),
        subnet: "10.0.30.0/24".parse().ok()?,
        pool_start: uip(local(8)),
        pool_end: uip(local(8 + span - 1)),
        lease_secs: NonZeroU32::new(u32::from(c.lease_secs).max(MIN_LEASE_SECS))?,
        router: c.router.then_some(srv),
        dns_servers: (0..c.dns % 6).map(|i| uip(local(i))).collect(),
        ntp_servers: vec![srv],
        domain_name: c.domain.then(|| adn.clone()),
        mtu: if c.mtu { Mtu::new(1500) } else { None },
        dnr: if c.dnr {
            DnrOption::encode(1, &adn, &[Ipv4Addr::from(SERVER)], &[])
        } else {
            None
        },
        relays: c
            .relay
            .map(|off| Relay {
                source: uip(local(off)),
                gateway: uip(local(off)),
            })
            .into_iter()
            .collect(),
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: c.exclude.map(|n| local(8 + n % span)).into_iter().collect(),
        reservations_only: c.reservations_only,
        reservations,
    })
}

/// Serialize a client request onto the wire, so `decode` is on the path.
fn encode_req(r: &Req) -> Vec<u8> {
    let mut b = vec![0u8; HEADER_LEN];
    b[0] = OP_BOOTREQUEST;
    b[1] = HTYPE_ETHERNET;
    b[2] = HLEN_ETHERNET;
    b[4..8].copy_from_slice(&r.xid.to_be_bytes());
    b[10..12].copy_from_slice(&r.flags.to_be_bytes());
    b[12..16].copy_from_slice(&ip(&r.ciaddr).octets());
    if let Some(g) = r.giaddr {
        b[24..28].copy_from_slice(&g);
    }
    b[28..34].copy_from_slice(&mac(r.mac));
    b[236..240].copy_from_slice(&MAGIC_COOKIE);
    b.extend_from_slice(&[OPT_MESSAGE_TYPE, 1, 1 + r.msg % 8]);
    if let Some(id) = r.client_id {
        b.extend_from_slice(&[OPT_CLIENT_ID, 2, 1, id % 4]);
    }
    if let Some(req) = &r.requested {
        b.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
        b.extend_from_slice(&ip(req).octets());
    }
    if let Some(s) = &r.server_id {
        b.extend_from_slice(&[OPT_SERVER_ID, 4]);
        b.extend_from_slice(&match s {
            SrvSel::Ours => SERVER,
            SrvSel::Other(o) => *o,
        });
    }
    if let Some(subs) = &r.opt82 {
        let p = common::opt82_bytes(subs);
        if !p.is_empty() {
            b.extend_from_slice(&[OPT_RELAY_AGENT_INFO, u8::try_from(p.len()).unwrap()]);
            b.extend_from_slice(&p);
        }
    }
    b.push(OPT_END);
    b
}

fuzz_target!(|input: Input| {
    let Some(cfg) = build_cfg(&input.cfg) else {
        return;
    };
    let Some(mut pool) = Pool::new(cfg.clone()) else {
        return;
    };
    let mut elapsed = Duration::from_secs(1_000);
    let mut now = MonoTime::new(elapsed);
    if let Some(text) = &input.lease_file {
        pool.load_leases(text, now);
        assert!(pool.invariant_holds(now), "invariant broken by load_leases");
    }

    let events = input.events.iter().take(MAX_EVENTS);
    for ev in events {
        let wire = match ev {
            Event::Advance(ms) => {
                elapsed = elapsed.saturating_add(Duration::from_millis(u64::from(*ms)));
                now = MonoTime::new(elapsed);
                assert!(pool.invariant_holds(now));
                continue;
            }
            Event::Request(r) => {
                let w = encode_req(r);
                assert!(
                    wire::decode(&w).is_ok(),
                    "fuzz request encoder produced bad wire"
                );
                w
            }
            Event::Raw(bytes) => bytes.clone(),
            Event::Reload(entries) => {
                let prior = pool.config().clone();
                let saved = pool.dump_leases(now);
                let range = prior.pool_start.get()..=prior.pool_end.get();
                let fixed = prior
                    .reservations
                    .iter()
                    .copied()
                    .filter(|entry| !range.contains(&entry.ip.get()));
                let edits = entries.iter().take(4).map(|&(m, o)| {
                    Reservation::try_new(mac(m), uip(local(o)))
                        .expect("mac() generates unicast addresses")
                });
                if pool
                    .set_reservations(fixed.chain(edits).collect(), now)
                    .is_err()
                {
                    assert_eq!(pool.config(), &prior);
                }
                assert_eq!(pool.dump_leases(now), saved);
                if !prior.reservations_only {
                    assert!(pool.config().allocatable().eq(prior.allocatable()));
                }
                assert!(pool.invariant_holds(now));
                continue;
            }
        };
        let Ok(pkt) = wire::decode(&wire) else {
            continue;
        };
        let origin = Origin {
            source: if pkt.giaddr.is_unspecified() {
                std::net::SocketAddrV4::new(pkt.ciaddr, 68)
            } else {
                std::net::SocketAddrV4::new(pkt.giaddr, 67)
            },
            hops: wire[3],
        };
        let res = pool.handle_from(&pkt, origin, now, Assign::Directly);
        assert!(pool.invariant_holds(now), "invariant broken by {pkt:?}");

        let Some(Action::Reply(target, raw, len)) = res else {
            continue;
        };
        assert_eq!(pkt.op, OP_BOOTREQUEST);
        let reply = wire::decode(&raw[..len]).expect("server emitted undecodable reply");
        assert_eq!(reply.op, OP_BOOTREPLY);
        assert_eq!(reply.xid, pkt.xid);
        assert_eq!(reply.mac, pkt.mac);
        assert_eq!(reply.giaddr, pkt.giaddr);
        assert_eq!(reply.server_id, Some(Ipv4Addr::from(SERVER)));
        assert_eq!(reply.relay_agent_info, pkt.relay_agent_info);
        assert!(reply.client_id.is_none() || reply.client_id == pkt.client_id);
        if pkt.giaddr.is_unspecified() {
            assert!(!matches!(target, ReplyTarget::Relay(_)));
        } else {
            assert!(cfg.relays.iter().any(|r| r.gateway.get() == pkt.giaddr));
            assert_eq!(target, ReplyTarget::Relay(uip(pkt.giaddr)));
        }
        match reply.msg_type {
            MessageType::Offer | MessageType::Ack if pkt.msg_type != MessageType::Inform => {
                assert!(
                    pool.owns_ip(reply.yiaddr),
                    "handed out foreign {}",
                    reply.yiaddr
                );
                assert_ne!(reply.yiaddr, Ipv4Addr::from(SERVER));
                assert_eq!(reply.lease_time, Some(cfg.lease_secs.get()));
            }
            MessageType::Ack => assert_eq!(reply.yiaddr, Ipv4Addr::UNSPECIFIED),
            MessageType::Nak => {
                assert_eq!(pkt.msg_type, MessageType::Request);
                assert!(reply.wants_broadcast());
            }
            t => panic!("server replied with {t:?}"),
        }
    }

    // Persistence round trip.
    let dumped = pool.dump_leases(now);
    let mut fresh = Pool::new(pool.config().clone()).unwrap();
    let loaded = fresh.load_leases(&dumped, now);
    assert_eq!(
        loaded,
        dumped.lines().count(),
        "persisted lease rejected on reload"
    );
    assert!(fresh.invariant_holds(now));
    assert_eq!(fresh.dump_leases(now), dumped);
});

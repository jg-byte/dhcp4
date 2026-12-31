// SPDX-License-Identifier: GPL-3.0-only

#[cfg(not(any(kani, miri)))]
use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::num::NonZeroU32;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use super::lane::{self, COMMIT_RETRY};
use super::{CommitMode, Lane, ServerAction};
use crate::config::ServerOptions;
use crate::netlink::IfaceName;
#[cfg(target_os = "linux")]
use crate::server::FileLeaseStore;
use crate::server::{
    self, Action, Assign, LeaseBatch, LeaseRecord, LeaseStore, LocalRateLimiter, MonoTime, Origin,
    Pool, PoolConfig, clock, protocol,
};
#[cfg(target_os = "linux")]
use crate::test_support::TempDirGuard;
use crate::wire::{MessageType, Packet};

#[cfg(not(any(kani, miri)))]
mod properties;

#[cfg(not(any(kani, miri)))]
mod sqlite;

#[cfg(target_os = "linux")]
/// A file store in `dir` for the boot `boot_id`, `boot` after it started.
fn store(dir: &Path, boot_id: &str, boot: Duration) -> FileLeaseStore<impl Fn() -> Duration> {
    FileLeaseStore::open(dir, boot_id, move || boot).unwrap()
}

/// One snapshot per interface, aged on the test clock across restarts.
#[derive(Default)]
struct MemoryStore {
    tables: HashMap<IfaceName, (String, Duration)>,
    now: Duration,
    fail: bool,
}

impl LeaseStore for MemoryStore {
    fn interfaces(&self) -> io::Result<Vec<IfaceName>> {
        Ok(self.tables.keys().copied().collect())
    }

    fn load(&mut self, iface: &IfaceName) -> io::Result<Vec<LeaseRecord>> {
        let Some((text, at)) = self.tables.get(iface) else {
            return Ok(Vec::new());
        };
        Ok(LeaseRecord::parse_snapshot(text, self.now.saturating_sub(*at)).collect())
    }

    fn commit(&mut self, iface: &IfaceName, batch: LeaseBatch<'_>) -> io::Result<()> {
        if self.fail {
            return Err(io::Error::other("unavailable"));
        }
        let mut leases = String::new();
        for row in batch.snapshot() {
            row.append(&mut leases);
        }
        self.tables.insert(*iface, (leases, self.now));
        Ok(())
    }
}

fn parse<const N: usize>(args: [&str; N]) -> Result<ServerOptions, Box<dyn std::error::Error>> {
    crate::cli::server(std::iter::once("dhcp4d").chain(args))?
        .ok_or_else(|| "expected service options".into())
}

#[test]
fn parses_server_args_and_rejects_invalid_inputs() {
    let parsed = parse([
        "--pool",
        "iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/24,lease=12h,\
         relay=198.51.100.7=192.168.10.2,hops=2",
        "--lease-dir",
        "/run/dhcp4d",
    ])
    .unwrap();
    assert_eq!(parsed.pools.len(), 1);
    assert_eq!(parsed.pools[0].0.as_str(), "vlan10");
    assert_eq!(
        parsed.lease_dir(),
        Some(PathBuf::from("/run/dhcp4d").as_path())
    );
    assert_eq!(
        parsed.lease_backend(),
        Some(crate::config::LeaseBackend::Sqlite)
    );
    let cfg = parsed.pools[0].1.config();
    assert_eq!(
        cfg.relays,
        [crate::server::Relay {
            source: "198.51.100.7".parse().unwrap(),
            gateway: "192.168.10.2".parse().unwrap(),
        }]
    );
    assert_eq!(cfg.relay_hops, 2);

    assert!(parse([]).is_err());
    assert!(parse(["--unknown"]).is_err());
    assert!(
        parse([
            "--pool",
            "iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/24,lease=12h",
            "--pool",
            "iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/24,lease=12h",
        ])
        .is_err()
    );
}

/// A lane whose pool serves `10.0.{subnet}.0/24` directly, and through the
/// relay with gateway `10.0.{subnet}.2` that sends from `192.0.2.{subnet}`.
fn lane(iface: &str, subnet: u8) -> Lane {
    let (iface, cfg) = server::parse_pool_spec(&format!(
        "iface={iface},server=10.0.{subnet}.1,cidr=10.0.{subnet}.0/24,lease=600s,\
         relay=192.0.2.{subnet}=10.0.{subnet}.2"
    ))
    .unwrap();
    Lane::new(iface, vec![Pool::new(cfg).unwrap()])
}

impl Lane {
    fn select_pool(&mut self, pkt: &Packet, origin: Origin, now: MonoTime) -> Option<usize> {
        protocol::route(&mut self.pools, pkt, origin, now).map(|(index, _)| index)
    }
}

/// A direct-mode exchange, including wire encoding and the persistence gate.
fn exchange<S: LeaseStore + ?Sized>(
    lane: &mut Lane,
    pkt: &Packet,
    origin: Origin,
    now: MonoTime,
    store: Option<&mut S>,
) -> Option<Packet> {
    match lane
        .handle((pkt, None), origin, now, Assign::Directly, store)?
        .1
    {
        Action::Reply(_, raw, n) => Some(crate::wire::decode(&raw[..n]).unwrap()),
        Action::Probe(_) => unreachable!("probing is disabled"),
    }
}

/// A request a client sent directly.
fn direct() -> Origin {
    Origin {
        source: SocketAddrV4::new(Ipv4Addr::new(10, 0, 1, 50), 68),
        hops: 0,
    }
}

/// A request relayed once by the relay of `10.0.{subnet}.0/24`.
fn relayed(subnet: u8) -> Origin {
    Origin {
        source: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, subnet), 67),
        hops: 1,
    }
}

/// A direct request goes to its lane's first pool; a relayed one only to a
/// pool on the same lane that lists its relay, never to another lane's.
#[test]
fn relayed_requests_reach_only_a_pool_listing_their_relay() {
    use crate::wire::{self, ClientIdentity, Packet};
    let mut lanes = [lane("lan", 1), lane("remote", 2)];
    lanes[0].pools.extend(lane("lan", 3).pools);
    let (raw, n) =
        wire::encode_discover(42, [2, 0, 0, 0, 0, 1], 0, &ClientIdentity::default(), &[]);
    let pkt = wire::decode(&raw[..n]).unwrap();
    let through = |giaddr: &str| Packet {
        giaddr: giaddr.parse().unwrap(),
        ..pkt
    };
    assert_eq!(
        lanes[0].select_pool(&pkt, direct(), clock::secs(0)),
        Some(0)
    );
    assert_eq!(
        lanes[0].select_pool(&through("10.0.1.2"), relayed(1), clock::secs(0)),
        Some(0)
    );
    assert_eq!(
        lanes[0].select_pool(&through("10.0.3.2"), relayed(3), clock::secs(0)),
        Some(1)
    );
    assert_eq!(
        lanes[1].select_pool(&through("10.0.2.2"), relayed(2), clock::secs(0)),
        Some(0)
    );
    let port_68 = Origin {
        source: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 3), 68),
        ..relayed(3)
    };
    let far = Origin {
        hops: crate::server::DEFAULT_RELAY_HOPS + 1,
        ..relayed(3)
    };
    for (giaddr, origin, why) in [
        ("10.0.2.2", relayed(2), "another lane's relay"),
        ("10.0.3.2", relayed(1), "a relay through another gateway"),
        ("10.0.4.2", relayed(3), "an unlisted gateway"),
        ("10.0.3.2", port_68, "another source port"),
        ("10.0.3.2", far, "too many hops"),
    ] {
        assert_eq!(
            lanes[0].select_pool(&through(giaddr), origin, clock::secs(0)),
            None,
            "answered {why}"
        );
    }
}

#[test]
fn relayed_leases_renew_and_release_directly_on_the_same_interface() {
    use crate::wire::{self, ClientIdentity};

    for subnet in [1, 2] {
        let mut link = lane("lan", 1);
        link.pools.extend(lane("lan", 2).pools);
        let (raw, n) =
            wire::encode_discover(42, [2, 0, 0, 0, 0, 1], 0, &ClientIdentity::default(), &[]);
        let mut pkt = wire::decode(&raw[..n]).unwrap();
        let mut store = MemoryStore::default();

        let mut ask = |pkt: &Packet, origin, now| {
            exchange(&mut link, pkt, origin, clock::secs(now), Some(&mut store))
        };
        let gateway = Ipv4Addr::new(10, 0, subnet, 2);
        pkt.giaddr = gateway;
        let offer = ask(&pkt, relayed(subnet), 0).unwrap();
        assert_eq!(offer.yiaddr.octets()[2], subnet);
        pkt.msg_type = MessageType::Request;
        pkt.server_id = offer.server_id;
        pkt.requested_ip = Some(offer.yiaddr);
        let ack = ask(&pkt, relayed(subnet), 1).unwrap();
        assert_eq!(ack.msg_type, MessageType::Ack);

        pkt.xid += 1;
        pkt.server_id = None;
        pkt.requested_ip = None;
        pkt.ciaddr = ack.yiaddr;
        pkt.giaddr = Ipv4Addr::UNSPECIFIED;
        let sender = Origin {
            source: SocketAddrV4::new(ack.yiaddr, 68),
            hops: 0,
        };
        let renew = ask(&pkt, sender, 301).map(|p| (p.msg_type, p.yiaddr, p.giaddr));
        pkt.giaddr = gateway;
        let rebind = ask(&pkt, relayed(subnet), 526).unwrap();
        assert_eq!(
            (rebind.msg_type, rebind.giaddr),
            (MessageType::Ack, gateway)
        );
        pkt.giaddr = Ipv4Addr::UNSPECIFIED;
        pkt.xid += 1;
        pkt.msg_type = MessageType::Release;
        pkt.server_id = ack.server_id;
        assert!(ask(&pkt, sender, 527).is_none());
        let state = link.pools[usize::from(subnet - 1)]
            .addresses(clock::secs(528))
            .find(|view| view.addr == ack.yiaddr)
            .unwrap()
            .state;
        assert_eq!(
            (renew, state),
            (
                Some((MessageType::Ack, ack.yiaddr, Ipv4Addr::UNSPECIFIED)),
                crate::server::AddressState::Free
            )
        );
        assert!(
            !store.tables[&link.iface]
                .0
                .contains(&ack.yiaddr.to_string())
        );
    }
}

#[test]
fn direct_unicast_cannot_create_or_steal_a_secondary_binding() {
    use crate::wire::{self, ClientIdentity};

    let mut link = lane("lan", 1);
    let (_, cfg) = server::parse_pool_spec(
        "iface=lan,server=10.0.2.1,cidr=10.0.2.0/24,lease=600s,\
         relay=192.0.2.2=10.0.2.2,reserve=02:00:00:00:00:01=10.0.2.50",
    )
    .unwrap();
    link.pools.push(Pool::new(cfg).unwrap());
    let (raw, n) =
        wire::encode_discover(42, [2, 0, 0, 0, 0, 1], 0, &ClientIdentity::default(), &[]);
    let mut pkt = wire::decode(&raw[..n]).unwrap();
    pkt.ciaddr = Ipv4Addr::new(10, 0, 2, 50);
    let sender = Origin {
        source: SocketAddrV4::new(pkt.ciaddr, 68),
        hops: 0,
    };

    assert_eq!(link.select_pool(&pkt, sender, clock::secs(0)), None);
    pkt.msg_type = MessageType::Inform;
    let reply = exchange::<MemoryStore>(&mut link, &pkt, sender, clock::secs(0), None).unwrap();
    assert_eq!(reply.server_id, Some(Ipv4Addr::new(10, 0, 2, 1)));
    assert_eq!(reply.lease_time, None);
    pkt.msg_type = MessageType::Request;
    assert_eq!(link.select_pool(&pkt, sender, clock::secs(0)), None);
    link.pools[1].load_leases("02:00:00:00:00:01 10.0.2.50 60\n", clock::secs(0));
    assert_eq!(link.select_pool(&pkt, sender, clock::secs(1)), Some(1));
    assert_eq!(link.select_pool(&pkt, sender, clock::secs(60)), None);
    for origin in [
        direct(),
        Origin { hops: 1, ..sender },
        Origin {
            source: SocketAddrV4::new(pkt.ciaddr, 67),
            ..sender
        },
    ] {
        assert_eq!(link.select_pool(&pkt, origin, clock::secs(1)), None);
    }
    let other = Packet {
        mac: [2, 0, 0, 0, 0, 2],
        ..pkt
    };
    assert_eq!(link.select_pool(&other, sender, clock::secs(1)), None);
    for (client, server) in [(other, 2), (pkt, 1)] {
        let release = Packet {
            msg_type: MessageType::Release,
            server_id: Some(Ipv4Addr::new(10, 0, server, 1)),
            ..client
        };
        assert!(
            exchange::<MemoryStore>(&mut link, &release, sender, clock::secs(1), None).is_none()
        );
        assert_eq!(link.select_pool(&pkt, sender, clock::secs(2)), Some(1));
    }
}

#[test]
fn relay_uses_the_matching_pool_and_its_snapshot() {
    use crate::wire::{self, ClientIdentity, MessageType};
    let mut lanes = [lane("lan", 1), lane("remote", 2)];
    let (raw, n) =
        wire::encode_discover(42, [2, 0, 0, 0, 0, 1], 0, &ClientIdentity::default(), &[]);
    let mut pkt = wire::decode(&raw[..n]).unwrap();
    let mut saved = MemoryStore::default();
    pkt.giaddr = "10.0.2.2".parse().unwrap();

    let offer = exchange(
        &mut lanes[1],
        &pkt,
        relayed(2),
        clock::millis(0),
        None::<&mut MemoryStore>,
    )
    .unwrap();
    assert_eq!(offer.yiaddr.octets()[2], 2);
    pkt.msg_type = MessageType::Request;
    pkt.server_id = offer.server_id;
    pkt.requested_ip = Some(offer.yiaddr);
    saved.fail = true;
    assert!(
        exchange(
            &mut lanes[1],
            &pkt,
            relayed(2),
            clock::millis(1000),
            Some(&mut saved),
        )
        .is_none()
    );
    saved.fail = false;
    assert!(
        exchange(
            &mut lanes[1],
            &pkt,
            relayed(2),
            clock::millis(2000),
            Some(&mut saved),
        )
        .is_none()
    );
    let ack = exchange(
        &mut lanes[1],
        &pkt,
        relayed(2),
        clock::millis(7000),
        Some(&mut saved),
    )
    .unwrap();
    assert_eq!(ack.msg_type, MessageType::Ack);
    let snapshot = saved.load(&lanes[1].iface).unwrap();
    assert!(snapshot.iter().any(|r| r.address == offer.yiaddr));
    assert_eq!(saved.load(&lanes[0].iface).unwrap(), []);
    pkt.msg_type = MessageType::Decline;
    assert!(
        exchange(
            &mut lanes[1],
            &pkt,
            relayed(2),
            clock::millis(8000),
            Some(&mut saved),
        )
        .is_none()
    );
    let mut restarted = lane("remote", 2);
    saved.now = Duration::from_secs(10);
    lane::load_leases(&mut saved, &restarted.iface, &mut restarted.pools).unwrap();
    assert_eq!(
        restarted.pools[0].dump_leases(clock::secs(0)),
        format!("declined {} 590\n", offer.yiaddr)
    );
    assert_eq!(restarted.pools[0].dump_leases(clock::secs(590)), "");
}

#[test]
fn memory_only_server_holds_a_lease_without_serializing_it() {
    use crate::wire::{self, ClientIdentity, MessageType};

    let (iface, cfg) = server::parse_pool_spec(
        "iface=lan,server=10.0.1.1,cidr=10.0.1.0/24,lease=60s,start=10.0.1.10,end=10.0.1.10",
    )
    .unwrap();
    let mut lan = Lane::new(iface, vec![Pool::new(cfg).unwrap()]);

    let mut ask = |pkt: &Packet, now| {
        exchange::<MemoryStore>(&mut lan, pkt, direct(), clock::secs(now), None)
    };
    let discover = |client| {
        let (raw, n) =
            wire::encode_discover(7, client_mac(client), 0, &ClientIdentity::default(), &[]);
        wire::decode(&raw[..n]).unwrap()
    };
    let mut pkt = discover(0);
    let offer = ask(&pkt, 0).unwrap();
    pkt.msg_type = MessageType::Request;
    pkt.server_id = offer.server_id;
    pkt.requested_ip = Some(offer.yiaddr);
    let ack = ask(&pkt, 1).unwrap();
    assert_eq!(ack.msg_type, MessageType::Ack);
    assert_eq!(ack.yiaddr, offer.yiaddr);

    let other = discover(1);
    assert!(ask(&other, 60).is_none());
    assert_eq!(ask(&other, 61).unwrap().yiaddr, ack.yiaddr);

    assert_eq!((lan.saves, lan.saves_failed), (0, 0));
}

#[test]
fn names_follow_only_acknowledged_bindings_and_never_enter_snapshots() {
    use crate::wire::{self, ClientId, ClientIdentity, Hostname};

    let mut lane = lane("lan", 1);
    let mut memory = MemoryStore::default();
    let reserved = lane.pools[0].config().pool_start;
    let ip = reserved.get();
    let mac = client_mac(1);
    lane.pools[0]
        .set_reservations(
            vec![crate::test_support::reservation(mac, reserved)],
            clock::secs(0),
        )
        .unwrap();
    let id = ClientId::from_bytes(&[1, 2, 3]).unwrap();
    let label = Hostname::parse("office-printer").unwrap();
    let identity = ClientIdentity {
        hostname: Some(&label),
        client_id: Some(&id),
        ..ClientIdentity::default()
    };
    let (raw, n) = wire::encode_request(7, mac, 0, ip, None, None, &identity, &[]);
    let (mut request, name) = wire::decode_server(&raw[..n]).unwrap();
    assert_eq!(name, Some(label.as_str()));
    let ask = |lane: &mut Lane, pkt: &Packet, name, t, store: &mut MemoryStore| {
        lane.handle(
            (pkt, name),
            direct(),
            clock::secs(t),
            Assign::Directly,
            Some(store),
        )
    };
    let (_, Action::Reply(_, ack, n)) = ask(&mut lane, &request, name, 1, &mut memory).unwrap()
    else {
        panic!("expected ACK");
    };
    assert_eq!(wire::decode_server(&ack[..n]).unwrap().1, None);
    assert!(lane.names.get(ip).is_none());

    lane.pools[0].cfg.preserve_client_name = true;
    memory.fail = true;
    assert!(ask(&mut lane, &request, name, 2, &mut memory).is_none());
    assert!(lane.names.get(ip).is_none());
    memory.fail = false;
    assert!(ask(&mut lane, &request, name, 8, &mut memory).is_some());
    assert_eq!(lane.names.get(ip), Some(&label));
    assert!(!memory.tables[&lane.iface].0.contains(label.as_str()));
    assert!(!format!("{label:?} {request:?}").contains(label.as_str()));
    for (t, name) in [(9, None), (10, Some("not a hostname"))] {
        assert!(ask(&mut lane, &request, name, t, &mut memory).is_some());
        assert_eq!(lane.names.get(ip), Some(&label));
    }

    // Until a replacement is durable, inventory shows the original holder
    // and its name. A successful retry must drop that stale name.
    request.client_id = None;
    memory.fail = true;
    assert!(ask(&mut lane, &request, Some("new-client"), 11, &mut memory).is_none());
    assert_eq!(lane.names.get(ip), Some(&label));
    memory.fail = false;
    assert!(ask(&mut lane, &request, None, 17, &mut memory).is_some());
    assert!(lane.names.get(ip).is_none());
    assert!(ask(&mut lane, &request, name, 18, &mut memory).is_some());
    assert_eq!(lane.names.get(ip), Some(&label));
    request.msg_type = MessageType::Release;
    request.server_id = Some(lane.pools[0].config().server_id.get());
    ask(&mut lane, &request, None, 19, &mut memory);
    assert!(lane.names.get(ip).is_none());
}

#[test]
fn acks_wait_for_the_injected_lease_store() {
    check_ack_persistence(Assign::Directly);
}

#[test]
fn a_blocked_offer_does_not_count_as_a_failed_probe() {
    use crate::server::{AddressState, ProbeOutcome, Server};
    use crate::wire::{self, ClientIdentity};

    let link = lane("lan", 1);
    let iface = link.iface;
    let mut store = MemoryStore {
        fail: true,
        ..MemoryStore::default()
    };
    let mut server = Server::start(vec![link], true, Some(&mut store)).unwrap();
    let source = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
    let [conflict, clear] = [0, 1].map(|client| {
        let (raw, n) =
            wire::encode_discover(7, client_mac(client), 0, &ClientIdentity::default(), &[]);
        let Some(ServerAction::Probe(probe)) = server
            .on_packet(iface, source, &raw[..n], clock::secs(0))
            .unwrap()
        else {
            panic!("expected an ARP probe")
        };
        probe
    });

    let now = clock::secs(1);
    assert_eq!(
        server.finish_probe(conflict, ProbeOutcome::Conflict, now),
        None
    );
    assert!(server.save_error(iface).is_some());
    let address = clear.addr();
    assert_eq!(
        server.finish_probe(clear, ProbeOutcome::NoConflict, now),
        None
    );
    assert_eq!(server.probes_failed, 0);
    let pool = server.pools().next().unwrap().1;
    let row = pool.addresses(now).find(|row| row.addr == address).unwrap();
    assert_eq!(row.state, AddressState::Free);
    assert_eq!(pool.allocation_stats().failures, 1);
}

#[test]
fn probed_acks_wait_for_the_injected_lease_store() {
    check_ack_persistence(Assign::AfterProbe);
}

fn check_ack_persistence(assign: Assign) {
    use crate::server::ProbeOutcome;
    use crate::wire::{self, ClientIdentity, MessageType};

    let mut lan = lane("lan", 1);
    let mut memory = MemoryStore::default();

    let (raw, n) = wire::encode_discover(7, [2, 0, 0, 0, 0, 7], 0, &ClientIdentity::default(), &[]);
    let mut pkt = wire::decode(&raw[..n]).unwrap();
    let (pool, action) = lan
        .handle(
            (&pkt, None),
            direct(),
            clock::millis(0),
            assign,
            Some(&mut memory),
        )
        .unwrap();
    let offer = match (assign, action) {
        (Assign::Directly, reply @ Action::Reply(..)) => reply,
        (Assign::AfterProbe, Action::Probe(offer)) => lan.pools[pool]
            .finish_probe(offer, ProbeOutcome::NoConflict, clock::millis(0))
            .unwrap(),
        _ => panic!("unexpected response to DISCOVER"),
    };
    let Action::Reply(_, raw, n) = offer else {
        panic!("expected an offer");
    };
    let offer = wire::decode(&raw[..n]).unwrap();
    assert_eq!(offer.msg_type, MessageType::Offer);
    pkt.msg_type = MessageType::Request;
    pkt.server_id = offer.server_id;
    pkt.requested_ip = Some(offer.yiaddr);
    let mut request =
        |now, store: &mut MemoryStore| lan.handle((&pkt, None), direct(), now, assign, Some(store));

    memory.fail = true;
    assert!(request(clock::millis(1), &mut memory).is_none());
    assert!(memory.tables.is_empty());

    memory.fail = false;
    assert!(request(clock::millis(2), &mut memory).is_none());
    let after_retry = MonoTime::new(Duration::from_millis(1) + COMMIT_RETRY);
    let Some((_, Action::Reply(_, raw, n))) = request(after_retry, &mut memory) else {
        panic!("expected an ACK after the store recovered");
    };
    let ack = wire::decode(&raw[..n]).unwrap();
    assert_eq!(ack.msg_type, MessageType::Ack);
    assert_eq!(ack.yiaddr, offer.yiaddr);

    let mut restarted = lane("lan", 1);
    lane::load_leases(&mut memory, &restarted.iface, &mut restarted.pools).unwrap();
    assert!(
        restarted.pools[0]
            .dump_leases(MonoTime::default())
            .contains(&offer.yiaddr.to_string())
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
#[cfg(target_os = "linux")]
fn atomic_lease_persistence_roundtrip_and_same_boot_aging() {
    use std::net::Ipv4Addr;

    use crate::wire::{self, ClientIdentity, DEFAULT_CLIENT_PRL};

    let dir = TempDirGuard::new("persist");
    let (iface, cfg) =
        server::parse_pool_spec("iface=vlan10,server=192.168.10.1,cidr=192.168.10.0/24,lease=600s")
            .unwrap();
    let mut pool = Pool::new(cfg.clone()).unwrap();
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let id = ClientIdentity::default();

    let (disc, dlen) = wire::encode_discover(0x1234, mac, 0, &id, DEFAULT_CLIENT_PRL);
    let (_, off, olen) = pool
        .handle(&wire::decode(&disc[..dlen]).unwrap(), clock::millis(1_000))
        .unwrap();
    let offer_ip = wire::decode(&off[..olen]).unwrap().yiaddr;
    let (req, rlen) = wire::encode_request(
        0x1234,
        mac,
        0,
        Ipv4Addr::UNSPECIFIED,
        Some(offer_ip),
        Some(cfg.server_id.get()),
        &id,
        DEFAULT_CLIENT_PRL,
    );
    pool.handle(&wire::decode(&req[..rlen]).unwrap(), clock::millis(2_000))
        .unwrap();

    let mut lane = Lane::new(iface, vec![pool]);
    assert!(lane.commit_leases(
        clock::secs(2),
        &mut store(&dir.0, "boot-1", Duration::from_secs(500)),
        CommitMode::IfDue
    ));
    assert!(dir.0.join("vlan10.leases").exists());
    assert!(!dir.0.join(".vlan10.leases.tmp").exists());

    // Same boot, 100s later: lease is restored and aged (500s remaining).
    let mut aged = Pool::new(cfg.clone()).unwrap();
    lane::load_leases(
        &mut store(&dir.0, "boot-1", Duration::from_secs(600)),
        &iface,
        std::slice::from_mut(&mut aged),
    )
    .unwrap();
    assert_eq!(
        aged.dump_leases(clock::secs(0)).trim(),
        format!("02:aa:bb:cc:dd:01 {offer_ip} 500")
    );

    // Same boot past full lease expiry: aged lease is dropped.
    let mut expired = Pool::new(cfg.clone()).unwrap();
    lane::load_leases(
        &mut store(&dir.0, "boot-1", Duration::from_secs(1101)),
        &iface,
        std::slice::from_mut(&mut expired),
    )
    .unwrap();
    assert_eq!(expired.dump_leases(clock::secs(0)), "");

    // Different boot ID: full remaining TTL is conservatively preserved.
    let mut rebooted = Pool::new(cfg).unwrap();
    lane::load_leases(
        &mut store(&dir.0, "boot-2", Duration::from_secs(9999)),
        &iface,
        std::slice::from_mut(&mut rebooted),
    )
    .unwrap();
    assert_eq!(
        rebooted.dump_leases(clock::secs(0)).trim(),
        format!("02:aa:bb:cc:dd:01 {offer_ip} 600")
    );

    // A second client explicitly asks for the saved address before expiry.
    let (raw, len) = wire::encode_discover(9, [2, 0, 0, 0, 0, 2], 0, &id, DEFAULT_CLIENT_PRL);
    let mut other = wire::decode(&raw[..len]).unwrap();
    other.requested_ip = Some(offer_ip);
    let (_, raw, len) = rebooted.handle(&other, clock::secs(1)).unwrap();
    assert_ne!(wire::decode(&raw[..len]).unwrap().yiaddr, offer_ip);
    let (_, raw, len) = rebooted.handle(&other, clock::secs(600)).unwrap();
    assert_eq!(wire::decode(&raw[..len]).unwrap().yiaddr, offer_ip);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support openat with O_NONBLOCK")]
#[cfg(target_os = "linux")]
fn missing_corrupt_and_unwritable_lease_files_are_handled_safely() {
    let dir = TempDirGuard::new("corrupt");
    let (iface, cfg) = server::parse_pool_spec(
        "iface=vlan20,server=192.168.20.1,cidr=192.168.20.0/24,lease=600s,start=192.168.20.10,end=192.168.20.20",
    )
    .unwrap();

    let mut pool = Pool::new(cfg).unwrap();
    lane::load_leases(
        &mut store(&dir.0, "boot-1", Duration::from_secs(100)),
        &iface,
        std::slice::from_mut(&mut pool),
    )
    .unwrap();
    assert_eq!(pool.dump_leases(clock::secs(0)), "");

    let mixed = concat!(
        "#boot boot-1 100\n",
        "truncated-line\n",
        "not:a:mac 192.168.20.10 300\n",
        "02:00:00:00:00:01 192.168.20.11 not_a_num\n",
        "02:00:00:00:00:02 192.168.20.12 250\n",
        "02:00:00:00:00:03 192.168.20.13 250 nothex!\n",
    );
    let path = dir.0.join("vlan20.leases");
    for bytes in [
        mixed.as_bytes(),
        b"#boot boot-1 100\n\xff\xfe bad utf8\n02:00:00:00:00:02 192.168.20.12 250\n",
    ] {
        std::fs::write(&path, bytes).unwrap();
        let err = lane::load_leases(
            &mut store(&dir.0, "boot-1", Duration::from_secs(150)),
            &iface,
            std::slice::from_mut(&mut pool),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(pool.dump_leases(clock::secs(0)), "");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    let missing_dir = dir.0.join("does-not-exist");
    let err = FileLeaseStore::open(&missing_dir, "boot-1", || Duration::ZERO)
        .err()
        .expect("a missing lease directory is refused when opened");
    assert!(err.to_string().contains("does-not-exist"), "{err}");
}

/// A failed snapshot is retried `COMMIT_RETRY` later, and not before,
/// from any time including the end of the clock.
#[test]
fn failed_snapshots_wait_for_the_retry_delay() {
    let just_short = COMMIT_RETRY.checked_sub(Duration::from_nanos(1)).unwrap();
    let starts = [
        Duration::ZERO,
        Duration::MAX.checked_sub(COMMIT_RETRY).unwrap(),
        Duration::MAX,
    ];
    for start in starts {
        let mut store = MemoryStore {
            fail: true,
            ..MemoryStore::default()
        };
        let mut lane = lane("vlan10", 10);
        let at = |elapsed: Duration| MonoTime::new(start.saturating_add(elapsed));
        assert!(!lane.commit_leases(at(Duration::ZERO), &mut store, CommitMode::Flush));
        store.fail = false;
        for elapsed in [Duration::ZERO, just_short] {
            if start.checked_add(elapsed).is_none() {
                continue;
            }
            assert!(
                !lane.commit_leases(at(elapsed), &mut store, CommitMode::IfDue),
                "retried {elapsed:?} after {start:?}"
            );
            assert_eq!(
                lane.retry_in(at(elapsed)),
                COMMIT_RETRY.checked_sub(elapsed)
            );
        }
        if start.checked_add(COMMIT_RETRY).is_some() {
            assert!(store.tables.is_empty());
            assert!(lane.commit_leases(at(COMMIT_RETRY), &mut store, CommitMode::IfDue));
            assert!(store.tables.contains_key(&lane.iface));
            assert_eq!(lane.failed_at, None);
        }
    }
}

/// Thread-safe by construction, single-threaded by policy: the lease state is
/// owned, never shared, so it can move to another thread whole (`Send`) without
/// anything needing to reach it from two threads at once (`Sync`). Configuration
/// is immutable, so it may also be shared.
#[test]
fn lease_state_moves_between_threads_and_configuration_is_shareable() {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send::<crate::server::Server<'static>>();
    assert_send::<Lane>();
    assert_send::<Pool<LocalRateLimiter>>();
    assert_send::<ServerOptions>();
    #[cfg(target_os = "linux")]
    assert_send::<FileLeaseStore>();
    assert_send::<UdpSocket>();
    assert_send_sync::<PoolConfig>();
}

/// A server on one lane and its store, on the test's clock, restarted at will.
struct Server {
    cfg: PoolConfig,
    lanes: [Lane; 1],
    store: MemoryStore,

    /// When the running server started, on the test's clock.
    booted: Duration,
}

impl Server {
    fn new(cfg: PoolConfig) -> Self {
        let lane = Lane::new(
            IfaceName::parse("lan").unwrap(),
            vec![Pool::new(cfg.clone()).unwrap()],
        );
        Self {
            cfg,
            lanes: [lane],
            store: MemoryStore::default(),

            booted: Duration::ZERO,
        }
    }

    /// The running server's own clock.
    fn now(&self) -> MonoTime {
        MonoTime::new(self.store.now.saturating_sub(self.booted))
    }

    /// Answer `pkt` as the event loop would, then save as it would after it.
    fn ask(&mut self, pkt: &Packet) -> Option<Packet> {
        let now = self.now();
        let answer = exchange(
            &mut self.lanes[0],
            pkt,
            direct(),
            now,
            Some(&mut self.store),
        );
        self.lanes[0].commit_leases(now, &mut self.store, CommitMode::IfDue);
        answer
    }

    /// Stop, saving once more unless crashing, and start again from the store.
    fn restart(&mut self, crash: bool) {
        if !crash {
            let now = self.now();
            self.lanes[0].commit_leases(now, &mut self.store, CommitMode::Flush);
        }
        self.store.fail = false;
        self.booted = self.store.now;
        let iface = self.lanes[0].iface;
        self.lanes = [Lane::new(iface, vec![Pool::new(self.cfg.clone()).unwrap()])];
        self.lanes[0].restore(&mut self.store).unwrap();
    }

    /// Check that a server restarted now would hold `ip` bound to `mac` for
    /// at least `left`.
    fn assert_durable(&mut self, (ip, mac, left): (Ipv4Addr, [u8; 6], Duration), context: &str) {
        let mut pool = Pool::new(self.cfg.clone()).unwrap();
        lane::load_leases(
            &mut self.store,
            &self.lanes[0].iface,
            std::slice::from_mut(&mut pool),
        )
        .unwrap();
        let view = pool
            .addresses(MonoTime::default())
            .find(|view| view.addr == ip)
            .unwrap();
        assert_eq!(
            (view.state, view.holder.map(|(mac, _)| mac)),
            (crate::server::AddressState::Bound, Some(mac)),
            "{context}: {ip}"
        );
        assert!(
            view.remaining >= left,
            "{context}: {ip} for {:?}",
            view.remaining
        );
    }
}

/// The hardware address of test client `c`.
fn client_mac(c: usize) -> [u8; 6] {
    [2, 0, 0, 0, 0, u8::try_from(c).unwrap() + 1]
}

/// Clients acquire, renew and release leases on a pool of two addresses while
/// saves fail at random and the server restarts at random, crashing or not.
/// Whatever happens, every lease a client was acknowledged is in the store
/// before the ACK leaves, so a restarted server holds it for that client for
/// at least as long; and no address is ever acknowledged to two clients for
/// overlapping times.
#[test]
fn acknowledged_leases_survive_failed_saves_and_restarts() {
    use crate::wire::{self, ClientIdentity, MessageType, Packet};

    let (_, cfg) = server::parse_pool_spec(
        "iface=lan,server=10.0.1.1,cidr=10.0.1.0/24,lease=60s,start=10.0.1.10,end=10.0.1.11",
    )
    .unwrap();
    let (server_id, lease) = (cfg.server_id.get(), cfg.lease_duration());
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let (mut acks, mut restarts, mut failures) = (0, 0, 0);
    // Keep complete 80-step histories and the same coverage thresholds
    // per history under Miri. The native run explores all 300 histories.
    let runs: usize = if cfg!(miri) { 3 } else { 300 };
    for run in 0..runs {
        let mut server = Server::new(cfg.clone());
        // Each client's lease, as its latest ACK told it: the address and until when.
        let mut held: [Option<(Ipv4Addr, Duration)>; 3] = [None; 3];
        for step in 0..80 {
            let t = server.store.now;
            let context = format!("run {run} step {step} at {t:?}");
            server.store.fail = random(4) == 0;
            failures += usize::from(server.store.fail);
            for lease in &mut held {
                *lease = lease.filter(|&(_, until)| until > t);
            }
            let c = usize::try_from(random(3)).unwrap();
            let mac = client_mac(c);
            let xid = u32::try_from(step).unwrap();
            let (raw, n) = wire::encode_discover(xid, mac, 0, &ClientIdentity::default(), &[]);
            let discover = wire::decode(&raw[..n]).unwrap();
            let request = match (random(5), held[c]) {
                (0 | 1, None) => server.ask(&discover).map(|offer| Packet {
                    msg_type: MessageType::Request,
                    server_id: Some(server_id),
                    requested_ip: Some(offer.yiaddr),
                    ..discover
                }),
                (0 | 1, Some((ip, _))) => Some(Packet {
                    msg_type: MessageType::Request,
                    ciaddr: ip,
                    ..discover
                }),
                (2, Some((ip, _))) => {
                    server.ask(&Packet {
                        msg_type: MessageType::Release,
                        ciaddr: ip,
                        server_id: Some(server_id),
                        ..discover
                    });
                    held[c] = None;
                    None
                }
                (3, _) => {
                    server.restart(random(2) == 0);
                    restarts += 1;
                    let held_addresses = held.iter().enumerate();
                    for (holder, lease) in held_addresses {
                        if let Some((ip, until)) = *lease {
                            let left = until.saturating_sub(t);
                            server.assert_durable((ip, client_mac(holder), left), &context);
                        }
                    }
                    None
                }
                _ => None,
            };
            let answer = request.and_then(|request| server.ask(&request));
            match answer.map(|a| (a.msg_type, a.yiaddr)) {
                Some((MessageType::Ack, ip)) => {
                    acks += 1;
                    let held_addresses = held.iter().enumerate();
                    for (other, theirs) in held_addresses {
                        assert!(
                            other == c || theirs.is_none_or(|(theirs, _)| theirs != ip),
                            "{context}: {ip} acknowledged to clients {c} and {other}"
                        );
                    }
                    server.assert_durable((ip, mac, lease), &context);
                    held[c] = Some((ip, t.saturating_add(lease)));
                }
                Some((MessageType::Nak, _)) => held[c] = None,
                _ => {}
            }
            server.store.now = t.saturating_add(Duration::from_secs(random(25)));
        }
    }
    // The sequences reach what they are meant to.
    assert!(
        acks > 10 * runs && restarts > 10 * runs / 3 && failures > 10 * runs,
        "{acks} {restarts} {failures}"
    );
}

/// A client has already received a one-hour ACK for the first address.
fn leased_server() -> (Server, Packet, Ipv4Addr) {
    use crate::wire::{self, ClientIdentity};

    let (_, cfg) = server::parse_pool_spec(
        "iface=lan,server=10.0.1.1,cidr=10.0.1.0/24,lease=1h,start=10.0.1.10,end=10.0.1.11",
    )
    .unwrap();
    let mut server = Server::new(cfg);
    let (raw, n) = wire::encode_discover(1, client_mac(0), 0, &ClientIdentity::default(), &[]);
    let discover = wire::decode(&raw[..n]).unwrap();
    let offer = server.ask(&discover).unwrap();
    let ip = offer.yiaddr;
    assert_eq!(ip, server.cfg.pool_start.get());
    let ack = server
        .ask(&Packet {
            msg_type: MessageType::Request,
            requested_ip: Some(ip),
            server_id: offer.server_id,
            ..discover
        })
        .unwrap();
    assert_eq!(
        (ack.msg_type, ack.lease_time),
        (MessageType::Ack, Some(3600))
    );
    server.store.now = Duration::from_secs(10);
    (server, discover, ip)
}

#[test]
fn changed_reservation_waits_for_the_previous_lease() {
    let (mut server, original, ip) = leased_server();
    let next = Packet {
        mac: client_mac(1),
        ..original
    };
    server
        .cfg
        .reservations
        .push(crate::test_support::reservation(
            next.mac,
            server.cfg.pool_start,
        ));
    server.restart(true);

    // Neither a fresh offer, a probe nor an INIT-REBOOT can take the address.
    assert!(server.ask(&next).is_none());
    assert!(
        server.lanes[0].pools[0]
            .handle_probed(&next, clock::secs(0))
            .is_none()
    );
    let request = Packet {
        msg_type: MessageType::Request,
        requested_ip: Some(ip),
        ..next
    };
    assert_eq!(server.ask(&request).unwrap().msg_type, MessageType::Nak);
    let view = server.lanes[0].pools[0]
        .addresses(clock::secs(0))
        .next()
        .unwrap();
    assert_eq!(view.state, crate::server::AddressState::Quarantined);
    assert_eq!(view.holder, None);
    assert_eq!(view.remaining, Duration::from_secs(3590));

    // A second snapshot must keep more than the ordinary 600s quarantine.
    server.restart(false);
    server.store.now = Duration::from_secs(3599);
    assert!(server.ask(&next).is_none());
    server.store.now = Duration::from_secs(3600);
    assert_eq!(server.ask(&next).unwrap().yiaddr, ip);
    assert_eq!(server.ask(&request).unwrap().msg_type, MessageType::Ack);
}

#[test]
fn moved_reservation_keeps_the_old_ip_until_its_holder_releases_it() {
    let (mut server, original, ip) = leased_server();
    server
        .cfg
        .reservations
        .push(crate::test_support::reservation(
            original.mac,
            server.cfg.pool_end,
        ));
    server.restart(false);
    let other = Packet {
        mac: client_mac(1),
        requested_ip: Some(ip),
        ..original
    };
    let offer = server.ask(&original).unwrap();
    assert_eq!(offer.yiaddr, server.cfg.pool_end.get());
    let ack = server
        .ask(&Packet {
            msg_type: MessageType::Request,
            server_id: offer.server_id,
            requested_ip: Some(offer.yiaddr),
            ..original
        })
        .unwrap();
    assert_eq!(ack.msg_type, MessageType::Ack);
    // Rolling back the reservation must prefer the newer binding, even
    // when the previous address sorts first in the pool.
    server.cfg.reservations.clear();
    server.restart(true);
    assert_eq!(server.ask(&original).unwrap().yiaddr, offer.yiaddr);
    let release = Packet {
        msg_type: MessageType::Release,
        ciaddr: ip,
        server_id: offer.server_id,
        ..original
    };
    server.ask(&Packet {
        mac: other.mac,
        ..release
    });
    assert!(server.ask(&other).is_none());
    server.ask(&release);
    server.restart(true);
    assert_eq!(server.ask(&other).unwrap().yiaddr, ip);
    assert_eq!(server.ask(&original).unwrap().yiaddr, offer.yiaddr);
}

#[test]
fn shorter_leases_do_not_cut_short_an_earlier_ack() {
    let (mut server, original, ip) = leased_server();
    server.cfg.lease_secs = NonZeroU32::new(60).unwrap();
    server.restart(true);
    server.assert_durable(
        (ip, original.mac, Duration::from_secs(3590)),
        "after restart",
    );
    let other = Packet {
        mac: client_mac(1),
        requested_ip: Some(ip),
        ..original
    };
    server.store.now = Duration::from_secs(71);
    assert_ne!(server.ask(&other).unwrap().yiaddr, ip);
    // A renewal now advertises 60s, but that ACK might never reach the client.
    let ack = server
        .ask(&Packet {
            msg_type: MessageType::Request,
            ciaddr: ip,
            ..original
        })
        .unwrap();
    assert_eq!((ack.msg_type, ack.lease_time), (MessageType::Ack, Some(60)));
    server.restart(true);
    server.store.now = Duration::from_secs(3599);
    assert_ne!(server.ask(&other).unwrap().yiaddr, ip);
    server.store.now = Duration::from_secs(3600);
    assert_eq!(
        server
            .ask(&Packet {
                mac: client_mac(2),
                ..other
            })
            .unwrap()
            .yiaddr,
        ip
    );
}

#[test]
fn idle_expiry_prunes_the_snapshot_without_shortening_other_grants() {
    use std::fmt::Write as _;

    let (mut server, _, ip) = leased_server();
    let iface = server.lanes[0].iface;
    let other = server.cfg.pool_end.get();
    server
        .cfg
        .reservations
        .push(crate::test_support::reservation(
            client_mac(1),
            server.cfg.pool_start,
        ));
    // The displaced lease outlives another device on the same interface.
    writeln!(
        server.store.tables.get_mut(&iface).unwrap().0,
        "02:00:00:00:00:03 {other} 70 01020304"
    )
    .unwrap();
    server.restart(true);
    let lane = &mut server.lanes[0];
    // The changed reservation must be recorded before any later grant.
    assert_eq!(lane.maintenance_in(clock::secs(0)), Some(Duration::ZERO));
    assert!(lane.commit_leases(clock::secs(0), &mut server.store, CommitMode::IfDue));
    assert_eq!(
        lane.maintenance_in(clock::secs(0)),
        Some(Duration::from_secs(60))
    );
    assert!(lane.commit_leases(clock::secs(59), &mut server.store, CommitMode::IfDue));
    assert_eq!(lane.saves, 1);
    server.store.now = Duration::from_secs(70);
    assert!(lane.commit_leases(clock::secs(60), &mut server.store, CommitMode::IfDue));
    assert_eq!(
        server.store.tables[&iface].0,
        format!("02:00:00:00:00:01 {ip} 3530\n")
    );
    assert_eq!(
        lane.maintenance_in(clock::secs(60)),
        Some(Duration::from_secs(3530))
    );
    server.store.now = Duration::from_secs(3600);
    assert!(lane.commit_leases(clock::secs(3590), &mut server.store, CommitMode::IfDue));
    assert_eq!(server.store.tables[&iface].0, "");
    assert_eq!(lane.maintenance_in(clock::secs(3590)), None);
    assert!(lane.commit_leases(clock::secs(6000), &mut server.store, CommitMode::IfDue));
    assert_eq!(lane.saves, 3);
}

#[test]
fn expired_records_at_startup_are_removed_with_backoff_on_failure() {
    let (mut server, _, _) = leased_server();
    server.store.now = Duration::from_secs(3601);
    server.restart(true);
    let lane = &mut server.lanes[0];
    assert_eq!(lane.maintenance_in(clock::secs(0)), Some(Duration::ZERO));
    server.store.fail = true;
    assert!(!lane.commit_leases(clock::secs(0), &mut server.store, CommitMode::IfDue));
    assert_eq!(lane.maintenance_in(clock::secs(0)), Some(COMMIT_RETRY));
    server.store.fail = false;
    assert!(lane.commit_leases(
        MonoTime::new(COMMIT_RETRY),
        &mut server.store,
        CommitMode::IfDue
    ));
    assert_eq!(server.store.tables[&lane.iface].0, "");
    assert_eq!(lane.maintenance_in(clock::secs(10)), None);
    assert_eq!((lane.saves, lane.saves_failed), (1, 1));
}

#[cfg(not(any(kani, miri)))]
fn check_removed_interface_expiry(store: &mut impl LeaseStore, time: &Cell<u64>) -> io::Result<()> {
    use crate::server::{LeaseChange, Server};

    let (lan, config) =
        server::parse_pool_spec("iface=lan.1,server=192.0.2.1,cidr=192.0.2.0/24,lease=600s")
            .expect("valid pool for the restored interface");
    let guest: IfaceName = "guest".parse().expect("valid test interface");
    let options = |interface| {
        ServerOptions::try_new([(interface, config.clone())], None)
            .expect("valid single-pool server")
    };
    let saved = "02:00:00:00:00:01 192.0.2.10 10\n\
                 02:00:00:00:00:02 192.0.2.11 30 010203\n\
                 declined 192.0.2.12 40\n";
    let records = || LeaseRecord::parse_snapshot(saved, Duration::ZERO);
    store.commit(
        &lan,
        LeaseBatch {
            changes: &mut records().map(LeaseChange::Upsert),
            snapshot: &mut records(),
        },
    )?;

    time.set(10);
    drop(Server::try_with_store(options(guest), store)?);
    assert_eq!(
        store.load(&lan)?.len(),
        2,
        "startup must remove the expired binding"
    );

    time.set(15);
    {
        let restored = Server::try_with_store(options(lan), store)?;
        let (_, pool) = restored.pools().next().expect("one configured pool");
        assert_eq!(
            pool.dump_leases(clock::secs(0)),
            "02:00:00:00:00:02 192.0.2.11 15 010203\ndeclined 192.0.2.12 25\n"
        );
    }

    let mut server = Server::try_with_store(options(guest), store)?;
    assert_eq!(
        server.timeout(clock::secs(0)),
        Some(Duration::from_secs(15))
    );
    time.set(30);
    server.on_timer(clock::secs(15));
    assert_eq!(
        server.timeout(clock::secs(15)),
        Some(Duration::from_secs(10))
    );
    time.set(40);
    server.on_timer(clock::secs(25));
    assert_eq!(server.timeout(clock::secs(25)), None);
    drop(server);
    assert_eq!(store.load(&lan)?, []);
    Ok(())
}

#[cfg(not(any(kani, miri)))]
#[test]
fn sqlite_expires_removed_interfaces_and_restores_live_claims() -> io::Result<()> {
    use crate::server::SqliteLeaseStore;
    use crate::test_support::TempDirGuard;

    let time = Cell::new(0);
    let directory = TempDirGuard::new("removed-sqlite");
    let mut store =
        SqliteLeaseStore::open(&directory.0, "boot", || Duration::from_secs(time.get()))?;
    check_removed_interface_expiry(&mut store, &time)
}

#[cfg(all(target_os = "linux", not(any(kani, miri))))]
#[test]
fn file_store_expires_removed_interfaces_and_restores_live_claims() -> io::Result<()> {
    let time = Cell::new(0);
    let directory = TempDirGuard::new("removed-file");
    let mut store = FileLeaseStore::open(&directory.0, "boot", || Duration::from_secs(time.get()))?;
    check_removed_interface_expiry(&mut store, &time)
}

#[test]
fn withdrawn_claims_survive_failed_saves_then_expire_on_idle_links() {
    let (iface, cfg) = server::parse_pool_spec(
        "iface=lan0,server=192.0.2.1,cidr=192.0.2.0/24,lease=600s,start=192.0.2.10,end=192.0.2.20",
    )
    .unwrap();
    let mut store = MemoryStore::default();
    let saved = "02:00:00:00:00:01 192.0.2.201 90 010203\ndeclined 192.0.2.202 120\n";
    store.tables.insert(iface, (saved.to_owned(), store.now));
    store.now = Duration::from_secs(30);
    let mut lane = Lane::new(iface, vec![Pool::new(cfg.clone()).unwrap()]);
    lane.restore(&mut store).unwrap();
    assert!(lane.commit_leases(clock::secs(0), &mut store, CommitMode::IfDue));
    let before = store.tables[&iface].clone();
    assert_eq!(
        lane.maintenance_in(clock::secs(0)),
        Some(Duration::from_secs(60))
    );

    store.fail = true;
    assert!(!lane.commit_leases(clock::secs(60), &mut store, CommitMode::IfDue));
    assert_eq!(store.tables[&iface], before);
    store.now = Duration::from_secs(95);
    store.fail = false;
    assert!(lane.commit_leases(clock::secs(65), &mut store, CommitMode::IfDue));
    assert_eq!(store.tables[&iface].0, "declined 192.0.2.202 25\n");
    let mut restarted = Lane::new(iface, vec![Pool::new(cfg).unwrap()]);
    restarted.restore(&mut store).unwrap();
    assert_eq!(
        restarted.maintenance_in(clock::secs(24)),
        Some(Duration::from_secs(1))
    );
    assert!(restarted.commit_leases(clock::secs(25), &mut store, CommitMode::IfDue));
    assert_eq!(store.tables[&iface].0, "");
}

#[test]
fn withdrawn_lease_accepts_only_the_original_client_key_for_release() {
    use crate::server::Client;
    use crate::wire::ClientId;
    let (_, cfg) = server::parse_pool_spec(
        "iface=lan0,server=192.0.2.1,cidr=192.0.2.0/24,lease=600s,start=192.0.2.10,end=192.0.2.20",
    )
    .unwrap();
    let mut pool = Pool::new(cfg).unwrap();
    let saved = concat!(
        "02:00:00:00:00:01 192.0.2.201 90 010203\n",
        "declined 192.0.2.201 12\n",
        "declined 192.0.3.201 12\n",
        "declined 192.0.2.255 12\n",
    );
    assert_eq!(pool.load_leases(saved, clock::secs(0)), 1);
    let ip = Ipv4Addr::new(192, 0, 2, 201);
    let mac = [2, 0, 0, 0, 0, 1];
    pool.release(&mac.into(), ip, clock::secs(1));
    assert!(!pool.take_dirty());
    assert_eq!(
        pool.dump_leases(clock::secs(1)),
        "02:00:00:00:00:01 192.0.2.201 89 010203\n"
    );
    let original = Client {
        mac,
        id: ClientId::from_bytes(&[1, 2, 3]),
    };
    pool.release(&original, ip, clock::secs(2));
    assert!(pool.take_dirty());
    assert_eq!(pool.dump_leases(clock::secs(2)), "");
}

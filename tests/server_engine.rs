// SPDX-License-Identifier: GPL-3.0-only

//! Exercise the portable server through its public interface, without sockets.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use common::fixtures;
use dhcp4::config::ServerOptions;
use dhcp4::server::{
    AddressState, AddressView, IfaceName, LeaseBatch, LeaseOwner, LeaseRecord, LeaseState,
    LeaseStore, LocalRateLimiter, ProbeOutcome, ProbeRequest, ReplyTarget, Server, ServerAction,
};
use dhcp4::wire::{self, ClientIdentity, Hostname, MessageType, Packet};

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const SOURCE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);

fn lan() -> IfaceName {
    "lan".parse().unwrap()
}

fn options() -> ServerOptions {
    let mut cfg = fixtures::base_pool_cfg();
    cfg.preserve_client_name = true;
    ServerOptions::try_new(
        [
            (lan(), cfg),
            ("guest".parse().unwrap(), fixtures::base_pool_cfg()),
        ],
        None,
    )
    .unwrap()
}

fn discover() -> Vec<u8> {
    let (buf, len) = wire::encode_discover(42, MAC, 0, &ClientIdentity::default(), &[]);
    buf[..len].to_vec()
}

fn reply(action: Option<ServerAction>, iface: IfaceName, kind: MessageType) -> Packet {
    let Some(ServerAction::Reply(datagram)) = action else {
        panic!("expected {kind:?}")
    };
    assert_eq!(datagram.interface(), iface);
    assert_eq!(datagram.target(), ReplyTarget::Broadcast);
    let packet = wire::decode(datagram.payload()).unwrap();
    assert_eq!(packet.msg_type, kind);
    assert_eq!(packet.xid, 42);
    packet
}

fn start_probe(server: &mut Server<'_>, time: u64) -> ProbeRequest {
    let action = server
        .on_packet(lan(), SOURCE, &discover(), fixtures::secs(time))
        .unwrap();
    let Some(ServerAction::Probe(probe)) = action else {
        panic!("expected probe")
    };
    assert_eq!(probe.interface(), lan());
    assert_eq!(probe.mac(), MAC);
    probe
}

#[test]
fn identical_probes_belong_to_the_issuing_server() {
    let mut first = Server::try_new(options().with_arp_probe(true)).unwrap();
    let mut second = Server::try_new(options().with_arp_probe(true)).unwrap();
    let a = start_probe(&mut first, 0);
    let b = start_probe(&mut second, 0);
    let ip = b.addr();
    assert_eq!(a.addr(), ip);
    assert_eq!(
        second.finish_probe(a, ProbeOutcome::NoConflict, fixtures::secs(1)),
        None
    );
    let offer = second.finish_probe(b, ProbeOutcome::NoConflict, fixtures::secs(1));
    assert_eq!(reply(offer, lan(), MessageType::Offer).yiaddr, ip);
    assert_eq!(
        first.timeout(fixtures::secs(0)),
        Some(Duration::from_secs(3))
    );
    first.on_timer(fixtures::secs(3));
    assert_eq!(first.timeout(fixtures::secs(3)), None);
    assert!(first.pools().all(|(_, p)| {
        p.addresses(fixtures::secs(3))
            .all(|v| v.state == AddressState::Free)
    }));
}

#[test]
fn cancelled_and_late_results_cannot_complete_a_replacement_probe() {
    let mut server = Server::try_new(options().with_arp_probe(true)).unwrap();
    let stale = start_probe(&mut server, 0);
    server.cancel_probes(fixtures::secs(1));
    let late = start_probe(&mut server, 1);
    assert!(
        server
            .finish_probe(stale, ProbeOutcome::NoConflict, fixtures::secs(2))
            .is_none()
    );
    assert!(
        server
            .finish_probe(late, ProbeOutcome::NoConflict, fixtures::secs(4))
            .is_none()
    );
    let current = start_probe(&mut server, 4);
    let conflict = current.addr();
    let Some(ServerAction::Probe(next)) =
        server.finish_probe(current, ProbeOutcome::Conflict, fixtures::secs(5))
    else {
        panic!("expected another address")
    };
    assert_ne!(next.addr(), conflict);
    let ip = next.addr();
    let action = server.finish_probe(next, ProbeOutcome::NoConflict, fixtures::secs(6));
    assert_eq!(reply(action, lan(), MessageType::Offer).yiaddr, ip);
    assert_eq!(server.timeout(fixtures::secs(6)), Some(Duration::ZERO));
    server.on_timer(fixtures::secs(6));
    assert_eq!(
        server.timeout(fixtures::secs(6)),
        Some(Duration::from_secs(599))
    );
}

#[derive(Default)]
struct Store {
    tables: HashMap<IfaceName, Vec<LeaseRecord>>,
    age: Duration,
    fail_read: bool,
    fail_writes: usize,
    uncertain: bool,
}

impl LeaseStore for Store {
    fn interfaces(&self) -> io::Result<Vec<IfaceName>> {
        Ok(self.tables.keys().copied().collect())
    }

    fn load(&mut self, iface: &IfaceName) -> io::Result<Vec<LeaseRecord>> {
        if self.fail_read {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut rows = self.tables.get(iface).cloned().unwrap_or_default();
        for row in &mut rows {
            row.remaining = row.remaining.saturating_sub(self.age);
        }
        Ok(rows)
    }

    fn commit(&mut self, iface: &IfaceName, batch: LeaseBatch<'_>) -> io::Result<()> {
        if *iface == lan() && self.fail_writes > 0 {
            self.fail_writes -= 1;
            if self.uncertain {
                self.tables.insert(*iface, batch.snapshot().collect());
            }
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.tables.insert(*iface, batch.snapshot().collect());
        Ok(())
    }
}

fn view(server: &Server<'_, LocalRateLimiter, Store>, ip: Ipv4Addr, time: u64) -> AddressView {
    server
        .pools()
        .find(|(i, _)| *i == lan())
        .unwrap()
        .1
        .addresses(fixtures::secs(time))
        .find(|v| v.addr == ip)
        .unwrap()
}

const IP: Ipv4Addr = Ipv4Addr::new(10, 0, 40, 11);

fn with_binding(remaining: u64, uncertain: bool) -> Store {
    let record = LeaseRecord {
        address: IP,
        state: LeaseState::Bound(LeaseOwner::from(MAC)),
        remaining: Duration::from_secs(remaining),
    };
    Store {
        tables: HashMap::from([(lan(), vec![record])]),
        fail_writes: 1,
        uncertain,
        ..Store::default()
    }
}

#[test]
fn startup_requires_confirmation_of_expired_lease_cleanup() {
    let mut store = with_binding(0, false);
    let err = Server::try_with_store(options(), &mut store).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::StorageFull);
    assert_eq!(store.tables[&lan()].len(), 1);
    drop(Server::try_with_store(options(), &mut store).unwrap());
    assert_eq!(store.tables[&lan()], []);
}

#[test]
fn removed_interface_cleanup_retries_without_serving_packets() -> io::Result<()> {
    let guest: IfaceName = "guest".parse().expect("valid test interface");
    let only_guest = ServerOptions::try_new([(guest, fixtures::base_pool_cfg())], None)
        .expect("valid guest pool");
    let mut store = with_binding(10, false);
    let mut server = Server::try_with_store(only_guest, &mut store)?;
    let start = fixtures::secs(0);
    assert_eq!(server.timeout(start), Some(Duration::from_secs(10)));
    assert_eq!(server.pools().count(), 1);
    assert_eq!(server.on_packet(lan(), SOURCE, &[], start), Ok(None));

    let expiry = fixtures::secs(10);
    server.on_timer(expiry);
    assert!(
        server.save_error(lan()).is_some(),
        "the first delete must fail"
    );
    assert_eq!(server.timeout(expiry), Some(Duration::from_secs(5)));
    let action = server
        .on_packet(guest, SOURCE, &discover(), expiry)
        .expect("valid DHCPDISCOVER on the configured interface");
    reply(action, guest, MessageType::Offer);

    let retry = fixtures::secs(15);
    server.on_timer(retry);
    assert!(server.save_error(lan()).is_none());
    assert_eq!(server.timeout(retry), None);
    drop(server);
    assert_eq!(store.tables[&lan()], []);
    Ok(())
}

#[test]
fn lease_changes_become_visible_only_after_confirmation() {
    let server_ip = Ipv4Addr::new(10, 0, 40, 1);
    let id = ClientIdentity::default();
    let source = SocketAddrV4::new(IP, 68);
    for ((buf, len), from, state, remaining) in [
        (
            wire::encode_request(42, MAC, 0, IP, None, None, &id, &[]),
            source,
            AddressState::Bound,
            3595,
        ),
        (
            wire::encode_release(42, MAC, IP, server_ip, &id),
            source,
            AddressState::Free,
            0,
        ),
        (
            wire::encode_decline(42, MAC, IP, server_ip, &id),
            SOURCE,
            AddressState::Quarantined,
            595,
        ),
    ] {
        for uncertain in [false, true] {
            let mut store = with_binding(60, uncertain);
            let mut server = Server::try_with_store(options(), &mut store).unwrap();
            assert_eq!(
                server
                    .on_packet(lan(), from, &buf[..len], fixtures::secs(10))
                    .unwrap(),
                None
            );
            assert!(server.save_error(lan()).is_some());
            server.on_timer(fixtures::secs(14));
            let old = view(&server, IP, 14);
            assert_eq!(old.state, AddressState::Bound);
            assert_eq!(old.holder, Some((MAC, None)));
            assert_eq!(old.remaining, Duration::from_secs(46));

            server.on_timer(fixtures::secs(15));
            assert!(server.save_error(lan()).is_none());
            let new = view(&server, IP, 15);
            assert_eq!(new.state, state);
            assert_eq!(new.remaining, Duration::from_secs(remaining));
            drop(server);
            let restarted = Server::try_with_store(options(), &mut store).unwrap();
            assert_eq!(view(&restarted, IP, 0), new);
        }
    }
}

#[test]
fn restart_during_an_uncertain_release_uses_the_durable_outcome() {
    let (raw, n) = wire::encode_release(
        42,
        MAC,
        IP,
        Ipv4Addr::new(10, 0, 40, 1),
        &ClientIdentity::default(),
    );
    for written in [false, true] {
        let mut store = with_binding(60, written);
        let mut server = Server::try_with_store(options(), &mut store).unwrap();
        let source = SocketAddrV4::new(IP, 68);
        assert_eq!(
            server
                .on_packet(lan(), source, &raw[..n], fixtures::secs(0))
                .unwrap(),
            None
        );
        assert!(server.save_error(lan()).is_some());
        assert_eq!(view(&server, IP, 0).state, AddressState::Bound);
        drop(server);
        let restarted = Server::try_with_store(options(), &mut store).unwrap();
        let expected = if written {
            AddressState::Free
        } else {
            AddressState::Bound
        };
        assert_eq!(view(&restarted, IP, 0).state, expected);
    }
}

#[test]
fn failed_conflict_commit_blocks_reallocation_until_quarantine_is_durable() {
    let mut store = Store {
        fail_writes: 1,
        ..Store::default()
    };
    let mut server = Server::try_with_store(options().with_arp_probe(true), &mut store).unwrap();
    let Some(ServerAction::Probe(probe)) = server
        .on_packet(lan(), SOURCE, &discover(), fixtures::secs(0))
        .unwrap()
    else {
        panic!("expected probe")
    };
    let ip = probe.addr();
    assert_eq!(
        server.finish_probe(probe, ProbeOutcome::Conflict, fixtures::secs(1)),
        None
    );
    assert!(server.save_error(lan()).is_some());
    assert_eq!(view(&server, ip, 1).state, AddressState::Probing);
    assert_eq!(
        server
            .on_packet(lan(), SOURCE, &discover(), fixtures::secs(4))
            .unwrap(),
        None
    );
    server.on_timer(fixtures::secs(6));
    let row = view(&server, ip, 6);
    assert_eq!(row.state, AddressState::Quarantined);
    assert_eq!(row.remaining, Duration::from_secs(595));
    drop(server);
    assert_eq!(
        store.tables[&lan()],
        [LeaseRecord {
            address: ip,
            state: LeaseState::Quarantined,
            remaining: row.remaining,
        }]
    );
}

#[test]
fn storage_failures_cannot_silently_disable_persistence() {
    let opts = ServerOptions::try_new(
        [(lan(), fixtures::base_pool_cfg())],
        Some("/var/lib/leases".into()),
    )
    .unwrap();
    assert_eq!(
        Server::try_new(opts).err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
    let mut store = Store {
        fail_read: true,
        ..Store::default()
    };
    assert_eq!(
        Server::try_with_store(options(), &mut store)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    store.fail_read = false;
    store.fail_writes = 1;
    let mut server = Server::try_with_store(options(), &mut store).unwrap();
    assert!(server.flush(fixtures::secs(0)).is_err());
    assert_eq!(
        server.save_error(lan()).unwrap().kind(),
        io::ErrorKind::StorageFull
    );
    drop(server);
    assert!(store.tables.contains_key(&"guest".parse().unwrap()));
}

#[test]
fn failed_save_withholds_ack_only_on_affected_interface_and_retries_when_idle() {
    let mut store = Store {
        fail_writes: 1,
        ..Store::default()
    };
    let mut server = Server::try_with_store(options(), &mut store).unwrap();
    assert!(server.persistent());
    let guest = "guest".parse().unwrap();
    let offer = reply(
        server
            .on_packet(lan(), SOURCE, &discover(), fixtures::secs(0))
            .unwrap(),
        lan(),
        MessageType::Offer,
    );
    let name = Hostname::parse("workstation").unwrap();
    let id = ClientIdentity {
        hostname: Some(&name),
        ..ClientIdentity::default()
    };
    let ip = offer.yiaddr;
    let (buf, len) = wire::encode_request(
        42,
        MAC,
        0,
        Ipv4Addr::UNSPECIFIED,
        Some(ip),
        offer.server_id,
        &id,
        &[],
    );
    let request = &buf[..len];
    for now in [0, 1] {
        assert_eq!(
            server
                .on_packet(lan(), SOURCE, request, fixtures::secs(now))
                .unwrap(),
            None
        );
        assert!(server.save_error(lan()).is_some());
        assert_eq!(server.hostname(lan(), ip, fixtures::secs(now)), None);
        assert_eq!(view(&server, ip, now).state, AddressState::Offered);
        assert!(
            server
                .pools()
                .all(|(_, pool)| pool.dump_leases(fixtures::secs(now)).is_empty())
        );
    }
    assert_eq!(
        server
            .on_packet(lan(), SOURCE, &discover(), fixtures::secs(1))
            .unwrap(),
        None
    );
    assert_eq!(
        server.timeout(fixtures::secs(1)),
        Some(Duration::from_secs(4))
    );
    let action = server
        .on_packet(guest, SOURCE, &discover(), fixtures::secs(1))
        .unwrap();
    assert_eq!(reply(action, guest, MessageType::Offer).yiaddr, ip);
    let action = server
        .on_packet(guest, SOURCE, request, fixtures::secs(1))
        .unwrap();
    assert_eq!(reply(action, guest, MessageType::Ack).yiaddr, ip);
    server.on_timer(fixtures::secs(5));
    assert!(server.save_error(lan()).is_none());
    let committed = view(&server, ip, 5);
    assert_eq!(committed.state, AddressState::Bound);
    assert_eq!(committed.remaining, Duration::from_secs(3595));
    let action = server
        .on_packet(lan(), SOURCE, request, fixtures::secs(5))
        .unwrap();
    assert_eq!(reply(action, lan(), MessageType::Ack).yiaddr, ip);
    assert_eq!(server.hostname(lan(), ip, fixtures::secs(5)), Some(&name));
    assert_eq!(server.hostname(guest, ip, fixtures::secs(5)), None);
    drop(server);

    // Restart without flushing. Both ACKs must already be recoverable.
    store.age = Duration::from_secs(3599);
    let mut server = Server::try_with_store(options(), &mut store).unwrap();
    for (_, pool) in server.pools() {
        let view = pool
            .addresses(fixtures::secs(0))
            .find(|v| v.addr == ip)
            .unwrap();
        assert_eq!(view.state, AddressState::Bound);
        assert_eq!(view.remaining, Duration::from_secs(1));
    }
    assert_eq!(
        server.timeout(fixtures::secs(0)),
        Some(Duration::from_secs(1))
    );
    server.on_timer(fixtures::secs(1));
    assert_eq!(server.timeout(fixtures::secs(1)), None);
    drop(server);
    assert!(store.tables.values().all(Vec::is_empty));
}

#[test]
fn unconfigured_interfaces_and_malformed_packets_cannot_allocate() {
    let mut server = Server::try_new(options()).unwrap();
    assert!(!server.persistent());
    assert_eq!(
        server
            .on_packet(
                "wan".parse().unwrap(),
                SOURCE,
                &discover(),
                fixtures::secs(0)
            )
            .unwrap(),
        None
    );
    assert!(
        server
            .on_packet(lan(), SOURCE, &[], fixtures::secs(0))
            .is_err()
    );
    assert!(server.pools().all(|(_, p)| {
        p.addresses(fixtures::secs(0))
            .all(|v| v.state == AddressState::Free)
    }));
}

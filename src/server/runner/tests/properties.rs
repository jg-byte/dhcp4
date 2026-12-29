// SPDX-License-Identifier: GPL-3.0-only

//! Run the client and server over in-memory datagrams and a logical clock.
//! Only delivery, relay forwarding and storage are simulated.

use super::{Lane, MemoryStore, Origin, exchange, secs};
use crate::client::{
    BootTime, ClientConfig, ClientRequest, InstallPolicy, Received, RenewTarget, Session, Timer,
    TransactionId, Transmission,
};
use crate::config::ServerOptions;
use crate::lease::Lease;
use crate::server::{
    Assign, IfaceName, LocalRateLimiter, Pool, PoolConfig, ReplyTarget, Server, ServerAction,
    parse_pool_spec,
};
use crate::wire::{
    ClientId, ClientIdentity, DEFAULT_CLIENT_PRL, MessageType, Packet, decode_client,
    decode_server, encode_discover, encode_release, encode_request,
};
use proptest::prelude::*;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const RELAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

fn remote(server: Ipv4Addr, prefix: u8, lifetime: u32, policy: &str) -> Pool {
    Pool::try_new(remote_config(server, prefix, lifetime, policy)).unwrap()
}

fn remote_config(server: Ipv4Addr, prefix: u8, lifetime: u32, policy: &str) -> PoolConfig {
    let (_, cfg) = parse_pool_spec(&format!(
        "iface=lan,server={server},cidr=10.0.0.0/{prefix},lease={lifetime}s,\
         start={ADDRESS},end={ADDRESS},router={GATEWAY},relay={RELAY}={GATEWAY}{policy}"
    ))
    .unwrap();
    cfg
}

fn at(now: u64) -> BootTime {
    BootTime(Duration::from_secs(now))
}

fn transmit(client: &mut Session<'_>, now: u64, xid: u32) -> Transmission {
    let tick = client
        .on_timer(at(now), false, false, |_| {
            Ok::<_, ()>(TransactionId::new(xid))
        })
        .unwrap();
    let Timer::Send(tx) = tick else {
        panic!("expected request at {now}")
    };
    tx
}

fn install(client: &mut Session<'_>, now: u64, ack: &Packet) -> Lease {
    let Received::Apply(proposal) = client.on_packet(ack, at(now)) else {
        panic!("expected ACK")
    };
    proposal
        .install(at(now), |_, _| Ok::<_, ()>(true))
        .unwrap()
        .unwrap();
    client.live_lease(at(now)).unwrap()
}

#[derive(Clone, Copy)]
enum Outgoing {
    Send(Transmission),
    Release(Lease),
}

struct Network<'s> {
    server: Server<'s, LocalRateLimiter, MemoryStore>,
    iface: IfaceName,
}

impl<'s> Network<'s> {
    fn new(
        store: &'s mut MemoryStore,
        server: Ipv4Addr,
        prefix: u8,
        lifetime: u32,
        index: usize,
    ) -> Self {
        let (iface, other) = parse_pool_spec(&format!(
            "iface=lan,server={server},cidr=172.16.0.0/24,lease=7d,\
             start=172.16.0.2,end=172.16.0.2,relay={RELAY}=172.16.0.1"
        ))
        .unwrap();
        let mut pools = vec![(iface, other)];
        pools.insert(index, (iface, remote_config(server, prefix, lifetime, "")));
        let options = ServerOptions::new(pools, None)
            .unwrap()
            .with_arp_probe(true);
        Self {
            server: Server::with_store(options, store).unwrap(),
            iface,
        }
    }

    fn send(&mut self, action: Outgoing, cfg: &ClientConfig<'_>, now: u64) -> Option<Packet> {
        let id = ClientIdentity {
            client_id: cfg.client_id,
            ..ClientIdentity::default()
        };
        let (mut bytes, len) = match action {
            Outgoing::Send(tx) => tx.request.encode(cfg.mac, tx.secs, &id, DEFAULT_CLIENT_PRL),
            Outgoing::Release(lease) => {
                encode_release(42, cfg.mac, lease.ip.get(), lease.server_id.get(), &id)
            }
        };
        let (source, expected) = match action {
            Outgoing::Send(Transmission {
                request:
                    ClientRequest::Renew {
                        target: RenewTarget::Unicast(_),
                        ..
                    },
                ..
            })
            | Outgoing::Release(_) => (
                SocketAddrV4::new(ADDRESS, 68),
                ReplyTarget::Unicast(ADDRESS.try_into().unwrap()),
            ),
            Outgoing::Send(_) => {
                // Forward a broadcast by setting only hops and giaddr.
                bytes[3] = 1;
                bytes[24..28].copy_from_slice(&GATEWAY.octets());
                (
                    SocketAddrV4::new(RELAY, 67),
                    ReplyTarget::Relay(GATEWAY.try_into().unwrap()),
                )
            }
        };
        let (incoming, _) = decode_server(&bytes[..len]).unwrap();
        let action = self
            .server
            .on_packet(self.iface, source, &bytes[..len], secs(now))
            .unwrap()?;
        let ServerAction::Reply(datagram) = action else {
            panic!("tried to probe a remote address")
        };
        assert_eq!(datagram.interface(), self.iface);
        assert_eq!(datagram.target(), expected);
        let (reply, _) = decode_client(datagram.payload(), false).unwrap();
        assert_eq!(reply.giaddr, incoming.giaddr);
        assert_eq!(reply.client_id.as_ref(), cfg.client_id);
        Some(reply)
    }
}

proptest! {
    #[test]
    fn shared_server_lease_survives_restart_renewal_and_rebinding(
        host in 1u8..254, prefix in 8u8..=30, lifetime in 60u32..=86400,
        index in 0usize..=1, xid in any::<u32>(), id in prop::option::of(any::<[u8; 8]>()),
    ) {
        let server = Ipv4Addr::new(192, 0, 2, host);
        let iface = "lan".parse().unwrap();
        let mut store = MemoryStore::default();
        store.tables.insert(iface, ("02:00:00:00:00:01 172.16.0.2 604800\n".to_owned(), Duration::ZERO));
        let mut net = Network::new(&mut store, server, prefix, lifetime, index);
        let id = id.map(|bytes| ClientId::from_bytes(&bytes).unwrap());
        let cfg = ClientConfig::new(MAC).with_client_id(id.as_ref());
        let mut client = Session::new(cfg, None, InstallPolicy::default());
        let discover = transmit(&mut client, 0, xid);
        let offer = net.send(Outgoing::Send(discover), &cfg, 0).unwrap();
        let Received::Send(request) = client.on_packet(&offer, at(0)) else {
            return Err(TestCaseError::fail("client rejected the relayed offer"));
        };
        let ack = net.send(Outgoing::Send(request), &cfg, 0).unwrap();
        let lease = install(&mut client, 0, &ack);
        prop_assert_eq!(lease.server_id.get(), server);
        prop_assert_eq!(lease.ip.get(), ADDRESS);
        prop_assert_eq!(lease.prefix_len.get(), prefix);
        prop_assert_eq!(lease.gateway.unwrap().get(), GATEWAY);

        // Both subnets share a snapshot. Reorder them before restoring.
        drop(net);
        let mut net = Network::new(&mut store, server, prefix, lifetime, 1 - index);
        let t1 = u64::from(lease.timers.t1_secs());
        let t2 = u64::from(lease.timers.t2_secs());
        let renew = transmit(&mut client, t1, xid.wrapping_add(1));
        let ClientRequest::Renew { target, .. } = renew.request else {
            return Err(TestCaseError::fail("missing T1 renewal"));
        };
        prop_assert_eq!(target, RenewTarget::Unicast(lease.server_id));
        let ack = net.send(Outgoing::Send(renew), &cfg, t1).unwrap();
        prop_assert_eq!(install(&mut client, t1, &ack), lease);

        // Lose the next unicast. Only a timely extension at T1 keeps the
        // original lease alive until the broadcast reaches the relay.
        let _lost = transmit(&mut client, t1 + t1, xid.wrapping_add(2));
        let rebind = transmit(&mut client, t1 + t2, 0);
        let ClientRequest::Renew { target, .. } = rebind.request else {
            return Err(TestCaseError::fail("missing T2 broadcast"));
        };
        prop_assert_eq!(target, RenewTarget::Broadcast);
        let ack = net.send(Outgoing::Send(rebind), &cfg, t1 + t2).unwrap();
        prop_assert_eq!(install(&mut client, t1 + t2, &ack), lease);
        let release = client.live_lease(at(t1 + t2 + 1)).unwrap();
        prop_assert!(client.reset().is_some());
        prop_assert!(net.send(Outgoing::Release(release), &cfg, t1 + t2 + 1).is_none());
        for (_, pool) in net.server.pools() {
            prop_assert!(pool.invariant_holds(secs(t1 + t2 + 1)));
        }
        drop(net);
        let saved = &store.tables[&iface].0;
        prop_assert!(!saved.contains(" 10.0.0.2 "));
        prop_assert!(saved.contains(" 172.16.0.2 "));
    }

    #[test]
    fn remote_renewal_needs_the_live_holder_and_a_direct_sender(
        age in prop_oneof![Just(59u64), Just(60), 0..120u64],
        loaded in any::<bool>(), fault in 0u8..=8,
    ) {
        let server = Ipv4Addr::new(192, 0, 2, 1);
        let pool = remote(server, 24, 600, ",reserve=02:00:00:00:00:01=10.0.0.2");
        let mut link = Lane::new("lan".parse().unwrap(), vec![pool]);
        if loaded {
            link.pools[0].load_leases("02:00:00:00:00:01 10.0.0.2 60\n", secs(0));
        }
        let now = secs(age);
        let before = link.pools[0].dump_leases(now);
        let mut sender = Origin { source: SocketAddrV4::new(ADDRESS, 68), hops: 0 };
        let (bytes, len) = encode_request(1, MAC, 0, ADDRESS, None, None, &ClientIdentity::default(), &[]);
        let (mut pkt, _) = decode_server(&bytes[..len]).unwrap();
        match fault {
            0 => {}
            1 => sender.source.set_ip(GATEWAY),
            2 => sender.source.set_port(67),
            3 => sender.hops = 1,
            4 => pkt.mac[5] = 2,
            5 => pkt.client_id = ClientId::from_bytes(&[1, 2]),
            6 => pkt.requested_ip = Some(ADDRESS),
            7 => pkt.server_id = Some(server),
            _ => pkt.relay_agent_info = crate::wire::Option82::from_bytes(&[1, 1, 1]),
        }
        let reply = exchange::<MemoryStore>(&mut link, &pkt, sender, now, None);
        if loaded && age < 60 && fault == 0 {
            prop_assert_eq!(reply.unwrap().msg_type, MessageType::Ack);
        } else {
            prop_assert_eq!(reply, None);
            prop_assert_eq!(link.pools[0].dump_leases(now), before);
        }
    }

    #[test]
    fn relay_only_first_pool_has_no_direct_acquisition_fallback(
        hops in 0u8..=7, wrong_source in any::<bool>(), client_port in any::<bool>(),
        gateway in prop_oneof![Just(GATEWAY), Just(Ipv4Addr::UNSPECIFIED), any::<[u8;4]>().prop_map(Ipv4Addr::from)],
    ) {
        let pool = remote(Ipv4Addr::new(192, 0, 2, 1), 24, 600, "");
        let mut link = Lane::new("lan".parse().unwrap(), vec![pool]);
        let ip = if wrong_source { ADDRESS } else { RELAY };
        let sender = Origin { source: SocketAddrV4::new(ip, if client_port {68} else {67}), hops };
        let (bytes, len) = encode_discover(42, MAC, 0, &ClientIdentity::default(), &[]);
        let (mut pkt, _) = decode_server(&bytes[..len]).unwrap();
        pkt.giaddr = gateway;
        let reply = exchange::<MemoryStore>(&mut link, &pkt, sender, secs(0), None);
        let allowed = gateway == GATEWAY && !wrong_source && !client_port && hops <= 4;
        prop_assert_eq!(reply.map(|p| p.yiaddr), allowed.then_some(ADDRESS));
        prop_assert_eq!(link.pools[0].addresses(secs(0)).next().unwrap().holder.is_some(), allowed);
    }
}

// A single address and one legitimate client suffice to check temporal
// rules across mixed relay and unicast traffic. The model stores only the
// externally visible state and its absolute deadline.
#[derive(Debug, Clone, Copy)]
enum Event {
    Discover,
    Select,
    Renew,
    Release,
    ForeignRelease,
    Decline,
}

fn history() -> impl Strategy<Value = Vec<(u64, Event)>> {
    let event = prop_oneof![
        Just(Event::Discover),
        Just(Event::Select),
        Just(Event::Renew),
        Just(Event::Release),
        Just(Event::ForeignRelease),
        Just(Event::Decline),
    ];
    let elapsed = prop_oneof![8 => 1u64..=10, 1 => Just(30), 1 => Just(60), 1 => Just(600)];
    prop::collection::vec((elapsed, event), 1..50)
}

proptest! {
    #[test]
    fn remote_lease_matches_the_model_after_each_event(events in history()) {
        use crate::server::AddressState::{Bound, Free, Offered, Quarantined};
        use Event::{Decline, Discover, ForeignRelease, Release, Renew, Select};

        let server = Ipv4Addr::new(192, 0, 2, 1);
        let mut pool = remote(server, 24, 60, "");
        let mut now = 0;
        let mut model = (Free, 0);
        let (bytes, len) = encode_discover(1, MAC, 0, &ClientIdentity::default(), &[]);
        let (discover, _) = decode_server(&bytes[..len]).unwrap();

        for (elapsed, event) in events {
            now += elapsed;
            if now >= model.1 {
                model = (Free, 0);
            }
            model = match (model.0, event) {
                (Free, Discover) => (Offered, now + 30),
                (Offered | Bound, Select) | (Bound, Renew) => (Bound, now + 60),
                (Offered | Bound, Decline) => (Quarantined, now + 600),
                (Bound, Release) => (Free, 0),
                _ => model,
            };

            let mut packet = discover;
            let origin = match event {
                Discover | Select | Decline => {
                    packet.giaddr = GATEWAY;
                    if !matches!(event, Discover) {
                        packet.msg_type = if matches!(event, Decline) {
                            MessageType::Decline
                        } else {
                            MessageType::Request
                        };
                        packet.server_id = Some(server);
                        packet.requested_ip = Some(ADDRESS);
                    }
                    Origin { source: SocketAddrV4::new(RELAY, 67), hops: 1 }
                }
                Renew | Release | ForeignRelease => {
                    packet.ciaddr = ADDRESS;
                    packet.msg_type = MessageType::Request;
                    if !matches!(event, Renew) {
                        packet.msg_type = MessageType::Release;
                        packet.server_id = Some(server);
                    }
                    if matches!(event, ForeignRelease) {
                        packet.mac[5] += 1;
                    }
                    Origin { source: SocketAddrV4::new(ADDRESS, 68), hops: 0 }
                }
            };
            let _ = pool.handle_from(&packet, origin, secs(now), Assign::AfterProbe);
            let actual = pool.addresses(secs(now)).next().unwrap();
            prop_assert_eq!(actual.state, model.0, "after {:?} at {}", event, now);
            prop_assert_eq!(actual.remaining.as_secs(), model.1.saturating_sub(now));
            prop_assert!(pool.invariant_holds(secs(now)));
        }
    }
}

/// Model a store keyed by address on one interface. A failed write can
/// have reached disk even though the caller received an error.
#[derive(Default)]
struct IncrementalStore {
    rows: std::collections::BTreeMap<Ipv4Addr, (crate::server::LeaseState, Duration)>,
    time: Duration,
    failure: u8,
}

impl crate::server::LeaseStore for IncrementalStore {
    fn load(&mut self, _: &IfaceName) -> std::io::Result<Vec<crate::server::LeaseRecord>> {
        Ok(self
            .rows
            .iter()
            .map(|(&address, &(state, until))| crate::server::LeaseRecord {
                address,
                state,
                remaining: until.saturating_sub(self.time),
            })
            .collect())
    }

    fn commit(
        &mut self,
        _: &IfaceName,
        batch: crate::server::LeaseBatch<'_>,
    ) -> std::io::Result<()> {
        use crate::server::LeaseChange;
        if self.failure == 1 {
            return Err(std::io::Error::other("write refused"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for change in batch.changes() {
            let address = match change {
                LeaseChange::Upsert(row) => {
                    self.rows
                        .insert(row.address, (row.state, self.time + row.remaining));
                    row.address
                }
                LeaseChange::Delete(ip) => {
                    self.rows.remove(&ip);
                    ip
                }
            };
            assert!(seen.insert(address), "two operations on one address");
        }
        if self.failure == 2 {
            return Err(std::io::Error::other("commit result unknown"));
        }
        Ok(())
    }
}

proptest! {
    #[test]
    fn removing_a_subnet_preserves_claims_until_the_original_expiry(
        age in 0u64..=60, elapsed in 0u64..=60, failure in 1u8..=2,
    ) {
        use super::COMMIT_RETRY;
        use crate::server::{LeaseStore, MonoTime};

        let iface = "lan".parse().unwrap();
        let mut snapshot = MemoryStore::default();
        let saved = "02:00:00:00:00:01 10.0.1.100 60\ndeclined 10.0.1.101 60\n";
        snapshot.tables.insert(iface, (saved.into(), Duration::ZERO));
        let mut delta = IncrementalStore {
            rows: snapshot.load(&iface).unwrap().into_iter()
                .map(|r| (r.address, (r.state, r.remaining))).collect(),
            time: Duration::from_secs(age),
            failure,
        };
        snapshot.now = delta.time;

        // Only the second subnet is still served on this interface.
        let mut file_lane = super::lane("lan", 2);
        let mut db_lane = super::lane("lan", 2);
        file_lane.restore(&mut snapshot).unwrap();
        db_lane.restore(&mut delta).unwrap();
        let until_expiry = Duration::from_secs(60 - age);
        prop_assert_eq!(file_lane.maintenance_in(secs(0)), Some(until_expiry));
        prop_assert_eq!(db_lane.maintenance_in(secs(0)), Some(until_expiry));

        // Retry an uncertain write even if the claims expired during backoff.
        delta.time += Duration::from_secs(elapsed);
        prop_assert!(!db_lane.commit_leases(secs(elapsed), &mut delta, true));
        delta.failure = 0;
        delta.time += COMMIT_RETRY;
        snapshot.now = delta.time;
        let now = MonoTime::new(Duration::from_secs(elapsed) + COMMIT_RETRY);
        let mut expected = snapshot.load(&iface).unwrap();
        expected.retain(|row| !row.remaining.is_zero());
        prop_assert!(db_lane.commit_leases(now, &mut delta, false));
        prop_assert!(file_lane.commit_leases(now, &mut snapshot, true));

        for store in [&mut snapshot as &mut dyn LeaseStore, &mut delta] {
            prop_assert_eq!(store.load(&iface).unwrap(), &expected[..]);
            let mut restored = super::lane("lan", 1);
            restored.restore(store).unwrap();
            let rows = restored.pools[0].records(secs(0)).collect::<Vec<_>>();
            prop_assert_eq!(rows, &expected[..]);
        }
    }

    #[test]
    fn incremental_commits_match_full_snapshots_after_retries(
        events in prop::collection::vec((0u8..4, 0u8..4, 0u8..6, 0u8..6, prop_oneof![
            5 => 0u64..10, 1 => Just(60), 1 => Just(600)
        ]), 1..55)
    ) {
        use crate::server::transaction::Target;
        use crate::server::{LeaseOwner, MonoTime};
        let (iface, cfg) = parse_pool_spec(
            "iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=60s,start=192.0.2.10,end=192.0.2.13",
        ).unwrap();
        let new_lane = || Lane::new(iface, vec![Pool::try_new(cfg.clone()).unwrap()]);
        let mut lane = new_lane();
        let mut store = IncrementalStore::default();
        let mut start = Duration::ZERO;
        for (client, slot, operation, failure, elapsed) in events {
            store.time += Duration::from_secs(elapsed);
            store.failure = failure;
            let now = MonoTime::new(store.time.checked_sub(start).unwrap());
            let ip = Ipv4Addr::new(192, 0, 2, slot + 10);
            let owner = LeaseOwner::from([2, 0, 0, 0, 0, client + 1]);
            if operation == 5 {
                // A crash can also happen before a failed commit is retried.
                lane = new_lane();
                lane.restore(&mut store).unwrap();
                start = store.time;
                continue;
            }
            let visible = |lane: &Lane| lane.pools[0].records(now).collect::<Vec<_>>();
            let before_retry = visible(&lane);
            if !lane.commit_leases(now, &mut store, false) {
                prop_assert_eq!(visible(&lane), before_retry);
                continue;
            }
            let confirmed = visible(&lane);
            let pool = &mut lane.pools[0];
            let target = Target::Transaction(&mut lane.staged);
            match operation {
                0 | 1 => { pool.bind_to(&owner, ip, now, target); }
                2 => pool.release_to(&owner, ip, now, target),
                3 => { pool.decline_to(&owner, ip, now, target); }
                _ => { pool.allocate_offer(&owner, Some(ip), now, Assign::Directly); }
            }
            prop_assert_eq!(&visible(&lane), &confirmed);
            if lane.commit_leases(now, &mut store, false) {
                let full = lane.pools[0].records(now)
                    .map(|r| (r.address, (r.state, store.time + r.remaining))).collect();
                prop_assert_eq!(&store.rows, &full);
            } else {
                prop_assert_eq!(visible(&lane), confirmed);
            }
        }
        store.failure = 0;
        let now = MonoTime::new(store.time.checked_sub(start).unwrap());
        prop_assert!(lane.commit_leases(now, &mut store, true));
        let full = lane.pools[0].records(now)
            .map(|r| (r.address, (r.state, store.time + r.remaining))).collect();
        prop_assert_eq!(store.rows, full);
    }
}

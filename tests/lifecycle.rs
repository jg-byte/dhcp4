// SPDX-License-Identifier: GPL-3.0-only

//! End-to-end RFC 2131 / RFC 5227 protocol failure and lifecycle loop tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

mod common;

use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::time::Duration;

use common::fixtures;
use dhcp4::arp;
use dhcp4::client::{
    BootTime, ClientConfig, ClientRequest, InstallPolicy, Phase, Received, RenewTarget, Session,
    Timer, TimerInput,
};
use dhcp4::config::{ClientOptions, ServerOptions};
use dhcp4::lease::{Lease, Mtu};
use dhcp4::server::{
    DECLINE_QUARANTINE, DEFAULT_RELAY_HOPS, MonoTime, Pool, PoolConfig, Reservation,
};
use dhcp4::wire::{
    self, CLIENT_PRL_WITH_MTU, ClientIdentity, DEFAULT_CLIENT_PRL, MessageType, ReplyOptions,
};

fn drive_dora_with_prl<'cfg>(
    pool: &mut Pool,
    mac: [u8; 6],
    cfg: &ClientConfig<'cfg>,
    prl: &[u8],
    now_ms: u64,
    xid: u32,
) -> (Session<'cfg>, Lease) {
    let id = ClientIdentity::default();
    let mut client = Session::new(
        *cfg,
        None,
        InstallPolicy {
            baseline_mtu: Mtu::new(1500),
            no_default_route: false,
        },
    );
    let now = BootTime(Duration::from_millis(now_ms));
    let discover = fixtures::transmit(&mut client, now, xid);
    assert!(matches!(discover.request, ClientRequest::Discover { .. }));
    let (disc_raw, disc_len) = discover.request.encode(mac, discover.secs, &id, prl);
    let (_, off_raw, off_len) = pool
        .handle(
            &wire::decode(&disc_raw[..disc_len]).unwrap(),
            fixtures::millis(now_ms),
        )
        .expect("server should reply with Offer");
    let off_pkt = wire::decode(&off_raw[..off_len]).unwrap();
    assert_eq!(off_pkt.msg_type, MessageType::Offer);

    let Received::Send(tx) = client.on_packet(&off_pkt, now) else {
        panic!("expected Request after Offer");
    };
    assert!(matches!(tx.request, ClientRequest::Request { .. }));
    let (req_raw, req_len) = tx.request.encode(mac, tx.secs, &id, prl);
    let (_, ack_raw, ack_len) = pool
        .handle(
            &wire::decode(&req_raw[..req_len]).unwrap(),
            fixtures::millis(now_ms + 100),
        )
        .expect("server should reply with Ack");
    let ack_pkt = wire::decode(&ack_raw[..ack_len]).unwrap();
    assert_eq!(ack_pkt.msg_type, MessageType::Ack);

    let lease = fixtures::install(
        &mut client,
        &ack_pkt,
        BootTime(Duration::from_millis(now_ms + 100)),
    );
    (client, lease)
}

fn drive_dora<'cfg>(
    pool: &mut Pool,
    mac: [u8; 6],
    cfg: &ClientConfig<'cfg>,
    now_ms: u64,
    xid: u32,
) -> (Session<'cfg>, Lease) {
    drive_dora_with_prl(pool, mac, cfg, DEFAULT_CLIENT_PRL, now_ms, xid)
}

#[test]
fn example_lease() {
    let client = ClientOptions::from_json(include_bytes!("../examples/client.json")).unwrap();
    let server = ServerOptions::from_json(include_bytes!("../examples/server.json")).unwrap();
    let (_, pool) = server.pools().next().unwrap();
    let mut pool = Pool::new(pool.clone()).unwrap();
    let mac = [0x02, 0, 0, 0, 0, 1];
    let cfg = ClientConfig {
        mac,
        client_id: client.client_id.as_ref(),
        require_gateway: client.require_gateway,
        deny_cidrs: &client.deny_cidrs,
    };
    let (_, lease) = drive_dora(&mut pool, mac, &cfg, 1_000, 1);
    assert_eq!(lease.ip.get(), Ipv4Addr::new(192, 168, 50, 100));
    assert_eq!(lease.prefix_len.get(), 24);
    assert_eq!(lease.timers.lease_secs(), 12 * 60 * 60);
    assert_eq!(lease.gateway, None);
}

#[test]
fn acd_conflict_decline_quarantine_and_rediscover_assigns_different_ip() {
    let mut pool = Pool::new(fixtures::base_pool_cfg()).unwrap();
    let mac_a = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
    let mac_b = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
    let cfg_a = ClientConfig::new(mac_a);
    let cfg_b = ClientConfig::new(mac_b);
    let id = ClientIdentity::default();

    // 1. Client A acquires IP1 (10.0.40.11; .10 is reserved).
    let (_, lease1) = drive_dora(&mut pool, mac_a, &cfg_a, 1_000, 0x1111_0001);
    assert_eq!(lease1.ip.get(), Ipv4Addr::new(10, 0, 40, 11));
    assert!(pool.take_dirty());

    // 2. Peer sends an RFC 5227 ARP probe for IP1 -> Client A detects conflict and sends DHCPDECLINE.
    let probe = arp::build_arp_probe([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee], lease1.ip.get());
    assert!(arp::is_arp_conflict(&probe, mac_a, lease1.ip.get()));
    let (dec_raw, dec_len) = wire::encode_decline(
        0x1111_0002,
        mac_a,
        lease1.ip.get(),
        lease1.server_id.get(),
        &id,
    );
    assert!(
        pool.handle(
            &wire::decode(&dec_raw[..dec_len]).unwrap(),
            fixtures::millis(2_000)
        )
        .is_none()
    );
    assert!(pool.take_dirty());

    // 3. While IP1 is quarantined, Client B must skip IP1 and receive 10.0.40.12.
    let (_, lease_b) = drive_dora(&mut pool, mac_b, &cfg_b, 3_000, 0x2222_0001);
    assert_eq!(lease_b.ip.get(), Ipv4Addr::new(10, 0, 40, 12));

    // 4. Client A restarts discovery after hold-off and must receive a different IP (10.0.40.13).
    let (_, lease2) = drive_dora(&mut pool, mac_a, &cfg_a, 12_000, 0x1111_0003);
    assert_eq!(lease2.ip.get(), Ipv4Addr::new(10, 0, 40, 13));
    assert_ne!(lease2.ip, lease1.ip);

    // 5. Fill the last remaining free IP (.14) and confirm the pool refuses a new client
    //    while IP1 (.11) is still quarantined.
    let mac_c = [0x02, 0x11, 0x22, 0x33, 0x44, 0x03];
    let mac_d = [0x02, 0x11, 0x22, 0x33, 0x44, 0x04];
    let (_, lease_c) = drive_dora(
        &mut pool,
        mac_c,
        &ClientConfig::new(mac_c),
        13_000,
        0x3333_0001,
    );
    assert_eq!(lease_c.ip.get(), Ipv4Addr::new(10, 0, 40, 14));
    let (disc_d, disc_d_len) =
        wire::encode_discover(0x4444_0001, mac_d, 0, &id, DEFAULT_CLIENT_PRL);
    assert!(
        pool.handle(
            &wire::decode(&disc_d[..disc_d_len]).unwrap(),
            fixtures::millis(14_000)
        )
        .is_none(),
        "quarantined IP1 must not be allocated while remaining slots are bound"
    );

    // 6. Once DECLINE_QUARANTINE has passed since t=2s (with leases still valid at 3600s),
    //    only IP1 is free and becomes allocatable again.
    let after_quarantine = MonoTime::new(Duration::from_secs(2) + DECLINE_QUARANTINE);
    let (_, off_raw, off_len) = pool
        .handle(
            &wire::decode(&disc_d[..disc_d_len]).unwrap(),
            after_quarantine,
        )
        .expect("IP1 should be allocatable after quarantine expiry");
    assert_eq!(
        wire::decode(&off_raw[..off_len]).unwrap().yiaddr,
        lease1.ip.get()
    );
}

#[test]
fn t1_option_update_t2_rebind_failover_and_expiry_deconfig() {
    let mut pool = Pool::new(fixtures::base_pool_cfg()).unwrap();
    let mac = [0x02, 0x44, 0x55, 0x66, 0x77, 0x01];
    let cfg = ClientConfig::new(mac);

    let (mut client, lease1) = drive_dora_with_prl(
        &mut pool,
        mac,
        &cfg,
        CLIENT_PRL_WITH_MTU,
        1_000,
        0x4444_0001,
    );
    assert_eq!(lease1.mtu, Mtu::new(1500));
    assert_eq!(lease1.timers.lease_secs(), 3600);
    assert_eq!(lease1.gateway, Some(fixtures::uip(10, 0, 40, 1)));

    // At T1, client enters Renewing and unicasts to Server 1.
    let first = 1 + u64::from(lease1.timers.t1_secs());
    let renew = fixtures::transmit(&mut client, fixtures::at(first), 0x4444_0002);
    let ClientRequest::Renew { xid, target, .. } = renew.request else {
        panic!("expected unicast Renew at T1");
    };
    assert_eq!(target, RenewTarget::Unicast(lease1.server_id));

    // Renewal ACK updates gateway, MTU, and lease duration while preserving IP.
    let updated_opts = ReplyOptions {
        msg_type: MessageType::Ack,
        server_id: lease1.server_id.get(),
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        router: Some(Ipv4Addr::new(10, 0, 40, 254)),
        dns_servers: &[Ipv4Addr::new(10, 0, 40, 2)],
        ntp_servers: &[],
        domain_name: None,
        mtu: Mtu::new(1420),
        lease_time: Some(7200),
        dnr: None,
        client_id: None,
        relay_agent_info: None,
        giaddr: Ipv4Addr::UNSPECIFIED,
    };
    let (ack_raw, ack_len) = wire::encode_reply(xid.get(), 0, mac, lease1.ip.get(), &updated_opts);
    let updated = fixtures::install(
        &mut client,
        &wire::decode(&ack_raw[..ack_len]).unwrap(),
        fixtures::at(first),
    );
    assert_eq!(updated.ip, lease1.ip);
    assert_eq!(updated.gateway, Some(fixtures::uip(10, 0, 40, 254)));
    assert_eq!(updated.mtu, Mtu::new(1420));
    assert_eq!(updated.timers.lease_secs(), 7200);

    // Unicast T1 fails (server unreachable); advancing to T2 switches to broadcast Rebinding.
    let second = first + u64::from(updated.timers.t1_secs());
    let rebind = first + u64::from(updated.timers.t2_secs());
    let renew = fixtures::transmit(&mut client, fixtures::at(second), 0x4444_0003);
    assert!(matches!(
        renew.request,
        ClientRequest::Renew {
            target: RenewTarget::Unicast(_),
            ..
        }
    ));
    let tx = fixtures::transmit(&mut client, fixtures::at(rebind), 0x4444_0004);
    assert_eq!(client.phase(), Phase::Rebinding);
    let ClientRequest::Renew {
        xid: reb_xid,
        target: RenewTarget::Broadcast,
        ..
    } = tx.request
    else {
        panic!("expected broadcast Rebind at T2");
    };

    // Failover server answers the rebind and becomes the new server.
    let failover_srv = Ipv4Addr::new(10, 0, 40, 2);
    let failover_opts = ReplyOptions {
        server_id: failover_srv,
        lease_time: Some(3600),
        mtu: Mtu::new(1480),
        ..updated_opts
    };
    let (fo_raw, fo_len) =
        wire::encode_reply(reb_xid.get(), 0, mac, updated.ip.get(), &failover_opts);
    let rebound = fixtures::install(
        &mut client,
        &wire::decode(&fo_raw[..fo_len]).unwrap(),
        fixtures::at(rebind),
    );
    assert_eq!(rebound.ip, updated.ip);
    assert_eq!(rebound.server_id.get(), failover_srv);
    assert_eq!(rebound.mtu, Mtu::new(1480));
    assert_eq!(client.phase(), Phase::Bound);

    // The new lease began with the first unanswered unicast, before T2.
    // No further reply arrives before expiry.
    let expiry = fixtures::at(second + u64::from(rebound.timers.lease_secs()));
    let old = client.applied().unwrap();
    assert_eq!(old.expires_at().boot_time(), expiry.0);
    let expired = client
        .on_timer(expiry, TimerInput::default(), |_| Err(()))
        .unwrap();
    assert_eq!(expired, Timer::Expired(old));
    assert_eq!(client.phase(), Phase::Init);
    assert_eq!(client.applied(), None);
    let discover = fixtures::transmit(&mut client, expiry, 0x4444_0006);
    assert!(matches!(discover.request, ClientRequest::Discover { .. }));
}

#[test]
fn pool_exhaustion_reclamation_and_reservation_isolation() {
    let mac_res = [0x02, 0x99, 0x00, 0x00, 0x00, 0xaa];
    let cfg = PoolConfig {
        server_id: fixtures::uip(10, 0, 40, 1).into(),
        subnet: "10.0.40.0/24".parse().unwrap(),
        pool_start: fixtures::uip(10, 0, 40, 11),
        pool_end: fixtures::uip(10, 0, 40, 13),
        lease_secs: NonZeroU32::new(60).unwrap(),
        router: Some(fixtures::uip(10, 0, 40, 1)),
        dns_servers: vec![fixtures::uip(10, 0, 40, 1)],
        ntp_servers: Vec::new(),
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: Vec::new(),
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![
            Reservation::try_new(mac_res, fixtures::uip(10, 0, 40, 50))
                .expect("valid test reservation"),
        ],
    };
    let mut pool = Pool::new(cfg).unwrap();
    let id = ClientIdentity::default();

    let mac_1 = [0x02, 0x99, 0x00, 0x00, 0x00, 0x01];
    let mac_2 = [0x02, 0x99, 0x00, 0x00, 0x00, 0x02];
    let mac_3 = [0x02, 0x99, 0x00, 0x00, 0x00, 0x03];
    let mac_4 = [0x02, 0x99, 0x00, 0x00, 0x00, 0x04];
    let mac_5 = [0x02, 0x99, 0x00, 0x00, 0x00, 0x05];

    // Fill all 3 dynamic slots.
    let (_, l1) = drive_dora(
        &mut pool,
        mac_1,
        &ClientConfig::new(mac_1),
        1_000,
        0x5555_0001,
    );
    let (_, l2) = drive_dora(
        &mut pool,
        mac_2,
        &ClientConfig::new(mac_2),
        2_000,
        0x5555_0002,
    );
    let (_, l3) = drive_dora(
        &mut pool,
        mac_3,
        &ClientConfig::new(mac_3),
        3_000,
        0x5555_0003,
    );
    assert_eq!(l1.ip.get(), Ipv4Addr::new(10, 0, 40, 11));
    assert_eq!(l2.ip.get(), Ipv4Addr::new(10, 0, 40, 12));
    assert_eq!(l3.ip.get(), Ipv4Addr::new(10, 0, 40, 13));

    // Dynamic pool is exhausted: unreserved mac_4 receives silence and never touches .50.
    let (disc4, disc4_len) = wire::encode_discover(0x5555_0004, mac_4, 0, &id, DEFAULT_CLIENT_PRL);
    assert!(
        pool.handle(
            &wire::decode(&disc4[..disc4_len]).unwrap(),
            fixtures::millis(4_000)
        )
        .is_none()
    );

    // Reserved client still gets its reserved IP (.50) even when dynamic slots are full.
    let (_, l_res) = drive_dora(
        &mut pool,
        mac_res,
        &ClientConfig::new(mac_res),
        5_000,
        0x5555_0005,
    );
    assert_eq!(l_res.ip.get(), Ipv4Addr::new(10, 0, 40, 50));

    // Releasing mac_1 frees .11 so mac_4 can claim it.
    let (rel_raw, rel_len) =
        wire::encode_release(0x5555_0006, mac_1, l1.ip.get(), l1.server_id.get(), &id);
    assert!(
        pool.handle(
            &wire::decode(&rel_raw[..rel_len]).unwrap(),
            fixtures::millis(6_000)
        )
        .is_none()
    );
    let (_, l4) = drive_dora(
        &mut pool,
        mac_4,
        &ClientConfig::new(mac_4),
        7_000,
        0x5555_0007,
    );
    assert_eq!(l4.ip.get(), Ipv4Addr::new(10, 0, 40, 11));

    // Once mac_2's 60s lease expires (bound at t=2.1s -> expires at 62.1s, check at 65s),
    // mac_5 reclaims .12 cleanly.
    let (_, l5) = drive_dora(
        &mut pool,
        mac_5,
        &ClientConfig::new(mac_5),
        65_000,
        0x5555_0008,
    );
    assert_eq!(l5.ip.get(), Ipv4Addr::new(10, 0, 40, 12));
}

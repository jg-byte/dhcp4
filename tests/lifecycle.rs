// SPDX-License-Identifier: GPL-3.0-only

//! End-to-end RFC 2131 / RFC 5227 protocol failure and lifecycle loop tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::time::Duration;

use dhcp4::arp::{build_arp_probe, is_arp_conflict};
use dhcp4::client::{
    Action, ClientConfig, ClientRequest, LeasePhase, LeaseState, RenewTarget, State,
};
use dhcp4::config::{ClientOptions, ServerOptions};
use dhcp4::lease::{Lease, Mtu, PrefixLen};
use dhcp4::server::{DECLINE_QUARANTINE, DEFAULT_RELAY_HOPS, MonoTime, Pool, PoolConfig};
use dhcp4::wire::{
    CLIENT_PRL_WITH_MTU, ClientIdentity, DEFAULT_CLIENT_PRL, MessageType, ReplyOptions, decode,
    encode_decline, encode_discover, encode_release, encode_reply, encode_request,
};

use common::{base_pool_cfg, millis, uip};

fn drive_dora_with_prl(
    pool: &mut Pool,
    mac: [u8; 6],
    cfg: &ClientConfig<'_>,
    prl: &[u8],
    now_ms: u64,
    xid: u32,
) -> (State, Lease) {
    let id = ClientIdentity::default();
    let (state, Action::Send(ClientRequest::Discover { xid: d_xid, .. })) =
        State::INIT.on_tick(0, true, xid)
    else {
        panic!("expected Discover");
    };
    let (disc_raw, disc_len) = encode_discover(d_xid, mac, 0, &id, prl);
    let (_, off_raw, off_len) = pool
        .handle(&decode(&disc_raw[..disc_len]).unwrap(), millis(now_ms))
        .expect("server should reply with Offer");
    let off_pkt = decode(&off_raw[..off_len]).unwrap();
    assert_eq!(off_pkt.msg_type, MessageType::Offer);

    let (state, Action::Send(ClientRequest::Request { offer, .. })) =
        state.on_packet(cfg, &off_pkt)
    else {
        panic!("expected Request after Offer");
    };
    let (req_raw, req_len) = encode_request(
        d_xid,
        mac,
        0,
        Ipv4Addr::UNSPECIFIED,
        Some(offer.ip.get()),
        Some(offer.server_id.get()),
        &id,
        prl,
    );
    let (_, ack_raw, ack_len) = pool
        .handle(&decode(&req_raw[..req_len]).unwrap(), millis(now_ms + 100))
        .expect("server should reply with Ack");
    let ack_pkt = decode(&ack_raw[..ack_len]).unwrap();
    assert_eq!(ack_pkt.msg_type, MessageType::Ack);

    let (state, Action::ApplyLease(lease)) = state.on_packet(cfg, &ack_pkt) else {
        panic!("expected ApplyLease after Ack");
    };
    (state, lease)
}

fn drive_dora(
    pool: &mut Pool,
    mac: [u8; 6],
    cfg: &ClientConfig<'_>,
    now_ms: u64,
    xid: u32,
) -> (State, Lease) {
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
    let mut pool = Pool::new(base_pool_cfg()).unwrap();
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
    let probe = build_arp_probe([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee], lease1.ip.get());
    assert!(is_arp_conflict(&probe, mac_a, lease1.ip.get()));
    let (dec_raw, dec_len) = encode_decline(
        0x1111_0002,
        mac_a,
        lease1.ip.get(),
        lease1.server_id.get(),
        &id,
    );
    assert!(
        pool.handle(&decode(&dec_raw[..dec_len]).unwrap(), millis(2_000))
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
    let (disc_d, disc_d_len) = encode_discover(0x4444_0001, mac_d, 0, &id, DEFAULT_CLIENT_PRL);
    assert!(
        pool.handle(&decode(&disc_d[..disc_d_len]).unwrap(), millis(14_000))
            .is_none(),
        "quarantined IP1 must not be allocated while remaining slots are bound"
    );

    // 6. Once DECLINE_QUARANTINE has passed since t=2s (with leases still valid at 3600s),
    //    only IP1 is free and becomes allocatable again.
    let after_quarantine = MonoTime::new(Duration::from_secs(2) + DECLINE_QUARANTINE);
    let (_, off_raw, off_len) = pool
        .handle(&decode(&disc_d[..disc_d_len]).unwrap(), after_quarantine)
        .expect("IP1 should be allocatable after quarantine expiry");
    assert_eq!(decode(&off_raw[..off_len]).unwrap().yiaddr, lease1.ip.get());
}

#[test]
fn t1_option_update_t2_rebind_failover_and_expiry_deconfig() {
    let mut pool = Pool::new(base_pool_cfg()).unwrap();
    let mac = [0x02, 0x44, 0x55, 0x66, 0x77, 0x01];
    let cfg = ClientConfig::new(mac);

    let (state, lease1) = drive_dora_with_prl(
        &mut pool,
        mac,
        &cfg,
        CLIENT_PRL_WITH_MTU,
        1_000,
        0x4444_0001,
    );
    assert_eq!(lease1.mtu, Mtu::new(1500));
    assert_eq!(lease1.timers.lease_secs(), 3600);
    assert_eq!(lease1.gateway, Some(uip(10, 0, 40, 1)));

    // At T1, client enters Renewing and unicasts to Server 1.
    let (state, act) = state.on_tick(u64::from(lease1.timers.t1_secs()), false, 0x4444_0002);
    let Action::Send(ClientRequest::Renew { xid, target, .. }) = act else {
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
    let (ack_raw, ack_len) = encode_reply(xid, 0, mac, lease1.ip.get(), &updated_opts);
    let (state, Action::ApplyLease(updated)) =
        state.on_packet(&cfg, &decode(&ack_raw[..ack_len]).unwrap())
    else {
        panic!("expected updated lease ApplyLease");
    };
    assert_eq!(updated.ip, lease1.ip);
    assert_eq!(updated.gateway, Some(uip(10, 0, 40, 254)));
    assert_eq!(updated.mtu, Mtu::new(1420));
    assert_eq!(updated.timers.lease_secs(), 7200);

    // Unicast T1 fails (server unreachable); advancing to T2 switches to broadcast Rebinding.
    let (renewing_state, act_t1) =
        state.on_tick(u64::from(updated.timers.t1_secs()), false, 0x4444_0003);
    assert!(matches!(
        act_t1,
        Action::Send(ClientRequest::Renew {
            target: RenewTarget::Unicast(_),
            ..
        })
    ));
    let (rebinding_state, act_t2) =
        renewing_state.on_tick(u64::from(updated.timers.t2_secs()), false, 0x4444_0004);
    assert!(matches!(
        rebinding_state,
        State::Leased(LeaseState {
            phase: LeasePhase::Rebinding { .. },
            ..
        })
    ));
    let Action::Send(ClientRequest::Renew {
        xid: reb_xid,
        target: RenewTarget::Broadcast,
        ..
    }) = act_t2
    else {
        panic!("expected broadcast Rebind at T2");
    };

    // Branch A: Failover server answers Rebinding ACK and becomes new server_id.
    let failover_srv = Ipv4Addr::new(10, 0, 40, 2);
    let failover_opts = ReplyOptions {
        server_id: failover_srv,
        lease_time: Some(3600),
        mtu: Mtu::new(1480),
        ..updated_opts
    };
    let (fo_raw, fo_len) = encode_reply(reb_xid, 0, mac, updated.ip.get(), &failover_opts);
    let (s_failover, Action::ApplyLease(rebound)) =
        rebinding_state.on_packet(&cfg, &decode(&fo_raw[..fo_len]).unwrap())
    else {
        panic!("expected Rebinding failover ApplyLease");
    };
    assert_eq!(rebound.ip, updated.ip);
    assert_eq!(rebound.server_id.get(), failover_srv);
    assert_eq!(rebound.mtu, Mtu::new(1480));
    assert!(matches!(
        s_failover,
        State::Leased(LeaseState {
            phase: LeasePhase::Bound,
            ..
        })
    ));

    // Branch B: No server answers before lease expiry -> immediate Deconfig -> INIT -> Discover.
    let (s_exp, a_exp) =
        rebinding_state.on_tick(u64::from(updated.timers.lease_secs()), false, 0x4444_0005);
    assert_eq!((s_exp, a_exp), (State::INIT, Action::Deconfig));
    assert!(matches!(
        s_exp.on_tick(0, true, 0x4444_0006),
        (_, Action::Send(ClientRequest::Discover { .. }))
    ));
}

#[test]
fn pool_exhaustion_reclamation_and_reservation_isolation() {
    let mac_res = [0x02, 0x99, 0x00, 0x00, 0x00, 0xaa];
    let cfg = PoolConfig {
        server_id: uip(10, 0, 40, 1),
        subnet_mask: PrefixLen::new(24).unwrap(),
        pool_start: uip(10, 0, 40, 11),
        pool_end: uip(10, 0, 40, 13),
        lease_secs: NonZeroU32::new(60).unwrap(),
        router: Some(uip(10, 0, 40, 1)),
        dns_servers: vec![uip(10, 0, 40, 1)],
        ntp_servers: Vec::new(),
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: Vec::new(),
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: std::collections::BTreeSet::new(),
        reservations_only: false,
        reservations: vec![(mac_res, uip(10, 0, 40, 50))],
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
    let (disc4, disc4_len) = encode_discover(0x5555_0004, mac_4, 0, &id, DEFAULT_CLIENT_PRL);
    assert!(
        pool.handle(&decode(&disc4[..disc4_len]).unwrap(), millis(4_000))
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
        encode_release(0x5555_0006, mac_1, l1.ip.get(), l1.server_id.get(), &id);
    assert!(
        pool.handle(&decode(&rel_raw[..rel_len]).unwrap(), millis(6_000))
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

// SPDX-License-Identifier: GPL-3.0-only

//! Live loopback UDP socket end-to-end DORA, renew, spoof rejection, and release test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use dhcp4::arp::{build_arp_probe, is_arp_conflict};
use dhcp4::client::{
    Action, ClientConfig, ClientRequest, LeasePhase, LeaseState, RenewTarget, State,
};
use dhcp4::server::Pool;
use dhcp4::wire::{
    ClientIdentity, DEFAULT_CLIENT_PRL, MessageType, Mtu, ReplyOptions, decode, encode_decline,
    encode_discover, encode_release, encode_reply, encode_request,
};

use common::{base_pool_cfg, millis};

fn bind_loopback_udp() -> (UdpSocket, SocketAddrV4) {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let v4_addr = match sock.local_addr().unwrap() {
        std::net::SocketAddr::V4(v4) => v4,
        std::net::SocketAddr::V6(_) => unreachable!("bound IPv4 socket"),
    };
    (sock, v4_addr)
}

fn rogue_ack_opts() -> ReplyOptions<'static> {
    ReplyOptions {
        msg_type: MessageType::Ack,
        server_id: Ipv4Addr::new(10, 0, 40, 250),
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        router: Some(Ipv4Addr::new(10, 0, 40, 250)),
        dns_servers: &[],
        ntp_servers: &[],
        domain_name: None,
        mtu: Mtu::new(1500),
        lease_time: Some(3600),
        dnr: None,
        client_id: None,
        relay_agent_info: None,
        giaddr: Ipv4Addr::UNSPECIFIED,
    }
}

/// Real UDP socket bind + `send_to` + `recv_from` end-to-end DORA, renewal,
/// spoofed-server rejection, ARP conflict -> Decline, and graceful Release.
#[test]
fn real_udp_sockets_complete_dora_renew_spoof_rejection_and_release() {
    let (srv_sock, srv_addr) = bind_loopback_udp();
    let (cli_sock, cli_addr) = bind_loopback_udp();
    let mut pool = Pool::new(base_pool_cfg()).unwrap();
    let mac = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
    let id = ClientIdentity::default();
    let mut rx = [0u8; 1500];

    let cfg = ClientConfig::new(mac);
    let (state, Action::Send(ClientRequest::Discover { xid, .. })) =
        State::INIT.on_tick(0, true, 0xaaaa_1111)
    else {
        panic!("expected Discover");
    };
    let (disc_raw, disc_len) = encode_discover(xid, mac, 0, &id, DEFAULT_CLIENT_PRL);
    cli_sock.send_to(&disc_raw[..disc_len], srv_addr).unwrap();
    let (n, _) = srv_sock.recv_from(&mut rx).unwrap();
    let (_, off_raw, off_len) = pool
        .handle(&decode(&rx[..n]).unwrap(), millis(1_000))
        .unwrap();
    srv_sock.send_to(&off_raw[..off_len], cli_addr).unwrap();

    let (n, _) = cli_sock.recv_from(&mut rx).unwrap();
    let (state, a2) = state.on_packet(&cfg, &decode(&rx[..n]).unwrap());
    let Action::Send(ClientRequest::Request { xid, offer, .. }) = a2 else {
        panic!("expected Request");
    };
    let (raw, len) = encode_request(
        xid,
        mac,
        0,
        Ipv4Addr::UNSPECIFIED,
        Some(offer.ip.get()),
        Some(offer.server_id.get()),
        &id,
        DEFAULT_CLIENT_PRL,
    );
    cli_sock.send_to(&raw[..len], srv_addr).unwrap();

    let (rogue_raw, rogue_len) =
        encode_reply(xid, 0, mac, Ipv4Addr::new(10, 0, 40, 12), &rogue_ack_opts());
    assert_eq!(
        state.on_packet(&cfg, &decode(&rogue_raw[..rogue_len]).unwrap()),
        (state, Action::None)
    );

    let (n, _) = srv_sock.recv_from(&mut rx).unwrap();
    let (_, ack_raw, ack_len) = pool
        .handle(&decode(&rx[..n]).unwrap(), millis(2_000))
        .unwrap();
    srv_sock.send_to(&ack_raw[..ack_len], cli_addr).unwrap();
    let (n, _) = cli_sock.recv_from(&mut rx).unwrap();
    let (state, Action::ApplyLease(lease)) = state.on_packet(&cfg, &decode(&rx[..n]).unwrap())
    else {
        panic!("expected ApplyLease");
    };
    assert_eq!(lease.ip.get(), Ipv4Addr::new(10, 0, 40, 11));
    assert_eq!(lease.server_id.get(), Ipv4Addr::new(10, 0, 40, 1));

    let peer_probe = build_arp_probe([0x02, 9, 9, 9, 9, 9], lease.ip.get());
    assert!(is_arp_conflict(&peer_probe, mac, lease.ip.get()));

    let (s_ren, t_ren) = state.on_tick(u64::from(lease.timers.t1_secs()), false, 0xbbbb_2222);
    assert!(matches!(
        s_ren,
        State::Leased(LeaseState {
            phase: LeasePhase::Renewing { .. },
            ..
        })
    ));
    assert!(matches!(
        t_ren,
        Action::Send(ClientRequest::Renew {
            target: RenewTarget::Unicast(s),
            ..
        }) if s == lease.server_id
    ));
    assert_eq!(s_ren.on_carrier_down(), (State::INIT, Action::Deconfig));

    let (s_shut, a_shut) = state.on_shutdown();
    assert_eq!(
        (s_shut, a_shut),
        (State::INIT, Action::ReleaseAndDeconfig(lease))
    );
    let (rel_raw, rel_len) =
        encode_release(0xcccc_3333, mac, lease.ip.get(), lease.server_id.get(), &id);
    cli_sock.send_to(&rel_raw[..rel_len], srv_addr).unwrap();
    let (n, _) = srv_sock.recv_from(&mut rx).unwrap();
    assert!(
        pool.handle(&decode(&rx[..n]).unwrap(), millis(3_000))
            .is_none()
    );
    assert!(pool.take_dirty());

    let (dec_raw, dec_len) =
        encode_decline(0xdddd_4444, mac, lease.ip.get(), lease.server_id.get(), &id);
    cli_sock.send_to(&dec_raw[..dec_len], srv_addr).unwrap();
    let (n, _) = srv_sock.recv_from(&mut rx).unwrap();
    assert_eq!(decode(&rx[..n]).unwrap().msg_type, MessageType::Decline);
}

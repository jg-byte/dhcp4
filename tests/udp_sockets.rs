// SPDX-License-Identifier: GPL-3.0-only

//! Live loopback UDP socket end-to-end DORA, renew, spoof rejection, and release test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use common::fixtures;
use dhcp4::arp;
use dhcp4::client::{
    ClientConfig, ClientRequest, InstallPolicy, Phase, Received, RenewTarget, Session,
};
use dhcp4::server::{MonoTime, Pool};
use dhcp4::wire::{
    self, ClientEncoding, ClientIdentity, DEFAULT_CLIENT_PRL, MessageType, Mtu, ReplyOptions,
};

fn bind_loopback_udp() -> (UdpSocket, SocketAddrV4) {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let v4_addr = match sock.local_addr().unwrap() {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!("bound IPv4 socket"),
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
    exchange(|| ClientEncoding::Standard(ClientIdentity::default()));
}

#[test]
fn anonymous_exchange_accepts_different_option_orders_over_udp() {
    let mut orders = 0..;
    exchange(|| ClientEncoding::Anonymous {
        order: orders.next().expect("one order per packet"),
    });
}

fn serve_request(server: &UdpSocket, pool: &mut Pool, now: MonoTime) {
    let mut bytes = [0; wire::RX_BUF_LEN];
    let (len, peer) = server.recv_from(&mut bytes).expect("receive client packet");
    let request = wire::decode(&bytes[..len]).expect("decode client packet");
    let (_, reply, len) = pool.handle(&request, now).expect("server reply");
    server
        .send_to(&reply[..len], peer)
        .expect("send reply to client");
}

fn exchange(mut encoding: impl FnMut() -> ClientEncoding<'static>) {
    let (srv_sock, srv_addr) = bind_loopback_udp();
    let (cli_sock, _) = bind_loopback_udp();
    let mut pool = Pool::new(fixtures::base_pool_cfg()).unwrap();
    let mac = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
    let mut rx = [0u8; wire::RX_BUF_LEN];

    let cfg = ClientConfig::new(mac);
    let mut client = Session::new(cfg, None, InstallPolicy::default());
    let tx = fixtures::transmit(&mut client, fixtures::at(1), 0xaaaa_1111);
    assert!(matches!(tx.request, ClientRequest::Discover { .. }));
    let (disc_raw, disc_len) = tx
        .request
        .encode(mac, tx.secs, encoding(), DEFAULT_CLIENT_PRL);
    cli_sock.send_to(&disc_raw[..disc_len], srv_addr).unwrap();
    serve_request(&srv_sock, &mut pool, fixtures::secs(1));

    let (n, _) = cli_sock.recv_from(&mut rx).unwrap();
    let Received::Send(tx) = client.on_packet(&wire::decode(&rx[..n]).unwrap(), fixtures::at(1))
    else {
        panic!("expected Request");
    };
    let ClientRequest::Request { xid, .. } = tx.request else {
        panic!("expected Request")
    };
    let (raw, len) = tx
        .request
        .encode(mac, tx.secs, encoding(), DEFAULT_CLIENT_PRL);
    cli_sock.send_to(&raw[..len], srv_addr).unwrap();

    let (rogue_raw, rogue_len) = wire::encode_reply(
        xid.get(),
        0,
        mac,
        Ipv4Addr::new(10, 0, 40, 12),
        &rogue_ack_opts(),
    );
    assert!(matches!(
        client.on_packet(
            &wire::decode(&rogue_raw[..rogue_len]).unwrap(),
            fixtures::at(1)
        ),
        Received::Wait
    ));
    assert_eq!(client.phase(), Phase::Requesting);

    serve_request(&srv_sock, &mut pool, fixtures::secs(2));
    let (n, _) = cli_sock.recv_from(&mut rx).unwrap();
    let lease = fixtures::install(
        &mut client,
        &wire::decode(&rx[..n]).unwrap(),
        fixtures::at(2),
    );
    assert_eq!(lease.ip.get(), Ipv4Addr::new(10, 0, 40, 11));
    assert_eq!(lease.server_id.get(), Ipv4Addr::new(10, 0, 40, 1));

    let peer_probe = arp::build_arp_probe([0x02, 9, 9, 9, 9, 9], lease.ip.get());
    assert!(arp::is_arp_conflict(&peer_probe, mac, lease.ip.get()));

    let now = fixtures::at(1 + u64::from(lease.timers.t1_secs()));
    let tx = fixtures::transmit(&mut client, now, 0xbbbb_2222);
    assert_eq!(client.phase(), Phase::Renewing);
    assert!(matches!(
        tx.request,
        ClientRequest::Renew { target: RenewTarget::Unicast(s), .. } if s == lease.server_id
    ));
    let release = client.live_lease(now).unwrap();
    assert_eq!(release, lease);
    assert_eq!(client.reset().unwrap().ip(), lease.ip);
    assert_eq!(client.phase(), Phase::Init);
    assert_eq!(client.live_lease(now), None);
    let (rel_raw, rel_len) = wire::encode_release(
        0xcccc_3333,
        mac,
        release.ip.get(),
        release.server_id.get(),
        encoding(),
    );
    cli_sock.send_to(&rel_raw[..rel_len], srv_addr).unwrap();
    let (n, _) = srv_sock.recv_from(&mut rx).unwrap();
    assert!(
        pool.handle(
            &wire::decode(&rx[..n]).unwrap(),
            fixtures::millis(now.0.as_secs() * 1000)
        )
        .is_none()
    );
    assert!(pool.take_dirty());

    let (dec_raw, dec_len) = wire::encode_decline(
        0xdddd_4444,
        mac,
        lease.ip.get(),
        lease.server_id.get(),
        encoding(),
    );
    cli_sock.send_to(&dec_raw[..dec_len], srv_addr).unwrap();
    let (n, _) = srv_sock.recv_from(&mut rx).unwrap();
    assert_eq!(
        wire::decode(&rx[..n]).unwrap().msg_type,
        MessageType::Decline
    );
}

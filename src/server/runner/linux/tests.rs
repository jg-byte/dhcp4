// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use super::super::probes::PROBE_TIMEOUT;
use super::helper::Helper;
use super::management::Management;
use super::poll::{self, Poller};
use crate::arp::ipc::{self, Outcome};
use crate::config::{Features, ServerOptions};
use crate::control;
use crate::control::{Probing, Statistics};
use crate::seqpacket::{self, Channel, Received};
use crate::server::runner::{Server, ServerAction};
use crate::server::{self, AddressState, LocalRateLimiter, MonoTime};
use crate::wire::{self, ClientIdentity, DHCP_CLIENT_PORT};

fn channels() -> (Channel, Channel) {
    let (a, b) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    (
        seqpacket::adopt_channel(a).unwrap(),
        seqpacket::adopt_channel(b).unwrap(),
    )
}

fn message(channel: &Channel, buf: &mut [u8]) -> usize {
    let Some(Received::Message(len)) = channel.recv(buf).unwrap() else {
        panic!("expected a complete message");
    };
    len
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support SOCK_SEQPACKET")]
fn queued_probe_result_at_timeout_frees_the_hold_without_offering() {
    let (iface, cfg) =
        server::parse_pool_spec("iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h").unwrap();
    let (raw, n) = wire::encode_discover(7, [2, 0, 0, 0, 0, 1], 0, &ClientIdentity::default(), &[]);
    let source = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DHCP_CLIENT_PORT);
    let sockets = [UdpSocket::bind("127.0.0.1:0").unwrap()];
    let tick = Duration::from_nanos(1);
    for (wake, received) in [
        (PROBE_TIMEOUT, PROBE_TIMEOUT),
        (PROBE_TIMEOUT + tick, PROBE_TIMEOUT + tick),
        (PROBE_TIMEOUT.checked_sub(tick).unwrap(), PROBE_TIMEOUT),
    ] {
        let options = ServerOptions::try_new([(iface, cfg.clone())], None)
            .unwrap()
            .with_arp_probe(true);
        let mut engine = Server::try_new(options).unwrap();
        let (server, peer) = channels();
        let mut helper = Helper::new(server);
        let start = MonoTime::default();
        let Some(ServerAction::Probe(probe)) =
            engine.on_packet(iface, source, &raw[..n], start).unwrap()
        else {
            panic!("first allocation needs a probe");
        };
        let ip = probe.addr();
        helper.ask(&mut engine, probe, start);
        let mut buf = [0; ipc::REQUEST_LEN];
        let n = message(&peer, &mut buf);
        let ipc::Request::Probe(request) = ipc::Request::decode(&buf[..n]).unwrap() else {
            unreachable!()
        };
        let response = ipc::Response {
            token: request.token,
            outcome: Outcome::NoConflict,
        };
        assert!(peer.send(&response.encode()).unwrap());

        let now = MonoTime::new(received);
        let mut first = Some(MonoTime::new(wake));
        helper
            .service(&mut engine, &sockets, true, || first.take().unwrap_or(now))
            .unwrap();
        let n = message(&peer, &mut buf);
        assert_eq!(
            ipc::Request::decode(&buf[..n]),
            Ok(ipc::Request::Cancel(request.token))
        );
        assert_eq!(engine.timeout(now), None);
        assert_eq!(engine.probes_failed, 1);
        assert_eq!(helper.stats.probes_no_conflict, 0);
        assert_eq!(helper.stats.dhcp_replies + helper.stats.dhcp_send_failed, 0);
        let row = engine.lanes[0].pools[0]
            .addresses(now)
            .find(|row| row.addr == ip)
            .unwrap();
        assert_eq!(row.state, AddressState::Free);
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support SOCK_SEQPACKET")]
fn activated_poller_includes_the_last_interface_in_a_large_set() {
    let (shutdown, _signal) = UnixStream::pair().unwrap();
    let (helper, _peer) = channels();
    let sockets: Vec<_> = (0..32)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let last = sockets.last().unwrap().local_addr().unwrap();
    sockets[0].send_to(&[1], last).unwrap();
    let mut poller = Poller::new(&shutdown, &sockets);
    let ready = poller
        .wait(Some(helper.as_fd()), None, Some(Duration::ZERO))
        .unwrap();
    assert_eq!(
        ready.lanes.iter().position(|ready| *ready),
        Some(sockets.len() - 1)
    );
    assert!(!ready.stop && !ready.listener && !ready.helper);
}

#[test]
fn only_enabled_management_requires_an_inherited_listener() {
    let features = Features::default();
    assert!(matches!(Management::open(features, None), Ok(None)));
    let enabled = Features {
        control: true,
        ..features
    };
    let Err(error) = Management::open(enabled, None) else {
        panic!("management cannot serve requests without a listener");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support SOCK_SEQPACKET")]
fn readiness_tracks_clients_across_disconnects_and_helper_loss() {
    let (shutdown, signal) = UnixStream::pair().unwrap();
    let sockets = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];
    let mut poller = Poller::new(&shutdown, &sockets);
    let timeout = Some(Duration::ZERO);
    let (helper, peer) = channels();

    let addr =
        SocketAddrUnix::new_abstract_name(format!("dhcp4d-test-{}", std::process::id()).as_bytes())
            .unwrap();
    let fd = net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
    net::bind(&fd, &addr).unwrap();
    net::listen(&fd, 4).unwrap();
    let features = Features {
        control: true,
        ..Features::default()
    };
    let mut management = Management::open(features, Some(fd)).unwrap().unwrap();
    let client = || {
        let fd = net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
        net::connect(&fd, &addr).unwrap();
        seqpacket::adopt_channel(fd).unwrap()
    };
    let first = client();
    let second = client();
    let service = |management: &mut Management, ready: &poll::Ready| {
        management.service::<LocalRateLimiter>(
            &mut [],
            ready,
            Duration::ZERO,
            Probing::Off,
            false,
            Statistics::default(),
        );
    };
    let ready = poller
        .wait(Some(helper.as_fd()), Some(&management), timeout)
        .unwrap();
    assert!(ready.listener);
    assert!(!ready.peers.iter().any(|ready| *ready));
    service(&mut management, ready);
    assert_eq!(management.channels().len(), 2);

    drop(first);
    drop(peer);
    sockets[0]
        .send_to(&[1], sockets[1].local_addr().unwrap())
        .unwrap();
    let ready = poller
        .wait(Some(helper.as_fd()), Some(&management), timeout)
        .unwrap();
    assert_eq!(ready.lanes, [false, true]);
    assert!(ready.helper && ready.peers[0] && !ready.peers[1]);
    assert!(!ready.listener && !ready.stop);
    service(&mut management, ready);
    assert_eq!(management.channels().len(), 1);
    assert_eq!(sockets[1].recv(&mut [0]).unwrap(), 1);

    assert!(second.send(&control::Request::Status.encode()).unwrap());
    let ready = poller.wait(None, Some(&management), timeout).unwrap();
    assert!(!ready.listener && !ready.helper && ready.peers[0]);
    assert_eq!(ready.lanes, [false, false]);
    service(&mut management, ready);
    let mut buf = vec![0; control::MAX_RESPONSE_LEN];
    let len = message(&second, &mut buf);
    assert!(matches!(
        control::Response::decode(&buf[..len]),
        Ok(control::Response::Status(_))
    ));

    drop(signal);
    let ready = poller.wait(None, None, timeout).unwrap();
    assert!(ready.stop);
    assert!(!ready.peers.iter().any(|ready| *ready));
}

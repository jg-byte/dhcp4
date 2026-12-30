// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::time::Duration;

use dhcp4::client::{BootTime, Received, Session, Timer, TimerInput, TransactionId, Transmission};
use dhcp4::lease::{Lease, UnicastIpv4};
use dhcp4::server::{DEFAULT_RELAY_HOPS, MonoTime, PoolConfig, Relay, Reservation};
use dhcp4::wire::{DnrOption, DomainName, Mtu, Packet};

pub fn at(secs: u64) -> BootTime {
    BootTime(Duration::from_secs(secs))
}

/// Drive the real timer with a deterministic transaction ID.
pub fn transmit(client: &mut Session<'_>, now: BootTime, xid: u32) -> Transmission {
    let timer = client
        .on_timer(now, TimerInput::default(), |_| {
            Ok::<_, ()>(TransactionId::new(xid))
        })
        .unwrap();
    let Timer::Send(tx) = timer else {
        panic!("expected transmission, got {timer:?}")
    };
    tx
}

/// Only the interface update is simulated.
pub fn install(client: &mut Session<'_>, ack: &Packet, now: BootTime) -> Lease {
    let Received::Apply(pending) = client.on_packet(ack, now) else {
        panic!("expected lease proposal");
    };
    let expected = pending.lease();
    let applied = pending
        .install(now, |_, next| {
            assert_eq!(next.ip(), expected.ip);
            Ok::<_, ()>(true)
        })
        .unwrap()
        .unwrap();
    assert_eq!(client.applied(), Some(applied));
    assert_eq!(client.live_lease(now), Some(expected));
    expected
}

pub const LOOPBACKS: [Ipv4Addr; 6] = [
    Ipv4Addr::LOCALHOST,         // 127.0.0.1
    Ipv4Addr::new(127, 0, 0, 0), // network
    Ipv4Addr::new(127, 0, 0, 2), // non-default localhost
    Ipv4Addr::new(127, 1, 2, 3), // arbitrary /8 host
    Ipv4Addr::new(127, 255, 255, 254),
    Ipv4Addr::new(127, 255, 255, 255),
];

/// The point `n` seconds after the server clock's origin.
pub fn secs(n: u64) -> MonoTime {
    MonoTime::new(Duration::from_secs(n))
}

/// The point `n` milliseconds after the server clock's origin.
pub fn millis(n: u64) -> MonoTime {
    MonoTime::new(Duration::from_millis(n))
}

pub fn uip(a: u8, b: u8, c: u8, d: u8) -> UnicastIpv4 {
    UnicastIpv4::new(Ipv4Addr::new(a, b, c, d)).unwrap()
}

pub fn base_pool_cfg() -> PoolConfig {
    let adn = DomainName::parse("dns.lan.arpa").unwrap();
    PoolConfig {
        server_id: uip(10, 0, 40, 1).into(),
        subnet: "10.0.40.0/24".parse().unwrap(),
        pool_start: uip(10, 0, 40, 10),
        pool_end: uip(10, 0, 40, 14),
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: Some(uip(10, 0, 40, 1)),
        dns_servers: vec![uip(10, 0, 40, 1)],
        ntp_servers: vec![uip(10, 0, 40, 1)],
        domain_name: DomainName::parse("lan.arpa"),
        mtu: Mtu::new(1500),
        dnr: DnrOption::encode(1, &adn, &[Ipv4Addr::new(10, 0, 40, 1)], &[]),
        relays: vec![Relay {
            source: uip(10, 0, 40, 2),
            gateway: uip(10, 0, 40, 2),
        }],
        relay_hops: DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![
            Reservation::try_new([0x02, 0, 0, 0, 0, 0xaa], uip(10, 0, 40, 10))
                .expect("valid test reservation"),
        ],
    }
}

/// Exec `cmd` with `sockets` as descriptors 3, 4, ... and set
/// `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` for socket activation.
/// Returns only if the exec fails.
#[cfg(target_os = "linux")]
pub fn exec_activated(
    mut cmd: std::process::Command,
    sockets: &[(&str, std::os::fd::OwnedFd)],
) -> std::io::Error {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let descriptors = sockets.iter().enumerate();
    for (i, (_, fd)) in descriptors {
        let expected = 3 + i32::try_from(i).unwrap();
        assert_eq!(
            fd.as_raw_fd(),
            expected,
            "descriptors must be contiguous from 3"
        );
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::empty()).unwrap();
    }
    let names: Vec<&str> = sockets.iter().map(|(name, _)| *name).collect();
    cmd.env("LISTEN_PID", std::process::id().to_string())
        .env("LISTEN_FDS", sockets.len().to_string())
        .env("LISTEN_FDNAMES", names.join(":"))
        .exec()
}

// SPDX-License-Identifier: GPL-3.0-only

//! Socket activation (`LISTEN_FDS`) without privileges: what `adopt_iface_udp`
//! accepts and refuses, which sockets `adopt_iface_arp` refuses before it needs a
//! packet socket (the rest is in `linux_veth.rs`), and `dhcp4d` refusing to start when the inherited sockets
//! do not match its pools or name a role it does not use. The privileged end-to-end run is in `linux_veth.rs`.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::File;

mod common;

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::os::fd::OwnedFd;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::{fixtures, output};
use dhcp4::netlink::{IfIndex, IfaceName, linux as netlink_linux};

const DHCPD_BIN: &str = env!("CARGO_BIN_EXE_dhcp4d");
const ARP_HELPER_BIN: &str = env!("CARGO_BIN_EXE_dhcp4arp");
const LAUNCHER_ENV: &str = "DHCP4_ACTIVATION_NAME";
const PROGRAM_ENV: &str = "DHCP4_ACTIVATION_PROGRAM";
const LO_POOL: &str = "iface=lo,server=10.0.0.1,cidr=10.0.0.0/24,lease=60s";

fn lo() -> IfaceName {
    IfaceName::parse("lo").unwrap()
}

/// A socket bound the way `dhcp4d` binds, on `lo` at an ephemeral port.
fn bound_on_lo() -> (UdpSocket, u16) {
    let sock = netlink_linux::bind_iface_udp(&lo(), 0, None).unwrap();
    let port = sock.local_addr().unwrap().port();
    (sock, port)
}

fn refusal(fd: impl Into<OwnedFd>, iface: &IfaceName, port: u16) -> String {
    let err = netlink_linux::adopt_iface_udp(fd.into(), iface, port).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
    err.to_string()
}

#[test]
fn a_socket_bound_like_dhcp4d_binds_is_adopted() {
    let (sock, port) = bound_on_lo();
    let adopted = netlink_linux::adopt_iface_udp(sock.into(), &lo(), port).unwrap();
    assert_eq!(
        adopted.local_addr().unwrap(),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
    );
}

#[test]
fn sockets_that_differ_from_what_dhcp4d_binds_are_refused() {
    let (sock, _) = bound_on_lo();
    let err = refusal(sock, &lo(), 67);
    assert!(err.contains("expected 0.0.0.0:67"), "{err}");

    let (sock, port) = bound_on_lo();
    let err = refusal(sock, &IfaceName::parse("lan0").unwrap(), port);
    assert!(
        err.contains("bound to device lo (SO_BINDTODEVICE), expected lan0"),
        "{err}"
    );

    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    sock.set_broadcast(true).unwrap();
    let port = sock.local_addr().unwrap().port();
    let err = refusal(sock, &lo(), port);
    assert!(err.contains("bound to no device"), "{err}");

    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = sock.local_addr().unwrap().port();
    let err = refusal(sock, &lo(), port);
    assert!(err.contains("bound to 127.0.0.1:"), "{err}");

    let (sock, port) = bound_on_lo();
    sock.connect((Ipv4Addr::LOCALHOST, 9)).unwrap();
    let err = refusal(sock, &lo(), port);
    assert!(err.contains("connected to a single peer"), "{err}");

    let (sock, port) = bound_on_lo();
    sock.set_broadcast(false).unwrap();
    let err = refusal(sock, &lo(), port);
    assert!(err.contains("SO_BROADCAST is not set"), "{err}");

    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let err = refusal(listener, &lo(), port);
    assert!(err.contains("not a UDP socket"), "{err}");

    let file = File::open("/dev/null").unwrap();
    let err = refusal(file, &lo(), 67);
    assert!(err.contains("not a socket"), "{err}");
}

#[test]
fn an_adopted_udp_socket_reports_its_interface_index() {
    let lo_index: IfIndex = std::fs::read_to_string("/sys/class/net/lo/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let (sock, port) = bound_on_lo();
    let adopted = netlink_linux::adopt_iface_udp(sock.into(), &lo(), port).unwrap();
    assert_eq!(
        netlink_linux::bound_ifindex(&adopted).unwrap(),
        Some(lo_index)
    );

    let unbound = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    assert_eq!(netlink_linux::bound_ifindex(&unbound).unwrap(), None);
}

#[test]
fn non_packet_sockets_are_refused_as_arp_sockets() {
    let index = IfIndex::new(1).unwrap();
    let arp_refusal = |fd: OwnedFd| {
        let Err(err) = netlink_linux::adopt_iface_arp(fd, &lo(), index) else {
            panic!("adopted a non-packet descriptor as an ARP socket");
        };
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
        err.to_string()
    };
    let (sock, _) = bound_on_lo();
    let err = arp_refusal(sock.into());
    assert!(err.contains("not a packet (AF_PACKET) socket"), "{err}");

    let file = File::open("/dev/null").unwrap();
    let err = arp_refusal(file.into());
    assert!(err.contains("not a socket"), "{err}");
}

/// Exec `$DHCP4_ACTIVATION_PROGRAM` (`dhcp4d` with one pool on `lo`, or
/// `dhcp4arp` allowed on `lo`) with an unbound UDP socket named
/// `$DHCP4_ACTIVATION_NAME` as descriptor 3.
#[test]
#[ignore = "launcher exec'd by the refusal tests"]
fn launcher() {
    let Ok(name) = std::env::var(LAUNCHER_ENV) else {
        return;
    };
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    sock.set_broadcast(true).unwrap();
    let cmd = if std::env::var(PROGRAM_ENV).unwrap() == "dhcp4arp" {
        let mut cmd = Command::new(ARP_HELPER_BIN);
        cmd.args(["--allow-root", "--pool", LO_POOL, "--arp-probe"]);
        cmd
    } else {
        let mut cmd = Command::new(DHCPD_BIN);
        cmd.args(["--allow-root", "--pool", LO_POOL]);
        cmd
    };
    let err = fixtures::exec_activated(cmd, &[(name.as_str(), sock.into())]);
    panic!("exec: {err}");
}

/// Run `dhcp4d` through [`launcher`]; it must exit on its own, promptly.
fn launch(name: &str) -> Output {
    launch_program("dhcp4d", name)
}

/// Run `program` through [`launcher`]; it must exit on its own, promptly.
fn launch_program(program: &str, name: &str) -> Output {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "launcher",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(LAUNCHER_ENV, name)
        .env(PROGRAM_ENV, program)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("{program} kept running with mismatched inherited sockets");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn dhcp4d_refuses_inherited_sockets_that_do_not_match_its_pools() {
    for (name, expected) in [
        (
            "lan9",
            "lan9: inherited socket for an unconfigured interface",
        ),
        ("lo", "lo: inherited socket: bound to 0.0.0.0:"),
        (
            "dhcp.lan9",
            "lan9: inherited socket for an unconfigured interface",
        ),
        ("dhcp.lo", "lo: inherited socket: bound to 0.0.0.0:"),
        (
            "arp.lo",
            "arp.lo: belongs to a helper (dhcp4arp, dhcp4net), not dhcp4d",
        ),
        (
            "netcfg",
            "netcfg: belongs to a helper (dhcp4arp, dhcp4net), not dhcp4d",
        ),
        (
            "arp-ipc",
            "arp-ipc: inherited ARP helper channel, but ARP probing is not enabled",
        ),
        (
            "control",
            "control: inherited management listener, but management is not enabled",
        ),
    ] {
        let out = launch(name);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{name}: {}", output::show(&out));
        assert!(stderr.contains(expected), "{name}: {stderr}");
    }
}

#[test]
fn the_arp_helper_refuses_sockets_it_does_not_use_or_lacks_one_it_needs() {
    for (name, expected) in [
        ("dhcp.lo", "dhcp.lo: belongs to dhcp4d, not the ARP helper"),
        ("control", "control: belongs to dhcp4d, not the ARP helper"),
        ("lo", "dhcp.lo: belongs to dhcp4d, not the ARP helper"),
        (
            "arp.lan9",
            "arp.lan9: inherited for an interface not allowed",
        ),
        ("arp-ipc", "arp.lo: not inherited"),
        ("arp.lo", "arp-ipc: not inherited"),
    ] {
        let out = launch_program("dhcp4arp", name);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{name}: {}", output::show(&out));
        assert!(stderr.contains(expected), "{name}: {stderr}");
    }
}

/// Run `program` as a user other than root.
fn unprivileged(program: &str) -> Command {
    use std::os::unix::process::CommandExt;

    const NOBODY: u32 = 65534;
    let mut cmd = Command::new(program);
    if rustix::process::geteuid().is_root() {
        cmd.uid(NOBODY).gid(NOBODY);
    }
    cmd
}

#[test]
fn without_root_the_arp_helper_and_dhcp4d_need_sockets_or_directories() {
    let out = unprivileged(ARP_HELPER_BIN)
        .args(["--pool", LO_POOL, "--arp-probe"])
        .env_remove("LISTEN_FDS")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{}", output::show(&out));
    assert!(
        stderr.contains("needs its sockets from a launcher"),
        "{stderr}"
    );

    let out = unprivileged(DHCPD_BIN)
        .args(["--pool", LO_POOL, "--arp-probe"])
        .env_remove("LISTEN_FDS")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{}", output::show(&out));
    assert!(
        stderr.contains("ARP probing needs the ARP helper's channel, inherited as arp-ipc"),
        "{stderr}"
    );

    let out = unprivileged(DHCPD_BIN)
        .args(["--pool", LO_POOL, "--control"])
        .env_remove("LISTEN_FDS")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{}", output::show(&out));
    assert!(
        stderr.contains("listening at /run/dhcp4d/control: /run/dhcp4d: No such file"),
        "{stderr}"
    );
}

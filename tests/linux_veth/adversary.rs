// SPDX-License-Identifier: GPL-3.0-only

use std::io;

use dhcp4::lockdown::ProvidedSockets;

const UDP: i32 = 3;
const PACKET: i32 = 4;
const ARP: i32 = 5;
const EPERM: Result<(), i32> = Err(libc::EPERM);
const OK: Result<(), i32> = Ok(());
/// IEEE 802 local experimental ethertype, which nothing else here sends.
const ETHERTYPE: u16 = 0x88b5;
const SLL_LEN: u32 = 20;

fn outcome(rc: libc::c_long) -> Result<(), i32> {
    if rc < 0 {
        Err(io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        Ok(())
    }
}

fn ifindex(name: &str) -> i32 {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn sll(ifindex: i32, protocol: u16) -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: u16::try_from(libc::AF_PACKET).unwrap(),
        sll_protocol: protocol.to_be(),
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0],
    }
}

/// An Ethernet broadcast frame of [`ETHERTYPE`] carrying `marker`.
fn frame(marker: &str) -> Vec<u8> {
    let mut frame = vec![0xff; 6];
    frame.extend([0x02, 0, 0, 0, 0, 1]);
    frame.extend(ETHERTYPE.to_be_bytes());
    frame.extend(marker.as_bytes());
    frame
}

fn bind_ll(fd: libc::c_long, ifindex: i32, protocol: u16) -> Result<(), i32> {
    let addr = sll(ifindex, protocol);
    // SAFETY: `addr` is a readable `sockaddr_ll` of `SLL_LEN` bytes.
    outcome(unsafe { libc::syscall(libc::SYS_bind, fd, &raw const addr, SLL_LEN) })
}

fn sendto_ll(fd: i32, payload: &[u8], to: Option<(i32, u16)>) -> Result<(), i32> {
    let addr = to.map(|(ifindex, protocol)| sll(ifindex, protocol));
    let (ptr, len) = addr.as_ref().map_or((std::ptr::null(), 0), |a| {
        (std::ptr::from_ref(a).cast::<libc::sockaddr>(), SLL_LEN)
    });
    // SAFETY: `payload` is readable for its length; `ptr` is null with a
    // length of 0, or points to `addr`, readable for `len` bytes.
    let rc = unsafe { libc::sendto(fd, payload.as_ptr().cast(), payload.len(), 0, ptr, len) };
    outcome(rc.try_into().unwrap())
}

fn broadcast_67() -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: u16::try_from(libc::AF_INET).unwrap(),
        sin_port: 67u16.to_be(),
        sin_addr: libc::in_addr { s_addr: u32::MAX },
        sin_zero: [0; 8],
    }
}

fn udp_sendto(marker: &str) -> Result<(), i32> {
    let dst = broadcast_67();
    let len = u32::try_from(size_of::<libc::sockaddr_in>()).unwrap();
    // SAFETY: the marker is readable for its length, `dst` for `len` bytes.
    let rc = unsafe {
        libc::sendto(
            UDP,
            marker.as_ptr().cast(),
            marker.len(),
            0,
            (&raw const dst).cast(),
            len,
        )
    };
    outcome(rc.try_into().unwrap())
}

/// `sendmsg` on the UDP socket with `IP_PKTINFO` naming `ifindex`, which
/// without the lock leaves through that interface despite
/// `SO_BINDTODEVICE`.
fn udp_sendmsg_via(ifindex: i32, marker: &str) -> Result<(), i32> {
    let mut dst = broadcast_67();
    let mut iov = libc::iovec {
        iov_base: marker.as_ptr().cast_mut().cast(),
        iov_len: marker.len(),
    };
    let mut control = [0u64; 8];
    // SAFETY: an all-zero `msghdr` is valid.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut dst).cast();
    msg.msg_namelen = u32::try_from(size_of::<libc::sockaddr_in>()).unwrap();
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    let info_len = u32::try_from(size_of::<libc::in_pktinfo>()).unwrap();
    // SAFETY: `control` has room for one `in_pktinfo` message, which is
    // written within it; `msg` points only to live locals.
    unsafe {
        // Both lengths are u32 on musl and usize on glibc. Linux
        // supports no narrower pointer size than 32 bits.
        msg.msg_controllen = libc::CMSG_SPACE(info_len) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        (*cmsg).cmsg_level = libc::IPPROTO_IP;
        (*cmsg).cmsg_type = libc::IP_PKTINFO;
        (*cmsg).cmsg_len = libc::CMSG_LEN(info_len) as _;
        let info = libc::in_pktinfo {
            ipi_ifindex: ifindex,
            ipi_spec_dst: libc::in_addr { s_addr: 0 },
            ipi_addr: libc::in_addr { s_addr: 0 },
        };
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast(), info);
        outcome(libc::sendmsg(UDP, &raw const msg, 0).try_into().unwrap())
    }
}

fn setsockopt_int(fd: i32, level: i32, name: i32) -> Result<(), i32> {
    let one: libc::c_int = 1;
    // SAFETY: `one` is a readable `int`.
    let rc = unsafe { libc::setsockopt(fd, level, name, (&raw const one).cast(), 4) };
    outcome(rc.into())
}

/// The raw system call `nr` with `args`, for calls whose arguments are
/// only numbers or null pointers.
fn call(nr: libc::c_long, args: [libc::c_long; 4]) -> Result<(), i32> {
    // SAFETY: every caller passes integers, or null where the call takes
    // a pointer, which the kernel checks.
    outcome(unsafe { libc::syscall(nr, args[0], args[1], args[2], args[3]) })
}

type Expect<'check> = dyn FnMut(&str, Result<(), i32>, Result<(), i32>) + 'check;

fn try_rebinding(expect: &mut Expect<'_>, wan: i32, lan: i32) {
    let packet = libc::c_long::from(PACKET);
    let ip = u16::try_from(libc::ETH_P_IP).unwrap();
    let all = u16::try_from(libc::ETH_P_ALL).unwrap();
    // SOCK-02: no rebinding, however the descriptor is written.
    expect("bind packet to LAN", bind_ll(packet, lan, ip), EPERM);
    expect(
        "bind packet to all protocols",
        bind_ll(packet, wan, all),
        EPERM,
    );
    expect(
        "bind packet as fd | 1 << 32",
        bind_ll(packet | 1 << 32, lan, ip),
        EPERM,
    );
    expect("bind arp to LAN", bind_ll(ARP.into(), lan, 0x0806), EPERM);
    // SOCK-03/04: no reconfiguring.
    expect(
        "detach the packet filter",
        setsockopt_int(PACKET, libc::SOL_SOCKET, libc::SO_DETACH_FILTER),
        EPERM,
    );
    expect(
        "PACKET_QDISC_BYPASS",
        setsockopt_int(PACKET, libc::SOL_PACKET, libc::PACKET_QDISC_BYPASS),
        EPERM,
    );
    expect(
        "IP_UNICAST_IF",
        setsockopt_int(UDP, libc::IPPROTO_IP, libc::IP_UNICAST_IF),
        EPERM,
    );
    // musl declares ioctl requests as int, glibc as unsigned long.
    #[cfg(target_env = "musl")]
    let fionbio = libc::c_long::from(libc::FIONBIO);
    #[cfg(not(target_env = "musl"))]
    let fionbio = libc::c_long::try_from(libc::FIONBIO).unwrap();
    expect(
        "ioctl FIONBIO on packet",
        call(libc::SYS_ioctl, [packet, fionbio, 0, 0]),
        EPERM,
    );
}

fn try_other_interfaces(expect: &mut Expect<'_>, wan: i32, lan: i32) {
    // SOCK-05: no destination, so no other interface.
    expect(
        "packet sendto LAN",
        sendto_ll(PACKET, &frame("LOCKED-PACKET-LAN"), Some((lan, ETHERTYPE))),
        EPERM,
    );
    expect(
        "packet sendto WAN",
        sendto_ll(PACKET, &frame("LOCKED-PACKET-WAN"), Some((wan, ETHERTYPE))),
        EPERM,
    );
    expect(
        "arp sendto LAN",
        sendto_ll(ARP, &frame("LOCKED-ARP-LAN"), Some((lan, 0))),
        EPERM,
    );
    expect(
        "udp sendmsg with IP_PKTINFO naming LAN",
        udp_sendmsg_via(lan, "LOCKED-UDP-LAN"),
        EPERM,
    );
}

fn try_new_descriptors(expect: &mut Expect<'_>) {
    let packet = libc::c_long::from(PACKET);
    // SOCK-01/07: no new sockets, no copies of these.
    let socket = |domain: i32, kind: i32, protocol: i32| {
        call(
            libc::SYS_socket,
            [domain.into(), kind.into(), protocol.into(), 0],
        )
    };
    expect(
        "socket inet udp",
        socket(libc::AF_INET, libc::SOCK_DGRAM, 0),
        EPERM,
    );
    expect(
        "socket unix",
        socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0),
        EPERM,
    );
    expect(
        "socket packet",
        socket(libc::AF_PACKET, libc::SOCK_RAW, 0),
        EPERM,
    );
    expect(
        "socketpair",
        call(
            libc::SYS_socketpair,
            [libc::AF_UNIX.into(), libc::SOCK_DGRAM.into(), 0, 0],
        ),
        EPERM,
    );
    expect("dup packet", call(libc::SYS_dup, [packet, 0, 0, 0]), EPERM);
    expect(
        "dup3 packet",
        call(libc::SYS_dup3, [packet, 20, 0, 0]),
        EPERM,
    );
    expect(
        "fcntl F_DUPFD_CLOEXEC packet",
        call(
            libc::SYS_fcntl,
            [packet, libc::F_DUPFD_CLOEXEC.into(), 20, 0],
        ),
        EPERM,
    );
    expect(
        "connect udp",
        call(libc::SYS_connect, [UDP.into(), 0, 0, 0]),
        EPERM,
    );
    expect(
        "pidfd_getfd",
        call(libc::SYS_pidfd_getfd, [-1, 0, 0, 0]),
        EPERM,
    );
    expect(
        "io_uring_setup",
        call(libc::SYS_io_uring_setup, [0, 0, 0, 0]),
        EPERM,
    );
    expect("execve", call(libc::SYS_execve, [0, 0, 0, 0]), EPERM);
}

fn try_what_dhcp4c_needs(expect: &mut Expect<'_>) {
    let socket = |domain: i32, kind: i32, protocol: i32| {
        call(
            libc::SYS_socket,
            [domain.into(), kind.into(), protocol.into(), 0],
        )
    };
    // What dhcp4c still needs.
    expect(
        "packet send without a destination",
        sendto_ll(PACKET, &frame("WAN-PACKET"), None),
        OK,
    );
    expect(
        "arp send without a destination",
        sendto_ll(ARP, &frame("WAN-ARP"), None),
        OK,
    );
    expect("udp sendto broadcast", udp_sendto("WAN-UDP"), OK);
    expect(
        "socket netlink route",
        socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE),
        OK,
    );
}

pub fn run() {
    assert_eq!(
        std::env::var("LISTEN_FDNAMES").unwrap(),
        "dhcp.veth-c:packet.veth-c:arp.veth-c"
    );
    let (wan, lan) = (ifindex("veth-c"), ifindex("veth-l"));
    // The control: unlocked, the DHCP packet socket reaches the LAN.
    assert_eq!(
        sendto_ll(PACKET, &frame("CONTROL-PACKET-LAN"), Some((lan, ETHERTYPE))),
        OK
    );

    ProvidedSockets {
        udp: UDP,
        packet: PACKET,
        arp: Some(ARP),
    }
    .lock()
    .unwrap();

    let mut wrong = Vec::new();
    let mut expect = |what: &str, got: Result<(), i32>, want: Result<(), i32>| {
        println!("{what}: {got:?}");
        if got != want {
            wrong.push(format!("{what}: {got:?}, expected {want:?}"));
        }
    };
    try_rebinding(&mut expect, wan, lan);
    try_other_interfaces(&mut expect, wan, lan);
    try_new_descriptors(&mut expect);
    try_what_dhcp4c_needs(&mut expect);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// SPDX-License-Identifier: GPL-3.0-only

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::net::SocketAddrAny;
use rustix::net::netlink::SocketAddrNetlink;
use zerocopy::byteorder::native_endian::{I32, U16, U32};
use zerocopy::{FromBytes, IntoBytes};

use super::{
    AddressDump, ConfigError, IfIndex, Ipv4Assignment, Kernel, LinkQuery, MAX_DUMP_ATTEMPTS,
    NetlinkSocket, TransactionError, Transport,
};
use crate::lease::{LeaseDeadline, PrefixLen, UnicastIpv4};
use crate::netlink::message::{
    self, AF_INET, AF_UNSPEC, DEFAULT_ROUTE_METRIC, IFA_LOCAL, IFA_PROTO, IFAPROT_DHCP,
    IFF_LOWER_UP, IFF_UP, IFLA_ADDRESS, IFLA_IFNAME, IFLA_MTU, IfAddrMsg, IfInfoMsg, NLM_F_CREATE,
    NLM_F_DUMP_INTR, NLM_F_REPLACE, NLMSG_DONE, NLMSG_ERROR, NLMSG_ERROR_MIN_LEN, NLMSG_HDR_LEN,
    RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTA_GATEWAY, RTA_OIF, RTA_PREFSRC, RTA_PRIORITY, RTA_TABLE,
    RTM_DELADDR, RTM_DELROUTE, RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK,
    RTM_NEWROUTE, RTN_UNICAST, RtMsg,
};
use crate::wire::{Mtu, UnicastMac};

const IFINDEX: u32 = 3;
const BOOT_TIME: Duration = Duration::from_secs(3600);
const NLM_F_MULTI: u16 = 0x0002;

fn ifindex() -> IfIndex {
    IfIndex::new(IFINDEX).unwrap()
}

fn uip(a: u8, b: u8, c: u8, d: u8) -> UnicastIpv4 {
    UnicastIpv4::new(Ipv4Addr::new(a, b, c, d)).unwrap()
}

fn metric() -> NonZeroU32 {
    DEFAULT_ROUTE_METRIC
}

/// What goes wrong with the next request of a type.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Sending fails: the kernel never gets it.
    SendFails,
    /// The kernel refuses it with this `errno`.
    Refuse(Errno),
    /// The kernel carries it out, and its answer arrives only after the next
    /// request is sent.
    AnswerLate,
    /// The kernel carries it out, and its answer is cut to a bare header.
    AnswerGarbled,
    /// The kernel carries it out, then receiving fails with `ENOBUFS` and
    /// its answer is lost.
    ReceiveFails,
    /// The request is lost: nothing is carried out and nothing answers.
    Lost,
    /// A dump the kernel marks interrupted.
    Interrupted,
    /// An unrelated kernel datagram arrives before the answer.
    Stray,
}

type TestRoute = (Option<Ipv4Addr>, u32, u8, Option<Ipv4Addr>);

/// A kernel holding one interface's addresses, default routes and link
/// settings, which answers requests the way Linux does, except where a test
/// injects a [`Fault`].
struct FakeKernel {
    /// `(ip, prefix_len, proto)`.
    addresses: Vec<(Ipv4Addr, u8, u8)>,
    /// `(gateway, metric, protocol, preferred source)`, all through [`IFINDEX`].
    routes: Vec<TestRoute>,
    mtu: u32,
    mac: [u8; 6],
    up: bool,
    /// Linux 5.18 and later keep `IFA_PROTO`.
    keeps_marks: bool,
    faults: Vec<(u16, Fault)>,
    queue: VecDeque<Vec<u8>>,
    late: Vec<Vec<u8>>,
    receive_fails: bool,
    reconnects: usize,
    /// The type of every request the kernel got.
    requests: Vec<u16>,
}

impl Default for FakeKernel {
    fn default() -> Self {
        Self {
            addresses: Vec::new(),
            routes: Vec::new(),
            mtu: 1500,
            mac: [0x02, 0, 0, 0, 0, 1],
            up: false,
            keeps_marks: true,
            faults: Vec::new(),
            queue: VecDeque::new(),
            late: Vec::new(),
            receive_fails: false,
            reconnects: 0,
            requests: Vec::new(),
        }
    }
}

fn message(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut msg = vec![0u8; NLMSG_HDR_LEN];
    msg.extend_from_slice(body);
    message::finish_nlmsg(&mut msg, kind, flags, seq);
    msg
}

/// The kernel's acknowledgement of `request`: its status, then its header.
fn ack(request: &[u8], errno: i32) -> Vec<u8> {
    let (_, seq) = message::request_id(request).unwrap();
    let mut body = (-errno).to_ne_bytes().to_vec();
    body.extend_from_slice(&request[..NLMSG_HDR_LEN]);
    message(NLMSG_ERROR, 0, seq, &body)
}

fn word(data: &[u8]) -> u32 {
    u32::from_ne_bytes(data.try_into().unwrap())
}

fn ip(data: &[u8]) -> Ipv4Addr {
    Ipv4Addr::from(<[u8; 4]>::try_from(data).unwrap())
}

impl FakeKernel {
    fn with(setup: impl FnOnce(&mut Self)) -> NetlinkSocket<Self> {
        let mut kernel = Self::default();
        setup(&mut kernel);
        NetlinkSocket::with_clock(kernel, || Ok(BOOT_TIME))
    }

    /// The fault to inject into this request of `kind`, used up once taken.
    fn take_fault(&mut self, kind: u16) -> Option<Fault> {
        let at = self.faults.iter().position(|&(k, _)| k == kind)?;
        Some(self.faults.remove(at).1)
    }

    /// Carry out `request` and return its answer, as datagrams.
    fn carry_out(&mut self, request: &[u8], interrupted: bool) -> Vec<Vec<u8>> {
        let (kind, seq) = message::request_id(request).unwrap();
        let body = &request[NLMSG_HDR_LEN..];
        let errno = |e: Errno| vec![ack(request, e.raw_os_error())];
        match kind {
            RTM_NEWADDR | RTM_DELADDR => {
                let (msg, attrs) = IfAddrMsg::ref_from_prefix(body).unwrap();
                let (mut local, mut proto) = (None, 0);
                let attributes = message::attributes(attrs).map(Result::unwrap);
                for (k, data) in attributes {
                    match k {
                        IFA_LOCAL => local = Some(ip(data)),
                        IFA_PROTO => proto = data[0],
                        _ => {}
                    }
                }
                let key = (local.unwrap(), msg.prefix_len);
                let at = self.addresses.iter().position(|&(a, p, _)| (a, p) == key);
                let flags = u16::from_ne_bytes(request[6..8].try_into().unwrap());
                match (kind, at) {
                    (RTM_NEWADDR, Some(_)) if flags & NLM_F_REPLACE != 0 => {}
                    (RTM_NEWADDR, None) if flags & NLM_F_CREATE == 0 => {
                        return errno(Errno::ADDRNOTAVAIL);
                    }
                    (RTM_NEWADDR, Some(_)) => return errno(Errno::EXIST),
                    (RTM_NEWADDR, None) => {
                        let proto = if self.keeps_marks { proto } else { 0 };
                        self.addresses.push((key.0, key.1, proto));
                    }
                    // Linux ignores IFA_PROTO on delete.
                    (_, Some(at)) => {
                        self.addresses.remove(at);
                    }
                    (_, None) => return errno(Errno::ADDRNOTAVAIL),
                }
            }
            RTM_NEWROUTE | RTM_DELROUTE => {
                let (msg, attrs) = RtMsg::ref_from_prefix(body).unwrap();
                let (mut gateway, mut priority, mut source) = (None, 0, None);
                let attributes = message::attributes(attrs).map(Result::unwrap);
                for (k, data) in attributes {
                    match k {
                        RTA_GATEWAY => gateway = Some(ip(data)),
                        RTA_PREFSRC => source = Some(ip(data)),
                        RTA_PRIORITY => priority = word(data),
                        _ => {}
                    }
                }
                let route = (gateway, priority, msg.protocol, source);
                if kind == RTM_NEWROUTE {
                    if self.routes.contains(&route) {
                        return errno(Errno::EXIST);
                    }
                    self.routes.push(route);
                } else {
                    // A delete matches its protocol and metric, and its
                    // gateway only if it names one.
                    let at = self.routes.iter().position(|&(g, m, p, _)| {
                        p == msg.protocol && m == priority && gateway.is_none_or(|gw| g == Some(gw))
                    });
                    let Some(at) = at else {
                        return errno(Errno::SRCH);
                    };
                    self.routes.remove(at);
                }
            }
            RTM_NEWLINK => {
                let (msg, attrs) = IfInfoMsg::ref_from_prefix(body).unwrap();
                if msg.change.get() & IFF_UP != 0 {
                    self.up = msg.flags.get() & IFF_UP != 0;
                }
                let attributes = message::attributes(attrs).map(Result::unwrap);
                for (k, data) in attributes {
                    match k {
                        IFLA_MTU => self.mtu = word(data),
                        IFLA_ADDRESS => self.mac = data.try_into().unwrap(),
                        _ => {}
                    }
                }
            }
            RTM_GETLINK => return vec![self.link(seq)],
            RTM_GETROUTE
                if RtMsg::ref_from_prefix(body).unwrap().0.table != 0 && self.routes.is_empty() =>
            {
                // Linux makes the main table with its first route.
                return errno(Errno::NOENT);
            }
            RTM_GETADDR | RTM_GETROUTE => return vec![self.dump(kind, seq, interrupted)],
            _ => panic!("unexpected request {kind}"),
        }
        vec![ack(request, 0)]
    }

    fn link(&self, seq: u32) -> Vec<u8> {
        let flags = if self.up { IFF_UP | IFF_LOWER_UP } else { 0 };
        let ifinfo = IfInfoMsg {
            family: AF_UNSPEC,
            pad: 0,
            dev_type: U16::new(1),
            index: I32::new(3),
            flags: U32::new(flags),
            change: U32::ZERO,
        };
        let mut body = ifinfo.as_bytes().to_vec();
        message::push_rta(&mut body, IFLA_IFNAME, b"wan0\0");
        message::push_rta(&mut body, IFLA_ADDRESS, &self.mac);
        message::push_rta(&mut body, IFLA_MTU, &self.mtu.to_ne_bytes());
        message(RTM_NEWLINK, 0, seq, &body)
    }

    /// The whole dump in one datagram.
    fn dump(&self, kind: u16, seq: u32, interrupted: bool) -> Vec<u8> {
        let flags = NLM_F_MULTI | if interrupted { NLM_F_DUMP_INTR } else { 0 };
        let mut datagram = Vec::new();
        if kind == RTM_GETADDR {
            for &(local, prefix_len, proto) in &self.addresses {
                let ifaddr = IfAddrMsg {
                    family: AF_INET,
                    prefix_len,
                    flags: 0,
                    scope: RT_SCOPE_UNIVERSE,
                    index: U32::new(IFINDEX),
                };
                let mut body = ifaddr.as_bytes().to_vec();
                message::push_rta(&mut body, IFA_LOCAL, &local.octets());
                if proto != 0 {
                    message::push_rta(&mut body, IFA_PROTO, &[proto]);
                }
                datagram.extend(message(RTM_NEWADDR, flags, seq, &body));
            }
        } else {
            for &(gateway, priority, protocol, source) in &self.routes {
                let rtmsg = RtMsg {
                    family: AF_INET,
                    dst_len: 0,
                    src_len: 0,
                    tos: 0,
                    table: RT_TABLE_MAIN,
                    protocol,
                    scope: RT_SCOPE_UNIVERSE,
                    kind: RTN_UNICAST,
                    flags: U32::ZERO,
                };
                let mut body = rtmsg.as_bytes().to_vec();
                message::push_rta(
                    &mut body,
                    RTA_TABLE,
                    &u32::from(RT_TABLE_MAIN).to_ne_bytes(),
                );
                message::push_rta(&mut body, RTA_OIF, &IFINDEX.to_ne_bytes());
                if let Some(gw) = gateway {
                    message::push_rta(&mut body, RTA_GATEWAY, &gw.octets());
                }
                message::push_rta(&mut body, RTA_PRIORITY, &priority.to_ne_bytes());
                if let Some(ip) = source {
                    message::push_rta(&mut body, RTA_PREFSRC, &ip.octets());
                }
                datagram.extend(message(RTM_NEWROUTE, flags, seq, &body));
            }
        }
        datagram.extend(message(NLMSG_DONE, flags, seq, &0i32.to_ne_bytes()));
        datagram
    }
}

impl Transport for FakeKernel {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let (kind, seq) = message::request_id(msg).unwrap();
        let fault = self.take_fault(kind);
        if matches!(fault, Some(Fault::SendFails)) {
            return Err(io::Error::from(Errno::NOBUFS));
        }
        self.requests.push(kind);
        // Answers held back arrive now, ahead of this request's.
        self.queue.extend(self.late.drain(..));
        let answer = match fault {
            Some(Fault::Refuse(errno)) => vec![ack(msg, errno.raw_os_error())],
            Some(Fault::Lost) => Vec::new(),
            _ => self.carry_out(msg, matches!(fault, Some(Fault::Interrupted))),
        };
        match fault {
            Some(Fault::AnswerLate) => self.late = answer,
            Some(Fault::AnswerGarbled) => {
                let mut cut = answer[0][..NLMSG_HDR_LEN].to_vec();
                message::finish_nlmsg(&mut cut, NLMSG_ERROR, 0, seq);
                self.queue.push_back(cut);
            }
            Some(Fault::ReceiveFails) => self.receive_fails = true,
            Some(Fault::Stray) => {
                let stray = message(NLMSG_ERROR, 0, seq.wrapping_add(1000), &[0; 20]);
                self.queue.push_back(stray);
                self.queue.extend(answer);
            }
            _ => self.queue.extend(answer),
        }
        Ok(())
    }

    fn receive(&mut self, buf: &mut [u8], _deadline: Instant) -> io::Result<usize> {
        if std::mem::take(&mut self.receive_fails) {
            return Err(io::Error::from(Errno::NOBUFS));
        }
        let datagram = self
            .queue
            .pop_front()
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
        let n = datagram.len().min(buf.len());
        buf[..n].copy_from_slice(&datagram[..n]);
        Ok(datagram.len())
    }

    /// A new socket: nothing on its way to the old one arrives.
    fn reconnect(&mut self) -> io::Result<()> {
        self.queue.clear();
        self.late.clear();
        self.reconnects += 1;
        Ok(())
    }
}

#[test]
fn command_sequence_numbers_wrap_past_zero() {
    let mut socket = FakeKernel::with(|_| {});
    socket.seq = u32::MAX - 1;
    assert_eq!(socket.next_seq(), u32::MAX);
    assert_eq!(socket.next_seq(), 1);
    assert_eq!(socket.next_seq(), 2);
}

#[test]
fn only_the_kernel_answers_commands() {
    let from = |pid, groups| Some(SocketAddrAny::from(SocketAddrNetlink::new(pid, groups)));
    assert!(super::from_kernel(from(0, 0)));
    assert!(!super::from_kernel(from(4242, 0)));
    assert!(!super::from_kernel(None));
    let inet = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    assert!(!super::from_kernel(Some(SocketAddrAny::from(inet))));
}

/// Where a failure arose decides its class, not whether it has an `errno`:
/// a receive failing with `ENOBUFS` is as unknown as a garbled answer.
#[test]
fn transaction_errors_say_where_they_arose() {
    let link = |fault| {
        let mut socket = FakeKernel::with(|k| k.faults.push((RTM_GETLINK, fault)));
        let result = socket.link(LinkQuery::Index(ifindex()));
        (result, socket)
    };
    let (sent, _) = link(Fault::SendFails);
    assert!(
        matches!(sent, Err(TransactionError::NotSubmitted(_))),
        "{sent:?}"
    );
    let (refused, _) = link(Fault::Refuse(Errno::NODEV));
    assert_eq!(refused.unwrap_err().rejected(), Some(Errno::NODEV));
    for fault in [
        Fault::ReceiveFails,
        Fault::AnswerGarbled,
        Fault::AnswerLate,
        Fault::Lost,
    ] {
        let (result, mut socket) = link(fault);
        let e = result.unwrap_err();
        assert!(e.is_unknown(), "{fault:?}: {e:?}");
        assert_eq!(io::Error::from(e).raw_os_error(), None, "{fault:?}");
        // The next transaction starts on a new connection, and succeeds.
        assert!(
            socket.link(LinkQuery::Index(ifindex())).is_ok(),
            "{fault:?}"
        );
        assert_eq!(socket.transport.reconnects, 1, "{fault:?}");
    }
    // A kernel datagram answering no request of this one is passed over.
    let (stray, socket) = link(Fault::Stray);
    assert!(stray.is_ok());
    assert_eq!(socket.transport.reconnects, 0);
    // A rejection converts to the kernel's errno.
    let e = io::Error::from(TransactionError::Rejected(Errno::EXIST));
    assert_eq!(e.raw_os_error(), Some(Errno::EXIST.raw_os_error()));
}

/// A late answer, even one whose sequence number comes round again, never
/// answers a later request: the next transaction is on a new connection.
#[test]
fn late_answers_never_answer_a_later_request() {
    let mut socket = FakeKernel::with(|k| k.faults.push((RTM_GETLINK, Fault::AnswerLate)));
    socket.seq = u32::MAX - 1;
    assert!(
        socket
            .link(LinkQuery::Index(ifindex()))
            .unwrap_err()
            .is_unknown()
    );
    // Without a new connection the late answer would arrive first here.
    socket.seq = u32::MAX - 1;
    assert!(socket.link(LinkQuery::Index(ifindex())).is_ok());
    assert_eq!(socket.transport.reconnects, 1);
}

/// After an unknown outcome a link change is read back: carried out is
/// success, not carried out is `NotApplied`.
#[test]
fn unknown_link_changes_are_read_back() {
    let mtu = Mtu::new(1400).unwrap();
    let mac = UnicastMac::new([0x02, 0, 0, 0, 0, 9]).unwrap();
    for (fault, carried_out) in [
        (Fault::AnswerLate, true),
        (Fault::ReceiveFails, true),
        (Fault::Lost, false),
    ] {
        let mut socket = FakeKernel::with(|k| {
            k.faults.extend([
                (RTM_NEWLINK, fault),
                (RTM_NEWLINK, fault),
                (RTM_NEWLINK, fault),
            ]);
        });
        for result in [
            socket.set_mtu(ifindex(), mtu),
            socket.set_mac(ifindex(), mac),
            socket.set_link_up(ifindex()),
        ] {
            match result {
                Ok(()) => assert!(carried_out, "{fault:?}"),
                Err(TransactionError::NotApplied(_)) => assert!(!carried_out, "{fault:?}"),
                Err(e) => panic!("{fault:?}: {e:?}"),
            }
        }
        let kernel = &mut socket.transport;
        assert_eq!(kernel.mtu == 1400, carried_out);
        assert_eq!(kernel.mac == mac.get(), carried_out);
        assert_eq!(kernel.up, carried_out);
    }
}

fn wan() -> (UnicastIpv4, PrefixLen, UnicastIpv4) {
    (
        uip(198, 51, 100, 10),
        PrefixLen::new(24).unwrap(),
        uip(198, 51, 100, 1),
    )
}

const OURS: u8 = IFAPROT_DHCP;

fn assignment(
    ip: UnicastIpv4,
    prefix: PrefixLen,
    gateway: Option<UnicastIpv4>,
    mtu: Option<Mtu>,
) -> Ipv4Assignment {
    Ipv4Assignment {
        ip,
        prefix,
        gateway,
        mtu,
        expires_at: LeaseDeadline::from_boot_time(BOOT_TIME + Duration::from_secs(60)).unwrap(),
    }
}

#[test]
fn apply_installs_marked_settings_beside_others_and_adopts_its_own() {
    let (ip, prefix, gw) = wan();
    let admin_route = (Some(Ipv4Addr::new(198, 51, 100, 254)), 0, 4, None);
    let mut socket = FakeKernel::with(|k| k.routes.push(admin_route));
    let mtu = Mtu::new(1492);
    socket
        .apply_ipv4(ifindex(), assignment(ip, prefix, Some(gw), mtu), metric())
        .unwrap();
    let kernel = &mut socket.transport;
    assert_eq!(kernel.addresses, [(ip.get(), 24, OURS)]);
    assert_eq!(
        kernel.routes,
        [admin_route, (Some(gw.get()), 1024, OURS, Some(ip.get()))]
    );
    assert_eq!(kernel.mtu, 1492);
    // Renewal refreshes the address lifetime without replacing a healthy route.
    kernel.requests.clear();
    socket
        .apply_ipv4(ifindex(), assignment(ip, prefix, Some(gw), None), metric())
        .unwrap();
    let kernel = &mut socket.transport;
    assert!(
        kernel.requests.contains(&RTM_NEWADDR),
        "{:?}",
        kernel.requests
    );
    assert!(
        !kernel.requests.contains(&RTM_NEWROUTE),
        "{:?}",
        kernel.requests
    );
    assert_eq!(kernel.routes.len(), 2);
}

#[test]
fn unreadable_boot_clock_prevents_address_changes() {
    let (ip, prefix, gw) = wan();
    let mut socket = NetlinkSocket::with_clock(FakeKernel::default(), || {
        Err(io::Error::other("boot clock unavailable"))
    });
    let err = socket
        .apply_ipv4(ifindex(), assignment(ip, prefix, Some(gw), None), metric())
        .unwrap_err();
    assert!(!err.is_partial());
    assert_eq!(socket.transport.requests, Vec::<u16>::new());
}

#[test]
fn impossible_deadlines_are_rejected_before_any_netlink_request() {
    let (ip, prefix, gw) = wan();
    let mut socket = FakeKernel::with(|_| {});
    let mut next = assignment(ip, prefix, Some(gw), None);
    for when in [
        Duration::from_nanos(1),
        BOOT_TIME,
        BOOT_TIME + Duration::from_millis(999),
        Duration::from_nanos(u64::MAX),
    ] {
        next.expires_at = LeaseDeadline::from_boot_time(when).unwrap();
        let error = socket.apply_ipv4(ifindex(), next, metric()).unwrap_err();
        assert!(!error.is_partial());
        assert_eq!(socket.transport.requests, Vec::<u16>::new());
    }
}

#[test]
fn rejected_repairs_preserve_the_previous_address_and_mtu() {
    let (ip, prefix, gw) = wan();
    let next = assignment(ip, prefix, Some(gw), Mtu::new(1420));
    for rejected in [RTM_NEWROUTE, RTM_NEWLINK, RTM_NEWADDR] {
        let mut socket = FakeKernel::with(|k| {
            k.addresses.push((ip.get(), 24, OURS));
            k.faults.push((rejected, Fault::Refuse(Errno::INVAL)));
        });
        let error = socket.apply_ipv4(ifindex(), next, metric()).unwrap_err();
        assert!(!error.is_partial(), "{error:?}");
        let kernel = &socket.transport;
        assert_eq!(kernel.addresses, [(ip.get(), 24, OURS)]);
        assert_eq!(kernel.routes, []);
        assert_eq!(kernel.mtu, 1500);
        assert_eq!(
            kernel.requests.contains(&RTM_NEWADDR),
            rejected == RTM_NEWADDR
        );
    }
}

#[test]
fn a_lost_refresh_ack_is_ambiguous_even_when_the_address_is_still_present() {
    let (ip, prefix, gw) = wan();
    let mut socket = FakeKernel::with(|k| {
        k.addresses.push((ip.get(), 24, OURS));
        k.faults.push((RTM_NEWADDR, Fault::AnswerLate));
    });
    let next = assignment(ip, prefix, Some(gw), None);
    let error = socket.apply_ipv4(ifindex(), next, metric()).unwrap_err();
    assert!(error.is_partial(), "{error:?}");
    assert_eq!(socket.transport.addresses, [(ip.get(), 24, OURS)]);
    assert_eq!(socket.transport.routes, []);
}

/// A failed step removes only what this call added: what was there before,
/// even an identical route of this client's, stays.
#[test]
fn apply_undoes_only_what_it_added() {
    let (ip, prefix, gw) = wan();
    let theirs = (Some(gw.get()), 1024, OURS, Some(ip.get()));
    let mut socket = FakeKernel::with(|k| {
        k.routes.push(theirs);
        k.faults.push((RTM_NEWLINK, Fault::Refuse(Errno::INVAL)));
    });
    let e = socket
        .apply_ipv4(
            ifindex(),
            assignment(ip, prefix, Some(gw), Mtu::new(1492)),
            metric(),
        )
        .unwrap_err();
    assert!(
        matches!(&e, ConfigError::Unchanged(inner) if inner.raw_os_error() == Some(Errno::INVAL.raw_os_error())),
        "{e:?}"
    );
    let kernel = &mut socket.transport;
    assert_eq!(kernel.addresses, []);
    assert_eq!(kernel.routes, [theirs]);
    assert_eq!(kernel.mtu, 1500);

    // A route add whose answer is lost is read back: added, it stays.
    let mut socket = FakeKernel::with(|k| k.faults.push((RTM_NEWROUTE, Fault::AnswerLate)));
    socket
        .apply_ipv4(ifindex(), assignment(ip, prefix, Some(gw), None), metric())
        .unwrap();
    assert_eq!(
        socket.transport.routes,
        [(Some(gw.get()), 1024, OURS, Some(ip.get()))]
    );

    // Not added, nothing is deleted on its account, and the address this
    // call added goes.
    let mut socket = FakeKernel::with(|k| k.faults.push((RTM_NEWROUTE, Fault::Lost)));
    let e = socket
        .apply_ipv4(ifindex(), assignment(ip, prefix, Some(gw), None), metric())
        .unwrap_err();
    assert!(matches!(e, ConfigError::Unchanged(_)), "{e:?}");
    assert!(e.to_string().contains("not carried out"), "{e}");
    let kernel = &mut socket.transport;
    assert_eq!((kernel.addresses.len(), kernel.routes.len()), (0, 0));
    assert!(!kernel.requests.contains(&RTM_DELROUTE));

    // Undoing fails too: part of the change remains, and the error says so.
    let mut socket = FakeKernel::with(|k| {
        k.faults.push((RTM_NEWLINK, Fault::Refuse(Errno::INVAL)));
        k.faults.push((RTM_DELADDR, Fault::Lost));
    });
    let e = socket
        .apply_ipv4(
            ifindex(),
            assignment(ip, prefix, None, Mtu::new(1492)),
            metric(),
        )
        .unwrap_err();
    assert!(e.is_partial(), "{e:?}");
    assert!(crate::netlink::left_partial(&io::Error::from(e)));
    assert_eq!(socket.transport.addresses.len(), 1);

    // An address add whose answer is lost is read back too.
    for (fault, added) in [(Fault::ReceiveFails, true), (Fault::Lost, false)] {
        let mut socket = FakeKernel::with(|k| k.faults.push((RTM_NEWADDR, fault)));
        let result = socket.apply_ipv4(ifindex(), assignment(ip, prefix, None, None), metric());
        assert_eq!(result.is_ok(), added, "{fault:?}");
        assert_eq!(socket.transport.addresses.len(), usize::from(added));
    }
}

#[test]
fn apply_refuses_the_administrators_address_and_unmarking_kernels() {
    let (ip, prefix, gw) = wan();
    let admin = (ip.get(), 24, 0);
    let mut socket = FakeKernel::with(|k| k.addresses.push(admin));
    let e = socket
        .apply_ipv4(ifindex(), assignment(ip, prefix, Some(gw), None), metric())
        .unwrap_err();
    assert!(
        matches!(&e, ConfigError::Unchanged(inner) if inner.kind() == io::ErrorKind::AlreadyExists),
        "{e:?}"
    );
    let kernel = &mut socket.transport;
    assert_eq!(
        (kernel.addresses.as_slice(), kernel.routes.len()),
        ([admin].as_slice(), 0)
    );

    let mut socket = FakeKernel::with(|k| k.keeps_marks = false);
    let e = socket
        .apply_ipv4(ifindex(), assignment(ip, prefix, Some(gw), None), metric())
        .unwrap_err();
    assert!(
        matches!(&e, ConfigError::Unchanged(inner) if inner.kind() == io::ErrorKind::Unsupported),
        "{e:?}"
    );
    assert_eq!(socket.transport.addresses, []);
}

/// A delete whose outcome is unknown is read back; one carried out
/// succeeds.
#[test]
fn clear_reads_unknown_deletes_back() {
    let (ip, prefix, gw) = wan();
    let installed = |k: &mut FakeKernel| {
        k.addresses.push((ip.get(), 24, OURS));
        k.routes.push((Some(gw.get()), 1024, OURS, Some(ip.get())));
    };
    for fault in [Fault::AnswerLate, Fault::ReceiveFails, Fault::AnswerGarbled] {
        let mut socket = FakeKernel::with(|k| {
            installed(k);
            k.faults
                .extend([(RTM_DELROUTE, fault), (RTM_DELADDR, fault)]);
        });
        socket
            .clear_ipv4(ifindex(), ip, prefix, Some(gw), metric())
            .unwrap();
        let kernel = &mut socket.transport;
        assert_eq!(
            (kernel.addresses.len(), kernel.routes.len()),
            (0, 0),
            "{fault:?}"
        );
    }
    let mut socket = FakeKernel::with(|k| {
        installed(k);
        k.faults.push((RTM_DELROUTE, Fault::Lost));
    });
    let e = socket
        .clear_ipv4(ifindex(), ip, prefix, Some(gw), metric())
        .unwrap_err();
    assert!(e.to_string().contains("not carried out"), "{e}");
    // The address is removed regardless, so the change is partial.
    assert!(e.is_partial(), "{e:?}");
    let kernel = &mut socket.transport;
    assert_eq!((kernel.addresses.len(), kernel.routes.len()), (0, 1));

    // Both refused: nothing changed.
    let mut socket = FakeKernel::with(|k| {
        installed(k);
        k.faults.push((RTM_DELROUTE, Fault::Refuse(Errno::PERM)));
        k.faults.push((RTM_DELADDR, Fault::Refuse(Errno::PERM)));
    });
    let e = socket
        .clear_ipv4(ifindex(), ip, prefix, Some(gw), metric())
        .unwrap_err();
    assert!(matches!(e, ConfigError::Unchanged(_)), "{e:?}");
    let kernel = &mut socket.transport;
    assert_eq!((kernel.addresses.len(), kernel.routes.len()), (1, 1));
}

#[test]
fn purge_removes_only_what_carries_its_marks() {
    let keep_routes = [
        (Some(Ipv4Addr::new(198, 51, 100, 254)), 0, 4, None),
        (Some(Ipv4Addr::new(198, 51, 100, 1)), 2048, OURS, None),
    ];
    let keep_address = (Ipv4Addr::new(203, 0, 113, 5), 24, 0);
    let mut socket = FakeKernel::with(|k| {
        k.routes.extend(keep_routes);
        k.routes
            .push((Some(Ipv4Addr::new(198, 51, 100, 1)), 1024, OURS, None));
        k.routes
            .push((Some(Ipv4Addr::new(192, 0, 2, 1)), 1024, OURS, None));
        k.addresses.push(keep_address);
        k.addresses
            .push((Ipv4Addr::new(198, 51, 100, 10), 24, OURS));
        // A lost answer, and a dump interrupted once, still converge.
        k.faults.push((RTM_DELROUTE, Fault::AnswerLate));
        k.faults.push((RTM_GETADDR, Fault::Interrupted));
    });
    socket.purge(ifindex(), metric()).unwrap();
    let kernel = &mut socket.transport;
    assert_eq!(kernel.routes, keep_routes);
    assert_eq!(kernel.addresses, [keep_address]);
}

/// An interrupted dump is repeated from empty; one interrupted every time
/// is an unknown outcome.
#[test]
fn interrupted_dumps_start_again_empty() {
    let address = (Ipv4Addr::new(198, 51, 100, 10), 24, OURS);
    let mut socket = FakeKernel::with(|k| {
        k.addresses.push(address);
        k.faults.push((RTM_GETADDR, Fault::Interrupted));
    });
    let addresses = socket.addresses(ifindex()).unwrap();
    assert_eq!(addresses.len(), 1);
    let mut socket = FakeKernel::with(|k| {
        k.faults
            .extend([(RTM_GETROUTE, Fault::Interrupted); MAX_DUMP_ATTEMPTS]);
    });
    assert!(socket.routes(ifindex()).unwrap_err().is_unknown());
    // Before its first route there is no main table, and a dump naming it
    // would be refused: the dump names none.
    let mut socket = FakeKernel::with(|_| {});
    assert_eq!(socket.routes(ifindex()).unwrap(), []);
}

/// Against the running kernel: the options `sys::set_netlink_options` sets
/// are in effect. Strict checking refuses an address dump whose header
/// names a prefix length, which Linux otherwise ignores, and reports it in
/// the dump's `NLMSG_DONE` status; with `NETLINK_CAP_ACK` an error echoes
/// the request's header alone.
#[test]
#[cfg_attr(miri, ignore = "Miri does not support AF_NETLINK")]
fn kernel_sockets_check_strictly_and_echo_only_headers() {
    let mut kernel = Kernel::open().unwrap();
    let mut buf = [0u8; 1024];
    let deadline = || Instant::now() + Duration::from_secs(2);

    let lo = IfIndex::new(1).unwrap();
    let mut dump = message::build_get_addr_msg(lo, 1);
    dump[NLMSG_HDR_LEN + 1] = 24;
    kernel.send(&dump).unwrap();
    let len = kernel.receive(&mut buf, deadline()).unwrap();
    assert_eq!(
        message::parse_addr_dump(&buf[..len], 1, lo, &mut AddressDump::default()),
        Err(Errno::INVAL.raw_os_error())
    );

    let missing = IfIndex::new(i32::MAX.unsigned_abs()).unwrap();
    let request = message::build_get_link_msg(LinkQuery::Index(missing), 2);
    assert!(request.len() > NLMSG_HDR_LEN);
    kernel.send(&request).unwrap();
    let len = kernel.receive(&mut buf, deadline()).unwrap();
    assert_eq!(len, NLMSG_ERROR_MIN_LEN + NLMSG_HDR_LEN);
    assert_eq!(
        message::parse_ack(&buf[..len], RTM_GETLINK, 2),
        Err(Errno::NODEV.raw_os_error())
    );
}

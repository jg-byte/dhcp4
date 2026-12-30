// SPDX-License-Identifier: GPL-3.0-only

//! `NETLINK_ROUTE` commands as transactions, and what dhcp4c builds from
//! them: its address and default route, installed beside whatever else is
//! there and removed only where they carry its marks.

use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};
use std::{fmt, io};

use rustix::event::{self, Nsecs, PollFd, PollFlags, Secs, Timespec};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    self, AddressFamily, RecvFlags, SendFlags, SocketAddrAny, SocketFlags, SocketType,
};

use crate::lease::{LeaseDeadline, PrefixLen, UnicastIpv4};
use crate::netlink::{
    self, AddressChange, AddressDump, AddressInfo, ConfigError, IfIndex, Ipv4Assignment, LinkInfo,
    LinkQuery, LinkReplyError, RouteDump, RouteInfo, message,
};
use crate::sys;
use crate::wire::{Mtu, UnicastMac};

/// Room for an acknowledgement, which echoes only the request's header.
const ACK_BUF_LEN: usize = 256;
/// Room for one interface's `RTM_NEWLINK` reply without statistics; a longer
/// reply is refused, not read cut short.
const LINK_REPLY_BUF_LEN: usize = 16 * 1024;
/// Largest datagram of a dump; the kernel sends at most 32 KiB.
const DUMP_BUF_LEN: usize = 32 * 1024;
/// Most dumps tried while the kernel reports them interrupted.
const MAX_DUMP_ATTEMPTS: usize = 3;
/// How long one transaction may take, its whole reply included.
const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(2);

/// How a netlink transaction failed. Which one depends on where the failure
/// arose, never on whether it carries an `errno`.
#[derive(Debug)]
pub enum TransactionError {
    /// The request never reached the kernel, so it changed nothing.
    NotSubmitted(io::Error),
    /// The kernel answered that the request failed. A request the kernel
    /// rejects is not carried out, but an operation of several requests may
    /// have carried out the ones before it.
    Rejected(Errno),
    /// The request was sent and no valid answer came: no reply by the
    /// deadline, a failure receiving it, or a malformed one. It may or may
    /// not have been carried out.
    Unknown(io::Error),
    /// No valid answer came, and the kernel's state read back afterwards does
    /// not hold what the request asked for. That is the state observed then,
    /// not a record of what the kernel did: with one writer per interface, it
    /// means the request is not in effect.
    NotApplied(io::Error),
}

impl TransactionError {
    /// The `errno` of the kernel's answer, if it rejected the request.
    #[must_use]
    pub const fn rejected(&self) -> Option<Errno> {
        match self {
            Self::Rejected(errno) => Some(*errno),
            _ => None,
        }
    }

    /// Whether the request may have been carried out without saying so.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown(_))
    }
}

impl fmt::Display for TransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSubmitted(e) => write!(f, "netlink request not sent: {e}"),
            Self::Rejected(errno) => write!(f, "{}", io::Error::from(*errno)),
            Self::Unknown(e) => write!(f, "netlink request outcome unknown: {e}"),
            Self::NotApplied(e) => write!(f, "netlink request not carried out: {e}"),
        }
    }
}

impl std::error::Error for TransactionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotSubmitted(e) | Self::Unknown(e) | Self::NotApplied(e) => Some(e),
            Self::Rejected(_) => None,
        }
    }
}

impl From<TransactionError> for io::Error {
    /// A rejection keeps the kernel's `errno`; anything else keeps its kind,
    /// with what happened in its message.
    fn from(e: TransactionError) -> Self {
        match e {
            TransactionError::Rejected(errno) => Self::from(errno),
            TransactionError::NotSubmitted(ref inner)
            | TransactionError::Unknown(ref inner)
            | TransactionError::NotApplied(ref inner) => Self::new(inner.kind(), e.to_string()),
        }
    }
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn invalid_index() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index")
}

/// The connection a [`NetlinkSocket`] exchanges messages with the kernel
/// through.
pub trait Transport {
    /// Send one request. An error means the kernel did not get it.
    ///
    /// # Errors
    ///
    /// Why the request could not be sent.
    fn send(&mut self, msg: &[u8]) -> io::Result<()>;

    /// Receive the kernel's next datagram into `buf` by `deadline`, returning
    /// its full length, which exceeds `buf.len()` if it was cut short.
    ///
    /// # Errors
    ///
    /// `TimedOut` at the deadline, or why receiving failed.
    fn receive(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize>;

    /// Replace the connection with a new one, so that nothing still on its
    /// way to the old one can be read.
    ///
    /// # Errors
    ///
    /// Why a new connection could not be opened.
    ///
    /// This opens a socket, so a syscall filter must allow `socket`,
    /// `setsockopt`, `bind` and `connect` for the life of the process.
    fn reconnect(&mut self) -> io::Result<()>;
}

/// The kernel's `NETLINK_ROUTE`, through a socket connected to it.
pub struct Kernel {
    fd: OwnedFd,
}

/// Whether a datagram from `from` was sent by the kernel.
pub(super) fn from_kernel(from: Option<SocketAddrAny>) -> bool {
    from.and_then(|from| SocketAddrNetlink::try_from(from).ok())
        .is_some_and(|from| from.pid() == 0)
}

impl Kernel {
    /// Open a new socket connected to the kernel, which checks requests
    /// strictly and echoes only a failed request's header.
    ///
    /// # Errors
    ///
    /// Why the socket could not be opened or set up.
    pub fn open() -> io::Result<Self> {
        use std::os::fd::AsFd as _;

        let fd = net::socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        sys::set_netlink_options(fd.as_fd())?;
        net::bind(&fd, &SocketAddrNetlink::new(0, 0))?;
        // Connected to the kernel, the socket receives no unicast from any
        // other socket; `receive` still checks each sender.
        net::connect(&fd, &SocketAddrNetlink::new(0, 0))?;
        Ok(Self { fd })
    }
}

impl Transport for Kernel {
    /// The kernel carries a request out within the send itself, under its own
    /// locks: no deadline here can bound that.
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let sent = net::send(&self.fd, msg, SendFlags::empty())?;
        if sent == msg.len() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("sent {sent} of {} bytes", msg.len()),
            ))
        }
    }

    /// Datagrams from anyone but the kernel are skipped. The socket never
    /// blocks: only `poll` waits, and only until the deadline.
    fn receive(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("no reply within {}s", TRANSACTION_TIMEOUT.as_secs()),
                ));
            }
            let ts = Timespec {
                tv_sec: Secs::try_from(remaining.as_secs()).unwrap_or(Secs::MAX),
                tv_nsec: Nsecs::from(remaining.subsec_nanos()),
            };
            match event::poll(&mut [PollFd::new(&self.fd, PollFlags::IN)], Some(&ts)) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            match net::recvfrom(&self.fd, &mut *buf, RecvFlags::DONTWAIT | RecvFlags::TRUNC) {
                Ok((_, len, from)) => {
                    if from_kernel(from) {
                        return Ok(len);
                    }
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn reconnect(&mut self) -> io::Result<()> {
        *self = Self::open()?;
        Ok(())
    }
}

/// Persistent `NETLINK_ROUTE` command socket.
///
/// Each command is one transaction through `&mut self`: it takes the next
/// sequence number, sends its request and reads the kernel's whole answer to
/// it by a deadline fixed when it starts, so transactions cannot overlap.
/// Sequence numbers wrap and skip 0. An answer must come from the kernel and
/// answer the request by type and sequence number.
///
/// A transaction that ends without a valid answer may leave its reply on the
/// way, so the next one starts on a new connection: no late reply can be
/// read as another request's, however the sequence numbers wrap.
pub struct NetlinkSocket<T: Transport = Kernel> {
    transport: T,
    /// Lease deadlines and kernel address lifetimes share this boot clock.
    boot_time: fn() -> io::Result<Duration>,
    seq: u32,
    /// The last transaction ended without its whole answer.
    stale: bool,
}

impl NetlinkSocket {
    /// Open a command socket on the kernel's `NETLINK_ROUTE`.
    ///
    /// # Errors
    ///
    /// Why the socket could not be opened.
    pub fn open() -> io::Result<Self> {
        Ok(Self::with_transport(Kernel::open()?))
    }
}

impl<T: Transport> NetlinkSocket<T> {
    /// A command socket that exchanges messages through `transport`.
    #[must_use]
    pub const fn with_transport(transport: T) -> Self {
        Self::with_clock(transport, sys::boot_time)
    }

    const fn with_clock(transport: T, boot_time: fn() -> io::Result<Duration>) -> Self {
        Self {
            transport,
            boot_time,
            seq: 0,
            stale: false,
        }
    }

    fn lifetime(&self, expires_at: LeaseDeadline) -> io::Result<NonZeroU32> {
        expires_at.lifetime((self.boot_time)()?).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expired or out-of-range IPv4 lease",
            )
        })
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    /// Send `msg` and hand each datagram answering it to `on_reply` until
    /// that returns a value: `Ok(None)` waits for more, and `Err` is the
    /// kernel's `errno`, or -1 for a malformed answer.
    fn exchange<R>(
        &mut self,
        msg: &[u8],
        buf: &mut [u8],
        on_reply: impl FnMut(&[u8]) -> Result<Option<R>, i32>,
    ) -> Result<R, TransactionError> {
        let (_, seq) = netlink::request_id(msg)
            .ok_or_else(|| TransactionError::NotSubmitted(invalid_data("not a netlink request")))?;
        if self.stale {
            self.transport
                .reconnect()
                .map_err(TransactionError::NotSubmitted)?;
            self.stale = false;
        }
        let deadline = Instant::now() + TRANSACTION_TIMEOUT;
        self.transport
            .send(msg)
            .map_err(TransactionError::NotSubmitted)?;
        let result = self.answer(seq, buf, deadline, on_reply);
        self.stale = matches!(result, Err(TransactionError::Unknown(_)));
        result
    }

    fn answer<R>(
        &mut self,
        seq: u32,
        buf: &mut [u8],
        deadline: Instant,
        mut on_reply: impl FnMut(&[u8]) -> Result<Option<R>, i32>,
    ) -> Result<R, TransactionError> {
        loop {
            let len = self
                .transport
                .receive(buf, deadline)
                .map_err(TransactionError::Unknown)?;
            let datagram = &buf[..len.min(buf.len())];
            if netlink::first_seq(datagram) != Some(seq) {
                // Not an answer to this request: a fresh connection carries
                // none to an earlier one, so this is the kernel's own.
                continue;
            }
            if len > buf.len() {
                return Err(TransactionError::Unknown(invalid_data(format!(
                    "netlink reply of {len} bytes exceeds {}",
                    buf.len()
                ))));
            }
            match on_reply(datagram) {
                Ok(Some(value)) => return Ok(value),
                Ok(None) => {}
                Err(code) if code > 0 => {
                    return Err(TransactionError::Rejected(Errno::from_raw_os_error(code)));
                }
                Err(_) => {
                    return Err(TransactionError::Unknown(invalid_data(
                        "unexpected netlink reply",
                    )));
                }
            }
        }
    }

    /// Send the request `build` makes for the next sequence number, and wait
    /// for the kernel's acknowledgement.
    fn command(
        &mut self,
        build: impl FnOnce(u32) -> io::Result<Vec<u8>>,
    ) -> Result<(), TransactionError> {
        let seq = self.next_seq();
        let msg = build(seq).map_err(TransactionError::NotSubmitted)?;
        let (request_type, _) = netlink::request_id(&msg)
            .ok_or_else(|| TransactionError::NotSubmitted(invalid_data("not a netlink request")))?;
        let mut buf = [0u8; ACK_BUF_LEN];
        self.exchange(&msg, &mut buf, |reply| {
            netlink::parse_ack(reply, request_type, seq).map(Some)
        })
    }

    /// A [`command`](Self::command) deleting something, which succeeds if it
    /// is already gone.
    fn delete(&mut self, build: impl FnOnce(u32) -> Vec<u8>) -> Result<(), TransactionError> {
        match self.command(|seq| Ok(build(seq))) {
            Err(TransactionError::Rejected(Errno::SRCH | Errno::ADDRNOTAVAIL | Errno::NOENT)) => {
                Ok(())
            }
            result => result,
        }
    }

    /// The interface `query` names, as the kernel reports it now.
    ///
    /// # Errors
    ///
    /// The kernel's rejection, such as `ENODEV` if there is no such
    /// interface, or why no valid answer came.
    pub fn link(&mut self, query: LinkQuery<'_>) -> Result<LinkInfo, TransactionError> {
        let seq = self.next_seq();
        let mut buf = vec![0u8; LINK_REPLY_BUF_LEN];
        self.exchange(
            &netlink::build_get_link_msg(query, seq),
            &mut buf,
            |reply| match netlink::parse_link_reply(reply, seq, query) {
                Ok(info) => Ok(Some(info)),
                Err(LinkReplyError::Kernel(code)) => Err(code),
                Err(LinkReplyError::Unexpected) => Err(-1),
            },
        )
    }

    /// After a command's `result`, which may be unknown, read the link back:
    /// the command was carried out if `done` holds for it.
    fn confirm(
        &mut self,
        result: Result<(), TransactionError>,
        ifindex: IfIndex,
        done: impl FnOnce(&LinkInfo) -> bool,
    ) -> Result<(), TransactionError> {
        let Err(TransactionError::Unknown(e)) = result else {
            return result;
        };
        match self.link(LinkQuery::Index(ifindex)) {
            Ok(link) if done(&link) => Ok(()),
            Ok(_) => Err(TransactionError::NotApplied(e)),
            Err(_) => Err(TransactionError::Unknown(e)),
        }
    }

    /// Bring interface `ifindex` up (`IFF_UP`).
    ///
    /// # Errors
    ///
    /// As [`TransactionError`] classifies it, after reading an unknown
    /// outcome back.
    pub fn set_link_up(&mut self, ifindex: IfIndex) -> Result<(), TransactionError> {
        self.set_link_state(ifindex, true)
    }

    fn set_link_state(&mut self, ifindex: IfIndex, up: bool) -> Result<(), TransactionError> {
        let result = self.command(|seq| {
            message::build_link_state_msg(ifindex.get(), up, seq).ok_or_else(invalid_index)
        });
        self.confirm(result, ifindex, |link| link.up == up)
    }

    /// Set a unicast Ethernet address on the client's dedicated interface.
    /// Drivers that reject live changes require a brief link interruption.
    ///
    /// # Errors
    ///
    /// As [`TransactionError`] classifies it, after reading an unknown
    /// outcome back.
    pub fn set_mac(&mut self, ifindex: IfIndex, mac: UnicastMac) -> Result<(), TransactionError> {
        let apply = |socket: &mut Self| {
            let result = socket.command(|seq| {
                netlink::build_mac_msg(ifindex.get(), mac, seq).ok_or_else(invalid_index)
            });
            socket.confirm(result, ifindex, |link| link.address == Some(mac.get()))
        };
        match apply(self) {
            Err(TransactionError::Rejected(Errno::BUSY)) => {
                self.set_link_state(ifindex, false)?;
                let result = apply(self);
                // Attempt to restore the link even if the driver rejected the MAC.
                self.set_link_up(ifindex)?;
                result
            }
            result => result,
        }
    }

    /// Set the MTU of `ifindex`.
    ///
    /// # Errors
    ///
    /// As [`TransactionError`] classifies it, after reading an unknown
    /// outcome back.
    pub fn set_mtu(&mut self, ifindex: IfIndex, mtu: Mtu) -> Result<(), TransactionError> {
        let result = self.command(|seq| {
            netlink::build_mtu_msg(ifindex.get(), mtu, seq).ok_or_else(invalid_index)
        });
        self.confirm(result, ifindex, |link| {
            link.mtu == Some(u32::from(mtu.get()))
        })
    }

    /// Repeat a dump while the kernel reports it interrupted; each attempt
    /// starts empty.
    fn dump<D: Default>(
        &mut self,
        build: impl Fn(u32) -> Vec<u8>,
        mut parse: impl FnMut(&[u8], u32, &mut D) -> Result<bool, i32>,
        interrupted: impl Fn(&D) -> bool,
    ) -> Result<D, TransactionError> {
        for _ in 0..MAX_DUMP_ATTEMPTS {
            let seq = self.next_seq();
            let mut buf = vec![0u8; DUMP_BUF_LEN];
            let mut dump = D::default();
            self.exchange(&build(seq), &mut buf, |datagram| {
                parse(datagram, seq, &mut dump).map(|done| done.then_some(()))
            })?;
            if !interrupted(&dump) {
                return Ok(dump);
            }
        }
        Err(TransactionError::Unknown(io::Error::new(
            io::ErrorKind::Interrupted,
            "the kernel's state kept changing during the netlink dump",
        )))
    }

    /// Every IPv4 address on `ifindex`, from an address dump.
    ///
    /// # Errors
    ///
    /// As [`TransactionError`] classifies it.
    pub fn addresses(&mut self, ifindex: IfIndex) -> Result<Vec<AddressInfo>, TransactionError> {
        self.dump(
            |seq| netlink::build_get_addr_msg(ifindex, seq),
            |datagram, seq, dump: &mut AddressDump| {
                netlink::parse_addr_dump(datagram, seq, ifindex, dump)
            },
            |dump| dump.interrupted,
        )
        .map(|dump| dump.addresses)
    }

    /// The default routes in the main table through `ifindex` alone, from a
    /// route dump.
    ///
    /// # Errors
    ///
    /// As [`TransactionError`] classifies it.
    pub fn routes(&mut self, ifindex: IfIndex) -> Result<Vec<RouteInfo>, TransactionError> {
        let dump = self.dump(
            |seq| netlink::build_get_route_msg(ifindex, seq),
            |datagram, seq, dump: &mut RouteDump| {
                netlink::parse_route_dump(datagram, seq, ifindex, dump)
            },
            |dump| dump.interrupted,
        );
        dump.map(|dump| dump.routes)
    }

    /// The mark `ip/prefix` carries on `ifindex`: `None` if it is not there.
    fn address_mark(
        &mut self,
        ifindex: IfIndex,
        ip: UnicastIpv4,
        prefix: PrefixLen,
    ) -> Result<Option<bool>, TransactionError> {
        Ok(self
            .addresses(ifindex)?
            .iter()
            .find(|a| a.ip == ip.get() && a.prefix_len == prefix.get())
            .map(AddressInfo::is_owned))
    }

    /// Whether this client's default route through `gateway` with `metric`
    /// is on `ifindex`.
    fn has_route(
        &mut self,
        ifindex: IfIndex,
        gateway: Ipv4Addr,
        metric: NonZeroU32,
        source: Option<Ipv4Addr>,
    ) -> Result<bool, TransactionError> {
        Ok(self.routes(ifindex)?.iter().any(|r| {
            r.is_owned(metric)
                && r.gateway == Some(gateway)
                && source.is_none_or(|ip| r.preferred_source == Some(ip))
        }))
    }

    /// Add `ip/prefix`, marked as this client's, unless it is already there:
    /// a marked one is adopted, and an unmarked one is someone else's.
    /// Returns whether this call added it.
    fn add_address(
        &mut self,
        ifindex: IfIndex,
        ip: UnicastIpv4,
        prefix: PrefixLen,
        expires_at: LeaseDeadline,
    ) -> Result<bool, ConfigError> {
        let refuse = || {
            ConfigError::Unchanged(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{ip}/{} is already on interface {ifindex}, and not from dhcp4c",
                    prefix.get()
                ),
            ))
        };
        let unchanged = |e: TransactionError| ConfigError::Unchanged(e.into());
        match self.address_mark(ifindex, ip, prefix).map_err(unchanged)? {
            Some(true) => return Ok(false),
            Some(false) => return Err(refuse()),
            None => {}
        }
        let remaining = self.lifetime(expires_at).map_err(ConfigError::Unchanged)?;
        let add = |seq| {
            Ok(netlink::build_addr_msg(
                AddressChange::Add(remaining),
                ifindex.get(),
                ip.get(),
                prefix.get(),
                seq,
            ))
        };
        match self.command(add) {
            Ok(()) => {}
            // Added by someone else since the dump.
            Err(TransactionError::Rejected(Errno::EXIST)) => {
                return match self.address_mark(ifindex, ip, prefix).map_err(unchanged)? {
                    Some(true) => Ok(false),
                    _ => Err(refuse()),
                };
            }
            // It was not there: if it is now, this call added it.
            Err(e) if e.is_unknown() => {
                return match self.address_mark(ifindex, ip, prefix) {
                    Ok(Some(true)) => Ok(true),
                    Ok(Some(false)) => Err(refuse()),
                    Ok(None) => Err(unchanged(TransactionError::NotApplied(e.into()))),
                    Err(_) => Err(ConfigError::Partial(e.into())),
                };
            }
            Err(e) => return Err(unchanged(e)),
        }
        if let Ok(Some(true)) = self.address_mark(ifindex, ip, prefix) {
            return Ok(true);
        }
        // Linux before 5.18 drops IFA_PROTO, or the mark could not be read
        // back. The add was exclusive, so the address is this client's to
        // remove.
        let removed = self.delete_owned_address(ifindex, ip.get(), prefix.get());
        let e = io::Error::new(
            io::ErrorKind::Unsupported,
            "the kernel does not keep address marks (IFA_PROTO): dhcp4c needs Linux 5.18 or later",
        );
        Err(if removed.is_ok() {
            ConfigError::Unchanged(e)
        } else {
            ConfigError::Partial(e)
        })
    }

    /// Refresh last. A failed route repair must leave the old expiry in force.
    fn refresh_address(
        &mut self,
        ifindex: IfIndex,
        assignment: Ipv4Assignment,
    ) -> Result<(), TransactionError> {
        let Ipv4Assignment {
            ip,
            prefix,
            expires_at,
            ..
        } = assignment;
        if self.address_mark(ifindex, ip, prefix)? != Some(true) {
            return Err(TransactionError::NotSubmitted(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "DHCP address disappeared or changed ownership",
            )));
        }
        let remaining = self
            .lifetime(expires_at)
            .map_err(TransactionError::NotSubmitted)?;
        self.command(|seq| {
            Ok(netlink::build_addr_msg(
                AddressChange::Refresh(remaining),
                ifindex.get(),
                ip.get(),
                prefix.get(),
                seq,
            ))
        })
    }

    /// Add this client's default route through `gateway` with `metric`,
    /// unless it is already there. Returns whether this call added it.
    fn add_route(
        &mut self,
        ifindex: IfIndex,
        source: Ipv4Addr,
        gateway: Ipv4Addr,
        onlink: bool,
        metric: NonZeroU32,
    ) -> Result<bool, ConfigError> {
        let unchanged = |e: TransactionError| ConfigError::Unchanged(e.into());
        if self
            .has_route(ifindex, gateway, metric, Some(source))
            .map_err(unchanged)?
        {
            return Ok(false);
        }
        let add = |seq| {
            Ok(netlink::build_default_route_msg(
                Some(source),
                ifindex.get(),
                Some(gateway),
                onlink,
                metric,
                seq,
            ))
        };
        match self.command(add) {
            Ok(()) => Ok(true),
            // A concurrent add is usable only if it has the right ownership and source.
            Err(e @ TransactionError::Rejected(Errno::EXIST)) => {
                if self
                    .has_route(ifindex, gateway, metric, Some(source))
                    .map_err(unchanged)?
                {
                    Ok(false)
                } else {
                    Err(unchanged(e))
                }
            }
            // It was not there: if it is now, this call added it.
            Err(e) if e.is_unknown() => {
                match self.has_route(ifindex, gateway, metric, Some(source)) {
                    Ok(true) => Ok(true),
                    Ok(false) => Err(unchanged(TransactionError::NotApplied(e.into()))),
                    Err(_) => Err(ConfigError::Partial(e.into())),
                }
            }
            Err(e) => Err(unchanged(e)),
        }
    }

    /// Delete this client's default route through `gateway` with `metric`,
    /// reading the routes back if the outcome is unknown.
    fn delete_route(
        &mut self,
        ifindex: IfIndex,
        gateway: Ipv4Addr,
        onlink: bool,
        metric: NonZeroU32,
    ) -> Result<(), TransactionError> {
        let result = self.delete(|seq| {
            netlink::build_default_route_msg(
                None,
                ifindex.get(),
                Some(gateway),
                onlink,
                metric,
                seq,
            )
        });
        match result {
            Err(TransactionError::Unknown(e)) => {
                match self.has_route(ifindex, gateway, metric, None) {
                    Ok(false) => Ok(()),
                    Ok(true) => Err(TransactionError::NotApplied(e)),
                    Err(_) => Err(TransactionError::Unknown(e)),
                }
            }
            result => result,
        }
    }

    /// Delete `ip/prefix`, which the caller has found to carry this client's
    /// mark, reading the addresses back if the outcome is unknown.
    fn delete_owned_address(
        &mut self,
        ifindex: IfIndex,
        ip: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<(), TransactionError> {
        let result = self.delete(|seq| {
            netlink::build_addr_msg(AddressChange::Delete, ifindex.get(), ip, prefix_len, seq)
        });
        match result {
            Err(TransactionError::Unknown(e)) => {
                let left = self
                    .addresses(ifindex)
                    .map(|all| all.iter().any(|a| a.ip == ip && a.prefix_len == prefix_len));
                match left {
                    Ok(false) => Ok(()),
                    Ok(true) => Err(TransactionError::NotApplied(e)),
                    Err(_) => Err(TransactionError::Unknown(e)),
                }
            }
            result => result,
        }
    }

    /// Undo what [`apply_ipv4`](Self::apply_ipv4) added, logging what could
    /// not be undone. Returns whether all of it was.
    fn undo(
        &mut self,
        ifindex: IfIndex,
        address: Option<(UnicastIpv4, PrefixLen)>,
        route: Option<(Ipv4Addr, bool)>,
        metric: NonZeroU32,
    ) -> bool {
        let mut undone = true;
        if let Some((gateway, onlink)) = route
            && let Err(e) = self.delete_route(ifindex, gateway, onlink, metric)
        {
            eprintln!("dhcp4c: removing the route via {gateway} on interface {ifindex}: {e}");
            undone = false;
        }
        if let Some((ip, prefix)) = address
            && let Err(e) = self.delete_owned_address(ifindex, ip.get(), prefix.get())
        {
            eprintln!(
                "dhcp4c: removing {ip}/{} from interface {ifindex}: {e}",
                prefix.get()
            );
            undone = false;
        }
        undone
    }

    /// Save a restorable MTU before changing it on a renewal. A rejected
    /// lifetime refresh must preserve the MTU covered by the old lease.
    fn reconcile_mtu(&mut self, ifindex: IfIndex, target: Mtu) -> Result<Option<Mtu>, ConfigError> {
        let link = self
            .link(LinkQuery::Index(ifindex))
            .map_err(|e| ConfigError::Unchanged(e.into()))?;
        let previous = link
            .mtu
            .and_then(|v| u16::try_from(v).ok())
            .and_then(Mtu::new)
            .ok_or_else(|| {
                ConfigError::Unchanged(io::Error::other("cannot read current interface MTU"))
            })?;
        if previous == target {
            return Ok(None);
        }
        self.set_mtu(ifindex, target).map_err(|e| {
            if e.is_unknown() {
                ConfigError::Partial(e.into())
            } else {
                ConfigError::Unchanged(e.into())
            }
        })?;
        Ok(Some(previous))
    }

    /// Install or refresh a finite DHCP address and its source-bound route.
    /// Undo only what this call added if a later step fails.
    ///
    /// # Errors
    ///
    /// The failed step's, [`ConfigError::Unchanged`] if the interface is as
    /// it was, [`ConfigError::Partial`] if undoing the earlier steps failed
    /// or a step's outcome could not be read back. `AlreadyExists` if
    /// someone else's `ip/prefix` is already there.
    pub fn apply_ipv4(
        &mut self,
        ifindex: IfIndex,
        assignment: Ipv4Assignment,
        metric: NonZeroU32,
    ) -> Result<(), ConfigError> {
        let Ipv4Assignment {
            ip,
            prefix,
            gateway,
            mtu,
            expires_at,
        } = assignment;
        self.lifetime(expires_at).map_err(ConfigError::Unchanged)?;
        let address = self
            .add_address(ifindex, ip, prefix, expires_at)?
            .then_some((ip, prefix));
        let mut route = None;
        let failed = 'install: {
            if let Some(gw) = gateway {
                let onlink = netlink::is_off_subnet(ip.get(), prefix.get(), gw.get());
                match self.add_route(ifindex, ip.get(), gw.get(), onlink, metric) {
                    Ok(added) => route = added.then_some((gw.get(), onlink)),
                    Err(e) => break 'install e,
                }
            }
            let previous_mtu = match mtu {
                Some(target) => match self.reconcile_mtu(ifindex, target) {
                    Ok(previous) => previous,
                    Err(e) => break 'install e,
                },
                None => None,
            };
            if address.is_none()
                && let Err(e) = self.refresh_address(ifindex, assignment)
            {
                // A lost reply cannot be resolved by checking presence. The
                // address already existed and its lifetime may have changed.
                let restored = previous_mtu.is_none_or(|m| self.set_mtu(ifindex, m).is_ok());
                break 'install if !restored || e.is_unknown() {
                    ConfigError::Partial(e.into())
                } else {
                    ConfigError::Unchanged(e.into())
                };
            }
            return Ok(());
        };
        let undone = self.undo(ifindex, address, route, metric);
        Err(match failed {
            ConfigError::Unchanged(e) if undone => ConfigError::Unchanged(e),
            ConfigError::Unchanged(e) | ConfigError::Partial(e) => ConfigError::Partial(e),
        })
    }

    /// Remove this client's default route through `gateway` with `metric`,
    /// and `ip/prefix` if it carries this client's mark. Both are tried.
    ///
    /// Removing an interface's last IPv4 address makes Linux delete every
    /// route through that interface, whoever added it.
    ///
    /// # Errors
    ///
    /// The first failure: [`ConfigError::Unchanged`] if neither was removed,
    /// [`ConfigError::Partial`] if one was, or an outcome is unknown.
    pub fn clear_ipv4(
        &mut self,
        ifindex: IfIndex,
        ip: UnicastIpv4,
        prefix: PrefixLen,
        gateway: Option<UnicastIpv4>,
        metric: NonZeroU32,
    ) -> Result<(), ConfigError> {
        let route = gateway.map(|gw| {
            let onlink = netlink::is_off_subnet(ip.get(), prefix.get(), gw.get());
            self.delete_route(ifindex, gw.get(), onlink, metric)
        });
        let address = match self.address_mark(ifindex, ip, prefix) {
            Ok(Some(true)) => Some(self.delete_owned_address(ifindex, ip.get(), prefix.get())),
            Ok(_) => None,
            // Not knowing the mark, nothing was asked of the kernel.
            Err(e) => Some(Err(TransactionError::NotSubmitted(e.into()))),
        };
        let steps = [route, address];
        let removed = steps.iter().flatten().any(Result::is_ok);
        let unknown = steps
            .iter()
            .flatten()
            .any(|step| step.as_ref().is_err_and(TransactionError::is_unknown));
        let Some(Err(e)) = steps.into_iter().flatten().find(Result::is_err) else {
            return Ok(());
        };
        Err(if removed || unknown {
            ConfigError::Partial(e.into())
        } else {
            ConfigError::Unchanged(e.into())
        })
    }

    /// Remove every default route with `metric` and address on `ifindex`
    /// that carries this client's marks, such as those a run that lost its
    /// recovery record left. A `proto dhcp` route with another metric is not
    /// this client's, so it stays. What the kernel reports is checked here,
    /// whatever its filters did.
    ///
    /// # Errors
    ///
    /// Why something marked could not be removed: [`ConfigError::Partial`]
    /// once anything may have been.
    pub fn purge(&mut self, ifindex: IfIndex, metric: NonZeroU32) -> Result<(), ConfigError> {
        let mut changed = false;
        let fail = |changed: bool, e: io::Error| {
            if changed {
                ConfigError::Partial(e)
            } else {
                ConfigError::Unchanged(e)
            }
        };
        let routes = self.routes(ifindex).map_err(|e| fail(changed, e.into()))?;
        let owned_routes = routes.iter().filter(|r| r.is_owned(metric));
        for _ in owned_routes {
            // Through any gateway, so the onlink flag cannot keep it.
            let removed = self.delete(|seq| {
                netlink::build_default_route_msg(
                    None,
                    ifindex.get(),
                    None,
                    /* onlink */ false,
                    metric,
                    seq,
                )
            });
            match removed {
                // Whether an unknown one went, the dump below tells.
                Ok(()) | Err(TransactionError::Unknown(_)) => changed = true,
                Err(e) => return Err(fail(changed, e.into())),
            }
        }
        let left = self.routes(ifindex).map_err(|e| fail(changed, e.into()))?;
        if let Some(route) = left.iter().find(|r| r.is_owned(metric)) {
            return Err(fail(
                changed,
                io::Error::other(format!(
                    "dhcp4c's default route via {:?} on interface {ifindex} could not be removed",
                    route.gateway
                )),
            ));
        }
        let addresses = self
            .addresses(ifindex)
            .map_err(|e| fail(changed, e.into()))?;
        let owned_addresses = addresses.iter().filter(|a| a.is_owned());
        for address in owned_addresses {
            match self.delete_owned_address(ifindex, address.ip, address.prefix_len) {
                Ok(()) => changed = true,
                Err(e) => {
                    let partial = changed || e.is_unknown();
                    return Err(fail(partial, e.into()));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: GPL-3.0-only

//! `dhcp4net`, `dhcp4c`'s netlink helper: makes the `rtnetlink` changes
//! `dhcp4c` asks for, so that `dhcp4c` holds no `CAP_NET_ADMIN`.
//!
//! It runs as its own user with only `CAP_NET_ADMIN`, takes `dhcp4c`'s own
//! settings, and inherits exactly one socket, the `netcfg` listener
//! (`LISTEN_FDS`). It serves one connection at a time, only from
//! `netHelper.clientUid`, greets it with the interface and metric it changes
//! ([`Hello`]), and answers each request as its [`Policy`] allows. A newer
//! connection from that user replaces the current one. It never reads a DHCP
//! packet. It exits on `SIGTERM` or `SIGINT`, and fails closed if its
//! interface is removed or renamed.

use std::error::Error;
use std::io;
use std::num::NonZeroI32;

use rustix::event::{self, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::thread::{self, CapabilitySet};

use super::{Hello, Outcome, Policy, REQUEST_LEN, Request};
use crate::cli::Identity;
use crate::config::{ClientOptions, NetHelper};
use crate::netlink::linux::{LinkMonitor, NetlinkSocket, TransactionError};
use crate::netlink::{ConfigError, IfIndex, IfaceName, LinkQuery};
use crate::privileges;
use crate::seqpacket::{self, Channel, Listener, Received};
use crate::server::activation::{self, Inherited, SocketRole};
use crate::sys::Shutdown;

fn errno(e: &io::Error) -> NonZeroI32 {
    e.raw_os_error()
        .and_then(NonZeroI32::new)
        .or_else(|| {
            NonZeroI32::new(match e.kind() {
                io::ErrorKind::InvalidInput => libc::EINVAL,
                io::ErrorKind::AlreadyExists => libc::EEXIST,
                io::ErrorKind::AddrNotAvailable => libc::EADDRNOTAVAIL,
                _ => libc::EIO,
            })
        })
        .unwrap_or(NonZeroI32::MIN)
}

fn from_transaction(result: Result<(), TransactionError>) -> Outcome {
    match result {
        Ok(()) => Outcome::Done,
        Err(e) => {
            let unknown = e.is_unknown();
            let errno = errno(&io::Error::from(e));
            if unknown {
                Outcome::Partial(errno)
            } else {
                Outcome::Unchanged(errno)
            }
        }
    }
}

fn from_config(result: Result<(), ConfigError>) -> Outcome {
    match result {
        Ok(()) => Outcome::Done,
        Err(ConfigError::Unchanged(e)) => Outcome::Unchanged(errno(&e)),
        Err(ConfigError::Partial(e)) => Outcome::Partial(errno(&e)),
    }
}

/// Carry out `request` on `ifindex`, which the policy has allowed.
fn execute(
    netlink: &mut NetlinkSocket,
    ifindex: IfIndex,
    policy: &Policy<'_>,
    request: Request,
) -> Outcome {
    match request {
        Request::LinkUp => from_transaction(netlink.set_link_up(ifindex)),
        Request::SetMac(mac) => from_transaction(netlink.set_mac(ifindex, mac)),
        Request::Purge => from_config(netlink.purge(ifindex, policy.metric)),
        Request::Apply(assignment) => {
            from_config(netlink.apply_ipv4(ifindex, assignment, policy.metric))
        }
        Request::Clear {
            ip,
            prefix,
            gateway,
            metric,
        } => from_config(netlink.clear_ipv4(ifindex, ip, prefix, gateway, metric)),
        Request::SetMtu(mtu) => from_transaction(netlink.set_mtu(ifindex, mtu)),
    }
}

fn lookup_index(netlink: &mut NetlinkSocket, iface: &IfaceName) -> io::Result<IfIndex> {
    let link = netlink.link(LinkQuery::Name(iface)).map_err(|error| {
        let error = io::Error::from(error);
        io::Error::new(error.kind(), format!("looking up {iface}: {error}"))
    })?;
    Ok(link.ifindex)
}

/// What a wakeup found ready.
struct Ready {
    link: bool,
    channel: bool,
    listener: bool,
}

/// The helper's sockets, and what it may do with them.
struct Helper<'config> {
    shutdown: Shutdown,
    listener: Listener,
    /// Link events, to notice its interface go: its index could then come to
    /// name another interface.
    monitor: LinkMonitor,
    netlink: NetlinkSocket,
    iface: IfaceName,
    hello: Hello,
    policy: Policy<'config>,
    client_uid: u32,
}

impl Helper<'_> {
    /// Wait for something to do: `None` for a stop signal.
    fn wait(&self, channel: Option<&Channel>) -> io::Result<Option<Ready>> {
        loop {
            let mut fds = vec![
                PollFd::new(&self.shutdown, PollFlags::IN),
                PollFd::new(&self.monitor, PollFlags::IN),
                PollFd::new(&self.listener, PollFlags::IN),
            ];
            if let Some(channel) = channel {
                fds.push(PollFd::new(channel, PollFlags::IN));
            }
            match event::poll(&mut fds, None) {
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
            let ready = |i: usize| fds.get(i).is_some_and(|fd| !fd.revents().is_empty());
            return Ok((!ready(0)).then(|| Ready {
                link: ready(1),
                listener: ready(2),
                channel: ready(3),
            }));
        }
    }

    /// Fail closed once the interface may no longer be the one it started
    /// with: removed, renamed, or with events lost that could say so. The
    /// supervisor restarts it, to look the interface up afresh, and `dhcp4c`
    /// refuses a helper whose greeting names another index than its own.
    fn check_link(&mut self) -> io::Result<()> {
        let iface = &self.iface;
        if self
            .monitor
            .drain_removal()
            .map_err(|e| io::Error::new(e.kind(), format!("watching {iface}: {e}")))?
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{iface} was removed"),
            ));
        }
        let ifindex = lookup_index(&mut self.netlink, iface)?;
        if ifindex != self.hello.ifindex {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "{iface} is now interface {ifindex}, not {}",
                    self.hello.ifindex
                ),
            ));
        }
        Ok(())
    }

    /// Accept a waiting connection, if it is from `dhcp4c`'s user, and greet it.
    fn accept(&self) -> io::Result<Option<Channel>> {
        let Some(peer) = self.listener.accept()? else {
            return Ok(None);
        };
        if peer.uid != self.client_uid {
            eprintln!(
                "dhcp4net: refused a connection from user {}: only {} may connect",
                peer.uid, self.client_uid
            );
            return Ok(None);
        }
        // A client that has gone, or does not read, costs only its connection.
        Ok(peer
            .channel
            .send(&self.hello.encode())
            .unwrap_or(false)
            .then_some(peer.channel))
    }

    /// Answer a waiting request. `false` if the connection is to be dropped:
    /// closed, or broken by the peer, which is not trusted.
    fn answer(&mut self, channel: &Channel) -> io::Result<bool> {
        let mut buf = [0; REQUEST_LEN + 1];
        let len = match channel.recv(&mut buf) {
            Ok(Some(Received::Message(len))) => len,
            Ok(Some(Received::Oversized)) => {
                eprintln!("dhcp4net: dropped dhcp4c after an oversized request");
                return Ok(false);
            }
            Ok(Some(Received::Closed)) => return Ok(false),
            Ok(None) => return Ok(true),
            Err(e) => {
                eprintln!("dhcp4net: reading from dhcp4c: {e}");
                return Ok(false);
            }
        };
        let request = match Request::decode(&buf[..len]) {
            Ok(request) => request,
            Err(e) => {
                eprintln!("dhcp4net: dropped dhcp4c after a malformed request: {e}");
                return Ok(false);
            }
        };
        let outcome = match self.policy.check(&request) {
            Ok(()) => {
                // A removal may be queued but not yet seen.
                self.check_link()?;
                execute(&mut self.netlink, self.hello.ifindex, &self.policy, request)
            }
            Err(refusal) => {
                eprintln!("dhcp4net: refused {request:?}: {refusal}");
                Outcome::Refused
            }
        };
        if let Outcome::Unchanged(e) | Outcome::Partial(e) = outcome {
            let left = if matches!(outcome, Outcome::Partial(_)) {
                ", and may have left part of it"
            } else {
                ""
            };
            eprintln!(
                "dhcp4net: {request:?} failed: {}{left}",
                io::Error::from_raw_os_error(e.get())
            );
        }
        // A full channel means dhcp4c is not reading its answers.
        match channel.send(&outcome.encode()) {
            Ok(true) => Ok(true),
            Ok(false) => {
                eprintln!("dhcp4net: dropped dhcp4c, which is not reading its answers");
                Ok(false)
            }
            Err(_) => Ok(false),
        }
    }

    /// Serve one connection at a time until a stop signal. A new connection
    /// from `dhcp4c`'s user replaces the current one, so that a connection
    /// left open, by a stuck process or a leaked descriptor, cannot keep a
    /// restarted `dhcp4c` out. Requests are answered whole, one at a time, so
    /// none is cut short by the switch.
    fn run(mut self) -> io::Result<()> {
        let mut current: Option<Channel> = None;
        loop {
            let Some(ready) = self.wait(current.as_ref())? else {
                return Ok(());
            };
            if ready.link {
                self.check_link()?;
            }
            if ready.channel
                && let Some(channel) = &current
                && !self.answer(channel)?
            {
                current = None;
                eprintln!("dhcp4net: dhcp4c disconnected; waiting for it");
            }
            if ready.listener
                && let Some(channel) = self.accept()?
            {
                if current.is_some() {
                    eprintln!("dhcp4net: a new connection from dhcp4c replaces the current one");
                }
                current = Some(channel);
            }
        }
    }
}

/// Keep only `CAP_NET_ADMIN`, whatever the launcher granted, so that nothing
/// else is at hand if this process is ever subverted.
fn keep_only_net_admin() -> io::Result<()> {
    if !thread::capabilities(None)?
        .effective
        .contains(CapabilitySet::NET_ADMIN)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "needs CAP_NET_ADMIN to change the interface",
        ));
    }
    privileges::keep_only(CapabilitySet::NET_ADMIN)
}

/// Run until `SIGTERM` or `SIGINT`, or failure.
///
/// # Errors
///
/// Settings without `netHelper`, a missing, extra or mismatched inherited
/// socket, running as another user than `netHelper.helperUid`, no
/// `CAP_NET_ADMIN`, or an interface that cannot be found.
pub fn run_with(options: &ClientOptions) -> Result<(), Box<dyn Error>> {
    options.validate()?;
    // First, before anything else opens a descriptor that could land on fd 3.
    let inherited = activation::inherited()?.ok_or(NO_LISTENER)?;
    serve(options, inherited)
}

const NO_LISTENER: &str = "needs its listener from a launcher (LISTEN_FDS, named netcfg)";

/// `dhcp4c` accepts only this user.
fn check_uid(net: &NetHelper) -> Result<(), String> {
    let uid = rustix::process::getuid().as_raw();
    if uid != net.helper_uid {
        return Err(format!(
            "runs as user {uid}, but netHelper.helperUid is {}: dhcp4c accepts only that user",
            net.helper_uid
        ));
    }
    Ok(())
}

fn net_helper(options: &ClientOptions) -> Result<&NetHelper, &'static str> {
    options
        .net_helper
        .as_ref()
        .ok_or("these settings do not use dhcp4net (netHelper)")
}

/// [`run_with`], first listening at `netHelper.socket`, unless a launcher does,
/// and switching to `netHelper.helperUid` if started as root.
fn run_as(options: &ClientOptions, identity: Identity) -> Result<(), Box<dyn Error>> {
    let mut inherited = activation::inherited()?;
    let net = net_helper(options)?;
    let account = identity.account(Some(net.helper_uid))?;
    if account.is_none() {
        check_uid(net)?;
    }
    if inherited.is_none() {
        let listener = privileges::listen(&net.socket, net.client_uid)
            .map_err(|e| format!("listening at {}: {e}", net.socket.display()))?;
        inherited = Some(vec![(SocketRole::NetHelper, listener)]);
    }
    if let Some(account) = account {
        account
            .switch(CapabilitySet::NET_ADMIN)
            .map_err(|e| format!("switching to the service account: {e}"))?;
    }
    serve(options, inherited.ok_or(NO_LISTENER)?)
}

fn serve(options: &ClientOptions, inherited: Vec<Inherited>) -> Result<(), Box<dyn Error>> {
    let net = net_helper(options)?;
    let mut inherited = inherited.into_iter();
    let fd = match (inherited.next(), inherited.next()) {
        (Some((SocketRole::NetHelper, fd)), None) => fd,
        (Some((role, _)), None) => return Err(format!("{role}: not a dhcp4net socket").into()),
        _ => return Err("needs exactly one inherited socket, netcfg".into()),
    };
    let listener =
        seqpacket::adopt_listener_at(fd, &net.socket).map_err(|e| format!("netcfg: {e}"))?;
    check_uid(net)?;
    keep_only_net_admin()?;
    let shutdown = Shutdown::try_new()?;
    let mut netlink = NetlinkSocket::open()?;
    let ifindex = lookup_index(&mut netlink, &options.iface)?;
    let policy = Policy {
        accept_mtu: options.accept_mtu,
        require_gateway: options.require_gateway,
        no_default_route: options.no_default_route,
        metric: options.route_metric,
        mac: options.mac,
        deny_cidrs: &options.deny_cidrs,
    };
    let hello = Hello {
        ifindex,
        metric: options.route_metric,
    };
    let monitor = LinkMonitor::open(ifindex)?;
    let mut helper = Helper {
        shutdown,
        listener,
        monitor,
        netlink,
        iface: options.iface,
        hello,
        policy,
        client_uid: net.client_uid,
    };
    // The interface may have gone before the monitor was watching.
    helper.check_link()?;
    helper.run().map_err(Into::into)
}

/// Run from process arguments.
///
/// # Errors
///
/// Bad arguments, or any error from [`run_with`].
pub fn run() -> Result<(), Box<dyn Error>> {
    match crate::cli::net_helper_service()? {
        Some((options, identity)) => run_as(&options, identity),
        None => Ok(()),
    }
}

// SPDX-License-Identifier: GPL-3.0-only

//! `dhcp4arp`, the ARP helper: probes addresses for conflicts on behalf of
//! `dhcp4d`, so that `dhcp4d` holds no packet socket.
//!
//! It holds one ARP packet socket per interface: inherited as `arp.<iface>`,
//! or opened at startup with `CAP_NET_RAW`, which it then gives up. The server
//! channel is either an inherited `arp-ipc` socket or a connection to a
//! named Unix listener owned by the server.
//! Its [`Engine`](super::engine::Engine) accepts [requests](super::ipc)
//! only on its own interfaces, only for exactly the addresses `dhcp4d` may
//! allocate on each, and only so many at once. It exits when `dhcp4d` closes
//! the channel, or on `SIGTERM` or `SIGINT`.

use super::engine::Allowed;
use crate::config::{ArpHelper, ServerOptions};
use crate::netlink::IfaceName;
#[cfg(any(target_os = "linux", test))]
use crate::server::activation::SocketRole;

/// What the helper may probe: each interface, and exactly the addresses that
/// may be probed on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    links: Vec<(IfaceName, Allowed)>,
    endpoint: Option<ArpHelper>,
}

impl Options {
    /// # Errors
    ///
    /// No interface, one named twice, or one with no address.
    pub fn new(links: Vec<(IfaceName, Allowed)>) -> Result<Self, String> {
        if links.is_empty() {
            return Err("no interface to probe on".into());
        }
        for (i, (iface, allowed)) in links.iter().enumerate() {
            if links[..i].iter().any(|(other, _)| other == iface) {
                return Err(format!("{iface}: allowed more than once"));
            }
            if allowed.is_empty() {
                return Err(format!("{iface}: no address to probe"));
            }
        }
        Ok(Self {
            links,
            endpoint: None,
        })
    }

    /// What `dhcp4d` with `server`'s settings may ask to probe: on each
    /// interface, exactly the addresses its directly attached pool, the
    /// interface's first, allocates. Clients behind relays are never probed.
    ///
    /// # Errors
    ///
    /// The settings do not enable ARP probing.
    pub fn for_server<L>(server: &ServerOptions<L>) -> Result<Self, String> {
        if !server.arp_probe() {
            return Err(
                "ARP probing is not enabled in these settings (arpProbe, --arp-probe)".into(),
            );
        }
        let mut links: Vec<(IfaceName, Allowed)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (iface, cfg) in server.pools() {
            if seen.insert(*iface) && cfg.server_on_link() {
                links.push((
                    *iface,
                    Allowed::new(cfg.probe_ranges(server.reservation_reload())),
                ));
            }
        }
        let mut options = Self::new(links)?;
        options.endpoint = server.arp_helper().cloned();
        Ok(options)
    }

    /// Each interface and the addresses that may be probed on it.
    #[must_use]
    pub fn links(&self) -> &[(IfaceName, Allowed)] {
        &self.links
    }
}

#[cfg(any(target_os = "linux", test))]
/// Where each inherited socket the helper needs is, by position in `roles`.
#[derive(Debug, PartialEq, Eq)]
struct Layout {
    /// The `arp.<iface>` socket of each link, in [`Options::links`] order.
    arp: Vec<usize>,
    /// The `arp-ipc` channel for a launcher-provided socket pair.
    ipc: Option<usize>,
}

#[cfg(any(target_os = "linux", test))]
/// Check that `roles` are exactly the sockets `options` needs, each once
/// (duplicates were refused when they were parsed), and nothing else.
fn layout(roles: &[SocketRole], options: &Options) -> Result<Layout, String> {
    for role in roles {
        match role {
            SocketRole::Arp(iface) if options.links.iter().any(|(i, _)| i == iface) => {}
            SocketRole::Arp(_) => {
                return Err(format!("{role}: inherited for an interface not allowed"));
            }
            SocketRole::ArpIpc if options.endpoint.is_none() => {}
            SocketRole::ArpIpc => {
                return Err("arp-ipc: unexpected channel with arpHelper.socket".into());
            }
            SocketRole::Dhcp(_) | SocketRole::Control => {
                return Err(format!("{role}: belongs to dhcp4d, not the ARP helper"));
            }
            SocketRole::NetHelper | SocketRole::Packet(_) => {
                return Err(format!(
                    "{role}: belongs to dhcp4net or dhcp4c, not the ARP helper"
                ));
            }
        }
    }
    let find = |wanted: SocketRole| {
        roles
            .iter()
            .position(|role| *role == wanted)
            .ok_or_else(|| format!("{wanted}: not inherited"))
    };
    Ok(Layout {
        arp: options
            .links
            .iter()
            .map(|(iface, _)| find(SocketRole::Arp(*iface)))
            .collect::<Result<_, _>>()?,
        ipc: options
            .endpoint
            .is_none()
            .then(|| find(SocketRole::ArpIpc))
            .transpose()?,
    })
}

#[cfg(target_os = "linux")]
mod linux {
    use std::error::Error;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::time::{Duration, Instant};

    use rustix::event::{Nsecs, PollFd, PollFlags, Secs, Timespec, poll};
    use rustix::io::Errno;
    use rustix::thread::CapabilitySet;

    use super::{Options, layout};
    use crate::arp::engine::{Engine, Limits, Link};
    use crate::arp::ipc::{REQUEST_LEN, Request, Response};
    use crate::cli::Identity;
    use crate::config::ArpHelper;
    use crate::netlink::linux::{
        ArpSocket, adopt_filtered_arp, adopt_iface_arp, bind_filtered_arp,
    };
    use crate::netlink::{IfIndex, IfaceName};
    use crate::privileges::keep_only;
    use crate::seqpacket::{Channel, Received, adopt_channel, connect_nonblocking_crediting};
    use crate::server::MonoTime;
    use crate::server::activation::{self, Inherited};
    use crate::sys::Shutdown;

    /// The most messages or frames read from one descriptor per wakeup, so a
    /// flood on one cannot starve the others.
    const MAX_BATCH: usize = 64;

    /// Read an interface's index from sysfs, which needs no socket.
    fn ifindex(iface: &IfaceName) -> Result<IfIndex, String> {
        let path = format!("/sys/class/net/{iface}/ifindex");
        let text = std::fs::read_to_string(&path).map_err(|e| format!("reading {path}: {e}"))?;
        text.trim()
            .parse()
            .map_err(|e| format!("parsing {path}: {e}"))
    }

    /// Why the event loop stopped.
    enum Stop {
        /// `SIGTERM` or `SIGINT`.
        Signal,
        /// `dhcp4d` closed its end of the channel.
        Closed,
        /// A receive error, including a request from the wrong UID.
        ReadError(io::Error),
    }

    /// The helper's sockets and probes.
    struct Helper {
        channel: Channel,
        server_uid: Option<u32>,
        arp: Vec<ArpSocket>,
        engine: Engine,
        /// Answers not yet sent to `dhcp4d`.
        outbox: Vec<Response>,
    }

    impl Helper {
        /// Send every waiting answer. One that does not fit in a full channel
        /// is dropped: `dhcp4d` times the probe out and counts it as failed.
        fn flush(&mut self) -> Result<(), Stop> {
            for response in self.outbox.drain(..) {
                match self.channel.send(&response.encode()) {
                    Ok(true) => {}
                    Ok(false) => eprintln!("dhcp4arp: channel full; dropped an answer"),
                    Err(_) => return Err(Stop::Closed),
                }
            }
            Ok(())
        }

        // SO_PEERCRED identifies the launcher which called listen(). Check
        // the kernel credentials of the process sending each request.
        fn receive_request(&self, buf: &mut [u8]) -> io::Result<Option<Received>> {
            let Some(uid) = self.server_uid else {
                return self.channel.recv(buf);
            };
            let Some((message, sender)) = self.channel.recv_with_sender(buf)? else {
                return Ok(None);
            };
            if message != Received::Closed && sender != Some(uid) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "wrong dhcp4d sender UID",
                ));
            }
            Ok(Some(message))
        }

        /// Take `dhcp4d`'s requests, at most [`MAX_BATCH`] of them.
        fn requests(&mut self, now: MonoTime) -> Result<(), Stop> {
            let mut buf = [0; REQUEST_LEN + 1];
            for _ in 0..MAX_BATCH {
                let len = match self.receive_request(&mut buf) {
                    Ok(Some(Received::Message(len))) => len,
                    Ok(Some(Received::Oversized)) => {
                        eprintln!("dhcp4arp: ignored an oversized request");
                        continue;
                    }
                    Ok(Some(Received::Closed)) => return Err(Stop::Closed),
                    Ok(None) => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(Stop::ReadError(e)),
                };
                match Request::decode(&buf[..len]) {
                    Ok(request) => self.outbox.extend(self.engine.request(request, now)),
                    Err(e) => eprintln!("dhcp4arp: ignored a malformed request: {e}"),
                }
            }
            Ok(())
        }

        /// Take the frames waiting on link `link`, at most [`MAX_BATCH`].
        /// Return true if the batch filled and another read is needed.
        fn frames(&mut self, link: usize) -> io::Result<bool> {
            let mut frame = [0; 128];
            for _ in 0..MAX_BATCH {
                match self.arp[link].socket().recv_nonblocking(&mut frame) {
                    Ok(len) => {
                        let outbox = &mut self.outbox;
                        self.engine.receive(link, &frame[..len], |r| outbox.push(r));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(true)
        }

        /// Send every probe due at `now`, and end those that are done.
        fn advance(&mut self, now: MonoTime, backlog: &[bool]) {
            let (arp, outbox) = (&self.arp, &mut self.outbox);
            self.engine.advance_with_backlog(
                now,
                |link| backlog[link],
                |link, frame| arp[link].socket().send(frame).is_ok(),
                |r| outbox.push(r),
            );
        }
    }

    fn serve(helper: &mut Helper, shutdown: &Shutdown) -> Result<Stop, Box<dyn Error>> {
        let start = Instant::now();
        loop {
            let now = MonoTime::new(start.elapsed());
            let timeout = helper.engine.wait(now).map(|wait: Duration| Timespec {
                tv_sec: Secs::try_from(wait.as_secs()).unwrap_or(Secs::MAX),
                tv_nsec: Nsecs::from(wait.subsec_nanos()),
            });
            let mut fds = Vec::with_capacity(2 + helper.arp.len());
            fds.push(PollFd::new(shutdown, PollFlags::IN));
            fds.push(PollFd::new(&helper.channel, PollFlags::IN));
            fds.extend(
                helper
                    .arp
                    .iter()
                    .map(|s| PollFd::new(s.socket(), PollFlags::IN)),
            );
            match poll(&mut fds, timeout.as_ref()) {
                Err(Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => return Err(io::Error::from(e).into()),
            }
            if !fds[0].revents().is_empty() {
                return Ok(Stop::Signal);
            }
            let requests = !fds[1].revents().is_empty();
            let mut backlog: Vec<bool> =
                fds[2..].iter().map(|fd| !fd.revents().is_empty()).collect();
            drop(fds);
            let now = MonoTime::new(start.elapsed());
            if requests && let Err(stop) = helper.requests(now) {
                return Ok(stop);
            }
            for (link, readable) in backlog.iter_mut().enumerate() {
                if !*readable {
                    continue;
                }
                match helper.frames(link) {
                    Ok(more) => *readable = more,
                    Err(e) => {
                        let outbox = &mut helper.outbox;
                        helper.engine.fail(link, |r| outbox.push(r));
                        let _ = helper.flush();
                        let iface = helper.engine.links()[link].iface;
                        return Err(format!("{iface}: reading ARP: {e}").into());
                    }
                }
            }
            // Resolve deadlines only after checking the queues for this poll.
            helper.advance(now, &backlog);
            if let Err(stop) = helper.flush() {
                return Ok(stop);
            }
        }
    }

    /// Run until `dhcp4d` closes the channel, `SIGTERM` or `SIGINT`, or failure.
    ///
    /// # Errors
    ///
    /// Missing, extra or mismatched inherited sockets, no inherited sockets
    /// without `arpHelper`, or a socket that fails.
    pub fn run_with(options: &Options) -> Result<(), Box<dyn Error>> {
        // First, before anything else opens a descriptor that could land on fd 3.
        start(options, activation::inherited()?)
    }

    /// [`run_with`], first switching to `arpHelper.helperUid` if started as root.
    pub(super) fn run_as(options: &Options, identity: Identity) -> Result<(), Box<dyn Error>> {
        let inherited = activation::inherited()?;
        let configured = options.endpoint.as_ref().map(|helper| helper.helper_uid);
        if let Some(account) = identity.account(configured)? {
            let kept = if inherited.is_none() {
                CapabilitySet::NET_RAW
            } else {
                CapabilitySet::empty()
            };
            account
                .switch(kept)
                .map_err(|e| format!("switching to the service account: {e}"))?;
        }
        start(options, inherited)
    }

    fn start(options: &Options, inherited: Option<Vec<Inherited>>) -> Result<(), Box<dyn Error>> {
        let Some(inherited) = inherited else {
            let endpoint = options.endpoint.as_ref().ok_or(
                "needs its sockets from a launcher (LISTEN_FDS), or arpHelper to open its own",
            )?;
            check_uid(endpoint)?;
            let arp = options
                .links
                .iter()
                .map(|(iface, _)| {
                    bind_filtered_arp(ifindex(iface)?, iface)
                        .map_err(|e| format!("arp.{iface}: {e}"))
                })
                .collect::<Result<Vec<_>, String>>()?;
            keep_only(CapabilitySet::empty()).map_err(|e| format!("dropping capabilities: {e}"))?;
            return probe(options, arp, connect(endpoint)?, Some(endpoint.server_uid));
        };
        let (roles, fds): (Vec<_>, Vec<_>) = inherited.into_iter().unzip();
        let layout = layout(&roles, options)?;
        let mut fds: Vec<Option<OwnedFd>> = fds.into_iter().map(Some).collect();
        let mut take = |at: usize| fds[at].take().ok_or("socket taken twice");

        let mut arp = Vec::with_capacity(options.links.len());
        // Preserve the original socket-pair contract. A supervised worker
        // must receive the same locked ARP filter as the WAN client.
        let adopt = if options.endpoint.is_some() {
            adopt_filtered_arp
        } else {
            adopt_iface_arp
        };
        for ((iface, _), &at) in options.links.iter().zip(&layout.arp) {
            let socket = adopt(take(at)?, iface, ifindex(iface)?)
                .map_err(|e| format!("arp.{iface}: {e}"))?;
            arp.push(socket);
        }
        let (channel, server_uid) = if let Some(endpoint) = &options.endpoint {
            check_uid(endpoint)?;
            (connect(endpoint)?, Some(endpoint.server_uid))
        } else {
            let fd = take(layout.ipc.ok_or("missing arp-ipc")?)?;
            (
                adopt_channel(fd).map_err(|e| format!("arp-ipc: {e}"))?,
                None,
            )
        };
        probe(options, arp, channel, server_uid)
    }

    /// The server accepts only this user, so fail before opening anything.
    fn check_uid(endpoint: &ArpHelper) -> Result<(), Box<dyn Error>> {
        if rustix::process::getuid().as_raw() != endpoint.helper_uid {
            return Err("dhcp4arp must run as arpHelper.helperUid".into());
        }
        Ok(())
    }

    fn connect(endpoint: &ArpHelper) -> Result<Channel, Box<dyn Error>> {
        Ok(connect_nonblocking_crediting(&endpoint.socket)
            .map_err(|e| format!("connecting to {}: {e}", endpoint.socket.display()))?)
    }

    /// Probe on `arp`, one socket per link in [`Options::links`] order.
    fn probe(
        options: &Options,
        arp: Vec<ArpSocket>,
        channel: Channel,
        server_uid: Option<u32>,
    ) -> Result<(), Box<dyn Error>> {
        let links = options
            .links
            .iter()
            .zip(&arp)
            .map(|((iface, allowed), socket)| Link {
                iface: *iface,
                mac: socket.mac().get(),
                allowed: allowed.clone(),
            })
            .collect();
        let shutdown = Shutdown::new()?;
        let mut helper = Helper {
            channel,
            server_uid,
            arp,
            engine: Engine::new(links, Limits::default()),
            outbox: Vec::new(),
        };
        match serve(&mut helper, &shutdown)? {
            Stop::Signal => {}
            Stop::Closed => eprintln!("dhcp4arp: dhcp4d closed the channel; exiting"),
            Stop::ReadError(error) => return Err(error.into()),
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux::run_with;

/// Run from process arguments.
///
/// # Errors
///
/// Bad arguments, or any error from [`run_with`].
#[cfg(target_os = "linux")]
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    match crate::cli::arp_helper_service()? {
        Some((options, identity)) => linux::run_as(&options, identity),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;

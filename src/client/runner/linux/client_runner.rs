// SPDX-License-Identifier: GPL-3.0-only

//! Drive the client state machine from Linux timers, sockets and signals.

use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::thread::CapabilitySet;

use super::link::LinkWatch;
use super::network::Network;
use super::poll::{ControlFds, Ready, ReceiveBudget};
use super::sockets::Sockets;
use crate::arp::linux::{ANNOUNCE_INTERVAL, Stop};
use crate::arp::{self, Observation, linux as arp_linux};
use crate::cli::{self, Identity};
use crate::client::messages::Messages;
use crate::client::runner::recovery::{DirFile, Resolver};
use crate::client::{
    AppliedLease, BootTime, ClientConfig, ClientRequest, InstallPolicy, PacerState, Received,
    RenewTarget, Session, Start, Timer, TimerInput, TransactionId, Transmission,
};
use crate::config::ClientOptions;
use crate::lease::{Lease, Mtu};
use crate::netlink::linux::{ArpSocket, LinkMonitor, NetlinkSocket, UDP_RX_BUF_LEN};
use crate::netlink::{IfIndex, IfaceName, LinkQuery};
use crate::privileges;
use crate::server::activation::{self, Inherited};
use crate::sys::{self, Renewals, Shutdown};
use crate::wire::{self, OptionOverload, ResolverOptions, UnicastMac};

/// RFC 2131 Section 3.1: base 10-second hold-off before restarting discovery after DHCPDECLINE.
const DECLINE_HOLD_OFF: Duration = Duration::from_secs(10);
const MANUAL_RENEWAL_INTERVAL: Duration = Duration::from_secs(5);

/// RFC 5227 section 2.1.1 counts conflicts during probing and while bound.
/// Keep the history across short bindings and renewals. Only a full
/// rate-limit interval of continuous use breaks a run of conflicts.
#[derive(Default)]
struct ConflictBackoff {
    count: u8,
    bound_since: Option<Instant>,
    retry_at: Option<Instant>,
}

impl ConflictBackoff {
    const RATE_LIMIT_INTERVAL: Duration = Duration::from_secs(60);
    const PROBE_RETRY: Duration = Duration::from_secs(1);

    fn bound(&mut self, now: Instant) {
        self.bound_since.get_or_insert(now);
        self.retry_at = None;
    }

    fn unbound(&mut self, now: Instant) {
        if self
            .bound_since
            .take()
            .is_some_and(|since| now.saturating_duration_since(since) >= Self::RATE_LIMIT_INTERVAL)
        {
            self.count = 0;
        }
    }

    fn decline(&mut self, now: Instant) -> Duration {
        // 10, 20, 40, then 80s. This reaches the required minimum
        // spacing well before the tenth conflict, even with no traffic.
        let delay = DECLINE_HOLD_OFF * (1 << self.count.min(3));
        self.count = self.count.saturating_add(1);
        self.retry_at = Some(now + delay);
        delay
    }

    fn remaining(&self, now: Instant) -> Option<Duration> {
        self.retry_at.filter(|at| *at > now).map(|at| at - now)
    }
}

struct ClientRunner<'config> {
    iface: &'config IfaceName,
    ifindex: IfIndex,
    messages: Messages<'config>,
    overload: OptionOverload,
    lease_file: Option<DirFile>,
    resolver: Resolver,
    network: Network,
    watch: LinkWatch,
    shutdown: Shutdown,
    renewals: Renewals,
    last_renewal: Option<Instant>,
    sockets: Sockets,
    session: Session<'config>,
    epoch: Instant,
    pacer: PacerState,
    backoff: ConflictBackoff,
    next_announcement: Option<Instant>,
}

impl ClientRunner<'_> {
    fn reset_transport(&mut self) {
        self.sockets.end_acquisition();
        self.pacer.reset();
        self.next_announcement = None;
    }

    fn clear_active(&mut self) -> io::Result<()> {
        let previous = self.session.reset();
        self.deconfigure(previous)
    }

    fn deconfigure(&mut self, previous: Option<AppliedLease>) -> io::Result<()> {
        self.backoff.unbound(Instant::now());
        self.resolver = Resolver::default();
        if let Some(file) = &self.lease_file
            && let Err(e) = file.remove()
        {
            eprintln!("dhcp4c: removing {}: {e}", file.path.display());
        }
        if let Some(applied) = previous {
            self.network.release(applied)?;
        }
        self.reset_transport();
        Ok(())
    }

    /// A changed address invalidates even a live lease. Do not send a queued
    /// packet for the old identity or try to release it under the new one.
    fn refresh_mac(&mut self) -> io::Result<bool> {
        let current = self.watch.mac()?;
        if self.session.mac() == current.get() {
            return Ok(false);
        }
        self.change_mac(current)?;
        Ok(true)
    }

    fn change_mac(&mut self, current: UnicastMac) -> io::Result<()> {
        let previous = self.session.reset_with_mac(current);
        self.deconfigure(previous)
    }

    fn send_release(&mut self) -> io::Result<()> {
        let mac = self.watch.mac()?.get();
        if mac != self.session.mac() {
            return Ok(());
        }
        let Some(lease) = self.session.live_lease(BootTime(sys::boot_time()?)) else {
            return Ok(());
        };
        let server = lease.server_id.get();
        let (raw, len) = wire::encode_release(
            sys::random_u32()?,
            mac,
            lease.ip.get(),
            server,
            self.messages.encoding(sys::random_u32)?,
        );
        self.sockets.send_udp(&raw[..len], server)
    }

    fn send_request(
        &mut self,
        Transmission { request: req, secs }: Transmission,
    ) -> io::Result<()> {
        if self.refresh_mac()? {
            return Ok(());
        }
        let mac = self.session.mac();
        let encoding = self.messages.encoding(sys::random_u32)?;
        let (raw, len) = req.encode(mac, secs, encoding, self.messages.parameters());
        let attempt = match req {
            ClientRequest::Discover { attempt, .. } => {
                self.resolver = Resolver::default();
                attempt
            }
            ClientRequest::Request { attempt, .. }
            | ClientRequest::RebootRequest { attempt, .. } => attempt,
            ClientRequest::Renew {
                target,
                remaining_secs,
                ..
            } => {
                if self
                    .session
                    .live_lease(BootTime(sys::boot_time()?))
                    .is_none()
                {
                    return self.clear_active();
                }
                let dst = match target {
                    RenewTarget::Unicast(srv) => srv.get(),
                    RenewTarget::Broadcast => Ipv4Addr::BROADCAST,
                };
                if let Err(e) = self.sockets.send_udp(&raw[..len], dst) {
                    eprintln!("dhcp4c: send_to({dst}): {e}");
                }
                let now = Instant::now();
                self.last_renewal = Some(now);
                self.pacer
                    .record_renew_tx(now.duration_since(self.epoch).as_secs(), remaining_secs);
                return Ok(());
            }
        };
        if let Err(e) = self.sockets.broadcast(&raw[..len], mac) {
            eprintln!("dhcp4c: packet send_dhcp_broadcast: {e}");
        }
        let jitter = sys::random_u32().unwrap_or(1).to_ne_bytes()[0];
        self.pacer
            .record_tx(self.epoch.elapsed().as_secs(), attempt, jitter);
        Ok(())
    }

    fn drive_timers(&mut self, manual_renewal: bool) -> io::Result<()> {
        let input = TimerInput {
            retry_due: self.pacer.due(self.epoch.elapsed().as_secs()),
            manual_renewal,
        };
        let tick = self
            .session
            .on_timer(BootTime(sys::boot_time()?), input, |start| {
                match start {
                    Start::Acquisition => {
                        self.messages.begin_acquisition(sys::random_u32)?;
                        self.sockets.begin_acquisition()?;
                    }
                    Start::Renewal => self.sockets.drain_udp(),
                }
                sys::random_u32().map(TransactionId::new)
            })?;
        match tick {
            Timer::Wait => (),
            Timer::Restart => self.reset_transport(),
            Timer::Expired(old) => return self.deconfigure(Some(old)),
            Timer::Send(tx) => self.send_request(tx)?,
        }
        Ok(())
    }

    fn carrier_down(&mut self) -> io::Result<()> {
        if let Some(old) = self.session.reset() {
            self.deconfigure(Some(old))
        } else {
            self.reset_transport();
            Ok(())
        }
    }

    fn send_decline(&mut self, lease: Lease) -> io::Result<()> {
        if self.refresh_mac()? {
            return Ok(());
        }
        let mac = self.session.mac();
        let (raw, len) = wire::encode_decline(
            sys::random_u32()?,
            mac,
            lease.ip.get(),
            lease.server_id.get(),
            self.messages.encoding(sys::random_u32)?,
        );
        self.sockets.broadcast(&raw[..len], mac)
    }

    fn decline(&mut self, lease: Lease) -> io::Result<()> {
        // RFC 5227 section 2.4(a). Stop using the disputed address immediately.
        self.clear_active()?;
        if let Err(e) = self.send_decline(lease) {
            eprintln!("dhcp4c: {}: sending DHCPDECLINE: {e}", self.iface);
        }
        let hold_off = self.backoff.decline(Instant::now());
        eprintln!(
            "dhcp4c: {}: IP {} conflict detected (streak {}), backing off {}s",
            self.iface,
            lease.ip,
            self.backoff.count,
            hold_off.as_secs()
        );
        Ok(())
    }

    fn bound_arp(&self) -> Option<(&ArpSocket, Lease)> {
        Some((
            self.sockets.arp.as_ref()?,
            self.session.live_lease(BootTime(sys::boot_time().ok()?))?,
        ))
    }

    fn announce(&self) {
        if let Some((arp, lease)) = self.bound_arp() {
            let frame = arp::build_arp_announce_frame(self.session.mac(), lease.ip.get());
            if let Err(e) = arp.socket().send(&frame) {
                eprintln!("dhcp4c: {}: ARP announcement failed: {e}", self.iface);
            }
        }
    }

    fn receive(&mut self, buf: &mut [u8; UDP_RX_BUF_LEN]) -> io::Result<()> {
        let Some(bytes) = self.sockets.recv(self.session.state(), buf) else {
            return Ok(());
        };
        let Ok((packet, resolver)) = wire::decode_client(bytes, self.overload) else {
            return Ok(());
        };
        let previous = self.session.applied();
        let mac = self.session.mac();
        let pending = match self.session.on_packet(&packet, BootTime(sys::boot_time()?)) {
            Received::Wait => return Ok(()),
            Received::Deconfigure(old) => return self.deconfigure(old),
            Received::Send(tx) => {
                if self.lease_file.is_some() {
                    self.resolver.merge(resolver);
                }
                return self.send_request(tx);
            }
            Received::Apply(pending) => pending,
        };

        // A renewal must keep the existing address. Only a new acquisition
        // requires conflict detection and a switch from raw to UDP sockets.
        if previous.is_none() {
            if let Some(arp) = &self.sockets.arp {
                let lease = pending.lease();
                let conflict = Stop::Signal(&self.shutdown).detect_conflict(
                    self.ifindex,
                    Some(arp.socket()),
                    mac,
                    lease.ip,
                    arp_linux::probe_jitter_ms(sys::random_u32()?),
                );
                match conflict {
                    Err(e) => {
                        eprintln!("dhcp4c: {}: ARP conflict detection failed: {e}", self.iface);
                        self.backoff.retry_at = Some(Instant::now() + ConflictBackoff::PROBE_RETRY);
                        return Ok(());
                    }
                    Ok(_) if self.shutdown.requested() => return Ok(()),
                    Ok(true) => return self.decline(lease),
                    Ok(false) => (),
                }
            }
            // Ignore signals received while acquiring or probing this address.
            self.renewals.take()?;
        }
        // Probing may have blocked while the link changed identity.
        let current = self.watch.mac()?;
        if current.get() != mac {
            return self.change_mac(current);
        }
        // Network operations may consume the last seconds of either lease.
        // Never restore or publish an expired assignment.
        let live = |now| previous.is_none_or(|old| old.expires_at.is_live(now));
        let installed = pending.install(BootTime(sys::boot_time()?), |old, next| {
            self.network
                .update(old, next, || sys::boot_time().is_ok_and(live))
        })?;
        let Some(next) = installed else {
            if previous.is_none() || !live(sys::boot_time()?) {
                self.clear_active()?;
            }
            return Ok(());
        };
        if previous.is_none() {
            self.sockets.end_acquisition();
            self.sockets.drain_udp();
        }
        self.pacer.reset();
        self.backoff.bound(Instant::now());
        let now = sys::boot_time()?;
        let remaining = next.expires_at.remaining(now);
        if !live(now) || remaining.is_zero() {
            return self.clear_active();
        }
        self.publish(resolver, remaining);
        if previous.is_none() && self.sockets.arp.is_some() {
            self.announce();
            self.next_announcement = Some(Instant::now() + ANNOUNCE_INTERVAL);
        }
        Ok(())
    }

    fn publish(&mut self, options: ResolverOptions<'_>, remaining: Duration) {
        let (Some(file), Some(lease)) = (&self.lease_file, self.session.state().lease()) else {
            return;
        };
        self.resolver.merge(options);
        if let Err(e) = self
            .resolver
            .publish(file, self.iface, lease, remaining.as_secs())
        {
            eprintln!("dhcp4c: publishing {}: {e}", file.path.display());
            let _ = file.remove();
        }
    }

    fn control_fds(&self) -> ControlFds<'_> {
        ControlFds {
            shutdown: self.shutdown.as_fd(),
            renew: self.renewals.as_fd(),
            link: self.watch.fd(),
            helper: self.network.helper_fd(),
        }
    }

    fn wait_active(
        &mut self,
        dhcp: &mut ReceiveBudget,
        arp: &mut ReceiveBudget,
    ) -> io::Result<Ready> {
        // Limit signal bursts even with immediate ACKs. Normal timers take priority.
        let manual = self.renewals.take()?
            && self
                .last_renewal
                .is_none_or(|last| last.elapsed() >= MANUAL_RENEWAL_INTERVAL);
        self.drive_timers(manual)?;
        if self.shutdown.requested() {
            return Ok(Ready::default());
        }
        let now = Instant::now();
        if self.next_announcement.is_some_and(|at| at <= now) {
            self.next_announcement = None;
            self.announce();
        }
        let retry = self
            .pacer
            .secs_until_due(now.duration_since(self.epoch).as_secs());
        let mut wait = self
            .session
            .timeout(BootTime(sys::boot_time()?), Duration::from_secs(retry));
        if let Some(at) = self.next_announcement {
            wait = wait.min(at.saturating_duration_since(now));
        }
        if let Some(reopen) = self.watch.until_reopen(now) {
            wait = wait.min(reopen);
        }
        if wait.is_zero() {
            return Ok(Ready::default());
        }
        let packet = dhcp.permit(self.sockets.dhcp_fd(self.session.state()), now, &mut wait);
        let arp_fd = self.bound_arp().map(|(socket, _)| socket.socket().as_fd());
        let arp = arp.permit(arp_fd, now, &mut wait);
        self.control_fds().wait(Some(wait), packet, arp)
    }

    fn event_loop(&mut self) -> io::Result<()> {
        let mut rx_buf = [0u8; UDP_RX_BUF_LEN];
        let start = Instant::now();
        let mut dhcp = ReceiveBudget::new(start);
        let mut arp = ReceiveBudget::new(start);
        if !self.watch.up() {
            self.carrier_down()?;
        }
        while !self.shutdown.requested() {
            let now = Instant::now();
            if self.watch.recover(now) {
                self.carrier_down()?;
            }
            let retry = self.backoff.remaining(now);
            let ready = if !self.watch.up() || retry.is_some() {
                self.renewals.take()?;
                let timeout = self.watch.until_reopen(now).into_iter().chain(retry).min();
                self.control_fds().wait(timeout, None, None)?
            } else {
                self.wait_active(&mut dhcp, &mut arp)?
            };

            // A lost link or an ARP claim takes precedence over a queued ACK.
            if ready.link {
                if self.watch.drain(Instant::now()) {
                    self.carrier_down()?;
                    continue;
                }
                if self.refresh_mac()? {
                    continue;
                }
            }
            if ready.arp
                && let Some((socket, lease)) = self.bound_arp()
            {
                arp.consume();
                if arp_linux::recv_conflict(
                    socket.socket(),
                    self.session.mac(),
                    lease.ip.get(),
                    Observation::Bound,
                )? {
                    self.decline(lease)?;
                    continue;
                }
            }
            if ready.packet {
                dhcp.consume();
                self.receive(&mut rx_buf)?;
            }
        }
        if self.session.applied().is_some() {
            // A failed RELEASE must never prevent local cleanup.
            if let Err(e) = self.send_release() {
                eprintln!("dhcp4c: sending DHCPRELEASE: {e}");
            }
            self.clear_active()?;
        }
        Ok(())
    }
}

/// Run `dhcp4c` from process arguments. With `--check-config`, exit
/// after validation. Use [`run_with`] to supply options directly.
///
/// # Errors
///
/// Reports argument, service account and runtime errors.
pub fn run() -> Result<(), Box<dyn Error>> {
    match cli::client_service()? {
        Some((options, identity)) => run_as(&options, identity),
        None => Ok(()),
    }
}

/// Run on a single-threaded process until SIGTERM, SIGINT or failure.
/// SIGUSR1 requests early renewal. Other threads, if present, must already
/// block all three signals.
/// With inherited sockets, drop all capabilities on the calling thread
/// except `CAP_NET_ADMIN` when configuring the interface directly.
pub fn run_with(args: &ClientOptions) -> Result<(), Box<dyn Error>> {
    args.validate()?;
    // First, before anything else opens a descriptor that could land on fd 3.
    serve(args, activation::inherited()?)
}

/// [`run_with`], first switching to the client's account if started as root.
fn run_as(args: &ClientOptions, identity: Identity) -> Result<(), Box<dyn Error>> {
    let inherited = activation::inherited()?;
    let configured = args.net_helper.as_ref().map(|helper| helper.client_uid);
    if let Some(account) = identity.account(configured)? {
        let mut kept = CapabilitySet::empty();
        if inherited.is_none() {
            kept |= CapabilitySet::NET_RAW | CapabilitySet::NET_BIND_SERVICE;
        }
        if args.net_helper.is_none() {
            kept |= CapabilitySet::NET_ADMIN;
        }
        let dirs = [&args.state_file, &args.lease_file]
            .into_iter()
            .flatten()
            .map(|file| privileges::parent(file));
        for dir in dirs.clone() {
            account
                .create_dir(dir, RUN_DIR_MODE)
                .map_err(|e| format!("creating {}: {e}", dir.display()))?;
        }
        account
            .switch(kept)
            .map_err(|e| format!("switching to the service account: {e}"))?;
        for dir in dirs {
            privileges::check_writable(dir)
                .map_err(|e| format!("writing to {}: {e}", dir.display()))?;
        }
    }
    serve(args, inherited)
}

/// The directory of the state and lease files: others may read the lease.
const RUN_DIR_MODE: u32 = 0o755;

fn serve(args: &ClientOptions, inherited: Option<Vec<Inherited>>) -> Result<(), Box<dyn Error>> {
    if inherited.is_some() {
        let kept = if args.net_helper.is_some() {
            CapabilitySet::empty()
        } else {
            CapabilitySet::NET_ADMIN
        };
        privileges::keep_only(kept)?;
    }
    let shutdown = Shutdown::try_new()?;
    let renewals = Renewals::try_new()?;
    // Open each file's directory once; later access goes through it.
    let open = |path: &Path| {
        DirFile::open(path).map_err(|e| format!("opening the directory of {}: {e}", path.display()))
    };
    let state_file = args.state_file.as_deref().map(open).transpose()?;
    let lease_file = args.lease_file.as_deref().map(open).transpose()?;
    if let (Some(state), Some(lease)) = (&state_file, &lease_file)
        && state.collides_with(lease)?
    {
        return Err("leaseFile and stateFile must have distinct paths and temporary files".into());
    }
    // Resolve the name once; everything after names the interface by index,
    // so a rename or a new interface taking the name cannot redirect it.
    let mut netlink = NetlinkSocket::open()?;
    let link = netlink
        .link(LinkQuery::Name(&args.iface))
        .map_err(|e| format!("looking up {}: {e}", args.iface))?;
    let ifindex = link.ifindex;
    // Before anything changes: a socket that is not what the client would
    // have made stops it here.
    let provided = inherited
        .map(|sockets| Sockets::inherited(sockets, args, ifindex))
        .transpose()?;
    let read_link = |netlink: &mut NetlinkSocket| {
        netlink
            .link(LinkQuery::Index(ifindex))
            .map_err(|e| format!("reading {} (index {ifindex}): {e}", args.iface))
    };
    let mut network = Network::open(args, ifindex, state_file)?;
    network.bring_up(args, link.address.and_then(UnicastMac::new))?;
    let mac = read_link(&mut netlink)?
        .address
        .and_then(UnicastMac::new)
        .ok_or_else(|| format!("{} has no unicast Ethernet address", args.iface))?;
    if args.mac.is_some_and(|requested| requested != mac) {
        return Err(format!("{} did not retain the configured MAC address", args.iface).into());
    }
    let link_mon = LinkMonitor::open(ifindex)?;

    if let Some(file) = &lease_file {
        file.remove()?;
    }
    let messages = Messages::new(args);
    let previous = messages.previous_address(network.recover()?);
    network
        .purge()
        .map_err(|e| format!("removing stale dhcp4c settings on {}: {e}", args.iface))?;
    let baseline_mtu = read_link(&mut netlink)?
        .mtu
        .filter(|_| args.accept_mtu)
        .and_then(|mtu| u16::try_from(mtu).ok())
        .and_then(Mtu::new);
    let mut cfg = ClientConfig::new(mac.get())
        .with_client_id(args.client_id.as_ref())
        .with_deny_cidrs(&args.deny_cidrs);
    cfg.require_gateway = args.require_gateway;
    let sockets = Sockets::start(provided, ifindex, args)?;
    ClientRunner {
        iface: &args.iface,
        ifindex,
        messages,
        overload: if args.accept_overload {
            OptionOverload::Accept
        } else {
            OptionOverload::Reject
        },
        lease_file,
        resolver: Resolver::default(),
        network,
        watch: LinkWatch::new(args.iface, ifindex, netlink, link_mon),
        shutdown,
        renewals,
        last_renewal: None,
        sockets,
        session: Session::new(
            cfg,
            previous,
            InstallPolicy {
                baseline_mtu,
                no_default_route: args.no_default_route,
            },
        ),
        epoch: Instant::now(),
        pacer: PacerState::new(),
        backoff: ConflictBackoff::default(),
        next_announcement: None,
    }
    .event_loop()?;
    Ok(())
}

#[cfg(test)]
mod tests;

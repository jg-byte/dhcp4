// SPDX-License-Identifier: GPL-3.0-only

//! Drive the DHCP state machine with Linux sockets, carrier events and timers.

mod link;
mod network;
mod phase;
mod poll;
mod sockets;

use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::thread::CapabilitySet;

use super::{DirFile, Resolver};
use crate::arp::linux::{ANNOUNCE_INTERVAL, Stop, probe_jitter_ms, recv_conflict};
use crate::arp::{Observation, build_arp_announce_frame};
use crate::cli::Identity;
use crate::client::{
    AcquireState, Action, ClientConfig, ClientRequest, LeasePhase, RenewTarget, State,
};
use crate::config::ClientOptions;
use crate::lease::{Lease, Mtu};
use crate::netlink::linux::{ArpSocket, LinkMonitor, NetlinkSocket, UDP_RX_BUF_LEN};
use crate::netlink::{IfIndex, IfaceName, LinkQuery};
use crate::privileges::{check_writable, parent};
use crate::server::activation::{self, Inherited};
use crate::sys::{Renewals, Shutdown, boot_time, random_u32};
use crate::wire::{
    ClientIdentity, ResolverOptions, UnicastMac, decode_client, encode_decline, encode_discover,
    encode_release, encode_request, wan_prl,
};
use link::LinkWatch;
use network::Network;
use phase::{Exchange, Phase};
use poll::{ControlFds, Ready, ReceiveBudget};
use sockets::Sockets;

/// RFC 2131 Section 3.1: base 10-second hold-off before restarting discovery after DHCPDECLINE.
const DECLINE_HOLD_OFF: Duration = Duration::from_secs(10);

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

struct ClientRunner<'a> {
    iface: &'a IfaceName,
    ifindex: IfIndex,
    cfg: ClientConfig<'a>,
    id: ClientIdentity<'a>,
    prl: &'static [u8],
    accept_overload: bool,
    no_default_route: bool,
    baseline_mtu: Option<Mtu>,
    lease_file: Option<DirFile>,
    resolver: Resolver,
    network: Network,
    watch: LinkWatch,
    shutdown: Shutdown,
    renewals: Renewals,
    last_renewal: Option<Instant>,
    sockets: Sockets,
    phase: Phase,
    exchange: Exchange,
    backoff: ConflictBackoff,
    next_announcement: Option<Instant>,
}

impl ClientRunner<'_> {
    fn restart(&mut self) {
        self.sockets.end_acquisition();
        self.phase = Phase::start(None);
        self.exchange.reset();
        self.next_announcement = None;
    }

    fn clear_active(&mut self) -> io::Result<()> {
        self.backoff.unbound(Instant::now());
        self.resolver = Resolver::default();
        if let Some(file) = &self.lease_file
            && let Err(e) = file.remove()
        {
            eprintln!("dhcp4c: removing {}: {e}", file.path.display());
        }
        if let Some(applied) = self.phase.applied() {
            self.network.release(applied)?;
        }
        self.restart();
        Ok(())
    }

    /// A failed RELEASE must never prevent local cleanup.
    fn send_release(&self, lease: Lease) {
        let Ok(xid) = random_u32() else { return };
        let server = lease.server_id.get();
        let (raw, len) = encode_release(xid, self.cfg.mac, lease.ip.get(), server, &self.id);
        let _ = self.sockets.send_udp(&raw[..len], server);
    }

    fn send_request(&mut self, req: ClientRequest) -> io::Result<()> {
        let secs = self.exchange.secs(req, boot_time()?);
        let mac = self.cfg.mac;
        let prl = self.prl;
        let request = |xid, ip, server| {
            encode_request(
                xid,
                mac,
                secs,
                Ipv4Addr::UNSPECIFIED,
                Some(ip),
                server,
                &self.id,
                prl,
            )
        };
        let ((raw, len), attempt) = match req {
            ClientRequest::Discover { xid, attempt } => {
                self.resolver = Resolver::default();
                (encode_discover(xid, mac, secs, &self.id, prl), attempt)
            }
            ClientRequest::Request {
                xid,
                offer,
                attempt,
            } => (
                request(xid, offer.ip.get(), Some(offer.server_id.get())),
                attempt,
            ),
            ClientRequest::RebootRequest { xid, ip, attempt } => {
                (request(xid, ip.get(), None), attempt)
            }
            ClientRequest::Renew {
                xid,
                ciaddr,
                target,
                remaining_secs,
                ..
            } => {
                let dst = match target {
                    RenewTarget::Unicast(srv) => srv.get(),
                    RenewTarget::Broadcast => Ipv4Addr::BROADCAST,
                };
                let (raw, len) =
                    encode_request(xid, mac, secs, ciaddr.get(), None, None, &self.id, prl);
                if let Err(e) = self.sockets.send_udp(&raw[..len], dst) {
                    eprintln!("dhcp4c: send_to({dst}): {e}");
                }
                let now = Instant::now();
                self.last_renewal = Some(now);
                self.exchange.record_renewal(now, remaining_secs);
                return Ok(());
            }
        };
        if let Err(e) = self.sockets.broadcast(&raw[..len], mac) {
            eprintln!("dhcp4c: packet send_dhcp_broadcast: {e}");
        }
        let jitter = random_u32().unwrap_or(1).to_ne_bytes()[0];
        self.exchange.record_tx(Instant::now(), attempt, jitter);
        Ok(())
    }

    /// Only a new acquisition or the first renewal needs a fresh XID.
    fn drive_timers(&mut self, manual: bool) -> io::Result<()> {
        let elapsed = self.phase.lease_elapsed(boot_time()?);
        let state = self.phase.state();
        let fresh_xid = match state {
            State::Acquiring(AcquireState::Init | AcquireState::InitReboot { .. }) => {
                self.sockets.begin_acquisition()?;
                random_u32()?
            }
            State::Leased(leased)
                if matches!(leased.phase, LeasePhase::Bound)
                    && (manual || elapsed >= u64::from(leased.lease.timers.t1_secs()))
                    && elapsed < u64::from(leased.lease.timers.lease_secs()) =>
            {
                self.sockets.drain_udp();
                let xid = random_u32()?;
                return self.step(state.on_renew(elapsed, xid), ResolverOptions::default());
            }
            _ => 0,
        };
        let due = self.exchange.retry_secs(Instant::now()) == 0;
        self.step(
            state.on_tick(elapsed, due, fresh_xid),
            ResolverOptions::default(),
        )
    }

    fn receive(&mut self, buf: &mut [u8; UDP_RX_BUF_LEN]) -> io::Result<()> {
        let Some(bytes) = self.sockets.recv(self.phase.state(), buf) else {
            return Ok(());
        };
        let Ok((packet, resolver)) = decode_client(bytes, self.accept_overload) else {
            return Ok(());
        };
        self.step(
            self.phase.on_packet(&self.cfg, &packet, boot_time()?),
            resolver,
        )
    }

    /// Commit a new binding only after the network changes succeed.
    fn step(
        &mut self,
        (next, action): (State, Action),
        resolver: ResolverOptions<'_>,
    ) -> io::Result<()> {
        match action {
            Action::ReleaseAndDeconfig(lease) => {
                self.send_release(lease);
                self.clear_active()
            }
            Action::Deconfig => self.clear_active(),
            Action::ApplyLease(lease) => self.apply_lease(lease, resolver),
            Action::None => {
                if next == State::INIT {
                    self.restart();
                }
                Ok(())
            }
            Action::Send(req) => {
                self.phase.prepare_send(next)?;
                if self.lease_file.is_some() && matches!(req, ClientRequest::Request { .. }) {
                    self.resolver.merge(resolver);
                }
                self.send_request(req)
            }
        }
    }

    fn carrier_down(&mut self) -> io::Result<()> {
        self.step(
            self.phase.state().on_carrier_down(),
            ResolverOptions::default(),
        )
    }

    fn send_decline(&self, lease: Lease) -> io::Result<()> {
        let (raw, len) = encode_decline(
            random_u32()?,
            self.cfg.mac,
            lease.ip.get(),
            lease.server_id.get(),
            &self.id,
        );
        self.sockets.broadcast(&raw[..len], self.cfg.mac)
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
        Some((self.sockets.arp.as_ref()?, self.phase.state().lease()?))
    }

    fn announce(&self) {
        if let Some((arp, lease)) = self.bound_arp() {
            let frame = build_arp_announce_frame(self.cfg.mac, lease.ip.get());
            if let Err(e) = arp.socket().send(&frame) {
                eprintln!("dhcp4c: {}: ARP announcement failed: {e}", self.iface);
            }
        }
    }

    fn check_acd(&mut self, lease: Lease) -> io::Result<bool> {
        let Some(arp) = &self.sockets.arp else {
            return Ok(true);
        };
        let initial_delay_ms = probe_jitter_ms(random_u32()?);
        let conflict = match Stop::Signal(&self.shutdown).detect_conflict(
            self.ifindex,
            Some(arp.socket()),
            self.cfg.mac,
            lease.ip,
            initial_delay_ms,
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("dhcp4c: {}: ARP conflict detection failed: {e}", self.iface);
                self.backoff.retry_at = Some(Instant::now() + ConflictBackoff::PROBE_RETRY);
                return Ok(false);
            }
        };
        if self.shutdown.requested() {
            return Ok(false);
        }
        if conflict {
            self.decline(lease)?;
        }
        Ok(!conflict)
    }

    fn apply_lease(&mut self, lease: Lease, resolver: ResolverOptions<'_>) -> io::Result<()> {
        let previous = self.phase.applied();
        let Some(mut next) = self.exchange.assignment(lease, self.baseline_mtu)? else {
            return Ok(());
        };
        // Keep the DHCP gateway for validation and publication. The recovery
        // record and both network backends see only what gets installed.
        if self.no_default_route {
            next.gateway = None;
        }
        let new_ip = previous.is_none_or(|p| p.ip != next.ip);
        if new_ip && !self.check_acd(lease)? {
            return Ok(());
        }
        // Probing or network operations may consume the last seconds of
        // either lease. Never restore or publish an expired assignment.
        let live = |now| previous.is_none_or(|old| old.expires_at.boot_time() > now);
        let now = boot_time()?;
        if !live(now) || next.expires_at.lifetime(now).is_none() {
            return self.clear_active();
        }
        if previous.is_none() {
            // Ignore signals received while acquiring or probing this address.
            self.renewals.take()?;
        }
        let committed = self
            .network
            .update(previous, next, || boot_time().is_ok_and(live))?;
        if !committed {
            if !live(boot_time()?) {
                self.clear_active()?;
            }
            return Ok(());
        }
        if previous.is_none() {
            self.sockets.end_acquisition();
            self.sockets.drain_udp();
        }
        self.phase = Phase::bound(lease, next);
        self.exchange.reset();
        self.backoff.bound(Instant::now());
        let now = boot_time()?;
        let remaining = next.expires_at.remaining(now);
        if !live(now) || remaining.is_zero() {
            return self.clear_active();
        }
        self.publish(resolver, remaining);
        if new_ip && self.sockets.arp.is_some() {
            self.announce();
            self.next_announcement = Some(Instant::now() + ANNOUNCE_INTERVAL);
        }
        Ok(())
    }

    fn publish(&mut self, options: ResolverOptions<'_>, remaining: Duration) {
        let (Some(file), Some(lease)) = (&self.lease_file, self.phase.state().lease()) else {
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
        // Even with immediate ACKs, a signal burst cannot start more than
        // one exchange per five seconds. Normal timers always take priority.
        let manual = self.renewals.take()?
            && self
                .last_renewal
                .is_none_or(|last| last.elapsed() >= Duration::from_secs(5));
        self.drive_timers(manual)?;
        if self.shutdown.requested() {
            return Ok(Ready::default());
        }
        let now = Instant::now();
        if self.next_announcement.is_some_and(|at| at <= now) {
            self.next_announcement = None;
            self.announce();
        }
        let mut wait = self
            .phase
            .timeout(boot_time()?, self.exchange.retry_secs(now));
        if let Some(at) = self.next_announcement {
            wait = wait.min(at.saturating_duration_since(now));
        }
        if let Some(reopen) = self.watch.until_reopen(now) {
            wait = wait.min(reopen);
        }
        if wait.is_zero() {
            return Ok(Ready::default());
        }
        let packet = dhcp.permit(self.sockets.dhcp_fd(self.phase.state()), now, &mut wait);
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
            if ready.link && self.watch.drain(Instant::now()) {
                self.carrier_down()?;
                continue;
            }
            if ready.arp
                && let Some((socket, lease)) = self.bound_arp()
            {
                arp.consume();
                if recv_conflict(
                    socket.socket(),
                    self.cfg.mac,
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
        self.step(self.phase.state().on_shutdown(), ResolverOptions::default())
    }
}

/// Run on a single-threaded process until SIGTERM, SIGINT or failure.
/// SIGUSR1 requests early renewal. Other threads, if present, must already
/// block all three signals.
pub fn run_with(args: &ClientOptions) -> Result<(), Box<dyn Error>> {
    args.validate()?;
    // First, before anything else opens a descriptor that could land on fd 3.
    serve(args, activation::inherited()?)
}

/// [`run_with`], first switching to the client's account if started as root.
pub(super) fn run_as(args: &ClientOptions, identity: Identity) -> Result<(), Box<dyn Error>> {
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
            .map(|file| parent(file));
        for dir in dirs.clone() {
            account
                .create_dir(dir, RUN_DIR_MODE)
                .map_err(|e| format!("creating {}: {e}", dir.display()))?;
        }
        account
            .switch(kept)
            .map_err(|e| format!("switching to the service account: {e}"))?;
        for dir in dirs {
            check_writable(dir).map_err(|e| format!("writing to {}: {e}", dir.display()))?;
        }
    }
    serve(args, inherited)
}

/// The directory of the state and lease files: others may read the lease.
const RUN_DIR_MODE: u32 = 0o755;

fn serve(args: &ClientOptions, inherited: Option<Vec<Inherited>>) -> Result<(), Box<dyn Error>> {
    let shutdown = Shutdown::new()?;
    let renewals = Renewals::new()?;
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
    if let Some(requested) = args.mac
        && link.address.and_then(UnicastMac::new) != Some(requested)
    {
        network
            .set_mac(requested)
            .map_err(|e| format!("setting MAC on {}: {e}", args.iface))?;
    }
    network
        .set_link_up()
        .map_err(|e| format!("bringing {} up: {e}", args.iface))?;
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
    let previous = network.recover()?;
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
        cfg,
        id: ClientIdentity {
            hostname: args.hostname.as_ref(),
            vendor_class: args.vendor_class.as_ref(),
            client_id: args.client_id.as_ref(),
        },
        prl: wan_prl(args.accept_mtu, args.lease_file.is_some()),
        accept_overload: args.accept_overload,
        no_default_route: args.no_default_route,
        baseline_mtu,
        lease_file,
        resolver: Resolver::default(),
        network,
        watch: LinkWatch::new(args.iface, ifindex, netlink, link_mon),
        shutdown,
        renewals,
        last_renewal: None,
        sockets,
        phase: Phase::start(previous),
        exchange: Exchange::new(Instant::now()),
        backoff: ConflictBackoff::default(),
        next_announcement: None,
    }
    .event_loop()?;
    Ok(())
}

#[cfg(test)]
mod tests;

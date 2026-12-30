// SPDX-License-Identifier: GPL-3.0-only

//! Protocol operations common to embedded servers and dhcp4d. Sockets,
//! clocks, durable storage and ARP observations are supplied by adapters.

use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use super::probes::{Probe, Probes};
use super::{CommitMode, Incoming, Lane};
use crate::arp::ipc::Token;
use crate::config::ServerOptions;
use crate::server::transaction::Target;
use crate::server::{
    Action, Assign, IfaceName, LeaseStore, LocalRateLimiter, MonoTime, Pool, PoolId, ProbeOutcome,
    RateLimiter, ReplyTarget,
};
use crate::wire::{DecodeError, Hostname, MAX_PACKET_LEN};

/// An encoded DHCP reply for the receiving interface.
#[derive(Debug, PartialEq, Eq)]
pub struct ReplyDatagram {
    iface: IfaceName,
    target: ReplyTarget,
    bytes: [u8; MAX_PACKET_LEN],
    len: usize,
}

impl ReplyDatagram {
    /// Send on this interface.
    #[must_use]
    pub const fn interface(&self) -> IfaceName {
        self.iface
    }

    /// Destination selected by the protocol.
    #[must_use]
    pub const fn target(&self) -> ReplyTarget {
        self.target
    }

    /// The exact UDP payload, excluding unused buffer space.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// A single-use request to check a directly attached address. The server
/// retains the original DISCOVER and the timeout. Return this handle only
/// to the server that issued it.
///
/// ```compile_fail,E0382
/// use dhcp4::server::{MonoTime, ProbeOutcome, ProbeRequest, Server};
/// fn answer_twice(server: &mut Server<'_>, probe: ProbeRequest, now: MonoTime) {
///     let _ = server.finish_probe(probe, ProbeOutcome::Failed, now);
///     let _ = server.finish_probe(probe, ProbeOutcome::NoConflict, now);
/// }
/// ```
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct ProbeRequest {
    pub(super) token: Token,
    owner: PoolId,
    iface: IfaceName,
    addr: Ipv4Addr,
    mac: [u8; 6],
}

impl ProbeRequest {
    /// The link to probe.
    #[must_use]
    pub const fn interface(&self) -> IfaceName {
        self.iface
    }

    /// The address being held for this client.
    #[must_use]
    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    /// Ignore the requesting client's own ARP responses.
    #[must_use]
    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }
}

/// A transport operation resulting from a client request or a completed probe.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "keep the reply buffer inline without allocating per datagram"
)]
pub enum ServerAction {
    /// Transmit the reply on its specified interface.
    Reply(ReplyDatagram),
    /// Check the address and report the outcome to [`Server::finish_probe`].
    Probe(ProbeRequest),
}

/// A DHCPv4 server owning all pools and outstanding probes. The interface
/// layout and persistence policy are fixed at construction. Supply monotonic
/// times relative to server startup, starting at zero.
///
/// Feed UDP datagrams to [`Self::on_packet`]. Drive [`Self::on_timer`] at the
/// deadline from [`Self::timeout`] even on idle networks. With persistence,
/// check [`Self::save_error`] for failed writes and call [`Self::flush`] before
/// shutdown. The caller owns all sockets and the server exclusively borrows
/// its store until dropped.
///
/// ```
/// use dhcp4::config::ServerOptions;
/// use dhcp4::server::{self, MonoTime, Server};
///
/// let pool = server::parse_pool_spec("iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h").unwrap();
/// let options = ServerOptions::try_new([pool], None).unwrap();
/// let server = Server::try_new(options).unwrap();
/// assert_eq!(server.pools().count(), 1);
/// assert_eq!(server.timeout(MonoTime::default()), None);
/// ```
pub struct Server<'store, L = LocalRateLimiter, S: ?Sized = dyn LeaseStore + Send + 'store> {
    pub(super) lanes: Vec<Lane<L>>,
    store: Option<&'store mut S>,
    probes: Option<Probes>,
    pub(super) probes_failed: u64,
}

/// Stable order is also the socket order in the Linux adapter.
pub(super) fn group<L>(pools: Vec<(IfaceName, Pool<L>)>) -> Vec<Lane<L>> {
    let mut lanes: Vec<Lane<L>> = Vec::with_capacity(pools.len());
    for (iface, pool) in pools {
        if let Some(lane) = lanes.iter_mut().find(|lane| lane.iface == iface) {
            lane.pools.push(pool);
        } else {
            lanes.push(Lane::new(iface, vec![pool]));
        }
    }
    lanes
}

impl<L: RateLimiter> Server<'static, L> {
    /// Start an in-memory server. Refuse a configured lease directory so
    /// persistence cannot accidentally be disabled. Use [`Self::try_with_store`]
    /// to supply storage, or the Linux runner to open the directory.
    pub fn try_new(options: ServerOptions<L>) -> io::Result<Self> {
        if options.lease_dir().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "leaseDir requires a lease store",
            ));
        }
        Self::start(group(options.pools), options.arp_probe, None)
    }
}

impl<'store, L, S: LeaseStore + ?Sized> Server<'store, L, S> {
    /// Restore each interface once, before accepting any traffic. An explicit
    /// store replaces the daemon's lease directory. Startup fails if the server
    /// cannot read the leases or commit required cleanup and policy changes.
    pub fn try_with_store(options: ServerOptions<L>, store: &'store mut S) -> io::Result<Self> {
        Self::start(group(options.pools), options.arp_probe, Some(store))
    }

    pub(super) fn start(
        mut lanes: Vec<Lane<L>>,
        probe: bool,
        mut store: Option<&'store mut S>,
    ) -> io::Result<Self> {
        if let Some(store) = store.as_deref_mut() {
            // Keep the socket order intact. An interface without pools has
            // only detached leases and participates in expiry and retries.
            let mut seen: HashSet<IfaceName> = lanes.iter().map(|lane| lane.iface).collect();
            for iface in store.interfaces()? {
                if seen.insert(iface) {
                    lanes.push(Lane::new(iface, Vec::new()));
                }
            }
            for lane in &mut lanes {
                lane.restore(store).map_err(|e| {
                    io::Error::new(e.kind(), format!("{}: loading leases: {e}", lane.iface))
                })?;
                // Reconcile retired grants and expired rows before exposing
                // the restored allocator to callers.
                if !lane.commit_leases(MonoTime::default(), store, CommitMode::IfDue) {
                    let error = lane
                        .save_error
                        .take()
                        .unwrap_or_else(|| io::Error::other("startup lease commit failed"));
                    return Err(io::Error::new(
                        error.kind(),
                        format!("{}: reconciling leases: {error}", lane.iface),
                    ));
                }
            }
            lanes.retain(|lane| lane.is_configured() || lane.expiry.is_some());
        }
        Ok(Self {
            lanes,
            store,
            probes: probe.then(Probes::default),
            probes_failed: 0,
        })
    }

    /// Inspect pools and their addresses without mutating the running server.
    /// Persistent leases reflect the last confirmed commit, aged to the
    /// requested time. Offers and probe holds are transient. Only the server
    /// can clear a pool's pending changes.
    ///
    /// ```compile_fail,E0596
    /// use dhcp4::server::Server;
    /// fn bypass_save(server: &mut Server<'_>) {
    ///     for (_, pool) in server.pools() {
    ///         pool.take_dirty();
    ///     }
    /// }
    /// ```
    pub fn pools(&self) -> impl Iterator<Item = (IfaceName, &Pool<L>)> {
        self.lanes
            .iter()
            .flat_map(|lane| lane.pools.iter().map(|p| (lane.iface, p)))
    }

    /// Whether binding replies require durable storage.
    #[must_use]
    pub fn persistent(&self) -> bool {
        self.store.is_some()
    }

    /// Most recent unresolved save failure on an interface. The server pauses
    /// replies on that interface until a retry confirms the pending changes.
    #[must_use]
    pub fn save_error(&self, iface: IfaceName) -> Option<&io::Error> {
        self.lanes
            .iter()
            .find(|l| l.iface == iface)?
            .save_error
            .as_ref()
    }

    /// Name learned from an acknowledged DHCPREQUEST, if enabled for the pool.
    #[must_use]
    pub fn hostname(&self, iface: IfaceName, ip: Ipv4Addr, now: MonoTime) -> Option<&Hostname> {
        let lane = self.lanes.iter().find(|l| l.iface == iface)?;
        lane.names.active(&lane.pools, ip, now)
    }

    /// Decode a UDP payload with the actual receiving interface and sender.
    /// A missing route, a rejected request or a storage failure returns `Ok(None)`.
    /// A malformed payload returns a decode error without changing any state.
    pub fn on_packet(
        &mut self,
        iface: IfaceName,
        source: SocketAddrV4,
        bytes: &[u8],
        now: MonoTime,
    ) -> Result<Option<ServerAction>, DecodeError>
    where
        L: RateLimiter,
    {
        let Some(index) = self.lanes.iter().position(|lane| lane.serves(iface)) else {
            return Ok(None);
        };
        self.receive(index, source, bytes, now)
    }

    pub(super) fn receive(
        &mut self,
        index: usize,
        source: SocketAddrV4,
        bytes: &[u8],
        now: MonoTime,
    ) -> Result<Option<ServerAction>, DecodeError>
    where
        L: RateLimiter,
    {
        let request = Incoming::decode(bytes, source)?;
        let result = self.lanes[index].handle(
            (&request.packet, request.hostname),
            request.origin,
            now,
            if self.probes.is_some() {
                Assign::AfterProbe
            } else {
                Assign::Directly
            },
            self.store.as_deref_mut(),
        );
        Ok(result.and_then(|(pool, action)| self.dispatch(index, pool, action, 1, now)))
    }

    fn dispatch(
        &mut self,
        lane: usize,
        pool: usize,
        action: Action,
        attempt: u8,
        now: MonoTime,
    ) -> Option<ServerAction> {
        let iface = self.lanes[lane].iface;
        match action {
            Action::Reply(target, bytes, len) => Some(ServerAction::Reply(ReplyDatagram {
                iface,
                target,
                bytes,
                len,
            })),
            Action::Probe(offer) => {
                let probe = Probe {
                    lane,
                    pool,
                    offer,
                    attempt,
                };
                let Some(probes) = self.probes.as_mut().filter(|q| q.admits(&probe)) else {
                    fail(&mut self.lanes, probe, now);
                    self.probes_failed += 1;
                    return None;
                };
                Some(ServerAction::Probe(ProbeRequest {
                    owner: probe.offer.pool(),
                    iface,
                    addr: probe.offer.addr(),
                    mac: probe.offer.mac(),
                    token: probes.start(probe, now),
                }))
            }
        }
    }

    /// Report a probe exactly once. A conflict may produce another probe.
    /// Late answers and handles from another server cannot complete an offer.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "consume the single-use probe handle"
    )]
    #[must_use]
    pub fn finish_probe(
        &mut self,
        request: ProbeRequest,
        outcome: ProbeOutcome,
        now: MonoTime,
    ) -> Option<ServerAction> {
        if !self.probes.as_ref()?.owns(request.token, request.owner) {
            return None;
        }
        let Ok(action) = self.answer(request.token, outcome, now) else {
            self.expire_probes(now, |_| {});
            return None;
        };
        action
    }

    /// Distinguish a stale token from a valid result requiring no further I/O.
    pub(super) fn answer(
        &mut self,
        token: Token,
        outcome: ProbeOutcome,
        now: MonoTime,
    ) -> Result<Option<ServerAction>, ()> {
        let Probe {
            lane,
            pool,
            offer,
            attempt,
        } = self
            .probes
            .as_mut()
            .and_then(|q| q.answer(token, now))
            .ok_or(())?;
        if outcome == ProbeOutcome::Failed {
            self.probes_failed += 1;
        }
        let link = &mut self.lanes[lane];
        let result = if let Some(store) = self.store.as_deref_mut() {
            // Keep observations of conflicts during an outage. No new offer
            // may use a table whose durable state is still uncertain.
            if link.failed_at.is_some() && outcome == ProbeOutcome::NoConflict {
                // Release the hold and count the failed allocation. The
                // adapter already has a valid no-conflict result to report.
                let _ = link.pools[pool].finish_probe(offer, ProbeOutcome::Failed, now);
                return Ok(None);
            }
            let next = link.pools[pool].resolve_probe(
                offer,
                outcome,
                now,
                Target::Transaction(&mut link.staged),
            );
            if outcome == ProbeOutcome::Conflict
                && !link.commit_leases(now, store, CommitMode::IfDue)
            {
                return Ok(None);
            }
            next.and_then(|decision| link.pools[pool].after_probe(decision, now))
        } else {
            link.pools[pool].finish_probe(offer, outcome, now)
        };
        Ok(result
            .and_then(|action| self.dispatch(lane, pool, action, attempt.saturating_add(1), now)))
    }

    pub(super) fn expire_probes(&mut self, now: MonoTime, mut cancel: impl FnMut(Token)) {
        let Some(probes) = &mut self.probes else {
            return;
        };
        for (token, probe) in probes.expire(now) {
            cancel(token);
            fail(&mut self.lanes, probe, now);
            self.probes_failed += 1;
        }
    }

    /// Release all outstanding holds when an ARP adapter disconnects.
    /// Fresh allocations still require probing after a disconnect.
    pub fn cancel_probes(&mut self, now: MonoTime) {
        let Some(probes) = &mut self.probes else {
            return;
        };
        for probe in probes.abandon() {
            fail(&mut self.lanes, probe, now);
            self.probes_failed += 1;
        }
    }

    /// Time until a pending probe, lease expiry or save retry needs attention.
    #[must_use]
    pub fn timeout(&self, now: MonoTime) -> Option<Duration> {
        self.lanes
            .iter()
            .filter_map(|lane| lane.maintenance_in(now))
            .chain(self.probes.as_ref().and_then(|q| q.wait(now)))
            .min()
    }

    /// Release unanswered probes, prune expired leases and retry failed saves.
    pub fn on_timer(&mut self, now: MonoTime) {
        self.expire_probes(now, |_| {});
        self.maintain(now);
    }

    pub(super) fn maintain(&mut self, now: MonoTime) {
        for lane in &mut self.lanes {
            if let Some(store) = self.store.as_deref_mut() {
                lane.commit_leases(now, store, CommitMode::IfDue);
            } else if lane.maintenance_in(now) == Some(Duration::ZERO) {
                lane.prune(now);
                for pool in &mut lane.pools {
                    pool.take_dirty();
                }
            }
        }
    }

    /// Commit pending changes on every interface, including failed saves
    /// still in backoff. Attempt all interfaces before reporting an error.
    pub fn flush(&mut self, now: MonoTime) -> io::Result<()> {
        if let Some(store) = self.store.as_deref_mut() {
            let mut failed = false;
            for lane in &mut self.lanes {
                failed |= !lane.commit_leases(now, store, CommitMode::Flush);
            }
            if failed {
                return Err(io::Error::other("final DHCP lease commit failed"));
            }
        }
        Ok(())
    }
}

fn fail<L>(lanes: &mut [Lane<L>], probe: Probe, now: MonoTime) {
    let _ =
        lanes[probe.lane].pools[probe.pool].finish_probe(probe.offer, ProbeOutcome::Failed, now);
}

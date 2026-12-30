// SPDX-License-Identifier: GPL-3.0-only

//! One running client. Only a successful installation can replace a
//! committed binding. Time, randomness and network operations come from
//! the caller, so the same transitions run with a simulated clock.

use std::time::Duration;

use super::reply::Response;
use super::{
    AcquireState, ClientConfig, ClientRequest, LeaseAge, LeasePhase, LeaseState, Offer, State,
    Tick, TimerInput, TransactionId,
};
use crate::lease::{Lease, LeaseDeadline, Mtu, PrefixLen, UnicastIpv4};
use crate::wire::{Packet, UnicastMac};

/// Includes suspend time. Never measured against the retransmission clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootTime(
    /// Time since boot, including time asleep.
    pub Duration,
);

impl BootTime {
    fn secs_since(self, earlier: Self) -> u16 {
        u16::try_from(self.0.saturating_sub(earlier.0).as_secs()).unwrap_or(u16::MAX)
    }
}

/// The MTU to install and the interface setting to restore on cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtuOverride {
    /// MTU accepted from the server.
    pub active: Mtu,
    /// MTU in effect before the first override.
    pub restore: Mtu,
}

/// Only the settings installed on the interface, including the deadline
/// used for cleanup and recovery. DHCP may also supply an unused router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppliedLease {
    pub(super) expires_at: LeaseDeadline,
    pub(super) ip: UnicastIpv4,
    pub(super) prefix_len: PrefixLen,
    pub(super) gateway: Option<UnicastIpv4>,
    pub(super) mtu: Option<MtuOverride>,
}

impl AppliedLease {
    /// Absolute expiration on the boot clock.
    #[must_use]
    pub const fn expires_at(self) -> LeaseDeadline {
        self.expires_at
    }

    /// The interface address.
    #[must_use]
    pub const fn ip(self) -> UnicastIpv4 {
        self.ip
    }

    /// Prefix for the interface address.
    #[must_use]
    pub const fn prefix_len(self) -> PrefixLen {
        self.prefix_len
    }

    /// Gateway to install, if default routing is enabled.
    #[must_use]
    pub const fn gateway(self) -> Option<UnicastIpv4> {
        self.gateway
    }

    /// The requested MTU and the original MTU to restore on cleanup.
    #[must_use]
    pub const fn mtu_override(self) -> Option<MtuOverride> {
        self.mtu
    }
}

/// Local network settings fixed for the lifetime of the session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstallPolicy {
    /// Original interface MTU, or `None` to ignore DHCP MTU hints.
    pub baseline_mtu: Option<Mtu>,
    /// Keep the gateway for validation without installing a default route.
    pub no_default_route: bool,
}

struct Binding {
    lease: Lease,
    applied: AppliedLease,
    start: BootTime,
}

impl Binding {
    fn age(&self, now: BootTime) -> LeaseAge {
        LeaseAge::elapsed(now.0.saturating_sub(self.start.0))
    }

    fn new(mut lease: Lease, start: BootTime, policy: InstallPolicy) -> Option<Self> {
        let lifetime = Duration::from_secs(u64::from(lease.timers.lease_secs()));
        let expires_at = LeaseDeadline::from_boot_time(start.0.checked_add(lifetime)?)?;
        let mtu = lease
            .mtu
            .zip(policy.baseline_mtu)
            .filter(|(active, restore)| active.is_wan_safe() && restore.is_wan_safe())
            .map(|(active, restore)| MtuOverride { active, restore });
        // A renewal may omit the MTU. Retain only what was installed.
        lease.mtu = mtu.map(|m| m.active);
        let applied = AppliedLease {
            expires_at,
            ip: lease.ip,
            prefix_len: lease.prefix_len,
            gateway: if policy.no_default_route {
                None
            } else {
                lease.gateway
            },
            mtu,
        };
        Some(Self {
            lease,
            applied,
            start,
        })
    }
}

enum Ownership {
    Acquiring(AcquireState),
    Leased(LeasePhase, Binding),
}

/// Retries share the first REQUEST timestamp through rebinding. Selecting
/// requests repeat the last DISCOVER's secs even as the lease clock runs.
#[derive(Default)]
enum Exchange {
    #[default]
    Idle,
    Discover {
        start: BootTime,
        secs: u16,
    },
    Request {
        start: BootTime,
        discover_secs: Option<u16>,
    },
}

impl Exchange {
    fn send(&mut self, request: ClientRequest, now: BootTime) -> Transmission {
        let secs = match *self {
            Self::Idle if matches!(request, ClientRequest::Discover { .. }) => {
                *self = Self::Discover {
                    start: now,
                    secs: 0,
                };
                0
            }
            Self::Idle => {
                *self = Self::Request {
                    start: now,
                    discover_secs: None,
                };
                0
            }
            Self::Discover { start, .. } if matches!(request, ClientRequest::Discover { .. }) => {
                let secs = now.secs_since(start);
                *self = Self::Discover { start, secs };
                secs
            }
            Self::Discover { secs, .. } => {
                *self = Self::Request {
                    start: now,
                    discover_secs: Some(secs),
                };
                secs
            }
            Self::Request {
                start,
                discover_secs,
            } => discover_secs.unwrap_or_else(|| now.secs_since(start)),
        };
        Transmission { request, secs }
    }
}

/// A read-only phase label. A label cannot start or resume a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Ready to discover a server.
    Init,
    /// Ready to ask about an address saved before a restart.
    InitReboot,
    /// Waiting for an offer.
    Selecting,
    /// Waiting for confirmation of a selected offer.
    Requesting,
    /// Waiting for confirmation of a previous address.
    Rebooting,
    /// Holding an installed lease.
    Bound,
    /// Asking the current server to renew the lease.
    Renewing,
    /// Asking any server to renew the lease.
    Rebinding,
}

/// A single DHCP client with fixed identity and policy. Only timer events
/// and validated packets advance it. A proposed lease becomes active when
/// the network adapter reports success to [`Pending::install`].
///
/// Supply nondecreasing [`BootTime`] values from the same clock for all events.
///
/// ```
/// use dhcp4::client::{BootTime, ClientConfig, Phase, Session, Timer, TimerInput, TransactionId};
/// use std::time::Duration;
///
/// let cfg = ClientConfig::new([2, 0, 0, 0, 0, 1]);
/// let mut client = Session::new(cfg, None, Default::default());
/// let now = BootTime(Duration::ZERO);
/// let timer = client
///     .on_timer(now, TimerInput::default(), |_| Ok::<_, ()>(TransactionId::new(42)))
///     .unwrap();
/// assert!(matches!(timer, Timer::Send(_)));
/// assert_eq!(client.phase(), Phase::Selecting);
/// assert!(client.live_lease(now).is_none());
/// ```
///
/// The running session keeps its phase private.
///
/// ```compile_fail,E0616
/// use dhcp4::client::Session;
/// fn overwrite(client: &mut Session<'_>) {
///     let _ = &mut client.phase;
/// }
/// ```
pub struct Session<'cfg> {
    cfg: ClientConfig<'cfg>,
    phase: Ownership,
    exchange: Exchange,
    policy: InstallPolicy,
}

/// An outbound request with the BOOTP elapsed time for this exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Transmission {
    /// Request emitted by the active phase.
    pub request: ClientRequest,
    /// Value for the BOOTP secs field, including retransmission rules.
    pub secs: u16,
}

/// The transport prepares its socket before generating a fresh XID.
#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    /// Begin a new discovery or restart exchange.
    Acquisition,
    /// Begin renewal or rebinding from an installed lease.
    Renewal,
}

/// Effect of a timer event. On expiry the session has already reset.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum Timer {
    /// No transmission is due.
    Wait,
    /// Acquisition timed out. Restart discovery on the next tick.
    Restart,
    /// Stop using these settings immediately.
    Expired(AppliedLease),
    /// Send a request and schedule its retry.
    Send(Transmission),
}

/// Effect of an incoming packet.
#[must_use]
pub enum Received<'session> {
    /// Ignore this packet.
    Wait,
    /// The session has reset. Remove any returned settings.
    Deconfigure(Option<AppliedLease>),
    /// Request the selected offer.
    Send(Transmission),
    /// Install this proposed lease before it can become active.
    Apply(Pending<'session>),
}

impl<'cfg> Session<'cfg> {
    /// Start discovery, or verify a previous address via INIT-REBOOT.
    /// A previous address conveys no right to use it.
    #[must_use]
    pub fn new(
        cfg: ClientConfig<'cfg>,
        previous: Option<UnicastIpv4>,
        policy: InstallPolicy,
    ) -> Self {
        let state = previous.map_or(AcquireState::Init, |ip| AcquireState::InitReboot { ip });
        Self {
            cfg,
            phase: Ownership::Acquiring(state),
            exchange: Exchange::Idle,
            policy,
        }
    }

    /// Forget the exchange and binding on carrier loss or shutdown. Remove
    /// the returned settings. For graceful release, read [`Self::live_lease`]
    /// before resetting.
    #[must_use]
    pub fn reset(&mut self) -> Option<AppliedLease> {
        let old = self.applied();
        self.phase = Ownership::Acquiring(AcquireState::Init);
        self.exchange = Exchange::Idle;
        old
    }

    /// Hardware address used to send requests and validate replies.
    #[must_use]
    pub fn mac(&self) -> [u8; 6] {
        self.cfg.mac
    }

    /// Start fresh discovery under a new link-layer identity. Remove the
    /// returned settings locally without sending RELEASE under the new MAC.
    #[must_use]
    pub fn reset_with_mac(&mut self, mac: UnicastMac) -> Option<AppliedLease> {
        self.cfg.mac = mac.get();
        self.reset()
    }

    /// Current protocol phase, without access to mutable state.
    #[must_use]
    pub fn phase(&self) -> Phase {
        match &self.phase {
            Ownership::Acquiring(state) => match state {
                AcquireState::Init => Phase::Init,
                AcquireState::InitReboot { .. } => Phase::InitReboot,
                AcquireState::Selecting { .. } => Phase::Selecting,
                AcquireState::Requesting { .. } => Phase::Requesting,
                AcquireState::Rebooting { .. } => Phase::Rebooting,
            },
            Ownership::Leased(phase, _) => match phase {
                LeasePhase::Bound => Phase::Bound,
                LeasePhase::Renewing { .. } => Phase::Renewing,
                LeasePhase::Rebinding { .. } => Phase::Rebinding,
            },
        }
    }

    /// The current transaction, if waiting for a server reply.
    #[must_use]
    pub fn transaction_id(&self) -> Option<TransactionId> {
        self.state().transaction_id()
    }

    /// The selected offer, only while waiting for its confirmation.
    #[must_use]
    pub fn offer(&self) -> Option<Offer> {
        match self.phase {
            Ownership::Acquiring(AcquireState::Requesting { offer, .. }) => Some(offer),
            _ => None,
        }
    }

    /// The saved address awaiting confirmation during INIT-REBOOT.
    #[must_use]
    pub fn previous_ip(&self) -> Option<UnicastIpv4> {
        match self.phase {
            Ownership::Acquiring(
                AcquireState::InitReboot { ip } | AcquireState::Rebooting { ip, .. },
            ) => Some(ip),
            _ => None,
        }
    }

    /// The current retry number, starting at zero for the first transmission.
    #[must_use]
    pub fn attempt(&self) -> Option<u8> {
        match self.phase {
            Ownership::Acquiring(
                AcquireState::Selecting { attempt, .. }
                | AcquireState::Requesting { attempt, .. }
                | AcquireState::Rebooting { attempt, .. },
            )
            | Ownership::Leased(
                LeasePhase::Renewing { attempt, .. } | LeasePhase::Rebinding { attempt, .. },
                _,
            ) => Some(attempt),
            _ => None,
        }
    }

    pub(super) fn state(&self) -> State {
        match &self.phase {
            Ownership::Acquiring(state) => State::Acquiring(*state),
            Ownership::Leased(phase, binding) => State::Leased(LeaseState {
                lease: binding.lease,
                phase: *phase,
            }),
        }
    }

    /// Installed settings, retained for cleanup even after their deadline.
    #[must_use]
    pub fn applied(&self) -> Option<AppliedLease> {
        match &self.phase {
            Ownership::Acquiring(_) => None,
            Ownership::Leased(_, binding) => Some(binding.applied),
        }
    }

    /// Cleanup still needs the applied settings after expiry, but the
    /// address can no longer be announced or used to send a RELEASE.
    #[must_use]
    pub fn live_lease(&self, now: BootTime) -> Option<Lease> {
        let Ownership::Leased(_, binding) = &self.phase else {
            return None;
        };
        binding
            .applied
            .expires_at
            .is_live(now.0)
            .then_some(binding.lease)
    }

    /// Delay until the next event, bounded by T1, T2 or expiry.
    #[must_use]
    pub fn timeout(&self, now: BootTime, retry: Duration) -> Duration {
        let age = match &self.phase {
            Ownership::Acquiring(_) => LeaseAge::elapsed(Duration::ZERO),
            Ownership::Leased(_, binding) => binding.age(now),
        };
        self.state().timeout(age, retry)
    }

    /// Advance the session's deadlines and handle any external timer signals.
    /// Only a new transaction invokes `fresh`.
    pub fn on_timer<E>(
        &mut self,
        now: BootTime,
        input: TimerInput,
        fresh: impl FnOnce(Start) -> Result<TransactionId, E>,
    ) -> Result<Timer, E> {
        let tick = match &mut self.phase {
            Ownership::Acquiring(state) => {
                state.tick(input.retry_due, || fresh(Start::Acquisition))?
            }
            Ownership::Leased(phase, binding) => {
                phase.tick(binding.lease, binding.age(now), input, || {
                    fresh(Start::Renewal)
                })?
            }
        };
        Ok(match tick {
            Tick::Wait => Timer::Wait,
            Tick::Expired | Tick::Restart => self.reset().map_or(Timer::Restart, Timer::Expired),
            Tick::Send(request) => Timer::Send(self.exchange.send(request, now)),
        })
    }

    /// Check the packet against the fixed identity, transaction, phase,
    /// address policy and current lease deadline.
    pub fn on_packet(&mut self, packet: &Packet, now: BootTime) -> Received<'_> {
        // An ACK queued before expiry can be read after it.
        if self
            .applied()
            .is_some_and(|old| !old.expires_at.is_live(now.0))
        {
            return Received::Deconfigure(self.reset());
        }
        match self.state().receive(&self.cfg, packet) {
            Response::Ignore => Received::Wait,
            Response::Reject => Received::Deconfigure(self.reset()),
            Response::Select(state, request) => {
                self.phase = Ownership::Acquiring(state);
                Received::Send(self.exchange.send(request, now))
            }
            Response::Grant(lease) => {
                let Exchange::Request { start, .. } = self.exchange else {
                    return Received::Wait;
                };
                let Some(next) = Binding::new(lease, start, self.policy)
                    .filter(|next| next.applied.expires_at.lifetime(now.0).is_some())
                else {
                    // A delayed ACK may offer less time than the live binding.
                    // Never abandon that binding for an unusable replacement.
                    return if self.applied().is_some() {
                        Received::Wait
                    } else {
                        Received::Deconfigure(self.reset())
                    };
                };
                Received::Apply(Pending {
                    phase: &mut self.phase,
                    exchange: &mut self.exchange,
                    received: now,
                    next,
                })
            }
        }
    }
}

/// The exclusive borrow prevents processing another event during installation.
/// Dropping a proposal or failing to install it leaves the old lease intact.
///
/// ```compile_fail,E0499
/// use dhcp4::client::{BootTime, Received, Session};
/// use dhcp4::wire::Packet;
/// fn interleave(client: &mut Session<'_>, packet: &Packet, now: BootTime) {
///     if let Received::Apply(proposal) = client.on_packet(packet, now) {
///         let _ = client.reset();
///         let _ = proposal.install(now, |_, _| Ok::<_, ()>(true));
///     }
/// }
/// ```
///
/// Installation consumes the proposal, even when the adapter declines it.
///
/// ```compile_fail,E0382
/// use dhcp4::client::{BootTime, Pending};
/// fn reuse(proposal: Pending<'_>, now: BootTime) {
///     let _ = proposal.install(now, |_, _| Ok::<_, ()>(false));
///     let _ = proposal.install(now, |_, _| Ok::<_, ()>(true));
/// }
/// ```
#[must_use]
pub struct Pending<'session> {
    phase: &'session mut Ownership,
    exchange: &'session mut Exchange,
    received: BootTime,
    next: Binding,
}

impl Pending<'_> {
    /// The proposed lease for conflict detection and policy checks.
    #[must_use]
    pub fn lease(&self) -> Lease {
        self.next.lease
    }

    /// Recheck both deadlines after probing. The callback receives the
    /// previous and proposed settings and must report `Ok(true)` only
    /// after a successful installation. A declined or stale proposal returns
    /// `Ok(None)`. Errors leave the previous binding unchanged.
    pub fn install<E>(
        self,
        now: BootTime,
        update: impl FnOnce(Option<AppliedLease>, AppliedLease) -> Result<bool, E>,
    ) -> Result<Option<AppliedLease>, E> {
        let previous = match self.phase {
            Ownership::Leased(_, binding) => Some(binding.applied),
            Ownership::Acquiring(_) => None,
        };
        if now.0 < self.received.0
            || previous.is_some_and(|old| !old.expires_at.is_live(now.0))
            || self.next.applied.expires_at.lifetime(now.0).is_none()
            || !update(previous, self.next.applied)?
        {
            return Ok(None);
        }
        let installed = self.next.applied;
        *self.phase = Ownership::Leased(LeasePhase::Bound, self.next);
        *self.exchange = Exchange::Idle;
        Ok(Some(installed))
    }
}

#[cfg(all(test, not(any(kani, miri))))]
mod properties;
#[cfg(test)]
mod tests;

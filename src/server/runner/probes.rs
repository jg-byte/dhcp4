// SPDX-License-Identifier: GPL-3.0-only

//! The probes `dhcp4d` has asked the ARP helper for.
//!
//! Each keeps the DISCOVER that started it. The helper answers with a token
//! and an outcome only, so it never supplies anything that goes into a reply.

use std::num::NonZeroU64;
use std::time::Duration;

use crate::arp::ipc::{Outcome, Token};
use crate::server::clock::Lifetime;
use crate::server::{MonoTime, PROBE_HOLD, PendingOffer, ProbeOutcome};

/// The most probes waiting on the helper at once. The helper enforces its own limits too.
pub(super) const MAX_PENDING: usize = 32;

/// The most addresses probed for one DISCOVER: each conflict moves on to the
/// next address, and after this many the client gets no offer this time.
pub(super) const MAX_ATTEMPTS: u8 = 3;

/// How long the helper has to answer before a probe counts as failed. Its
/// probes take 1.2 s. This is shorter than [`PROBE_HOLD`], so an address is
/// never released while a probe of it is still waited for.
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

const _: () = assert!(PROBE_TIMEOUT.as_nanos() < PROBE_HOLD.as_nanos());

/// An offer waiting on a probe, and where it goes back to.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Probe {
    /// The lane, then the pool in it, that made the offer.
    pub lane: usize,
    pub pool: usize,
    pub offer: PendingOffer,
    /// Which address this is for the DISCOVER, from 1.
    pub attempt: u8,
}

/// A probe the helper was asked for, under `token`.
#[derive(Debug)]
struct Pending {
    token: Token,
    probe: Probe,
    lifetime: Lifetime,
}

/// The probes waiting on the helper.
#[derive(Debug)]
pub(super) struct Probes {
    /// The token the next probe is asked under.
    next: NonZeroU64,
    pending: Vec<Pending>,
}

impl Default for Probes {
    fn default() -> Self {
        Self {
            next: NonZeroU64::MIN,
            pending: Vec::with_capacity(MAX_PENDING),
        }
    }
}

impl Probes {
    /// How many probes wait on the helper.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether `probe` may be asked of the helper. Not if too many probes
    /// are waiting, or its DISCOVER has used up its attempts: it fails unasked.
    pub fn admits(&self, probe: &Probe) -> bool {
        self.pending.len() < MAX_PENDING && (1..=MAX_ATTEMPTS).contains(&probe.attempt)
    }

    /// A different server can have an identical IPC token. Check the pool
    /// before consuming a response from a portable adapter.
    pub fn owns(&self, token: Token, pool: crate::server::PoolId) -> bool {
        self.pending
            .iter()
            .any(|p| p.token == token && p.probe.offer.pool() == pool)
    }

    /// Record `probe`, which [`Self::admits`], as asked of the helper at
    /// `now`, returning the token to ask under.
    pub fn start(&mut self, probe: Probe, now: MonoTime) -> Token {
        // Tokens are never reused, so a late answer cannot match a newer
        // probe. 2^64 probes would take longer than any uptime.
        let token = Token::from(self.next);
        self.next = self.next.saturating_add(1);
        self.pending.push(Pending {
            token,
            probe,
            lifetime: Lifetime::new(now, PROBE_TIMEOUT),
        });
        token
    }

    /// A queued answer can be readable on the same wakeup as its timeout.
    /// Leave late answers for expiration so the pool still frees the hold.
    pub fn answer(&mut self, token: Token, now: MonoTime) -> Option<Probe> {
        let at = self
            .pending
            .iter()
            .position(|p| p.token == token && !p.lifetime.passed(now))?;
        Some(self.pending.swap_remove(at).probe)
    }

    /// Take every probe the helper has not answered within [`PROBE_TIMEOUT`]
    /// of `now`, with its token so it can be cancelled.
    pub fn expire(&mut self, now: MonoTime) -> impl Iterator<Item = (Token, Probe)> {
        self.pending
            .extract_if(.., move |p| p.lifetime.passed(now))
            .map(|p| (p.token, p.probe))
    }

    /// Take every waiting probe when the helper disconnects.
    pub fn abandon(&mut self) -> impl Iterator<Item = Probe> {
        self.pending.drain(..).map(|p| p.probe)
    }

    /// How long until the next probe expires, if any is waiting.
    pub fn wait(&self, now: MonoTime) -> Option<Duration> {
        self.pending.iter().map(|p| p.lifetime.remaining(now)).min()
    }
}

/// Only a completed probe says anything about the address: one the helper
/// cancelled or refused is a failure.
impl From<Outcome> for ProbeOutcome {
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::NoConflict => Self::NoConflict,
            Outcome::Conflict => Self::Conflict,
            Outcome::Cancelled | Outcome::Unavailable => Self::Failed,
        }
    }
}

#[cfg(test)]
mod tests;

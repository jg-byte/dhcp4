// SPDX-License-Identifier: GPL-3.0-only

//! The ARP helper's probe engine: which addresses are being probed, when each
//! next probe is due, and how each ended. It does no I/O and reads no clock:
//! the helper's event loop feeds it requests, received frames and the time,
//! and sends what it asks for.
//!
//! A probe sends [`PROBE_NUM`] RFC 5227 ARP probes [`PROBE_INTERVAL`] apart
//! and listens for one more interval after the last. Any ARP from another
//! host claiming the address, or probing for it at the same time, is a
//! conflict; the helper's own frames and the client's are not.
//!
//! The engine accepts only what it was configured for: probes on its own
//! interfaces, for exactly the addresses each one [`Allowed`], at most
//! [`Limits`] at once. Anything else is answered [`Outcome::Unavailable`].

use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::time::Duration;

use super::ipc::{Outcome, Probe, Request, Response, Token};
use super::{ETH_ARP_FRAME_LEN, PROBE_INTERVAL, PROBE_NUM};
use crate::netlink::IfaceName;
use crate::server::MonoTime;

/// Length of an Ethernet II header, before the ARP payload.
const ETH_HEADER_LEN: usize = 14;
/// The Ethernet type of ARP.
const ETH_TYPE_ARP: [u8; 2] = [0x08, 0x06];
/// Where the sender hardware address starts in an ARP payload.
const ARP_SHA_AT: usize = 8;

/// The addresses a link may probe: exactly those `dhcp4d` may allocate there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowed(
    /// Sorted, neither overlapping nor adjacent.
    Vec<RangeInclusive<u32>>,
);

impl Allowed {
    /// The addresses in any of `ranges`.
    #[must_use]
    pub fn new(ranges: impl IntoIterator<Item = RangeInclusive<Ipv4Addr>>) -> Self {
        let mut ranges: Vec<RangeInclusive<u32>> = ranges
            .into_iter()
            .map(|r| u32::from(*r.start())..=u32::from(*r.end()))
            .filter(|r| !r.is_empty())
            .collect();
        ranges.sort_unstable_by_key(|r| *r.start());
        let mut merged: Vec<RangeInclusive<u32>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match merged.last_mut() {
                Some(last) if *range.start() <= last.end().saturating_add(1) => {
                    *last = *last.start()..=*last.end().max(range.end());
                }
                _ => merged.push(range),
            }
        }
        Self(merged)
    }

    /// Whether `address` may be probed.
    #[must_use]
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let address = u32::from(address);
        let at = self.0.partition_point(|r| *r.end() < address);
        self.0.get(at).is_some_and(|r| r.contains(&address))
    }

    /// Whether no address may be probed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The addresses, as the fewest ranges, in order.
    pub fn ranges(&self) -> impl Iterator<Item = RangeInclusive<Ipv4Addr>> + '_ {
        self.0
            .iter()
            .map(|r| Ipv4Addr::from(*r.start())..=Ipv4Addr::from(*r.end()))
    }
}

/// An interface the engine may probe on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The interface's name.
    pub iface: IfaceName,
    /// The interface's hardware address, the sender of its probes.
    pub mac: [u8; 6],
    /// The only addresses it may probe.
    pub allowed: Allowed,
}

/// How many probes may run at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most probes at once on one interface.
    pub per_link: usize,
    /// Most probes at once on all interfaces.
    pub total: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_link: 8,
            total: 32,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    token: Token,
    link: usize,
    address: Ipv4Addr,
    client_mac: [u8; 6],
    /// Probes sent so far.
    sent: u8,
    /// When the last one was sent.
    last: MonoTime,
}

impl Pending {
    /// Time until the next step is due at `now`: the next probe, or, after
    /// the last, the end of listening.
    fn wait(&self, now: MonoTime) -> Duration {
        if self.sent == 0 {
            return Duration::ZERO;
        }
        PROBE_INTERVAL.saturating_sub(now.saturating_duration_since(self.last))
    }
}

/// The probes in progress on a set of interfaces.
#[derive(Debug)]
pub struct Engine {
    links: Vec<Link>,
    limits: Limits,
    pending: Vec<Pending>,
}

impl Engine {
    /// An engine with no probes running.
    #[must_use]
    pub fn new(links: Vec<Link>, limits: Limits) -> Self {
        Self {
            links,
            pending: Vec::with_capacity(limits.total),
            limits,
        }
    }

    /// The interfaces it may probe on.
    #[must_use]
    pub fn links(&self) -> &[Link] {
        &self.links
    }

    /// Probes in progress.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Take `request` at `now`. Returns the response if it ends at once: a
    /// probe refused, or a probe cancelled. A cancel for a probe that has
    /// already ended has no response, since its result was already given.
    #[must_use]
    pub fn request(&mut self, request: Request, now: MonoTime) -> Option<Response> {
        match request {
            Request::Probe(probe) => self.start(probe, now).err(),
            Request::Cancel(token) => {
                let at = self.pending.iter().position(|p| p.token == token)?;
                self.pending.swap_remove(at);
                Some(Response {
                    token,
                    outcome: Outcome::Cancelled,
                })
            }
        }
    }

    fn start(&mut self, probe: Probe, now: MonoTime) -> Result<(), Response> {
        let unavailable = Response {
            token: probe.token,
            outcome: Outcome::Unavailable,
        };
        let Some(link) = self.links.iter().position(|l| l.iface == probe.iface) else {
            return Err(unavailable);
        };
        let host = self.links[link].allowed.contains(probe.address);
        let on_link = self.pending.iter().filter(|p| p.link == link).count();
        if !host
            || self.pending.len() >= self.limits.total
            || on_link >= self.limits.per_link
            || self
                .pending
                .iter()
                .any(|p| p.token == probe.token || (p.link == link && p.address == probe.address))
        {
            return Err(unavailable);
        }
        self.pending.push(Pending {
            token: probe.token,
            link,
            address: probe.address,
            client_mac: probe.client_mac,
            sent: 0,
            last: now,
        });
        Ok(())
    }

    /// Time until the next probe is due, or listening ends, if any probe is
    /// in progress.
    #[must_use]
    pub fn wait(&self, now: MonoTime) -> Option<Duration> {
        self.pending.iter().map(|p| p.wait(now)).min()
    }

    /// Advance every probe due at `now`: `send` the next frame on its link
    /// (returning whether it was sent), or, after the last, end it
    /// [`Outcome::NoConflict`]. A probe whose frame could not be sent ends
    /// [`Outcome::Unavailable`]. Each ended probe is passed to `done`.
    pub fn advance(
        &mut self,
        now: MonoTime,
        send: impl FnMut(usize, &[u8; ETH_ARP_FRAME_LEN]) -> bool,
        done: impl FnMut(Response),
    ) {
        self.advance_with_backlog(now, |_| false, send, done);
    }

    // A bounded read batch may end immediately before a conflict. Keep
    // listening on that link without delaying probes on any other link.
    pub(super) fn advance_with_backlog(
        &mut self,
        now: MonoTime,
        backlog: impl Fn(usize) -> bool,
        mut send: impl FnMut(usize, &[u8; ETH_ARP_FRAME_LEN]) -> bool,
        mut done: impl FnMut(Response),
    ) {
        let mut i = 0;
        while let Some(probe) = self.pending.get_mut(i) {
            if !probe.wait(now).is_zero() {
                i += 1;
                continue;
            }
            let outcome = if probe.sent >= PROBE_NUM {
                (!backlog(probe.link)).then_some(Outcome::NoConflict)
            } else if send(
                probe.link,
                &super::build_arp_probe_frame(self.links[probe.link].mac, probe.address),
            ) {
                probe.sent += 1;
                probe.last = now;
                None
            } else {
                Some(Outcome::Unavailable)
            };
            match outcome {
                Some(outcome) => {
                    let ended = self.pending.swap_remove(i);
                    done(Response {
                        token: ended.token,
                        outcome,
                    });
                }
                None => i += 1,
            }
        }
    }

    /// A frame received on `link`: end every probe there it conflicts with
    /// [`Outcome::Conflict`], passing each to `done`.
    pub fn receive(&mut self, link: usize, frame: &[u8], mut done: impl FnMut(Response)) {
        let Some(own) = self.links.get(link).map(|l| l.mac) else {
            return;
        };
        if frame.get(12..ETH_HEADER_LEN) != Some(&ETH_TYPE_ARP[..]) {
            return;
        }
        let arp = &frame[ETH_HEADER_LEN..];
        let Some(sender) = arp.get(ARP_SHA_AT..ARP_SHA_AT + 6) else {
            return;
        };
        self.pending.retain(|p| {
            let conflict = p.link == link
                && sender != p.client_mac
                && super::is_arp_conflict(arp, own, p.address);
            if conflict {
                done(Response {
                    token: p.token,
                    outcome: Outcome::Conflict,
                });
            }
            !conflict
        });
    }

    /// `link` can no longer be read: end every probe on it
    /// [`Outcome::Unavailable`], since its answers would go unheard.
    pub fn fail(&mut self, link: usize, mut done: impl FnMut(Response)) {
        self.pending.retain(|p| {
            if p.link == link {
                done(Response {
                    token: p.token,
                    outcome: Outcome::Unavailable,
                });
            }
            p.link != link
        });
    }
}

#[cfg(test)]
mod tests;

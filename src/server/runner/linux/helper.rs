// SPDX-License-Identifier: GPL-3.0-only

//! Handle the ARP helper without delaying service on other interfaces.

use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::Duration;

use super::super::probes::{Probe, Probes};
use super::{Lane, MAX_BATCH, send};
use crate::arp::ipc::{self, RESPONSE_LEN, Request, Response};
use crate::control::{Probing, Statistics};
use crate::seqpacket::{Channel, Listener, Received};
use crate::server::{Action, MonoTime, ProbeOutcome};

/// Losing the helper disables new allocations on direct links. Existing
/// bindings can still renew, so keep the server in probing mode.
pub(super) struct Helper {
    channel: Option<Channel>,
    listener: Option<(Listener, u32)>,
    probes: Probes,
    pub(super) stats: Statistics,
}

impl Helper {
    pub(super) fn new(channel: Channel) -> Self {
        Self {
            channel: Some(channel),
            listener: None,
            probes: Probes::default(),
            stats: Statistics::default(),
        }
    }

    pub(super) fn listening(listener: Listener, helper_uid: u32) -> Self {
        Self {
            channel: None,
            listener: Some((listener, helper_uid)),
            probes: Probes::default(),
            stats: Statistics::default(),
        }
    }

    // One helper serves the whole configuration. Poll its listener only
    // while disconnected so a replacement cannot interrupt active probes.
    pub(super) fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.channel
            .as_ref()
            .map(AsFd::as_fd)
            .or_else(|| self.listener.as_ref().map(|(listener, _)| listener.as_fd()))
    }

    fn accept(&mut self) -> io::Result<()> {
        if let Some((listener, uid)) = &self.listener
            && let Some(peer) = listener.accept()?
        {
            if peer.uid == *uid {
                self.channel = Some(peer.channel);
            } else {
                eprintln!(
                    "dhcp4d: refused ARP helper UID {} (expected {uid})",
                    peer.uid
                );
            }
        }
        Ok(())
    }

    pub(super) fn probing(&self) -> Probing {
        if self.channel.is_some() {
            Probing::Ready
        } else {
            Probing::HelperLost
        }
    }

    pub(super) fn wait(&self, now: MonoTime) -> Option<Duration> {
        self.probes.wait(now)
    }

    pub(super) fn ask<L>(&mut self, lanes: &mut [Lane<L>], probe: Probe, now: MonoTime) {
        let Some(channel) = &self.channel else {
            return fail(&mut self.stats, lanes, probe, now);
        };
        if !self.probes.admits(&probe) {
            return fail(&mut self.stats, lanes, probe, now);
        }
        let iface = lanes[probe.lane].iface;
        let address = probe.offer.addr();
        let client_mac = probe.offer.mac();
        let token = self.probes.start(probe, now);
        let request = Request::Probe(ipc::Probe {
            token,
            iface,
            address,
            client_mac,
        });
        match channel.send(&request.encode()) {
            Ok(true) => self.stats.probes_started += 1,
            Ok(false) => {
                if let Some(probe) = self.probes.answer(token, now) {
                    fail(&mut self.stats, lanes, probe, now);
                }
                eprintln!("dhcp4d: ARP helper channel full, probe of {address} failed");
            }
            Err(e) => self.lost(&e.to_string(), lanes, now),
        }
    }

    fn expire<L>(&mut self, lanes: &mut [Lane<L>], now: MonoTime) {
        for (token, probe) in self.probes.expire(now) {
            if let Some(channel) = &self.channel {
                let _ = channel.send(&Request::Cancel(token).encode());
            }
            fail(&mut self.stats, lanes, probe, now);
        }
    }

    /// A reply can be queued as the timeout expires, or its deadline
    /// can pass while the server drains other replies in the batch.
    pub(super) fn service<L>(
        &mut self,
        lanes: &mut [Lane<L>],
        sockets: &[UdpSocket],
        readable: bool,
        mut clock: impl FnMut() -> MonoTime,
    ) -> io::Result<()> {
        self.expire(lanes, clock());
        if readable {
            if self.channel.is_none() {
                return self.accept();
            }
            self.drain(lanes, sockets, clock);
        }
        Ok(())
    }

    fn drain<L>(
        &mut self,
        lanes: &mut [Lane<L>],
        sockets: &[UdpSocket],
        mut clock: impl FnMut() -> MonoTime,
    ) {
        let mut buf = [0; RESPONSE_LEN + 1];
        for _ in 0..MAX_BATCH {
            let Some(channel) = &self.channel else { return };
            let received = match channel.recv(&mut buf) {
                Ok(Some(received)) => received,
                Ok(None) => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return self.lost(&e.to_string(), lanes, clock()),
            };
            let len = match received {
                Received::Message(len) => len,
                Received::Oversized => {
                    eprintln!("dhcp4d: ARP helper sent an oversized message");
                    continue;
                }
                Received::Closed => return self.lost("it exited", lanes, clock()),
            };
            match Response::decode(&buf[..len]) {
                // Late, repeated and unasked-for answers match nothing.
                Ok(response) => {
                    let now = clock();
                    if let Some(probe) = self.probes.answer(response.token, now) {
                        let outcome = response.outcome.into();
                        self.finish(lanes, sockets, probe, outcome, now);
                    } else {
                        self.expire(lanes, now);
                    }
                }
                Err(e) => eprintln!("dhcp4d: ARP helper sent a malformed message: {e}"),
            }
        }
    }

    fn lost<L>(&mut self, why: &str, lanes: &mut [Lane<L>], now: MonoTime) {
        self.channel = None;
        eprintln!(
            "dhcp4d: lost the ARP helper ({why}), offering no new addresses, renewing bindings"
        );
        for probe in self.probes.abandon() {
            fail(&mut self.stats, lanes, probe, now);
        }
    }

    fn finish<L>(
        &mut self,
        lanes: &mut [Lane<L>],
        sockets: &[UdpSocket],
        probe: Probe,
        outcome: ProbeOutcome,
        now: MonoTime,
    ) {
        match outcome {
            ProbeOutcome::NoConflict => self.stats.probes_no_conflict += 1,
            ProbeOutcome::Conflict => self.stats.probes_conflict += 1,
            ProbeOutcome::Failed => return fail(&mut self.stats, lanes, probe, now),
        }
        let Probe {
            lane,
            pool,
            offer,
            attempt,
        } = probe;
        match lanes[lane].pools[pool].finish_probe(offer, outcome, now) {
            Some(Action::Reply(target, reply, len)) => {
                send(
                    &sockets[lane],
                    &lanes[lane].iface,
                    target,
                    &reply[..len],
                    &mut self.stats,
                );
            }
            Some(Action::Probe(offer)) => {
                self.ask(
                    lanes,
                    Probe {
                        lane,
                        pool,
                        offer,
                        attempt: attempt.saturating_add(1),
                    },
                    now,
                );
            }
            None => {}
        }
    }
}

/// A timeout or loss releases the hold without making or retrying an offer.
fn fail<L>(stats: &mut Statistics, lanes: &mut [Lane<L>], probe: Probe, now: MonoTime) {
    stats.probes_failed += 1;
    lanes[probe.lane].pools[probe.pool].finish_probe(probe.offer, ProbeOutcome::Failed, now);
}

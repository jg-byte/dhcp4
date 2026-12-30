// SPDX-License-Identifier: GPL-3.0-only

//! Handle the ARP helper without delaying service on other interfaces.

use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsFd, BorrowedFd};

use super::runner::{self, MAX_BATCH};
use crate::arp::ipc::{self, RESPONSE_LEN, Request, Response};
use crate::control::{Probing, Statistics};
use crate::seqpacket::{Channel, Listener, Received};
use crate::server::runner::{Server, ServerAction};
use crate::server::{LeaseStore, MonoTime, ProbeOutcome, ProbeRequest};

/// Losing the helper disables new allocations on direct links. Existing
/// bindings can still renew, so keep the server in probing mode.
pub(super) struct Helper {
    channel: Option<Channel>,
    listener: Option<(Listener, u32)>,
    pub(super) stats: Statistics,
}

impl Helper {
    pub(super) fn new(channel: Channel) -> Self {
        Self {
            channel: Some(channel),
            listener: None,
            stats: Statistics::default(),
        }
    }

    pub(super) fn listening(listener: Listener, helper_uid: u32) -> Self {
        Self {
            channel: None,
            listener: Some((listener, helper_uid)),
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

    pub(super) fn ask<L, S: LeaseStore + ?Sized>(
        &mut self,
        server: &mut Server<'_, L, S>,
        probe: ProbeRequest,
        now: MonoTime,
    ) {
        let Some(channel) = &self.channel else {
            let _ = server.finish_probe(probe, ProbeOutcome::Failed, now);
            return;
        };
        let iface = probe.interface();
        let request = Request::Probe(ipc::Probe {
            token: probe.token,
            iface,
            address: probe.addr(),
            client_mac: probe.mac(),
        });
        match channel.send(&request.encode()) {
            Ok(true) => self.stats.probes_started += 1,
            Ok(false) => {
                let _ = server.finish_probe(probe, ProbeOutcome::Failed, now);
                eprintln!("dhcp4d: {iface}: ARP helper channel full, probe failed");
            }
            Err(e) => self.lost(&e.to_string(), server, now),
        }
    }

    fn expire<L, S: LeaseStore + ?Sized>(&self, server: &mut Server<'_, L, S>, now: MonoTime) {
        server.expire_probes(now, |token| {
            if let Some(channel) = &self.channel {
                let _ = channel.send(&Request::Cancel(token).encode());
            }
        });
    }

    /// A reply can be queued as the timeout expires, or its deadline
    /// can pass while the server drains other replies in the batch.
    pub(super) fn service<L, S: LeaseStore + ?Sized>(
        &mut self,
        server: &mut Server<'_, L, S>,
        sockets: &[UdpSocket],
        readable: bool,
        mut clock: impl FnMut() -> MonoTime,
    ) -> io::Result<()> {
        self.expire(server, clock());
        if readable {
            if self.channel.is_none() {
                return self.accept();
            }
            self.drain(server, sockets, clock);
        }
        Ok(())
    }

    fn drain<L, S: LeaseStore + ?Sized>(
        &mut self,
        server: &mut Server<'_, L, S>,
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
                Err(e) => return self.lost(&e.to_string(), server, clock()),
            };
            let len = match received {
                Received::Message(len) => len,
                Received::Oversized => {
                    eprintln!("dhcp4d: ARP helper sent an oversized message");
                    continue;
                }
                Received::Closed => return self.lost("it exited", server, clock()),
            };
            match Response::decode(&buf[..len]) {
                // Late, repeated and unasked-for answers match nothing.
                Ok(response) => {
                    let now = clock();
                    let outcome: ProbeOutcome = response.outcome.into();
                    let Ok(action) = server.answer(response.token, outcome, now) else {
                        self.expire(server, now);
                        continue;
                    };
                    match outcome {
                        ProbeOutcome::NoConflict => self.stats.probes_no_conflict += 1,
                        ProbeOutcome::Conflict => self.stats.probes_conflict += 1,
                        ProbeOutcome::Failed => (),
                    }
                    match action {
                        Some(ServerAction::Reply(reply)) => {
                            if let Some(lane) = server
                                .lanes
                                .iter()
                                .position(|lane| lane.iface == reply.interface())
                            {
                                runner::send(
                                    &sockets[lane],
                                    &reply.interface(),
                                    reply.target(),
                                    reply.payload(),
                                    &mut self.stats,
                                );
                            }
                        }
                        Some(ServerAction::Probe(probe)) => self.ask(server, probe, now),
                        None => (),
                    }
                }
                Err(e) => eprintln!("dhcp4d: ARP helper sent a malformed message: {e}"),
            }
        }
    }

    fn lost<L, S: LeaseStore + ?Sized>(
        &mut self,
        why: &str,
        server: &mut Server<'_, L, S>,
        now: MonoTime,
    ) {
        self.channel = None;
        eprintln!(
            "dhcp4d: lost the ARP helper ({why}), offering no new addresses, renewing bindings"
        );
        server.cancel_probes(now);
    }
}

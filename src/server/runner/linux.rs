// SPDX-License-Identifier: GPL-3.0-only

//! Single-threaded Linux server. Process a bounded batch per interface
//! before servicing control connections and rebuilding the wait deadline.

mod helper;
mod management;
mod poll;
mod startup;

pub(super) use startup::run_as;
pub use startup::{run_with, run_with_lease_store};

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Instant;

use super::{Lane, Server, ServerAction};
use crate::control::{Probing, Statistics};
use crate::netlink::IfaceName;
use crate::netlink::linux::{UDP_RX_BUF_LEN, recv_dhcp_udp};
use crate::server::{LeaseStore, MonoTime, RateLimiter, ReplyTarget};
use crate::sys::Shutdown;
use crate::wire::{DHCP_CLIENT_PORT, DHCP_SERVER_PORT};
use helper::Helper;
use management::Management;
use poll::Poller;

const MAX_BATCH: usize = 64;

/// Send a reply on an interface's socket, counting it in `stats`.
fn send(
    sock: &UdpSocket,
    iface: &IfaceName,
    target: ReplyTarget,
    reply: &[u8],
    stats: &mut Statistics,
) {
    let dst = match target {
        ReplyTarget::Broadcast => SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_CLIENT_PORT),
        ReplyTarget::Unicast(ip) => SocketAddrV4::new(ip.get(), DHCP_CLIENT_PORT),
        ReplyTarget::Relay(ip) => SocketAddrV4::new(ip.get(), DHCP_SERVER_PORT),
    };
    match sock.send_to(reply, dst) {
        Ok(_) => stats.dhcp_replies += 1,
        Err(e) => {
            stats.dhcp_send_failed += 1;
            eprintln!("dhcp4d: {iface}: sending DHCP reply: {e}");
        }
    }
}

struct Runner<'a, L, S: ?Sized> {
    server: Server<'a, L, S>,
    sockets: &'a [UdpSocket],
    rx: [u8; UDP_RX_BUF_LEN],
    stats: Statistics,
    start: Instant,
}

impl<'a, L: RateLimiter, S: LeaseStore + ?Sized> Runner<'a, L, S> {
    fn new(server: Server<'a, L, S>, sockets: &'a [UdpSocket]) -> Self {
        Self {
            server,
            sockets,
            rx: [0; UDP_RX_BUF_LEN],
            stats: Statistics::default(),
            start: Instant::now(),
        }
    }

    fn now(&self) -> MonoTime {
        MonoTime::new(self.start.elapsed())
    }

    fn service(&mut self, ingress: usize, mut helper: Option<&mut Helper>) {
        let socket = &self.sockets[ingress];
        for _ in 0..MAX_BATCH {
            let received = match recv_dhcp_udp(socket, &mut self.rx, None) {
                Ok(received) => received,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            self.stats.dhcp_received += 1;
            let Some((bytes, SocketAddr::V4(source))) = received else {
                self.stats.dhcp_malformed += 1;
                continue;
            };
            let now = MonoTime::new(self.start.elapsed());
            match self.server.receive(ingress, source, bytes, now) {
                Err(_) => self.stats.dhcp_malformed += 1,
                Ok(None) => (),
                Ok(Some(ServerAction::Reply(reply))) => {
                    send(
                        socket,
                        &reply.interface(),
                        reply.target(),
                        reply.payload(),
                        &mut self.stats,
                    );
                }
                Ok(Some(ServerAction::Probe(probe))) => {
                    if let Some(helper) = helper.as_deref_mut() {
                        helper.ask(&mut self.server, probe, now);
                    }
                }
            }
        }
    }

    fn report_errors(&mut self) {
        for lane in &mut self.server.lanes {
            if let Some(e) = lane.save_error.take() {
                eprintln!("dhcp4d: {}: saving leases: {e}", lane.iface);
            }
        }
    }

    fn run(
        &mut self,
        mut helper: Option<Helper>,
        mut management: Option<Management>,
        shutdown: &Shutdown,
    ) -> io::Result<()> {
        let mut poller = Poller::new(shutdown, self.sockets);
        loop {
            let ready = poller.wait(
                helper.as_ref().and_then(Helper::fd),
                management.as_ref(),
                self.server.timeout(self.now()),
            )?;
            if ready.stop {
                let result = self.server.flush(self.now());
                self.report_errors();
                return result;
            }
            if let Some(helper) = &mut helper {
                helper.service(&mut self.server, self.sockets, ready.helper, || {
                    MonoTime::new(self.start.elapsed())
                })?;
            }
            for (ingress, &readable) in ready.lanes.iter().enumerate() {
                if readable {
                    self.service(ingress, helper.as_mut());
                }
            }
            // A helper result can change quarantine state without DHCP traffic.
            self.server.maintain(self.now());
            self.report_errors();
            if let Some(manager) = &mut management {
                let probing = helper.as_ref().map_or(Probing::Off, Helper::probing);
                let mut stats = self.stats + helper.as_ref().map_or_default(|h| h.stats);
                stats.probes_failed += self.server.probes_failed;
                let saving = self.server.persistent();
                manager.service(
                    &mut self.server.lanes,
                    ready,
                    self.start.elapsed(),
                    probing,
                    saving,
                    stats,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;

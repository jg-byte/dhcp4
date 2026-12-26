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
use std::time::{Duration, Instant};

use super::probes::Probe;
use super::{Lane, Origin};
use crate::control::{Probing, Statistics};
use crate::netlink::IfaceName;
use crate::netlink::linux::{UDP_RX_BUF_LEN, recv_dhcp_udp};
use crate::server::{Action, Assign, LeaseStore, MonoTime, RateLimiter, ReplyTarget};
use crate::sys::Shutdown;
use crate::wire::{DHCP_CLIENT_PORT, DHCP_SERVER_PORT, decode};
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

struct Server<'a, L, S: ?Sized> {
    lanes: Vec<Lane<L>>,
    sockets: &'a [UdpSocket],
    store: Option<&'a mut S>,
    lease_buf: String,
    rx: [u8; UDP_RX_BUF_LEN],
    stats: Statistics,
    start: Instant,
}

impl<'a, L: RateLimiter, S: LeaseStore + ?Sized> Server<'a, L, S> {
    fn new(lanes: Vec<Lane<L>>, sockets: &'a [UdpSocket], store: Option<&'a mut S>) -> Self {
        Self {
            lanes,
            sockets,
            store,
            lease_buf: String::new(),
            rx: [0; UDP_RX_BUF_LEN],
            stats: Statistics::default(),
            start: Instant::now(),
        }
    }

    fn now(&self) -> MonoTime {
        MonoTime::new(self.start.elapsed())
    }

    fn timeout(&self, helper: Option<&Helper>) -> Option<Duration> {
        let now = self.now();
        let maintenance = self
            .lanes
            .iter()
            .flat_map(|lane| [lane.maintenance_in(now), lane.pending_names_in(now)])
            .flatten();
        maintenance.chain(helper.and_then(|h| h.wait(now))).min()
    }

    fn service(&mut self, ingress: usize, mut helper: Option<&mut Helper>) {
        let socket = &self.sockets[ingress];
        let assign = if helper.is_some() {
            Assign::AfterProbe
        } else {
            Assign::Directly
        };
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
            let Ok(pkt) = decode(bytes) else {
                self.stats.dhcp_malformed += 1;
                continue;
            };
            // RFC 2131 section 2 places hops in the fourth byte.
            let origin = Origin {
                source,
                hops: bytes[3],
            };
            let now = self.now();
            let lane = &mut self.lanes[ingress];
            let Some((pool, action)) = lane.handle(
                &pkt,
                origin,
                now,
                assign,
                self.store.as_deref_mut(),
                &mut self.lease_buf,
            ) else {
                continue;
            };
            match action {
                Action::Reply(target, reply, len) => {
                    send(socket, &lane.iface, target, &reply[..len], &mut self.stats);
                }
                Action::Probe(offer) => {
                    if let Some(helper) = helper.as_deref_mut() {
                        helper.ask(
                            &mut self.lanes,
                            Probe {
                                lane: ingress,
                                pool,
                                offer,
                                attempt: 1,
                            },
                            now,
                        );
                    }
                }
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
                self.timeout(helper.as_ref()),
            )?;
            if ready.stop {
                return self.flush();
            }
            if let Some(helper) = &mut helper {
                helper.service(&mut self.lanes, self.sockets, ready.helper, || {
                    MonoTime::new(self.start.elapsed())
                })?;
            }
            for (ingress, &readable) in ready.lanes.iter().enumerate() {
                if readable {
                    self.service(ingress, helper.as_mut());
                }
                // A helper result can change quarantine state without any DHCP traffic.
                let now = self.now();
                let lane = &mut self.lanes[ingress];
                lane.prune_pending_names(now);
                if let Some(store) = self.store.as_deref_mut() {
                    lane.snapshot(now, store, &mut self.lease_buf, false);
                } else if lane.maintenance_in(now) == Some(Duration::ZERO) {
                    lane.prune(now);
                    for pool in &mut lane.pools {
                        pool.take_dirty();
                    }
                }
            }
            if let Some(manager) = &mut management {
                let probing = helper.as_ref().map_or(Probing::Off, Helper::probing);
                let stats = self.stats + helper.as_ref().map_or_default(|h| h.stats);
                manager.service(
                    &mut self.lanes,
                    ready,
                    self.start.elapsed(),
                    probing,
                    self.store.is_some(),
                    stats,
                );
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let Some(store) = self.store.as_deref_mut() else {
            return Ok(());
        };
        let mut failed = false;
        for lane in &mut self.lanes {
            let now = MonoTime::new(self.start.elapsed());
            failed |= !lane.snapshot(now, store, &mut self.lease_buf, true);
        }
        if failed {
            return Err(io::Error::other("final DHCP lease snapshot failed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

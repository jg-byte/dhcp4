// SPDX-License-Identifier: GPL-3.0-only

//! Serve a bounded set of control connections.

use std::error::Error;
use std::os::fd::OwnedFd;
use std::time::Duration;

use super::super::control::{Access, Context, dispatch};
use super::poll::Ready;
use super::{Lane, MAX_BATCH};
use crate::config::Features;
use crate::control::{self, Probing, Statistics};
use crate::seqpacket::{Channel, Listener, Received, adopt_listener};
use crate::server::MonoTime;

/// The most management connections at once. One more replaces the
/// connection idle longest, so no peer can keep management to itself.
pub(super) const MAX_CONNECTIONS: usize = 8;
/// The most requests answered on one connection per wakeup.
const MAX_REQUESTS: usize = 4;

struct Connection {
    channel: Channel,
    access: Access,
    /// When it last asked something.
    last: MonoTime,
}

/// The management listener and its connections. Only one request is
/// processed at a time, so all connections share one receive buffer.
pub(super) struct Management {
    pub(super) listener: Listener,
    connections: Vec<Connection>,
    /// `dhcp4d`'s own user.
    uid: u32,
    inventory_uid: Option<u32>,
    stats: Statistics,
    allow_reload: bool,
    buf: Vec<u8>,
}

impl Management {
    pub(super) fn open(
        features: Features,
        fd: Option<OwnedFd>,
    ) -> Result<Option<Self>, Box<dyn Error>> {
        if !features.control {
            return Ok(None);
        }
        let fd = fd.ok_or("management needs its listener, inherited as control")?;
        let inventory_uid = features.inventory_uid;
        let listener = adopt_listener(fd).map_err(|e| format!("control: {e}"))?;
        let uid = rustix::process::geteuid().as_raw();
        if inventory_uid == Some(uid) {
            return Err("inventoryUid must differ from the DHCP server UID".into());
        }
        let capacity = if features.allow_reservation_reload {
            control::MAX_RELOAD_LEN + control::RELOAD.len()
        } else {
            control::REQUEST_LEN
        };
        Ok(Some(Self {
            listener,
            connections: Vec::with_capacity(MAX_CONNECTIONS),
            uid,
            inventory_uid,
            stats: Statistics::default(),
            allow_reload: features.allow_reservation_reload,
            buf: vec![0; capacity],
        }))
    }

    pub(super) fn channels(&self) -> impl ExactSizeIterator<Item = &Channel> {
        self.connections.iter().map(|peer| &peer.channel)
    }

    pub(super) fn service<L>(
        &mut self,
        lanes: &mut [Lane<L>],
        ready: &Ready,
        uptime: Duration,
        probing: Probing,
        saving: bool,
        statistics: Statistics,
    ) {
        let now = MonoTime::new(uptime);
        let ctx = Context {
            access: Access::Observer,
            uptime,
            probing,
            saving,
            statistics,
        };
        // Remove in reverse so swapping the last client into a free slot
        // never changes which remaining client a readiness bit describes.
        for (at, &ready) in ready.peers[..self.connections.len()]
            .iter()
            .enumerate()
            .rev()
        {
            if ready && !self.answer(at, lanes, &ctx, now) {
                self.connections.swap_remove(at);
            }
        }
        if ready.listener {
            self.accept(now);
        }
    }

    /// Take waiting connections, at most [`MAX_BATCH`].
    fn accept(&mut self, now: MonoTime) {
        for _ in 0..MAX_BATCH {
            let peer = match self.listener.accept() {
                Ok(Some(peer)) => peer,
                Ok(None) => return,
                Err(e) => {
                    eprintln!("dhcp4d: accepting a management connection: {e}");
                    return;
                }
            };
            if self.connections.len() >= MAX_CONNECTIONS
                && let Some(idle) =
                    (0..self.connections.len()).min_by_key(|&i| self.connections[i].last)
            {
                self.connections.swap_remove(idle);
            }
            self.connections.push(Connection {
                channel: peer.channel,
                access: Access::for_peer(peer.uid, self.uid, self.inventory_uid),
                last: now,
            });
        }
    }

    /// Answer what connection `at` asked, from `lanes` as `ctx` describes
    /// them. Returns whether to keep the connection.
    fn answer<L>(
        &mut self,
        at: usize,
        lanes: &mut [Lane<L>],
        ctx: &Context,
        now: MonoTime,
    ) -> bool {
        let Self {
            connections,
            stats,
            buf,
            allow_reload,
            ..
        } = self;
        let connection = &mut connections[at];
        let buf = if connection.access == Access::Owner {
            buf.as_mut_slice()
        } else {
            &mut buf[..control::REQUEST_LEN]
        };
        for _ in 0..MAX_REQUESTS {
            let message = match connection.channel.recv(buf) {
                Ok(Some(Received::Message(len))) => &mut buf[..len],
                Ok(Some(Received::Oversized)) => {
                    // An opcode without a body always fails. Keep only that
                    // header so the refusal uses the caller's wire format.
                    let (header, truncated) = buf.split_at_mut(control::RELOAD.len());
                    truncated.fill(0);
                    header
                }
                Ok(None) => return true,
                Ok(Some(Received::Closed)) | Err(_) => return false,
            };
            stats.control_requests += 1;
            connection.last = now;
            let context = Context {
                access: connection.access,
                statistics: ctx.statistics + *stats,
                ..*ctx
            };
            let reply = dispatch(message, lanes, &context, now, *allow_reload);
            message.fill(0);
            stats.control_refused += u64::from(reply.refused);
            // A peer that does not read its answers is not waited for.
            if !matches!(connection.channel.send(&reply.bytes), Ok(true)) {
                return false;
            }
            if reply.end_batch {
                break;
            }
        }
        true
    }
}

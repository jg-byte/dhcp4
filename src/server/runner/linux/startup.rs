// SPDX-License-Identifier: GPL-3.0-only

//! Assemble one lane and one UDP socket per interface before serving traffic.

use std::error::Error;
use std::io;
use std::path::Path;
use std::time::Duration;

use super::super::{Lane, load_leases};
use super::{Helper, Management, Server};
use rustix::thread::CapabilitySet;

use crate::cli::Identity;
use crate::config::ServerOptions;
use crate::control::DEFAULT_SOCKET;
use crate::netlink::linux::{adopt_iface_udp, bind_iface_udp};
use crate::privileges::{check_writable, listen};
use crate::seqpacket::{adopt_channel, adopt_listener_at};
use crate::server::activation::{self, Inherited, SocketRole};
use crate::server::{FileLeaseStore, LeaseStore, RateLimiter};
use crate::sys::Shutdown;
use crate::wire::DHCP_SERVER_PORT;

struct SystemBootClock;

impl crate::server::BootClock for SystemBootClock {
    fn now(&self) -> io::Result<Duration> {
        crate::sys::boot_time()
    }
}

/// The ID of the running boot, or empty if it cannot be read.
fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_or_else(
        |e| {
            eprintln!("dhcp4d: cannot age snapshots across restarts: {e}");
            String::new()
        },
        |id| id.trim().to_owned(),
    )
}

/// Run on a single-threaded process until SIGTERM, SIGINT or failure.
/// Other threads, if present, must already block both signals.
///
/// Leases are saved to files in the configured lease directory, if any.
/// With socket activation (`LISTEN_FDS`), every configured interface's
/// socket is inherited and checked instead of bound, so no capabilities
/// are needed. Otherwise the calling thread gives up every capability for
/// good once the sockets are bound, before it reads saved leases.
pub fn run_with<L: RateLimiter>(args: ServerOptions<L>) -> Result<(), Box<dyn Error>> {
    // First, before anything else opens a descriptor that could land on fd 3.
    let inherited = activation::inherited()?;
    serve(args, inherited, Vec::new())
}

/// [`run_with`], first making the listeners `dhcp4d` needs, unless a launcher
/// does, and switching to the server's account if started as root.
pub fn run_as(args: ServerOptions, identity: Identity) -> Result<(), Box<dyn Error>> {
    let inherited = activation::inherited()?;
    let account = identity.account(args.arp_helper.as_ref().map(|helper| helper.server_uid))?;
    let mut listeners = Vec::new();
    if inherited.is_none() {
        if let Some(helper) = &args.arp_helper {
            let listener = listen(&helper.socket, helper.helper_uid)
                .map_err(|e| format!("listening at {}: {e}", helper.socket.display()))?;
            listeners.push((SocketRole::ArpIpc, listener));
        }
        let features = args.features();
        if features.control {
            let listener = listen(
                Path::new(DEFAULT_SOCKET),
                features.inventory_uid.unwrap_or(0),
            )
            .map_err(|e| format!("listening at {DEFAULT_SOCKET}: {e}"))?;
            listeners.push((SocketRole::Control, listener));
        }
    }
    if let Some(account) = account {
        if let Some(dir) = &args.lease_dir {
            account
                .create_dir(dir, LEASE_DIR_MODE)
                .map_err(|e| format!("creating {}: {e}", dir.display()))?;
        }
        let kept = if inherited.is_none() {
            CapabilitySet::NET_BIND_SERVICE
        } else {
            CapabilitySet::empty()
        };
        account
            .switch(kept)
            .map_err(|e| format!("switching to the service account: {e}"))?;
        if let Some(dir) = &args.lease_dir {
            check_writable(dir).map_err(|e| format!("writing to {}: {e}", dir.display()))?;
        }
    }
    serve(args, inherited, listeners)
}

/// Leases name the network's devices: only the server may read them.
const LEASE_DIR_MODE: u32 = 0o700;

fn serve<L: RateLimiter>(
    mut args: ServerOptions<L>,
    inherited: Option<Vec<Inherited>>,
    listeners: Vec<Inherited>,
) -> Result<(), Box<dyn Error>> {
    let mut store = args
        .lease_dir
        .take()
        .map(|dir| FileLeaseStore::open(&dir, boot_id(), SystemBootClock))
        .transpose()
        .map_err(|e| format!("lease directory {e}"))?;
    run_lanes(args, inherited, listeners, store.as_mut())
}

/// [`run_with`], saving leases to `store` instead of to files in the
/// configured lease directory.
pub fn run_with_lease_store<L: RateLimiter, S: LeaseStore + ?Sized>(
    args: ServerOptions<L>,
    store: &mut S,
) -> Result<(), Box<dyn Error>> {
    let inherited = activation::inherited()?;
    run_lanes(args, inherited, Vec::new(), Some(store))
}

/// `listeners` are the Unix sockets this process made itself, if it inherited
/// no sockets.
fn run_lanes<L: RateLimiter, S: LeaseStore + ?Sized>(
    options: ServerOptions<L>,
    inherited: Option<Vec<Inherited>>,
    listeners: Vec<Inherited>,
    mut store: Option<&mut S>,
) -> Result<(), Box<dyn Error>> {
    let features = options.features();
    let pools = options.pools;
    let activated = inherited.is_some();
    let mut provided = inherited.unwrap_or(listeners);
    let shutdown = Shutdown::new()?;
    let mut lanes: Vec<Lane<L>> = Vec::with_capacity(pools.len());
    for (iface, pool) in pools {
        if let Some(lane) = lanes.iter_mut().find(|l| l.iface == iface) {
            lane.pools.push(pool);
        } else {
            lanes.push(Lane::new(iface, vec![pool]));
        }
    }
    for (role, _) in &provided {
        match role {
            SocketRole::Dhcp(iface) if lanes.iter().any(|lane| lane.iface == *iface) => {}
            SocketRole::Dhcp(iface) => {
                return Err(
                    format!("{iface}: inherited socket for an unconfigured interface").into(),
                );
            }
            SocketRole::Arp(_) | SocketRole::Packet(_) | SocketRole::NetHelper => {
                return Err(format!(
                    "{role}: belongs to a helper (dhcp4arp, dhcp4net), not dhcp4d"
                )
                .into());
            }
            SocketRole::ArpIpc if features.arp_probe => {}
            SocketRole::ArpIpc => {
                return Err(format!(
                    "{role}: inherited ARP helper channel, but ARP probing is not enabled"
                )
                .into());
            }
            SocketRole::Control if features.control => {}
            SocketRole::Control => {
                return Err(format!(
                    "{role}: inherited management listener, but management is not enabled"
                )
                .into());
            }
        }
    }
    let mut take = |wanted| {
        let at = provided.iter().position(|(role, _)| *role == wanted)?;
        Some(provided.swap_remove(at).1)
    };
    let helper = if features.arp_probe {
        let fd = take(SocketRole::ArpIpc)
            .ok_or("ARP probing needs the ARP helper's channel, inherited as arp-ipc")?;
        Some(if let Some(endpoint) = options.arp_helper {
            if rustix::process::getuid().as_raw() != endpoint.server_uid {
                return Err("dhcp4d must run as arpHelper.serverUid".into());
            }
            let listener =
                adopt_listener_at(fd, &endpoint.socket).map_err(|e| format!("arp-ipc: {e}"))?;
            Helper::listening(listener, endpoint.helper_uid)
        } else {
            let channel = adopt_channel(fd).map_err(|e| format!("arp-ipc: {e}"))?;
            Helper::new(channel)
        })
    } else {
        None
    };
    let management = Management::open(features, take(SocketRole::Control))?;
    let mut sockets = Vec::with_capacity(lanes.len());
    for lane in &lanes {
        let iface = lane.iface;
        let socket = if activated {
            let fd = take(SocketRole::Dhcp(iface))
                .ok_or_else(|| format!("{iface}: no inherited socket in LISTEN_FDNAMES"))?;
            adopt_iface_udp(fd, &iface, DHCP_SERVER_PORT)
                .map_err(|e| format!("{iface}: inherited socket: {e}"))?
        } else {
            bind_iface_udp(&iface, DHCP_SERVER_PORT, None)
                .map_err(|e| format!("{iface}: bind :{DHCP_SERVER_PORT}: {e}"))?
        };
        socket.set_nonblocking(true)?;
        sockets.push(socket);
    }
    if !activated {
        crate::privileges::keep_only(CapabilitySet::empty())
            .map_err(|e| format!("dropping capabilities: {e}"))?;
    }
    for lane in &mut lanes {
        let iface = lane.iface;
        if let Some(store) = store.as_deref_mut() {
            load_leases(store, &iface, &mut lane.pools)
                .map_err(|e| format!("{iface}: reading lease snapshot: {e}"))?;
        }
    }
    Server::new(lanes, &sockets, store).run(helper, management, &shutdown)?;
    Ok(())
}

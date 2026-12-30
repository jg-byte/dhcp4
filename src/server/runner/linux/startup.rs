// SPDX-License-Identifier: GPL-3.0-only

//! Assemble one lane and one UDP socket per interface before serving traffic.

use std::error::Error;
use std::io;
use std::net::UdpSocket;
use std::path::Path;
use std::time::Duration;

use rustix::thread::CapabilitySet;

use super::super::engine;
use super::helper::Helper;
use super::management::Management;
use super::runner::Runner;
use crate::cli::{self, Identity};
use crate::config::{LeaseBackend, ServerOptions};
use crate::control::DEFAULT_SOCKET;
use crate::netlink::linux as netlink_linux;
use crate::server::activation::{self, Inherited, SocketRole};
use crate::server::runner::{Lane, Server};
use crate::server::{BootClock, FileLeaseStore, LeaseStore, RateLimiter, SqliteLeaseStore};
use crate::sys::Shutdown;
use crate::wire::DHCP_SERVER_PORT;
use crate::{privileges, seqpacket};

struct SystemBootClock;

impl BootClock for SystemBootClock {
    fn now(&self) -> io::Result<Duration> {
        crate::sys::boot_time()
    }
}

/// The ID of the running boot, or empty if it cannot be read.
fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_or_else(
        |e| {
            eprintln!("dhcp4d: cannot age saved leases across restarts: {e}");
            String::new()
        },
        |id| id.trim().to_owned(),
    )
}

/// Run `dhcp4d` from process arguments. With `--check-config`, exit
/// after validation. Use [`run_with`] to supply options directly.
///
/// # Errors
///
/// Reports argument, service account and runtime errors.
pub fn run() -> Result<(), Box<dyn Error>> {
    match cli::server_service()? {
        Some((options, identity)) => run_as(options, identity),
        None => Ok(()),
    }
}

/// Run on a single-threaded process until SIGTERM, SIGINT or failure.
/// Other threads, if present, must already block both signals.
///
/// With a lease directory, SQLite is the default persistent store.
/// With socket activation (`LISTEN_FDS`), every configured interface's
/// socket is inherited and checked instead of bound, so no capabilities
/// are needed. Otherwise the calling thread gives up every capability for
/// good once the sockets are bound, before it reads saved leases.
pub fn run_with<L: RateLimiter>(args: ServerOptions<L>) -> Result<(), Box<dyn Error>> {
    // First, before anything else opens a descriptor that could land on fd 3.
    let inherited = activation::inherited()?;
    run_lanes(args, inherited, Vec::new())
}

/// [`run_with`], first making the listeners `dhcp4d` needs, unless a launcher
/// does, and switching to the server's account if started as root.
fn run_as(args: ServerOptions, identity: Identity) -> Result<(), Box<dyn Error>> {
    let inherited = activation::inherited()?;
    let account = identity.account(args.arp_helper.as_ref().map(|helper| helper.server_uid))?;
    let mut listeners = Vec::new();
    if inherited.is_none() {
        if let Some(helper) = &args.arp_helper {
            let listener = privileges::listen(&helper.socket, helper.helper_uid)
                .map_err(|e| format!("listening at {}: {e}", helper.socket.display()))?;
            listeners.push((SocketRole::ArpIpc, listener));
        }
        let features = args.features();
        if features.control {
            let listener = privileges::listen(
                Path::new(DEFAULT_SOCKET),
                features.inventory_uid.unwrap_or(0),
            )
            .map_err(|e| format!("listening at {DEFAULT_SOCKET}: {e}"))?;
            listeners.push((SocketRole::Control, listener));
        }
    }
    if let Some(account) = account {
        if let Some(dir) = args.lease_dir() {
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
        if let Some(dir) = args.lease_dir() {
            privileges::check_writable(dir)
                .map_err(|e| format!("writing to {}: {e}", dir.display()))?;
        }
    }
    run_lanes(args, inherited, listeners)
}

/// Leases name the network's devices: only the server may read them.
const LEASE_DIR_MODE: u32 = 0o700;

/// [`run_with`], using the supplied store for all persistence.
pub fn run_with_lease_store<L: RateLimiter, S: LeaseStore + ?Sized>(
    args: ServerOptions<L>,
    store: &mut S,
) -> Result<(), Box<dyn Error>> {
    let inherited = activation::inherited()?;
    BoundServer::bind(args, inherited, Vec::new())?.serve(Some(store))
}

fn run_lanes<L: RateLimiter>(
    mut options: ServerOptions<L>,
    inherited: Option<Vec<Inherited>>,
    listeners: Vec<Inherited>,
) -> Result<(), Box<dyn Error>> {
    let storage = options.storage.take();
    let server = BoundServer::bind(options, inherited, listeners)?;
    // Bind sockets and drop capabilities before opening either lease store.
    match storage {
        None => server.serve::<dyn LeaseStore>(None),
        Some((dir, LeaseBackend::Sqlite)) => {
            let mut store = SqliteLeaseStore::open(&dir, boot_id(), SystemBootClock)?;
            server.serve(Some(&mut store))
        }
        Some((dir, LeaseBackend::File)) => {
            let mut store = FileLeaseStore::open(&dir, boot_id(), SystemBootClock)?;
            server.serve(Some(&mut store))
        }
    }
}

/// The sockets and pools are in the same interface order. No leases have
/// been loaded and no packets can be processed until serving starts.
struct BoundServer<L> {
    lanes: Vec<Lane<L>>,
    sockets: Vec<UdpSocket>,
    helper: Option<Helper>,
    management: Option<Management>,
    shutdown: Shutdown,
}

impl<L: RateLimiter> BoundServer<L> {
    fn bind(
        options: ServerOptions<L>,
        inherited: Option<Vec<Inherited>>,
        listeners: Vec<Inherited>,
    ) -> Result<Self, Box<dyn Error>> {
        let features = options.features();
        let pools = options.pools;
        let activated = inherited.is_some();
        let mut provided = inherited.unwrap_or(listeners);
        let shutdown = Shutdown::try_new()?;
        let lanes = engine::group(pools);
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
                let listener = seqpacket::adopt_listener_at(fd, &endpoint.socket)
                    .map_err(|e| format!("arp-ipc: {e}"))?;
                Helper::listening(listener, endpoint.helper_uid)
            } else {
                let channel = seqpacket::adopt_channel(fd).map_err(|e| format!("arp-ipc: {e}"))?;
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
                netlink_linux::adopt_iface_udp(fd, &iface, DHCP_SERVER_PORT)
                    .map_err(|e| format!("{iface}: inherited socket: {e}"))?
            } else {
                netlink_linux::bind_iface_udp(&iface, DHCP_SERVER_PORT, None)
                    .map_err(|e| format!("{iface}: bind :{DHCP_SERVER_PORT}: {e}"))?
            };
            socket.set_nonblocking(true)?;
            sockets.push(socket);
        }
        if !activated {
            crate::privileges::keep_only(CapabilitySet::empty())
                .map_err(|e| format!("dropping capabilities: {e}"))?;
        }
        Ok(Self {
            lanes,
            sockets,
            helper,
            management,
            shutdown,
        })
    }

    fn serve<S: LeaseStore + ?Sized>(self, store: Option<&mut S>) -> Result<(), Box<dyn Error>> {
        let server = Server::start(self.lanes, self.helper.is_some(), store)?;
        Runner::new(server, &self.sockets).run(self.helper, self.management, &self.shutdown)?;
        Ok(())
    }
}

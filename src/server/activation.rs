// SPDX-License-Identifier: GPL-3.0-only

//! Socket activation using the systemd `LISTEN_FDS` convention.
//!
//! A launcher binds each interface's `:67` socket while it still holds
//! `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW`, then starts `dhcp4d` with the sockets as
//! descriptors 3, 4, ... and these variables (the ARP helper, `dhcp4arp`, is
//! started the same way with its own sockets):
//!
//! * `LISTEN_PID`: the process the sockets are for.
//! * `LISTEN_FDS`: how many descriptors were passed.
//! * `LISTEN_FDNAMES`: the role of each descriptor, `:`-separated, in order.
//!
//! Each name gives a descriptor's [`SocketRole`]:
//!
//! * `dhcp.<iface>`: the DHCP UDP socket for `<iface>`: `:67` for `dhcp4d`,
//!   `:68` for `dhcp4c`.
//! * `arp.<iface>`: the ARP packet socket for `<iface>` (`dhcp4arp`, and
//!   `dhcp4c` for conflict detection).
//! * `packet.<iface>`: `dhcp4c`'s DHCP packet socket for `<iface>`.
//! * `arp-ipc`: `dhcp4d`'s `SOCK_SEQPACKET` listener for a supervised helper,
//!   or one end each of a socket pair joining `dhcp4d` and `dhcp4arp`
//!   (see [`crate::arp::ipc`]).
//! * `control`: the management listener.
//! * `netcfg`: the listener of `dhcp4net`, `dhcp4c`'s netlink helper (see
//!   [`crate::netcfg`]); never `dhcp4d`'s.
//! * `<iface>`: the DHCP UDP socket for `<iface>`, as before roles were named.
//!
//! A role prefix ends at the first `.`, so `dhcp.eth0.10` is VLAN `eth0.10`. A bare
//! interface that is itself named `control`, `netcfg` or `arp-ipc`, or starts `dhcp.`,
//! `arp.` or `packet.`, must be passed as `dhcp.<iface>`.
//!
//! The activated server and ARP helper need no capabilities. A supervised
//! ARP helper opens a Unix connection. Missing, extra and mismatched
//! inherited sockets are startup errors.

use core::fmt::{Display, Formatter};

use crate::netlink::IfaceName;

/// First inherited descriptor (`SD_LISTEN_FDS_START`).
#[cfg(target_os = "linux")]
pub(crate) const LISTEN_FDS_START: i32 = 3;

/// Upper bound on inherited sockets, far above any realistic interface count.
pub(super) const MAX_LISTEN_FDS: usize = 1024;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ActivationError {
    #[error("LISTEN_FDS is set without LISTEN_PID")]
    MissingPid,
    #[error("invalid LISTEN_PID {0:?}")]
    InvalidPid(String),
    #[error("invalid LISTEN_FDS {0:?} (expected 1 to {MAX_LISTEN_FDS})")]
    InvalidCount(String),
    #[error("LISTEN_FDNAMES must name the role of each of the {0} inherited sockets")]
    MissingNames(usize),
    #[error("LISTEN_FDNAMES has {names} names for {count} inherited sockets")]
    NameCount { names: usize, count: usize },
    #[error("invalid socket name {0:?} in LISTEN_FDNAMES")]
    InvalidName(String),
    #[error("{0} is named twice in LISTEN_FDNAMES")]
    DuplicateRole(SocketRole),
}

/// What an inherited descriptor is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SocketRole {
    /// The DHCP UDP socket (`0.0.0.0:67`) of an interface.
    Dhcp(IfaceName),
    /// The ARP packet socket of an interface.
    Arp(IfaceName),
    /// `dhcp4c`'s DHCP packet socket (`ETH_P_IP`) of an interface.
    Packet(IfaceName),
    /// The channel between `dhcp4d` and the ARP helper.
    ArpIpc,
    /// The management listener.
    Control,
    /// The listener of `dhcp4net`, which `dhcp4c` connects to.
    NetHelper,
}

impl SocketRole {
    const DHCP: &str = "dhcp.";
    const ARP: &str = "arp.";
    const PACKET: &str = "packet.";
    const ARP_IPC: &str = "arp-ipc";
    const CONTROL: &str = "control";
    const NET_HELPER: &str = "netcfg";

    /// The role a `LISTEN_FDNAMES` entry names; a bare interface is its DHCP socket.
    fn parse(name: &str) -> Option<Self> {
        match name {
            Self::ARP_IPC => return Some(Self::ArpIpc),
            Self::CONTROL => return Some(Self::Control),
            Self::NET_HELPER => return Some(Self::NetHelper),
            _ => {}
        }
        if let Some(iface) = name.strip_prefix(Self::DHCP) {
            return IfaceName::parse(iface).map(Self::Dhcp);
        }
        if let Some(iface) = name.strip_prefix(Self::ARP) {
            return IfaceName::parse(iface).map(Self::Arp);
        }
        if let Some(iface) = name.strip_prefix(Self::PACKET) {
            return IfaceName::parse(iface).map(Self::Packet);
        }
        IfaceName::parse(name).map(Self::Dhcp)
    }
}

/// The canonical `LISTEN_FDNAMES` entry for the role.
impl Display for SocketRole {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Dhcp(iface) => write!(f, "{}{iface}", Self::DHCP),
            Self::Arp(iface) => write!(f, "{}{iface}", Self::ARP),
            Self::Packet(iface) => write!(f, "{}{iface}", Self::PACKET),
            Self::ArpIpc => f.write_str(Self::ARP_IPC),
            Self::Control => f.write_str(Self::CONTROL),
            Self::NetHelper => f.write_str(Self::NET_HELPER),
        }
    }
}

/// The role of each inherited socket, in descriptor order from
/// `LISTEN_FDS_START`, or `None` when no sockets were passed to process `pid`.
///
/// Sockets addressed to another process (`LISTEN_PID` differs) are not ours, per
/// the convention, and are ignored.
pub(crate) fn parse(
    pid: u32,
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    listen_fdnames: Option<&str>,
) -> Result<Option<Vec<SocketRole>>, ActivationError> {
    let Some(listen_fds) = listen_fds else {
        return Ok(None);
    };
    let listen_pid = listen_pid.ok_or(ActivationError::MissingPid)?;
    let target: u32 = listen_pid
        .parse()
        .map_err(|_| ActivationError::InvalidPid(listen_pid.to_owned()))?;
    if target != pid {
        return Ok(None);
    }
    let count = listen_fds
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_LISTEN_FDS).contains(n))
        .ok_or_else(|| ActivationError::InvalidCount(listen_fds.to_owned()))?;
    let names = listen_fdnames.ok_or(ActivationError::MissingNames(count))?;
    let found = names.split(':').count();
    if found != count {
        return Err(ActivationError::NameCount {
            names: found,
            count,
        });
    }
    let mut roles = Vec::with_capacity(count);
    for name in names.split(':') {
        let role =
            SocketRole::parse(name).ok_or_else(|| ActivationError::InvalidName(name.to_owned()))?;
        if roles.contains(&role) {
            return Err(ActivationError::DuplicateRole(role));
        }
        roles.push(role);
    }
    Ok(Some(roles))
}

/// An inherited socket and what it is for.
#[cfg(target_os = "linux")]
pub(crate) type Inherited = (SocketRole, std::os::fd::OwnedFd);

/// The sockets a launcher passed to this process, with their roles, or `None`
/// if it passed none. Call it first, before anything else opens a descriptor
/// that could land on descriptor 3.
///
/// # Errors
///
/// A variable that is not UTF-8, any [`ActivationError`], or a descriptor that
/// cannot be taken.
#[cfg(target_os = "linux")]
pub(crate) fn inherited() -> Result<Option<Vec<Inherited>>, Box<dyn std::error::Error>> {
    let var = |name: &str| match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
    };
    let Some(roles) = parse(
        std::process::id(),
        var("LISTEN_PID")?.as_deref(),
        var("LISTEN_FDS")?.as_deref(),
        var("LISTEN_FDNAMES")?.as_deref(),
    )?
    else {
        return Ok(None);
    };
    let fds = crate::sys::take_inherited_fds(roles.len())?;
    Ok(Some(roles.into_iter().zip(fds).collect()))
}

#[cfg(test)]
mod tests;

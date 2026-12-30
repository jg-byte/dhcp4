// SPDX-License-Identifier: GPL-3.0-only

//! Validated link permissions and the corresponding inherited socket layout.

use std::collections::HashSet;

use crate::arp::engine::Allowed;
use crate::config::{ArpHelper, ServerOptions};
use crate::netlink::IfaceName;
#[cfg(any(target_os = "linux", test))]
use crate::server::activation::SocketRole;

/// What the helper may probe: each interface, and exactly the addresses that
/// may be probed on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub(super) links: Vec<(IfaceName, Allowed)>,
    pub(super) endpoint: Option<ArpHelper>,
}

impl Options {
    /// # Errors
    ///
    /// No interface, one named twice, or one with no address.
    pub fn try_new(links: Vec<(IfaceName, Allowed)>) -> Result<Self, String> {
        if links.is_empty() {
            return Err("no interface to probe on".into());
        }
        let indexed_links = links.iter().enumerate();
        for (i, (iface, allowed)) in indexed_links {
            if links[..i].iter().any(|(other, _)| other == iface) {
                return Err(format!("{iface}: allowed more than once"));
            }
            if allowed.is_empty() {
                return Err(format!("{iface}: no address to probe"));
            }
        }
        Ok(Self {
            links,
            endpoint: None,
        })
    }

    /// What `dhcp4d` with `server`'s settings may ask to probe: on each
    /// interface, exactly the addresses its directly attached pool, the
    /// interface's first, allocates. Clients behind relays are never probed.
    ///
    /// # Errors
    ///
    /// The settings do not enable ARP probing.
    pub fn for_server<L>(server: &ServerOptions<L>) -> Result<Self, String> {
        if !server.arp_probe() {
            return Err(
                "ARP probing is not enabled in these settings (arpProbe, --arp-probe)".into(),
            );
        }
        let mut links: Vec<(IfaceName, Allowed)> = Vec::new();
        let mut seen = HashSet::new();
        for (iface, cfg) in server.pools() {
            if seen.insert(*iface) && cfg.server_on_link() {
                links.push((
                    *iface,
                    Allowed::new(cfg.probe_ranges(server.reservation_reload())),
                ));
            }
        }
        let mut options = Self::try_new(links)?;
        options.endpoint = server.arp_helper().cloned();
        Ok(options)
    }

    /// Each interface and the addresses that may be probed on it.
    #[must_use]
    pub fn links(&self) -> &[(IfaceName, Allowed)] {
        &self.links
    }
}

#[cfg(any(target_os = "linux", test))]
/// Where each inherited socket the helper needs is, by position in `roles`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Layout {
    /// The `arp.<iface>` socket of each link, in [`Options::links`] order.
    pub(super) arp: Vec<usize>,
    /// The `arp-ipc` channel for a launcher-provided socket pair.
    pub(super) ipc: Option<usize>,
}

#[cfg(any(target_os = "linux", test))]
/// Check that `roles` are exactly the sockets `options` needs, each once
/// (duplicates were refused when they were parsed), and nothing else.
pub(super) fn layout(roles: &[SocketRole], options: &Options) -> Result<Layout, String> {
    for role in roles {
        match role {
            SocketRole::Arp(iface) if options.links.iter().any(|(i, _)| i == iface) => {}
            SocketRole::Arp(_) => {
                return Err(format!("{role}: inherited for an interface not allowed"));
            }
            SocketRole::ArpIpc if options.endpoint.is_none() => {}
            SocketRole::ArpIpc => {
                return Err("arp-ipc: unexpected channel with arpHelper.socket".into());
            }
            SocketRole::Dhcp(_) | SocketRole::Control => {
                return Err(format!("{role}: belongs to dhcp4d, not the ARP helper"));
            }
            SocketRole::NetHelper | SocketRole::Packet(_) => {
                return Err(format!(
                    "{role}: belongs to dhcp4net or dhcp4c, not the ARP helper"
                ));
            }
        }
    }
    let find = |wanted: SocketRole| {
        roles
            .iter()
            .position(|role| *role == wanted)
            .ok_or_else(|| format!("{wanted}: not inherited"))
    };
    Ok(Layout {
        arp: options
            .links
            .iter()
            .map(|(iface, _)| find(SocketRole::Arp(*iface)))
            .collect::<Result<_, _>>()?,
        ipc: options
            .endpoint
            .is_none()
            .then(|| find(SocketRole::ArpIpc))
            .transpose()?,
    })
}

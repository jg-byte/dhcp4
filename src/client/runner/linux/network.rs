// SPDX-License-Identifier: GPL-3.0-only

//! Apply the same lease and recovery operations locally or via dhcp4net.

use std::io;
use std::num::NonZeroU32;
use std::os::fd::BorrowedFd;

use crate::client::AppliedLease;
use crate::client::runner::recovery::{self, Change, DirFile, RecoveryRecord};
use crate::config::ClientOptions;
use crate::lease::{Mtu, UnicastIpv4};
use crate::netcfg::remote::{self, Remote};
use crate::netlink::linux::NetlinkSocket;
use crate::netlink::{IfIndex, Ipv4Assignment};
use crate::wire::UnicastMac;

enum Backend {
    Direct(NetlinkSocket),
    Helper(Remote),
}

/// Bind the backend to one interface and metric for its entire lifetime.
/// A recovery record can name an older metric on that same interface.
pub(super) struct Network {
    backend: Backend,
    ifindex: IfIndex,
    metric: NonZeroU32,
    state_file: Option<DirFile>,
}

impl Network {
    pub(super) fn open(
        args: &ClientOptions,
        ifindex: IfIndex,
        state_file: Option<DirFile>,
    ) -> io::Result<Self> {
        let metric = args.route_metric;
        let backend = if let Some(helper) = &args.net_helper {
            let remote = Remote::connect(helper, ifindex, metric).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("connecting to dhcp4net at {}: {e}", helper.socket.display()),
                )
            })?;
            // Drop this capability as soon as the helper's greeting is verified.
            remote::drop_net_admin()
                .map_err(|e| io::Error::new(e.kind(), format!("giving up CAP_NET_ADMIN: {e}")))?;
            Backend::Helper(remote)
        } else {
            Backend::Direct(NetlinkSocket::open()?)
        };
        Ok(Self {
            backend,
            ifindex,
            metric,
            state_file,
        })
    }

    /// A disconnect must wake the event loop even while waiting for carrier.
    pub(super) fn helper_fd(&self) -> Option<BorrowedFd<'_>> {
        use std::os::fd::AsFd as _;

        match &self.backend {
            Backend::Direct(_) => None,
            Backend::Helper(remote) => Some(remote.as_fd()),
        }
    }

    /// Apply any MAC override before bringing the interface up.
    pub(super) fn bring_up(
        &mut self,
        args: &ClientOptions,
        current_mac: Option<UnicastMac>,
    ) -> Result<(), String> {
        if let Some(requested) = args.mac
            && current_mac != Some(requested)
        {
            self.set_mac(requested)
                .map_err(|e| format!("setting MAC on {}: {e}", args.iface))?;
        }
        self.set_link_up()
            .map_err(|e| format!("bringing {} up: {e}", args.iface))
    }

    fn set_link_up(&mut self) -> io::Result<()> {
        match &mut self.backend {
            Backend::Direct(netlink) => Ok(netlink.set_link_up(self.ifindex)?),
            Backend::Helper(remote) => remote.set_link_up(),
        }
    }

    fn set_mac(&mut self, mac: UnicastMac) -> io::Result<()> {
        match &mut self.backend {
            Backend::Direct(netlink) => Ok(netlink.set_mac(self.ifindex, mac)?),
            Backend::Helper(remote) => remote.set_mac(mac),
        }
    }

    fn record(&self, applied: AppliedLease, restore: Option<Mtu>) -> RecoveryRecord {
        RecoveryRecord {
            ifindex: self.ifindex,
            ip: applied.ip,
            prefix: applied.prefix_len,
            gateway: applied.gateway,
            mtu: restore,
            metric: self.metric,
        }
    }

    fn clear_ipv4(&mut self, record: RecoveryRecord) -> io::Result<()> {
        let RecoveryRecord {
            ip,
            prefix,
            gateway,
            metric,
            ..
        } = record;
        match &mut self.backend {
            Backend::Direct(netlink) => {
                Ok(netlink.clear_ipv4(self.ifindex, ip, prefix, gateway, metric)?)
            }
            Backend::Helper(remote) => remote.clear_ipv4(ip, prefix, gateway, metric),
        }
    }

    /// Forget the record only after clearing the address and restoring the MTU.
    fn remove(&mut self, record: RecoveryRecord) -> io::Result<()> {
        self.clear_ipv4(record)?;
        if let Some(mtu) = record.mtu {
            match &mut self.backend {
                Backend::Direct(netlink) => netlink.set_mtu(self.ifindex, mtu)?,
                Backend::Helper(remote) => remote.set_mtu(mtu)?,
            }
        }
        if let Some(file) = &self.state_file {
            file.remove()?;
        }
        Ok(())
    }

    pub(super) fn release(&mut self, applied: AppliedLease) -> io::Result<()> {
        self.remove(self.record(applied, applied.mtu.map(|m| m.restore)))
    }

    /// Recover before reading the baseline MTU. Only retry the recorded
    /// address in INIT-REBOOT if it belonged to this interface.
    pub(super) fn recover(&mut self) -> io::Result<Option<UnicastIpv4>> {
        let Some(file) = &self.state_file else {
            return Ok(None);
        };
        let Some(record) = recovery::load_or_discard_corrupt_recovery_record(file)? else {
            return Ok(None);
        };
        if record.ifindex != self.ifindex {
            file.remove()?;
            return Ok(None);
        }
        self.remove(record)?;
        Ok(Some(record.ip))
    }

    /// Also purge marked state left by a crash without a recovery record.
    pub(super) fn purge(&mut self) -> io::Result<()> {
        match &mut self.backend {
            Backend::Direct(netlink) => Ok(netlink.purge(self.ifindex, self.metric)?),
            Backend::Helper(remote) => remote.purge(),
        }
    }

    pub(super) fn update(
        &mut self,
        previous: Option<AppliedLease>,
        next: AppliedLease,
        live: impl Fn() -> bool,
    ) -> io::Result<bool> {
        recovery::update_network(previous, next, |change| self.change(change), live)
    }

    fn change(&mut self, change: Change) -> io::Result<()> {
        match change {
            Change::Save(applied, restore) => {
                if let Some(file) = &self.state_file {
                    recovery::write_recovery_record_atomic(file, self.record(applied, restore))?;
                }
                Ok(())
            }
            // The replacement transaction manages the MTU and recovery record.
            Change::Clear(old) => self.clear_ipv4(self.record(old, None)),
            Change::Install(applied, mtu) => {
                let assignment = Ipv4Assignment {
                    ip: applied.ip,
                    prefix: applied.prefix_len,
                    gateway: applied.gateway,
                    mtu,
                    expires_at: applied.expires_at,
                };
                match &mut self.backend {
                    Backend::Direct(netlink) => {
                        Ok(netlink.apply_ipv4(self.ifindex, assignment, self.metric)?)
                    }
                    Backend::Helper(remote) => remote.apply_ipv4(assignment),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

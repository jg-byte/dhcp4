// SPDX-License-Identifier: GPL-3.0-only

//! Keep carrier state and monitor recovery together. Any lost down edge
//! can invalidate a lease, even when the link is back up by the next read.

use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use crate::netlink::linux::{LinkMonitor, NetlinkSocket};
use crate::netlink::{IfIndex, IfaceName, LinkQuery};

/// Reopen immediately after one failure, then double the wait up to a minute.
fn monitor_backoff(failures: u32) -> Duration {
    const MAX: Duration = Duration::from_secs(60);
    match failures {
        0 | 1 => Duration::ZERO,
        n => Duration::from_secs(1u64 << (n - 2).min(6)).min(MAX),
    }
}

enum Monitor {
    Watching(LinkMonitor),
    RetryAt(Instant),
}

pub(super) struct LinkWatch {
    iface: IfaceName,
    ifindex: IfIndex,
    netlink: NetlinkSocket,
    monitor: Monitor,
    failures: u32,
    read_failed: bool,
    up: bool,
}

impl LinkWatch {
    pub(super) fn new(
        iface: IfaceName,
        ifindex: IfIndex,
        netlink: NetlinkSocket,
        monitor: LinkMonitor,
    ) -> Self {
        let mut watch = Self {
            iface,
            ifindex,
            netlink,
            monitor: Monitor::Watching(monitor),
            failures: 0,
            read_failed: false,
            // Continue discovery if the first read fails.
            up: true,
        };
        watch.resample();
        watch
    }

    pub(super) fn up(&self) -> bool {
        self.up
    }

    pub(super) fn fd(&self) -> Option<BorrowedFd<'_>> {
        match &self.monitor {
            Monitor::Watching(monitor) => Some(monitor.as_fd()),
            Monitor::RetryAt(_) => None,
        }
    }

    pub(super) fn until_reopen(&self, now: Instant) -> Option<Duration> {
        match self.monitor {
            Monitor::Watching(_) => None,
            Monitor::RetryAt(at) => Some(at.saturating_duration_since(now)),
        }
    }

    /// Return whether the caller must discard its current acquisition or
    /// lease. A down/up pair in one batch still requires revalidation.
    pub(super) fn drain(&mut self, now: Instant) -> bool {
        let Monitor::Watching(monitor) = &self.monitor else {
            return false;
        };
        match monitor.drain_carrier_update() {
            Ok(update) => {
                self.failures = 0;
                self.read_failed = false;
                self.up = update.latest.unwrap_or(self.up && !update.saw_down);
                update.saw_down
            }
            Err(e) => {
                if !self.read_failed {
                    eprintln!("dhcp4c: {}: reading netlink link monitor: {e}", self.iface);
                }
                self.schedule_reopen(now);
                self.try_reopen(now);
                self.resample()
            }
        }
    }

    /// Revalidate after a scheduled restart, even if the carrier is up.
    pub(super) fn recover(&mut self, now: Instant) -> bool {
        self.try_reopen(now) && self.resample()
    }

    fn schedule_reopen(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.monitor = Monitor::RetryAt(now + monitor_backoff(self.failures));
    }

    fn try_reopen(&mut self, now: Instant) -> bool {
        if !matches!(self.monitor, Monitor::RetryAt(at) if at <= now) {
            return false;
        }
        match LinkMonitor::open(self.ifindex) {
            Ok(monitor) => {
                self.monitor = Monitor::Watching(monitor);
                true
            }
            Err(e) => {
                eprintln!("dhcp4c: reopening the netlink link monitor: {e}");
                self.schedule_reopen(now);
                false
            }
        }
    }

    /// A successful read after missed events always requires revalidation.
    fn resample(&mut self) -> bool {
        match self.netlink.link(LinkQuery::Index(self.ifindex)) {
            Ok(link) => {
                self.up = link.carrier;
                self.read_failed = false;
                true
            }
            Err(e) => {
                if !self.read_failed {
                    eprintln!("dhcp4c: {}: reading carrier: {e}", self.iface);
                }
                self.read_failed = true;
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_link_monitor_reopens_ever_later_up_to_a_minute() {
        let delays: Vec<u64> = (0..=10).map(|n| monitor_backoff(n).as_secs()).collect();
        assert_eq!(delays, [0, 0, 1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(monitor_backoff(u32::MAX), Duration::from_secs(60));
    }
}

// SPDX-License-Identifier: GPL-3.0-only

//! Keep the fixed UDP descriptors and readiness storage for the entire run.
//! Control sockets are borrowed for one poll so peers can close between calls.

use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use super::management::{MAX_CONNECTIONS, Management};
use crate::server::activation::MAX_LISTEN_FDS;

// Most gateways have only a few VLANs. Keep their per-wake scratch space
// small. Larger deployments are bounded by the activation protocol plus
// the shutdown descriptor and control clients accepted after startup.
const SMALL_SET: usize = 32;
const MAX_SET: usize = 1 + MAX_LISTEN_FDS + MAX_CONNECTIONS;

#[derive(Default)]
pub(super) struct Ready {
    pub(super) stop: bool,
    pub(super) lanes: Vec<bool>,
    pub(super) helper: bool,
    pub(super) listener: bool,
    pub(super) peers: [bool; MAX_CONNECTIONS],
}

pub(super) struct Poller<'fd> {
    fixed: Vec<PollFd<'fd>>,
    ready: Ready,
}

impl<'fd> Poller<'fd> {
    pub(super) fn new(stop: &'fd impl AsFd, sockets: &'fd [UdpSocket]) -> Self {
        let mut fixed = Vec::with_capacity(1 + sockets.len());
        fixed.push(PollFd::new(stop, PollFlags::IN));
        fixed.extend(sockets.iter().map(|s| PollFd::new(s, PollFlags::IN)));
        Self {
            fixed,
            ready: Ready {
                lanes: vec![false; sockets.len()],
                ..Ready::default()
            },
        }
    }

    pub(super) fn wait(
        &mut self,
        helper: Option<BorrowedFd<'_>>,
        management: Option<&Management>,
        timeout: Option<Duration>,
    ) -> io::Result<&Ready> {
        let timeout = timeout
            .map(Timespec::try_from)
            .transpose()
            .map_err(io::Error::other)?;
        // Standalone servers can have arbitrarily many interfaces. The
        // helper and management listener both require socket activation.
        if helper.is_none() && management.is_none() {
            self.ready
                .poll(&mut self.fixed, timeout.as_ref(), false, false)?;
        } else if self.fixed.len() + 2 + MAX_CONNECTIONS <= SMALL_SET {
            self.wait_activated::<SMALL_SET>(helper, management, timeout.as_ref())?;
        } else {
            self.wait_activated::<MAX_SET>(helper, management, timeout.as_ref())?;
        }
        Ok(&self.ready)
    }

    fn wait_activated<const N: usize>(
        &mut self,
        helper: Option<BorrowedFd<'_>>,
        management: Option<&Management>,
        timeout: Option<&Timespec>,
    ) -> io::Result<()> {
        let mut fds: [_; N] = std::array::from_fn(|_| self.fixed[0].clone());
        let channel = helper.map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN));
        let listener = management.map(|m| PollFd::new(&m.listener, PollFlags::IN));
        let peers = management
            .into_iter()
            .flat_map(Management::channels)
            .map(|c| PollFd::new(c, PollFlags::IN));
        let mut used = 0;
        for fd in self
            .fixed
            .iter()
            .cloned()
            .chain(channel)
            .chain(listener)
            .chain(peers)
        {
            *fds.get_mut(used)
                .ok_or_else(|| io::Error::other("too many DHCP poll descriptors"))? = fd;
            used += 1;
        }
        self.ready.poll(
            &mut fds[..used],
            timeout,
            helper.is_some(),
            management.is_some(),
        )
    }
}

impl Ready {
    fn poll(
        &mut self,
        fds: &mut [PollFd<'_>],
        timeout: Option<&Timespec>,
        has_helper: bool,
        has_listener: bool,
    ) -> io::Result<()> {
        let polled: &[_] = match poll(fds, timeout) {
            Ok(_) => fds,
            Err(Errno::INTR) => &[],
            Err(e) => return Err(e.into()),
        };
        self.record(
            polled.iter().map(|fd| !fd.revents().is_empty()),
            has_helper,
            has_listener,
        );
        Ok(())
    }

    // Consume descriptors in registration order. Clear unused slots on
    // every wake, including when a signal interrupted the poll.
    fn record(
        &mut self,
        mut events: impl Iterator<Item = bool>,
        has_helper: bool,
        has_listener: bool,
    ) {
        let mut next = || events.next().unwrap_or_default();
        self.stop = next();
        for lane in &mut self.lanes {
            *lane = next();
        }
        self.helper = has_helper && next();
        self.listener = has_listener && next();
        for peer in &mut self.peers {
            *peer = next();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_descriptors_neither_shift_nor_retain_readiness() {
        let mut ready = Ready {
            lanes: vec![false; 2],
            ..Ready::default()
        };
        // Shutdown, two lanes, helper, listener and two peers.
        ready.record(
            [false, true, false, true, false, false, true].into_iter(),
            true,
            true,
        );
        assert_eq!(ready.lanes, [true, false]);
        assert!(ready.helper && !ready.listener);
        assert_eq!(ready.peers[..2], [false, true]);

        // The helper and second peer have disconnected.
        ready.record([true, false, true, true, false].into_iter(), false, true);
        assert!(ready.stop && !ready.helper && ready.listener);
        assert_eq!(ready.lanes, [false, true]);
        assert_eq!(ready.peers, [false; MAX_CONNECTIONS]);

        ready.record(std::iter::empty(), false, true);
        assert!(!ready.stop && !ready.helper && !ready.listener);
        assert_eq!(ready.lanes, [false, false]);
        assert_eq!(ready.peers, [false; MAX_CONNECTIONS]);
    }
}

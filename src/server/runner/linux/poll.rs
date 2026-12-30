// SPDX-License-Identifier: GPL-3.0-only

//! Keep the fixed UDP descriptors and readiness storage for the entire run.
//! Control sockets are borrowed for one poll so peers can close between calls.

use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::Duration;

use rustix::event::{self, PollFd, PollFlags, Timespec};
use rustix::io::Errno;

use super::management::{MAX_CONNECTIONS, Management};
use crate::server::activation::MAX_LISTEN_FDS;

// Most gateways have only a few VLANs. Keep their per-wake scratch space
// small. Larger deployments are bounded by the activation protocol plus
// the shutdown descriptor and control clients accepted after startup.
const SMALL_SET: usize = 32;
const MAX_SET: usize = 1 + MAX_LISTEN_FDS + MAX_CONNECTIONS;

// Optional descriptors follow the fixed sockets and precede any peers.
#[derive(Clone, Copy, Default)]
struct ControlInputs {
    helper: bool,
    listener: bool,
}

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
                .poll(&mut self.fixed, timeout.as_ref(), ControlInputs::default())?;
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
        let descriptors = self
            .fixed
            .iter()
            .cloned()
            .chain(channel)
            .chain(listener)
            .chain(peers);
        for fd in descriptors {
            *fds.get_mut(used)
                .ok_or_else(|| io::Error::other("too many DHCP poll descriptors"))? = fd;
            used += 1;
        }
        self.ready.poll(
            &mut fds[..used],
            timeout,
            ControlInputs {
                helper: helper.is_some(),
                listener: management.is_some(),
            },
        )
    }
}

impl Ready {
    fn poll(
        &mut self,
        fds: &mut [PollFd<'_>],
        timeout: Option<&Timespec>,
        inputs: ControlInputs,
    ) -> io::Result<()> {
        let polled: &[_] = match event::poll(fds, timeout) {
            Ok(_) => fds,
            Err(Errno::INTR) => &[],
            Err(e) => return Err(e.into()),
        };
        self.record(polled.iter().map(|fd| !fd.revents().is_empty()), inputs);
        Ok(())
    }

    // Consume descriptors in registration order. Clear unused slots on
    // every wake, including when a signal interrupted the poll.
    fn record(&mut self, mut events: impl Iterator<Item = bool>, inputs: ControlInputs) {
        let mut next = || events.next().unwrap_or_default();
        self.stop = next();
        for lane in &mut self.lanes {
            *lane = next();
        }
        self.helper = inputs.helper && next();
        self.listener = inputs.listener && next();
        for peer in &mut self.peers {
            *peer = next();
        }
    }
}

#[cfg(test)]
mod tests;

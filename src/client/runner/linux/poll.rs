// SPDX-License-Identifier: GPL-3.0-only

//! Keep control events live while DHCP or ARP receives are paused.

use std::io;
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

/// Bound work on each data socket independently, counting malformed
/// datagrams and truncated frames too.
pub(super) struct ReceiveBudget {
    start: Instant,
    remaining: u8,
}

impl ReceiveBudget {
    const WINDOW: Duration = Duration::from_millis(100);
    const LIMIT: u8 = 32;

    pub(super) fn new(start: Instant) -> Self {
        Self {
            start,
            remaining: Self::LIMIT,
        }
    }

    pub(super) fn permit<'fd>(
        &mut self,
        socket: Option<BorrowedFd<'fd>>,
        now: Instant,
        wait: &mut Duration,
    ) -> Option<BorrowedFd<'fd>> {
        let socket = socket?;
        let left = Self::WINDOW.saturating_sub(now.duration_since(self.start));
        if left.is_zero() {
            *self = Self::new(now);
        }
        if self.remaining == 0 {
            *wait = (*wait).min(left);
            None
        } else {
            Some(socket)
        }
    }

    pub(super) fn consume(&mut self) {
        self.remaining -= 1;
    }
}

pub(super) struct ControlFds<'fd> {
    pub(super) shutdown: BorrowedFd<'fd>,
    pub(super) renew: BorrowedFd<'fd>,
    pub(super) link: Option<BorrowedFd<'fd>>,
    pub(super) helper: Option<BorrowedFd<'fd>>,
}

#[derive(Default)]
pub(super) struct Ready {
    pub(super) link: bool,
    pub(super) packet: bool,
    pub(super) arp: bool,
}

impl ControlFds<'_> {
    pub(super) fn wait(
        &self,
        timeout: Option<Duration>,
        packet: Option<BorrowedFd<'_>>,
        arp: Option<BorrowedFd<'_>>,
    ) -> io::Result<Ready> {
        let Self {
            shutdown,
            renew,
            link,
            helper,
        } = *self;
        // Use a disabled slot for absent descriptors to keep poll stack-only.
        let mut fds = [Some(shutdown), Some(renew), link, helper, packet, arp].map(|fd| match fd {
            Some(fd) => PollFd::from_borrowed_fd(fd, PollFlags::IN),
            None => PollFd::from_borrowed_fd(shutdown, PollFlags::empty()),
        });
        let ts = timeout
            .map(Timespec::try_from)
            .transpose()
            .map_err(io::Error::other)?;
        match poll(&mut fds, ts.as_ref()) {
            Err(Errno::INTR) => return Ok(Ready::default()),
            Ok(_) => {}
            Err(e) => return Err(io::Error::from(e)),
        }
        // A renewal wakes the timer loop without preempting link or ARP events.
        let [stop, _, link_ready, helper_ready, dhcp_ready, arp_ready] =
            fds.map(|fd| !fd.revents().is_empty());
        if helper.is_some() && helper_ready {
            return Err(io::Error::other("lost dhcp4net connection"));
        }
        if stop {
            return Ok(Ready::default());
        }
        Ok(Ready {
            link: link.is_some() && link_ready,
            packet: packet.is_some() && dhcp_ready,
            arp: arp.is_some() && arp_ready,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn exhausted_receive_budget_pauses_only_until_the_next_window() {
        let (socket, _peer) = UnixStream::pair().unwrap();
        let fd = Some(socket.as_fd());
        let now = Instant::now();
        let mut budget = ReceiveBudget::new(now);
        let mut wait = Duration::from_secs(5);
        for _ in 0..ReceiveBudget::LIMIT {
            assert!(budget.permit(fd, now, &mut wait).is_some());
            budget.consume();
        }
        assert_eq!(wait, Duration::from_secs(5));
        assert!(budget.permit(fd, now, &mut wait).is_none());
        assert_eq!(wait, ReceiveBudget::WINDOW);
        // A receive pause must never postpone an earlier lease deadline.
        wait = Duration::from_millis(1);
        assert!(budget.permit(fd, now, &mut wait).is_none());
        assert_eq!(wait, Duration::from_millis(1));
        assert!(
            budget
                .permit(fd, now + ReceiveBudget::WINDOW, &mut wait)
                .is_some()
        );
        assert_eq!(budget.remaining, ReceiveBudget::LIMIT);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support ppoll")]
    fn helper_disconnect_is_fatal_even_with_no_data_sockets() {
        let (stop, _sender) = UnixStream::pair().unwrap();
        let (helper, peer) = UnixStream::pair().unwrap();
        let control = ControlFds {
            shutdown: stop.as_fd(),
            renew: stop.as_fd(),
            link: None,
            helper: Some(helper.as_fd()),
        };
        let ready = control.wait(Some(Duration::ZERO), None, None).unwrap();
        assert!(!ready.link && !ready.packet && !ready.arp);
        drop(peer);
        assert!(control.wait(Some(Duration::ZERO), None, None).is_err());
    }
}

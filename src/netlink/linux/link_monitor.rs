// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType, bind, recvfrom, socket_with};

use crate::netlink::{CarrierUpdate, IfIndex, parse_link_carrier_event};

const RTMGRP_LINK: u32 = 1;
/// Room for a whole `RTM_NEWLINK` event, statistics included.
const LINK_EVENT_BUF_LEN: usize = 32 * 1024;
const MAX_LINK_DRAIN: usize = 64;
use super::command::from_kernel;
/// Non-blocking `AF_NETLINK` `RTMGRP_LINK` multicast listener for instant
/// physical carrier changes (`IFF_LOWER_UP`).
pub struct LinkMonitor {
    fd: OwnedFd,
    ifindex: IfIndex,
}

impl AsFd for LinkMonitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl LinkMonitor {
    /// Start listening for changes to one interface.
    pub fn open(ifindex: IfIndex) -> io::Result<Self> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        let local = SocketAddrNetlink::new(0, RTMGRP_LINK);
        bind(&fd, &local)?;
        Ok(Self { fd, ifindex })
    }

    /// Read the waiting events and summarize how the carrier changed.
    pub fn drain_carrier_update(&self) -> io::Result<CarrierUpdate> {
        let mut update = CarrierUpdate::default();
        let mut buf = vec![0u8; LINK_EVENT_BUF_LEN];
        for _ in 0..MAX_LINK_DRAIN {
            match recvfrom(&self.fd, &mut buf, RecvFlags::DONTWAIT | RecvFlags::TRUNC) {
                Ok((_, n, from)) => {
                    if !from_kernel(from) {
                        continue;
                    }
                    // A cut-short event may hide a carrier change: the
                    // caller asks the kernel for the carrier instead.
                    let event = buf.get(..n).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("link event of {n} bytes exceeds {LINK_EVENT_BUF_LEN}"),
                        )
                    })?;
                    update = update.merge(parse_link_carrier_event(event, self.ifindex));
                }
                Err(Errno::AGAIN) => break,
                Err(Errno::INTR) => {}
                Err(e) => return Err(io::Error::from(e)),
            }
        }
        Ok(update)
    }
}

impl LinkMonitor {
    /// Read every waiting event, and say whether one reported the interface
    /// removed. An error, including events lost to a full queue (`ENOBUFS`),
    /// means a removal may have gone unseen.
    ///
    /// # Errors
    ///
    /// The error from receiving, or an event longer than any link event.
    pub fn drain_removal(&self) -> io::Result<bool> {
        let mut removed = false;
        let mut buf = vec![0u8; LINK_EVENT_BUF_LEN];
        loop {
            match recvfrom(&self.fd, &mut buf, RecvFlags::DONTWAIT | RecvFlags::TRUNC) {
                Ok((_, n, from)) => {
                    if !from_kernel(from) {
                        continue;
                    }
                    let event = buf.get(..n).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("link event of {n} bytes exceeds {LINK_EVENT_BUF_LEN}"),
                        )
                    })?;
                    removed |= crate::netlink::parse_link_removed(event, self.ifindex);
                }
                Err(Errno::AGAIN) => return Ok(removed),
                Err(Errno::INTR) => {}
                Err(e) => return Err(io::Error::from(e)),
            }
        }
    }
}

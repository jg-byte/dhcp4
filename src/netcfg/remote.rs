// SPDX-License-Identifier: GPL-3.0-only

//! `dhcp4c`'s end of the connection to `dhcp4net`: the changes it would
//! otherwise make over `rtnetlink` itself, with the same results.

use std::fmt::Display;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::Duration;

use rustix::io::Errno;

use super::{HELLO_LEN, Hello, Outcome, RESPONSE_LEN, Request};
use crate::config::NetHelper;
use crate::lease::{Mtu, PrefixLen, UnicastIpv4};
use crate::netlink::{ConfigError, IfIndex, Ipv4Assignment};
use crate::seqpacket::{self, Channel, Received};
use crate::wire::UnicastMac;

/// How long one request may take, its answer included. Installing a lease
/// takes several netlink transactions of up to two seconds each, and undoing
/// a failed one as many again.
const TIMEOUT: Duration = Duration::from_secs(30);

/// A connection to `dhcp4net`, checked to change `dhcp4c`'s own interface
/// with its own metric.
#[derive(Debug)]
pub struct Remote {
    channel: Channel,
    /// An exchange failed part-way, so its answer may still arrive: the
    /// connection can no longer tell one answer from another.
    broken: bool,
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "dhcp4net closed the connection",
    )
}

fn malformed(what: impl Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("dhcp4net sent {what}"))
}

impl AsFd for Remote {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.channel.as_fd()
    }
}

impl Remote {
    /// Connect to `helper.socket`, check that the process greeting runs as
    /// `helper.helperUid`, as the kernel vouches for, and that it changes
    /// `ifindex` with `metric`.
    ///
    /// # Errors
    ///
    /// The settings are invalid, the connection failed, or the helper's user,
    /// interface or metric differs from the configured value.
    pub fn connect(helper: &NetHelper, ifindex: IfIndex, metric: NonZeroU32) -> io::Result<Self> {
        if rustix::process::getuid().as_raw() != helper.client_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dhcp4c must run as netHelper.clientUid",
            ));
        }
        helper
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let channel = seqpacket::connect_path_crediting(&helper.socket, TIMEOUT)?;
        let mut buf = [0; HELLO_LEN + 1];
        let (received, sender) = channel.recv_with_sender(&mut buf)?.ok_or_else(timed_out)?;
        let len = message_len(received)?;
        if sender != Some(helper.helper_uid) {
            let sender =
                sender.map_or_else(|| "an unknown user".to_owned(), |u| format!("user {u}"));
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is served by {sender}, not dhcp4net's user {}",
                    helper.socket.display(),
                    helper.helper_uid
                ),
            ));
        }
        let hello = Hello::decode(&buf[..len])
            .map_err(|e| malformed(format_args!("a malformed greeting: {e}")))?;
        if hello.ifindex != ifindex || hello.metric != metric {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "dhcp4net changes interface {} with metric {}, not interface {ifindex} with metric {metric}: give both the same settings",
                    hello.ifindex, hello.metric
                ),
            ));
        }
        Ok(Self {
            channel,
            broken: false,
        })
    }

    /// Send `request` and read its answer. Any failure here leaves the
    /// connection unusable, as its answer may still be on the way.
    fn call(&mut self, request: Request) -> io::Result<Outcome> {
        if self.broken {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the connection to dhcp4net failed earlier",
            ));
        }
        self.broken = true;
        if !self.channel.send(&request.encode())? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "dhcp4net is not reading",
            ));
        }
        let mut buf = [0; RESPONSE_LEN + 1];
        let len = receive(&self.channel, &mut buf)?;
        let outcome = Outcome::decode(&buf[..len])
            .map_err(|e| malformed(format_args!("a malformed answer: {e}")))?;
        self.broken = false;
        Ok(outcome)
    }

    /// A change whose failure says whether it left part of itself, as
    /// [`crate::netlink::left_partial`] reads it. Losing the helper part-way
    /// is partial: the change may have been made.
    fn change(&mut self, request: Request) -> io::Result<()> {
        let error = match self.call(request) {
            Ok(Outcome::Done) => return Ok(()),
            Ok(Outcome::Unchanged(e)) => {
                ConfigError::Unchanged(io::Error::from_raw_os_error(e.get()))
            }
            Ok(Outcome::Partial(e)) => ConfigError::Partial(io::Error::from_raw_os_error(e.get())),
            Ok(Outcome::Refused) => ConfigError::Unchanged(refused(request)),
            Err(e) => ConfigError::Partial(e),
        };
        Err(error.into())
    }

    /// A single setting, which either takes effect or not, as netlink's own
    /// single requests report.
    fn set(&mut self, request: Request) -> io::Result<()> {
        match self.call(request)? {
            Outcome::Done => Ok(()),
            Outcome::Unchanged(e) | Outcome::Partial(e) => {
                Err(io::Error::from_raw_os_error(e.get()))
            }
            Outcome::Refused => Err(refused(request)),
        }
    }

    /// Bring the interface up.
    ///
    /// # Errors
    ///
    /// The helper's or the kernel's.
    pub fn set_link_up(&mut self) -> io::Result<()> {
        self.set(Request::LinkUp)
    }

    /// Set the interface's hardware address.
    ///
    /// # Errors
    ///
    /// The helper's or the kernel's.
    pub fn set_mac(&mut self, mac: UnicastMac) -> io::Result<()> {
        self.set(Request::SetMac(mac))
    }

    /// Set the interface's MTU.
    ///
    /// # Errors
    ///
    /// The helper's or the kernel's.
    pub fn set_mtu(&mut self, mtu: Mtu) -> io::Result<()> {
        self.set(Request::SetMtu(mtu))
    }

    /// Remove whatever carries this client's marks, with the helper's metric.
    ///
    /// # Errors
    ///
    /// The helper's or the kernel's, as a [`ConfigError`].
    pub fn purge(&mut self) -> io::Result<()> {
        self.change(Request::Purge)
    }

    /// Install an address, its default route with the helper's metric, and an MTU.
    ///
    /// # Errors
    ///
    /// The helper's or the kernel's, as a [`ConfigError`].
    pub fn apply_ipv4(&mut self, assignment: Ipv4Assignment) -> io::Result<()> {
        self.change(Request::Apply(assignment))
    }

    /// Remove an address and its default route installed with `metric`.
    ///
    /// # Errors
    ///
    /// The helper's or the kernel's, as a [`ConfigError`].
    pub fn clear_ipv4(
        &mut self,
        ip: UnicastIpv4,
        prefix: PrefixLen,
        gateway: Option<UnicastIpv4>,
        metric: NonZeroU32,
    ) -> io::Result<()> {
        self.change(Request::Clear {
            ip,
            prefix,
            gateway,
            metric,
        })
    }
}

fn refused(request: Request) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("dhcp4net refused {request:?}: outside its settings"),
    )
}

/// Receive one message into `buf`, which is one byte longer than any valid
/// message so that a longer one shows. Blocks until the connection's timeout.
fn receive(channel: &Channel, buf: &mut [u8]) -> io::Result<usize> {
    message_len(channel.recv(buf)?.ok_or_else(timed_out)?)
}

fn message_len(received: Received) -> io::Result<usize> {
    match received {
        Received::Message(len) => Ok(len),
        Received::Oversized => Err(malformed("an oversized message")),
        Received::Closed => Err(closed()),
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "dhcp4net did not answer in time")
}

/// Give up `CAP_NET_ADMIN` for good: dhcp4net makes every change. Nothing a
/// later packet could subvert this process into is then able to reconfigure
/// the system's network.
///
/// # Errors
///
/// The kernel refused to change this thread's capabilities.
pub fn drop_net_admin() -> io::Result<()> {
    use rustix::thread::{self, CapabilitySet, CapabilitySets};
    let current = thread::capabilities(None)?;
    let without = |set: CapabilitySet| set.difference(CapabilitySet::NET_ADMIN);
    match thread::configure_capability_in_ambient_set(CapabilitySet::NET_ADMIN, false) {
        Ok(()) | Err(Errno::INVAL) => {}
        Err(e) => return Err(e.into()),
    }
    thread::set_capabilities(
        None,
        CapabilitySets {
            effective: without(current.effective),
            permitted: without(current.permitted),
            inheritable: without(current.inheritable),
        },
    )?;
    if thread::capabilities(None)?
        .permitted
        .contains(CapabilitySet::NET_ADMIN)
    {
        return Err(io::Error::other("CAP_NET_ADMIN is still permitted"));
    }
    Ok(())
}

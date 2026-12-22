// SPDX-License-Identifier: GPL-3.0-only

//! Connected `AF_UNIX` `SOCK_SEQPACKET` sockets: the channel between `dhcp4d`
//! and `dhcp4arp`, and management connections. The kernel keeps message
//! boundaries, so each message arrives whole or, if it does not fit, is
//! reported oversized and discarded whole.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::sockopt::{
    Timeout, set_socket_timeout, socket_acceptconn, socket_domain, socket_type,
};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, accept_with,
    connect, getpeername, recv, send, socket_with,
};

/// A connected message socket: one end of the pair a launcher made for
/// `dhcp4d` and the ARP helper, or a management connection. Nonblocking,
/// unless made by [`connect_path`]: each call either completes or says it
/// would block.
#[derive(Debug)]
pub struct Channel {
    fd: OwnedFd,
}

/// What one receive found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    /// A message of this many bytes, all in the buffer.
    Message(usize),
    /// A message longer than the buffer, discarded whole.
    Oversized,
    /// The other process closed its end.
    Closed,
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Channel {
    /// Receive one message into `buf`, or `None` if none is waiting.
    ///
    /// A zero-length message reads as [`Received::Closed`]: neither process
    /// sends one, so it can only mean the other end is gone or misbehaving.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<Received>> {
        let capacity = buf.len();
        match recv(&self.fd, buf, RecvFlags::TRUNC) {
            Ok((_, 0)) | Err(Errno::CONNRESET) => Ok(Some(Received::Closed)),
            Ok((_, len)) if len > capacity => Ok(Some(Received::Oversized)),
            Ok((_, len)) => Ok(Some(Received::Message(len))),
            Err(Errno::AGAIN) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// As [`Channel::recv`], and the real user of the process that sent the
    /// message, which the kernel attaches on a channel made by
    /// [`connect_path_crediting`]. A process cannot claim another user's
    /// identity there without `CAP_SETUID`.
    ///
    /// # Errors
    ///
    /// The error from receiving.
    pub fn recv_with_sender(&self, buf: &mut [u8]) -> io::Result<Option<(Received, Option<u32>)>> {
        let (len, sender) = match crate::sys::recv_uid(self.fd.as_fd(), buf) {
            Ok(message) => message,
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                return Ok(Some((Received::Closed, None)));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        };
        let received = match len {
            0 => Received::Closed,
            n if n > buf.len() => Received::Oversized,
            n => Received::Message(n),
        };
        Ok(Some((received, sender)))
    }

    /// Send `message` whole. `Ok(false)` if the channel is full, so it was not
    /// sent; an error once the other end is gone.
    pub fn send(&self, message: &[u8]) -> io::Result<bool> {
        match send(&self.fd, message, SendFlags::NOSIGNAL) {
            Ok(_) => Ok(true),
            Err(Errno::AGAIN) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

fn mismatch(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what.to_owned())
}

/// Check that `fd` is an `AF_UNIX` `SOCK_SEQPACKET` socket.
fn check_unix_messages(fd: &OwnedFd) -> io::Result<()> {
    match socket_domain(fd) {
        Ok(AddressFamily::UNIX) => {}
        Ok(_) => return Err(mismatch("not a Unix (AF_UNIX) socket")),
        Err(Errno::NOTSOCK) => return Err(mismatch("not a socket")),
        Err(e) => return Err(e.into()),
    }
    if socket_type(fd)? != SocketType::SEQPACKET {
        return Err(mismatch("not a message (SOCK_SEQPACKET) socket"));
    }
    Ok(())
}

/// Adopt `fd` as a channel, after checking it is what a launcher makes with
/// `socketpair(AF_UNIX, SOCK_SEQPACKET)`: a connected `AF_UNIX` message socket.
/// It is made nonblocking.
///
/// # Errors
///
/// `InvalidInput` describing the first mismatch, or the error from inspecting `fd`.
pub fn adopt_channel(fd: OwnedFd) -> io::Result<Channel> {
    check_unix_messages(&fd)?;
    match getpeername(&fd) {
        Ok(_) => {}
        Err(Errno::NOTCONN) => return Err(mismatch("not connected to a peer")),
        Err(e) => return Err(e.into()),
    }
    rustix::io::ioctl_fionbio(&fd, true)?;
    Ok(Channel { fd })
}

/// An activated listener for a management or helper connection.
#[derive(Debug)]
pub struct Listener {
    fd: OwnedFd,
}

impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// An accepted connection, and the user that made it, as the kernel recorded
/// when it connected.
#[derive(Debug)]
pub struct Peer {
    /// The connection.
    pub channel: Channel,
    /// User ID of the process that connected.
    pub uid: u32,
}

impl Listener {
    /// Accept a waiting connection, nonblocking, or `None` if none waits.
    ///
    /// # Errors
    ///
    /// The error from accepting, or from reading the peer's credentials.
    pub fn accept(&self) -> io::Result<Option<Peer>> {
        let fd = match accept_with(&self.fd, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
            Ok(fd) => fd,
            Err(Errno::AGAIN | Errno::CONNABORTED | Errno::INTR) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let uid = crate::sys::peer_uid(fd.as_fd())?;
        Ok(Some(Peer {
            channel: Channel { fd },
            uid,
        }))
    }
}

/// Adopt `fd` as a listener, after checking it is what a launcher makes with
/// `socket(AF_UNIX, SOCK_SEQPACKET)`, `bind` and `listen`. It is made nonblocking.
///
/// # Errors
///
/// `InvalidInput` describing the first mismatch, or the error from inspecting `fd`.
pub fn adopt_listener(fd: OwnedFd) -> io::Result<Listener> {
    check_unix_messages(&fd)?;
    if !socket_acceptconn(&fd)? {
        return Err(mismatch("not listening for connections"));
    }
    rustix::io::ioctl_fionbio(&fd, true)?;
    Ok(Listener { fd })
}

/// Check the pathname as well as the type of an activated service listener.
pub(crate) fn adopt_listener_at(fd: OwnedFd, path: &Path) -> io::Result<Listener> {
    let listener = adopt_listener(fd)?;
    let address = SocketAddrUnix::try_from(rustix::net::getsockname(&listener)?)?;
    if address.path_bytes() != Some(path.as_os_str().as_encoded_bytes()) {
        return Err(mismatch("listener is bound at a different path"));
    }
    Ok(listener)
}

/// Connect to the listener at `path`, blocking, with sends and receives
/// that give up after `timeout`.
///
/// # Errors
///
/// The error from creating, configuring or connecting the socket.
pub fn connect_path(path: &Path, timeout: Duration) -> io::Result<Channel> {
    connect_channel(path, Some(timeout), false)
}

/// As [`connect_path`], asking the kernel to attach the sender's credentials
/// to every message the listener's process sends, for
/// [`Channel::recv_with_sender`].
///
/// The listener's own credentials (`SO_PEERCRED`) are no use for this under
/// socket activation: they name the launcher that called `listen`, not the
/// process that accepts.
///
/// # Errors
///
/// The error from creating, configuring or connecting the socket.
pub fn connect_path_crediting(path: &Path, timeout: Duration) -> io::Result<Channel> {
    connect_channel(path, Some(timeout), true)
}

/// Connect an event-loop channel with credentials attached from the first message.
pub(crate) fn connect_nonblocking_crediting(path: &Path) -> io::Result<Channel> {
    connect_channel(path, None, true)
}

// Event-loop callers poll nonblocking descriptors. Synchronous callers
// bound both sends and receives by the supplied timeout.
fn connect_channel(path: &Path, timeout: Option<Duration>, passcred: bool) -> io::Result<Channel> {
    let mut flags = SocketFlags::CLOEXEC;
    if timeout.is_none() {
        flags |= SocketFlags::NONBLOCK;
    }
    let fd = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None)?;
    if passcred {
        // Enable before connecting so even the first message carries a UID.
        rustix::net::sockopt::set_socket_passcred(&fd, true)?;
    }
    if let Some(timeout) = timeout {
        set_socket_timeout(&fd, Timeout::Recv, Some(timeout))?;
        set_socket_timeout(&fd, Timeout::Send, Some(timeout))?;
    }
    connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(Channel { fd })
}

#[test]
fn channels_can_move_between_threads() {
    fn is_send<T: Send>() {}
    is_send::<Channel>();
}

// These tests exercise Unix SOCK_SEQPACKET, which Miri cannot create.
#[cfg(all(test, not(miri)))]
mod tests;

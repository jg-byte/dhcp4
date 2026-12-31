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
use rustix::net::sockopt::{self, Timeout};
use rustix::net::{
    self, AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
};
use rustix::process::Uid;

use crate::sys;

/// A connected Unix message socket. [`connect_path`] and [`connect_path_crediting`]
/// set send and receive timeouts. Adopted and accepted channels are nonblocking.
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

impl Received {
    fn from_len(len: usize, capacity: usize) -> Self {
        match len {
            0 => Self::Closed,
            n if n > capacity => Self::Oversized,
            n => Self::Message(n),
        }
    }
}

/// The outcome of a receive and the credentials attached to that message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceivedMessage {
    /// Whether the message fit in the buffer or the channel closed.
    pub status: Received,
    /// The sender's kernel-reported user ID, if credentials were attached.
    pub sender_uid: Option<u32>,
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
        match net::recv(&self.fd, buf, RecvFlags::TRUNC) {
            Ok((_, len)) => Ok(Some(Received::from_len(len, capacity))),
            Err(Errno::CONNRESET) => Ok(Some(Received::Closed)),
            Err(Errno::AGAIN) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Receive one message and its sender's user ID. Use [`connect_path_crediting`]
    /// to request credentials from the first message onward.
    ///
    /// Returns `None` if the call would block or timed out. A message without
    /// credentials has [`ReceivedMessage::sender_uid`] set to `None`.
    ///
    /// # Errors
    ///
    /// The receive failed, the credentials were invalid, or the sender passed
    /// unexpected file descriptors.
    pub fn recv_with_sender(&self, buf: &mut [u8]) -> io::Result<Option<ReceivedMessage>> {
        match sys::recv_with_sender(self.fd.as_fd(), buf) {
            Ok(message) => Ok(Some(ReceivedMessage {
                status: Received::from_len(message.len, buf.len()),
                sender_uid: message.sender.map(Uid::as_raw),
            })),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(Some(ReceivedMessage {
                status: Received::Closed,
                sender_uid: None,
            })),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Send `message` whole. `Ok(false)` if the channel is full, so it was not
    /// sent; an error once the other end is gone.
    pub fn send(&self, message: &[u8]) -> io::Result<bool> {
        match net::send(&self.fd, message, SendFlags::NOSIGNAL) {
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
fn check_unix_messages(fd: BorrowedFd<'_>) -> io::Result<()> {
    match sockopt::socket_domain(fd) {
        Ok(AddressFamily::UNIX) => {}
        Ok(_) => return Err(mismatch("not a Unix (AF_UNIX) socket")),
        Err(Errno::NOTSOCK) => return Err(mismatch("not a socket")),
        Err(e) => return Err(e.into()),
    }
    if sockopt::socket_type(fd)? != SocketType::SEQPACKET {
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
    check_unix_messages(fd.as_fd())?;
    match net::getpeername(&fd) {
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
        let fd = match net::accept_with(&self.fd, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
            Ok(fd) => fd,
            Err(Errno::AGAIN | Errno::CONNABORTED | Errno::INTR) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let uid = sys::peer_uid(fd.as_fd())?;
        Ok(Some(Peer {
            channel: Channel { fd },
            uid: uid.as_raw(),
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
    check_unix_messages(fd.as_fd())?;
    if !sockopt::socket_acceptconn(&fd)? {
        return Err(mismatch("not listening for connections"));
    }
    rustix::io::ioctl_fionbio(&fd, true)?;
    Ok(Listener { fd })
}

/// Check the pathname as well as the type of an activated service listener.
pub(crate) fn adopt_listener_at(fd: OwnedFd, path: &Path) -> io::Result<Listener> {
    let listener = adopt_listener(fd)?;
    let address = SocketAddrUnix::try_from(net::getsockname(&listener)?)?;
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
    connect_channel(path, Some(timeout), SenderCredentials::Omit)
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
    connect_channel(path, Some(timeout), SenderCredentials::Request)
}

/// Connect an event-loop channel with credentials attached from the first message.
pub(crate) fn connect_nonblocking_crediting(path: &Path) -> io::Result<Channel> {
    connect_channel(path, None, SenderCredentials::Request)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SenderCredentials {
    Omit,
    Request,
}

// Event-loop callers poll nonblocking descriptors. Synchronous callers
// bound both sends and receives by the supplied timeout.
fn connect_channel(
    path: &Path,
    timeout: Option<Duration>,
    credentials: SenderCredentials,
) -> io::Result<Channel> {
    let mut flags = SocketFlags::CLOEXEC;
    if timeout.is_none() {
        flags |= SocketFlags::NONBLOCK;
    }
    let fd = net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None)?;
    if credentials == SenderCredentials::Request {
        // Enable before connecting so even the first message carries a UID.
        sockopt::set_socket_passcred(&fd, true)?;
    }
    if let Some(timeout) = timeout {
        sockopt::set_socket_timeout(&fd, Timeout::Recv, Some(timeout))?;
        sockopt::set_socket_timeout(&fd, Timeout::Send, Some(timeout))?;
    }
    net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(Channel { fd })
}

#[cfg(test)]
mod tests;

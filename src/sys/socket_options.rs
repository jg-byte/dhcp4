// SPDX-License-Identifier: GPL-3.0-only

//! Linux socket options for interface binding, packet filters and netlink.
#![expect(
    unsafe_code,
    reason = "rustix lacks these Linux socket option wrappers"
)]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use super::abi;
use crate::netlink::{IfIndex, IfaceName};

/// Only options whose payload is one native `int`. In particular,
/// `SO_GET_FILTER` counts instructions and must use a separate buffer.
#[derive(Clone, Copy)]
enum IntegerOption {
    BoundInterface,
    FilterLocked,
    PacketAuxdata,
    NetlinkStrictCheck,
    NetlinkCapAck,
}

impl IntegerOption {
    fn level_and_name(self) -> (libc::c_int, libc::c_int) {
        match self {
            Self::BoundInterface => (libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX),
            Self::FilterLocked => (libc::SOL_SOCKET, libc::SO_LOCK_FILTER),
            Self::PacketAuxdata => (libc::SOL_PACKET, libc::PACKET_AUXDATA),
            Self::NetlinkStrictCheck => (libc::SOL_NETLINK, libc::NETLINK_GET_STRICT_CHK),
            Self::NetlinkCapAck => (libc::SOL_NETLINK, libc::NETLINK_CAP_ACK),
        }
    }

    fn read(self, fd: BorrowedFd<'_>) -> io::Result<libc::c_int> {
        let (level, name) = self.level_and_name();
        let mut value: libc::c_int = -1;
        let size = abi::socket_len(size_of::<libc::c_int>())?;
        let mut len = size;
        // SAFETY: Each option writes at most one integer. Both the output
        // and its byte count remain writable for the duration of the call.
        abi::check_status(unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                level,
                name,
                (&raw mut value).cast(),
                &raw mut len,
            )
        })?;
        if len != size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(value)
    }

    fn set(self, fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
        let (level, name) = self.level_and_name();
        let len = abi::socket_len(size_of::<libc::c_int>())?;
        // SAFETY: Each option reads one initialized integer, live throughout the call.
        abi::check_status(unsafe {
            libc::setsockopt(fd.as_raw_fd(), level, name, (&raw const value).cast(), len)
        })
    }
}

/// Request strict validation of netlink dumps and abbreviated error replies.
pub(crate) fn set_netlink_options(fd: BorrowedFd<'_>) -> io::Result<()> {
    IntegerOption::NetlinkStrictCheck.set(fd, 1)?;
    IntegerOption::NetlinkCapAck.set(fd, 1)
}

/// Ask Linux to include trusted receive-side checksum status on packet sockets.
pub(crate) fn enable_packet_auxdata(fd: BorrowedFd<'_>) -> io::Result<()> {
    IntegerOption::PacketAuxdata.set(fd, 1)
}

/// Bind `fd` to the network interface `ifindex` via `SO_BINDTOIFINDEX`.
pub(crate) fn bind_to_ifindex(fd: BorrowedFd<'_>, ifindex: IfIndex) -> io::Result<()> {
    IntegerOption::BoundInterface.set(fd, ifindex.as_i32())
}

/// Bind `fd` to a specific Linux network device via `SO_BINDTODEVICE` so multiple
/// VLAN sockets can bind the same port without collision.
pub(crate) fn bind_to_device(fd: BorrowedFd<'_>, iface: &IfaceName) -> io::Result<()> {
    let raw = iface.as_bytes();
    if raw.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name exceeds IFNAMSIZ",
        ));
    }
    let mut buf = [0u8; libc::IFNAMSIZ];
    buf[..raw.len()].copy_from_slice(raw);
    let len = abi::socket_len(raw.len() + 1)?;
    // SAFETY: `fd` is a live socket descriptor; `buf` is a valid NUL-terminated
    // interface name buffer of length `len <= IFNAMSIZ`.
    abi::check_status(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_ptr().cast(),
            len,
        )
    })
}

/// The device `fd` is bound to with `SO_BINDTODEVICE`, or an empty name if none.
pub(crate) fn bound_device(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    use std::ffi::CStr;

    let mut buf = [0u8; libc::IFNAMSIZ];
    let mut len = abi::socket_len(buf.len())?;
    // SAFETY: `fd` is a live descriptor; `buf` is writable for `len` bytes and
    // `len` is a valid in/out length the kernel updates to the bytes written.
    abi::check_status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    })?;
    if len == 0 {
        return Ok(Vec::new());
    }
    let written = usize::try_from(len).map_err(io::Error::other)?;
    let bytes = buf.get(..written).ok_or(io::ErrorKind::InvalidData)?;
    let name = CStr::from_bytes_with_nul(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(name.to_bytes().to_vec())
}

/// The interface `fd` is bound to via `SO_BINDTODEVICE` or `SO_BINDTOIFINDEX`.
pub(crate) fn bound_ifindex(fd: BorrowedFd<'_>) -> io::Result<Option<IfIndex>> {
    abi::decode_ifindex(IntegerOption::BoundInterface.read(fd)?)
}

/// Prevent removal or replacement of the socket's filter.
pub(crate) fn lock_filter(fd: BorrowedFd<'_>) -> io::Result<()> {
    IntegerOption::FilterLocked.set(fd, 1)
}

/// Whether `fd`'s filter is locked (`SO_LOCK_FILTER`).
pub(crate) fn filter_locked(fd: BorrowedFd<'_>) -> io::Result<bool> {
    let value = IntegerOption::FilterLocked.read(fd)?;
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
#[deny(unsafe_code)]
mod tests;

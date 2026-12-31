// SPDX-License-Identifier: GPL-3.0-only

//! Binding and inspecting Linux packet socket addresses.
#![expect(
    unsafe_code,
    reason = "AF_PACKET uses the variable-length sockaddr_ll layout"
)]

use std::os::fd::{AsRawFd, BorrowedFd};
use std::{io, mem};

use super::abi;
use crate::netlink::IfIndex;

fn empty_packet_address() -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: 0,
        sll_protocol: 0,
        sll_ifindex: 0,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    }
}

/// What `getsockname` reports for an `AF_PACKET` socket (see `packet(7)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PacketName {
    /// The interface it is bound to, if any.
    pub(crate) ifindex: Option<IfIndex>,
    /// The protocol it receives (`ETH_P_*`), in host byte order.
    pub(crate) protocol: u16,
    /// The interface's hardware type (`ARPHRD_*`), or 0 if unbound.
    pub(crate) hardware_type: u16,
    /// The interface's hardware address, if it is 6 bytes long.
    pub(crate) mac: Option<[u8; 6]>,
}

/// The local address of the `AF_PACKET` socket `fd`: its interface, protocol and
/// that interface's current hardware address.
pub(crate) fn packet_name(fd: BorrowedFd<'_>) -> io::Result<PacketName> {
    let mut len = abi::socket_len(size_of::<libc::sockaddr_ll>())?;
    let mut address = empty_packet_address();
    // SAFETY: The descriptor is live. The kernel can write at most `len` bytes
    // to the address and reports the actual length in `len`.
    abi::check_status(unsafe {
        libc::getsockname(fd.as_raw_fd(), (&raw mut address).cast(), &raw mut len)
    })?;
    decode_packet_name(&address, usize::try_from(len).map_err(io::Error::other)?)
}

// getsockname reports the full length even if the address didn't fit in the buffer.
fn decode_packet_name(address: &libc::sockaddr_ll, written: usize) -> io::Result<PacketName> {
    let header = mem::offset_of!(libc::sockaddr_ll, sll_addr);
    let hardware_len = usize::from(address.sll_halen);
    if written > size_of::<libc::sockaddr_ll>() || written != header + hardware_len {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if libc::c_int::from(address.sll_family) != libc::AF_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not an AF_PACKET socket address",
        ));
    }
    let hardware_address = address
        .sll_addr
        .get(..hardware_len)
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(PacketName {
        ifindex: abi::decode_ifindex(address.sll_ifindex)?,
        protocol: u16::from_be(address.sll_protocol),
        hardware_type: address.sll_hatype,
        mac: hardware_address.try_into().ok(),
    })
}

/// Enable packet delivery only on the selected interface and protocol.
pub(crate) fn bind_packet_iface(
    fd: BorrowedFd<'_>,
    ifindex: IfIndex,
    protocol_be: u16,
) -> io::Result<()> {
    let len = abi::socket_len(size_of::<libc::sockaddr_ll>())?;
    let address = libc::sockaddr_ll {
        sll_family: libc::sa_family_t::try_from(libc::AF_PACKET)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "AF_PACKET out of range"))?,
        sll_protocol: protocol_be,
        sll_ifindex: ifindex.as_i32(),
        ..empty_packet_address()
    };
    // SAFETY: The descriptor is live and the initialized address has size `len`.
    abi::check_status(unsafe { libc::bind(fd.as_raw_fd(), (&raw const address).cast(), len) })
}

#[cfg(test)]
#[deny(unsafe_code)]
mod tests;

// SPDX-License-Identifier: GPL-3.0-only

//! Packet reception and checksum offload metadata.
#![expect(
    unsafe_code,
    reason = "PACKET_AUXDATA requires an aligned control buffer with the Linux tpacket_auxdata layout"
)]

use std::os::fd::{AsRawFd, BorrowedFd};
use std::{io, mem};

use super::abi;

/// Linux delivers PACKET_AUXDATA in the first control message. Use typed
/// storage so the header and status can be checked without pointer casts.
/// The kernel aligns each message to a machine word even on 64-bit musl,
/// where libc's cmsghdr fields have only four-byte alignment.
#[repr(C, align(8))]
struct PacketControl {
    header: libc::cmsghdr,
    data: libc::tpacket_auxdata,
}

impl PacketControl {
    const LENGTH: usize = mem::offset_of!(Self, data) + size_of::<libc::tpacket_auxdata>();

    fn empty() -> Self {
        // SAFETY: cmsghdr and tpacket_auxdata contain only integer fields.
        unsafe { mem::zeroed() }
    }

    fn checksum_pending(&self, flags: libc::c_int, written: usize) -> io::Result<bool> {
        if flags & libc::MSG_TRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated packet",
            ));
        }
        // Missing or incomplete metadata must never waive UDP verification.
        #[allow(
            clippy::unnecessary_cast,
            reason = "socklen_t on musl, size_t on glibc"
        )]
        let len = self.header.cmsg_len as usize;
        Ok(flags & libc::MSG_CTRUNC == 0
            && written <= size_of::<Self>()
            && (Self::LENGTH..=written).contains(&len)
            && self.header.cmsg_level == libc::SOL_PACKET
            && self.header.cmsg_type == libc::PACKET_AUXDATA
            && self.data.tp_status & libc::TP_STATUS_CSUMNOTREADY != 0)
    }
}

const _: () = {
    assert!(mem::offset_of!(PacketControl, data) == abi::CONTROL_HEADER_LEN);
    assert!(
        size_of::<PacketControl>() >= PacketControl::LENGTH.next_multiple_of(size_of::<usize>())
    );
};

/// A complete frame and its kernel-supplied checksum status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReceivedPacket<'buffer> {
    pub(crate) bytes: &'buffer [u8],
    /// A virtual Ethernet link can deliver a frame before UDP checksum completion.
    pub(crate) checksum_pending: bool,
}

/// Read one frame without blocking. Reject truncation before exposing any bytes.
pub(crate) fn recv_packet<'buffer>(
    fd: BorrowedFd<'_>,
    buf: &'buffer mut [u8],
) -> io::Result<ReceivedPacket<'buffer>> {
    let mut payload = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = PacketControl::empty();
    let mut message = abi::empty_message();
    message.msg_iov = &raw mut payload;
    message.msg_iovlen = 1;
    message.msg_control = (&raw mut control).cast();
    #[allow(
        clippy::useless_conversion,
        reason = "socklen_t on musl, size_t on glibc"
    )]
    {
        message.msg_controllen = size_of::<PacketControl>()
            .try_into()
            .map_err(io::Error::other)?;
    }
    // SAFETY: the iovec and both writable buffers are live, correctly
    // aligned and sized for the entire call. No pointers escape recvmsg.
    let received = unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut message, libc::MSG_DONTWAIT) };
    let len = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
    #[allow(
        clippy::unnecessary_cast,
        reason = "socklen_t on musl, size_t on glibc"
    )]
    let written = message.msg_controllen as usize;
    Ok(ReceivedPacket {
        bytes: buf.get(..len).ok_or(io::ErrorKind::InvalidData)?,
        checksum_pending: control.checksum_pending(message.msg_flags, written)?,
    })
}

#[cfg(test)]
#[deny(unsafe_code)]
mod tests;

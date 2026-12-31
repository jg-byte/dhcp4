// SPDX-License-Identifier: GPL-3.0-only

//! Conversions shared by the Linux system call wrappers.
#![expect(
    unsafe_code,
    reason = "libc computes control header alignment and musl hides message padding"
)]

use std::{io, mem};

use crate::netlink::IfIndex;

/// For libc calls that return 0 on success or -1 with `errno` set on failure.
pub(super) fn check_status(status: libc::c_int) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn socket_len(bytes: usize) -> io::Result<libc::socklen_t> {
    libc::socklen_t::try_from(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket buffer too large"))
}

/// Linux uses zero for an unbound socket. Reject negative indices.
pub(super) fn decode_ifindex(index: libc::c_int) -> io::Result<Option<IfIndex>> {
    let index = u32::try_from(index)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative interface index"))?;
    Ok(IfIndex::new(index))
}

// SAFETY: CMSG_LEN(0) only calculates the aligned header size.
pub(super) const CONTROL_HEADER_LEN: usize = unsafe { libc::CMSG_LEN(0) } as usize;

// musl's msghdr has private padding fields, so a struct literal cannot
// initialize it on both libc targets.
pub(super) fn empty_message() -> libc::msghdr {
    // SAFETY: All fields are integers or raw pointers that may be null.
    unsafe { mem::zeroed() }
}

#[cfg(test)]
#[deny(unsafe_code)]
mod tests;

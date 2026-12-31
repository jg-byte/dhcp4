// SPDX-License-Identifier: GPL-3.0-only

//! Unix peer credentials and per-message sender validation across PID namespaces.
#![expect(
    unsafe_code,
    reason = "The kernel can report PID zero, which rustix UCred cannot represent"
)]

use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::{io, mem};

use rustix::process::Uid;

use super::abi;

// Linux uses (uid_t)-1 and (gid_t)-1 for missing peer credentials.
// An untouched output buffer must never identify the peer as root.
const INVALID_CREDENTIALS: libc::ucred = libc::ucred {
    pid: -1,
    uid: libc::uid_t::MAX,
    gid: libc::gid_t::MAX,
};

fn credential_uid(credentials: libc::ucred) -> io::Result<Uid> {
    if credentials.pid < 0
        || credentials.uid == INVALID_CREDENTIALS.uid
        || credentials.gid == INVALID_CREDENTIALS.gid
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Uid::from_raw(credentials.uid))
}

/// Linux reports PID 0 when the peer is in a sibling PID namespace. Keep
/// the kernel's signed pid_t in libc::ucred: rustix::UCred requires a nonzero Pid.
pub(crate) fn peer_uid(fd: BorrowedFd<'_>) -> io::Result<Uid> {
    let mut credentials = INVALID_CREDENTIALS;
    let size = abi::socket_len(size_of::<libc::ucred>())?;
    let mut len = size;
    // SAFETY: getsockopt writes at most size bytes to the live ucred. Only
    // inspect the result after a successful, full-length write.
    abi::check_status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut len,
        )
    })?;
    if len != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    credential_uid(credentials)
}

/// Metadata returned with one `SOCK_SEQPACKET` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MessageMetadata {
    /// Full message length, even when the caller's buffer was too small.
    pub(crate) len: usize,
    /// Absent when Linux did not attach credentials.
    pub(crate) sender: Option<Uid>,
}

/// Read a `SOCK_SEQPACKET` message and its sender across PID namespaces.
/// As in [`peer_uid`], the sender's PID can be zero.
/// Only accept complete credentials. Close any unsolicited descriptors.
pub(crate) fn recv_with_sender(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<MessageMetadata> {
    // Align for cmsghdr and reserve only the space needed for credentials.
    const WORDS: usize = rustix::cmsg_space!(ScmCredentials(1)).div_ceil(size_of::<usize>());
    let mut payload = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0usize; WORDS];
    let mut message = abi::empty_message();
    message.msg_iov = &raw mut payload;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    #[allow(
        clippy::useless_conversion,
        reason = "socklen_t on musl, size_t on glibc"
    )]
    {
        message.msg_controllen = mem::size_of_val(&control)
            .try_into()
            .map_err(io::Error::other)?;
    }
    // SAFETY: The iovec and both writable buffers stay live for the call.
    // The control buffer is word-aligned and its length is in bytes.
    let received = unsafe {
        libc::recvmsg(
            fd.as_raw_fd(),
            &raw mut message,
            libc::MSG_TRUNC | libc::MSG_CMSG_CLOEXEC,
        )
    };
    let len = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;

    // SAFETY: recvmsg succeeded, the aligned control buffer is still live,
    // and this is the only consumer of the descriptors it received.
    let sender = unsafe { take_sender(&message) }?;
    Ok(MessageMetadata { len, sender })
}

/// Read the sender and close any unsolicited descriptors before reporting an error.
///
/// # Safety
///
/// `message` must come from a successful `recvmsg` with its aligned control
/// buffer still live and unchanged. The caller transfers exclusive ownership
/// of all received descriptors to this function.
unsafe fn take_sender(message: &libc::msghdr) -> io::Result<Option<Uid>> {
    // Even a truncated message can deliver descriptors that we must close.
    let mut sender = None;
    let mut invalid = message.msg_flags & libc::MSG_CTRUNC != 0;
    // SAFETY: recvmsg populated `message` and its aligned control buffer.
    let mut header_ptr = unsafe { libc::CMSG_FIRSTHDR(message) };
    // SAFETY: The CMSG helpers return null or an aligned header in the buffer,
    // which stays live and unchanged throughout the loop.
    while let Some(header) = unsafe { header_ptr.as_ref() } {
        // SAFETY: `header_ptr` points to a complete kernel-supplied header.
        let data = unsafe { libc::CMSG_DATA(header_ptr) };
        #[allow(
            clippy::unnecessary_cast,
            reason = "socklen_t on musl, size_t on glibc"
        )]
        let payload_len = (header.cmsg_len as usize)
            .checked_sub(abi::CONTROL_HEADER_LEN)
            .ok_or(io::ErrorKind::InvalidData)?;
        match (header.cmsg_level, header.cmsg_type) {
            (libc::SOL_SOCKET, libc::SCM_CREDENTIALS) => {
                if payload_len != size_of::<libc::ucred>() || sender.is_some() {
                    invalid = true;
                } else {
                    // SAFETY: The kernel supplied exactly one complete ucred.
                    sender = Some(unsafe { data.cast::<libc::ucred>().read_unaligned() });
                }
            }
            (libc::SOL_SOCKET, libc::SCM_RIGHTS) => {
                invalid = true;
                // SAFETY: Linux reported the bytes it copied into the live
                // control buffer. The payload need not be aligned for c_int.
                let bytes = unsafe { std::slice::from_raw_parts(data, payload_len) };
                let (slots, _) = bytes.as_chunks::<{ size_of::<libc::c_int>() }>();
                for &slot in slots {
                    let raw = libc::c_int::from_ne_bytes(slot);
                    // SAFETY: Each complete SCM_RIGHTS entry transfers ownership
                    // of a new descriptor. We consume each entry exactly once.
                    drop(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
            _ => {}
        }
        // SAFETY: `header_ptr` belongs to this message and its length came from Linux.
        header_ptr = unsafe { libc::CMSG_NXTHDR(message, header_ptr) };
    }
    if invalid {
        return Err(io::ErrorKind::InvalidData.into());
    }
    sender.map(credential_uid).transpose()
}

#[cfg(test)]
#[deny(unsafe_code)]
mod tests;

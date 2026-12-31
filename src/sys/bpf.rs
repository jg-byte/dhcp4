// SPDX-License-Identifier: GPL-3.0-only

//! Classic BPF programs for socket filters and seccomp.
#![expect(
    unsafe_code,
    reason = "Linux copies a sock_fprog header and a separate instruction buffer"
)]

use std::os::fd::{AsRawFd, BorrowedFd};
use std::{io, ptr};

use super::abi;
use crate::raw::FilterInsn;

/// Own the instruction buffer until the kernel has copied the program.
fn with_filter_program(
    filter: &[FilterInsn],
    install: impl FnOnce(&libc::sock_fprog) -> io::Result<()>,
) -> io::Result<()> {
    let len = u16::try_from(filter.len()).map_err(io::Error::other)?;
    let mut instructions: Vec<libc::sock_filter> = filter
        .iter()
        .map(|insn| libc::sock_filter {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect();
    install(&libc::sock_fprog {
        len,
        filter: instructions.as_mut_ptr(),
    })
}

/// Attach the classic BPF program `filter` to `fd`.
pub(crate) fn attach_filter(fd: BorrowedFd<'_>, filter: &[FilterInsn]) -> io::Result<()> {
    with_filter_program(filter, |program| {
        let len = abi::socket_len(size_of::<libc::sock_fprog>())?;
        // SAFETY: The descriptor is live. The kernel copies the header and
        // its instructions while both are borrowed by this call.
        abi::check_status(unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                ptr::from_ref(program).cast(),
                len,
            )
        })
    })
}

/// The classic BPF program attached to `fd`, empty if none.
pub(crate) fn socket_filter(fd: BorrowedFd<'_>) -> io::Result<Vec<FilterInsn>> {
    // SO_GET_FILTER counts in instructions: asked with room for none, the
    // kernel answers how many there are.
    let mut count: libc::socklen_t = 0;
    // SAFETY: `fd` is live; with a length of 0 the kernel writes only `count`.
    abi::check_status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_GET_FILTER,
            ptr::null_mut(),
            &raw mut count,
        )
    })?;
    let wanted = usize::try_from(count).map_err(io::Error::other)?;
    if wanted == 0 {
        return Ok(Vec::new());
    }
    if wanted > usize::try_from(libc::BPF_MAXINSNS).map_err(io::Error::other)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let empty = libc::sock_filter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    };
    let mut program = vec![empty; wanted];
    // SAFETY: `fd` is live; `program` is writable for `count` instructions,
    // and the kernel writes back how many it copied.
    abi::check_status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_GET_FILTER,
            program.as_mut_ptr().cast(),
            &raw mut count,
        )
    })?;
    if usize::try_from(count).map_err(io::Error::other)? != wanted {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(program
        .iter()
        .map(|insn| FilterInsn {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect())
}

/// Install `program` as a seccomp filter on every thread of the process
/// (`SECCOMP_FILTER_FLAG_TSYNC`). The caller must already have set
/// `no_new_privs`.
pub(crate) fn install_seccomp(program: &[FilterInsn]) -> io::Result<()> {
    with_filter_program(program, |filter| {
        // SAFETY: The header and its instructions stay live until seccomp
        // finishes copying the program. The kernel retains no pointers.
        match unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_TSYNC,
                ptr::from_ref(filter),
            )
        } {
            0 => Ok(()),
            -1 => Err(io::Error::last_os_error()),
            tid => Err(io::Error::other(format!(
                "thread {tid} could not take the seccomp filter"
            ))),
        }
    })
}

#[cfg(test)]
#[deny(unsafe_code)]
mod tests;

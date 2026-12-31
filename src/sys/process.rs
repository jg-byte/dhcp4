// SPDX-License-Identifier: GPL-3.0-only

//! Boot time, kernel randomness and inherited descriptors.
#![expect(
    unsafe_code,
    reason = "Use the typed clock entry point and claim descriptors passed by the launcher"
)]

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::time::Duration;

use rustix::io::{Errno, FdFlags};
use rustix::rand::{self, GetRandomFlags};

use super::abi;

fn fill_random(mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match rand::getrandom(&mut *buf, GetRandomFlags::empty()) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "getrandom returned 0 bytes",
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(Errno::INTR) => {}
            Err(e) => return Err(io::Error::from(e)),
        }
    }
    Ok(())
}

pub(crate) fn random_u32() -> io::Result<u32> {
    let mut buf = [0u8; 4];
    fill_random(&mut buf)?;
    Ok(u32::from_ne_bytes(buf))
}

/// A shared time base for the client, helper and lease store. Includes suspend.
/// Use libc's typed entry point. The rustix vDSO dispatch traps on
/// ARM64 kernels that enforce control-flow integrity.
pub(crate) fn boot_time() -> io::Result<Duration> {
    let mut timestamp = libc::timespec {
        tv_sec: -1,
        tv_nsec: -1,
    };
    // SAFETY: `timestamp` is writable for the duration of the call.
    abi::check_status(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut timestamp) })?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid CLOCK_BOOTTIME");
    let secs = u64::try_from(timestamp.tv_sec).map_err(|_| invalid())?;
    let nanos = u32::try_from(timestamp.tv_nsec).map_err(|_| invalid())?;
    if nanos >= 1_000_000_000 {
        return Err(invalid());
    }
    Ok(Duration::new(secs, nanos))
}

/// Take ownership of the `count` descriptors a socket-activating launcher passed,
/// starting at fd 3, and mark them close-on-exec.
///
/// Call once, at startup, before `dhcp4d` opens descriptors of its own. Fails if
/// any of them is not open. The caller must still check what each one is.
pub(crate) fn take_inherited_fds(count: usize) -> io::Result<Vec<OwnedFd>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static TAKEN: AtomicBool = AtomicBool::new(false);
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Err(io::Error::other("inherited descriptors were already taken"));
    }
    let start = crate::server::activation::LISTEN_FDS_START;
    let mut fds = Vec::with_capacity(count);
    for i in 0..count {
        let raw = i32::try_from(i)
            .ok()
            .and_then(|i| start.checked_add(i))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "too many descriptors"))?;
        // SAFETY: F_GETFD only reads the descriptor table entry for `raw`.
        if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("inherited descriptor {raw}: {error}"),
            ));
        }
        // SAFETY: `raw` is open and was handed to this process by the launcher
        // (LISTEN_PID matched). Nothing else in `dhcp4d` refers to descriptors by
        // number, and `TAKEN` ensures each is wrapped in at most one `OwnedFd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        rustix::io::fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
        fds.push(fd);
    }
    Ok(fds)
}

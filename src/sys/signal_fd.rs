// SPDX-License-Identifier: GPL-3.0-only

//! Thread-local signal masks and pollable shutdown and renewal requests.
#![expect(
    unsafe_code,
    reason = "signalfd and pthread_sigmask share the calling thread's signal mask"
)]

use std::marker::PhantomData;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::rc::Rc;
use std::{io, mem};

use rustix::io::Errno;

use super::abi;

/// Level-triggered cancellation for the single-threaded foreground runners.
/// Keep the signal pending until shutdown is complete, so every poll observes
/// cancellation. The saved mask must be restored on the thread that set it.
pub(crate) struct Shutdown(SignalFd);

impl Shutdown {
    pub(crate) fn try_new() -> io::Result<Self> {
        SignalFd::watch(&[libc::SIGTERM, libc::SIGINT]).map(Self)
    }

    #[must_use]
    pub(crate) fn requested(&self) -> bool {
        use rustix::event::{self, PollFd, PollFlags, Timespec};
        let mut fds = [PollFd::new(self, PollFlags::IN)];
        loop {
            match event::poll(&mut fds, Some(&Timespec::default())) {
                Err(Errno::INTR) => {}
                Ok(0) => return false,
                Ok(_) | Err(_) => return true,
            }
        }
    }
}

impl AsFd for Shutdown {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.fd.as_fd()
    }
}

/// The client consumes SIGUSR1 separately so it cannot cancel an ARP probe
/// or hide a pending shutdown.
pub(crate) struct Renewals(SignalFd);

impl Renewals {
    pub(crate) fn try_new() -> io::Result<Self> {
        SignalFd::watch(&[libc::SIGUSR1]).map(Self)
    }

    pub(crate) fn take(&self) -> io::Result<bool> {
        self.0.drain()
    }
}

impl AsFd for Renewals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.fd.as_fd()
    }
}

struct SignalFd {
    fd: OwnedFd,
    unblock: libc::sigset_t,
    // The saved mask belongs to this thread. The marker prevents Send and Sync.
    thread: PhantomData<Rc<()>>,
}

fn signal_set(signals: &[libc::c_int]) -> io::Result<libc::sigset_t> {
    // SAFETY: Linux sigset_t contains only unsigned integers. Initialize
    // even the words that libc leaves untouched.
    let mut set = unsafe { mem::zeroed() };
    // SAFETY: The set is live and exclusively borrowed for each call.
    abi::check_status(unsafe { libc::sigemptyset(&raw mut set) })?;
    for &signal in signals {
        // SAFETY: sigaddset validates the signal and writes to the initialized set.
        abi::check_status(unsafe { libc::sigaddset(&raw mut set, signal) })?;
    }
    Ok(set)
}

/// Apply a mask to the calling thread and return its previous mask.
fn change_mask(how: libc::c_int, set: &libc::sigset_t) -> io::Result<libc::sigset_t> {
    let mut previous = *set;
    // SAFETY: The two masks are initialized and do not overlap.
    match unsafe { libc::pthread_sigmask(how, set, &raw mut previous) } {
        0 => Ok(previous),
        errno => Err(io::Error::from_raw_os_error(errno)),
    }
}

impl SignalFd {
    fn watch(signals: &[libc::c_int]) -> io::Result<Self> {
        // Block first so signals arriving while signalfd opens stay pending.
        let mut set = signal_set(signals)?;
        let previous = change_mask(libc::SIG_BLOCK, &set)?;
        let fd = Self::open(&set).inspect_err(|_| {
            let _ = change_mask(libc::SIG_SETMASK, &previous);
        })?;

        // On drop, unblock only the signals this guard blocked.
        for &signal in signals {
            // SAFETY: sigaddset validated the signal and the saved mask is live.
            if unsafe { libc::sigismember(&raw const previous, signal) } == 1 {
                // SAFETY: signalfd has copied the mask, so we can edit our copy.
                unsafe { libc::sigdelset(&raw mut set, signal) };
            }
        }
        Ok(Self {
            fd,
            unblock: set,
            thread: PhantomData,
        })
    }

    fn open(set: &libc::sigset_t) -> io::Result<OwnedFd> {
        // SAFETY: signalfd reads the initialized set only during this call.
        let fd = unsafe { libc::signalfd(-1, set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Passing -1 created a fresh descriptor owned by this process.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn drain(&self) -> io::Result<bool> {
        // At most two different, coalesced standard signals per descriptor.
        let mut records = [0; 2 * size_of::<libc::signalfd_siginfo>()];
        loop {
            match rustix::io::read(&self.fd, &mut records) {
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(false),
                Ok(n) => return Ok(n != 0),
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Drop for SignalFd {
    fn drop(&mut self) {
        let _ = self.drain();
        let _ = change_mask(libc::SIG_UNBLOCK, &self.unblock);
    }
}

#[cfg(test)]
#[deny(unsafe_code)]
mod tests;

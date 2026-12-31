// SPDX-License-Identifier: GPL-3.0-only

#![expect(
    unsafe_code,
    reason = "Query and raise signals on the current test thread"
)]

use rustix::io::{self, FdFlags};

use super::{Renewals, Shutdown, SignalFd};

fn blocked(signal: i32) -> bool {
    let mut mask = super::signal_set(&[]).expect("empty signal mask");
    assert_eq!(
        // SAFETY: A null input queries only this thread and mask is writable.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &raw mut mask) },
        0
    );
    // SAFETY: The query populated mask and callers pass valid signal numbers.
    unsafe { libc::sigismember(&raw const mask, signal) == 1 }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support pthread_sigmask")]
fn invalid_mask_operation_preserves_the_pthread_error() {
    let mask = super::signal_set(&[]).expect("empty signal mask");
    let Err(error) = super::change_mask(-1, &mask) else {
        panic!("pthread_sigmask accepted an invalid operation");
    };
    assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support pthread_sigmask and signalfd")]
fn shutdown_preserves_a_previously_blocked_signal() {
    let signals = [libc::SIGINT, libc::SIGTERM];
    let before = signals.map(blocked);
    let outer = SignalFd::watch(&[libc::SIGINT]).expect("block SIGINT");
    let shutdown = Shutdown::try_new().expect("watch both shutdown signals");
    assert_eq!(signals.map(blocked), [true, true]);

    drop(shutdown);
    assert_eq!(signals.map(blocked), [true, before[1]]);
    drop(outer);
    assert_eq!(signals.map(blocked), before);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support pthread_sigmask and signalfd")]
fn shutdown_is_pollable_until_cleanup_then_restores_the_mask() {
    let before = [libc::SIGINT, libc::SIGTERM].map(blocked);
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let stop = Shutdown::try_new().unwrap();
        assert!(!stop.requested());
        assert!(blocked(signal));
        assert!(io::fcntl_getfd(&stop).unwrap().contains(FdFlags::CLOEXEC));
        // SAFETY: raise targets this thread only, with the signal blocked.
        assert_eq!(unsafe { libc::raise(signal) }, 0);
        assert!(stop.requested());
        assert!(stop.requested());
        drop(stop);
        assert_eq!([libc::SIGINT, libc::SIGTERM].map(blocked), before);
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support pthread_sigmask and signalfd")]
fn client_renewals_are_consumed_independently_of_shutdown() {
    let signals = [libc::SIGINT, libc::SIGTERM, libc::SIGUSR1];
    let before = signals.map(blocked);
    let stop = Shutdown::try_new().unwrap();
    let renewals = Renewals::try_new().unwrap();
    assert!(signals.into_iter().all(blocked));
    for signal in [libc::SIGUSR1, libc::SIGUSR1, libc::SIGTERM] {
        // SAFETY: raise targets only this thread, which blocks these signals.
        assert_eq!(unsafe { libc::raise(signal) }, 0);
    }
    assert!(renewals.take().unwrap());
    assert!(!renewals.take().unwrap());
    assert!(stop.requested());
    drop(stop);
    assert!(blocked(libc::SIGUSR1));
    drop(renewals);
    assert_eq!(signals.map(blocked), before);
}

/// The saved mask belongs to the thread that created [`Shutdown`], so it must
/// not move to, or be shared with, another thread. This fails to compile (the
/// call is ambiguous) if `Shutdown` becomes `Send` or `Sync`.
#[test]
fn shutdown_stays_on_the_thread_that_created_it() {
    trait AmbiguousIf<Marker> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIf<()> for T {}
    struct IsSend;
    struct IsSync;
    impl<T: ?Sized + Send> AmbiguousIf<IsSend> for T {}
    impl<T: ?Sized + Sync> AmbiguousIf<IsSync> for T {}
    <Shutdown as AmbiguousIf<_>>::check();
}

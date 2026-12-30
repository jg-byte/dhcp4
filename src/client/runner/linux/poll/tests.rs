// SPDX-License-Identifier: GPL-3.0-only

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use super::{ControlFds, ReceiveBudget};

#[test]
fn exhausted_receive_budget_pauses_only_until_the_next_window() {
    let (socket, _peer) = UnixStream::pair().unwrap();
    let fd = Some(socket.as_fd());
    let now = Instant::now();
    let mut budget = ReceiveBudget::new(now);
    let mut wait = Duration::from_secs(5);
    for _ in 0..ReceiveBudget::LIMIT {
        assert!(budget.permit(fd, now, &mut wait).is_some());
        budget.consume();
    }
    assert_eq!(wait, Duration::from_secs(5));
    assert!(budget.permit(fd, now, &mut wait).is_none());
    assert_eq!(wait, ReceiveBudget::WINDOW);
    // A receive pause must never postpone an earlier lease deadline.
    wait = Duration::from_millis(1);
    assert!(budget.permit(fd, now, &mut wait).is_none());
    assert_eq!(wait, Duration::from_millis(1));
    assert!(
        budget
            .permit(fd, now + ReceiveBudget::WINDOW, &mut wait)
            .is_some()
    );
    assert_eq!(budget.remaining, ReceiveBudget::LIMIT);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support ppoll")]
fn helper_disconnect_is_fatal_even_with_no_data_sockets() {
    let (stop, _sender) = UnixStream::pair().unwrap();
    let (helper, peer) = UnixStream::pair().unwrap();
    let control = ControlFds {
        shutdown: stop.as_fd(),
        renew: stop.as_fd(),
        link: None,
        helper: Some(helper.as_fd()),
    };
    let ready = control.wait(Some(Duration::ZERO), None, None).unwrap();
    assert!(!ready.link && !ready.packet && !ready.arp);
    drop(peer);
    assert!(control.wait(Some(Duration::ZERO), None, None).is_err());
}

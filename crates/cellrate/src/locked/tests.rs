// SPDX-License-Identifier: GPL-3.0-only

use std::thread;

use super::{Locked, Rejection};

#[test]
fn a_panicking_worker_prevents_further_access() {
    let locked = Locked::new(());
    thread::scope(|scope| {
        let worker = scope.spawn(|| locked.try_update(|(), _| panic!("simulated worker failure")));
        assert!(worker.join().is_err());
    });
    assert_eq!(locked.try_update(|(), _| Ok(())), Err(Rejection::Poisoned));
    assert_eq!(locked.allow(|(), _| Ok(())), Err(Rejection::Poisoned));
}

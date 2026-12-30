// SPDX-License-Identifier: GPL-3.0-only

use super::{MAX_CONNECTIONS, Ready};

#[test]
fn absent_descriptors_neither_shift_nor_retain_readiness() {
    let mut ready = Ready {
        lanes: vec![false; 2],
        ..Ready::default()
    };
    // Shutdown, two lanes, helper, listener and two peers.
    ready.record(
        [false, true, false, true, false, false, true].into_iter(),
        true,
        true,
    );
    assert_eq!(ready.lanes, [true, false]);
    assert!(ready.helper && !ready.listener);
    assert_eq!(ready.peers[..2], [false, true]);

    // The helper and second peer have disconnected.
    ready.record([true, false, true, true, false].into_iter(), false, true);
    assert!(ready.stop && !ready.helper && ready.listener);
    assert_eq!(ready.lanes, [false, true]);
    assert_eq!(ready.peers, [false; MAX_CONNECTIONS]);

    ready.record(std::iter::empty(), false, true);
    assert!(!ready.stop && !ready.helper && !ready.listener);
    assert_eq!(ready.lanes, [false, false]);
    assert_eq!(ready.peers, [false; MAX_CONNECTIONS]);
}

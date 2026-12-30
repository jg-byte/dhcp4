// SPDX-License-Identifier: GPL-3.0-only

use std::time::Duration;

#[test]
fn a_failing_link_monitor_reopens_ever_later_up_to_a_minute() {
    let delays: Vec<u64> = (0..=10)
        .map(|n| super::monitor_backoff(n).as_secs())
        .collect();
    assert_eq!(delays, [0, 0, 1, 2, 4, 8, 16, 32, 60, 60, 60]);
    assert_eq!(super::monitor_backoff(u32::MAX), Duration::from_secs(60));
}

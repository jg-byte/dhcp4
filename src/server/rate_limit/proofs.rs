// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
use std::time::Duration;

use super::{Gcra, MonoTime};

/// Nanoseconds in one second, the bound of `Duration`'s sub-second part.
const NANOS_PER_SEC: u32 = 1_000_000_000;

/// Any `Duration`.
fn any_duration() -> Duration {
    Duration::new(kani::any(), kani::any_where(|n: &u32| *n < NANOS_PER_SEC))
}

/// With a burst of two, from any start time including the end of the clock,
/// exactly two back-to-back packets conform, and the next conforms once one
/// emission interval has passed.
#[kani::proof]
fn gcra_enforces_burst() {
    const EMISSION: Duration = Duration::from_millis(15);
    const BURST: NonZeroU32 = NonZeroU32::new(2).unwrap();
    let mut g = Gcra::new(EMISSION, BURST).unwrap();
    let t0 = any_duration();
    for _ in 0..BURST.get() {
        assert!(g.allow(MonoTime::new(t0)));
    }
    assert!(!g.allow(MonoTime::new(t0)));
    let t1 = any_duration();
    kani::assume(t1 >= t0);
    assert_eq!(
        g.allow(MonoTime::new(t1)),
        t1.saturating_sub(t0) >= EMISSION
    );
    kani::cover!(t0 == Duration::MAX, "burst at the end of the clock");
}

/// No arithmetic overflow for any emission interval and burst over any three
/// arrivals, including arrivals at the end of the clock and out of order.
#[kani::proof]
fn gcra_never_overflows() {
    let Some(mut g) = Gcra::new(any_duration(), kani::any()) else {
        return;
    };
    for _ in 0..3 {
        let _ = g.allow(MonoTime::new(any_duration()));
    }
}

// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::{Buckets, Budget};

#[test]
fn keys_share_capacity_only_when_their_buckets_collide() {
    let interval = Duration::from_secs(1);
    let mut template = Budget::new(interval, NonZeroU32::MIN).expect("one interval fits");
    assert!(template.allow(Duration::ZERO));

    let mut shared: Buckets<1> = Buckets::new(template);
    assert!(shared.allow(b"first", Duration::ZERO));
    assert!(!shared.allow(b"second", Duration::ZERO));
    assert!(shared.allow(b"second", interval));

    let mut split: Buckets<2> = Buckets::new(template);
    assert!(split.allow(b"key-0", Duration::ZERO));
    assert!(split.allow(b"key-1", Duration::ZERO));
    assert!(!split.allow(b"key-0", Duration::ZERO));
}

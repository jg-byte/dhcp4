// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
use std::ptr;
use std::time::Duration;

use super::{Quota, Rejection, Sharded};

const ONE: NonZeroU32 = NonZeroU32::MIN;
const QUOTA: Quota = Quota::new(Duration::from_secs(3600), ONE).expect("one hour fits");

#[test]
fn a_contended_shard_does_not_block_other_shards() {
    let limiter = Sharded::<_, 2, 1>::new(QUOTA);
    let selected = limiter.shard(&1);
    let other = limiter
        .shards
        .iter()
        .find(|shard| !ptr::eq(*shard, selected))
        .expect("second shard");
    let result = selected.try_update(|_, _| limiter.try_charge(1, 1));
    assert_eq!(result, Err(Rejection::Contended));
    other
        .try_update(|_, _| limiter.try_charge(1, 1))
        .expect("the selected shard is free and contention did not charge it");
}

#[test]
fn sharing_a_shard_preserves_key_isolation() {
    let limiter = Sharded::<_, 1, 2>::new(QUOTA);
    assert_eq!(limiter.try_charge(3, 0), Err(Rejection::ZeroCost));
    limiter.try_charge(1, 1).expect("first slot");
    assert_eq!(limiter.allow(1), Ok(false));
    assert_eq!(limiter.allow(2), Ok(true));
    assert_eq!(limiter.allow(3), Err(Rejection::Full));
    assert_eq!(limiter.try_charge(3, 1), Err(Rejection::Full));
    assert!(matches!(
        limiter.try_charge(1, 1),
        Err(Rejection::RetryAfter(_))
    ));
}

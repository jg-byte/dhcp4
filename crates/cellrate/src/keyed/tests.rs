// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::{Keyed, Quota, Rejection};

const INTERVAL: Duration = Duration::from_millis(100);
const ONE: NonZeroU32 = NonZeroU32::MIN;
const QUOTA: Quota = Quota::new(INTERVAL, ONE).expect("one interval fits");

#[test]
fn a_full_table_never_discards_outstanding_charges() {
    let mut table = Keyed::<_, 2>::new(QUOTA);
    let start = Duration::ZERO;
    for key in ["first", "second"] {
        table.try_charge(key, start, ONE).expect("two slots");
    }
    assert_eq!(table.try_charge("third", start, ONE), Err(Rejection::Full));
    table.prune_idle(start);
    assert_eq!(
        table.try_charge("first", start, ONE),
        Err(Rejection::RetryAfter(INTERVAL))
    );
    table
        .try_charge("third", INTERVAL, ONE)
        .expect("fully recovered");
}

#[test]
fn a_failed_charge_never_installs_a_key_or_replaces_an_idle_entry() {
    let mut table = Keyed::<_, 1>::new(QUOTA);
    table
        .try_charge(1, Duration::ZERO, ONE)
        .expect("empty table");
    assert_eq!(
        table.try_charge(2, INTERVAL, NonZeroU32::MAX),
        Err(Rejection::ExceedsBurst)
    );
    assert!(table.budget_mut(&2).is_none());
    assert!(table.budget_mut(&1).is_some());
    table.prune_idle(INTERVAL);
    assert!(table.budget_mut(&1).is_none());
}

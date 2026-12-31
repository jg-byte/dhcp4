// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use proptest::test_runner::TestCaseResult;
use proptest::{collection, prop_assert_eq, proptest};

use super::DetachedLeases;
use crate::server::{LeaseChange, LeaseRecord, LeaseState, MonoTime};

fn check_against_full_scan(
    leases: &DetachedLeases,
    records: &[LeaseRecord],
    elapsed: Duration,
) -> TestCaseResult {
    let now = MonoTime::new(elapsed);
    let next = records
        .iter()
        .map(|record| record.remaining.saturating_sub(elapsed))
        .min();
    prop_assert_eq!(
        leases.next_expiry().map(|expiry| expiry.remaining(now)),
        next
    );

    let mut deletes = Vec::new();
    let mut snapshot = Vec::new();
    for record in records {
        let remaining = record.remaining.saturating_sub(elapsed);
        if remaining.is_zero() {
            deletes.push(LeaseChange::Delete(record.address));
        } else {
            snapshot.push(LeaseRecord {
                remaining,
                ..*record
            });
        }
    }

    // Delete order is immaterial. Snapshot order determines binding precedence.
    let mut changes: Vec<LeaseChange> = leases.changes(now).collect();
    changes.sort_unstable_by_key(|change| match change {
        LeaseChange::Delete(address) => *address,
        LeaseChange::Upsert(record) => record.address,
    });
    prop_assert_eq!(changes, deletes);
    let actual: Vec<LeaseRecord> = leases.snapshot(now).collect();
    prop_assert_eq!(actual, snapshot);
    Ok(())
}

proptest! {
    #[test]
    fn expiry_matches_a_full_scan_until_commit(
        deadlines in collection::vec(0_u64..32, 0..64),
        commits in collection::vec((0_u64..8, proptest::bool::ANY), 1..16),
    ) {
        let mut records: Vec<LeaseRecord> = deadlines.into_iter().zip(1_u32..)
            .map(|(seconds, ip)| LeaseRecord {
                address: Ipv4Addr::from(ip),
                remaining: Duration::from_secs(seconds),
                state: LeaseState::Quarantined,
            })
            .collect();
        let mut leases = DetachedLeases::new(records.iter().copied());
        let mut elapsed = Duration::ZERO;
        for (delay, confirmed) in commits {
            elapsed += Duration::from_secs(delay);
            check_against_full_scan(&leases, &records, elapsed)?;
            if confirmed {
                leases.confirm(MonoTime::new(elapsed));
                records.retain(|record| record.remaining > elapsed);
            }
        }
        check_against_full_scan(&leases, &records, elapsed)?;
    }
}

// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use proptest::prelude::*;

use super::DetachedLeases;
use crate::server::{LeaseChange, LeaseRecord, LeaseState, MonoTime};

proptest! {
    #[test]
    fn expiry_matches_a_full_scan_until_commit(
        deadlines in prop::collection::vec(0_u64..32, 0..64),
        commits in prop::collection::vec((0_u64..8, any::<bool>()), 1..16),
    ) {
        let mut records: Vec<_> = deadlines.into_iter().zip(1_u32..)
            .map(|(seconds, ip)| LeaseRecord {
                address: Ipv4Addr::from(ip),
                remaining: Duration::from_secs(seconds),
                state: LeaseState::Quarantined,
            })
            .collect();
        let mut leases = DetachedLeases::new(records.clone());
        let mut elapsed = Duration::ZERO;
        for (delay, confirmed) in commits {
            elapsed += Duration::from_secs(delay);
            let now = MonoTime::new(elapsed);
            let next = records.iter().map(|r| r.remaining.saturating_sub(elapsed)).min();
            prop_assert_eq!(leases.next_expiry().map(|t| t.remaining(now)), next);

            let mut deletes = Vec::new();
            let mut snapshot = Vec::new();
            for record in &records {
                let remaining = record.remaining.saturating_sub(elapsed);
                if remaining.is_zero() {
                    deletes.push(LeaseChange::Delete(record.address));
                } else {
                    snapshot.push(LeaseRecord { remaining, ..*record });
                }
            }
            let mut changes: Vec<_> = leases.changes(now).collect();
            changes.sort_by_key(|change| match change {
                LeaseChange::Delete(ip) => *ip,
                LeaseChange::Upsert(_) => panic!("detached leases cannot renew"),
            });
            prop_assert_eq!(changes, deletes);
            prop_assert!(leases.snapshot(now).eq(snapshot));
            if confirmed {
                leases.confirm(now);
                records.retain(|r| r.remaining > elapsed);
            }
        }
    }
}

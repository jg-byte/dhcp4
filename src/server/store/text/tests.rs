// SPDX-License-Identifier: GPL-3.0-only

use std::time::Duration;

use super::Snapshot;
use crate::server::LeaseState;
#[cfg(not(any(kani, miri)))]
use crate::server::{LeaseOwner, LeaseRecord};
#[cfg(not(any(kani, miri)))]
use crate::wire::ClientId;

#[test]
fn snapshots_age_only_on_the_same_boot() {
    let rows = "02:00:00:00:00:02 192.0.2.12 250\ndeclined 192.0.2.14 120\n";
    let now = Duration::from_secs(150);
    for (header, boot, age, rebase) in [
        ("#boot a 100\n", "a", 50, false),
        ("#boot a 160\n", "a", 0, false),
        ("#boot a 100\n", "b", 0, true),
        ("#boot a 100\n", "", 0, false),
        ("#boot  100\n", "", 0, false),
        ("#boot  100\n", "a", 0, true),
        ("", "a", 0, true),
    ] {
        let input = format!("{header}{rows}");
        let snapshot = Snapshot::decode(input.as_bytes(), boot, now).unwrap();
        assert_eq!(snapshot.rebase, rebase);
        let records = snapshot.records;
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].remaining, Duration::from_secs(250 - age));
        assert_eq!(records[1].remaining, Duration::from_secs(120 - age));
        assert_eq!(records[1].state, LeaseState::Quarantined);
    }
    let empty = Snapshot::decode(b"#boot a 100\n", "b", now).unwrap();
    assert_eq!(empty.records, []);
    assert!(!empty.rebase);
}

#[cfg(not(any(kani, miri)))]
proptest::proptest! {
    #[test]
    fn text_round_trip_preserves_identity_and_ages_once(
        id in proptest::collection::vec(proptest::num::u8::ANY, 2..=255),
        seconds in 1..=604_800u64,
        elapsed in 0..=604_800u64,
    ) {
        let mut record = LeaseRecord {
            address: "192.0.2.10".parse().unwrap(),
            state: LeaseState::Bound(LeaseOwner {
                mac: [2, 0, 0, 0, 0, 1],
                id: Some(ClientId::from_bytes(&id).unwrap()),
            }),
            remaining: Duration::from_secs(seconds),
        };
        let mut text = String::from("#boot a 100\n");
        record.append(&mut text);
        let now = Duration::from_secs(100 + elapsed);
        let snapshot = Snapshot::decode(text.as_bytes(), "a", now).unwrap();
        record.remaining = Duration::from_secs(seconds.saturating_sub(elapsed));
        assert_eq!(snapshot.records, [record]);

        text.push_str("malformed\n");
        assert!(Snapshot::decode(text.as_bytes(), "a", now).is_err());
        let imported = LeaseRecord::parse_snapshot(&text, Duration::from_secs(elapsed));
        assert!(imported.eq([record]));
    }
}

#[test]
fn damaged_or_ambiguous_snapshots_never_load_partially() {
    for bytes in [
        "".as_bytes(),
        b"#boot a broken\n",
        b"declined 192.0.2.12 60\npartial",
        b"declined 192.0.2.12 60\n\xff\xfe",
        b"declined 192.0.2.12 60\n02:00:00:00:00:02 192.0.2.12 250\n",
    ] {
        let err = Snapshot::decode(bytes, "a", Duration::ZERO).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}

// SPDX-License-Identifier: GPL-3.0-only

use super::*;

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

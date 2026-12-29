// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn commit(store: &mut dyn LeaseStore, iface: &IfaceName, rows: &str) -> io::Result<()> {
    store.commit(
        iface,
        LeaseBatch {
            changes: &mut std::iter::empty(),
            snapshot: &mut LeaseRecord::parse_snapshot(rows, Duration::ZERO),
        },
    )
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn restart_without_a_commit_ages_claims_from_the_first_load_on_this_boot() {
    let dir = std::env::temp_dir().join(format!("dhcp4d-reboot-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("lan.leases");
    let iface = "lan".parse().unwrap();
    let rows = "02:00:00:00:00:01 192.0.2.10 60 0102\ndeclined 192.0.2.11 90\n";
    let load = |boot, seconds| {
        FileLeaseStore::open(&dir, boot, || Duration::from_secs(seconds))
            .unwrap()
            .load(&iface)
            .unwrap()
    };
    for header in ["#boot old 500\n", "#boot  500\n", ""] {
        std::fs::write(&path, format!("{header}{rows}")).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert_eq!(load("", 10)[0].remaining, Duration::from_secs(60));
        assert_eq!(std::fs::read(&path).unwrap(), original);

        // Each load reopens the store without a clean shutdown or a lease change.
        for now in [20, 40, 80, 110] {
            let records = load("new", now);
            let expected = LeaseRecord::parse_snapshot(rows, Duration::from_secs(now - 20))
                .collect::<Vec<_>>();
            assert_eq!(records, expected);
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn failed_rebase_preserves_the_snapshot_and_blocks_startup() {
    use crate::config::ServerOptions;
    use crate::server::{Server, parse_pool_spec};

    let dir = std::env::temp_dir().join(format!("dhcp4d-rebase-{}", std::process::id()));
    let path = dir.join("lan.leases");
    let temp = dir.join(".lan.leases.tmp");
    std::fs::create_dir_all(&temp).unwrap();
    let original = "#boot old 500\ndeclined 192.0.2.10 60\n";
    std::fs::write(&path, original).unwrap();
    let pool = parse_pool_spec("iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h").unwrap();
    let mut store = FileLeaseStore::open(&dir, "new", || Duration::from_secs(20)).unwrap();
    let iface = pool.0;
    let options = ServerOptions::new([pool], None).unwrap();
    assert!(Server::with_store(options, &mut store).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    std::fs::remove_dir(temp).unwrap();
    assert_eq!(
        store.load(&iface).unwrap()[0].remaining,
        Duration::from_secs(60)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn clock_failure_preserves_the_previous_snapshot() {
    struct Failed;
    impl BootClock for Failed {
        fn now(&self) -> io::Result<Duration> {
            Err(io::Error::other("clock unavailable"))
        }
    }
    let path = std::env::temp_dir().join(format!("dhcp4d-clock-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let iface = "lan".parse().unwrap();
    let mut good = FileLeaseStore::open(&path, "boot", || Duration::from_secs(20)).unwrap();
    commit(&mut good, &iface, "declined 192.0.2.10 60\n").unwrap();
    drop(good);
    let mut broken = FileLeaseStore::open(&path, "boot", Failed).unwrap();
    assert!(commit(&mut broken, &iface, "").is_err());
    assert!(broken.load(&iface).is_err());
    assert_eq!(
        std::fs::read_to_string(path.join("lan.leases")).unwrap(),
        "#boot boot 20\ndeclined 192.0.2.10 60\n"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// A save that fails after writing the temporary file removes it, and the
/// error names the destination.
#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn failed_saves_leave_no_temporary_file() {
    let dir = std::env::temp_dir().join(format!("dhcp4d-store-{}", std::process::id()));
    let iface: IfaceName = "vlan20".parse().unwrap();
    std::fs::create_dir_all(dir.join("vlan20.leases")).unwrap();
    let mut files = FileLeaseStore::open(&dir, "boot-1", || Duration::ZERO).unwrap();
    let err = commit(&mut files, &iface, "").unwrap_err();
    assert!(err.to_string().contains("vlan20.leases"), "{err}");
    assert!(!dir.join(".vlan20.leases.tmp").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The boot time recorded with a saved table rounds up, so the table is
/// never aged by more time than has passed.
#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn saved_boot_times_round_up_to_whole_seconds() {
    let dir = std::env::temp_dir().join(format!("dhcp4d-boot-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let iface: IfaceName = "vlan30".parse().unwrap();
    let boot = Duration::from_millis(100_500);
    let mut files = FileLeaseStore::open(&dir, "boot-1", move || boot).unwrap();
    commit(&mut files, &iface, "").unwrap();
    let saved = std::fs::read_to_string(dir.join("vlan30.leases")).unwrap();
    assert_eq!(saved, "#boot boot-1 101\n");
    assert_eq!(files.load(&iface).unwrap(), []);
    std::fs::remove_dir_all(&dir).unwrap();
}

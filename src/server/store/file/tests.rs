// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::time::Duration;

use super::{BootClock, FileLeaseStore, IfaceName, LeaseBatch, LeaseRecord, LeaseStore};
use crate::test_support::TempDirGuard;

fn commit(store: &mut impl LeaseStore, iface: &IfaceName, rows: &str) -> io::Result<()> {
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
fn discovery_uses_the_locked_directory_after_a_rename() {
    use std::fs;

    let root = TempDirGuard::new("discovery");
    let path = root.0.join("leases");
    fs::create_dir(&path).unwrap();
    let mut store = FileLeaseStore::open(&path, "boot", || Duration::ZERO).unwrap();
    let iface = "lan.2".parse().unwrap();
    commit(&mut store, &iface, "declined 192.0.2.10 60\n").unwrap();
    fs::write(path.join(".lan.2.leases.tmp"), []).unwrap();
    fs::rename(&path, root.0.join("original")).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("other.leases"), []).unwrap();

    assert_eq!(store.interfaces().unwrap(), [iface]);
    assert_eq!(store.load(&iface).unwrap().len(), 1);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn restart_without_a_commit_ages_claims_from_the_first_load_on_this_boot() {
    let dir = TempDirGuard::new("reboot");
    let path = dir.0.join("lan.leases");
    let iface = "lan".parse().unwrap();
    let rows = "02:00:00:00:00:01 192.0.2.10 60 0102\ndeclined 192.0.2.11 90\n";
    let load = |boot, seconds| {
        FileLeaseStore::open(&dir.0, boot, || Duration::from_secs(seconds))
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
        for (now, bound, declined) in [(20, 60, 90), (40, 40, 70), (80, 0, 30), (110, 0, 0)] {
            let records = load("new", now);
            assert_eq!(records.len(), 2);
            assert_eq!(records[0].remaining, Duration::from_secs(bound));
            assert_eq!(records[1].remaining, Duration::from_secs(declined));
        }
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("#boot new 20\n{rows}")
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn failed_rebase_preserves_the_snapshot_and_blocks_startup() {
    use crate::config::ServerOptions;
    use crate::server::{self, Server};

    let dir = TempDirGuard::new("rebase");
    let path = dir.0.join("lan.leases");
    // A directory at the temporary path forces a real write failure,
    // including when tests run with elevated privileges.
    let temp = dir.0.join(".lan.leases.tmp");
    std::fs::create_dir(&temp).unwrap();
    let original = "#boot old 500\ndeclined 192.0.2.10 60\n";
    std::fs::write(&path, original).unwrap();
    let pool =
        server::parse_pool_spec("iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h").unwrap();
    let mut store = FileLeaseStore::open(&dir.0, "new", || Duration::from_secs(20)).unwrap();
    let options = || ServerOptions::try_new([pool.clone()], None).unwrap();
    assert!(Server::try_with_store(options(), &mut store).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

    std::fs::remove_dir(temp).unwrap();
    let server = Server::try_with_store(options(), &mut store).unwrap();
    assert_eq!(
        server.timeout(crate::server::MonoTime::default()),
        Some(Duration::from_secs(60))
    );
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
    let path = TempDirGuard::new("clock");
    let iface = "lan".parse().unwrap();
    let mut good = FileLeaseStore::open(&path.0, "boot", || Duration::from_secs(20)).unwrap();
    commit(&mut good, &iface, "declined 192.0.2.10 60\n").unwrap();
    drop(good);
    let mut broken = FileLeaseStore::open(&path.0, "boot", Failed).unwrap();
    assert!(commit(&mut broken, &iface, "").is_err());
    assert!(broken.load(&iface).is_err());
    assert_eq!(
        std::fs::read_to_string(path.0.join("lan.leases")).unwrap(),
        "#boot boot 20\ndeclined 192.0.2.10 60\n"
    );
}

/// A save that fails after writing the temporary file removes it, and the
/// error names the destination.
#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn failed_saves_leave_no_temporary_file() {
    let dir = TempDirGuard::new("store");
    let iface: IfaceName = "vlan20".parse().unwrap();
    std::fs::create_dir(dir.0.join("vlan20.leases")).unwrap();
    let mut files = FileLeaseStore::open(&dir.0, "boot-1", || Duration::ZERO).unwrap();
    let err = commit(&mut files, &iface, "").unwrap_err();
    assert!(err.to_string().contains("vlan20.leases"), "{err}");
    assert!(!dir.0.join(".vlan20.leases.tmp").exists());
}

/// The boot time recorded with a saved table rounds up, so the table is
/// never aged by more time than has passed.
#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn saved_boot_times_round_up_to_whole_seconds() {
    let dir = TempDirGuard::new("boot");
    let iface: IfaceName = "vlan30".parse().unwrap();
    let boot = Duration::from_millis(100_500);
    let mut files = FileLeaseStore::open(&dir.0, "boot-1", move || boot).unwrap();
    commit(&mut files, &iface, "").unwrap();
    let saved = std::fs::read_to_string(dir.0.join("vlan30.leases")).unwrap();
    assert_eq!(saved, "#boot boot-1 101\n");
    assert_eq!(files.load(&iface).unwrap(), []);
}

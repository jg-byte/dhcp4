// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn store(boot_id: &str, boot: Duration) -> FileLeaseStore<impl Fn() -> Duration> {
    FileLeaseStore::open(&std::env::temp_dir(), boot_id, move || boot).unwrap()
}

#[test]
fn ages_snapshots_saved_earlier_in_the_same_boot() {
    let boot = Duration::from_secs(145);
    let same = store("boot-a", boot);
    assert_eq!(
        same.age("#boot boot-a 100\n").unwrap(),
        Duration::from_secs(45)
    );
    assert_eq!(same.age("#boot boot-a 150\n").unwrap(), Duration::ZERO);
    assert_eq!(
        same.age("02:00:00:00:00:01 10.0.0.10 3600\n").unwrap(),
        Duration::ZERO
    );
    assert_eq!(
        store("boot-b", boot).age("#boot boot-a 100\n").unwrap(),
        Duration::ZERO
    );
    assert_eq!(
        store("", boot).age("#boot boot-a 100\n").unwrap(),
        Duration::ZERO
    );
}

#[test]
fn valid_bindings_and_quarantines_survive_corrupt_records_and_reboots() {
    use crate::server::{MonoTime, Pool, parse_pool_spec};

    let (_, cfg) = parse_pool_spec(
        "iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=600s,start=192.0.2.10,end=192.0.2.15",
    )
    .unwrap();
    let bytes = b"#boot initial 100\n\xff\xfe\n02:00:00:00:00:02 192.0.2.12 250\ndeclined 192.0.2.14 120\npartial";
    for (boot, left, quarantine) in [("initial", 200, 70), ("rebooted", 250, 120)] {
        let saved = store(boot, Duration::from_secs(150))
            .decode(bytes.to_vec())
            .unwrap();
        let mut pool = Pool::new(cfg.clone()).unwrap();
        let start = MonoTime::default();
        pool.load_leases_aged(&saved.text, start, saved.age);
        assert_eq!(
            pool.dump_leases(start),
            format!("02:00:00:00:00:02 192.0.2.12 {left}\ndeclined 192.0.2.14 {quarantine}\n"),
        );
        assert_eq!(
            pool.dump_leases(MonoTime::new(Duration::from_secs(left))),
            ""
        );
    }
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
    good.save(&iface, "original\n").unwrap();
    let mut broken = FileLeaseStore::open(&path, "boot", Failed).unwrap();
    assert!(broken.save(&iface, "lost\n").is_err());
    assert!(broken.load(&iface).is_err());
    assert_eq!(
        good.load(&iface).unwrap().unwrap().text,
        "#boot boot 20\noriginal\n"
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
    let err = files.save(&iface, "payload\n").unwrap_err();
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
    files.save(&iface, "").unwrap();
    let saved = files.load(&iface).unwrap().unwrap();
    assert_eq!(saved.text, "#boot boot-1 101\n");
    assert_eq!(saved.age, Duration::ZERO);
    std::fs::remove_dir_all(&dir).unwrap();
}

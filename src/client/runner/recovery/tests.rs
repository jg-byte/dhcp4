// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use super::{AppliedLease, Change, DirFile, RecordSyncError, RecoveryRecord, Resolver};
use crate::client::session::MtuOverride;
use crate::config::ClientOptions;
use crate::lease::{LeaseDeadline, Mtu, PrefixLen, UnicastIpv4};
use crate::netlink::{ConfigError, IfIndex};
use crate::test_support::TempDirGuard;
use crate::wire::{ResolverOptions, UnicastMac};

/// `path`, reached through its directory.
fn file(path: &Path) -> DirFile {
    DirFile::open(path).unwrap()
}

fn parse<const N: usize>(args: [&str; N]) -> Result<ClientOptions, Box<dyn std::error::Error>> {
    crate::cli::client(std::iter::once("dhcp4c").chain(args))?
        .ok_or_else(|| "expected service options".into())
}

#[test]
fn parses_client_args_and_rejects_invalid_inputs() {
    let args = parse([
        "eth0",
        "--profile",
        "standard",
        "--mac",
        "02:aa:bb:cc:dd:ee",
        "--hostname",
        "gw01",
        "--vendor-class",
        "dhcp4c",
        "--client-id",
        "010203",
        "--state-file",
        "/run/wan.state",
        "--acd",
        "--accept-mtu",
        "--require-gateway",
        "--no-default-route",
        "--deny-cidr",
        "192.168.100.0/24",
    ])
    .unwrap();
    assert_eq!(args.iface.as_str(), "eth0");
    assert_eq!(
        args.mac.map(UnicastMac::get),
        Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
    );
    assert_eq!(args.hostname.unwrap().as_str(), "gw01");
    assert_eq!(args.vendor_class.unwrap().as_str(), "dhcp4c");
    assert_eq!(args.client_id.unwrap().as_bytes(), &[0x01, 0x02, 0x03]);
    assert_eq!(args.state_file, Some(PathBuf::from("/run/wan.state")));
    assert!(args.acd);
    assert!(args.accept_mtu);
    assert!(args.require_gateway);
    assert!(args.no_default_route);
    assert!(!parse(["eth0"]).unwrap().no_default_route);
    assert!(
        crate::config::ClientOptions::from_json(br#"{"iface":"eth0","noDefaultRoute":true}"#)
            .unwrap()
            .no_default_route
    );
    assert!(!parse(["eth0"]).unwrap().require_gateway);
    assert_eq!(args.deny_cidrs.len(), 1);

    assert!(parse([]).is_err());
    assert!(parse(["eth0", "--unknown"]).is_err());
    assert!(parse(["eth0", "--mac", "bad"]).is_err());
    assert!(parse(["eth0", "--mac", "00:00:00:00:00:00"]).is_err());
    assert!(parse(["eth0", "--mac", "ff:ff:ff:ff:ff:ff"]).is_err());
    assert!(parse(["eth0", "--mac", "01:00:5e:00:00:01"]).is_err());
    assert!(parse(["eth0", "--deny-cidr", "10.0.0.0/99"]).is_err());
}

#[cfg(not(any(kani, miri)))]
proptest::proptest! {
    #[test]
    fn recovery_records_round_trip_with_optional_fields(
        index in 1..=i32::MAX as u32,
        prefix in 8..=32u8,
        gateway in proptest::bool::ANY,
        mtu in proptest::option::of(576..=9000u16),
        metric in 1..=u32::MAX,
    ) {
        let record = RecoveryRecord {
            ifindex: IfIndex::new(index).unwrap(),
            ip: "192.0.2.10".parse().unwrap(),
            prefix: PrefixLen::new(prefix).unwrap(),
            gateway: gateway.then(|| "192.0.2.1".parse().unwrap()),
            mtu: mtu.map(|m| Mtu::new(m).unwrap()),
            metric: NonZeroU32::new(metric).unwrap(),
        };
        let text = record.encode();
        assert_eq!(super::parse_recovery_record(&text).unwrap(), record);
        assert!(super::parse_recovery_record(&format!("{text} extra")).is_err());
    }
}

#[test]
fn parses_and_rejects_recovery_records() {
    let full = super::parse_recovery_record("3 198.51.100.10 24 198.51.100.1 1492 2048\n").unwrap();
    assert_eq!(
        full,
        RecoveryRecord {
            ifindex: IfIndex::new(3).unwrap(),
            ip: UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 10)).unwrap(),
            prefix: PrefixLen::new(24).unwrap(),
            gateway: Some(UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 1)).unwrap()),
            mtu: Mtu::new(1492),
            metric: NonZeroU32::new(2048).unwrap(),
        }
    );

    let minimal = super::parse_recovery_record("7 10.0.0.5 32 - - 1024\n").unwrap();
    assert_eq!(minimal.gateway, None);
    assert_eq!(minimal.mtu, None);

    for bad in [
        "",
        "0 198.51.100.10 24 - - 1024",
        "2147483648 198.51.100.10 24 - - 1024",
        "3 198.51.100.10 24 - 1024",
        "3 198.51.100.10 24 - -",
        "3 198.51.100.10 24 - - 0",
        "3 198.51.100.10 24 - - 1024 extra",
        "3 127.0.0.1 24 - - 1024",
        "3 198.51.100.10 33 - - 1024",
    ] {
        assert!(
            super::parse_recovery_record(bad).is_err(),
            "accepted {bad:?}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn recovery_record_atomic_write_load_and_init_reboot_handoff() {
    use crate::client::{AcquireState, Action, ClientRequest, State};

    let dir = TempDirGuard::new("state");
    let state_path = dir.0.join("wan.state");
    let tmp_path = dir.0.join("wan.state.tmp");

    let full = RecoveryRecord {
        ifindex: IfIndex::new(5).unwrap(),
        ip: UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 42)).unwrap(),
        prefix: PrefixLen::new(24).unwrap(),
        gateway: Some(UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 1)).unwrap()),
        mtu: Mtu::new(1492),
        metric: NonZeroU32::new(2048).unwrap(),
    };
    super::write_recovery_record_atomic(&file(&state_path), full).unwrap();
    assert!(state_path.exists());
    assert!(!tmp_path.exists());
    assert_eq!(
        super::load_recovery_record(&file(&state_path)).unwrap(),
        Some(full)
    );

    // Atomic overwrite replacing optional fields with "-" markers.
    let minimal = RecoveryRecord {
        gateway: None,
        mtu: None,
        ..full
    };
    super::write_recovery_record_atomic(&file(&state_path), minimal).unwrap();
    assert!(!tmp_path.exists());
    let loaded = super::load_recovery_record(&file(&state_path))
        .unwrap()
        .unwrap();
    assert_eq!(loaded, minimal);

    // Feeding loaded prior IP starts INIT-REBOOT without pinning a server ID.
    let reboot = State::Acquiring(AcquireState::InitReboot { ip: loaded.ip });
    assert_eq!(
        reboot.on_tick(0, true, 0xabcd_1234),
        (
            State::Acquiring(AcquireState::Rebooting {
                xid: crate::client::TransactionId::new(0xabcd_1234),
                ip: loaded.ip,
                attempt: 0,
            }),
            Action::Send(ClientRequest::RebootRequest {
                xid: crate::client::TransactionId::new(0xabcd_1234),
                ip: loaded.ip,
                attempt: 0,
            })
        )
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support openat with O_NONBLOCK")]
fn recovery_record_missing_and_corrupt_files() {
    let dir = TempDirGuard::new("badstate");
    let state_path = dir.0.join("missing.state");
    assert_eq!(
        super::load_recovery_record(&file(&state_path)).unwrap(),
        None
    );

    std::fs::write(&state_path, "truncated\n").unwrap();
    let err = super::load_recovery_record(&file(&state_path)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    std::fs::write(&state_path, "5 127.0.0.1 24 - - 1024\n").unwrap();
    let err = super::load_recovery_record(&file(&state_path)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Corrupt state files (empty, truncated, or invalid UTF-8) are discarded
    // safely so startup falls back to DISCOVER instead of crash-looping.
    for bad in [&b""[..], &b"truncated\n"[..], &b"\xff\xfe"[..]] {
        std::fs::write(&state_path, bad).unwrap();
        assert_eq!(
            super::load_or_discard_corrupt_recovery_record(&file(&state_path)).unwrap(),
            None
        );
        assert!(!state_path.exists());
    }

    // Removing an already-absent state file succeeds cleanly.
    file(&state_path).remove().unwrap();
    std::fs::write(&state_path, "ok").unwrap();
    file(&state_path).remove().unwrap();
    assert!(!state_path.exists());

    // Atomic write cleans up `.tmp` if rename fails (destination is a directory).
    let dir_target = dir.0.join("dir_target");
    let dir_tmp = dir.0.join("dir_target.tmp");
    std::fs::create_dir_all(&dir_target).unwrap();
    let rec = RecoveryRecord {
        ifindex: IfIndex::new(1).unwrap(),
        ip: UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 10)).unwrap(),
        prefix: PrefixLen::new(24).unwrap(),
        gateway: None,
        mtu: None,
        metric: crate::netlink::DEFAULT_ROUTE_METRIC,
    };
    assert!(super::write_recovery_record_atomic(&file(&dir_target), rec).is_err());
    assert!(!dir_tmp.exists());
}
#[test]
fn unchanged_renewal_refreshes_the_kernel_before_the_recovery_record() {
    let lease = AppliedLease {
        expires_at: LeaseDeadline::from_boot_time(Duration::from_secs(120)).unwrap(),
        ip: "192.0.2.10".parse().unwrap(),
        prefix_len: PrefixLen::new(24).unwrap(),
        gateway: Some("192.0.2.1".parse().unwrap()),
        mtu: Some(MtuOverride {
            active: Mtu::new(1420).unwrap(),
            restore: Mtu::new(1500).unwrap(),
        }),
    };
    let renewed = AppliedLease {
        expires_at: LeaseDeadline::from_boot_time(Duration::from_secs(240)).unwrap(),
        ..lease
    };
    let mut changes = Vec::new();
    let committed = super::update_network(
        Some(lease),
        renewed,
        |change| {
            changes.push(change);
            Ok(())
        },
        || true,
    )
    .unwrap();
    assert!(committed);
    assert_eq!(
        changes,
        [
            Change::Install(renewed, Mtu::new(1420)),
            Change::Save(renewed, Mtu::new(1500))
        ]
    );
    let committed = super::update_network(
        Some(lease),
        renewed,
        |change| {
            assert!(matches!(change, Change::Install(..)));
            Err(io::Error::other("route repair rejected"))
        },
        || true,
    )
    .unwrap();
    assert!(!committed);
}

#[test]
fn renewal_stops_at_a_change_that_left_part_of_itself() {
    let old = AppliedLease {
        expires_at: LeaseDeadline::from_boot_time(Duration::from_secs(120)).unwrap(),
        ip: "192.0.2.10".parse().unwrap(),
        prefix_len: PrefixLen::new(24).unwrap(),
        gateway: Some("192.0.2.1".parse().unwrap()),
        mtu: None,
    };
    let next = AppliedLease {
        ip: "192.0.2.11".parse().unwrap(),
        ..old
    };
    let mut log = Vec::new();
    let result = super::update_network(
        Some(old),
        next,
        |change| {
            log.push(change);
            match change {
                Change::Install(..) => {
                    Err(ConfigError::Partial(io::Error::other("undo failed")).into())
                }
                _ => Ok(()),
            }
        },
        || true,
    );
    assert!(crate::netlink::left_partial(&result.unwrap_err()));
    assert!(
        matches!(log.last(), Some(Change::Install(lease, _)) if *lease == next),
        "{log:?}"
    );
}

#[test]
fn renewal_restores_a_visible_but_unsynced_record_or_stops() {
    let old = AppliedLease {
        expires_at: LeaseDeadline::from_boot_time(Duration::from_secs(120)).unwrap(),
        ip: "192.0.2.10".parse().unwrap(),
        prefix_len: PrefixLen::new(24).unwrap(),
        gateway: Some("192.0.2.1".parse().unwrap()),
        mtu: None,
    };
    let next = AppliedLease {
        gateway: Some("192.0.2.2".parse().unwrap()),
        ..old
    };
    for restore_fails in [false, true] {
        let mut live = Some(old);
        let mut visible = old;
        let result = super::update_network(
            Some(old),
            next,
            |change| {
                match change {
                    Change::Clear(lease) => assert_eq!(live.take(), Some(lease)),
                    Change::Install(lease, _) => {
                        assert_eq!(lease, old);
                        live = Some(lease);
                    }
                    Change::Save(lease, _) if lease == next => {
                        visible = next;
                        return Err(io::Error::other(RecordSyncError(io::Error::other("sync"))));
                    }
                    Change::Save(lease, _) => {
                        if restore_fails {
                            return Err(io::Error::other("cannot restore record"));
                        }
                        visible = lease;
                    }
                }
                Ok(())
            },
            || true,
        );
        assert_eq!(live, Some(old));
        if restore_fails {
            assert!(result.is_err());
        } else {
            assert!(!result.unwrap());
            assert_eq!(visible, old);
        }
    }
}

#[test]
fn renewal_rolls_back_after_partial_clear_save_install_or_mtu_failure() {
    let old = AppliedLease {
        expires_at: LeaseDeadline::from_boot_time(Duration::from_secs(120)).unwrap(),
        ip: "192.0.2.10".parse().unwrap(),
        prefix_len: PrefixLen::new(24).unwrap(),
        gateway: Some("192.0.2.1".parse().unwrap()),
        mtu: Some(MtuOverride {
            active: Mtu::new(1420).unwrap(),
            restore: Mtu::new(1500).unwrap(),
        }),
    };
    let next = AppliedLease {
        prefix_len: PrefixLen::new(25).unwrap(),
        gateway: Some("192.0.2.2".parse().unwrap()),
        mtu: None,
        ..old
    };
    for (candidate, failure) in [
        (next, 0),
        (next, 1),
        (next, 2),
        (AppliedLease { mtu: None, ..old }, 1),
    ] {
        let mut log = Vec::new();
        let committed = super::update_network(
            Some(old),
            candidate,
            |change| {
                log.push(change);
                if log.len() == failure + 1 {
                    return Err(io::Error::other("injected"));
                }
                Ok(())
            },
            || true,
        )
        .unwrap();
        assert!(!committed);
        let restore = Change::Install(old, Mtu::new(1420));
        if candidate != next {
            assert_eq!(log.last(), Some(&Change::Save(old, Mtu::new(1500))));
        } else if failure < 2 {
            assert_eq!(log.last(), Some(&restore));
        } else {
            assert!(
                log.ends_with(&[restore, Change::Save(old, Mtu::new(1500))]),
                "{log:?}"
            );
        }
    }
    let mut calls = 0;
    assert!(
        !super::update_network(
            Some(old),
            next,
            |_| {
                calls += 1;
                Err(io::Error::other("expired"))
            },
            || false
        )
        .unwrap()
    );
    assert_eq!(calls, 1);
    assert!(
        super::update_network(
            Some(old),
            next,
            |_| Err(io::Error::other("offline")),
            || true
        )
        .is_err()
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn lease_file_is_atomic_read_only_json_and_independent_of_recovery() {
    use std::os::unix::fs::PermissionsExt;

    use crate::wire::{self, HEADER_LEN, MAGIC_COOKIE, OptionOverload};
    let dir = TempDirGuard::new("lease-json");
    let path = dir.0.join("lease.json");
    let mut raw = vec![0; HEADER_LEN];
    raw[..3].copy_from_slice(&[2, 1, 6]);
    raw[236..240].copy_from_slice(&MAGIC_COOKIE);
    raw.extend([
        53, 1, 5, 6, 8, 192, 0, 2, 53, 192, 0, 2, 54, 15, 3, b'l', b'a', b'n', 255,
    ]);
    let (_, options) = wire::decode_client(&raw, OptionOverload::Reject).unwrap();
    let mut resolver = Resolver::default();
    resolver.merge(options);
    resolver.merge(ResolverOptions::default());
    for _ in 0..2 {
        resolver
            .publish(
                &file(&path),
                &"wan0".parse().unwrap(),
                crate::client::tests::sample_lease(),
                100,
            )
            .unwrap();
        let json: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(json["domain"], "lan");
        assert_eq!(
            json["dnsServers"],
            serde_json::json!(["192.0.2.53", "192.0.2.54"])
        );
        assert_eq!(json["gateway"], "198.51.100.1");
        assert_eq!(json["leaseSeconds"], 3600);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o444
        );
    }
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    assert!(parse(["wan0", "--lease-file", "a", "--state-file", "a"]).is_err());
}

/// The state and lease files collide when they name the same entry, or the
/// lease file is the state file's temporary file, in the same directory
/// however each path reaches it.
#[test]
fn state_and_lease_files_collide_by_directory_identity() {
    let dir = TempDirGuard::new("collide");
    std::fs::create_dir(dir.0.join("sub")).unwrap();
    std::os::unix::fs::symlink(&dir.0, dir.0.join("alias")).unwrap();
    let state = file(&dir.0.join("wan.state"));
    for (lease, collides) in [
        (dir.0.join("wan.state"), true),
        (dir.0.join("alias/wan.state"), true),
        (dir.0.join("sub/../wan.state"), true),
        (dir.0.join("wan.state.tmp"), true),
        (dir.0.join("alias/wan.state.tmp"), true),
        (dir.0.join("lease.json"), false),
        (dir.0.join("sub/wan.state"), false),
    ] {
        assert_eq!(
            state.collides_with(&file(&lease)).unwrap(),
            collides,
            "{}",
            lease.display()
        );
    }
}

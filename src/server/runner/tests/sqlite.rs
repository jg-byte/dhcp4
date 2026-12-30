// SPDX-License-Identifier: GPL-3.0-only

//! Exercise real on-disk transactions and process restarts with a logical clock.

use std::cell::Cell;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use rusqlite::Connection;

use super::{CommitMode, Lane};
use crate::config::{LeaseBackend, ServerOptions};
use crate::server::{
    self, AddressState, IfaceName, LeaseBatch, LeaseChange, LeaseOwner, LeaseRecord, LeaseState,
    LeaseStore, Server, ServerAction, SqliteLeaseStore, clock,
};
use crate::test_support::TempDirGuard;
use crate::wire::{self, ClientId, ClientIdentity, MessageType};

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 7];
const SPEC: &str =
    "iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h,start=192.0.2.10,end=192.0.2.12";

fn binding(last: u8) -> LeaseRecord {
    LeaseRecord {
        address: Ipv4Addr::new(192, 0, 2, last),
        remaining: Duration::from_secs(100),
        state: LeaseState::Bound(LeaseOwner {
            mac: MAC,
            id: ClientId::from_bytes(&[0, 255, last]),
        }),
    }
}

fn write(
    store: &mut impl LeaseStore,
    iface: IfaceName,
    changes: impl IntoIterator<Item = LeaseChange>,
) -> std::io::Result<()> {
    store.commit(
        &iface,
        LeaseBatch {
            changes: &mut changes.into_iter(),
            snapshot: &mut std::iter::from_fn(|| panic!("incremental store requested a snapshot")),
        },
    )
}

#[test]
fn transactions_are_atomic_isolated_and_age_rows_individually() {
    use LeaseChange::{Delete, Upsert};
    let dir = TempDirGuard::new("sqlite");
    let lan = "lan".parse().unwrap();
    let guest = "guest".parse().unwrap();
    let clock = Cell::new(0);
    let now = || Duration::from_secs(clock.get());
    let mut db = SqliteLeaseStore::open(&dir.0, "a", now).unwrap();
    assert!(SqliteLeaseStore::open(&dir.0, "a", now).is_err());
    let first = binding(10);
    let other = LeaseRecord {
        state: LeaseState::Quarantined,
        ..binding(11)
    };
    write(&mut db, lan, [Upsert(first), Upsert(other)]).unwrap();
    write(&mut db, guest, [Upsert(first)]).unwrap();
    clock.set(20);
    let retired = LeaseRecord {
        state: LeaseState::Retired(LeaseOwner { mac: MAC, id: None }),
        ..first
    };
    write(&mut db, lan, [Upsert(retired)]).unwrap();
    // The second operation violates a database constraint. Roll back the delete too.
    let invalid = LeaseRecord {
        remaining: Duration::ZERO,
        ..binding(12)
    };
    assert!(write(&mut db, lan, [Delete(first.address), Upsert(invalid)]).is_err());
    drop(db);

    clock.set(30);
    let mut db = SqliteLeaseStore::open(&dir.0, "a", now).unwrap();
    let mut rows = db.load(&lan).unwrap();
    rows.sort_by_key(|r| r.address);
    assert_eq!(
        rows,
        [
            LeaseRecord {
                remaining: Duration::from_secs(90),
                ..retired
            },
            LeaseRecord {
                remaining: Duration::from_secs(70),
                ..other
            },
        ]
    );
    assert_eq!(
        db.load(&guest).unwrap(),
        [LeaseRecord {
            remaining: Duration::from_secs(70),
            ..first
        }]
    );
    write(&mut db, lan, [Delete(first.address), Delete(other.address)]).unwrap();
    assert_eq!(db.load(&lan).unwrap(), []);
    drop(db);

    // No trusted wall clock across boots. Rebase once, then age on this boot.
    let mut db = SqliteLeaseStore::open(&dir.0, "b", now).unwrap();
    assert_eq!(db.load(&guest).unwrap(), [first]);
    drop(db);
    clock.set(40);
    let mut db = SqliteLeaseStore::open(&dir.0, "b", now).unwrap();
    assert_eq!(
        db.load(&guest).unwrap()[0].remaining,
        Duration::from_secs(90)
    );
}

#[test]
fn idle_maintenance_deletes_expired_claims_for_removed_subnets() {
    let dir = TempDirGuard::new("sqlite-removed");
    let clock = Cell::new(0);
    let mut db =
        SqliteLeaseStore::open(&dir.0, "boot", || Duration::from_secs(clock.get())).unwrap();
    let mut lane = super::lane("lan", 1);
    let expired = LeaseRecord {
        remaining: Duration::from_secs(10),
        ..binding(10)
    };
    write(
        &mut db,
        lane.iface,
        [expired, binding(11)].map(LeaseChange::Upsert),
    )
    .unwrap();

    clock.set(10);
    lane.restore(&mut db).unwrap();
    assert_eq!(lane.maintenance_in(clock::secs(0)), Some(Duration::ZERO));
    assert!(lane.commit_leases(clock::secs(0), &mut db, CommitMode::IfDue));
    assert_eq!(db.load(&lane.iface).unwrap().len(), 1);
    assert_eq!(
        lane.maintenance_in(clock::secs(0)),
        Some(Duration::from_secs(90))
    );
    clock.set(100);
    assert!(lane.commit_leases(clock::secs(90), &mut db, CommitMode::IfDue));
    assert_eq!(db.load(&lane.iface).unwrap(), []);
    assert_eq!(lane.maintenance_in(clock::secs(90)), None);
}

#[test]
fn sqlite_commit_failure_blocks_ack_and_retry_survives_restart() {
    let dir = TempDirGuard::new("sqlite-ack");
    let (iface, cfg) = server::parse_pool_spec(SPEC).unwrap();
    let options = || ServerOptions::try_new([(iface, cfg.clone())], Some(dir.0.clone())).unwrap();
    assert_eq!(options().lease_backend(), Some(LeaseBackend::Sqlite));
    let clock = Cell::new(0u64);
    let now = || Duration::from_secs(clock.get());
    let open = || SqliteLeaseStore::open(&dir.0, "boot", now).unwrap();
    drop(open());
    let db = Connection::open(dir.0.join("leases.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_early BEFORE INSERT ON leases WHEN NEW.saved_at < 5
                      BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END;",
    )
    .unwrap();
    drop(db);

    let mut db = open();
    let mut server = Server::try_with_store(options(), &mut db).unwrap();
    let source = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
    let client_id = ClientId::from_bytes(&[1, 0, 255]).unwrap();
    let id = ClientIdentity {
        client_id: Some(&client_id),
        ..ClientIdentity::default()
    };
    let (raw, n) = wire::encode_discover(7, MAC, 0, &id, &[]);
    let Some(ServerAction::Reply(offer)) = server
        .on_packet(iface, source, &raw[..n], clock::secs(0))
        .unwrap()
    else {
        panic!("expected offer")
    };
    let offer = wire::decode(offer.payload()).unwrap();
    let (raw, n) = wire::encode_request(
        7,
        MAC,
        0,
        Ipv4Addr::UNSPECIFIED,
        Some(offer.yiaddr),
        offer.server_id,
        &id,
        &[],
    );
    assert_eq!(
        server
            .on_packet(iface, source, &raw[..n], clock::secs(0))
            .unwrap(),
        None
    );
    assert!(server.save_error(iface).is_some());
    let pool = server.pools().next().unwrap().1;
    let row = pool.addresses(clock::secs(0)).next().unwrap();
    assert_eq!(row.addr, offer.yiaddr);
    assert_eq!(row.state, AddressState::Offered);
    assert_eq!(pool.dump_leases(clock::secs(0)), "");
    clock.set(5);
    server.on_timer(clock::secs(5));
    assert!(server.save_error(iface).is_none());
    let Some(ServerAction::Reply(ack)) = server
        .on_packet(iface, source, &raw[..n], clock::secs(5))
        .unwrap()
    else {
        panic!("expected ACK")
    };
    assert_eq!(
        wire::decode(ack.payload()).unwrap().msg_type,
        MessageType::Ack
    );
    drop(server);
    drop(db);

    clock.set(3604);
    let mut db = open();
    let mut server = Server::try_with_store(options(), &mut db).unwrap();
    let row = server
        .pools()
        .next()
        .unwrap()
        .1
        .addresses(clock::secs(0))
        .next()
        .unwrap();
    assert_eq!(row.state, AddressState::Bound);
    assert_eq!(row.holder, Some((MAC, Some(client_id))));
    assert_eq!(row.remaining, Duration::from_secs(1));
    clock.set(3605);
    server.on_timer(clock::secs(1));
    drop(server);
    assert_eq!(db.load(&iface).unwrap(), []);
}

#[cfg(target_os = "linux")]
#[test]
fn lease_directory_has_one_writer_even_before_the_first_grant() {
    use std::io::ErrorKind;

    use crate::server::FileLeaseStore;
    let dir = TempDirGuard::new("single-writer");
    let files = || FileLeaseStore::open(&dir.0, "boot", || Duration::ZERO);
    let database = || SqliteLeaseStore::open(&dir.0, "boot", || Duration::ZERO);
    let first = files().unwrap();
    assert_eq!(files().err().unwrap().kind(), ErrorKind::WouldBlock);
    assert_eq!(database().err().unwrap().kind(), ErrorKind::WouldBlock);
    assert!(!dir.0.join("leases.sqlite3").exists());
    drop(first);
    let second = database().unwrap();
    assert_eq!(files().err().unwrap().kind(), ErrorKind::WouldBlock);
    drop(second);
    assert_eq!(files().err().unwrap().kind(), ErrorKind::InvalidData);
}

#[test]
fn existing_files_unknown_schemas_and_corrupt_databases_never_start_empty() {
    let dir = TempDirGuard::new("sqlite-format");
    let file = dir.0.join("lan.leases");
    let path = dir.0.join("leases.sqlite3");
    fs::write(&file, "declined 192.0.2.10 60\n").unwrap();
    let open = || SqliteLeaseStore::open(&dir.0, "boot", || Duration::ZERO);
    assert!(open().is_err());
    assert!(!path.exists());
    fs::remove_file(file).unwrap();
    drop(open().unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    }
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "user_version", 999).unwrap();
    drop(db);
    assert!(open().is_err());
    fs::write(&path, "broken").unwrap();
    assert!(open().is_err());
    assert_eq!(fs::read(&path).unwrap(), b"broken");
    fs::write(&path, []).unwrap();
    assert!(open().is_err());
}

#[test]
fn moving_a_binding_publishes_both_addresses_together() {
    use crate::server::Pool;
    use crate::server::transaction::Target;
    let dir = TempDirGuard::new("sqlite-move");
    let (iface, cfg) = server::parse_pool_spec(SPEC).unwrap();
    let clock = Cell::new(0);
    let open =
        || SqliteLeaseStore::open(&dir.0, "boot", || Duration::from_secs(clock.get())).unwrap();
    let old = binding(10);
    let LeaseState::Bound(owner) = old.state else {
        unreachable!()
    };
    let new = binding(11).address;
    write(&mut open(), iface, [LeaseChange::Upsert(old)]).unwrap();
    // The delete of .10 sorts before the insert of .11 in the same batch.
    Connection::open(dir.0.join("leases.sqlite3"))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_move BEFORE INSERT ON leases WHEN NEW.saved_at < 5
         BEGIN SELECT RAISE(ABORT, 'second operation failed'); END;",
        )
        .unwrap();

    let mut store = open();
    let mut lane = Lane::new(iface, vec![Pool::try_new(cfg).unwrap()]);
    lane.restore(&mut store).unwrap();
    assert!(lane.pools[0].bind_to(
        &owner,
        new,
        clock::secs(0),
        Target::Transaction(&mut lane.staged)
    ));
    assert!(!lane.commit_leases(clock::secs(0), &mut store, CommitMode::IfDue));
    assert_eq!(store.load(&iface).unwrap(), [old]);
    assert_eq!(
        lane.pools[0].records(clock::secs(0)).collect::<Vec<_>>(),
        [old]
    );

    clock.set(5);
    assert!(lane.commit_leases(clock::secs(5), &mut store, CommitMode::IfDue));
    let moved = LeaseRecord {
        address: new,
        remaining: Duration::from_secs(3595),
        ..old
    };
    assert_eq!(store.load(&iface).unwrap(), [moved]);
    assert_eq!(
        lane.pools[0].records(clock::secs(5)).collect::<Vec<_>>(),
        [moved]
    );
}

#[test]
fn newer_grant_wins_after_a_reservation_moves_and_is_removed() {
    use crate::server::Pool;

    let dir = TempDirGuard::new("sqlite-reservations");
    let (iface, cfg) = server::parse_pool_spec(SPEC).unwrap();
    let open = || SqliteLeaseStore::open(&dir.0, "boot", || Duration::ZERO).unwrap();
    let mut db = open();
    let older = binding(10);
    let LeaseState::Bound(owner) = older.state else {
        unreachable!()
    };
    let new_ip = binding(12).address;
    write(&mut db, iface, [LeaseChange::Upsert(older)]).unwrap();

    // Both records must change in the same transaction, even if the newer
    // binding arrives before the first maintenance pass.
    let mut moved = cfg.clone();
    moved.reservations.push(crate::test_support::reservation(
        MAC,
        new_ip.try_into().unwrap(),
    ));
    let mut lane = Lane::new(iface, vec![Pool::try_new(moved).unwrap()]);
    lane.restore(&mut db).unwrap();
    assert!(lane.pools[0].commit(&owner, new_ip, clock::secs(0)));
    assert!(lane.commit_leases(clock::secs(0), &mut db, CommitMode::IfDue));
    drop(db);

    let mut db = open();
    let mut restored = Lane::new(iface, vec![Pool::try_new(cfg).unwrap()]);
    restored.restore(&mut db).unwrap();
    let pool = &mut restored.pools[0];
    assert_eq!(
        pool.record(new_ip, clock::secs(0)).unwrap().state,
        LeaseState::Bound(owner)
    );
    assert_eq!(
        pool.record(older.address, clock::secs(0)).unwrap().state,
        LeaseState::Retired(owner)
    );
    pool.release(&owner, older.address, clock::secs(0));
    assert!(restored.commit_leases(clock::secs(0), &mut db, CommitMode::IfDue));
    let rows = db.load(&iface).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].address, new_ip);
}

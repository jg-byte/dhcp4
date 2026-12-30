// SPDX-License-Identifier: GPL-3.0-only

//! Local SQLite storage. Only the store owns a database connection. No SQL
//! transaction spans a packet, an ARP request or a call into the allocator.

use std::fs::{self, OpenOptions};
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, Row, TransactionBehavior, params};

use super::{
    BootClock, IfaceName, LeaseBatch, LeaseChange, LeaseOwner, LeaseRecord, LeaseState, LeaseStore,
};
use crate::server::clock;
use crate::wire::ClientId;

pub(super) const DATABASE: &str = "leases.sqlite3";
const APPLICATION: i32 = i32::from_be_bytes(*b"DHC4");
const VERSION: i32 = 1;

const SCHEMA: &str = "
    CREATE TABLE leases (
        interface TEXT NOT NULL,
        address INTEGER NOT NULL CHECK (address BETWEEN 0 AND 4294967295),
        state TEXT NOT NULL CHECK (state IN ('bound', 'retired', 'quarantined')),
        mac BLOB,
        client_id BLOB CHECK (length(client_id) BETWEEN 2 AND 255),
        remaining INTEGER NOT NULL CHECK (remaining > 0),
        boot_id TEXT NOT NULL,
        saved_at INTEGER NOT NULL CHECK (saved_at >= 0),
        PRIMARY KEY (interface, address),
        CHECK (CASE WHEN state = 'quarantined'
               THEN mac IS NULL AND client_id IS NULL
               ELSE mac IS NOT NULL AND length(mac) = 6 END)
    ) STRICT, WITHOUT ROWID;";

const UPSERT: &str = "
    INSERT INTO leases (interface, address, state, mac, client_id, remaining, boot_id, saved_at)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
    ON CONFLICT (interface, address) DO UPDATE SET
        state = excluded.state, mac = excluded.mac, client_id = excluded.client_id,
        remaining = excluded.remaining, boot_id = excluded.boot_id, saved_at = excluded.saved_at";

/// A private SQLite database in a server's lease directory. Each interface
/// commit modifies only changed addresses. The store holds an exclusive
/// database lock so two independent allocators cannot serve the same data.
pub struct SqliteLeaseStore<C> {
    db: Connection,
    // Serialize backend selection with the file store before either creates
    // its first file. Drop this guard after the database connection.
    #[cfg(target_os = "linux")]
    _directory: crate::dir::Dir,
    boot_id: String,
    clock: C,
}

impl<C: BootClock> SqliteLeaseStore<C> {
    /// Open or initialize `leases.sqlite3` in a private directory. Supply a
    /// stable identifier for this boot, or the empty string if unavailable.
    /// Unknown schemas and unreadable databases abort startup.
    pub fn open(dir: &Path, boot_id: impl Into<String>, clock: C) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let directory = crate::dir::Dir::open_exclusive(dir)?;
        for entry in fs::read_dir(dir)? {
            if entry?.file_name().as_encoded_bytes().ends_with(b".leases") {
                return Err(invalid(
                    "lease files found, select the file backend or use a separate directory",
                ));
            }
        }
        let path = dir.canonicalize()?.join(DATABASE);
        let mut create = OpenOptions::new();
        create.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create.mode(0o600);
        }
        let fresh = match create.open(&path) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(&path)?.is_file() {
                    return Err(invalid("expected a regular SQLite database"));
                }
                false
            }
            Err(e) => return Err(e),
        };
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut db = Connection::open_with_flags(path, flags).map_err(DatabaseError::from)?;
        initialize(&mut db, fresh)?;
        Ok(Self {
            db,
            #[cfg(target_os = "linux")]
            _directory: directory,
            boot_id: boot_id.into(),
            clock,
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum DatabaseError {
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error("unsupported DHCP lease database (application {app}, version {version})")]
    Schema { app: i32, version: i32 },
    #[error("invalid stored {0}")]
    Invalid(&'static str),
}

impl From<DatabaseError> for io::Error {
    fn from(error: DatabaseError) -> Self {
        use rusqlite::ErrorCode;
        let kind = match &error {
            DatabaseError::Sql(e) => match e.sqlite_error_code() {
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                    io::ErrorKind::WouldBlock
                }
                Some(ErrorCode::DiskFull) => io::ErrorKind::StorageFull,
                Some(ErrorCode::ReadOnly | ErrorCode::PermissionDenied) => {
                    io::ErrorKind::PermissionDenied
                }
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
                    io::ErrorKind::InvalidData
                }
                _ => io::ErrorKind::Other,
            },
            _ => io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}

fn initialize(db: &mut Connection, fresh: bool) -> Result<(), DatabaseError> {
    db.busy_timeout(Duration::ZERO)?;
    db.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA synchronous = EXTRA;",
    )?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Exclusive)?;
    let app: i32 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    // Only initialize a file we created. A truncated database must never
    // silently become a new, empty set of bindings.
    if fresh && app == 0 && version == 0 && !tx.prepare("SELECT 1 FROM sqlite_schema")?.exists([])?
    {
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APPLICATION)?;
        tx.pragma_update(None, "user_version", VERSION)?;
    } else if app != APPLICATION || version != VERSION {
        return Err(DatabaseError::Schema { app, version });
    }
    tx.commit()?;
    Ok(())
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn decode(row: &Row<'_>, boot_id: &str, now: Duration) -> Result<LeaseRecord, DatabaseError> {
    let address = Ipv4Addr::from(row.get::<_, u32>(0)?);
    let kind: String = row.get(1)?;
    let mac: Option<[u8; 6]> = row.get(2)?;
    let raw: Option<Vec<u8>> = row.get(3)?;
    let state = match (kind.as_str(), mac) {
        ("bound" | "retired", Some(mac)) => {
            let id = raw
                .as_deref()
                .map(|value| {
                    ClientId::from_bytes(value)
                        .ok_or_else(|| DatabaseError::Invalid("DHCP client identifier"))
                })
                .transpose()?;
            let owner = LeaseOwner { mac, id };
            if kind == "bound" {
                LeaseState::Bound(owner)
            } else {
                LeaseState::Retired(owner)
            }
        }
        ("quarantined", None) if raw.is_none() => LeaseState::Quarantined,
        _ => return Err(DatabaseError::Invalid("lease state")),
    };
    let seconds = row.get::<_, u64>(4)?;
    let saved_boot: String = row.get(5)?;
    let saved_at = row.get::<_, u64>(6)?;
    let age = super::age_on_boot(boot_id, now, &saved_boot, saved_at).unwrap_or_default();
    Ok(LeaseRecord {
        address,
        state,
        remaining: Duration::from_secs(seconds).saturating_sub(age),
    })
}

impl<C: BootClock> LeaseStore for SqliteLeaseStore<C> {
    fn interfaces(&mut self) -> io::Result<Vec<IfaceName>> {
        Ok(self.read_interfaces()?)
    }

    fn load(&mut self, iface: &IfaceName) -> io::Result<Vec<LeaseRecord>> {
        Ok(self.read_rows(iface, self.clock.now()?)?)
    }

    fn commit(&mut self, iface: &IfaceName, batch: LeaseBatch<'_>) -> io::Result<()> {
        let mut changes = batch.changes().peekable();
        if changes.peek().is_none() {
            return Ok(());
        }
        let saved_at = clock::whole_secs_rounded_up(self.clock.now()?);
        Ok(self.write_rows(iface, saved_at, changes)?)
    }
}

impl<C> SqliteLeaseStore<C> {
    fn read_interfaces(&self) -> Result<Vec<IfaceName>, DatabaseError> {
        let mut select = self.db.prepare("SELECT DISTINCT interface FROM leases")?;
        let mut rows = select.query([])?;
        let mut interfaces = Vec::new();
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            interfaces
                .push(IfaceName::parse(&name).ok_or(DatabaseError::Invalid("interface name"))?);
        }
        Ok(interfaces)
    }

    fn read_rows(
        &mut self,
        iface: &IfaceName,
        now: Duration,
    ) -> Result<Vec<LeaseRecord>, DatabaseError> {
        let tx = self.db.transaction()?;
        let mut records = Vec::new();
        {
            let mut select = tx.prepare(
                "SELECT address, state, mac, client_id, remaining, boot_id, saved_at
                 FROM leases WHERE interface = ?1",
            )?;
            let mut rows = select.query([iface.as_str()])?;
            while let Some(row) = rows.next()? {
                records.push(decode(row, &self.boot_id, now)?);
            }
        }
        // Preserve the old remaining time across boots. Subsequent restarts
        // within this boot must age even rows which were never renewed.
        if !self.boot_id.is_empty() {
            tx.execute(
                "UPDATE leases SET boot_id = ?2, saved_at = ?3
                 WHERE interface = ?1 AND boot_id <> ?2",
                params![
                    iface.as_str(),
                    self.boot_id,
                    clock::whole_secs_rounded_up(now)
                ],
            )?;
        }
        tx.commit()?;
        Ok(records)
    }

    fn write_rows(
        &mut self,
        iface: &IfaceName,
        saved_at: u64,
        changes: impl Iterator<Item = LeaseChange>,
    ) -> Result<(), DatabaseError> {
        let tx = self.db.transaction()?;
        {
            let mut put = tx.prepare(UPSERT)?;
            let mut remove =
                tx.prepare("DELETE FROM leases WHERE interface = ?1 AND address = ?2")?;
            for change in changes {
                match change {
                    LeaseChange::Delete(ip) => {
                        remove.execute(params![iface.as_str(), u32::from(ip)])?;
                    }
                    LeaseChange::Upsert(record) => {
                        let (kind, owner) = match &record.state {
                            LeaseState::Bound(owner) => ("bound", Some(owner)),
                            LeaseState::Retired(owner) => ("retired", Some(owner)),
                            LeaseState::Quarantined => ("quarantined", None),
                        };
                        put.execute(params![
                            iface.as_str(),
                            u32::from(record.address),
                            kind,
                            owner.map(|o| o.mac),
                            owner.and_then(|o| o.id.as_ref()).map(ClientId::as_bytes),
                            clock::whole_secs_rounded_up(record.remaining),
                            self.boot_id,
                            saved_at,
                        ])?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }
}

// SPDX-License-Identifier: GPL-3.0-only

//! Per-interface text snapshots, atomically replaced after each change.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{BootClock, IfaceName, LeaseBatch, LeaseRecord, LeaseStore, sqlite};
use crate::dir::Dir;
use crate::server::clock;

/// One `<iface>.leases` file per interface in an exclusively locked directory.
///
/// Each file starts with a `#boot <boot_id> <seconds>` line recording the boot
/// it was saved in and how long that boot had been running. On the first
/// load after a reboot, preserve the saved lifetimes and atomically record
/// the new boot time so subsequent restarts count time from this load.
pub struct FileLeaseStore<C = fn() -> Duration> {
    dir: Dir,
    path: PathBuf,
    boot_id: String,
    boot_time: C,
    buffer: String,
}

impl<C: BootClock> FileLeaseStore<C> {
    /// Store files in the directory `path`, opened now, recording `boot_id`
    /// and the time since boot read from `boot_time`. An empty `boot_id`
    /// disables aging. A second writer or a boot ID containing whitespace
    /// fails to open. Loading malformed or duplicate rows returns an error.
    pub fn open(path: &Path, boot_id: impl Into<String>, boot_time: C) -> io::Result<Self> {
        let boot_id: String = boot_id.into();
        if boot_id.contains(char::is_whitespace) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid boot ID",
            ));
        }
        let dir = Dir::open_exclusive(path).map_err(|e| in_file(path, &e))?;
        match std::fs::symlink_metadata(path.join(sqlite::DATABASE)) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SQLite database found, select the sqlite backend or use a separate directory",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        Ok(Self {
            dir,
            path: path.to_owned(),
            boot_id,
            boot_time,
            buffer: String::new(),
        })
    }
}

impl<C: BootClock> LeaseStore for FileLeaseStore<C> {
    fn interfaces(&self) -> io::Result<Vec<IfaceName>> {
        let mut interfaces = Vec::new();
        for entry in self.dir.entries()? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_bytes().strip_suffix(b".leases") else {
                continue;
            };
            let iface = str::from_utf8(name)
                .ok()
                .and_then(IfaceName::parse)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid lease file name")
                })?;
            interfaces.push(iface);
        }
        Ok(interfaces)
    }

    fn load(&mut self, iface: &IfaceName) -> io::Result<Vec<LeaseRecord>> {
        let name = format!("{iface}.leases");
        let Some(bytes) = self
            .dir
            .read(name.as_ref())
            .map_err(|e| in_file(&self.path.join(&name), &e))?
        else {
            return Ok(Vec::new());
        };
        let now = self.boot_time.now()?;
        let snapshot = super::text::Snapshot::decode(&bytes, &self.boot_id, now)
            .map_err(|e| in_file(&self.path.join(&name), &e))?;
        if snapshot.rebase {
            self.save(iface, now, snapshot.records.iter().copied())?;
        }
        Ok(snapshot.records)
    }

    fn commit(&mut self, iface: &IfaceName, batch: LeaseBatch<'_>) -> io::Result<()> {
        self.save(iface, self.boot_time.now()?, batch.snapshot())
    }
}

impl<C: BootClock> FileLeaseStore<C> {
    fn save(
        &mut self,
        iface: &IfaceName,
        now: Duration,
        records: impl Iterator<Item = LeaseRecord>,
    ) -> io::Result<()> {
        use std::io::Write as _;

        self.buffer.clear();
        for record in records {
            record.append(&mut self.buffer);
        }
        let (name, temp) = (format!("{iface}.leases"), format!(".{iface}.leases.tmp"));
        let header = format!(
            "#boot {} {}\n",
            self.boot_id,
            clock::whole_secs_rounded_up(now)
        );
        // A temporary file left by a crash would block the next save.
        self.dir
            .remove(temp.as_ref())
            .and_then(|()| {
                self.dir
                    .replace(name.as_ref(), temp.as_ref(), FILE_MODE, |file| {
                        file.write_all(header.as_bytes())?;
                        file.write_all(self.buffer.as_bytes())
                    })
            })
            .map_err(|e| in_file(&self.path.join(&name), &e))
    }
}

/// Permissions of saved lease files: readable and writable by the server only.
const FILE_MODE: u32 = 0o600;

/// `e`, naming the file or directory `path` it concerns.
fn in_file(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests;

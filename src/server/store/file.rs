// SPDX-License-Identifier: GPL-3.0-only

//! Per-interface text snapshots, atomically replaced after each change.

use super::{BootClock, IfaceName, LeaseBatch, LeaseRecord, LeaseStore, sqlite};
use crate::dir::Dir;
use crate::server::clock::whole_secs_rounded_up;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One `<iface>.leases` file per interface in an exclusively locked directory.
///
/// Each file starts with a `#boot <boot_id> <seconds>` line recording the boot
/// it was saved in and how long that boot had been running. A file saved
/// earlier in the same boot is aged by the time since; a file from another
/// boot, or without the line, is not aged, since a router without a real-time
/// clock cannot tell how long it was down.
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
        let boot_id = boot_id.into();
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
    fn load(&mut self, iface: &IfaceName) -> io::Result<Vec<LeaseRecord>> {
        let name = format!("{iface}.leases");
        let Some(bytes) = self
            .dir
            .read(name.as_ref())
            .map_err(|e| in_file(&self.path.join(&name), &e))?
        else {
            return Ok(Vec::new());
        };
        LeaseRecord::decode_file(&bytes, &self.boot_id, &self.boot_time)
            .map_err(|e| in_file(&self.path.join(&name), &e))
    }

    fn commit(&mut self, iface: &IfaceName, batch: LeaseBatch<'_>) -> io::Result<()> {
        self.buffer.clear();
        for record in batch.snapshot() {
            record.append(&mut self.buffer);
        }
        self.save(iface)
    }
}

impl<C: BootClock> FileLeaseStore<C> {
    fn save(&self, iface: &IfaceName) -> io::Result<()> {
        let (name, temp) = (format!("{iface}.leases"), format!(".{iface}.leases.tmp"));
        let header = format!(
            "#boot {} {}\n",
            self.boot_id,
            whole_secs_rounded_up(self.boot_time.now()?)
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

// SPDX-License-Identifier: GPL-3.0-only

//! Lease persistence: where each interface's lease table is saved between runs.

use crate::netlink::IfaceName;
use std::io;
use std::time::Duration;
#[cfg(target_os = "linux")]
use {
    crate::dir::Dir,
    crate::server::clock::whole_secs_rounded_up,
    std::io::Write as _,
    std::path::{Path, PathBuf},
};

/// A lease table as it was last saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedLeases {
    /// The table in the format [`Pool::dump_leases`](super::Pool::dump_leases)
    /// writes.
    pub text: String,
    /// Time that has passed since it was saved. Remaining lease times in
    /// `text` are reduced by this much when they are loaded.
    pub age: Duration,
}

/// Saves and loads the lease table of each served interface.
///
/// The server saves a table before it acknowledges a lease that changed it,
/// so [`save`](Self::save) must return only once the table is durable. The
/// default, [`FileLeaseStore`], keeps one file per interface; another
/// implementation can keep the tables elsewhere, such as in a key-value store.
pub trait LeaseStore {
    /// The table last saved for `iface`, or `None` if none was saved.
    ///
    /// # Errors
    ///
    /// Returns an error if a saved table exists but cannot be read.
    fn load(&mut self, iface: &IfaceName) -> io::Result<Option<SavedLeases>>;

    /// Durably replace the table saved for `iface` with `leases`.
    ///
    /// # Errors
    ///
    /// Returns an error if the table may not have been saved.
    fn save(&mut self, iface: &IfaceName, leases: &str) -> io::Result<()>;
}

/// Elapsed time since boot, including suspend. A failed read must not
/// overwrite a good snapshot or allow an uncommitted ACK.
#[cfg(target_os = "linux")]
pub trait BootClock {
    /// # Errors
    /// Returns the underlying clock error.
    fn now(&self) -> io::Result<Duration>;
}

#[cfg(target_os = "linux")]
impl<F: Fn() -> Duration> BootClock for F {
    fn now(&self) -> io::Result<Duration> {
        Ok(self())
    }
}

/// One `<iface>.leases` file per interface in a directory.
///
/// Each file starts with a `#boot <boot_id> <seconds>` line recording the boot
/// it was saved in and how long that boot had been running. A file saved
/// earlier in the same boot is aged by the time since; a file from another
/// boot, or without the line, is not aged, since a router without a real-time
/// clock cannot tell how long it was down.
#[cfg(target_os = "linux")]
pub struct FileLeaseStore<C = fn() -> Duration> {
    dir: Dir,
    path: PathBuf,
    boot_id: String,
    boot_time: C,
}

#[cfg(target_os = "linux")]
impl<C: BootClock> FileLeaseStore<C> {
    /// Store files in the directory `path`, opened now, recording `boot_id`
    /// and the time since boot read from `boot_time`. An empty `boot_id`
    /// disables aging.
    pub fn open(path: &Path, boot_id: impl Into<String>, boot_time: C) -> io::Result<Self> {
        let dir = Dir::open(path).map_err(|e| in_file(path, &e))?;
        Ok(Self {
            dir,
            path: path.to_owned(),
            boot_id: boot_id.into(),
            boot_time,
        })
    }

    /// Decode the table separately from file access. Keep intact records
    /// usable when another line contains a torn or non-UTF-8 write.
    fn decode(&self, bytes: Vec<u8>) -> io::Result<SavedLeases> {
        let text = String::from_utf8(bytes)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
        let age = self.age(&text)?;
        Ok(SavedLeases { text, age })
    }

    /// Time since the table in `text` was saved, if it was saved in this boot.
    fn age(&self, text: &str) -> io::Result<Duration> {
        let mut fields = text.lines().next().unwrap_or_default().split_whitespace();
        if !self.boot_id.is_empty()
            && fields.next() == Some("#boot")
            && fields.next() == Some(self.boot_id.as_str())
            && let Some(saved) = fields.next().and_then(|s| s.parse().ok())
        {
            return Ok(self
                .boot_time
                .now()?
                .saturating_sub(Duration::from_secs(saved)));
        }
        Ok(Duration::ZERO)
    }
}

#[cfg(target_os = "linux")]
impl<C: BootClock> LeaseStore for FileLeaseStore<C> {
    fn load(&mut self, iface: &IfaceName) -> io::Result<Option<SavedLeases>> {
        let name = format!("{iface}.leases");
        let Some(bytes) = self
            .dir
            .read(name.as_ref())
            .map_err(|e| in_file(&self.path.join(&name), &e))?
        else {
            return Ok(None);
        };
        self.decode(bytes).map(Some)
    }

    fn save(&mut self, iface: &IfaceName, leases: &str) -> io::Result<()> {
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
                        file.write_all(leases.as_bytes())
                    })
            })
            .map_err(|e| in_file(&self.path.join(&name), &e))
    }
}

/// Permissions of saved lease files: readable and writable by the server only.
#[cfg(target_os = "linux")]
const FILE_MODE: u32 = 0o600;

/// `e`, naming the file or directory `path` it concerns.
#[cfg(target_os = "linux")]
fn in_file(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

#[cfg(all(test, target_os = "linux"))]
mod tests;

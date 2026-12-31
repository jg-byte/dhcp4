// SPDX-License-Identifier: GPL-3.0-only

//! Files reached through a directory opened once.
//!
//! A [`Dir`] holds a descriptor for a directory. Every later read, write,
//! rename and removal names one file relative to that descriptor, so renaming
//! or replacing the directory's path, or any directory above it, cannot
//! redirect them. Files are opened without following symbolic links, and only
//! regular files are read.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, Dir as DirectoryEntries, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

/// A directory opened once, through which its files are read and written.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
}

impl Dir {
    /// Open the directory `path`. Later access stays in this directory,
    /// whatever `path` names afterwards.
    pub fn open(path: &Path) -> io::Result<Self> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(CWD, path, flags, Mode::empty())?;
        Ok(Self { fd })
    }

    /// Hold a nonblocking advisory lock until this directory is dropped.
    pub(crate) fn open_exclusive(path: &Path) -> io::Result<Self> {
        let dir = Self::open(path)?;
        rustix::fs::flock(&dir.fd, FlockOperation::NonBlockingLockExclusive)?;
        Ok(dir)
    }

    /// Enumerate entries relative to the opened directory, even after a rename.
    pub(crate) fn entries(&self) -> io::Result<DirectoryEntries> {
        Ok(DirectoryEntries::read_from(&self.fd)?)
    }

    /// Open the directory holding `file`, and return it with the file's name.
    pub fn open_parent(file: &Path) -> io::Result<(Self, OsString)> {
        let name = file.file_name().ok_or_else(|| not_a_file_name(file))?;
        let parent = file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Ok((Self::open(parent)?, name.to_owned()))
    }

    /// Whether `self` and `other` are the same directory.
    pub fn is_same(&self, other: &Self) -> io::Result<bool> {
        let (a, b) = (rustix::fs::fstat(&self.fd)?, rustix::fs::fstat(&other.fd)?);
        Ok(a.st_dev == b.st_dev && a.st_ino == b.st_ino)
    }

    /// The contents of the regular file `name`, or `None` if there is none.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `name` is not a file name, `InvalidData` if `name` is
    /// a symbolic link or not a regular file, or the error from reading it.
    pub fn read(&self, name: &OsStr) -> io::Result<Option<Vec<u8>>> {
        use std::io::Read as _;

        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&self.fd, file_name(name)?, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err(not_regular("a symbolic link")),
            Err(e) => return Err(e.into()),
        };
        if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
            return Err(not_regular("not a regular file"));
        }
        let mut bytes = Vec::new();
        File::from(fd).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    /// Replace `name` with a new file with permissions `mode` holding what
    /// `write` writes. Afterwards `name` durably holds either its previous
    /// contents or all of the new ones. The new file is written as `temp`
    /// first, which must not exist.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if either name is not a file name, or the first error
    /// from creating `temp`, from `write`, or from saving the result. On error
    /// before the rename, the previous file remains in place. If syncing the
    /// directory fails after the rename, the new file is visible and its
    /// durability is unknown.
    pub fn replace(
        &self,
        name: &OsStr,
        temp: &OsStr,
        mode: u32,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.publish(name, temp, mode, write)?;
        self.sync()
    }

    /// Make the new file visible. Callers that need to distinguish failure
    /// before and after the rename must call `sync` after success.
    pub(crate) fn publish(
        &self,
        name: &OsStr,
        temp: &OsStr,
        mode: u32,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<()> {
        let (name, temp) = (file_name(name)?, file_name(temp)?);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(rustix::fs::openat(
            &self.fd,
            temp,
            flags,
            Mode::from_raw_mode(mode),
        )?);
        let published = write(&mut file)
            .and_then(|()| file.sync_all())
            .and_then(|()| Ok(rustix::fs::renameat(&self.fd, temp, &self.fd, name)?));
        if published.is_err() {
            let _ = rustix::fs::unlinkat(&self.fd, temp, AtFlags::empty());
        }
        published
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        Ok(rustix::fs::fsync(&self.fd)?)
    }

    /// Remove `name` if it exists. A symbolic link is removed, not followed.
    pub fn remove(&self, name: &OsStr) -> io::Result<()> {
        match rustix::fs::unlinkat(&self.fd, file_name(name)?, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// `name` if it names an entry directly in a directory.
fn file_name(name: &OsStr) -> io::Result<&OsStr> {
    let bytes = name.as_encoded_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(not_a_file_name(name));
    }
    Ok(name)
}

fn not_a_file_name(name: impl AsRef<OsStr>) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is not a file name", name.as_ref().display()),
    )
}

fn not_regular(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

#[cfg(test)]
mod tests;

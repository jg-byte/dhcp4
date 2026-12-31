// SPDX-License-Identifier: GPL-3.0-only

//! How a daemon gives up what it needed to start, before it reads anything
//! from the network. Started as root, it also switches to its service account.

use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::{fs, io};

use rustix::fs::{Access, AtFlags, CWD};
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::{Gid, Uid};
use rustix::thread::{self, CapabilitySet, CapabilitySets};

const PASSWD: &str = "/etc/passwd";
/// Connections waiting to be accepted on a listener made here.
const BACKLOG: i32 = 8;
/// Only the socket's owner (and root) may connect.
const OWNER_CONNECTS: u32 = 0o600;
/// Everyone who can enter the socket's directory may connect.
const ALL_CONNECT: u32 = 0o666;
/// The directory of a listener made by root: everyone may pass through.
const LISTENER_DIR_MODE: u32 = 0o755;
/// Write access for a directory's group or for everyone else.
const OTHERS_WRITE: u32 = 0o022;
/// Any access for users outside a directory's group.
const EVERYONE_ELSE: u32 = 0o007;

/// The user and group a daemon started as root switches to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Account {
    uid: Uid,
    gid: Gid,
}

impl Account {
    /// The local account with user ID `uid`, which must have a group of its
    /// own rather than root's.
    pub(crate) fn find(uid: u32) -> Result<Self, String> {
        let passwd = fs::read_to_string(PASSWD).map_err(|e| format!("reading {PASSWD}: {e}"))?;
        Self::find_in(&passwd, uid)
    }

    fn find_in(passwd: &str, uid: u32) -> Result<Self, String> {
        for line in passwd.lines() {
            // The first four fields are name, password, UID and primary GID.
            let mut fields = line.split(':');
            let account_uid: Option<u32> = fields.nth(2).and_then(|field| field.parse().ok());
            if account_uid != Some(uid) {
                continue;
            }

            // A malformed entry must not fall through to another account with the same UID.
            let gid = fields
                .next()
                .and_then(|field| field.parse().ok())
                .ok_or_else(|| format!("invalid primary GID for user ID {uid} in {PASSWD}"))?;
            return Self::try_new(uid, gid);
        }
        Err(format!("no account with user ID {uid} in {PASSWD}"))
    }

    fn try_new(uid: u32, gid: u32) -> Result<Self, String> {
        if uid == 0 || gid == 0 {
            return Err(format!("the account with user ID {uid} belongs to root"));
        }
        // setresuid and setresgid leave an ID unchanged for (uid_t)-1 or (gid_t)-1.
        if uid == u32::MAX || gid == u32::MAX {
            return Err(format!(
                "invalid service account UID {uid} or GID {gid} in {PASSWD}"
            ));
        }
        Ok(Self {
            uid: Uid::from_raw(uid),
            gid: Gid::from_raw(gid),
        })
    }

    /// Create the directory `path` for this account if it does not exist.
    pub(crate) fn create_dir(self, path: &Path, mode: u32) -> io::Result<()> {
        if create_dir(path, mode)? {
            rustix::fs::chown(path, Some(self.uid), Some(self.gid))?;
        }
        Ok(())
    }

    /// Switch the calling thread to this account for good, keeping only the
    /// capabilities in `kept`.
    pub(crate) fn switch(self, kept: CapabilitySet) -> io::Result<()> {
        let startup = thread::capabilities(None)?.effective.intersection(kept);
        thread::set_thread_groups(&[])?;
        thread::set_thread_res_gid(self.gid, self.gid, self.gid)?;
        thread::set_keep_capabilities(true)?;
        thread::set_thread_res_uid(self.uid, self.uid, self.uid)?;
        thread::set_keep_capabilities(false)?;
        // Switching away from root cleared the effective set. Restore only
        // the startup capabilities retained across the UID change.
        apply_capabilities(startup)
    }
}

/// Create the directory `path` with exactly `mode`, and return whether it was
/// missing.
fn create_dir(path: &Path, mode: u32) -> io::Result<bool> {
    use std::os::unix::fs::DirBuilderExt;

    match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// Fail now, not at the first save, if this process cannot create files in
/// the directory `path`.
pub(crate) fn check_writable(path: &Path) -> io::Result<()> {
    Ok(rustix::fs::accessat(
        CWD,
        path,
        Access::WRITE_OK | Access::EXEC_OK,
        AtFlags::EACCESS,
    )?)
}

/// The directory holding `file`.
pub(crate) fn parent(file: &Path) -> &Path {
    file.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Listen at `path` for the user `peer`. Only this process's user can replace
/// the socket, and only `peer` can reach it: as root by giving `peer` the
/// socket, and otherwise because the directory admits only its group. A socket
/// nobody listens on any more is replaced.
///
/// # Errors
///
/// The directory is not this user's alone, something else is at `path`, another
/// process is listening there, or the kernel refused a step.
pub(crate) fn listen(path: &Path, peer: u32) -> io::Result<OwnedFd> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let dir = parent(path);
    let user = rustix::process::geteuid();
    let (refused, rule) = if user.is_root() {
        create_dir(dir, LISTENER_DIR_MODE)?;
        (OTHERS_WRITE, "only it can write to")
    } else {
        (
            OTHERS_WRITE | EVERYONE_ELSE,
            "only it can write to and only its group can enter",
        )
    };
    let metadata = fs::symlink_metadata(dir)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
    if !metadata.is_dir() || metadata.uid() != user.as_raw() || metadata.mode() & refused != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a directory owned by user ID {}, that {rule}",
                dir.display(),
                user.as_raw()
            ),
        ));
    }
    let address = SocketAddrUnix::new(path)?;
    let open = || {
        net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
    };
    let listener = open()?;
    match rustix::net::bind(&listener, &address) {
        Err(Errno::ADDRINUSE) => {
            let abandoned = fs::symlink_metadata(path)?.file_type().is_socket()
                && rustix::net::connect(open()?, &address) == Err(Errno::CONNREFUSED);
            if !abandoned {
                return Err(Errno::ADDRINUSE.into());
            }
            fs::remove_file(path)?;
            rustix::net::bind(&listener, &address)?;
        }
        result => result?,
    }
    if user.is_root() {
        fs::set_permissions(path, fs::Permissions::from_mode(OWNER_CONNECTS))?;
        std::os::unix::fs::chown(path, Some(peer), None)?;
    } else {
        fs::set_permissions(path, fs::Permissions::from_mode(ALL_CONNECT))?;
    }
    rustix::net::listen(&listener, BACKLOG)?;
    Ok(listener)
}

/// Give up every capability but those in `kept` for good, and set
/// `no_new_privs`, so that starting another program cannot restore them.
///
/// Only the calling thread is changed.
///
/// # Errors
///
/// The kernel refused a change.
pub(crate) fn keep_only(kept: CapabilitySet) -> io::Result<()> {
    // Never enable a capability the launcher left inactive.
    apply_capabilities(thread::capabilities(None)?.effective.intersection(kept))
}

fn apply_capabilities(kept: CapabilitySet) -> io::Result<()> {
    let expected = CapabilitySets {
        effective: kept,
        permitted: kept,
        inheritable: CapabilitySet::empty(),
    };
    thread::clear_ambient_capability_set()?;
    thread::set_capabilities(None, expected)?;
    thread::set_no_new_privs(true)?;
    if thread::capabilities(None)? != expected || !thread::no_new_privs()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "could not verify capabilities and no_new_privs",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

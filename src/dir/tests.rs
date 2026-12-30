// SPDX-License-Identifier: GPL-3.0-only

use std::ffi::OsStr;
use std::io;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

use rustix::fs::{CWD, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::Dir;

const MODE: u32 = 0o600;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("dhcp4-dir-{label}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn name(s: &str) -> &OsStr {
    OsStr::new(s)
}

fn put(dir: &Dir, file: &str, contents: &[u8]) -> io::Result<()> {
    dir.replace(name(file), name(".tmp"), MODE, |f| f.write_all(contents))
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn replaces_files_atomically_with_the_requested_mode() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = TempDir::new("replace");
    let dir = Dir::open(&root.0).unwrap();
    assert_eq!(dir.read(name("f")).unwrap(), None);
    put(&dir, "f", b"one").unwrap();
    put(&dir, "f", b"two").unwrap();
    assert_eq!(dir.read(name("f")).unwrap().as_deref(), Some(&b"two"[..]));
    let mode = std::fs::metadata(root.0.join("f"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, MODE);
    assert!(!root.0.join(".tmp").exists());

    dir.remove(name("f")).unwrap();
    dir.remove(name("f")).unwrap();
    assert_eq!(dir.read(name("f")).unwrap(), None);
}

#[test]
fn failed_write_preserves_the_previous_file_and_cleans_up() {
    let root = TempDir::new("interrupted");
    let dir = Dir::open(&root.0).unwrap();
    std::fs::write(root.0.join("f"), b"original").unwrap();
    let failed = dir.replace(name("f"), name(".tmp"), MODE, |f| {
        f.write_all(b"partial")?;
        Err(io::Error::other("interrupted"))
    });
    assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::Other);
    assert_eq!(std::fs::read(root.0.join("f")).unwrap(), b"original");
    assert!(!root.0.join(".tmp").exists());
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Linux O_PATH descriptors")]
fn directory_sync_failure_is_reported_after_publication() {
    let root = TempDir::new("unsynced");
    // An O_PATH descriptor supports openat and renameat but cannot be synced.
    let dir = Dir {
        fd: rustix::fs::openat(
            CWD,
            &root.0,
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap(),
    };
    std::fs::write(root.0.join("f"), b"old").unwrap();
    let error = put(&dir, "f", b"new").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(Errno::BADF.raw_os_error()));
    assert_eq!(std::fs::read(root.0.join("f")).unwrap(), b"new");
    assert!(!root.0.join(".tmp").exists());
}

/// Renaming the directory, or putting another directory at its path, does
/// not move later reads and writes.
#[test]
#[cfg_attr(miri, ignore = "Miri does not support directory fsync")]
fn access_stays_in_the_directory_that_was_opened() {
    let root = TempDir::new("moved");
    let (original, moved) = (root.0.join("a"), root.0.join("b"));
    std::fs::create_dir(&original).unwrap();
    let dir = Dir::open(&original).unwrap();
    std::fs::rename(&original, &moved).unwrap();
    std::fs::create_dir(&original).unwrap();
    std::fs::write(original.join("f"), b"impostor").unwrap();

    put(&dir, "f", b"kept").unwrap();
    assert_eq!(std::fs::read(moved.join("f")).unwrap(), b"kept");
    assert_eq!(std::fs::read(original.join("f")).unwrap(), b"impostor");
    assert_eq!(dir.read(name("f")).unwrap().as_deref(), Some(&b"kept"[..]));

    let other = Dir::open(&original).unwrap();
    assert!(!dir.is_same(&other).unwrap());
    assert!(dir.is_same(&Dir::open(&moved).unwrap()).unwrap());
}

/// A symbolic link or special file at a name is neither followed nor read,
/// and a write never goes through a link placed at the temporary name.
#[test]
#[cfg_attr(miri, ignore = "Miri does not support openat with O_NONBLOCK or FIFOs")]
fn links_and_special_files_are_refused() {
    let root = TempDir::new("links");
    let dir = Dir::open(&root.0).unwrap();
    let outside = root.0.join("outside");
    std::fs::write(&outside, b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, root.0.join("link")).unwrap();
    let err = dir.read(name("link")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");

    std::os::unix::fs::symlink(&outside, root.0.join(".tmp")).unwrap();
    assert!(put(&dir, "f", b"redirected").is_err());
    assert_eq!(std::fs::read(&outside).unwrap(), b"secret");

    rustix::fs::mknodat(
        rustix::fs::CWD,
        root.0.join("fifo"),
        FileType::Fifo,
        Mode::from_raw_mode(MODE),
        0,
    )
    .unwrap();
    let err = dir.read(name("fifo")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");

    dir.remove(name("link")).unwrap();
    assert_eq!(std::fs::read(&outside).unwrap(), b"secret");
}

#[test]
fn names_must_be_single_entries() {
    let root = TempDir::new("names");
    let dir = Dir::open(&root.0).unwrap();
    for bad in ["", ".", "..", "a/b", "/f"] {
        let err = dir.read(name(bad)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        assert_eq!(
            dir.remove(name(bad)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            put(&dir, bad, b"").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let (parent, file) = Dir::open_parent(&root.0.join("f")).unwrap();
    assert!(parent.is_same(&dir).unwrap());
    assert_eq!(file, "f");
    assert_eq!(
        Dir::open_parent(Path::new("/")).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

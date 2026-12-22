// SPDX-License-Identifier: GPL-3.0-only

//! dhcp4c persistence and Linux event loop.

use crate::lease::{LeaseDeadline, Mtu, PrefixLen, UnicastIpv4};
use crate::netlink::IfIndex;
use std::ffi::OsString;
use std::io::{self, Write as _};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use crate::dir::Dir;

/// A file reached through its directory, which is opened once, so later
/// access cannot be redirected by changes to the path above the file.
struct DirFile {
    dir: Dir,
    name: OsString,
    path: PathBuf,
}

impl DirFile {
    /// Open the directory holding `path`.
    fn open(path: &Path) -> io::Result<Self> {
        let (dir, name) = Dir::open_parent(path)?;
        Ok(Self {
            dir,
            name,
            path: path.to_owned(),
        })
    }

    /// The file's name with `suffix` appended, in the same directory.
    fn sibling(&self, suffix: &str) -> OsString {
        let mut name = self.name.clone();
        name.push(suffix);
        name
    }

    /// Whether `other` is this file or its temporary file.
    fn collides_with(&self, other: &Self) -> io::Result<bool> {
        Ok(self.dir.is_same(&other.dir)?
            && (other.name == self.name || other.name == self.sibling(TEMP_SUFFIX)))
    }

    fn remove(&self) -> io::Result<()> {
        self.dir.remove(&self.name)
    }
}

/// Suffix of the temporary file a recovery record is written to.
const TEMP_SUFFIX: &str = ".tmp";

/// Permissions files are created with: readable and writable by the client.
const PRIVATE_MODE: u32 = 0o600;

/// Permissions of the published lease file once written: readable by
/// everyone, changed only by replacing it.
const LEASE_FILE_MODE: u32 = 0o444;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecoveryRecord {
    ifindex: IfIndex,
    ip: UnicastIpv4,
    prefix: PrefixLen,
    gateway: Option<UnicastIpv4>,
    mtu: Option<Mtu>,
    /// The default route's metric, which identifies it as this client's.
    metric: NonZeroU32,
}

fn parse_recovery_record(record: &str) -> io::Result<RecoveryRecord> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid WAN recovery record");
    let mut fields = record.split_whitespace();
    let ifindex: IfIndex = fields
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let ip = fields
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let prefix_raw: u8 = fields
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let prefix = PrefixLen::new(prefix_raw).ok_or_else(invalid)?;
    let gateway: Option<UnicastIpv4> = match fields.next() {
        Some("-") => None,
        Some(s) => Some(s.parse().map_err(|_| invalid())?),
        None => return Err(invalid()),
    };
    let mtu = match fields.next() {
        Some("-") => None,
        Some(s) => Some(s.parse().map_err(|_| invalid())?),
        None => return Err(invalid()),
    };
    let metric = fields
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    if fields.next().is_some() {
        return Err(invalid());
    }
    Ok(RecoveryRecord {
        ifindex,
        ip,
        prefix,
        gateway,
        mtu,
        metric,
    })
}

/// A restart can already see the replacement, even though its durability
/// is uncertain. Rolling back the network must also restore the record.
#[derive(Debug, thiserror::Error)]
#[error("recovery record renamed but directory sync failed: {0}")]
struct RecordSyncError(#[source] io::Error);

fn write_recovery_record_atomic(file: &DirFile, record: RecoveryRecord) -> io::Result<()> {
    let gw = record
        .gateway
        .map_or_else(|| "-".into(), |ip| ip.to_string());
    let mtu = record
        .mtu
        .map_or_else(|| "-".into(), |m| m.get().to_string());
    let content = format!(
        "{} {} {} {gw} {mtu} {}\n",
        record.ifindex,
        record.ip,
        record.prefix.get(),
        record.metric
    );
    let temp = file.sibling(TEMP_SUFFIX);
    // A temporary file left by a crash would block the next write.
    file.dir.remove(&temp)?;
    file.dir.publish(&file.name, &temp, PRIVATE_MODE, |out| {
        out.write_all(content.as_bytes())
    })?;
    file.dir
        .sync()
        .map_err(|e| io::Error::new(e.kind(), RecordSyncError(e)))
}

fn load_recovery_record(file: &DirFile) -> io::Result<Option<RecoveryRecord>> {
    let Some(bytes) = file.dir.read(&file.name)? else {
        return Ok(None);
    };
    let record = String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))?;
    parse_recovery_record(&record).map(Some)
}

fn load_or_discard_corrupt_recovery_record(file: &DirFile) -> io::Result<Option<RecoveryRecord>> {
    match load_recovery_record(file) {
        Ok(rec) => Ok(rec),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            eprintln!(
                "dhcp4c: ignoring corrupt state file {}: {e}",
                file.path.display()
            );
            file.remove()?;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MtuOverride {
    active: Mtu,
    restore: Mtu,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AppliedLease {
    expires_at: LeaseDeadline,
    ip: UnicastIpv4,
    prefix_len: PrefixLen,
    gateway: Option<UnicastIpv4>,
    mtu: Option<MtuOverride>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Save(AppliedLease, Option<Mtu>),
    Clear(AppliedLease),
    Install(AppliedLease, Option<Mtu>),
}

/// Preserve the old state machine, timers and recovery data until every step
/// succeeds. Netlink's install operation undoes its own partially added state;
/// a step that may have left part of its change ([`left_partial`]) is fatal,
/// since restoring the old lease over it could keep both, and the next start
/// removes whatever carries the client's marks.
///
/// [`left_partial`]: crate::netlink::left_partial
fn update_network(
    previous: Option<AppliedLease>,
    next: AppliedLease,
    mut change: impl FnMut(Change) -> io::Result<()>,
    live: impl Fn() -> bool,
) -> io::Result<bool> {
    let Some(old) = previous else {
        change(Change::Save(next, next.mtu.map(|m| m.restore)))?;
        change(Change::Install(next, next.mtu.map(|m| m.active)))?;
        return Ok(true);
    };
    let replace = (old.ip, old.prefix_len, old.gateway) != (next.ip, next.prefix_len, next.gateway);
    if !replace && old.mtu == next.mtu {
        // A renewal must refresh the kernel lifetime and repair any lost route
        // before we advertise the ACK to the health check.
        if let Err(e) = change(Change::Install(next, next.mtu.map(|m| m.active))) {
            if crate::netlink::left_partial(&e) {
                return Err(e);
            }
            eprintln!("dhcp4c: refreshing lease: {e}");
            return Ok(false);
        }
        if let Err(e) = change(Change::Save(next, next.mtu.map(|m| m.restore))) {
            // The previous record still describes the live configuration.
            eprintln!("dhcp4c: refreshing unchanged lease record: {e}");
        }
        return Ok(true);
    }
    let baseline = old.mtu.or(next.mtu).map(|m| m.restore);
    let target = next.mtu.map(|m| m.active).or(baseline);
    let mut published = false;
    let result = (|| {
        if replace {
            change(Change::Clear(old))?;
        }
        change(Change::Save(next, baseline))?;
        published = true;
        change(Change::Install(next, target))
    })();
    if let Err(error) = result {
        if crate::netlink::left_partial(&error) {
            return Err(error);
        }
        eprintln!("dhcp4c: renewal failed: {error}");
        if !live() {
            return Ok(false);
        }
        let previous_mtu = old.mtu.map(|m| m.active).or(baseline);
        let restore = if replace {
            change(Change::Install(old, previous_mtu))
        } else {
            // An unchanged failure of an in-place refresh left the old MTU
            // and lifetime intact. A partial failure returned above.
            Ok(())
        };
        // Only a failure before rename leaves the old record intact.
        if let Some(cause) = error.get_ref() {
            published |= cause.is::<RecordSyncError>();
        }
        let record = if published {
            change(Change::Save(old, old.mtu.map(|m| m.restore)))
        } else {
            Ok(())
        };
        restore.and(record).map_err(|e| {
            io::Error::other(format!("restoring previous lease after {error}: {e}"))
        })?;
        return Ok(false);
    }
    Ok(true)
}

#[derive(Default)]
struct Resolver {
    servers: Vec<std::net::Ipv4Addr>,
    domain: Option<String>,
}

impl Resolver {
    fn merge(&mut self, options: crate::wire::ResolverOptions<'_>) {
        if options.has_dns() {
            self.servers = options.dns_servers().collect();
        }
        if let Some(domain) = options.domain {
            self.domain = Some(domain.into());
        }
    }

    fn publish(
        &self,
        file: &DirFile,
        iface: &crate::netlink::IfaceName,
        lease: crate::lease::Lease,
        remaining: u64,
    ) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};
        static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let json = serde_json::json!({
            "iface": iface.as_str(), "ip":lease.ip.get(), "prefixLength":lease.prefix_len.get(),
            "gateway":lease.gateway.map(UnicastIpv4::get), "mtu":lease.mtu.map(Mtu::get),
            "serverId":lease.server_id.get(), "leaseSeconds":lease.timers.lease_secs(),
            "t1Seconds":lease.timers.t1_secs(), "t2Seconds":lease.timers.t2_secs(),
            "expiresAt": now.saturating_add(remaining), "dnsServers":self.servers, "domain":self.domain
        });
        // Never unlink a pre-existing sibling. A crash may leave a stale
        // temporary file, even if the restarted service reuses this PID.
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp = file.sibling(&format!(".{}.{seq}.{nonce}.tmp", std::process::id()));
        file.dir.replace(&file.name, &temp, PRIVATE_MODE, |out| {
            serde_json::to_writer(&mut *out, &json)?;
            out.write_all(b"\n")?;
            out.set_permissions(std::fs::Permissions::from_mode(LEASE_FILE_MODE))
        })
    }
}

mod linux;

pub use linux::run_with;

/// Run from process arguments. Library callers can use [`run_with`] directly.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    match crate::cli::client_service()? {
        Some((options, identity)) => linux::run_as(&options, identity),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;

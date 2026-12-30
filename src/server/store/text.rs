// SPDX-License-Identifier: GPL-3.0-only

//! Text codec shared by the file backend and single-pool import/export.

use std::num::NonZeroU64;
use std::time::Duration;

use super::{LeaseOwner, LeaseRecord, LeaseState};
use crate::server::clock;
use crate::wire::{self, ClientId};

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
pub(super) struct Snapshot {
    pub(super) records: Vec<LeaseRecord>,
    pub(super) rebase: bool,
}

#[cfg(any(target_os = "linux", test))]
impl Snapshot {
    /// A damaged row may be the only record of an active grant. Reject the
    /// whole file before restoring anything. Standalone imports can still
    /// recover individual valid rows with parse_snapshot.
    pub(super) fn decode(bytes: &[u8], boot_id: &str, now: Duration) -> std::io::Result<Self> {
        use std::io::Error;
        use std::io::ErrorKind::InvalidData;
        let text = std::str::from_utf8(bytes).map_err(|e| Error::new(InvalidData, e))?;
        if text.trim().is_empty() {
            return Err(Error::new(InvalidData, "empty lease file"));
        }
        let mut age = None;
        let mut rows = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let lines = text.lines().enumerate();
        for (i, line) in lines {
            let invalid = || Error::new(InvalidData, format!("invalid lease file line {}", i + 1));
            if i == 0
                && let Some(header) = line.strip_prefix("#boot ")
            {
                // An empty boot ID is encoded as two adjacent spaces.
                let (id, seconds) = header.split_once(' ').ok_or_else(invalid)?;
                let saved = seconds.parse().map_err(|_| invalid())?;
                age = super::age_on_boot(boot_id, now, id, saved);
            } else if !line.trim().is_empty() {
                let record =
                    LeaseRecord::parse(line, age.unwrap_or_default()).ok_or_else(invalid)?;
                if !seen.insert(record.address) {
                    return Err(invalid());
                }
                rows.push(record);
            }
        }
        Ok(Self {
            rebase: !boot_id.is_empty() && age.is_none() && !rows.is_empty(),
            records: rows,
        })
    }
}

impl LeaseRecord {
    pub(in crate::server) fn parse_snapshot(
        text: &str,
        age: Duration,
    ) -> impl Iterator<Item = Self> + '_ {
        text.lines().filter_map(move |line| Self::parse(line, age))
    }

    fn parse(line: &str, age: Duration) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let owner = fields.next()?;
        let ip = fields.next()?.parse().ok()?;
        let seconds: NonZeroU64 = fields.next()?.parse().ok()?;
        let client = if owner == "declined" {
            None
        } else {
            let mac = wire::parse_mac(owner).ok()?;
            let id = match fields.next() {
                Some(hex) => Some(ClientId::from_hex(hex)?),
                None => None,
            };
            Some(LeaseOwner { mac, id })
        };
        if fields.next().is_some() {
            return None;
        }
        let remaining = Duration::from_secs(seconds.get()).saturating_sub(age);
        Some(Self {
            address: ip,
            remaining,
            state: client.map_or(LeaseState::Quarantined, LeaseState::Bound),
        })
    }

    pub(in crate::server) fn append(&self, out: &mut String) {
        use std::fmt::Write as _;
        let ip = self.address;
        let remaining = clock::whole_secs_rounded_up(self.remaining);
        if remaining == 0 {
            return;
        }
        let Some(client) = self.state.owner() else {
            let _ = writeln!(out, "declined {ip} {remaining}");
            return;
        };
        let mac = client.mac;
        let _ = write!(
            out,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {ip} {remaining}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        if let Some(id) = &client.id {
            out.push(' ');
            for byte in id.as_bytes() {
                let _ = write!(out, "{byte:02x}");
            }
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod tests;

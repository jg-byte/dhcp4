// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::netlink::IfaceName;
use crate::server::LeaseOwner;

/// Only timestamps from the same known boot are comparable. A clock
/// earlier than the rounded save time gives zero elapsed time.
pub(super) fn age_on_boot(
    boot_id: &str,
    now: Duration,
    saved_boot: &str,
    saved_at: u64,
) -> Option<Duration> {
    (!boot_id.is_empty() && boot_id == saved_boot)
        .then(|| now.saturating_sub(Duration::from_secs(saved_at)))
}

/// Durable states. Offers and in-flight probes are local to a running server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    /// A client may renew this binding.
    Bound(LeaseOwner),
    /// A previous grant still blocks reuse after a change in policy.
    Retired(LeaseOwner),
    /// A decline or an address conflict blocks reuse.
    Quarantined,
}

impl LeaseState {
    pub(in crate::server) fn owner(&self) -> Option<&LeaseOwner> {
        match self {
            Self::Bound(owner) | Self::Retired(owner) => Some(owner),
            Self::Quarantined => None,
        }
    }
}

/// One durable claim. The key is the interface together with the address.
/// Each row has its own remaining lifetime, measured at load or commit time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseRecord {
    /// IPv4 address held by the claim.
    pub address: Ipv4Addr,
    /// Time until safe reuse. Zero on load requests cleanup of an expired row.
    pub remaining: Duration,
    /// Binding or conflict that holds the address.
    pub state: LeaseState,
}

/// Final state of a changed address. Both operations are idempotent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "stream a single inline client ID without a heap allocation"
)]
pub enum LeaseChange {
    /// Insert or replace the record at this address.
    Upsert(LeaseRecord),
    /// Remove any record at this address, including an expired lease.
    Delete(Ipv4Addr),
}

/// Two lazy views of the same commit. Consume the one the backend needs.
/// No snapshot is materialized for stores that apply individual changes.
// Borrow the two iterators so LeaseStore stays dyn-compatible. Backends
// choose one view without allocating a snapshot or exposing the allocator's types.
pub struct LeaseBatch<'batch> {
    pub(in crate::server) changes: &'batch mut dyn Iterator<Item = LeaseChange>,
    pub(in crate::server) snapshot: &'batch mut dyn Iterator<Item = LeaseRecord>,
}

impl<'batch> LeaseBatch<'batch> {
    /// One operation per address changed since the last successful commit.
    pub fn changes(self) -> impl Iterator<Item = LeaseChange> + 'batch {
        self.changes
    }

    /// All live claims for one interface, including retired and withdrawn grants.
    pub fn snapshot(self) -> impl Iterator<Item = LeaseRecord> + 'batch {
        self.snapshot
    }
}

/// Storage for a single authoritative server. The server serializes calls
/// and keeps its own in-memory allocator. A backend owns its encoding,
/// transactions, and the clock used to age its persisted rows. It must
/// prevent independent allocators from concurrently serving the same data.
pub trait LeaseStore {
    /// List all interfaces with saved records, including those no longer
    /// configured. The server calls this once at startup to schedule expiry.
    /// Empty snapshots may also be listed. Return an error if the listing fails.
    fn interfaces(&mut self) -> io::Result<Vec<IfaceName>>;

    /// Load the last committed claims for this interface, or an empty collection
    /// for a new interface. Age each row only by elapsed time known to have
    /// passed. A read failure aborts startup.
    fn load(&mut self, iface: &IfaceName) -> io::Result<Vec<LeaseRecord>>;

    /// Atomically apply all changes or replace the complete interface snapshot.
    /// Return success only after the commit is durable. Until then the server
    /// keeps the previous leases visible and pauses replies on this interface.
    /// A retry includes every unconfirmed address, even if the previous write
    /// may have succeeded. Apply it idempotently. Lifetimes continue to age,
    /// expired records become deletes and outstanding probes can add conflicts.
    fn commit(&mut self, iface: &IfaceName, batch: LeaseBatch<'_>) -> io::Result<()>;
}

/// Elapsed time since boot, including suspend. A failed read must not
/// overwrite a good snapshot or allow an uncommitted ACK.
pub trait BootClock {
    /// # Errors
    /// Returns the underlying clock error.
    fn now(&self) -> io::Result<Duration>;
}

impl<F: Fn() -> Duration> BootClock for F {
    fn now(&self) -> io::Result<Duration> {
        Ok(self())
    }
}

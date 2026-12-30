// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 server (RFC 2131).
//!
//! Use [`Server`] to coordinate interfaces, pools, probes and durable replies.
//! [`Pool`] is the lower-level, in-memory allocator for a single subnet.
//!
//! * **Configuration**: optional router (Option 3), DNS (Option 6),
//!   NTP (Option 42), domain name (Option 15), MTU (Option 26), and static
//!   MAC -> IP reservations.
//! * **Lease table**: allocated once, for at most [`MAX_POOL_SIZE`] addresses.
//! * **Offers**: an offered address is held for its client for [`OFFER_HOLD`].
//! * **Conflict probing** (optional): a fresh address is held while a separate
//!   helper process ARP-probes it, and offered only if no other host answers.
//!   See [`Pool::handle_probed`].
//! * **`DHCPDECLINE` quarantine** (RFC 2131 Section 4.3.3, 600s): a declined
//!   address is not offered again until it ends.
//! * **Rate limiting** runs once per request through a pool's [`RateLimiter`].
//!   The default [`LocalRateLimiter`] limits traffic by MAC bucket and across the whole pool.
//! * **Saved leases**: the server saves a changed lease table to a
//!   [`LeaseStore`] before acknowledging the lease.
#![cfg_attr(
    target_os = "linux",
    doc = "  Persistent servers default to [`SqliteLeaseStore`]. [`FileLeaseStore`] keeps one snapshot per interface."
)]

#[cfg(any(target_os = "linux", test))]
pub(crate) mod activation;
mod allocation;
mod clock;
mod network;
mod persistence;
mod pool;
mod pool_config;
mod protocol;
pub mod rate_limit;
mod reservations;
pub mod runner;
mod spec;
mod store;
mod transaction;

use clock::Lifetime;
pub use clock::MonoTime;
use network::AuthorizedRelay;
pub use network::{ClientSubnet, ServerIdentifier};
pub use pool::{
    Action, AddressState, AddressView, AllocationStats, Assign, DECLINE_QUARANTINE, LeaseOwner,
    OFFER_HOLD, Origin, PROBE_HOLD, PendingOffer, Pool, PoolId, ProbeId, ProbeOutcome, ReplyTarget,
};
use pool::{
    Allocation, Binding, Client, Decision, Lease, LeaseEvent, Probe, Reply, ReplyDecision, Slot,
};
pub use pool_config::{
    DEFAULT_RELAY_HOPS, MAX_POOL_SIZE, MAX_RELAY_HOPS, PoolConfig, PoolError, Relay,
};
pub use rate_limit::{
    DEFAULT_GCRA, DEFAULT_PER_MAC_GCRA, Gcra, LocalRateLimiter, PerMacGcra, RateLimiter,
};
pub use reservations::{Reservation, ReservationError};
pub use runner::{ProbeRequest, ReplyDatagram, Server, ServerAction};
pub(crate) use spec::PoolSpec;
pub use spec::{default_pool_range, parse_pool_spec};
#[cfg(target_os = "linux")]
pub use store::FileLeaseStore;
pub use store::{
    BootClock, LeaseBatch, LeaseChange, LeaseRecord, LeaseState, LeaseStore, SqliteLeaseStore,
};

pub use crate::netlink::{IfaceName, InvalidIfaceName, MAX_IFACE_NAME_LEN, is_valid_iface_name};

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

// SPDX-License-Identifier: GPL-3.0-only

//! Typed persistence contract for the server's in-memory allocator.

#[cfg(target_os = "linux")]
mod file;
mod lease_store;
mod sqlite;
mod text;

#[cfg(target_os = "linux")]
pub use file::FileLeaseStore;
use lease_store::age_on_boot;
pub use lease_store::{BootClock, LeaseBatch, LeaseChange, LeaseRecord, LeaseState, LeaseStore};
pub use sqlite::SqliteLeaseStore;

use super::LeaseOwner;
use crate::netlink::IfaceName;

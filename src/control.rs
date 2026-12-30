// SPDX-License-Identifier: GPL-3.0-only

//! The management protocol between `dhcp4d` and `dhcp4ctl`.
//!
//! Reservation reloads use a two-byte header, [2, 1], followed by the
//! reservation JSON document. The reply is JSON. Read-only queries use
//! the fixed-size version 1 format below.
//!
//! Each request and each response is one `SOCK_SEQPACKET` message, so the
//! kernel keeps their boundaries. Requests have one fixed layout; responses a
//! fixed header and fixed-size records. Decoding is strict: a message is
//! accepted only if encoding what was decoded gives back exactly its bytes,
//! so every unused byte must be zero and every value canonical.
//!
//! What it answers follows RFC 4388 (Leasequery): an address is unknown to
//! the server, managed with no lease, or leased (active). Here a managed
//! address also says what it is doing ([`AddressState`](crate::server::AddressState)). Hardware addresses
//! of bound clients are also available via the scoped inventory query.
//! Only privileged peers can see raw client identifiers on ordinary queries.
//!
//! Request (`REQUEST_LEN` bytes, unused fields zero):
//!
//! | Offset | Size | Field |
//! | ------ | ---- | ----- |
//! | 0      | 1    | version, [`VERSION`] |
//! | 1      | 1    | kind: 1 status, 2 statistics, 3 pools, 4 lease, 5 leases, 6 inventory, 7 named inventory, 8 pool statistics |
//! | 4      | 4    | cursor (pools, leases, inventory, pool statistics), big-endian |
//! | 8      | 1    | lease: query 1 address, 2 hardware, 3 client; leases: state set |
//! | 9      | 1    | leases: 1 for reserved addresses only |
//! | 10     | 16   | interface: length, then name |
//! | 26     | 4    | lease by address: the address |
//! | 30     | 6    | lease by hardware: the address |
//! | 36     | 256  | lease by client: length, then identifier |
//!
//! Response header (16 bytes), then `count` records:
//!
//! | Offset | Size | Field |
//! | ------ | ---- | ----- |
//! | 0      | 1    | version |
//! | 1      | 1    | kind: 0x81 status, 0x82 statistics, 0x83 pools, 0x84 leases, 0x85 pool statistics, 0xff refusal |
//! | 2      | 1    | refusal: 1 malformed, 2 version, 3 forbidden, 4 unmanaged, 5 no such interface |
//! | 3      | 1    | flags: 1 identities withheld, 2 more pages |
//! | 4      | 2    | count |
//! | 8      | 4    | next page's cursor, if more |

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{query, run};

mod json;
mod protocol;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod reload;

pub use json::to_json;

pub use protocol::{
    Counts, DecodeError, Filter, Lease, MAX_RESPONSE_LEN, PAGE_LEN, Page, Pool, PoolStatistics,
    Probing, Query, REQUEST_LEN, Refusal, Request, Response, Saving, States, Statistics, Status,
    VERSION, follow,
};

pub(crate) use protocol::DEFAULT_SOCKET;

#[cfg(test)]
mod tests;

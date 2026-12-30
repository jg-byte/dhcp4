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
//! address also says what it is doing ([`AddressState`]). Hardware addresses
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

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use zerocopy::byteorder::big_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::netlink::IfaceName;
use crate::server::AddressState;
use crate::wire::{ClientId, Hostname, UnicastMac};

/// Where `dhcp4d` listens for `dhcp4ctl` when it makes the listener itself.
pub(crate) const DEFAULT_SOCKET: &str = "/run/dhcp4d/control";

/// Version of the fixed-size query protocol.
pub const VERSION: u8 = 1;
/// Length of each version 1 query.
pub const REQUEST_LEN: usize = 292;
/// The most records in one page.
pub const PAGE_LEN: usize = 64;
const HEADER_LEN: usize = 16;
const IFACE_LEN: usize = 16;
const CLIENT_ID_LEN: usize = 1 + ClientId::MAX_LEN;
const STATUS_LEN: usize = 24;
const STATISTICS_LEN: usize = 8 * 12;
const POOL_LEN: usize = 44;
const POOL_STATS_LEN: usize = 48;
const LEASE_LEN: usize = 296;
/// The longest response: a full page of leases.
pub const MAX_RESPONSE_LEN: usize = HEADER_LEN + PAGE_LEN * LEASE_LEN;

/// A query from `dhcp4ctl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "a client identifier is carried inline, as in the fixed-size message"
)]
pub enum Request {
    /// What the server is and how it is doing.
    Status,
    /// Counts since the server started.
    Statistics,
    /// Allocation counters and available capacity per pool.
    PoolStatistics {
        /// Where the page starts.
        cursor: u32,
    },
    /// Pools from `cursor`.
    Pools {
        /// Where the page starts: 0, or the previous page's `next`.
        cursor: u32,
    },
    /// Bound addresses and quarantines. Never includes client IDs or reservation owners.
    Inventory {
        /// Where the page starts: 0, or the previous page's `next`.
        cursor: u32,
    },
    /// Inventory including any retained Option 12 labels.
    NamedInventory {
        /// Where the page starts.
        cursor: u32,
    },
    /// The leases one query names.
    Lease(Query),
    /// Addresses `filter` selects, from `cursor`.
    Leases {
        /// Which addresses to list.
        filter: Filter,
        /// Where the page starts: 0, or the previous page's `next`.
        cursor: u32,
    },
}

/// What a lease query names (RFC 4388 Section 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "a client identifier is carried inline, as in the fixed-size message"
)]
pub enum Query {
    /// The address on an interface.
    Address(IfaceName, Ipv4Addr),
    /// Every lease of a hardware address, at most one per pool.
    Hardware([u8; 6]),
    /// Every lease of a client identifier, at most one per pool.
    Client(ClientId),
}

/// Which addresses a page of leases lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter {
    /// Only addresses in one of these states.
    pub states: States,
    /// Only addresses reserved for a client.
    pub reserved: bool,
    /// Only this interface's pools.
    pub iface: Option<IfaceName>,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            states: States::ALL,
            reserved: false,
            iface: None,
        }
    }
}

/// A set of address states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct States(u8);

impl States {
    /// Every state.
    pub const ALL: Self = Self(0b1_1111);
    /// No state.
    pub const NONE: Self = Self(0);

    /// This set with `state` added.
    #[must_use]
    pub fn with(self, state: AddressState) -> Self {
        Self(self.0 | bit(state))
    }

    /// Whether `state` is in the set.
    #[must_use]
    pub fn contains(self, state: AddressState) -> bool {
        self.0 & bit(state) != 0
    }
}

fn bit(state: AddressState) -> u8 {
    1 << (state_code(state) - 1)
}

fn state_code(state: AddressState) -> u8 {
    match state {
        AddressState::Free => 1,
        AddressState::Probing => 2,
        AddressState::Offered => 3,
        AddressState::Bound => 4,
        AddressState::Quarantined => 5,
    }
}

fn state_from(code: u8) -> Option<AddressState> {
    Some(match code {
        1 => AddressState::Free,
        2 => AddressState::Probing,
        3 => AddressState::Offered,
        4 => AddressState::Bound,
        5 => AddressState::Quarantined,
        _ => return None,
    })
}

/// An answer from `dhcp4d`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// Answer to [`Request::Status`].
    Status(Status),
    /// Answer to [`Request::Statistics`].
    Statistics(Statistics),
    /// Answer to [`Request::PoolStatistics`].
    PoolStatistics(Page<PoolStatistics>),
    /// Answer to [`Request::Pools`].
    Pools(Page<Pool>),
    /// Answer to the requests that list leases.
    Leases(Page<Lease>),
    /// The request was not answered.
    Refused(Refusal),
}

/// Some of the records an answer has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<T> {
    /// The records on this page.
    pub items: Vec<T>,
    /// The cursor for the next page, if there is one.
    pub next: Option<u32>,
    /// Client identities are restricted. Inventory may still include the bound MAC.
    pub withheld: bool,
}

/// What the server is and how it is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// The server's release: major, minor, patch.
    pub version: [u16; 3],
    /// Time since the server started.
    pub uptime: Duration,
    /// Number of interfaces served.
    pub interfaces: u16,
    /// Number of pools.
    pub pools: u16,
    /// State of conflict probing.
    pub probing: Probing,
    /// State of lease saving.
    pub saving: Saving,
}

/// Whether fresh addresses are probed for conflicts before they are offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probing {
    /// Not configured.
    Off,
    /// Through the ARP helper, which is connected.
    Ready,
    /// The helper is gone: no new address is offered, bindings still renew.
    HelperLost,
}

/// Whether leases are saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saving {
    /// Not configured: leases are held in memory only.
    Off,
    /// The latest saves succeeded.
    Ok,
    /// The latest save failed on some interface.
    Failing,
}

/// Counts kept apart add up field by field.
impl std::ops::Add for Statistics {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        let (a, b) = (self.fields(), other.fields());
        Self::from_fields(std::array::from_fn(|i| a[i].saturating_add(b[i])))
    }
}

/// Counts since the server started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statistics {
    /// DHCP packets received.
    pub dhcp_received: u64,
    /// Received packets that were not valid DHCP requests.
    pub dhcp_malformed: u64,
    /// Replies sent.
    pub dhcp_replies: u64,
    /// Replies that could not be sent.
    pub dhcp_send_failed: u64,
    /// Probes the ARP helper was asked for.
    pub probes_started: u64,
    /// Probes that no other host answered.
    pub probes_no_conflict: u64,
    /// Probes that found another host using the address.
    pub probes_conflict: u64,
    /// Probes that ended without a result.
    pub probes_failed: u64,
    /// Successful saves of the leases.
    pub saves: u64,
    /// Failed saves of the leases.
    pub saves_failed: u64,
    /// Queries received on the control socket.
    pub control_requests: u64,
    /// Queries refused.
    pub control_refused: u64,
}

impl Statistics {
    fn fields(&self) -> [u64; 12] {
        [
            self.dhcp_received,
            self.dhcp_malformed,
            self.dhcp_replies,
            self.dhcp_send_failed,
            self.probes_started,
            self.probes_no_conflict,
            self.probes_conflict,
            self.probes_failed,
            self.saves,
            self.saves_failed,
            self.control_requests,
            self.control_refused,
        ]
    }

    fn from_fields(f: [u64; 12]) -> Self {
        Self {
            dhcp_received: f[0],
            dhcp_malformed: f[1],
            dhcp_replies: f[2],
            dhcp_send_failed: f[3],
            probes_started: f[4],
            probes_no_conflict: f[5],
            probes_conflict: f[6],
            probes_failed: f[7],
            saves: f[8],
            saves_failed: f[9],
            control_requests: f[10],
            control_refused: f[11],
        }
    }
}

/// Per-pool capacity and allocation failures. A separate query keeps the
/// version 1 statistics and pool records unchanged for existing readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStatistics {
    /// Receiving interface.
    pub iface: IfaceName,
    /// Option 54, which may be shared by several relayed networks.
    pub server_id: Ipv4Addr,
    /// Client subnet when it does not contain the server. On-link pools
    /// leave these bytes zero to preserve the original version 1 encoding.
    pub remote_subnet: Option<crate::server::ClientSubnet>,
    /// Only reserved clients may acquire an address.
    pub reservations_only: bool,
    /// Number of addresses excluded by policy.
    pub excluded: u16,
    /// Free addresses available to unreserved clients right now.
    pub dynamic_free: u16,
    /// Allocation counters since startup.
    pub allocations: crate::server::AllocationStats,
}

/// One pool: its configuration and how many of its addresses are in each state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pool {
    /// Interface the pool serves.
    pub iface: IfaceName,
    /// The server identifier advertised to the clients.
    pub server_id: Ipv4Addr,
    /// Prefix length of that network.
    pub prefix_len: u8,
    /// Whether the pool serves clients behind relays.
    pub relay: bool,
    /// First address of the dynamic range.
    pub start: Ipv4Addr,
    /// Last address of the dynamic range.
    pub end: Ipv4Addr,
    /// How many addresses are in each state.
    pub counts: Counts,
}

/// How many addresses are in each state, and how many are reserved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Addresses no client has.
    pub free: u16,
    /// Addresses being checked for conflicts.
    pub probing: u16,
    /// Addresses offered and not yet bound.
    pub offered: u16,
    /// Addresses with an active lease.
    pub bound: u16,
    /// Addresses withheld after a conflict or a decline.
    pub quarantined: u16,
    /// Addresses reserved for a client, in any state.
    pub reserved: u16,
}

impl Counts {
    /// Count one address in `state`.
    pub fn add(&mut self, state: AddressState, reserved: bool) {
        let count = match state {
            AddressState::Free => &mut self.free,
            AddressState::Probing => &mut self.probing,
            AddressState::Offered => &mut self.offered,
            AddressState::Bound => &mut self.bound,
            AddressState::Quarantined => &mut self.quarantined,
        };
        *count = count.saturating_add(1);
        self.reserved = self.reserved.saturating_add(u16::from(reserved));
    }

    fn fields(self) -> [u16; 6] {
        [
            self.free,
            self.probing,
            self.offered,
            self.bound,
            self.quarantined,
            self.reserved,
        ]
    }
}

/// One managed address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    /// Interface whose pool manages the address.
    pub iface: IfaceName,
    /// The address.
    pub addr: Ipv4Addr,
    /// What the address is being used for.
    pub state: AddressState,
    /// Reserved for a client, whether or not the peer may see which.
    pub reserved: bool,
    /// Which client, if the peer may see it.
    pub reserved_for: Option<[u8; 6]>,
    /// The client holding it, if any and if the peer may see it.
    pub mac: Option<[u8; 6]>,
    /// The holder's client identifier, if it sent one and the peer may see it.
    pub client_id: Option<ClientId>,
    /// A retained Option 12 label, only for named inventory. Shares the wire
    /// field with `client_id`, so a lease can carry at most one of them.
    pub hostname: Option<Hostname>,
    /// Until the state lapses, in whole seconds rounded up; zero if never.
    pub remaining: Duration,
}

impl Lease {
    fn valid_for_inventory(&self, names: bool) -> bool {
        if self.client_id.is_some() || self.reserved_for.is_some() {
            return false;
        }
        match self.state {
            AddressState::Bound => {
                self.hostname.is_none() || names && self.mac.and_then(UnicastMac::new).is_some()
            }
            AddressState::Quarantined => self.mac.is_none() && self.hostname.is_none(),
            _ => false,
        }
    }

    fn valid_hostname(&self, withheld: bool) -> bool {
        self.hostname.is_none() || withheld && self.valid_for_inventory(true)
    }

    /// The same lease without hardware addresses, client identifiers or names.
    #[must_use]
    pub fn withheld(self) -> Self {
        Self {
            reserved_for: None,
            mac: None,
            client_id: None,
            hostname: None,
            ..self
        }
    }
}

/// Why a request was not answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The request or a lease in its response violates the protocol.
    #[error("malformed request")]
    Malformed,
    /// A protocol version this server does not speak.
    #[error("unsupported protocol version")]
    Version,
    /// The peer may not see what it asked for: client identities.
    #[error("client identities are not shown to this user")]
    Forbidden,
    /// No pool manages the address (RFC 4388 `DHCPLEASEUNKNOWN`).
    #[error("no pool manages the address")]
    Unmanaged,
    /// No pool is on the interface.
    #[error("no pool on the interface")]
    NoSuchInterface,
}

impl Refusal {
    fn code(self) -> u8 {
        match self {
            Self::Malformed => 1,
            Self::Version => 2,
            Self::Forbidden => 3,
            Self::Unmanaged => 4,
            Self::NoSuchInterface => 5,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Malformed,
            2 => Self::Version,
            3 => Self::Forbidden,
            4 => Self::Unmanaged,
            5 => Self::NoSuchInterface,
            _ => return None,
        })
    }
}

/// Why a message is not one this protocol defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The message is too short or too long.
    #[error("wrong length")]
    Length,
    /// The message has another protocol version.
    #[error("unsupported protocol version")]
    Version,
    /// The message kind is not one the protocol has.
    #[error("unknown message kind")]
    Kind,
    /// The byte at this offset has a value the protocol does not allow.
    #[error("invalid byte at offset {0}")]
    Invalid(usize),
}

fn put_iface(out: &mut [u8], iface: Option<&IfaceName>) {
    if let Some(iface) = iface {
        let name = iface.as_bytes();
        out[0] = u8::try_from(name.len()).unwrap_or(0);
        out[1..=name.len()].copy_from_slice(name);
    }
}

fn get_iface(field: &[u8]) -> Option<IfaceName> {
    let len = usize::from(field[0]);
    IfaceName::parse(std::str::from_utf8(field.get(1..=len)?).ok()?)
}

fn get_addr(field: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(field[0], field[1], field[2], field[3])
}

fn get_mac(field: &[u8]) -> [u8; 6] {
    let mut mac = [0; 6];
    mac.copy_from_slice(&field[..6]);
    mac
}

fn get_u16(field: &[u8]) -> u16 {
    u16::from_be_bytes([field[0], field[1]])
}

fn get_u32(field: &[u8]) -> u32 {
    u32::from_be_bytes([field[0], field[1], field[2], field[3]])
}

fn get_u64(field: &[u8]) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&field[..8]);
    u64::from_be_bytes(bytes)
}

/// Accept `decoded` only if it encodes back to exactly `bytes`; otherwise
/// name the first byte that differs.
fn canonical<T>(
    bytes: &[u8],
    decoded: T,
    encode: impl Fn(&T) -> Vec<u8>,
) -> Result<T, DecodeError> {
    let again = encode(&decoded);
    match again.iter().zip(bytes).position(|(a, b)| a != b) {
        Some(at) => Err(DecodeError::Invalid(at)),
        None if again.len() == bytes.len() => Ok(decoded),
        None => Err(DecodeError::Length),
    }
}

impl Request {
    fn kind(&self) -> u8 {
        match self {
            Self::Status => 1,
            Self::Statistics => 2,
            Self::Pools { .. } => 3,
            Self::Lease(_) => 4,
            Self::Leases { .. } => 5,
            Self::Inventory { .. } => 6,
            Self::NamedInventory { .. } => 7,
            Self::PoolStatistics { .. } => 8,
        }
    }

    /// The request as sent on the socket.
    #[must_use]
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut out = [0; REQUEST_LEN];
        out[0] = VERSION;
        out[1] = self.kind();
        match self {
            Self::Status | Self::Statistics => {}
            Self::Pools { cursor }
            | Self::PoolStatistics { cursor }
            | Self::Inventory { cursor }
            | Self::NamedInventory { cursor } => {
                out[4..8].copy_from_slice(&cursor.to_be_bytes());
            }
            Self::Lease(Query::Address(iface, addr)) => {
                out[8] = 1;
                put_iface(&mut out[10..26], Some(iface));
                out[26..30].copy_from_slice(&addr.octets());
            }
            Self::Lease(Query::Hardware(mac)) => {
                out[8] = 2;
                out[30..36].copy_from_slice(mac);
            }
            Self::Lease(Query::Client(id)) => {
                out[8] = 3;
                let id = id.as_bytes();
                out[36] = u8::try_from(id.len()).unwrap_or(0);
                out[37..37 + id.len()].copy_from_slice(id);
            }
            Self::Leases { filter, cursor } => {
                out[4..8].copy_from_slice(&cursor.to_be_bytes());
                out[8] = filter.states.0;
                out[9] = u8::from(filter.reserved);
                put_iface(&mut out[10..26], filter.iface.as_ref());
            }
        }
        out
    }

    /// # Errors
    ///
    /// The first way `bytes` is not a request this version defines.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() != REQUEST_LEN {
            return Err(DecodeError::Length);
        }
        if bytes[0] != VERSION {
            return Err(DecodeError::Version);
        }
        let iface = || get_iface(&bytes[10..26]);
        let request = match bytes[1] {
            1 => Self::Status,
            2 => Self::Statistics,
            3 => Self::Pools {
                cursor: get_u32(&bytes[4..8]),
            },
            4 => Self::Lease(match bytes[8] {
                1 => Query::Address(
                    iface().ok_or(DecodeError::Invalid(10))?,
                    get_addr(&bytes[26..30]),
                ),
                2 => Query::Hardware(get_mac(&bytes[30..36])),
                3 => {
                    let len = usize::from(bytes[36]);
                    Query::Client(
                        ClientId::from_bytes(&bytes[37..37 + len])
                            .ok_or(DecodeError::Invalid(36))?,
                    )
                }
                _ => return Err(DecodeError::Invalid(8)),
            }),
            6 => Self::Inventory {
                cursor: get_u32(&bytes[4..8]),
            },
            7 => Self::NamedInventory {
                cursor: get_u32(&bytes[4..8]),
            },
            8 => Self::PoolStatistics {
                cursor: get_u32(&bytes[4..8]),
            },
            5 => Self::Leases {
                filter: Filter {
                    states: States(bytes[8] & States::ALL.0),
                    reserved: bytes[9] == 1,
                    iface: iface(),
                },
                cursor: get_u32(&bytes[4..8]),
            },
            _ => return Err(DecodeError::Kind),
        };
        canonical(bytes, request, |r| r.encode().to_vec())
    }
}

impl Response {
    /// The response as sent on the socket. A hostname on an ineligible lease
    /// (including one with a client ID) refuses the whole page as [`Refusal::Malformed`].
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_reply().0
    }

    // Count refusals from the encoded reply, including rejected lease pages.
    pub(crate) fn encode_reply(&self) -> (Vec<u8>, bool) {
        fn refused(mut out: Vec<u8>, reason: Refusal) -> (Vec<u8>, bool) {
            out.truncate(HEADER_LEN);
            out[1] = 0xff;
            out[2] = reason.code();
            (out, true)
        }

        let mut out = vec![0; HEADER_LEN];
        out[0] = VERSION;
        let (kind, count, next, withheld) = match self {
            Self::Status(status) => {
                let mut body = [0; STATUS_LEN];
                for (i, part) in status.version.iter().enumerate() {
                    body[2 * i..2 * i + 2].copy_from_slice(&part.to_be_bytes());
                }
                body[8..16].copy_from_slice(&status.uptime.as_secs().to_be_bytes());
                body[16..18].copy_from_slice(&status.interfaces.to_be_bytes());
                body[18..20].copy_from_slice(&status.pools.to_be_bytes());
                body[20] = match status.probing {
                    Probing::Off => 0,
                    Probing::Ready => 1,
                    Probing::HelperLost => 2,
                };
                body[21] = match status.saving {
                    Saving::Off => 0,
                    Saving::Ok => 1,
                    Saving::Failing => 2,
                };
                out.extend_from_slice(&body);
                (0x81, 1, None, false)
            }
            Self::Statistics(stats) => {
                for field in stats.fields() {
                    out.extend_from_slice(&field.to_be_bytes());
                }
                (0x82, 1, None, false)
            }
            Self::PoolStatistics(page) => {
                for row in &page.items {
                    let mut record = [0; POOL_STATS_LEN];
                    put_iface(&mut record[..16], Some(&row.iface));
                    record[16..20].copy_from_slice(&row.server_id.octets());
                    record[20] = u8::from(row.reservations_only);
                    record[22..24].copy_from_slice(&row.excluded.to_be_bytes());
                    record[24..26].copy_from_slice(&row.dynamic_free.to_be_bytes());
                    if let Some(subnet) = row.remote_subnet {
                        record[26] = subnet.prefix().get();
                        record[28..32].copy_from_slice(&subnet.cidr().network().octets());
                    }
                    record[32..40].copy_from_slice(&row.allocations.exhaustions.to_be_bytes());
                    record[40..48].copy_from_slice(&row.allocations.failures.to_be_bytes());
                    out.extend_from_slice(&record);
                }
                (0x85, page.items.len(), page.next, page.withheld)
            }
            Self::Pools(page) => {
                for pool in &page.items {
                    let mut record = [0; POOL_LEN];
                    put_iface(&mut record[..16], Some(&pool.iface));
                    record[16..20].copy_from_slice(&pool.server_id.octets());
                    record[20] = pool.prefix_len;
                    record[21] = u8::from(pool.relay);
                    record[24..28].copy_from_slice(&pool.start.octets());
                    record[28..32].copy_from_slice(&pool.end.octets());
                    for (i, count) in pool.counts.fields().iter().enumerate() {
                        record[32 + 2 * i..34 + 2 * i].copy_from_slice(&count.to_be_bytes());
                    }
                    out.extend_from_slice(&record);
                }
                (0x83, page.items.len(), page.next, page.withheld)
            }
            Self::Leases(page) => {
                for lease in &page.items {
                    let Some(record) = LeaseRecord::encode(lease, page.withheld) else {
                        return refused(out, Refusal::Malformed);
                    };
                    out.extend_from_slice(record.as_bytes());
                }
                (0x84, page.items.len(), page.next, page.withheld)
            }
            Self::Refused(reason) => return refused(out, *reason),
        };
        out[1] = kind;
        out[3] = u8::from(withheld) | u8::from(next.is_some()) << 1;
        out[4..6].copy_from_slice(&u16::try_from(count).unwrap_or(u16::MAX).to_be_bytes());
        out[8..12].copy_from_slice(&next.unwrap_or(0).to_be_bytes());
        (out, false)
    }

    /// # Errors
    ///
    /// The first way `bytes` is not a response this version defines.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_LEN {
            return Err(DecodeError::Length);
        }
        if bytes[0] != VERSION {
            return Err(DecodeError::Version);
        }
        let count = usize::from(get_u16(&bytes[4..6]));
        let next = (bytes[3] & 2 != 0).then(|| get_u32(&bytes[8..12]));
        let withheld = bytes[3] & 1 != 0;
        let body = &bytes[HEADER_LEN..];
        let records = |len: usize| -> Result<_, DecodeError> {
            if count > PAGE_LEN || body.len() != count * len {
                return Err(DecodeError::Length);
            }
            Ok(body.chunks_exact(len))
        };
        let response = match bytes[1] {
            0x81 => {
                if body.len() != STATUS_LEN {
                    return Err(DecodeError::Length);
                }
                Self::Status(Status {
                    version: [
                        get_u16(&body[0..]),
                        get_u16(&body[2..]),
                        get_u16(&body[4..]),
                    ],
                    uptime: Duration::from_secs(get_u64(&body[8..16])),
                    interfaces: get_u16(&body[16..18]),
                    pools: get_u16(&body[18..20]),
                    probing: match body[20] {
                        0 => Probing::Off,
                        1 => Probing::Ready,
                        2 => Probing::HelperLost,
                        _ => return Err(DecodeError::Invalid(HEADER_LEN + 20)),
                    },
                    saving: match body[21] {
                        0 => Saving::Off,
                        1 => Saving::Ok,
                        2 => Saving::Failing,
                        _ => return Err(DecodeError::Invalid(HEADER_LEN + 21)),
                    },
                })
            }
            0x82 => {
                if body.len() != STATISTICS_LEN {
                    return Err(DecodeError::Length);
                }
                let mut fields = [0; 12];
                for (field, chunk) in fields.iter_mut().zip(body.as_chunks::<8>().0) {
                    *field = u64::from_be_bytes(*chunk);
                }
                Self::Statistics(Statistics::from_fields(fields))
            }
            0x83 => Self::Pools(Page {
                items: records(POOL_LEN)?
                    .enumerate()
                    .map(|(i, r)| {
                        decode_pool(r).ok_or(DecodeError::Invalid(HEADER_LEN + i * POOL_LEN))
                    })
                    .collect::<Result<_, _>>()?,
                next,
                withheld,
            }),
            0x84 => Self::Leases(Page {
                items: records(LEASE_LEN)?
                    .enumerate()
                    .map(|(i, r)| {
                        LeaseRecord::ref_from_bytes(r)
                            .ok()
                            .and_then(|r| r.decode(withheld))
                            .ok_or(DecodeError::Invalid(HEADER_LEN + i * LEASE_LEN))
                    })
                    .collect::<Result<_, _>>()?,
                next,
                withheld,
            }),
            0x85 => Self::PoolStatistics(Page {
                items: records(POOL_STATS_LEN)?
                    .enumerate()
                    .map(|(i, r)| {
                        decode_pool_statistics(r)
                            .ok_or(DecodeError::Invalid(HEADER_LEN + i * POOL_STATS_LEN))
                    })
                    .collect::<Result<_, DecodeError>>()?,
                next,
                withheld,
            }),
            0xff => Self::Refused(Refusal::from_code(bytes[2]).ok_or(DecodeError::Invalid(2))?),
            _ => return Err(DecodeError::Kind),
        };
        canonical(bytes, response, Self::encode)
    }
}

fn decode_pool_statistics(r: &[u8]) -> Option<PoolStatistics> {
    Some(PoolStatistics {
        iface: get_iface(&r[..16])?,
        server_id: get_addr(&r[16..20]),
        remote_subnet: match r[26] {
            0 => None,
            prefix => {
                let cidr = crate::lease::Ipv4Cidr::new(get_addr(&r[28..32]), prefix)?;
                if cidr.contains(get_addr(&r[16..20])) {
                    return None;
                }
                Some(cidr.try_into().ok()?)
            }
        },
        reservations_only: r[20] == 1,
        excluded: get_u16(&r[22..24]),
        dynamic_free: get_u16(&r[24..26]),
        allocations: crate::server::AllocationStats {
            exhaustions: get_u64(&r[32..40]),
            failures: get_u64(&r[40..48]),
        },
    })
}

fn decode_pool(r: &[u8]) -> Option<Pool> {
    let mut counts = [0; 6];
    for (i, count) in counts.iter_mut().enumerate() {
        *count = get_u16(&r[32 + 2 * i..]);
    }
    Some(Pool {
        iface: get_iface(&r[..16])?,
        server_id: get_addr(&r[16..20]),
        prefix_len: r[20],
        relay: r[21] == 1,
        start: get_addr(&r[24..28]),
        end: get_addr(&r[28..32]),
        counts: Counts {
            free: counts[0],
            probing: counts[1],
            offered: counts[2],
            bound: counts[3],
            quarantined: counts[4],
            reserved: counts[5],
        },
    })
}

// Existing lease layout. Byte 34 is zero except on a named inventory row.
// A name and a client ID are mutually exclusive, with distinct lengths.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct LeaseRecord {
    iface: [u8; IFACE_LEN],
    addr: [u8; 4],
    state: u8,
    flags: u8,
    mac: [u8; 6],
    reserved_for: [u8; 6],
    name_len: u8,
    padding: u8,
    seconds: U32,
    id_len: u8,
    value: [u8; ClientId::MAX_LEN],
}

impl LeaseRecord {
    fn encode(lease: &Lease, withheld: bool) -> Option<Self> {
        let mut record = Self {
            iface: [0; IFACE_LEN],
            addr: lease.addr.octets(),
            state: state_code(lease.state),
            flags: u8::from(lease.reserved)
                | u8::from(lease.reserved_for.is_some()) << 1
                | u8::from(lease.mac.is_some()) << 2,
            mac: lease.mac.unwrap_or_default(),
            reserved_for: lease.reserved_for.unwrap_or_default(),
            name_len: 0,
            padding: 0,
            seconds: u32::try_from(lease.remaining.as_secs())
                .unwrap_or(u32::MAX)
                .into(),
            id_len: 0,
            value: [0; ClientId::MAX_LEN],
        };
        put_iface(&mut record.iface, Some(&lease.iface));
        let (length, bytes) = match (&lease.hostname, &lease.client_id) {
            (None, None) => return Some(record),
            (None, Some(id)) => (&mut record.id_len, id.as_bytes()),
            (Some(name), None) if lease.valid_hostname(withheld) => {
                (&mut record.name_len, name.as_bytes())
            }
            (Some(_), _) => return None,
        };
        *length = u8::try_from(bytes.len()).ok()?;
        record.value[..bytes.len()].copy_from_slice(bytes);
        Some(record)
    }

    fn decode(&self, withheld: bool) -> Option<Lease> {
        let state = state_from(self.state)?;
        let reserved_for = (self.flags & 2 != 0).then_some(self.reserved_for);
        let mac = (self.flags & 4 != 0).then_some(self.mac);
        let (hostname, client_id) = match (self.name_len, self.id_len) {
            (0, 0) => (None, None),
            (0, n) => (
                None,
                Some(ClientId::from_bytes(&self.value[..usize::from(n)])?),
            ),
            (n, 0) => {
                let text = std::str::from_utf8(&self.value[..usize::from(n)]).ok()?;
                (Some(Hostname::parse(text)?), None)
            }
            _ => return None,
        };
        let lease = Lease {
            iface: get_iface(&self.iface)?,
            addr: self.addr.into(),
            state,
            reserved: self.flags & 1 != 0,
            reserved_for,
            mac,
            client_id,
            hostname,
            remaining: Duration::from_secs(u64::from(self.seconds.get())),
        };
        lease.valid_hostname(withheld).then_some(lease)
    }
}

const _: () = assert!(size_of::<LeaseRecord>() == LEASE_LEN);
const _: () = assert!(36 + CLIENT_ID_LEN == REQUEST_LEN);

// Check each page before joining. Never let another query opt into names.
fn checked_reply(request: &Request, response: Response) -> io::Result<Response> {
    let valid = match (request, &response) {
        (_, Response::Refused(_)) => true,
        (Request::Inventory { .. } | Request::NamedInventory { .. }, Response::Leases(page)) => {
            let names = matches!(request, Request::NamedInventory { .. });
            page.withheld && page.items.iter().all(|row| row.valid_for_inventory(names))
        }
        (Request::Inventory { .. } | Request::NamedInventory { .. }, _) => false,
        (_, Response::Leases(page)) => page.items.iter().all(|row| row.hostname.is_none()),
        _ => true,
    };
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected inventory reply",
        ));
    }
    Ok(response)
}

/// Ask for `request` with `ask`, and for each page after the first until
/// none is left: the whole answer, as one page.
///
/// # Errors
///
/// Whatever `ask` returns; [`io::ErrorKind::InvalidData`] if a later page
/// is of another kind, does not move forward, or violates the inventory policy.
pub fn follow(
    request: Request,
    mut ask: impl FnMut(&Request) -> io::Result<Response>,
) -> io::Result<Response> {
    fn join<T>(mut whole: Page<T>, page: Page<T>) -> Page<T> {
        whole.items.extend(page.items);
        whole.next = page.next;
        whole.withheld |= page.withheld;
        whole
    }
    let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_owned());
    let mut checked = |req: &Request| checked_reply(req, ask(req)?);
    let mut asked = request;
    let mut whole = checked(&asked)?;
    loop {
        let (Response::Pools(Page {
            next: Some(next), ..
        })
        | Response::PoolStatistics(Page {
            next: Some(next), ..
        })
        | Response::Leases(Page {
            next: Some(next), ..
        })) = whole
        else {
            return Ok(whole);
        };
        match &mut asked {
            Request::Inventory { cursor }
            | Request::NamedInventory { cursor }
            | Request::Pools { cursor }
            | Request::PoolStatistics { cursor }
            | Request::Leases { cursor, .. }
                if next > *cursor =>
            {
                *cursor = next;
            }
            _ => return Err(invalid("dhcp4d's next page does not follow")),
        }
        whole = match (whole, checked(&asked)?) {
            (Response::Pools(whole), Response::Pools(page)) => Response::Pools(join(whole, page)),
            (Response::PoolStatistics(whole), Response::PoolStatistics(page)) => {
                Response::PoolStatistics(join(whole, page))
            }
            (Response::Leases(whole), Response::Leases(page)) => {
                Response::Leases(join(whole, page))
            }
            // Pools may change between pages; a refusal ends the answer.
            (_, refused @ Response::Refused(_)) => return Ok(refused),
            _ => return Err(invalid("dhcp4d answered a page with something else")),
        };
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{query, run};

mod json;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod reload;

pub use json::to_json;

#[cfg(test)]
mod tests;

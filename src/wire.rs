// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 packet decoder and encoder (RFC 2131, RFC 2132).
//!
//! * Every TLV option payload is sliced to its exact wire `len` in the outer loop
//!   before any option-specific decoding runs.
//! * Every option the decoder stores (`MessageType`, `SubnetMask`, `Router`,
//!   `Mtu`, `RequestedIp`, `LeaseTime`, `ServerId`, T1, T2, `ClientId`,
//!   `ParamReqList`, Option 82) is rejected when duplicated.
//! * Option 52 is rejected except for explicit client opt-in. All fields share
//!   the same singleton checks. Route options 33 and 121 are never used.
//! * Client encoders omit Option 12 (hostname), Option 60 (vendor class), and
//!   Option 61 (client ID) by default unless explicitly opted in.

mod decoder;
pub mod dnr;
mod encoder;
mod options;
mod types;

use std::net::Ipv4Addr;

use zerocopy::byteorder::big_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

pub use decoder::{ResolverOptions, decode, decode_client};
pub use dnr::{DnrOption, encode_dnr_option, encode_dns_name};
pub use encoder::{
    ClientIdentity, ReplyOptions, encode_decline, encode_discover, encode_release, encode_reply,
    encode_request,
};
pub(crate) use options::RawTlvIter;
#[cfg(any(target_os = "linux", test))]
pub(crate) use options::wan_prl;
pub use options::{
    CLIENT_PRL_WITH_MTU, DEFAULT_CLIENT_PRL, OPT_CLIENT_ID, OPT_DNS_SERVER, OPT_DOMAIN_NAME,
    OPT_END, OPT_HOSTNAME, OPT_LEASE_TIME, OPT_MAX_MSG_SIZE, OPT_MESSAGE_TYPE, OPT_MTU,
    OPT_NTP_SERVER, OPT_OVERLOAD, OPT_PAD, OPT_PARAM_REQ_LIST, OPT_REBINDING_TIME,
    OPT_RELAY_AGENT_INFO, OPT_RENEWAL_TIME, OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID,
    OPT_SUBNET_MASK, OPT_V4_DNR, OPT_VENDOR_CLASS, ParamReqList, client_prl, has_option,
};
pub(crate) use types::is_valid_ascii_domain_bytes;
pub use types::{
    ClientId, DomainName, Hostname, InvalidClientId, InvalidDomainName, InvalidHostname,
    InvalidMac, InvalidMtu, InvalidUnicastMac, InvalidVendorClass, Mtu, Option82, UnicastMac,
    VendorClass, parse_mac, parse_mac_bytes,
};

/// Minimum BOOTP header + 4-byte DHCP magic cookie size (RFC 2131 Section 2).
pub const HEADER_LEN: usize = 240;

/// Minimum BOOTP-compatible packet length (RFC 2131 Section 2 / RFC 951).
pub const MIN_PACKET_LEN: usize = 300;

/// Maximum DHCPv4 packet size we encode (RFC 2131 Section 2 minimum MTU is 576 bytes).
pub const MAX_PACKET_LEN: usize = 576;

/// UDP receive buffer size (standard Ethernet MTU).
pub const RX_BUF_LEN: usize = 1500;
/// Maximum DHCPv4 message size we advertise via Option 57 (RFC 2132 Section 9.10).
pub const CLIENT_MAX_MSG_SIZE: u16 = 1500;

/// Standard RFC 2131 UDP ports.
pub const DHCP_SERVER_PORT: u16 = 67;
/// UDP port clients receive on.
pub const DHCP_CLIENT_PORT: u16 = 68;

/// RFC 2131 DHCP magic cookie (`99.130.83.99`).
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Minimum RFC 2132 Section 5.1 interface MTU.
pub const MIN_MTU: u16 = 576;
/// Maximum accepted interface MTU (jumbo frames).
pub const MAX_MTU: u16 = 9000;
/// Minimum WAN Option 26 MTU accepted when `--accept-mtu` is enabled (RFC 8200 / PQ TLS headroom).
pub const WAN_MIN_MTU: u16 = 1280;
/// Maximum WAN Option 26 MTU accepted when `--accept-mtu` is enabled.
pub const WAN_MAX_MTU: u16 = 1500;

const MAX_HOSTNAME_LEN: usize = 63;
const MAX_CLIENT_OPT_LEN: usize = 64;
pub(crate) const MAX_DOMAIN_NAME_LEN: usize = 253;
const MAX_IP_LIST_ENTRIES: usize = 4;

/// `op` of a message from a client.
pub const OP_BOOTREQUEST: u8 = 1;
/// `op` of a message from a server.
pub const OP_BOOTREPLY: u8 = 2;
/// `htype` for Ethernet.
pub const HTYPE_ETHERNET: u8 = 1;
/// `hlen` for Ethernet: the length of a MAC address.
pub const HLEN_ETHERNET: u8 = 6;
/// Flag that asks the server to broadcast its reply.
pub const FLAG_BROADCAST: u16 = 0x8000;

/// Maximum single DHCPv4 TLV option payload length (RFC 2132).
pub const MAX_OPT82_LEN: usize = 255;

/// RFC 2132 Option 53 DHCP message type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
pub enum MessageType {
    /// Client asks for offers.
    Discover = 1,
    /// Server offers an address.
    Offer = 2,
    /// Client requests or extends a lease.
    Request = 3,
    /// Client reports that the address is already in use.
    Decline = 4,
    /// Server grants the lease.
    Ack = 5,
    /// Server refuses the request.
    Nak = 6,
    /// Client gives up its lease.
    Release = 7,
    /// Client with an address asks for other settings.
    Inform = 8,
}

impl MessageType {
    /// The message type for an Option 53 value, if there is one.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            8 => Some(Self::Inform),
            _ => None,
        }
    }
}

/// Reason a wire packet was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The packet is shorter than a DHCP header.
    TooShort,
    /// The packet does not have the DHCP magic cookie.
    BadMagicCookie,
    /// The packet is not for an Ethernet client.
    BadHardwareType,
    /// The packet has no message type.
    MissingMessageType,
    /// The packet has this unknown message type.
    InvalidMessageType(u8),
    /// An option runs past the end of the packet.
    TruncatedOption,
    /// An option has a length that its type does not allow.
    BadOptionLength {
        /// The option's code.
        code: u8,
        /// The length it has.
        len: u8,
    },
    /// This option may appear only once and is repeated.
    DuplicateOption(u8),
    /// The packet puts options in other header fields (Option 52), which is not
    /// allowed here.
    OverloadForbidden,
    /// This option holds text with characters that are not allowed.
    InvalidText(u8),
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("DHCPv4 packet too short"),
            Self::BadMagicCookie => f.write_str("invalid DHCPv4 magic cookie"),
            Self::BadHardwareType => f.write_str("unsupported hardware type/length"),
            Self::MissingMessageType => f.write_str("missing Option 53 DHCP message type"),
            Self::InvalidMessageType(t) => write!(f, "invalid Option 53 DHCP message type {t}"),
            Self::TruncatedOption => f.write_str("truncated DHCPv4 TLV option"),
            Self::BadOptionLength { code, len } => {
                write!(f, "invalid length {len} for DHCPv4 option {code}")
            }
            Self::DuplicateOption(code) => write!(f, "duplicate critical DHCPv4 option {code}"),
            Self::InvalidText(code) => write!(f, "invalid text in DHCP option {code}"),
            Self::OverloadForbidden => f.write_str("Option 52 OptionOverload is forbidden"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Decoded DHCPv4 packet containing validated typed fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Whether a client or a server sent it.
    pub op: u8,
    /// Transaction ID, chosen by the client.
    pub xid: u32,
    /// Seconds since the client started asking.
    pub secs: u16,
    /// Flags, of which only [`FLAG_BROADCAST`] is defined.
    pub flags: u16,
    /// The client's current address, if it can already receive on it.
    pub ciaddr: Ipv4Addr,
    /// The address the server assigns.
    pub yiaddr: Ipv4Addr,
    /// The next server for network booting.
    pub siaddr: Ipv4Addr,
    /// The relay the message passed through, if any.
    pub giaddr: Ipv4Addr,
    /// The client's hardware address.
    pub mac: [u8; 6],
    /// Message type (Option 53).
    pub msg_type: MessageType,
    /// Subnet mask (Option 1).
    pub subnet_mask: Option<Ipv4Addr>,
    /// First router (Option 3).
    pub router: Option<Ipv4Addr>,
    /// Interface MTU (Option 26).
    pub mtu: Option<u16>,
    /// Address the client asks for (Option 50).
    pub requested_ip: Option<Ipv4Addr>,
    /// Lease duration in seconds (Option 51).
    pub lease_time: Option<u32>,
    /// The server's address (Option 54).
    pub server_id: Option<Ipv4Addr>,
    /// Seconds until renewing (Option 58).
    pub renewal_time: Option<u32>,
    /// Seconds until rebinding (Option 59).
    pub rebinding_time: Option<u32>,
    /// Client identifier (Option 61).
    pub client_id: Option<ClientId>,
    /// Valid client-advertised host name (Option 12), if present. Untrusted.
    pub hostname: Option<Hostname>,
    /// Options the client asks for (Option 55).
    pub param_req_list: Option<ParamReqList>,
    /// Relay agent information (Option 82).
    pub relay_agent_info: Option<Option82>,
}

impl Packet {
    /// Whether the client requested a broadcast reply (RFC 2131 Section 4.1).
    #[must_use]
    pub const fn wants_broadcast(&self) -> bool {
        (self.flags & FLAG_BROADCAST) != 0
    }
}

/// Fixed 240-byte BOOTP header + DHCPv4 magic cookie (RFC 2131 Section 2).
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct BootpHeader {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: U32,
    pub secs: U16,
    pub flags: U16,
    pub ciaddr: [u8; 4],
    pub yiaddr: [u8; 4],
    pub siaddr: [u8; 4],
    pub giaddr: [u8; 4],
    pub chaddr: [u8; 16],
    pub sname: [u8; 64],
    pub file: [u8; 128],
    pub magic_cookie: [u8; 4],
}
const _: () = {
    assert!(size_of::<BootpHeader>() == HEADER_LEN);
};

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

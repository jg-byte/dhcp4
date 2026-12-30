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
mod packet;
mod types;

pub use decoder::{OptionOverload, ResolverOptions, decode, decode_client, decode_server};
pub use dnr::{DnrOption, encode_dnr_option, encode_dns_name};
#[cfg(any(target_os = "linux", test))]
pub(crate) use encoder::shuffle;
pub use encoder::{
    ClientEncoding, ClientIdentity, ReplyOptions, encode_decline, encode_discover, encode_release,
    encode_reply, encode_request,
};
pub(crate) use options::RawTlvIter;
#[cfg(any(target_os = "linux", test))]
pub(crate) use options::WanOptions;
pub use options::{
    CLIENT_PRL_WITH_MTU, DEFAULT_CLIENT_PRL, OPT_CLIENT_ID, OPT_DNS_SERVER, OPT_DOMAIN_NAME,
    OPT_END, OPT_HOSTNAME, OPT_LEASE_TIME, OPT_MAX_MSG_SIZE, OPT_MESSAGE_TYPE, OPT_MTU,
    OPT_NTP_SERVER, OPT_OVERLOAD, OPT_PAD, OPT_PARAM_REQ_LIST, OPT_REBINDING_TIME,
    OPT_RELAY_AGENT_INFO, OPT_RENEWAL_TIME, OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID,
    OPT_SUBNET_MASK, OPT_V4_DNR, OPT_VENDOR_CLASS, ParamReqList, client_prl, has_option,
};
pub(crate) use packet::BootpHeader;
pub use packet::{
    CLIENT_MAX_MSG_SIZE, DHCP_CLIENT_PORT, DHCP_SERVER_PORT, DecodeError, FLAG_BROADCAST,
    HEADER_LEN, HLEN_ETHERNET, HTYPE_ETHERNET, MAGIC_COOKIE, MAX_MTU, MAX_OPT82_LEN,
    MAX_PACKET_LEN, MIN_MTU, MIN_PACKET_LEN, MessageType, OP_BOOTREPLY, OP_BOOTREQUEST, Packet,
    RX_BUF_LEN, WAN_MAX_MTU, WAN_MIN_MTU,
};
use packet::{
    MAX_CLIENT_OPT_LEN, MAX_DOMAIN_NAME_LEN, MAX_HOSTNAME_LEN, MAX_IP_LIST_ENTRIES, MAX_OPTION_LEN,
};
pub use types::{
    ClientId, DomainName, Hostname, InvalidClientId, InvalidDomainName, InvalidHostname,
    InvalidMac, InvalidMtu, InvalidUnicastMac, InvalidVendorClass, Mtu, Option82, UnicastMac,
    VendorClass, parse_mac, parse_mac_bytes,
};

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

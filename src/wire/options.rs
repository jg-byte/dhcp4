// SPDX-License-Identifier: GPL-3.0-only

//! RFC 2132 / RFC 3046 / RFC 9463 DHCPv4 option codes, TLV iterators, and Option 55 PRL.

use zerocopy::FromBytes;

use super::{BootpHeader, HEADER_LEN, MAGIC_COOKIE, MAX_OPTION_LEN};

// RFC 2132 option codes
/// Padding, without a length or value.
pub const OPT_PAD: u8 = 0;
/// Subnet mask.
pub const OPT_SUBNET_MASK: u8 = 1;
/// Routers.
pub const OPT_ROUTER: u8 = 3;
/// DNS servers.
pub const OPT_DNS_SERVER: u8 = 6;
/// Host name.
pub const OPT_HOSTNAME: u8 = 12;
/// Domain name.
pub const OPT_DOMAIN_NAME: u8 = 15;
/// Interface MTU.
pub const OPT_MTU: u8 = 26;
/// NTP servers.
pub const OPT_NTP_SERVER: u8 = 42;
/// Address the client asks for.
pub const OPT_REQUESTED_IP: u8 = 50;
/// Lease duration.
pub const OPT_LEASE_TIME: u8 = 51;
/// Marks options placed in the `file` and `sname` header fields.
pub const OPT_OVERLOAD: u8 = 52;
/// Message type.
pub const OPT_MESSAGE_TYPE: u8 = 53;
/// Server identifier.
pub const OPT_SERVER_ID: u8 = 54;
/// Options the client asks for.
pub const OPT_PARAM_REQ_LIST: u8 = 55;
/// RFC 2132 Section 9.10 Maximum DHCP Message Size.
pub const OPT_MAX_MSG_SIZE: u8 = 57;
/// Time until renewing (T1).
pub const OPT_RENEWAL_TIME: u8 = 58;
/// Time until rebinding (T2).
pub const OPT_REBINDING_TIME: u8 = 59;
/// Vendor class.
pub const OPT_VENDOR_CLASS: u8 = 60;
/// Client identifier.
pub const OPT_CLIENT_ID: u8 = 61;
/// RFC 3046 DHCP Relay Agent Information Option.
pub const OPT_RELAY_AGENT_INFO: u8 = 82;
/// RFC 9463 DHCPv4 Discovery of Network-designated Resolvers (Encrypted DNS).
pub const OPT_V4_DNR: u8 = 162;
/// End of the options.
pub const OPT_END: u8 = 255;

/// Default WAN client Option 55 Parameter Request List (without Option 26 MTU).
pub const DEFAULT_CLIENT_PRL: &[u8] = &[
    OPT_SUBNET_MASK,
    OPT_ROUTER,
    OPT_DNS_SERVER,
    OPT_DOMAIN_NAME,
    OPT_RENEWAL_TIME,
    OPT_REBINDING_TIME,
];

/// WAN client Option 55 Parameter Request List when `--accept-mtu` is enabled.
pub const CLIENT_PRL_WITH_MTU: &[u8] = &[
    OPT_SUBNET_MASK,
    OPT_ROUTER,
    OPT_DNS_SERVER,
    OPT_DOMAIN_NAME,
    OPT_MTU,
    OPT_RENEWAL_TIME,
    OPT_REBINDING_TIME,
];

/// Select the minimal client Option 55 Parameter Request List for a WAN client.
#[must_use]
pub const fn client_prl(request_mtu: bool) -> &'static [u8] {
    if request_mtu {
        CLIENT_PRL_WITH_MTU
    } else {
        DEFAULT_CLIENT_PRL
    }
}

/// Decoded RFC 2132 Option 55 Parameter Request List stored as a 256-bit option set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParamReqList([u64; 4]);

impl ParamReqList {
    /// A list that asks for nothing.
    pub const EMPTY: Self = Self([0; 4]);

    /// Parse a raw Option 55 payload (`1..=255` option codes per RFC 2132 Section 9.8).
    #[must_use]
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.is_empty() || raw.len() > MAX_OPTION_LEN {
            return None;
        }
        let mut set = Self::EMPTY;
        for &code in raw {
            set.insert(code);
        }
        Some(set)
    }

    /// Add an option code.
    pub fn insert(&mut self, code: u8) {
        self.0[usize::from(code >> 6)] |= 1u64 << (code & 63);
    }

    /// This list with `code` added.
    #[must_use]
    pub fn with(mut self, code: u8) -> Self {
        self.insert(code);
        self
    }

    /// Whether `code` is in the list.
    #[must_use]
    pub fn contains(&self, code: u8) -> bool {
        (self.0[usize::from(code >> 6)] & (1u64 << (code & 63))) != 0
    }

    /// Whether the list asks for nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }
}

/// Zero-index strict TLV iterator for fixed-format option payloads (e.g. Option 82 sub-options).
pub(crate) struct RawTlvIter<'options>(&'options [u8]);

impl<'options> RawTlvIter<'options> {
    pub(crate) const fn new(bytes: &'options [u8]) -> Self {
        Self(bytes)
    }
}

impl<'options> Iterator for RawTlvIter<'options> {
    type Item = Result<(u8, &'options [u8]), ()>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let Some((&[code, len], rest)) = self.0.split_first_chunk::<2>() else {
            self.0 = &[];
            return Some(Err(()));
        };
        let Some((payload, tail)) = rest.split_at_checked(usize::from(len)) else {
            self.0 = &[];
            return Some(Err(()));
        };
        self.0 = tail;
        Some(Ok((code, payload)))
    }
}

/// Walk raw TLV options and return `true` if `target_code` appears anywhere.
#[must_use]
pub fn has_option(buf: &[u8], target_code: u8) -> bool {
    let Ok((hdr, _)) = BootpHeader::ref_from_prefix(buf) else {
        return false;
    };
    if hdr.magic_cookie != MAGIC_COOKIE {
        return false;
    }
    let mut i = HEADER_LEN;
    while i < buf.len() {
        let code = buf[i];
        if code == OPT_PAD {
            i += 1;
            continue;
        }
        if code == OPT_END {
            break;
        }
        if i + 2 > buf.len() {
            return false;
        }
        let end = i + 2 + usize::from(buf[i + 1]);
        if end > buf.len() {
            return false;
        }
        if code == target_code {
            return true;
        }
        i = end;
    }
    false
}

/// Optional information to request alongside the address and lease timers.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Default)]
pub(crate) struct WanOptions {
    pub mtu: bool,
    pub resolver: bool,
}

#[cfg(any(target_os = "linux", test))]
impl WanOptions {
    #[must_use]
    pub const fn parameter_list(self) -> &'static [u8] {
        if self.resolver {
            client_prl(self.mtu)
        } else if self.mtu {
            &[
                OPT_SUBNET_MASK,
                OPT_ROUTER,
                OPT_MTU,
                OPT_RENEWAL_TIME,
                OPT_REBINDING_TIME,
            ]
        } else {
            &[
                OPT_SUBNET_MASK,
                OPT_ROUTER,
                OPT_RENEWAL_TIME,
                OPT_REBINDING_TIME,
            ]
        }
    }
}

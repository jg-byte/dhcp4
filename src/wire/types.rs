// SPDX-License-Identifier: GPL-3.0-only

//! Validated RFC 2131/2132/3046 DHCPv4 wire newtypes and MAC parser.

use super::{
    MAX_CLIENT_OPT_LEN, MAX_DOMAIN_NAME_LEN, MAX_HOSTNAME_LEN, MAX_MTU, MAX_OPT82_LEN, MIN_MTU,
    WAN_MAX_MTU, WAN_MIN_MTU,
};

/// Validated RFC 3046 Option 82 (Relay Agent Information) payload, stored inline.
#[derive(Clone, Copy, Eq)]
pub struct Option82 {
    len: u8,
    bytes: [u8; MAX_OPT82_LEN],
}

impl core::fmt::Debug for Option82 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Option82")
    }
}

impl Option82 {
    /// Validate RFC 3046 Section 2 sub-option TLV framing inside an Option 82 payload
    /// and refuse a payload with a truncated sub-option.
    #[must_use]
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.is_empty()
            || raw.len() > MAX_OPT82_LEN
            || super::RawTlvIter::new(raw).any(|item| item.is_err())
        {
            return None;
        }
        let mut bytes = [0u8; MAX_OPT82_LEN];
        bytes[..raw.len()].copy_from_slice(raw);
        let len = u8::try_from(raw.len()).ok()?;
        Some(Self { len, bytes })
    }

    /// The option's payload.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl PartialEq for Option82 {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

/// Error returned when parsing an invalid Option 61 `ClientId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidClientId;

impl core::fmt::Display for InvalidClientId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "client ID requires {} to {} hex-encoded bytes",
            ClientId::MIN_LEN,
            ClientId::MAX_LEN
        )
    }
}

impl std::error::Error for InvalidClientId {}

/// Opaque RFC 2132 Option 61, including the type octet.
#[derive(Clone, Copy, Debug, Eq)]
pub struct ClientId {
    len: u8,
    bytes: [u8; Self::MAX_LEN],
}

impl ClientId {
    // One type octet and at least one identifier octet, in a single option.
    const MIN_LEN: u8 = 2;
    pub(crate) const MAX_LEN: usize = super::MAX_OPTION_LEN;

    fn checked_len(len: usize) -> Option<u8> {
        let len = u8::try_from(len).ok()?;
        (len >= Self::MIN_LEN).then_some(len)
    }

    /// Parse 2 to 255 bytes written in hex.
    #[must_use]
    pub fn from_hex(hex: &str) -> Option<Self> {
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() {
            return None;
        }
        let len = Self::checked_len(pairs.len())?;
        let mut bytes = [0; Self::MAX_LEN];
        for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (hex_nibble(high)? << 4) | hex_nibble(low)?;
        }
        Some(Self { len, bytes })
    }

    /// Accept 2 to 255 bytes, the first of which is the type.
    #[must_use]
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        let len = Self::checked_len(raw.len())?;
        let mut bytes = [0; Self::MAX_LEN];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self { len, bytes })
    }

    /// The identifier, including its type byte.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl PartialEq for ClientId {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl std::str::FromStr for ClientId {
    type Err = InvalidClientId;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s).ok_or(InvalidClientId)
    }
}

/// Error returned when an interface MTU is outside `576..=9000` or unparseable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMtu;

impl core::fmt::Display for InvalidMtu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MTU must be an integer in 576..=9000")
    }
}

impl std::error::Error for InvalidMtu {}

/// Validated RFC 2132 Section 5.1 IPv4 interface MTU (`576..=9000`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mtu(u16);

impl Mtu {
    /// Accept an MTU from 576 to 9000.
    #[must_use]
    pub const fn new(v: u16) -> Option<Self> {
        if v >= MIN_MTU && v <= MAX_MTU {
            Some(Self(v))
        } else {
            None
        }
    }

    /// The MTU in bytes.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Whether the MTU is from 1280 to 1500, the range accepted from a WAN
    /// server.
    #[must_use]
    pub const fn is_wan_safe(self) -> bool {
        self.0 >= WAN_MIN_MTU && self.0 <= WAN_MAX_MTU
    }
}

impl TryFrom<u16> for Mtu {
    type Error = InvalidMtu;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::new(value).ok_or(InvalidMtu)
    }
}

impl std::str::FromStr for Mtu {
    type Err = InvalidMtu;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v: u16 = s.parse().map_err(|_| InvalidMtu)?;
        Self::new(v).ok_or(InvalidMtu)
    }
}

impl From<Mtu> for u16 {
    fn from(m: Mtu) -> Self {
        m.0
    }
}

fn is_valid_ascii_domain_bytes(b: &[u8], max_len: usize, allow_underscore: bool) -> bool {
    const MAX_LABEL_LEN: usize = 63;
    if b.is_empty() || b.len() > max_len {
        return false;
    }
    let mut label_len = 0usize;
    let mut prev = 0u8;
    for &c in b {
        if c == b'.' {
            if label_len == 0 || prev == b'-' {
                return false;
            }
            label_len = 0;
        } else {
            if label_len == 0 && c == b'-' {
                return false;
            }
            let ok_char = c.is_ascii_alphanumeric() || c == b'-' || (allow_underscore && c == b'_');
            if !ok_char {
                return false;
            }
            label_len += 1;
            if label_len > MAX_LABEL_LEN {
                return false;
            }
        }
        prev = c;
    }
    label_len > 0 && prev != b'-'
}

/// Error returned when parsing an invalid ASCII domain name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidDomainName;

impl core::fmt::Display for InvalidDomainName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid ASCII domain name")
    }
}

impl std::error::Error for InvalidDomainName {}

/// Validated RFC 1035 ASCII domain name (`1..=253` bytes, valid labels).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DomainName(String);

impl DomainName {
    pub(super) fn is_valid(bytes: &[u8]) -> bool {
        is_valid_ascii_domain_bytes(bytes, MAX_DOMAIN_NAME_LEN, true)
    }

    /// Accept a valid domain name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::is_valid(s.as_bytes()).then(|| Self(s.to_owned()))
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::str::FromStr for DomainName {
    type Err = InvalidDomainName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(InvalidDomainName)
    }
}

impl TryFrom<&str> for DomainName {
    type Error = InvalidDomainName;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for DomainName {
    type Error = InvalidDomainName;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if Self::is_valid(value.as_bytes()) {
            Ok(Self(value))
        } else {
            Err(InvalidDomainName)
        }
    }
}

impl AsRef<str> for DomainName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for DomainName {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl core::fmt::Display for DomainName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Error returned when parsing an invalid RFC 1123 ASCII hostname.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidHostname;

impl core::fmt::Display for InvalidHostname {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid RFC 1123 ASCII hostname")
    }
}

impl std::error::Error for InvalidHostname {}

/// Validated RFC 1123 ASCII hostname for Option 12 (`1..=63` bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Hostname(String);

impl core::fmt::Debug for Hostname {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Hostname(<redacted>)")
    }
}

impl Hostname {
    fn is_valid(bytes: &[u8]) -> bool {
        is_valid_ascii_domain_bytes(bytes, MAX_HOSTNAME_LEN, false)
    }

    /// Accept a valid host name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::is_valid(s.as_bytes()).then(|| Self(s.to_owned()))
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::str::FromStr for Hostname {
    type Err = InvalidHostname;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(InvalidHostname)
    }
}

impl TryFrom<&str> for Hostname {
    type Error = InvalidHostname;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for Hostname {
    type Error = InvalidHostname;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if Self::is_valid(value.as_bytes()) {
            Ok(Self(value))
        } else {
            Err(InvalidHostname)
        }
    }
}

impl AsRef<str> for Hostname {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for Hostname {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl core::fmt::Display for Hostname {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Error returned when parsing an invalid printable ASCII vendor class identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidVendorClass;

impl core::fmt::Display for InvalidVendorClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid printable ASCII vendor class")
    }
}

impl std::error::Error for InvalidVendorClass {}

/// Validated printable ASCII Option 60 vendor class identifier (`1..=64` bytes in `0x20..=0x7e`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VendorClass(String);

impl VendorClass {
    fn is_valid(bytes: &[u8]) -> bool {
        (1..=MAX_CLIENT_OPT_LEN).contains(&bytes.len())
            && bytes.iter().all(|c| (0x20..=0x7e).contains(c))
    }

    /// Accept 1 to 64 printable ASCII characters.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::is_valid(s.as_bytes()).then(|| Self(s.to_owned()))
    }

    /// The vendor class as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The vendor class as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::str::FromStr for VendorClass {
    type Err = InvalidVendorClass;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(InvalidVendorClass)
    }
}

impl TryFrom<&str> for VendorClass {
    type Error = InvalidVendorClass;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for VendorClass {
    type Error = InvalidVendorClass;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if Self::is_valid(value.as_bytes()) {
            Ok(Self(value))
        } else {
            Err(InvalidVendorClass)
        }
    }
}

impl AsRef<str> for VendorClass {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for VendorClass {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl core::fmt::Display for VendorClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Error returned when parsing a colon-separated 6-octet Ethernet MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidMac {
    /// The text is not 17 characters long.
    Length,
    /// The bytes are not separated by colons.
    Separator,
    /// The text has a character that is not a hex digit.
    HexDigit,
}

impl core::fmt::Display for InvalidMac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Length => f.write_str("invalid MAC address length"),
            Self::Separator => f.write_str("expected ':' separator in MAC address"),
            Self::HexDigit => f.write_str("invalid hex digit in MAC address"),
        }
    }
}

impl std::error::Error for InvalidMac {}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse a colon-separated 6-octet Ethernet MAC address from ASCII bytes.
pub fn parse_mac_bytes(b: &[u8]) -> Result<[u8; 6], InvalidMac> {
    if b.len() != 17 {
        return Err(InvalidMac::Length);
    }
    let mut mac = [0u8; 6];
    for (i, slot) in mac.iter_mut().enumerate() {
        let off = i * 3;
        if i > 0 && b[off - 1] != b':' {
            return Err(InvalidMac::Separator);
        }
        let hi = hex_nibble(b[off]).ok_or(InvalidMac::HexDigit)?;
        let lo = hex_nibble(b[off + 1]).ok_or(InvalidMac::HexDigit)?;
        *slot = (hi << 4) | lo;
    }
    Ok(mac)
}

/// Parse a colon-separated 6-octet Ethernet MAC address (e.g. `02:11:22:33:44:55`).
pub fn parse_mac(s: &str) -> Result<[u8; 6], InvalidMac> {
    parse_mac_bytes(s.as_bytes())
}

/// Error returned when validating or parsing a unicast Ethernet MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidUnicastMac {
    /// The text is not a MAC address.
    Format(InvalidMac),
    /// The address is all zeros.
    Zero,
    /// The address is for a group of hosts.
    Multicast,
}

impl core::fmt::Display for InvalidUnicastMac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Format(e) => e.fmt(f),
            Self::Zero => f.write_str("all-zero MAC address is not valid"),
            Self::Multicast => f.write_str("multicast/broadcast MAC address is not valid"),
        }
    }
}

impl std::error::Error for InvalidUnicastMac {}

impl From<InvalidMac> for InvalidUnicastMac {
    fn from(e: InvalidMac) -> Self {
        Self::Format(e)
    }
}

/// Validated 6-octet IEEE 802 unicast Ethernet MAC address (non-zero, I/G bit clear).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnicastMac([u8; 6]);

impl UnicastMac {
    /// Accept an address that belongs to a single device.
    #[must_use]
    pub const fn new(mac: [u8; 6]) -> Option<Self> {
        match Self::checked(mac) {
            Ok(value) => Some(value),
            Err(_) => None,
        }
    }

    const fn checked(mac: [u8; 6]) -> Result<Self, InvalidUnicastMac> {
        if matches!(mac, [0, 0, 0, 0, 0, 0]) {
            return Err(InvalidUnicastMac::Zero);
        }
        if (mac[0] & 1) != 0 {
            return Err(InvalidUnicastMac::Multicast);
        }
        Ok(Self(mac))
    }

    /// The address as bytes.
    #[must_use]
    pub const fn get(self) -> [u8; 6] {
        self.0
    }
}

impl TryFrom<[u8; 6]> for UnicastMac {
    type Error = InvalidUnicastMac;

    fn try_from(mac: [u8; 6]) -> Result<Self, Self::Error> {
        Self::checked(mac)
    }
}

impl std::str::FromStr for UnicastMac {
    type Err = InvalidUnicastMac;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mac = parse_mac(s)?;
        Self::try_from(mac)
    }
}

impl From<UnicastMac> for [u8; 6] {
    fn from(m: UnicastMac) -> Self {
        m.0
    }
}

impl core::fmt::Display for UnicastMac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [o0, o1, o2, o3, o4, o5] = self.0;
        write!(f, "{o0:02x}:{o1:02x}:{o2:02x}:{o3:02x}:{o4:02x}:{o5:02x}")
    }
}

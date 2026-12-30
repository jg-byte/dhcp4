// SPDX-License-Identifier: GPL-3.0-only

//! Validated Linux interface names and indices.

/// Error returned when an interface index is 0 or exceeds `i32::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIfIndex;

impl core::fmt::Display for InvalidIfIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("interface index must be in 1..=2147483647")
    }
}

impl std::error::Error for InvalidIfIndex {}

/// Validated kernel network interface index (`1..=i32::MAX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IfIndex(u32);

impl IfIndex {
    /// Accept an index from 1 to `i32::MAX`.
    #[must_use]
    pub const fn new(v: u32) -> Option<Self> {
        if v >= 1 && v <= i32::MAX as u32 {
            Some(Self(v))
        } else {
            None
        }
    }

    /// The index as the kernel's unsigned type.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The index as the kernel's signed type.
    #[must_use]
    #[expect(clippy::cast_possible_wrap)]
    pub const fn as_i32(self) -> i32 {
        self.0 as i32
    }
}

impl core::fmt::Display for IfIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::str::FromStr for IfIndex {
    type Err = InvalidIfIndex;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v: u32 = s.parse().map_err(|_| InvalidIfIndex)?;
        Self::new(v).ok_or(InvalidIfIndex)
    }
}

impl TryFrom<u32> for IfIndex {
    type Error = InvalidIfIndex;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value).ok_or(InvalidIfIndex)
    }
}

impl From<IfIndex> for u32 {
    fn from(idx: IfIndex) -> Self {
        idx.0
    }
}

/// Maximum Linux network interface name length (`IFNAMSIZ - 1`).
pub const MAX_IFACE_NAME_LEN: usize = 15;

/// Error returned when parsing an invalid Linux network interface name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIfaceName;

impl core::fmt::Display for InvalidIfaceName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid network interface name")
    }
}

impl std::error::Error for InvalidIfaceName {}

#[must_use]
pub(super) fn is_valid_iface_name_bytes(b: &[u8]) -> bool {
    if b.is_empty() || b.len() > MAX_IFACE_NAME_LEN || b == b"." {
        return false;
    }
    let mut prev_dot = false;
    for &c in b {
        if c == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
                return false;
            }
            prev_dot = false;
        }
    }
    true
}

/// Validate a Linux network interface name used for socket binding and
/// `<lease_dir>/<iface>.leases` persistence (prevents path traversal and non-ASCII UTF-8).
#[must_use]
pub fn is_valid_iface_name(name: &str) -> bool {
    is_valid_iface_name_bytes(name.as_bytes())
}

/// Linux interface name accepted by [`is_valid_iface_name`], stored inline.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IfaceName {
    len: u8,
    bytes: [u8; MAX_IFACE_NAME_LEN],
}

impl IfaceName {
    /// Accept a valid interface name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let raw = s.as_bytes();
        if !is_valid_iface_name_bytes(raw) {
            return None;
        }
        let len = u8::try_from(raw.len()).ok()?;
        let mut bytes = [0u8; MAX_IFACE_NAME_LEN];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self { len, bytes })
    }

    /// The name as bytes, without a terminating NUL.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl core::fmt::Debug for IfaceName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("IfaceName").field(&self.as_str()).finish()
    }
}

impl core::fmt::Display for IfaceName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for IfaceName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for IfaceName {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl std::str::FromStr for IfaceName {
    type Err = InvalidIfaceName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(InvalidIfaceName)
    }
}

impl TryFrom<&str> for IfaceName {
    type Error = InvalidIfaceName;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for IfaceName {
    type Error = InvalidIfaceName;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

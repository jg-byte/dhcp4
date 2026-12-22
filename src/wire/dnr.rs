// SPDX-License-Identifier: GPL-3.0-only

//! RFC 9463 Section 5.1 DHCPv4 Discovery of Network-designated Resolvers (Option 162 - DNR).
//!
//! Encodes encrypted DNS resolver advertisements (DoT/DoH Authentication Domain
//! Name + IPv4 addresses + optional SvcParams) into a bounded RFC 2132 TLV payload.

use std::net::Ipv4Addr;

/// Maximum single DHCPv4 TLV option payload length.
const MAX_TLV_LEN: usize = 255;

/// Write an RFC 1035 wire-format DNS name into `out`, returning bytes written.
fn write_dns_name(raw: &[u8], out: &mut [u8]) -> Option<usize> {
    let trimmed = raw.strip_suffix(b".").unwrap_or(raw);
    if !super::is_valid_ascii_domain_bytes(trimmed, super::MAX_DOMAIN_NAME_LEN, true)
        || trimmed.len() + 2 > out.len()
    {
        return None;
    }
    let mut label_start = 0usize;
    let mut pos = 1usize;
    let mut label_len = 0usize;
    for &b in trimmed {
        if b == b'.' {
            out[label_start] = u8::try_from(label_len).ok()?;
            label_start = pos;
            pos += 1;
            label_len = 0;
        } else {
            out[pos] = b;
            pos += 1;
            label_len += 1;
        }
    }
    out[label_start] = u8::try_from(label_len).ok()?;
    out[pos] = 0;
    Some(pos + 1)
}

/// Write one RFC 9463 Section 5.1 DHCPv4 DNR instance payload into `out`, returning
/// bytes written (`<= out.len().min(MAX_TLV_LEN)`).
fn write_dnr_option(
    priority: u16,
    adn: &[u8],
    addrs: &[Ipv4Addr],
    svc_params: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if addrs.is_empty() {
        return None;
    }
    let max_len = out.len().min(MAX_TLV_LEN);
    if max_len < 6 {
        return None;
    }
    let adn_wire_len = write_dns_name(adn, &mut out[5..max_len])?;
    let adn_len = u8::try_from(adn_wire_len).ok()?;
    let addr_bytes_len = addrs.len().checked_mul(4)?;
    let addr_len = u8::try_from(addr_bytes_len).ok()?;

    let data_len_usize = 2usize
        .checked_add(1)?
        .checked_add(adn_wire_len)?
        .checked_add(1)?
        .checked_add(addr_bytes_len)?
        .checked_add(svc_params.len())?;
    let total_len = 2usize.checked_add(data_len_usize)?;
    if total_len > max_len {
        return None;
    }
    let data_len = u16::try_from(data_len_usize).ok()?;

    out[0..2].copy_from_slice(&data_len.to_be_bytes());
    out[2..4].copy_from_slice(&priority.to_be_bytes());
    out[4] = adn_len;
    let mut pos = 5 + adn_wire_len;
    out[pos] = addr_len;
    pos += 1;
    for ip in addrs {
        out[pos..pos + 4].copy_from_slice(&ip.octets());
        pos += 4;
    }
    out[pos..pos + svc_params.len()].copy_from_slice(svc_params);
    Some(pos + svc_params.len())
}

/// Encode a dotted ASCII domain name (e.g. `"dns.home.arpa"`) into RFC 1035
/// wire format (`\x03dns\x04home\x04arpa\x00`). Rejects empty names, empty
/// labels (`..`), labels `> 63` bytes, non-ASCII, or total length `> 255`.
#[must_use]
pub fn encode_dns_name(name: &str) -> Option<Vec<u8>> {
    let mut buf = [0u8; MAX_TLV_LEN];
    let len = write_dns_name(name.as_bytes(), &mut buf)?;
    Some(buf[..len].to_vec())
}

/// Validated RFC 9463 Section 5.1 Option 162 (Discovery of Network-designated Resolvers)
/// TLV payload (`<= 255` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnrOption(Vec<u8>);

impl DnrOption {
    /// Encode a validated RFC 9463 Section 5.1 DHCPv4 DNR instance payload.
    #[must_use]
    pub fn encode(
        priority: u16,
        adn: &super::DomainName,
        addrs: &[Ipv4Addr],
        svc_params: &[u8],
    ) -> Option<Self> {
        let mut buf = [0u8; MAX_TLV_LEN];
        let len = write_dnr_option(priority, adn.as_bytes(), addrs, svc_params, &mut buf)?;
        Some(Self(buf[..len].to_vec()))
    }

    /// The option's payload.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for DnrOption {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Encode one RFC 9463 Section 5.1 DHCPv4 DNR instance payload (for Option 162).
///
/// Format:
/// `[data_len: u16][priority: u16][adn_len: u8][adn][addr_len: u8][addrs][svc_params]`
///
/// Returns `None` if `adn` is invalid, `addrs` is empty, or total length exceeds 255.
#[must_use]
pub fn encode_dnr_option(
    priority: u16,
    adn: &str,
    addrs: &[Ipv4Addr],
    svc_params: &[u8],
) -> Option<Vec<u8>> {
    let mut buf = [0u8; MAX_TLV_LEN];
    let len = write_dnr_option(priority, adn.as_bytes(), addrs, svc_params, &mut buf)?;
    Some(buf[..len].to_vec())
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

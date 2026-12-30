// SPDX-License-Identifier: GPL-3.0-only

//! CLI `--pool` specification parsing and CIDR-based default pool range derivation.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;

use serde::Deserialize;

use super::{ClientSubnet, Reservation};
use crate::config::Object;
use crate::lease::{self, Ipv4Cidr, PrefixLen, UnicastIpv4};
use crate::netlink::IfaceName;
use crate::server::{DEFAULT_RELAY_HOPS, MAX_POOL_SIZE, PoolConfig, Relay};
use crate::wire::{DnrOption, DomainName, InvalidUnicastMac, Mtu};

/// Offset inside large (`span >= 150`) subnets reserved below dynamic DHCP leases
/// for static infrastructure / gateway / host reservations (e.g. `.1..=.99`).
const LARGE_POOL_OFFSET: u32 = 100;

/// Minimum upper-side host span (`last_host - side_lo >= 150`) before applying
/// [`LARGE_POOL_OFFSET`] instead of starting immediately above `anchor`.
const LARGE_POOL_THRESHOLD: u32 = 150;

fn parse_unicast_ip_list(s: &str) -> Result<Vec<UnicastIpv4>, String> {
    s.split(';')
        .map(|v| v.parse().map_err(|e| format!("bad IP {v:?}: {e}")))
        .collect()
}

/// Derive a safe in-subnet dynamic `[pool_start, pool_end]` around `anchor` (server or relay gateway),
/// excluding the network address, broadcast address, and `anchor` itself,
/// and clamped to [`MAX_POOL_SIZE`].
#[must_use]
pub fn default_pool_range(
    cidr: Ipv4Cidr,
    anchor: UnicastIpv4,
) -> Option<(UnicastIpv4, UnicastIpv4)> {
    ClientSubnet::try_from(cidr).ok()?;
    if !cidr.contains_host(anchor.get()) {
        return None;
    }

    let net = u32::from(cidr.network());
    let first_host = net.checked_add(1)?;
    let last_host = u32::from(cidr.broadcast()).checked_sub(1)?;
    if first_host > last_host {
        return None;
    }

    let anchor = u32::from(anchor.get());
    let lower = (first_host < anchor).then(|| (first_host, anchor - 1));
    let upper = (anchor < last_host).then(|| (anchor + 1, last_host));

    let (side_lo, side_hi, is_upper) = match (lower, upper) {
        (Some(l), Some(u)) => {
            if u.1 - u.0 >= l.1 - l.0 {
                (u.0, u.1, true)
            } else {
                (l.0, l.1, false)
            }
        }
        (None, Some(u)) => (u.0, u.1, true),
        (Some(l), None) => (l.0, l.1, false),
        (None, None) => return None,
    };

    let mut start = side_lo;
    if is_upper && side_hi - side_lo >= LARGE_POOL_THRESHOLD {
        let offset_start = net.saturating_add(LARGE_POOL_OFFSET);
        if offset_start > anchor && offset_start <= side_hi {
            start = offset_start;
        }
    }

    let max_span_offset = u32::try_from(MAX_POOL_SIZE - 1).ok()?;
    let end = side_hi.min(start.saturating_add(max_span_offset));

    let pool_start = UnicastIpv4::new(Ipv4Addr::from_bits(start))?;
    let pool_end = UnicastIpv4::new(Ipv4Addr::from_bits(end))?;
    Some((pool_start, pool_end))
}

fn parse_dnr(v: &str) -> Result<DnrOption, String> {
    // Format: priority:adn:ip1[;ip2...]
    let mut parts = v.splitn(3, ':');
    let (Some(p_s), Some(adn), Some(ips_s)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("dnr expects priority:adn:ip1[;ip2], got {v:?}"));
    };
    let priority: u16 = p_s.parse().map_err(|e| format!("dnr priority: {e}"))?;
    let adn_domain: DomainName = adn.parse().map_err(|e| format!("dnr adn {adn:?}: {e}"))?;
    let ips: Vec<Ipv4Addr> = parse_unicast_ip_list(ips_s)?
        .into_iter()
        .map(UnicastIpv4::get)
        .collect();
    DnrOption::encode(priority, &adn_domain, &ips, &[])
        .ok_or_else(|| format!("invalid RFC 9463 DNR option: {v:?}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservationSpec {
    mac: String,
    ip: UnicastIpv4,
}

/// Startup and live updates accept the same list. Resolve MACs after decoding
/// so a reload can report the offending pool without echoing its input.
#[derive(Default, Deserialize)]
#[serde(transparent)]
pub(super) struct ReservationList(Vec<Object<ReservationSpec>>);

impl ReservationList {
    pub(super) fn resolve(&self) -> Result<Vec<Reservation>, InvalidUnicastMac> {
        self.0
            .iter()
            .map(|Object(entry)| {
                Ok(Reservation {
                    mac: entry.mac.parse()?,
                    ip: entry.ip,
                })
            })
            .collect()
    }
}

fn lease_from_json<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<NonZeroU32>, D::Error> {
    Option::<String>::deserialize(de)?
        .as_deref()
        .map(lease::parse_lease_duration)
        .transpose()
        .map_err(serde::de::Error::custom)
}

fn dnr_from_json<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<DnrOption>, D::Error> {
    Option::<String>::deserialize(de)?
        .as_deref()
        .map(parse_dnr)
        .transpose()
        .map_err(serde::de::Error::custom)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PoolSpec {
    iface: Option<IfaceName>,
    server: Option<UnicastIpv4>,
    cidr: Option<Ipv4Cidr>,
    mask: Option<Ipv4Addr>,
    start: Option<UnicastIpv4>,
    end: Option<UnicastIpv4>,
    #[serde(default, deserialize_with = "lease_from_json")]
    lease: Option<NonZeroU32>,
    router: Option<UnicastIpv4>,
    #[serde(default)]
    dns: Vec<UnicastIpv4>,
    #[serde(default)]
    ntp: Vec<UnicastIpv4>,
    domain: Option<DomainName>,
    mtu: Option<Mtu>,
    #[serde(default, deserialize_with = "dnr_from_json")]
    dnr: Option<DnrOption>,
    #[serde(default)]
    reservations: ReservationList,
    #[serde(default)]
    exclusions: Vec<UnicastIpv4>,
    #[serde(default, rename = "reservationsOnly")]
    reservations_only: bool,
    #[serde(default, rename = "preserveClientName")]
    preserve_client_name: bool,
    #[serde(default)]
    relays: Vec<Object<Relay>>,
    hops: Option<u8>,
}

fn resolve_subnet(
    cidr: Option<Ipv4Cidr>,
    mask_prefix: Option<PrefixLen>,
    server_id: UnicastIpv4,
) -> Result<ClientSubnet, String> {
    let cidr = match (cidr, mask_prefix) {
        (Some(_), Some(_)) => return Err("pool cannot specify both cidr= and mask=".into()),
        (Some(cidr), None) => cidr,
        (None, Some(prefix)) => Ipv4Cidr::from_prefix(server_id.get(), prefix),
        (None, None) => return Err("pool missing cidr= or mask=".into()),
    };
    cidr.try_into().map_err(String::from)
}

/// Parse one `--pool` `key=value,...` argument into `(iface, PoolConfig)`.
///
/// Supports `cidr=A.B.C.D/N` (or backwards-compatible `mask=A.B.C.D`),
/// `lease=<int>[s|m|h|d]`, and optional `start=` / `end=` (when omitted,
/// [`default_pool_range`] derives a safe in-subnet range automatically).
pub fn parse_pool_spec(spec: &str) -> Result<(IfaceName, PoolConfig), String> {
    let mut pool = PoolSpec::default();
    let mut seen = BTreeSet::new();
    for item in spec.split(',') {
        let (k, v) = item
            .split_once('=')
            .ok_or_else(|| format!("expected key=value, got {item:?}"))?;
        if !matches!(k, "reserve" | "relay" | "exclude") && !seen.insert(k) {
            return Err(format!("duplicate pool key {k:?}"));
        }
        match k {
            "iface" => pool.iface = Some(v.parse().map_err(|e| format!("iface {v:?}: {e}"))?),
            "server" => pool.server = Some(v.parse().map_err(|e| format!("server {v:?}: {e}"))?),
            "cidr" => pool.cidr = Some(v.parse().map_err(|e| format!("cidr {v:?}: {e}"))?),
            "mask" => pool.mask = Some(v.parse().map_err(|e| format!("mask: {e}"))?),
            "start" => pool.start = Some(v.parse().map_err(|e| format!("start {v:?}: {e}"))?),
            "end" => pool.end = Some(v.parse().map_err(|e| format!("end {v:?}: {e}"))?),
            "lease" => {
                pool.lease =
                    Some(lease::parse_lease_duration(v).map_err(|e| format!("lease: {e}"))?);
            }
            "router" => pool.router = Some(v.parse().map_err(|e| format!("router {v:?}: {e}"))?),
            "dns" => pool.dns = parse_unicast_ip_list(v)?,
            "ntp" => pool.ntp = parse_unicast_ip_list(v)?,
            "domain" => pool.domain = Some(v.parse().map_err(|e| format!("domain {v:?}: {e}"))?),
            "mtu" => pool.mtu = Some(v.parse().map_err(|e| format!("mtu {v:?}: {e}"))?),
            "dnr" => pool.dnr = Some(parse_dnr(v)?),
            "exclude" => pool
                .exclusions
                .push(v.parse().map_err(|e| format!("exclude {v:?}: {e}"))?),
            "reservationsOnly" => {
                pool.reservations_only = v
                    .parse()
                    .map_err(|_| "reservationsOnly expects true or false")?;
            }
            "preserveClientName" => {
                pool.preserve_client_name = v
                    .parse()
                    .map_err(|_| "preserveClientName expects true or false")?;
            }
            "reserve" => {
                let (mac, ip) = v.split_once('=').ok_or("reserve expects MAC=IP")?;
                pool.reservations.0.push(Object(ReservationSpec {
                    mac: mac.to_owned(),
                    ip: ip.parse().map_err(|e| format!("reserve IP {ip:?}: {e}"))?,
                }));
            }
            "relay" => {
                let (source, gateway) = v.split_once('=').ok_or("relay expects SOURCE=GATEWAY")?;
                pool.relays.push(Object(Relay {
                    source: source
                        .parse()
                        .map_err(|e| format!("relay source {source:?}: {e}"))?,
                    gateway: gateway
                        .parse()
                        .map_err(|e| format!("relay gateway {gateway:?}: {e}"))?,
                }));
            }
            "hops" => pool.hops = Some(v.parse().map_err(|e| format!("hops {v:?}: {e}"))?),
            other => return Err(format!("unknown pool key {other:?}")),
        }
    }
    pool.resolve()
}

impl PoolSpec {
    pub(crate) fn resolve(self) -> Result<(IfaceName, PoolConfig), String> {
        let iface = self.iface.ok_or("pool missing iface")?;
        let server_id = self.server.ok_or("pool missing server")?;
        let mask_prefix = self
            .mask
            .map(|ip| PrefixLen::from_mask(ip).ok_or("non-contiguous or unsupported mask"))
            .transpose()?;
        let subnet = resolve_subnet(self.cidr, mask_prefix, server_id)?;
        let effective_cidr = subnet.cidr();
        let lease_secs = self.lease.ok_or("pool missing lease")?;
        let mut exclusions = BTreeSet::new();
        for ip in self.exclusions {
            if !exclusions.insert(ip.get()) {
                return Err(format!("duplicate exclusion {ip}"));
            }
        }
        let reservations = self
            .reservations
            .resolve()
            .map_err(|e| format!("reserve MAC: {e}"))?;
        let relays: Vec<_> = self.relays.into_iter().map(|Object(relay)| relay).collect();
        // A remote server contributes no address to the client subnet.
        // Leave space for the first relay gateway when deriving the range.
        let anchor = if effective_cidr.contains(server_id.get()) {
            server_id
        } else {
            relays
                .first()
                .ok_or("an off-subnet server requires a relay")?
                .gateway
        };
        let (pool_start, pool_end) = match (self.start, self.end) {
            (Some(start), Some(end)) => (start, end),
            (None, None) => default_pool_range(effective_cidr, anchor)
                .ok_or_else(|| format!("cannot derive a pool range in {effective_cidr}"))?,
            _ => return Err("pool must specify both start= and end=, or neither".to_string()),
        };

        Ok((
            iface,
            PoolConfig {
                server_id: server_id.into(),
                subnet,
                pool_start,
                pool_end,
                lease_secs,
                router: self.router,
                dns_servers: self.dns,
                ntp_servers: self.ntp,
                domain_name: self.domain,
                mtu: self.mtu,
                dnr: self.dnr,
                relays,
                relay_hops: self.hops.unwrap_or(DEFAULT_RELAY_HOPS),
                preserve_client_name: self.preserve_client_name,
                reservations_only: self.reservations_only,
                exclusions,
                reservations,
            },
        ))
    }
}

#[cfg(test)]
mod tests;

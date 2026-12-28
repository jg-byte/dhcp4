// SPDX-License-Identifier: GPL-3.0-only

//! CLI `--pool` specification parsing and CIDR-based default pool range derivation.

use crate::config::Object;
use crate::wire::Mtu;
use serde::Deserialize;
use std::net::Ipv4Addr;

use crate::lease::{Ipv4Cidr, PrefixLen, UnicastIpv4, parse_lease_duration};
use crate::netlink::IfaceName;
use crate::server::{DEFAULT_RELAY_HOPS, MAX_POOL_SIZE, PoolConfig, Relay, is_valid_subnet_host};
use crate::wire::{DnrOption, DomainName, InvalidUnicastMac, UnicastMac};

/// Offset inside large (`span >= 150`) subnets reserved below dynamic DHCP leases
/// for static infrastructure / gateway / host reservations (e.g. `.1..=.99`).
const LARGE_POOL_OFFSET: u32 = 100;

/// Minimum upper-side host span (`last_host - side_lo >= 150`) before applying
/// [`LARGE_POOL_OFFSET`] instead of starting immediately above `server_id`.
const LARGE_POOL_THRESHOLD: u32 = 150;

fn parse_unicast_ip_list(s: &str) -> Result<Vec<UnicastIpv4>, String> {
    s.split(';')
        .filter(|v| !v.is_empty())
        .map(|v| v.parse().map_err(|e| format!("bad IP {v:?}: {e}")))
        .collect()
}

/// Derive a safe in-subnet dynamic `[pool_start, pool_end]` around `server_id`,
/// excluding the network address, broadcast address, and `server_id` itself,
/// and clamped to [`MAX_POOL_SIZE`].
#[must_use]
pub fn default_pool_range(
    cidr: Ipv4Cidr,
    server_id: UnicastIpv4,
) -> Option<(UnicastIpv4, UnicastIpv4)> {
    let prefix = cidr.prefix_len()?;
    if prefix.get() > 30
        || !cidr.contains(server_id.get())
        || !is_valid_subnet_host(server_id.get(), server_id.get(), prefix)
    {
        return None;
    }

    let net = u32::from(cidr.network());
    let first_host = net.checked_add(1)?;
    let last_host = u32::from(cidr.broadcast()).checked_sub(1)?;
    if first_host > last_host {
        return None;
    }

    let srv = u32::from(server_id.get());
    let lower = (first_host < srv).then(|| (first_host, srv - 1));
    let upper = (srv < last_host).then(|| (srv + 1, last_host));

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
        if offset_start > srv && offset_start <= side_hi {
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
    pub(super) fn resolve(&self) -> Result<Vec<super::Reservation>, InvalidUnicastMac> {
        self.0
            .iter()
            .map(|Object(entry)| Ok((entry.mac.parse::<UnicastMac>()?.get(), entry.ip)))
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelaySpec {
    source: UnicastIpv4,
    gateway: UnicastIpv4,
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
    lease: Option<String>,
    router: Option<UnicastIpv4>,
    #[serde(default)]
    dns: Vec<UnicastIpv4>,
    #[serde(default)]
    ntp: Vec<UnicastIpv4>,
    domain: Option<DomainName>,
    mtu: Option<u16>,
    dnr: Option<String>,
    #[serde(default)]
    reservations: ReservationList,
    #[serde(default)]
    exclusions: Vec<UnicastIpv4>,
    #[serde(default, rename = "reservationsOnly")]
    reservations_only: bool,
    #[serde(default, rename = "preserveClientName")]
    preserve_client_name: bool,
    #[serde(default)]
    relays: Vec<RelaySpec>,
    hops: Option<u8>,
}

fn resolve_subnet(
    cidr: Option<Ipv4Cidr>,
    mask_prefix: Option<PrefixLen>,
    server_id: UnicastIpv4,
) -> Result<(PrefixLen, Ipv4Cidr), String> {
    match (cidr, mask_prefix) {
        (Some(_), Some(_)) => Err("pool cannot specify both cidr= and mask=".to_string()),
        (Some(c), None) => {
            if !c.contains(server_id.get()) {
                return Err(format!("server {server_id} is outside cidr"));
            }
            let prefix = c
                .prefix_len()
                .ok_or_else(|| "invalid cidr prefix".to_string())?;
            Ok((prefix, c))
        }
        (None, Some(prefix)) => {
            let derived = Ipv4Cidr::new(server_id.get(), prefix.get())
                .ok_or_else(|| "invalid server/mask combination".to_string())?;
            Ok((prefix, derived))
        }
        (None, None) => Err("pool missing cidr= or mask=".to_string()),
    }
}

/// Parse one `--pool` `key=value,...` argument into `(iface, PoolConfig)`.
///
/// Supports `cidr=A.B.C.D/N` (or backwards-compatible `mask=A.B.C.D`),
/// `lease=<int>[s|m|h|d]`, and optional `start=` / `end=` (when omitted,
/// [`default_pool_range`] derives a safe in-subnet range automatically).
pub fn parse_pool_spec(spec: &str) -> Result<(IfaceName, PoolConfig), String> {
    let mut pool = PoolSpec::default();
    let mut seen = std::collections::BTreeSet::new();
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
            "lease" => pool.lease = Some(v.to_owned()),
            "router" => pool.router = Some(v.parse().map_err(|e| format!("router {v:?}: {e}"))?),
            "dns" => pool.dns = parse_unicast_ip_list(v)?,
            "ntp" => pool.ntp = parse_unicast_ip_list(v)?,
            "domain" => pool.domain = Some(v.parse().map_err(|e| format!("domain {v:?}: {e}"))?),
            "mtu" => pool.mtu = Some(v.parse().map_err(|e| format!("mtu {v:?}: {e}"))?),
            "dnr" => pool.dnr = Some(v.to_owned()),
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
                pool.relays.push(RelaySpec {
                    source: source
                        .parse()
                        .map_err(|e| format!("relay source {source:?}: {e}"))?,
                    gateway: gateway
                        .parse()
                        .map_err(|e| format!("relay gateway {gateway:?}: {e}"))?,
                });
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
        let (subnet_mask, effective_cidr) = resolve_subnet(self.cidr, mask_prefix, server_id)?;
        if subnet_mask.get() > 30 {
            return Err("pool prefix must be in 8..=30".to_string());
        }
        let lease_secs = parse_lease_duration(self.lease.as_deref().ok_or("pool missing lease")?)
            .map_err(|e| format!("lease: {e}"))?;
        let mut exclusions = std::collections::BTreeSet::new();
        for ip in self.exclusions {
            if !exclusions.insert(ip.get()) {
                return Err(format!("duplicate exclusion {ip}"));
            }
        }
        let reservations = self
            .reservations
            .resolve()
            .map_err(|e| format!("reserve MAC: {e}"))?;
        let mtu = self
            .mtu
            .map(|v| Mtu::new(v).ok_or("invalid MTU"))
            .transpose()?;
        let dnr = self.dnr.as_deref().map(parse_dnr).transpose()?;
        let (pool_start, pool_end) = match (self.start, self.end) {
            (Some(start), Some(end)) => (start, end),
            (None, None) => default_pool_range(effective_cidr, server_id).ok_or_else(|| {
                format!("cannot derive default pool range for server {server_id}")
            })?,
            _ => return Err("pool must specify both start= and end=, or neither".to_string()),
        };

        Ok((
            iface,
            PoolConfig {
                server_id,
                subnet_mask,
                pool_start,
                pool_end,
                lease_secs,
                router: self.router,
                dns_servers: self.dns,
                ntp_servers: self.ntp,
                domain_name: self.domain,
                mtu,
                dnr,
                relays: self
                    .relays
                    .into_iter()
                    .map(|r| Relay {
                        source: r.source,
                        gateway: r.gateway,
                    })
                    .collect(),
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

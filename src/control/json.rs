// SPDX-License-Identifier: GPL-3.0-only

//! Responses as JSON, for people and scripts.

use std::fmt::Write as _;

#[cfg(any(target_os = "linux", test))]
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Lease, Page, Pool, Probing, Refusal, Response, Saving, Statistics, Status};
use crate::server::AddressState;

fn mac(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn status(s: &Status) -> Value {
    json!({
        "version": s.version.map(|p| p.to_string()).join("."),
        "uptimeSeconds": s.uptime.as_secs(),
        "interfaces": s.interfaces,
        "pools": s.pools,
        "arpProbe": match s.probing {
            Probing::Off => "off",
            Probing::Ready => "ready",
            Probing::HelperLost => "helper lost",
        },
        "leaseSaving": match s.saving {
            Saving::Off => "off",
            Saving::Ok => "ok",
            Saving::Failing => "failing",
        },
    })
}

fn statistics(s: &Statistics) -> Value {
    json!({
        "dhcp": {
            "received": s.dhcp_received,
            "malformed": s.dhcp_malformed,
            "replies": s.dhcp_replies,
            "sendFailed": s.dhcp_send_failed,
        },
        "probes": {
            "started": s.probes_started,
            "noConflict": s.probes_no_conflict,
            "conflict": s.probes_conflict,
            "failed": s.probes_failed,
        },
        "saves": { "succeeded": s.saves, "failed": s.saves_failed },
        "control": { "requests": s.control_requests, "refused": s.control_refused },
    })
}

fn pool(p: &Pool) -> Value {
    let c = p.counts;
    json!({
        "iface": p.iface.to_string(),
        "serverId": p.server_id.to_string(),
        "prefixLength": p.prefix_len,
        "servesRelays": p.relay,
        "start": p.start.to_string(),
        "end": p.end.to_string(),
        "addresses": {
            "free": c.free,
            "probing": c.probing,
            "offered": c.offered,
            "bound": c.bound,
            "quarantined": c.quarantined,
            "reserved": c.reserved,
        },
    })
}

/// A lease, with its RFC 4388 status: active if bound, otherwise unassigned.
#[must_use]
pub fn lease(l: &Lease) -> Value {
    json!({
        "iface": l.iface.to_string(),
        "address": l.addr.to_string(),
        "state": l.state,
        "leasequery": if l.state == AddressState::Bound { "active" } else { "unassigned" },
        "reserved": l.reserved,
        "reservedFor": l.reserved_for.map(mac),
        "mac": l.mac.map(mac),
        "clientId": l.client_id.map(|id| hex(id.as_bytes())),
        "remainingSeconds": l.remaining.as_secs(),
    })
}

fn page<T>(p: &Page<T>, item: impl Fn(&T) -> Value) -> Value {
    json!({
        "items": p.items.iter().map(item).collect::<Vec<_>>(),
        "identitiesWithheld": p.withheld,
    })
}

fn refusal(r: Refusal) -> Value {
    let leasequery = (r == Refusal::Unmanaged).then_some("unknown");
    json!({ "error": r.to_string(), "leasequery": leasequery })
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn display<S: serde::Serializer>(
    value: &impl std::fmt::Display,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn reload(result: Result<usize, super::ReloadError>) -> Value {
    match result {
        Ok(pools) => json!({"version": 2, "applied": true, "pools": pools}),
        Err(error) => {
            let mut reply = json!(error);
            reply["version"] = json!(2);
            reply["applied"] = json!(false);
            reply
        }
    }
}

/// Accept only replies the server could have emitted. A refusal must never
/// pass through additional fields supplied by a peer.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn checked_reload(reply: Value) -> std::io::Result<Value> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid reload result");
    let result = match reply["applied"].as_bool() {
        Some(true) => Ok(reply["pools"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| super::RELOAD_POOLS.contains(n))
            .ok_or_else(invalid)?),
        Some(false) => Err(super::ReloadError::deserialize(&reply).map_err(|_| invalid())?),
        None => return Err(invalid()),
    };
    if reply != reload(result) {
        return Err(invalid());
    }
    Ok(reply)
}

/// Both versions expose only these fields. Only a bound lease may identify a client.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn inventory_lease(lease: &Lease, name: Option<crate::wire::Hostname>) -> Value {
    let bound = lease.state == AddressState::Bound;
    let mut item = json!({
        "role": "server",
        "interface": lease.iface.as_str(),
        "address": lease.addr,
        "state": lease.state,
        "reserved": lease.reserved,
        "mac": lease.mac.filter(|_| bound).map(mac),
        "remainingSeconds": lease.remaining.as_secs(),
    });
    if bound && let Some(name) = name {
        item["hostname"] = json!(name.as_str());
    }
    item
}

/// As for binary control messages, require the canonical encoding. Comparing
/// the entire object rejects extra fields, including private identifiers.
#[cfg(any(target_os = "linux", test))]
fn checked_inventory_lease(item: &Value) -> Option<()> {
    let lease = Lease {
        iface: Deserialize::deserialize(&item["interface"]).ok()?,
        addr: Deserialize::deserialize(&item["address"]).ok()?,
        state: Deserialize::deserialize(&item["state"]).ok()?,
        reserved: item["reserved"].as_bool()?,
        mac: match item["mac"].as_str() {
            Some(mac) => Some(crate::wire::parse_mac(mac).ok()?),
            None => None,
        },
        remaining: std::time::Duration::from_secs(item["remainingSeconds"].as_u64()?),
        client_id: None,
        reserved_for: None,
    };
    let name = Deserialize::deserialize(&item["hostname"]).ok()?;
    (lease.valid_inventory() && *item == inventory_lease(&lease, name)).then_some(())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn inventory(page: &Page<Lease>) -> Value {
    let items: Vec<_> = page
        .items
        .iter()
        .map(|lease| inventory_lease(lease, None))
        .collect();
    json!({"version":1,"leases":items})
}

/// Validate each page before joining it. Never pass untrusted rows or error
/// objects straight through to the CLI.
#[cfg(any(target_os = "linux", test))]
pub(super) fn named_inventory(
    mut ask: impl FnMut(u32) -> std::io::Result<Value>,
) -> std::io::Result<Value> {
    use std::io;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid inventory page");
    let mut cursor = 0;
    let mut leases = Vec::new();
    loop {
        let mut page = ask(cursor)?;
        if page["version"] != 2 {
            return Err(invalid());
        }
        if let Some(error) = page.get("error") {
            return match error.as_str() {
                Some("forbidden" | "malformed") => Ok(json!({"version":2,"error":error})),
                _ => Err(invalid()),
            };
        }
        let next = page.get("next").ok_or_else(invalid)?.clone();
        let rows = page["leases"].as_array_mut().ok_or_else(invalid)?;
        if rows.len() > super::PAGE_LEN
            || (!next.is_null() && rows.len() != super::PAGE_LEN)
            || rows
                .iter()
                .any(|item| checked_inventory_lease(item).is_none())
        {
            return Err(invalid());
        }
        leases.append(rows);
        if next.is_null() {
            return Ok(json!({"version": 2, "leases": leases}));
        }
        cursor = next
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > cursor)
            .ok_or_else(invalid)?;
    }
}

/// `response` as JSON.
#[must_use]
pub fn to_json(response: &Response) -> Value {
    match response {
        Response::Status(s) => status(s),
        Response::Statistics(s) => statistics(s),
        Response::Pools(p) => page(p, pool),
        Response::Leases(p) => page(p, lease),
        Response::Refused(r) => refusal(*r),
    }
}

#[cfg(test)]
mod tests;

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

/// A portable read-only lease inventory. Explicitly select the public fields.
#[cfg(any(target_os = "linux", test))]
pub(super) fn inventory(page: &Page<Lease>) -> Value {
    let items: Vec<_> = page
        .items
        .iter()
        .map(|l| {
            json!({
                "role": "server",
                "interface": l.iface.to_string(),
                "address": l.addr.to_string(),
                "state": l.state,
                "reserved": l.reserved,
                "mac": l.mac.map(mac),
                "remainingSeconds": l.remaining.as_secs(),
            })
        })
        .collect();
    json!({"version":1,"leases":items})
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

// SPDX-License-Identifier: GPL-3.0-only

//! Bounded reservation requests on the management socket.

use std::fmt::{Display, Formatter};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};

use crate::lease::{Ipv4Cidr, UnicastIpv4};
use crate::netlink::IfaceName;
use crate::server::AddressState;

pub(crate) const HEADER: [u8; 2] = [2, 1];
pub(crate) const MAX_LEN: usize = 192 * 1024;
pub(crate) const POOL_COUNT: RangeInclusive<usize> = 1..=32;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct PoolTarget {
    #[serde(serialize_with = "display")]
    pub interface: IfaceName,
    #[serde(serialize_with = "display")]
    pub server: UnicastIpv4,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<Ipv4Cidr>,
}

/// A refusal includes pool details only after the caller passes authorization.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(
    tag = "error",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub(crate) enum ReloadError {
    Forbidden,
    InvalidLength,
    Malformed,
    PoolCount,
    UnknownPool(PoolTarget),
    AmbiguousPool(PoolTarget),
    DuplicatePool(PoolTarget),
    InvalidMac(PoolTarget),
    InvalidPool(PoolTarget),
    RequiresRestart(PoolTarget),
    StorageUnavailable(PoolTarget),
    DuplicateReservation {
        #[serde(flatten)]
        pool: PoolTarget,
        address: Ipv4Addr,
    },
    InvalidAddress {
        #[serde(flatten)]
        pool: PoolTarget,
        address: Ipv4Addr,
    },
    Conflict {
        #[serde(flatten)]
        pool: PoolTarget,
        address: Ipv4Addr,
        state: AddressState,
        remaining_seconds: u64,
    },
}

pub(crate) type Outcome = Result<usize, ReloadError>;

/// Read locally and send exactly one request. The daemon never opens a path.
pub(crate) fn send(
    input: impl Read,
    exchange: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<Outcome> {
    let mut message = HEADER.to_vec();
    input.take(MAX_LEN as u64 + 1).read_to_end(&mut message)?;
    if message.len() > HEADER.len() + MAX_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reservation document exceeds 192 KiB",
        ));
    }
    decode(&exchange(&message)?)
}

fn display<S: serde::Serializer>(value: &impl Display, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

pub(crate) fn report(result: Outcome) -> Value {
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

// Reload results are flat objects. Reject duplicate keys before a JSON map
// could overwrite them, even when two keys have identical values.
struct ReloadReplyVisitor;

impl<'de> serde::de::Visitor<'de> for ReloadReplyVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("a reservation reload result")
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let mut fields = Map::new();
        while let Some((key, value)) = map.next_entry()? {
            if fields.insert(key, value).is_some() {
                return Err(serde::de::Error::custom("duplicate reload field"));
            }
        }
        Ok(Value::Object(fields))
    }
}

/// Accept only replies the server could have emitted. A refusal must never
/// pass through additional fields supplied by a peer.
fn decode(bytes: &[u8]) -> io::Result<Outcome> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid reload result");
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let reply = de
        .deserialize_map(ReloadReplyVisitor)
        .map_err(|_| invalid())?;
    de.end().map_err(|_| invalid())?;
    let result = match reply["applied"].as_bool() {
        Some(true) => Ok(reply["pools"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| POOL_COUNT.contains(n))
            .ok_or_else(invalid)?),
        Some(false) => Err(ReloadError::deserialize(&reply).map_err(|_| invalid())?),
        None => return Err(invalid()),
    };
    // Require exactly the expected fields, independent of order and spacing.
    if reply != report(result) {
        return Err(invalid());
    }
    Ok(result)
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: GPL-3.0-only

//! Bounded reservation requests on the management socket.

use std::io::{self, Read};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{AddressState, IfaceName};
use crate::lease::{Ipv4Cidr, UnicastIpv4};

pub(crate) const HEADER: [u8; 2] = [2, 1];
pub(crate) const MAX_LEN: usize = 192 * 1024;
pub(crate) const POOL_COUNT: std::ops::RangeInclusive<usize> = 1..=32;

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

fn display<S: serde::Serializer>(
    value: &impl std::fmt::Display,
    serializer: S,
) -> Result<S::Ok, S::Error> {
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

/// Accept only replies the server could have emitted. A refusal must never
/// pass through additional fields supplied by a peer.
fn decode(bytes: &[u8]) -> io::Result<Outcome> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid reload result");
    let reply: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let result = match reply["applied"].as_bool() {
        Some(true) => Ok(reply["pools"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| POOL_COUNT.contains(n))
            .ok_or_else(invalid)?),
        Some(false) => Err(ReloadError::deserialize(&reply).map_err(|_| invalid())?),
        None => return Err(invalid()),
    };
    // Compare the original bytes so duplicate keys cannot be hidden by Value.
    if bytes != report(result).to_string().as_bytes() {
        return Err(invalid());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_replies_reject_unexpected_fields_and_contradictory_results() {
        for invalid in [
            json!({"version":1,"applied":true,"pools":1}),
            json!({"version":2,"applied":true,"pools":33}),
            json!({"version":2,"applied":true,"pools":1,"error":"forbidden"}),
            json!({"version":2,"applied":false,"error":"unknownPool"}),
            json!({"version":2,"applied":false,"error":"forbidden","clientId":"unexpected"}),
        ] {
            assert!(decode(invalid.to_string().as_bytes()).is_err());
        }
        assert!(decode(br#"{"applied":false,"applied":true,"pools":1,"version":2}"#).is_err());
    }

    #[test]
    fn reject_oversize_input_before_contacting_the_server() {
        let result = send(io::repeat(b' '), |_| panic!("oversize request was sent"));
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }
}

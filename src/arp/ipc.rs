// SPDX-License-Identifier: GPL-3.0-only

//! The protocol between `dhcp4d` and the ARP helper, `dhcp4arp`.
//!
//! `dhcp4d` never holds a packet socket. To learn whether another host already
//! uses an address before offering it, it asks the helper to probe it, over a
//! connected `AF_UNIX` `SOCK_SEQPACKET` channel. Each request and response
//! is a fixed-size message, whether connected by a launcher or the helper.
//!
//! A request is [`REQUEST_LEN`] bytes:
//!
//! | Offset | Size | Field                                                   |
//! | ------ | ---- | ------------------------------------------------------- |
//! | 0      | 1    | version, [`VERSION`]                                    |
//! | 1      | 1    | kind: 1 probe, 2 cancel                                 |
//! | 2      | 6    | probe: the client's hardware address                    |
//! | 8      | 8    | token, big-endian, not zero                             |
//! | 16     | 4    | probe: the address                                      |
//! | 20     | 1    | probe: the interface name's length, 1 to 15             |
//! | 21     | 15   | probe: the interface name, zero-padded                  |
//! | 36     | 4    | zero                                                    |
//!
//! A response is [`RESPONSE_LEN`] bytes:
//!
//! | Offset | Size | Field                                                   |
//! | ------ | ---- | ------------------------------------------------------- |
//! | 0      | 1    | version, [`VERSION`]                                    |
//! | 1      | 1    | kind: `0x81` result                                     |
//! | 2      | 1    | outcome: 1 no conflict, 2 conflict, 3 cancelled, 4 unavailable |
//! | 3      | 5    | zero                                                    |
//! | 8      | 8    | token of the probe, big-endian                          |
//!
//! Fields a kind does not use, and padding, must be zero. A message of the
//! wrong size, version or kind, or with a nonzero unused byte, is refused
//! whole: each side treats the other's messages as untrusted.
//!
//! The client's hardware address is sent so that the helper can ignore the
//! client's own answers: a client asking for its previous address may still
//! be using it.

use std::net::Ipv4Addr;
use std::num::NonZeroU64;
use std::ops::Range;

use crate::netlink::{IfaceName, MAX_IFACE_NAME_LEN};

/// The protocol version this build speaks.
pub const VERSION: u8 = 1;
/// The size of every request.
pub const REQUEST_LEN: usize = 40;
/// The size of every response.
pub const RESPONSE_LEN: usize = 16;

const KIND_PROBE: u8 = 1;
const KIND_CANCEL: u8 = 2;
const KIND_RESULT: u8 = 0x81;

const NAME_AT: usize = 21;
const NAME_END: usize = NAME_AT + MAX_IFACE_NAME_LEN;
const _: () = assert!(NAME_END == 36);

/// Names one probe, from request to result. `dhcp4d` never reuses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token(NonZeroU64);

impl From<NonZeroU64> for Token {
    fn from(value: NonZeroU64) -> Self {
        Self(value)
    }
}

impl Token {
    /// A token with this value. `None` for zero.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// The token's value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Probe `address` on `iface` for another host using it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    /// Identifies the probe in the answer.
    pub token: Token,
    /// Interface to probe on.
    pub iface: IfaceName,
    /// Address to probe for.
    pub address: Ipv4Addr,
    /// The client the address is for, whose own answers do not count.
    pub client_mac: [u8; 6],
}

/// A message from `dhcp4d` to the helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Start a probe.
    Probe(Probe),
    /// Stop the probe with this token; its result is [`Outcome::Cancelled`].
    Cancel(Token),
}

/// How a probe ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every probe was sent and no other host answered: no conflict was
    /// observed, which is not proof that none exists.
    NoConflict,
    /// Another host uses the address.
    Conflict,
    /// `dhcp4d` cancelled the probe.
    Cancelled,
    /// The helper would not or could not probe: nothing is known.
    Unavailable,
}

/// A message from the helper to `dhcp4d`: how the probe `token` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    /// The probe that ended.
    pub token: Token,
    /// How it ended.
    pub outcome: Outcome,
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The message has the first length instead of the second.
    #[error("a message of {0} bytes, not {1}")]
    Length(usize, usize),
    /// The message has this other protocol version.
    #[error("protocol version {0}, not {VERSION}")]
    Version(u8),
    /// The message has this unknown kind.
    #[error("unknown message kind {0:#04x}")]
    Kind(u8),
    /// The message has this unknown outcome.
    #[error("unknown outcome {0}")]
    Outcome(u8),
    /// The token is zero.
    #[error("token 0")]
    Token,
    /// The interface name is invalid.
    #[error("invalid interface name")]
    Name,
    /// The byte at this offset should be zero.
    #[error("a nonzero byte at offset {0}, which must be zero")]
    Padding(usize),
}

/// `bytes` as an array of exactly `N` bytes.
fn exact<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], DecodeError> {
    bytes
        .try_into()
        .map_err(|_| DecodeError::Length(bytes.len(), N))
}

/// Refuse a nonzero byte in `bytes[range]`.
fn zero(bytes: &[u8], range: Range<usize>) -> Result<(), DecodeError> {
    match bytes[range.clone()].iter().position(|&b| b != 0) {
        Some(at) => Err(DecodeError::Padding(range.start + at)),
        None => Ok(()),
    }
}

fn token_at(bytes: &[u8]) -> Result<Token, DecodeError> {
    let mut be = [0; 8];
    be.copy_from_slice(&bytes[8..16]);
    Token::new(u64::from_be_bytes(be)).ok_or(DecodeError::Token)
}

impl Request {
    /// The request as sent on the channel.
    #[must_use]
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut out = [0; REQUEST_LEN];
        out[0] = VERSION;
        match self {
            Self::Probe(probe) => {
                out[1] = KIND_PROBE;
                out[2..8].copy_from_slice(&probe.client_mac);
                out[8..16].copy_from_slice(&probe.token.get().to_be_bytes());
                out[16..20].copy_from_slice(&probe.address.octets());
                let name = probe.iface.as_bytes();
                // An `IfaceName` is 1 to 15 bytes.
                out[20] = u8::try_from(name.len()).unwrap_or(0);
                out[NAME_AT..NAME_AT + name.len()].copy_from_slice(name);
            }
            Self::Cancel(token) => {
                out[1] = KIND_CANCEL;
                out[8..16].copy_from_slice(&token.get().to_be_bytes());
            }
        }
        out
    }

    /// Read a request received on the channel.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let bytes = exact::<REQUEST_LEN>(bytes)?;
        if bytes[0] != VERSION {
            return Err(DecodeError::Version(bytes[0]));
        }
        zero(bytes, NAME_END..REQUEST_LEN)?;
        let token = token_at(bytes)?;
        match bytes[1] {
            KIND_PROBE => {
                let len = usize::from(bytes[20]);
                if !(1..=MAX_IFACE_NAME_LEN).contains(&len) {
                    return Err(DecodeError::Name);
                }
                zero(bytes, NAME_AT + len..NAME_END)?;
                let iface = std::str::from_utf8(&bytes[NAME_AT..NAME_AT + len])
                    .ok()
                    .and_then(IfaceName::parse)
                    .ok_or(DecodeError::Name)?;
                let mut client_mac = [0; 6];
                client_mac.copy_from_slice(&bytes[2..8]);
                let mut address = [0; 4];
                address.copy_from_slice(&bytes[16..20]);
                Ok(Self::Probe(Probe {
                    token,
                    iface,
                    address: Ipv4Addr::from(address),
                    client_mac,
                }))
            }
            KIND_CANCEL => {
                zero(bytes, 2..8)?;
                zero(bytes, 16..NAME_END)?;
                Ok(Self::Cancel(token))
            }
            kind => Err(DecodeError::Kind(kind)),
        }
    }
}

impl Outcome {
    const fn code(self) -> u8 {
        match self {
            Self::NoConflict => 1,
            Self::Conflict => 2,
            Self::Cancelled => 3,
            Self::Unavailable => 4,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::NoConflict),
            2 => Some(Self::Conflict),
            3 => Some(Self::Cancelled),
            4 => Some(Self::Unavailable),
            _ => None,
        }
    }
}

impl Response {
    /// The response as sent on the channel.
    #[must_use]
    pub fn encode(&self) -> [u8; RESPONSE_LEN] {
        let mut out = [0; RESPONSE_LEN];
        out[0] = VERSION;
        out[1] = KIND_RESULT;
        out[2] = self.outcome.code();
        out[8..16].copy_from_slice(&self.token.get().to_be_bytes());
        out
    }

    /// Read a response received on the channel.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let bytes = exact::<RESPONSE_LEN>(bytes)?;
        if bytes[0] != VERSION {
            return Err(DecodeError::Version(bytes[0]));
        }
        if bytes[1] != KIND_RESULT {
            return Err(DecodeError::Kind(bytes[1]));
        }
        let outcome = Outcome::from_code(bytes[2]).ok_or(DecodeError::Outcome(bytes[2]))?;
        zero(bytes, 3..8)?;
        Ok(Self {
            token: token_at(bytes)?,
            outcome,
        })
    }
}

#[cfg(test)]
mod tests;

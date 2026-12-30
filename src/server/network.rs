// SPDX-License-Identifier: GPL-3.0-only

//! Client address space and the address clients use to reach the server.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::str::FromStr;

use super::PoolConfig;
use crate::lease::{InvalidUnicastIpv4, Ipv4Cidr, PrefixLen, UnicastIpv4};

/// A client subnet with a DHCP pool prefix (/8 through /30).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientSubnet {
    network: Ipv4Addr,
    prefix: PrefixLen,
}

impl ClientSubnet {
    /// The normalized network, independent of the server identifier.
    #[must_use]
    pub const fn cidr(self) -> Ipv4Cidr {
        Ipv4Cidr::from_prefix(self.network, self.prefix)
    }

    /// The prefix to advertise to clients.
    #[must_use]
    pub const fn prefix(self) -> PrefixLen {
        self.prefix
    }
}

impl TryFrom<Ipv4Cidr> for ClientSubnet {
    type Error = &'static str;

    fn try_from(cidr: Ipv4Cidr) -> Result<Self, Self::Error> {
        let prefix = cidr
            .prefix_len()
            .filter(|p| p.get() <= 30)
            .ok_or("pool prefix must be in 8..=30")?;
        Ok(Self {
            network: cidr.network(),
            prefix,
        })
    }
}

impl FromStr for ClientSubnet {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ipv4Cidr::parse(s)
            .ok_or("invalid client subnet")?
            .try_into()
    }
}

/// DHCP Option 54. One reachable server may serve many client networks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerIdentifier(UnicastIpv4);

impl ServerIdentifier {
    /// The validated address, for example when also used as the router.
    #[must_use]
    pub const fn address(self) -> UnicastIpv4 {
        self.0
    }

    /// Address for unicast requests to this server.
    #[must_use]
    pub const fn get(self) -> Ipv4Addr {
        self.0.get()
    }
}

impl FromStr for ServerIdentifier {
    type Err = InvalidUnicastIpv4;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(Self)
    }
}

impl From<UnicastIpv4> for ServerIdentifier {
    fn from(address: UnicastIpv4) -> Self {
        Self(address)
    }
}

/// A configured relay gateway matched against the transport sender.
pub(super) struct AuthorizedRelay(UnicastIpv4);

impl AuthorizedRelay {
    /// The verified gateway for the reply.
    #[must_use]
    pub(super) const fn gateway(self) -> UnicastIpv4 {
        self.0
    }
}

impl PoolConfig {
    /// Whether this pool may answer a request relayed through `giaddr`,
    /// counting `hops`, that arrived from `source` on the pool's interface:
    /// sent from UDP port 67 by one of its [`super::Relay`]s, exactly as listed,
    /// within [`PoolConfig::relay_hops`].
    ///
    /// Relays that send from other ports (RFC 8357) are refused on purpose.
    /// [`super::Pool::handle_from`] performs this check before allocation.
    #[must_use]
    pub fn admits_relay(&self, source: SocketAddrV4, giaddr: Ipv4Addr, hops: u8) -> bool {
        self.authorize_relay(source, giaddr, hops).is_some()
    }

    /// Check the transport sender, gateway and hop limit together.
    #[must_use]
    pub(super) fn authorize_relay(
        &self,
        source: SocketAddrV4,
        giaddr: Ipv4Addr,
        hops: u8,
    ) -> Option<AuthorizedRelay> {
        if source.port() != crate::wire::DHCP_SERVER_PORT || hops > self.relay_hops {
            return None;
        }
        self.relays
            .iter()
            .find(|r| r.source.get() == *source.ip() && r.gateway.get() == giaddr)
            .map(|r| AuthorizedRelay(r.gateway))
    }
}

// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;

use super::{ClientSubnet, MAX_POOL_SIZE, Pool, PoolConfig};
use crate::lease::{Ipv4Cidr, PrefixLen, UnicastIpv4};

/// An accepted pool has its range in order, inside the subnet, without the network
/// or broadcast address or the server's own. Covers ranges of up to five addresses
/// and those more than one over `MAX_POOL_SIZE`, without a router, relays or
/// reservations. Unit tests check those and the exact size limit.
#[kani::proof]
#[kani::unwind(8)]
fn pool_new_validates_config_invariants() {
    let Some(server_id) = UnicastIpv4::new(Ipv4Addr::from(kani::any::<[u8; 4]>())) else {
        return;
    };
    let Some(subnet_mask) = PrefixLen::from_mask(Ipv4Addr::from(kani::any::<[u8; 4]>())) else {
        return;
    };
    let Some(pool_start) = UnicastIpv4::new(Ipv4Addr::from(kani::any::<[u8; 4]>())) else {
        return;
    };
    let Some(pool_end) = UnicastIpv4::new(Ipv4Addr::from(kani::any::<[u8; 4]>())) else {
        return;
    };
    // Bound symbolic span for CBMC allocation tractability while still covering
    // both valid spans and > MAX_POOL_SIZE rejection paths.
    let s = u32::from(pool_start.get());
    let e = u32::from(pool_end.get());
    kani::assume(e < s || e - s <= 4 || e - s > MAX_POOL_SIZE as u32);

    // The configured subnet is independent of the server identifier.
    let network = Ipv4Addr::from(kani::any::<[u8; 4]>());
    let Ok(subnet) = ClientSubnet::try_from(Ipv4Cidr::from_prefix(network, subnet_mask)) else {
        return;
    };
    let cfg = PoolConfig {
        server_id: server_id.into(),
        subnet,
        pool_start,
        pool_end,
        lease_secs: NonZeroU32::new(3600).unwrap(),
        router: None,
        dns_servers: vec![],
        ntp_servers: vec![],
        domain_name: None,
        mtu: None,
        dnr: None,
        relays: vec![],
        relay_hops: crate::server::DEFAULT_RELAY_HOPS,
        preserve_client_name: false,
        exclusions: BTreeSet::new(),
        reservations_only: false,
        reservations: vec![],
    };
    let built = Pool::new(cfg);
    kani::cover!(built.is_some(), "valid PoolConfig is accepted");
    kani::cover!(built.is_none(), "invalid PoolConfig is rejected");
    if let Some(pool) = built {
        let prefix = subnet_mask.get();
        let mask_u32 = u32::from(subnet_mask.to_mask());
        let srv_u32 = u32::from(server_id.get());
        let net = u32::from(network) & mask_u32;
        assert_eq!(srv_u32 & mask_u32, net);
        assert_eq!(pool.slots.len() as u64, u64::from(e) + 1 - u64::from(s));
        assert_eq!(s & mask_u32, net);
        assert_eq!(e & mask_u32, net);
        if prefix < 31 {
            let bcast = net | !mask_u32;
            assert!(s != net && s != bcast);
            assert!(e != net && e != bcast);
        }

        assert!(s <= e);
        assert!(srv_u32 < s || srv_u32 > e);
        assert!(pool.slots.len() <= MAX_POOL_SIZE);
    }
}

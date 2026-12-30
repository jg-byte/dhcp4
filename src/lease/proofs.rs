// SPDX-License-Identifier: GPL-3.0-only

//! Kani proof harnesses for the `lease` module.

use std::net::Ipv4Addr;

use super::{
    MAX_LEASE_SECS, MIN_LEASE_SECS, MIN_RENEW_RETRY_SECS, PrefixLen, UnicastIpv4, compute_timers,
    mask_to_prefix, renew_backoff_secs, retry_backoff_secs, validate_lease,
};
use crate::wire::{Mtu, OP_BOOTREPLY, Packet};

/// For every input: `mask_to_prefix` accepts exactly the contiguous masks of 8 to
/// 32 bits; `compute_timers` rejects leases below the minimum, clamps those above
/// the maximum and keeps the timers in order; and retry delays stay in range and
/// round as documented. Unit tests check that the server's T1 and T2 are used.
#[kani::proof]
fn accepted_lease_is_valid_and_timers_ordered() {
    let mask = Ipv4Addr::from(kani::any::<[u8; 4]>());
    let bits = u32::from(mask);
    let prefix_bits = bits.leading_ones();
    let contiguous = prefix_bits + bits.trailing_zeros() == 32;
    assert_eq!(
        mask_to_prefix(mask).is_some(),
        contiguous && prefix_bits >= 8
    );
    if let Some(prefix) = mask_to_prefix(mask) {
        assert!((8..=32).contains(&prefix));
        let expected = if prefix == 32 {
            u32::MAX
        } else {
            !((1u32 << (32 - prefix)) - 1)
        };
        assert_eq!(u32::from(mask), expected);
    }
    if let Some(p) = PrefixLen::from_mask(mask) {
        assert_eq!(p.to_mask(), mask);
    }

    let raw_lease: u32 = kani::any();
    let h1: Option<u32> = if kani::any() { Some(kani::any()) } else { None };
    let h2: Option<u32> = if kani::any() { Some(kani::any()) } else { None };
    match compute_timers(raw_lease, h1, h2) {
        None => {
            assert!(raw_lease < MIN_LEASE_SECS);
        }
        Some((lease, t1, t2)) => {
            assert!(raw_lease >= MIN_LEASE_SECS);
            assert_eq!(lease, raw_lease.min(MAX_LEASE_SECS));
            assert!(t1 > 0 && t1 < t2 && t2 < lease);
        }
    }

    let attempt: u8 = kani::any();
    let jitter: u8 = kani::any();
    let backoff = retry_backoff_secs(attempt, jitter);
    assert!((3..=65).contains(&backoff));

    let remaining: u64 = kani::any();
    let renew = renew_backoff_secs(remaining);
    assert!(renew >= MIN_RENEW_RETRY_SECS);
    // Independently characterize rounding and the floor without u64 overflow.
    let twice = u128::from(renew) * 2;
    assert!(u128::from(remaining) <= twice + 1);
    if renew > MIN_RENEW_RETRY_SECS {
        assert!(twice <= u128::from(remaining));
    }
    kani::cover!(renew == MIN_RENEW_RETRY_SECS);
    kani::cover!(renew > MIN_RENEW_RETRY_SECS && remaining % 2 == 1);
}

/// Every lease `validate_lease` accepts comes from a `BOOTREPLY` with the expected
/// transaction, hardware address and server, and has usable unicast addresses, a
/// valid mask, ordered timers and an in-range MTU or none. This does not prove
/// that every valid lease is accepted.
#[kani::proof]
fn validate_lease_enforces_all_invariants_end_to_end() {
    let expected_xid: u32 = kani::any();
    let expected_mac: [u8; 6] = kani::any();
    let expected_srv = if kani::any() {
        Some(Ipv4Addr::from(kani::any::<[u8; 4]>()))
    } else {
        None
    };
    let pkt = Packet {
        op: kani::any(),
        xid: kani::any(),
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::from(kani::any::<[u8; 4]>()),
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac: kani::any(),
        msg_type: kani::any(),
        subnet_mask: if kani::any() {
            Some(Ipv4Addr::from(kani::any::<[u8; 4]>()))
        } else {
            None
        },
        router: if kani::any() {
            Some(Ipv4Addr::from(kani::any::<[u8; 4]>()))
        } else {
            None
        },
        mtu: if kani::any() { Some(kani::any()) } else { None },
        requested_ip: None,
        lease_time: if kani::any() { Some(kani::any()) } else { None },
        server_id: if kani::any() {
            Some(Ipv4Addr::from(kani::any::<[u8; 4]>()))
        } else {
            None
        },
        renewal_time: if kani::any() { Some(kani::any()) } else { None },
        rebinding_time: if kani::any() { Some(kani::any()) } else { None },
        client_id: None,
        param_req_list: None,
        relay_agent_info: None,
    };
    let res = validate_lease(&pkt, expected_xid, expected_mac, expected_srv);
    kani::cover!(res.is_ok(), "a valid RFC 2131 lease is reachable");
    kani::cover!(res.is_err(), "an invalid lease is rejected");
    if let Ok(lease) = res {
        assert_eq!(pkt.op, OP_BOOTREPLY);
        assert_eq!(pkt.xid, expected_xid);
        assert_eq!(pkt.mac, expected_mac);
        assert_eq!(lease.ip.get(), pkt.yiaddr);
        assert_eq!(Some(lease.server_id.get()), pkt.server_id);
        assert_eq!(lease.gateway.map(UnicastIpv4::get), pkt.router);
        let expected_mtu = pkt
            .mtu
            .filter(|mtu| (crate::wire::MIN_MTU..=crate::wire::MAX_MTU).contains(mtu));
        assert_eq!(lease.mtu.map(Mtu::get), expected_mtu);
        kani::cover!(
            pkt.mtu.is_some() && expected_mtu.is_none(),
            "out-of-range MTU is ignored"
        );
        assert!(allowed_address(lease.ip.get()));
        assert!(allowed_address(lease.server_id.get()));
        if let Some(gateway) = lease.gateway {
            assert!(allowed_address(gateway.get()));
        }
        assert_eq!(
            lease.prefix_len.to_mask(),
            pkt.subnet_mask.unwrap_or(Ipv4Addr::BROADCAST)
        );
        assert!((8..=32).contains(&lease.prefix_len.get()));
        if let Some(m) = lease.mtu {
            assert!((crate::wire::MIN_MTU..=crate::wire::MAX_MTU).contains(&m.get()));
        }
        if let Some(srv) = expected_srv {
            assert_eq!(lease.server_id.get(), srv);
        }
        assert!(
            lease.timers.t1_secs() > 0
                && lease.timers.t1_secs() < lease.timers.t2_secs()
                && lease.timers.t2_secs() < lease.timers.lease_secs()
        );
    }
}

fn allowed_address(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    (1..224).contains(&a) && a != 127 && (a, b) != (169, 254) && (a, b, c) != (192, 88, 99)
}

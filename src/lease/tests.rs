// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::time::Duration;

use super::{
    InvalidLeaseDuration, Ipv4Cidr, LeaseDeadline, LeaseTimers, MAX_LEASE_SECS, PrefixLen,
};
use crate::wire::{Mtu, OP_BOOTREPLY, Packet};

#[test]
fn kernel_lifetime_spends_probe_and_queue_time_and_rejects_unusable_deadlines() {
    let now = Duration::from_secs(100);
    assert!(LeaseDeadline::from_boot_time(Duration::ZERO).is_none());
    assert!(LeaseDeadline::from_boot_time(Duration::MAX).is_none());
    let expiry = now + Duration::from_secs(60);
    let lease = LeaseDeadline::from_boot_time(expiry).unwrap();
    assert_eq!(
        lease.lifetime(now + Duration::from_millis(5_100)),
        NonZeroU32::new(54)
    );
    let last_ns = expiry.saturating_sub(Duration::from_nanos(1));
    assert!(lease.is_live(last_ns));
    assert!(!lease.is_live(expiry));
    for at in [last_ns, expiry, expiry + Duration::from_secs(1)] {
        assert_eq!(lease.lifetime(at), None);
    }
    let maximum = now + Duration::from_secs(u64::from(MAX_LEASE_SECS));
    let max = LeaseDeadline::from_boot_time(maximum).unwrap();
    assert_eq!(max.lifetime(now), NonZeroU32::new(MAX_LEASE_SECS));
    assert_eq!(
        max.lifetime(now.saturating_sub(Duration::from_nanos(1))),
        None
    );
}

#[test]
fn backoff_scales_and_clamps() {
    assert!((3..=5).contains(&super::retry_backoff_secs(0, 1)));
    assert!((7..=9).contains(&super::retry_backoff_secs(1, 1)));
    assert!((15..=17).contains(&super::retry_backoff_secs(2, 1)));
    assert!((31..=33).contains(&super::retry_backoff_secs(3, 1)));
    assert!((63..=65).contains(&super::retry_backoff_secs(4, 1)));
    assert!((63..=65).contains(&super::retry_backoff_secs(255, 2)));

    assert_eq!(super::renew_backoff_secs(0), 60);
    assert_eq!(super::renew_backoff_secs(119), 60);
    assert_eq!(super::renew_backoff_secs(120), 60);
    assert_eq!(super::renew_backoff_secs(121), 60);
    assert_eq!(super::renew_backoff_secs(122), 61);
    assert_eq!(super::renew_backoff_secs(3600), 1800);
    assert_eq!(super::renew_backoff_secs(u64::MAX), u64::MAX / 2);
}

#[test]
fn rejects_bad_masks_and_ips_and_allows_cgnat() {
    assert_eq!(
        super::mask_to_prefix(Ipv4Addr::new(255, 255, 255, 0)),
        Some(24)
    );
    assert_eq!(super::mask_to_prefix(Ipv4Addr::new(255, 0, 255, 0)), None);
    assert!(!super::is_usable_unicast_ipv4(Ipv4Addr::LOCALHOST));
    assert!(!super::is_usable_unicast_ipv4(Ipv4Addr::new(
        169, 254, 1, 1
    )));
    assert!(!super::is_usable_unicast_ipv4(Ipv4Addr::new(
        192, 88, 99, 1
    )));
    assert!(!super::is_usable_unicast_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
    assert!(!super::is_usable_unicast_ipv4(Ipv4Addr::new(240, 0, 0, 1)));
    // RFC 6598 CGNAT must be allowed on WAN.
    assert!(super::is_usable_unicast_ipv4(Ipv4Addr::new(100, 64, 0, 10)));
}

#[test]
fn cidr_network_broadcast_and_prefix() {
    let cidr = Ipv4Cidr::parse("192.168.10.42/24").unwrap();
    assert_eq!(cidr.network(), Ipv4Addr::new(192, 168, 10, 0));
    assert_eq!(cidr.broadcast(), Ipv4Addr::new(192, 168, 10, 255));
    assert_eq!(cidr.prefix_len().map(PrefixLen::get), Some(24));

    let host = Ipv4Cidr::parse("10.0.0.1/32").unwrap();
    assert_eq!(host.network(), Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(host.broadcast(), Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(host.prefix_len().map(PrefixLen::get), Some(32));

    let too_broad = Ipv4Cidr::parse("10.0.0.0/7").unwrap();
    assert_eq!(too_broad.prefix_len(), None);
}

#[test]
fn parses_lease_durations() {
    assert_eq!(
        super::parse_lease_duration("43200").map(NonZeroU32::get),
        Ok(43_200)
    );
    assert_eq!(
        super::parse_lease_duration("60s").map(NonZeroU32::get),
        Ok(60)
    );
    assert_eq!(
        super::parse_lease_duration("30m").map(NonZeroU32::get),
        Ok(1_800)
    );
    assert_eq!(
        super::parse_lease_duration("12h").map(NonZeroU32::get),
        Ok(43_200)
    );
    assert_eq!(
        super::parse_lease_duration("7d").map(NonZeroU32::get),
        Ok(604_800)
    );

    assert_eq!(super::parse_lease_duration(""), Err(InvalidLeaseDuration));
    assert_eq!(super::parse_lease_duration("0"), Err(InvalidLeaseDuration));
    assert_eq!(super::parse_lease_duration("1s"), Err(InvalidLeaseDuration));
    assert_eq!(
        super::parse_lease_duration("59s"),
        Err(InvalidLeaseDuration)
    );
    assert_eq!(super::parse_lease_duration("0h"), Err(InvalidLeaseDuration));
    assert_eq!(super::parse_lease_duration("h"), Err(InvalidLeaseDuration));
    assert_eq!(
        super::parse_lease_duration("-10s"),
        Err(InvalidLeaseDuration)
    );
    assert_eq!(
        super::parse_lease_duration("+10s"),
        Err(InvalidLeaseDuration)
    );
    assert_eq!(
        super::parse_lease_duration("10w"),
        Err(InvalidLeaseDuration)
    );
    assert_eq!(super::parse_lease_duration("8d"), Err(InvalidLeaseDuration));
    assert_eq!(
        super::parse_lease_duration("100000d"),
        Err(InvalidLeaseDuration)
    );
}

#[test]
fn rejects_sub_minute_wire_leases_instead_of_extending_them() {
    assert_eq!(LeaseTimers::new(0, None, None), None);
    assert_eq!(LeaseTimers::new(1, None, None), None);
    assert_eq!(LeaseTimers::new(59, None, None), None);
    assert_eq!(
        LeaseTimers::new(60, None, None),
        Some(LeaseTimers {
            lease: 60,
            t1: 30,
            t2: 53
        })
    );
    assert_eq!(
        LeaseTimers::new(u32::MAX, None, None),
        Some(LeaseTimers {
            lease: MAX_LEASE_SECS,
            t1: MAX_LEASE_SECS / 2,
            t2: 529_200
        })
    );
}

/// The server's T1 and T2 are used where they are in order, and replaced by the
/// defaults, half and seven eighths of the lease, where they are not.
#[test]
fn server_renewal_times_are_used_when_in_order() {
    const LEASE: u32 = 3600;
    const T1: u32 = 1800;
    const T2: u32 = 3150;
    for (hint_t1, hint_t2, t1, t2) in [
        (Some(600), Some(1200), 600, 1200),
        (Some(600), None, 600, T2),
        (None, Some(2000), T1, 2000),
        (Some(1200), Some(600), T1, T2),
        (Some(0), Some(1200), T1, T2),
        (Some(600), Some(LEASE), T1, T2),
    ] {
        let reply = Packet {
            lease_time: Some(LEASE),
            renewal_time: hint_t1,
            rebinding_time: hint_t2,
            ..reply()
        };
        let timers = super::validate_lease(&reply, reply.xid, reply.mac, None)
            .unwrap()
            .timers;
        assert_eq!(
            (timers.t1_secs(), timers.t2_secs()),
            (t1, t2),
            "T1 {hint_t1:?}, T2 {hint_t2:?}"
        );
    }
}

/// A valid reply that grants a lease.
fn reply() -> Packet {
    use crate::wire::MessageType;

    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    Packet {
        op: OP_BOOTREPLY,
        xid: 0x42,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::new(198, 51, 100, 10),
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac,
        msg_type: MessageType::Ack,
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        router: Some(Ipv4Addr::new(198, 51, 100, 1)),
        mtu: None,
        requested_ip: None,
        lease_time: Some(3600),
        server_id: Some(Ipv4Addr::new(198, 51, 100, 1)),
        renewal_time: None,
        rebinding_time: None,
        client_id: None,
        param_req_list: None,
        relay_agent_info: None,
    }
}

#[test]
fn validate_lease_ignores_out_of_range_mtu() {
    let base = reply();
    for bad_mtu in [0, 500, 9001] {
        let pkt = Packet {
            mtu: Some(bad_mtu),
            ..base
        };
        let lease = super::validate_lease(&pkt, base.xid, base.mac, None).unwrap();
        assert_eq!(lease.mtu, None, "bad MTU {bad_mtu} should be ignored");
    }

    let good = Packet {
        mtu: Some(1492),
        ..base
    };
    let lease = super::validate_lease(&good, base.xid, base.mac, None).unwrap();
    assert_eq!(lease.mtu, Mtu::new(1492));
}

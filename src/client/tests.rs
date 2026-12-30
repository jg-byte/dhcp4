// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use super::{
    AcquireState, Action, ClientConfig, ClientRequest, LeasePhase, LeaseState, MAX_REBOOT_RETRIES,
    MAX_REQUEST_RETRIES, Offer, PacerState, RenewTarget, State, TransactionId,
};
use crate::lease::{Lease, UnicastIpv4};
use crate::wire::{ClientId, MessageType, OP_BOOTREPLY, Packet};

pub(super) fn sample_lease() -> Lease {
    use crate::lease::{LeaseTimers, Mtu, PrefixLen};
    Lease {
        ip: UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 10)).unwrap(),
        prefix_len: PrefixLen::new(24).unwrap(),
        gateway: Some(UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 1)).unwrap()),
        mtu: Mtu::new(1500),
        server_id: UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 1)).unwrap(),
        timers: LeaseTimers::new(3600, None, None).unwrap(),
    }
}

pub(super) fn ack_for(lease: Lease, mac: [u8; 6], xid: u32, ip: Ipv4Addr) -> Packet {
    Packet {
        op: OP_BOOTREPLY,
        xid,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: ip,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac,
        msg_type: MessageType::Ack,
        subnet_mask: Some(lease.prefix_len.to_mask()),
        router: lease.gateway.map(UnicastIpv4::get),
        mtu: lease.mtu.map(crate::wire::Mtu::get),
        requested_ip: None,
        lease_time: Some(lease.timers.lease_secs()),
        server_id: Some(lease.server_id.get()),
        renewal_time: Some(lease.timers.t1_secs()),
        rebinding_time: Some(lease.timers.t2_secs()),
        client_id: None,
        param_req_list: None,
        relay_agent_info: None,
    }
}

#[test]
fn early_renewal_keeps_the_lease_and_its_original_deadlines() {
    let lease = sample_lease();
    let bound = State::bound(lease);
    let t2 = u64::from(lease.timers.t2_secs());
    let expiry = u64::from(lease.timers.lease_secs());
    assert_eq!(State::INIT.on_renew(0, 7), (State::INIT, Action::None));
    let (renewing, action) = bound.on_renew(10, 7);
    assert_eq!(renewing, State::renewing(7, lease, 0));
    assert_eq!(
        action,
        Action::Send(ClientRequest::Renew {
            xid: TransactionId::new(7),
            ciaddr: lease.ip,
            target: RenewTarget::Unicast(lease.server_id),
            remaining_secs: t2 - 10,
            attempt: 0,
        })
    );
    assert_eq!(renewing.on_renew(11, 8), (renewing, Action::None));
    assert_eq!(
        renewing.on_packet(
            &ClientConfig::new([2; 6]),
            &ack_for(lease, [2; 6], 7, lease.ip.get())
        ),
        (bound, Action::ApplyLease(lease))
    );
    let (rebinding, _) = renewing.on_tick(t2, false, 0);
    assert_eq!(rebinding, State::rebinding(7, lease, 0));
    assert_eq!(bound.on_renew(t2, 7), bound.on_tick(t2, false, 7));
    assert_eq!(rebinding.on_renew(t2 + 1, 8), (rebinding, Action::None));
    for state in [bound, renewing, rebinding] {
        assert_eq!(state.on_renew(expiry, 9), (State::INIT, Action::Deconfig));
    }
}

#[test]
fn ack_cannot_change_the_requested_or_bound_address() {
    let mac = [2, 0, 0, 0, 0, 1];
    let xid = 7;
    let lease = sample_lease();
    let offer = Offer {
        ip: lease.ip,
        server_id: lease.server_id,
    };
    let different_ip = Ipv4Addr::new(198, 51, 100, 11);
    let ack = ack_for(lease, mac, xid, different_ip);
    let cfg = ClientConfig::new(mac);
    let requesting = State::requesting(xid, offer, 0);
    let renewing = State::renewing(xid, lease, 0);
    let rebinding = State::rebinding(xid, lease, 0);

    assert_eq!(requesting.on_packet(&cfg, &ack), (requesting, Action::None));
    assert_eq!(renewing.on_packet(&cfg, &ack), (renewing, Action::None));
    assert_eq!(rebinding.on_packet(&cfg, &ack), (rebinding, Action::None));
}

#[test]
fn wan_reply_requires_bootreply_client_mac_and_current_transaction() {
    let mac = [2, 0, 0, 0, 0, 1];
    let xid = 7;
    let lease = sample_lease();
    let cfg = ClientConfig::new(mac);
    let offer = Offer {
        ip: lease.ip,
        server_id: lease.server_id,
    };
    let requesting = State::requesting(xid, offer, 0);
    let ack = ack_for(lease, mac, xid, lease.ip.get());

    for invalid in [
        Packet {
            op: crate::wire::OP_BOOTREQUEST,
            ..ack
        },
        Packet {
            mac: [2, 0, 0, 0, 0, 2],
            ..ack
        },
        Packet {
            xid: xid - 1,
            ..ack
        },
    ] {
        assert_eq!(
            requesting.on_packet(&cfg, &invalid),
            (requesting, Action::None)
        );
    }
    assert_eq!(
        requesting.on_packet(&cfg, &ack),
        (State::bound(lease), Action::ApplyLease(lease))
    );

    let nak = Packet {
        msg_type: MessageType::Nak,
        ..ack
    };
    assert_eq!(
        requesting.on_packet(&cfg, &nak),
        (State::INIT, Action::Deconfig)
    );
    let restarted = State::requesting(xid + 1, offer, 0);
    assert_eq!(restarted.on_packet(&cfg, &ack), (restarted, Action::None));
}

#[test]
fn wan_waking_at_t2_rebinds_directly_and_only_then_accepts_another_server() {
    let mac = [2, 0, 0, 0, 0, 1];
    let xid = 7;
    let lease = sample_lease();
    let cfg = ClientConfig::new(mac);
    let t2 = u64::from(lease.timers.t2_secs());
    let remaining_secs = u64::from(lease.timers.lease_secs()) - t2;
    let renewing = State::renewing(xid, lease, 0);
    let rebinding = State::rebinding(xid, lease, 0);
    assert_eq!(State::bound(lease).on_tick(t2 - 1, false, xid).0, renewing);
    assert_eq!(
        State::bound(lease).on_tick(t2, false, xid),
        (
            rebinding,
            Action::Send(ClientRequest::Renew {
                xid: TransactionId::new(xid),
                ciaddr: lease.ip,
                target: RenewTarget::Broadcast,
                remaining_secs,
                attempt: 0,
            })
        )
    );

    let failover_lease = Lease {
        server_id: UnicastIpv4::new([198, 51, 100, 2].into()).unwrap(),
        ..lease
    };
    let ack = ack_for(failover_lease, mac, xid, lease.ip.get());
    assert_eq!(renewing.on_packet(&cfg, &ack), (renewing, Action::None));
    assert_eq!(
        rebinding.on_packet(&cfg, &ack),
        (
            State::bound(failover_lease),
            Action::ApplyLease(failover_lease)
        )
    );
}

#[test]
fn wan_retries_keep_the_active_transaction_and_destination() {
    let xid = 7;
    let lease = sample_lease();
    let offer = Offer {
        ip: lease.ip,
        server_id: lease.server_id,
    };
    let t1 = u64::from(lease.timers.t1_secs());
    let t2 = u64::from(lease.timers.t2_secs());
    for (state, elapsed, next, request) in [
        (
            State::selecting(xid, 0),
            0,
            State::selecting(xid, 1),
            ClientRequest::Discover {
                xid: TransactionId::new(xid),
                attempt: 1,
            },
        ),
        (
            State::requesting(xid, offer, 0),
            0,
            State::requesting(xid, offer, 1),
            ClientRequest::Request {
                xid: TransactionId::new(xid),
                offer,
                attempt: 1,
            },
        ),
        (
            State::rebooting(xid, lease.ip, 0),
            0,
            State::rebooting(xid, lease.ip, 1),
            ClientRequest::RebootRequest {
                xid: TransactionId::new(xid),
                ip: lease.ip,
                attempt: 1,
            },
        ),
        (
            State::renewing(xid, lease, 0),
            t1,
            State::renewing(xid, lease, 1),
            ClientRequest::Renew {
                xid: TransactionId::new(xid),
                ciaddr: lease.ip,
                target: RenewTarget::Unicast(lease.server_id),
                remaining_secs: t2 - t1,
                attempt: 1,
            },
        ),
        (
            State::rebinding(xid, lease, 0),
            t2,
            State::rebinding(xid, lease, 1),
            ClientRequest::Renew {
                xid: TransactionId::new(xid),
                ciaddr: lease.ip,
                target: RenewTarget::Broadcast,
                remaining_secs: u64::from(lease.timers.lease_secs()) - t2,
                attempt: 1,
            },
        ),
    ] {
        assert_eq!(
            state.on_tick(elapsed, false, xid + 1),
            (state, Action::None)
        );
        assert_eq!(
            state.on_tick(elapsed, true, xid + 1),
            (next, Action::Send(request))
        );
    }
}

#[test]
fn stalled_router_immediately_deconfigs_expired_lease() {
    let lease = sample_lease();
    let offer = Offer {
        ip: lease.ip,
        server_id: lease.server_id,
    };
    // Even if the router was stalled while still in Bound or Renewing past lease_secs,
    // on_tick must immediately deconfig rather than transmitting on an expired IP.
    assert_eq!(
        State::bound(lease).on_tick(3600, false, 99),
        (State::INIT, Action::Deconfig)
    );
    assert_eq!(
        State::renewing(1, lease, 0).on_tick(4000, false, 99),
        (State::INIT, Action::Deconfig)
    );
    // Requesting terminates cleanly after MAX_REQUEST_RETRIES.
    assert_eq!(
        State::requesting(1, offer, MAX_REQUEST_RETRIES).on_tick(0, true, 99),
        (State::INIT, Action::None)
    );
    // Early-boot PacerState at t == 0 is immediately due and never underflows.
    let mut p = PacerState::new();
    assert!(p.due(0));
    p.record_tx(0, 0, 1);
    assert!(!p.due(0));
    assert!(p.due(65));
    p.record_renew_tx(100, 1800);
    assert!(!p.due(999));
    assert!(p.due(1000));
    p.reset();
    assert!(p.due(0));
}

#[test]
fn rfc6842_client_id_and_rebinding_nak_and_renew_targets() {
    let mac = [2, 0, 0, 0, 0, 1];
    let xid = 42;
    let lease = sample_lease();
    let cid_expected = ClientId::from_bytes(&[0x01, 0xaa, 0xbb]).unwrap();
    let cid_other = ClientId::from_bytes(&[0x01, 0xcc, 0xdd]).unwrap();

    let cfg = ClientConfig::new(mac).with_client_id(Some(&cid_expected));
    let sel = State::selecting(xid, 0);
    let mut offer_pkt = ack_for(lease, mac, xid, lease.ip.get());
    offer_pkt.msg_type = MessageType::Offer;

    // Server omits Option 61: accepted (RFC 6842 only rejects mismatches).
    let (req_state, act) = sel.on_packet(&cfg, &offer_pkt);
    assert!(matches!(
        req_state,
        State::Acquiring(AcquireState::Requesting { .. })
    ));
    assert!(matches!(act, Action::Send(ClientRequest::Request { .. })));

    // Server echoes mismatched Option 61: rejected.
    offer_pkt.client_id = Some(cid_other);
    assert_eq!(sel.on_packet(&cfg, &offer_pkt), (sel, Action::None));

    // Server echoes matching Option 61: accepted.
    offer_pkt.client_id = Some(cid_expected);
    assert!(matches!(
        sel.on_packet(&cfg, &offer_pkt),
        (
            State::Acquiring(AcquireState::Requesting { .. }),
            Action::Send(ClientRequest::Request { .. })
        )
    ));

    // Rebinding ignores a bare NAK without a valid unicast server_id.
    let base_cfg = ClientConfig::new(mac);
    let reb = State::rebinding(xid, lease, 0);
    let mut bare_nak = ack_for(lease, mac, xid, Ipv4Addr::UNSPECIFIED);
    bare_nak.msg_type = MessageType::Nak;
    bare_nak.server_id = None;
    assert_eq!(reb.on_packet(&base_cfg, &bare_nak), (reb, Action::None));
    bare_nak.server_id = Some(Ipv4Addr::LOCALHOST);
    assert_eq!(reb.on_packet(&base_cfg, &bare_nak), (reb, Action::None));
    bare_nak.server_id = Some(Ipv4Addr::new(198, 51, 100, 2));
    assert_eq!(
        reb.on_packet(&base_cfg, &bare_nak),
        (State::INIT, Action::Deconfig)
    );

    // Renewing and Rebinding ticks emit typed RenewTarget and exact remaining_secs.
    let (ren, ren_act) = State::bound(lease).on_tick(u64::from(lease.timers.t1_secs()), false, 99);
    assert!(matches!(
        ren,
        State::Leased(LeaseState {
            phase: LeasePhase::Renewing { .. },
            ..
        })
    ));
    assert_eq!(
        ren_act,
        Action::Send(ClientRequest::Renew {
            xid: TransactionId::new(99),
            ciaddr: lease.ip,
            target: RenewTarget::Unicast(lease.server_id),
            remaining_secs: u64::from(lease.timers.t2_secs() - lease.timers.t1_secs()),
            attempt: 0,
        })
    );
    let (rebind_state, rebind_act) = ren.on_tick(u64::from(lease.timers.t2_secs()), false, 100);
    assert!(matches!(
        rebind_state,
        State::Leased(LeaseState {
            phase: LeasePhase::Rebinding { .. },
            ..
        })
    ));
    assert_eq!(
        rebind_act,
        Action::Send(ClientRequest::Renew {
            xid: TransactionId::new(99),
            ciaddr: lease.ip,
            target: RenewTarget::Broadcast,
            remaining_secs: u64::from(lease.timers.lease_secs() - lease.timers.t2_secs()),
            attempt: 0,
        })
    );
}

#[test]
fn init_reboot_verifies_ip_and_falls_back_on_nak_or_timeout() {
    let mac = [2, 0, 0, 0, 0, 9];
    let cfg = ClientConfig::new(mac);
    let lease = sample_lease();
    let other_ip = UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 99)).unwrap();

    let (rebooting, act) = State::init_reboot(lease.ip).on_tick(0, false, 77);
    assert_eq!(rebooting, State::rebooting(77, lease.ip, 0));
    assert_eq!(
        act,
        Action::Send(ClientRequest::RebootRequest {
            xid: TransactionId::new(77),
            ip: lease.ip,
            attempt: 0,
        })
    );

    // Mismatched IP ACK is ignored.
    let bad_ack = ack_for(lease, mac, 77, other_ip.get());
    assert_eq!(
        rebooting.on_packet(&cfg, &bad_ack),
        (rebooting, Action::None)
    );

    // Matching ACK binds cleanly without going through Discover.
    let good_ack = ack_for(lease, mac, 77, lease.ip.get());
    assert_eq!(
        rebooting.on_packet(&cfg, &good_ack),
        (State::bound(lease), Action::ApplyLease(lease))
    );

    // Valid unicast-server NAK falls back to Init immediately.
    let mut nak = ack_for(lease, mac, 77, Ipv4Addr::UNSPECIFIED);
    nak.msg_type = MessageType::Nak;
    assert_eq!(
        rebooting.on_packet(&cfg, &nak),
        (State::INIT, Action::Deconfig)
    );

    // Retrying past MAX_REBOOT_RETRIES falls back cleanly to Init.
    assert_eq!(
        State::rebooting(77, lease.ip, MAX_REBOOT_RETRIES).on_tick(0, true, 88),
        (State::INIT, Action::None)
    );
}

#[test]
fn pacer_and_state_compute_exact_timeout_deadlines() {
    let mut pacer = PacerState::new();
    assert_eq!(pacer.secs_until_due(10), 0);
    pacer.record_tx(10, 0, 1);
    assert!(pacer.secs_until_due(10) >= 3);
    assert_eq!(pacer.secs_until_due(20), 0);

    let lease = sample_lease();
    assert_eq!(State::INIT.next_timeout_secs(0, 5), 0);
    assert_eq!(State::init_reboot(lease.ip).next_timeout_secs(0, 5), 0);
    assert_eq!(State::selecting(1, 0).next_timeout_secs(0, 7), 7);
    assert_eq!(State::bound(lease).next_timeout_secs(100, 99), 1700);
    assert_eq!(
        State::renewing(1, lease, 0).next_timeout_secs(2000, 300),
        300
    );
    assert_eq!(
        State::renewing(1, lease, 0).next_timeout_secs(3000, 300),
        150
    );
    assert_eq!(
        State::rebinding(1, lease, 0).next_timeout_secs(3550, 120),
        50
    );
}

#[test]
fn renewal_pacing_cannot_postpone_rebinding_or_expiry() {
    let lease = sample_lease();
    for (state, deadline) in [
        (
            State::renewing(1, lease, 0),
            u64::from(lease.timers.t2_secs()),
        ),
        (
            State::rebinding(1, lease, 0),
            u64::from(lease.timers.lease_secs()),
        ),
    ] {
        for (left, delay) in [
            (0, 60),
            (1, 60),
            (59, 60),
            (60, 60),
            (121, 60),
            (122, 61),
            (123, 61),
        ] {
            let mut pacer = PacerState::new();
            pacer.record_renew_tx(100, left);
            assert_eq!(pacer.secs_until_due(100), delay);
            assert!(!pacer.due(100 + delay - 1));
            assert!(pacer.due(100 + delay));
            assert_eq!(
                state.next_timeout_secs(deadline - left, pacer.secs_until_due(100)),
                left.min(delay)
            );
        }
    }
}

#[test]
fn gateway_policy_checks_the_effective_ack_only() {
    let mac = [2, 0, 0, 0, 0, 1];
    let optional = ClientConfig::new(mac);
    let mut strict = optional;
    strict.require_gateway = true;
    let lease = sample_lease();
    let offer = Offer {
        ip: lease.ip,
        server_id: lease.server_id,
    };
    let mut ack = ack_for(lease, mac, 7, lease.ip.get());
    ack.router = None;
    for state in [
        State::requesting(7, offer, 0),
        State::rebooting(7, lease.ip, 0),
    ] {
        assert_eq!(state.on_packet(&strict, &ack), (state, Action::None));
        let mut address_only = lease;
        address_only.gateway = None;
        assert_eq!(
            state.on_packet(&optional, &ack),
            (State::bound(address_only), Action::ApplyLease(address_only))
        );
        let complete = ack_for(lease, mac, 7, lease.ip.get());
        assert_eq!(
            state.on_packet(&strict, &complete),
            (State::bound(lease), Action::ApplyLease(lease))
        );
    }
    for state in [State::renewing(7, lease, 0), State::rebinding(7, lease, 0)] {
        assert_eq!(
            state.on_packet(&strict, &ack),
            (State::bound(lease), Action::ApplyLease(lease))
        );
    }
}

#[test]
fn minimal_renewal_ack_retains_validated_network_and_identity_checks() {
    let mac = [2, 0, 0, 0, 0, 1];
    let cfg = ClientConfig::new(mac);
    let lease = sample_lease();
    let mut ack = ack_for(lease, mac, 7, lease.ip.get());
    ack.subnet_mask = None;
    ack.router = None;
    ack.mtu = None;
    for state in [State::renewing(7, lease, 0), State::rebinding(7, lease, 0)] {
        assert_eq!(
            state.on_packet(&cfg, &ack),
            (State::bound(lease), Action::ApplyLease(lease))
        );
        let deny = ["198.51.100.1/32".parse().unwrap()];
        let restricted = ClientConfig::new(mac).with_deny_cidrs(&deny);
        assert_eq!(state.on_packet(&restricted, &ack), (state, Action::None));
    }
    let state = State::renewing(7, lease, 0);
    ack.router = Some(Ipv4Addr::LOCALHOST);
    assert_eq!(state.on_packet(&cfg, &ack), (state, Action::None));
    ack.router = None;
    ack.server_id = None;
    assert_eq!(state.on_packet(&cfg, &ack), (state, Action::None));
}

const CLASS_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const CLASS_XID: u32 = 0x1234_5678;

fn class_lease() -> Lease {
    Lease {
        ip: crate::lease::UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 10)).unwrap(),
        prefix_len: crate::lease::PrefixLen::new(24).unwrap(),
        gateway: Some(crate::lease::UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 1)).unwrap()),
        mtu: crate::lease::Mtu::new(1500),
        server_id: crate::lease::UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 1)).unwrap(),
        timers: crate::lease::LeaseTimers::new(3600, None, None).unwrap(),
    }
}

/// Replace each packet with one copy per value of a field.
fn expand<T: Copy>(
    packets: Vec<Packet>,
    values: &[T],
    set: impl Fn(&mut Packet, T),
) -> Vec<Packet> {
    let mut out = Vec::with_capacity(packets.len() * values.len());
    for pkt in packets {
        for &v in values {
            let mut pkt = pkt;
            set(&mut pkt, v);
            out.push(pkt);
        }
    }
    out
}

/// Every combination of the classes of each field the client checks:
/// matching, another valid value, and an unusable one.
fn every_packet_class(lease: &Lease) -> Vec<Packet> {
    let other_host = Ipv4Addr::new(203, 0, 113, 7);
    let server = lease.server_id.get();
    let base = Packet {
        op: OP_BOOTREPLY,
        xid: CLASS_XID,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: lease.ip.get(),
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac: CLASS_MAC,
        msg_type: MessageType::Ack,
        subnet_mask: None,
        router: None,
        mtu: None,
        requested_ip: None,
        lease_time: None,
        server_id: None,
        renewal_time: None,
        rebinding_time: None,
        client_id: None,
        param_req_list: None,
        relay_agent_info: None,
    };
    let mut p = vec![base];
    p = expand(p, &[crate::wire::OP_BOOTREQUEST, OP_BOOTREPLY], |k, v| {
        k.op = v;
    });
    p = expand(p, &[CLASS_XID, CLASS_XID + 1], |k, v| {
        k.xid = v;
    });
    p = expand(p, &[CLASS_MAC, [0x02, 0, 0, 0, 0, 2]], |k, v| {
        k.mac = v;
    });
    p = expand(
        p,
        &(1..=8).filter_map(MessageType::from_u8).collect::<Vec<_>>(),
        |k, v| k.msg_type = v,
    );
    p = expand(
        p,
        &[lease.ip.get(), other_host, Ipv4Addr::UNSPECIFIED],
        |k, v| k.yiaddr = v,
    );
    p = expand(
        p,
        &[
            None,
            Some(server),
            Some(other_host),
            Some(Ipv4Addr::BROADCAST),
        ],
        |k, v| k.server_id = v,
    );
    p = expand(
        p,
        &[
            None,
            Some(Ipv4Addr::new(255, 255, 255, 0)),
            Some(Ipv4Addr::new(255, 0, 255, 0)),
        ],
        |k, v| k.subnet_mask = v,
    );
    p = expand(
        p,
        &[None, Some(server), Some(Ipv4Addr::LOCALHOST)],
        |k, v| k.router = v,
    );
    p = expand(
        p,
        &[None, Some(1500), Some(crate::wire::MIN_MTU - 1)],
        |k, v| k.mtu = v,
    );
    expand(
        p,
        &[None, Some(3600), Some(crate::lease::MIN_LEASE_SECS - 1)],
        |k, v| k.lease_time = v,
    )
}

/// Rebooting binds only a matching ACK, for the remembered address, and
/// resets only on a matching NAK; anything else leaves it waiting.
fn check_rebooting(cfg: &ClientConfig, lease: &Lease, pkt: &Packet, seen: &mut BTreeSet<&str>) {
    let matches = pkt.op == OP_BOOTREPLY && pkt.xid == CLASS_XID && pkt.mac == CLASS_MAC;
    for attempt in [0, u8::MAX] {
        let initial = State::rebooting(CLASS_XID, lease.ip, attempt);
        let (next, action) = initial.on_packet(cfg, pkt);
        match next {
            State::Leased(LeaseState { lease: bound, .. }) => {
                assert!(matches && pkt.msg_type == MessageType::Ack, "{pkt:?}");
                assert_eq!(bound.ip, lease.ip, "{pkt:?}");
                assert_eq!(action, Action::ApplyLease(bound), "{pkt:?}");
                seen.insert("rebooting binds");
            }
            State::Acquiring(AcquireState::Init) => {
                assert!(matches && pkt.msg_type == MessageType::Nak, "{pkt:?}");
                assert_eq!(action, Action::Deconfig, "{pkt:?}");
                seen.insert("rebooting resets on NAK");
            }
            State::Acquiring(_) => {
                assert_eq!((next, action), (initial, Action::None), "{pkt:?}");
                if matches && pkt.msg_type == MessageType::Ack && pkt.yiaddr != lease.ip.get() {
                    seen.insert("rebooting ignores an ACK for another address");
                }
            }
        }
    }
}

/// Requesting binds only a matching ACK for the offered address and server,
/// and resets on a matching NAK from that server.
fn check_requesting(cfg: &ClientConfig, lease: &Lease, pkt: &Packet, seen: &mut BTreeSet<&str>) {
    let matches = pkt.op == OP_BOOTREPLY && pkt.xid == CLASS_XID && pkt.mac == CLASS_MAC;
    let offer = Offer {
        ip: lease.ip,
        server_id: lease.server_id,
    };
    let (next, action) = State::requesting(CLASS_XID, offer, 0).on_packet(cfg, pkt);
    if let State::Leased(LeaseState { lease: bound, .. }) = next {
        assert!(matches && pkt.msg_type == MessageType::Ack, "{pkt:?}");
        assert_eq!(
            (bound.ip, bound.server_id),
            (lease.ip, lease.server_id),
            "{pkt:?}"
        );
        seen.insert("requesting binds");
    }
    if matches && pkt.msg_type == MessageType::Nak && pkt.server_id == Some(lease.server_id.get()) {
        assert_eq!((next, action), (State::INIT, Action::Deconfig), "{pkt:?}");
        seen.insert("requesting resets on NAK");
    }
}

/// Renewing accepts a matching ACK only from its server for the same
/// address; rebinding accepts one from any server. Both reset only on a
/// matching NAK.
fn check_extending(cfg: &ClientConfig, lease: &Lease, pkt: &Packet, seen: &mut BTreeSet<&str>) {
    let matches = pkt.op == OP_BOOTREPLY && pkt.xid == CLASS_XID && pkt.mac == CLASS_MAC;
    let own_server = pkt.server_id == Some(lease.server_id.get());
    for rebinding in [false, true] {
        let state = if rebinding {
            State::rebinding(CLASS_XID, *lease, 0)
        } else {
            State::renewing(CLASS_XID, *lease, 0)
        };
        match state.on_packet(cfg, pkt) {
            (
                State::Leased(LeaseState {
                    lease: renewed,
                    phase: LeasePhase::Bound,
                }),
                Action::ApplyLease(applied),
            ) => {
                assert!(matches && pkt.msg_type == MessageType::Ack, "{pkt:?}");
                assert_eq!(renewed, applied, "{pkt:?}");
                assert_eq!(renewed.ip, lease.ip, "{pkt:?}");
                assert!(rebinding || renewed.server_id == lease.server_id, "{pkt:?}");
                seen.insert(if rebinding {
                    "rebinding renews"
                } else {
                    "renewing renews"
                });
                if !own_server {
                    seen.insert("rebinding accepts another server");
                }
            }
            (State::Acquiring(AcquireState::Init), Action::Deconfig) => {
                assert!(matches && pkt.msg_type == MessageType::Nak, "{pkt:?}");
                assert!(
                    if rebinding {
                        pkt.server_id
                            .and_then(crate::lease::UnicastIpv4::new)
                            .is_some()
                    } else {
                        own_server
                    },
                    "{pkt:?}"
                );
                seen.insert(if rebinding {
                    "rebinding resets on NAK"
                } else {
                    "renewing resets on NAK"
                });
            }
            (next, Action::None) if next == state => {}
            other => panic!("unexpected transition {other:?} for {pkt:?}"),
        }
    }
}

/// Every combination of packet field classes, delivered to every state: a
/// lease is bound only from a matching ACK for the right address and server,
/// a NAK resets only when it matches, and states that are not waiting for a
/// reply ignore every packet.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn packets_bind_or_reset_only_when_every_check_matches() {
    let cfg = ClientConfig::new(CLASS_MAC);
    let lease = class_lease();
    let mut seen = BTreeSet::new();
    for pkt in every_packet_class(&lease) {
        for state in [
            State::INIT,
            State::selecting(CLASS_XID, 0),
            State::init_reboot(lease.ip),
        ] {
            let (next, action) = state.on_packet(&cfg, &pkt);
            assert!(
                !next.is_leased() && !matches!(action, Action::ApplyLease(_)),
                "{pkt:?}"
            );
        }
        assert_eq!(
            State::bound(lease).on_packet(&cfg, &pkt),
            (State::bound(lease), Action::None),
            "{pkt:?}"
        );
        check_rebooting(&cfg, &lease, &pkt, &mut seen);
        check_requesting(&cfg, &lease, &pkt, &mut seen);
        check_extending(&cfg, &lease, &pkt, &mut seen);
    }
    let expected = BTreeSet::from([
        "rebooting binds",
        "rebooting resets on NAK",
        "rebooting ignores an ACK for another address",
        "requesting binds",
        "requesting resets on NAK",
        "renewing renews",
        "renewing resets on NAK",
        "rebinding renews",
        "rebinding resets on NAK",
        "rebinding accepts another server",
    ]);
    assert_eq!(seen, expected);
}

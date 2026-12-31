// SPDX-License-Identifier: GPL-3.0-only

use std::time::Duration;

use super::{
    AppliedLease, BootTime, ClientConfig, ClientRequest, InstallPolicy, Phase, Received, Session,
    Start, State, Timer, TimerInput, Transmission,
};
use crate::client::{RenewTarget, TransactionId, tests as client_tests};
use crate::lease::{Lease, LeaseTimers, Mtu};
use crate::wire::{MessageType, Packet, UnicastMac};

pub(super) const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

pub(super) fn at(secs: u64) -> BootTime {
    BootTime(Duration::from_secs(secs))
}

pub(super) fn packet(lease: Lease, xid: u32, kind: MessageType) -> Packet {
    Packet {
        msg_type: kind,
        ..client_tests::ack_for(lease, MAC, xid, lease.ip.get())
    }
}

pub(super) fn send(session: &mut Session, now: BootTime, fresh: Option<Start>) -> Transmission {
    let mut expected = fresh;
    let tick = session
        .on_timer(now, TimerInput::RETRY, |start| {
            assert_eq!(Some(start), expected.take());
            Ok::<_, ()>(TransactionId::new(7))
        })
        .unwrap();
    assert!(expected.is_none());
    let Timer::Send(tx) = tick else {
        panic!("expected transmission")
    };
    tx
}

fn accept(session: &mut Session, lease: Lease, now: BootTime) -> AppliedLease {
    let ack = packet(lease, 7, MessageType::Ack);
    let Received::Apply(pending) = session.on_packet(&ack, now) else {
        panic!("expected proposal");
    };
    assert_eq!(pending.lease().ip, lease.ip);
    pending
        .install(now, |_, _| Ok::<_, ()>(true))
        .unwrap()
        .unwrap()
}

pub(super) fn bound(lease: Lease, now: BootTime) -> Session<'static> {
    let mut session = Session::new(
        ClientConfig::new(MAC),
        Some(lease.ip),
        InstallPolicy {
            baseline_mtu: Mtu::new(1500),
            no_default_route: false,
        },
    );
    let tx = send(&mut session, now, Some(Start::Acquisition));
    assert!(matches!(tx.request, ClientRequest::RebootRequest { .. }));
    assert_eq!(tx.secs, 0);
    accept(&mut session, lease, now);
    session
}

#[test]
fn mac_change_discards_the_lease_and_requires_a_fresh_offer() {
    let lease = client_tests::sample_lease();
    let mut session = bound(lease, at(0));
    let previous = session.applied().expect("bound session has a lease");
    let mac = UnicastMac::new([2, 0, 0, 0, 0, 2]).expect("valid replacement MAC");
    assert_eq!(session.reset_with_mac(mac), Some(previous));
    assert_eq!(session.phase(), Phase::Init);
    assert!(session.live_lease(at(1)).is_none());
    assert_eq!(session.mac(), mac.get());
    let tx = send(&mut session, at(1), Some(Start::Acquisition));
    assert!(matches!(tx.request, ClientRequest::Discover { .. }));

    // Even if the transaction ID repeats, the previous identity cannot bind.
    let mut offer = packet(lease, 7, MessageType::Offer);
    assert!(matches!(session.on_packet(&offer, at(2)), Received::Wait));
    offer.mac = mac.get();
    assert!(matches!(
        session.on_packet(&offer, at(2)),
        Received::Send(_)
    ));
    assert_eq!(
        session.reset_with_mac(UnicastMac::new(MAC).expect("valid initial MAC")),
        None
    );
    assert_eq!(session.phase(), Phase::Init);
    assert!(session.transaction_id().is_none());
}

#[test]
fn retries_and_rebinding_do_not_move_the_lease_origin() {
    let lease = client_tests::sample_lease();
    let mut session = Session::new(
        ClientConfig::new(MAC),
        Some(lease.ip),
        InstallPolicy::default(),
    );
    assert_eq!(send(&mut session, at(13), Some(Start::Acquisition)).secs, 0);
    assert_eq!(send(&mut session, at(25), None).secs, 12);
    let applied = accept(&mut session, lease, at(26));
    assert_eq!(applied.expires_at.boot_time(), at(3613).0);

    let tx = send(&mut session, at(1813), Some(Start::Renewal));
    assert_eq!(tx.secs, 0);
    assert!(matches!(
        tx.request,
        ClientRequest::Renew {
            target: RenewTarget::Unicast(_),
            ..
        }
    ));
    assert_eq!(send(&mut session, at(1825), None).secs, 12);
    let tx = send(&mut session, at(3163), None);
    assert_eq!(tx.secs, 1350);
    assert!(matches!(
        tx.request,
        ClientRequest::Renew {
            target: RenewTarget::Broadcast,
            ..
        }
    ));
    let applied = accept(&mut session, lease, at(3164));
    assert_eq!(applied.expires_at.boot_time(), at(5413).0);
}

#[test]
fn selecting_request_and_retries_echo_the_last_discover_secs() {
    let lease = client_tests::sample_lease();
    let mut session = Session::new(ClientConfig::new(MAC), None, InstallPolicy::default());
    let offer = packet(lease, 7, MessageType::Offer);
    for elapsed in [0, 7, 70_000] {
        let start = 20 + elapsed;
        assert_eq!(
            send(&mut session, at(start), Some(Start::Acquisition)).secs,
            0
        );
        let now = start + elapsed;
        let secs = send(&mut session, at(now), None).secs;
        assert_eq!(secs, u16::try_from(elapsed).unwrap_or(u16::MAX));
        assert!(session.applied().is_none());
        let first = BootTime(at(now).0 + Duration::from_millis(1500));
        let Received::Send(tx) = session.on_packet(&offer, first) else {
            panic!("expected request");
        };
        assert_eq!(tx.secs, secs);
        assert_eq!(send(&mut session, at(now + 14), None).secs, secs);
        let applied = accept(&mut session, lease, at(now + 15));
        assert_eq!(applied.expires_at.boot_time(), first.0 + at(3600).0);
        assert!(session.reset().is_some());
    }
}

#[test]
fn binding_retains_only_the_installed_mtu_and_keeps_the_dhcp_gateway() {
    for (offered, baseline_mtu, expected) in [
        (1500, None, None),
        (1500, Mtu::new(9000), None),
        (576, Mtu::new(1500), None),
        (1400, Mtu::new(1500), Mtu::new(1400)),
    ] {
        let lease = Lease {
            mtu: Mtu::new(offered),
            ..client_tests::sample_lease()
        };
        let mut session = Session::new(
            ClientConfig::new(MAC),
            Some(lease.ip),
            InstallPolicy {
                baseline_mtu,
                no_default_route: true,
            },
        );
        send(&mut session, at(1), Some(Start::Acquisition));
        let applied = accept(&mut session, lease, at(2));
        let committed = session.state().lease().unwrap();
        assert_eq!(committed.mtu, expected);
        assert_eq!(applied.mtu.map(|m| m.restore), expected.and(baseline_mtu));
        assert_eq!(committed.gateway, lease.gateway);
        assert!(applied.gateway.is_none());
    }
}

#[test]
fn matching_ack_cannot_win_at_or_after_expiry() {
    let lease = client_tests::sample_lease();
    let ack = packet(lease, 7, MessageType::Ack);
    let ns = Duration::from_nanos(1);
    for (start, wait) in [(1800, Duration::ZERO), (3150, ns)] {
        for delay in [Duration::ZERO, ns] {
            let mut session = bound(lease, at(2));
            let applied = session.applied().unwrap();
            let expiry = applied.expires_at.boot_time();
            send(&mut session, at(2 + start), Some(Start::Renewal));
            let before = BootTime(expiry.checked_sub(ns).unwrap());
            assert_eq!(session.live_lease(before), Some(lease));
            assert_eq!(session.timeout(before, at(60).0), wait);
            let Received::Apply(pending) = session.on_packet(&ack, before) else {
                panic!("expected live proposal");
            };
            let result = pending.install(BootTime(expiry), |_, _| -> Result<_, ()> {
                panic!("lease expired during processing");
            });
            assert_eq!(result, Ok(None));
            assert_eq!(session.applied(), Some(applied));
            let now = BootTime(expiry + delay);
            assert_eq!(session.live_lease(now), None);
            assert_eq!(session.applied(), Some(applied));
            assert_eq!(session.timeout(now, at(60).0), Duration::ZERO);
            assert!(matches!(
                session.on_packet(&ack, now),
                Received::Deconfigure(Some(old)) if old == applied
            ));
            assert!(session.applied().is_none());
            assert_eq!(session.phase(), Phase::Init);
        }
    }
}

#[test]
fn an_unusable_initial_ack_never_reaches_the_installer() {
    let lease = client_tests::sample_lease();
    let mut session = Session::new(
        ClientConfig::new(MAC),
        Some(lease.ip),
        InstallPolicy::default(),
    );
    send(&mut session, at(0), Some(Start::Acquisition));
    let ack = packet(lease, 7, MessageType::Ack);

    let Received::Apply(pending) = session.on_packet(&ack, at(3599)) else {
        panic!("last usable second");
    };
    // Conflict probing consumes the rest of the lease.
    let result = pending.install(at(3600), |_, _| -> Result<_, ()> {
        panic!("stale initial lease reached the network");
    });
    assert_eq!(result, Ok(None));
    assert!(matches!(
        session.on_packet(&ack, at(3600)),
        Received::Deconfigure(None)
    ));
    assert!(session.applied().is_none());
}

#[test]
fn late_short_ack_and_failed_updates_leave_the_longer_binding_intact() {
    let lease = client_tests::sample_lease();
    let mut session = bound(lease, at(0));
    let original = session.applied();

    send(&mut session, at(1800), Some(Start::Renewal));
    let short = Lease {
        timers: LeaseTimers::new(60, None, None).unwrap(),
        ..lease
    };
    let stale = packet(short, 7, MessageType::Ack);
    for now in [
        BootTime(at(1860).0.checked_sub(Duration::from_nanos(1)).unwrap()),
        at(1860),
        at(1900),
    ] {
        assert!(matches!(session.on_packet(&stale, now), Received::Wait));
    }
    let ack = packet(lease, 7, MessageType::Ack);
    for outcome in [Ok(false), Err("network failure")] {
        let Received::Apply(pending) = session.on_packet(&ack, at(1901)) else {
            panic!("expected renewal");
        };
        let installed = pending.install(at(1902), |old, _| {
            assert_eq!(old, original);
            outcome
        });
        assert_eq!(installed, outcome.map(|_| None));
        assert_eq!(session.applied(), original);
        assert_eq!(session.state(), State::renewing(7, lease, 0));
    }
}

#[test]
fn fresh_id_failure_changes_neither_phase_nor_request_time() {
    let mut session = bound(client_tests::sample_lease(), at(0));
    let state = session.state();
    assert!(
        session
            .on_timer(at(1800), TimerInput::RETRY, |_| Err(()))
            .is_err()
    );
    assert_eq!(session.state(), state);
    let tx = send(&mut session, at(1810), Some(Start::Renewal));
    assert_eq!(tx.secs, 0);
    assert_eq!(
        accept(&mut session, client_tests::sample_lease(), at(1815))
            .expires_at
            .boot_time(),
        at(5410).0
    );
}

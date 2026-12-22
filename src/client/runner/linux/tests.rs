// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::client::Offer;
use crate::client::tests::{ack_for, sample_lease};

#[test]
fn brief_bindings_and_link_changes_do_not_bypass_conflict_backoff() {
    let mut backoff = ConflictBackoff::default();
    let mut now = Instant::now();
    for n in 0..=u8::MAX {
        // Alternate an unsuccessful probe with a claim after binding.
        if n % 2 != 0 {
            backoff.bound(now);
            now += Duration::from_secs(1);
        }
        backoff.unbound(now);
        let delay = backoff.decline(now);
        assert_eq!(delay.as_secs(), [10, 20, 40, 80][usize::from(n.min(3))]);
        backoff.unbound(now);
        assert_eq!(backoff.remaining(now), Some(delay));
        now += delay;
        assert_eq!(backoff.remaining(now), None);
    }
    // Renewals preserve the start of a continuous period of ownership.
    backoff.bound(now);
    backoff.bound(now + Duration::from_secs(30));
    now += ConflictBackoff::RATE_LIMIT_INTERVAL;
    backoff.unbound(now);
    assert_eq!(backoff.decline(now), DECLINE_HOLD_OFF);
}

fn reboot(lease: Lease) -> ClientRequest {
    ClientRequest::RebootRequest {
        xid: 7,
        ip: lease.ip,
        attempt: 0,
    }
}

#[test]
fn retries_and_rebinding_do_not_move_the_lease_origin() {
    let lease = sample_lease();
    let first = Duration::from_secs(13);
    let retry = first + Duration::from_secs(12);
    let renew = |target| ClientRequest::Renew {
        xid: 7,
        ciaddr: lease.ip,
        target,
        remaining_secs: 1800,
        attempt: 0,
    };
    for request in [reboot(lease), renew(RenewTarget::Unicast(lease.server_id))] {
        let mut exchange = Exchange::new(Instant::now());
        assert_eq!(exchange.secs(request, first), 0);
        assert_eq!(exchange.secs(request, retry), 12);
        if matches!(request, ClientRequest::Renew { .. }) {
            assert_eq!(
                exchange.secs(
                    renew(RenewTarget::Broadcast),
                    retry + Duration::from_secs(1)
                ),
                13
            );
        }
        let applied = exchange.assignment(lease, None).unwrap().unwrap();
        assert_eq!(
            applied.expires_at.boot_time(),
            first + Duration::from_secs(u64::from(lease.timers.lease_secs()))
        );
        exchange.reset();
        assert!(exchange.assignment(lease, None).unwrap().is_none());
    }
}

#[test]
fn selecting_request_and_retries_echo_the_last_discover_secs() {
    let lease = sample_lease();
    let discover = |attempt| ClientRequest::Discover { xid: 7, attempt };
    let select = |attempt| ClientRequest::Request {
        xid: 7,
        offer: Offer {
            ip: lease.ip,
            server_id: lease.server_id,
        },
        attempt,
    };
    let mut exchange = Exchange::new(Instant::now());
    for elapsed in [0, 7, 70_000] {
        let start = Duration::from_secs(20 + elapsed);
        assert_eq!(exchange.secs(discover(0), start), 0);
        let now = start + Duration::from_secs(elapsed);
        let secs = exchange.secs(discover(1), now);
        assert_eq!(secs, u16::try_from(elapsed).unwrap_or(u16::MAX));
        assert!(exchange.assignment(lease, None).unwrap().is_none());

        let first = now + Duration::from_millis(1500);
        assert_eq!(exchange.secs(select(0), first), secs);
        assert_eq!(
            exchange.secs(select(1), first + Duration::from_secs(12)),
            secs
        );
        let applied = exchange.assignment(lease, None).unwrap().unwrap();
        assert_eq!(
            applied.expires_at.boot_time(),
            first + Duration::from_secs(u64::from(lease.timers.lease_secs()))
        );
        exchange.reset();
    }
}

#[test]
fn bound_lease_reports_only_the_applied_mtu() {
    let mut lease = sample_lease();
    let mut exchange = Exchange::new(Instant::now());
    exchange.secs(reboot(lease), Duration::from_secs(1));
    for (offered, baseline, expected) in [
        (1500, None, None),
        (1500, Mtu::new(9000), None),
        (576, Mtu::new(1500), None),
        (1400, Mtu::new(1500), Mtu::new(1400)),
    ] {
        lease.mtu = Mtu::new(offered);
        let applied = exchange.assignment(lease, baseline).unwrap().unwrap();
        let bound = Phase::bound(lease, applied);
        assert_eq!(bound.state().lease().unwrap().mtu, expected);
        assert_eq!(applied.mtu.map(|m| m.restore), expected.and(baseline));
    }
}

#[test]
fn matching_ack_cannot_win_at_or_after_expiry() {
    let lease = sample_lease();
    let mac = [2, 0, 0, 0, 0, 1];
    let xid = 7;
    let cfg = ClientConfig::new(mac);
    let ack = ack_for(lease, mac, xid, lease.ip.get());
    let mut exchange = Exchange::new(Instant::now());
    exchange.secs(reboot(lease), Duration::from_secs(2));
    let applied = exchange.assignment(lease, lease.mtu).unwrap().unwrap();
    let mut phase = Phase::bound(lease, applied);
    let expiry = applied.expires_at.boot_time();
    let tick = Duration::from_nanos(1);
    let before_expiry = expiry.checked_sub(tick).unwrap();
    for state in [
        State::renewing(xid, lease, 0),
        State::rebinding(xid, lease, 0),
    ] {
        phase.prepare_send(state).unwrap();
        assert_eq!(phase.applied(), Some(applied));
        // A renewing client is already past T2. Rebinding can wait one
        // more nanosecond before the expiry takes precedence.
        let expected = if state == State::renewing(xid, lease, 0) {
            Duration::ZERO
        } else {
            tick
        };
        assert_eq!(phase.timeout(before_expiry, 60), expected);
        assert_eq!(
            phase.on_packet(&cfg, &ack, before_expiry),
            (State::bound(lease), Action::ApplyLease(lease))
        );
        for now in [expiry, expiry + tick] {
            assert_eq!(phase.timeout(now, 60), Duration::ZERO);
            assert_eq!(
                phase.on_packet(&cfg, &ack, now),
                (State::INIT, Action::Deconfig)
            );
        }
    }
}

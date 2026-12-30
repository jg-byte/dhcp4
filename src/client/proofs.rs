// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use super::{
    Action, ClientRequest, LeasePhase, LeaseState, MAX_REBOOT_RETRIES, MAX_REQUEST_RETRIES, Offer,
    PacerState, RenewTarget, State,
};
use crate::lease::{Lease, renew_backoff_secs};

fn dummy_lease() -> Lease {
    Lease {
        ip: crate::lease::UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 10)).unwrap(),
        prefix_len: crate::lease::PrefixLen::new(24).unwrap(),
        gateway: Some(crate::lease::UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 1)).unwrap()),
        mtu: crate::lease::Mtu::new(1500),
        server_id: crate::lease::UnicastIpv4::new(Ipv4Addr::new(198, 51, 100, 1)).unwrap(),
        timers: crate::lease::LeaseTimers::new(3600, None, None).unwrap(),
    }
}

/// One tick at any time deconfigures an expired lease in every phase, moves
/// `Bound` to `Renewing` at T1 and to `Rebinding` at T2, and returns `Requesting`
/// and `Rebooting` to `Init` at their retry limits. Unit tests check the other
/// retransmissions.
#[kani::proof]
fn on_tick_enforces_rfc2131_lease_expiry_and_retry_bounds() {
    let mut lease = dummy_lease();
    let Some(timers) = crate::lease::LeaseTimers::new(
        kani::any(),
        if kani::any() { Some(kani::any()) } else { None },
        if kani::any() { Some(kani::any()) } else { None },
    ) else {
        return;
    };
    lease.timers = timers;

    let elapsed: u64 = kani::any();
    let due: bool = kani::any();
    let xid: u32 = kani::any();
    let fresh_xid: u32 = kani::any();
    let attempt: u8 = kani::any();

    // 1. Expired lease ALWAYS immediately deconfigs from Bound, Renewing, and Rebinding.
    if elapsed >= u64::from(lease.timers.lease_secs()) {
        assert_eq!(
            State::bound(lease).on_tick(elapsed, due, fresh_xid),
            (State::INIT, Action::Deconfig)
        );
        assert_eq!(
            State::renewing(xid, lease, attempt).on_tick(elapsed, due, fresh_xid),
            (State::INIT, Action::Deconfig)
        );
        assert_eq!(
            State::rebinding(xid, lease, attempt).on_tick(elapsed, due, fresh_xid),
            (State::INIT, Action::Deconfig)
        );
    }

    // 2. Bound obeys T1 < T2 < lease_secs ordering strictly.
    let (next_bound, act_bound) = State::bound(lease).on_tick(elapsed, due, fresh_xid);
    if elapsed < u64::from(lease.timers.t1_secs()) {
        assert_eq!(next_bound, State::bound(lease));
        assert_eq!(act_bound, Action::None);
    } else if elapsed < u64::from(lease.timers.t2_secs()) {
        assert!(matches!(
            next_bound,
            State::Leased(LeaseState {
                phase: LeasePhase::Renewing { .. },
                ..
            })
        ));
        assert!(matches!(
            act_bound,
            Action::Send(ClientRequest::Renew {
                target: RenewTarget::Unicast(s),
                remaining_secs,
                ..
            }) if s == lease.server_id
                && remaining_secs == u64::from(lease.timers.t2_secs()) - elapsed
        ));
    } else if elapsed < u64::from(lease.timers.lease_secs()) {
        assert!(matches!(
            next_bound,
            State::Leased(LeaseState {
                phase: LeasePhase::Rebinding { .. },
                ..
            })
        ));
        assert!(matches!(
            act_bound,
            Action::Send(ClientRequest::Renew {
                target: RenewTarget::Broadcast,
                remaining_secs,
                ..
            }) if remaining_secs == u64::from(lease.timers.lease_secs()) - elapsed
        ));
    }

    // 3. Requesting and Rebooting ALWAYS terminate back to Init at retry bounds.
    let offer = Offer {
        ip: lease.ip,
        server_id: lease.server_id,
    };
    let (next_req, _) = State::requesting(xid, offer, attempt).on_tick(elapsed, true, fresh_xid);
    if attempt >= MAX_REQUEST_RETRIES {
        assert_eq!(next_req, State::INIT);
    } else {
        assert_eq!(next_req, State::requesting(xid, offer, attempt + 1));
    }

    let (next_reb, _) = State::rebooting(xid, lease.ip, attempt).on_tick(elapsed, true, fresh_xid);
    if attempt >= MAX_REBOOT_RETRIES {
        assert_eq!(next_reb, State::INIT);
    } else {
        assert_eq!(next_reb, State::rebooting(xid, lease.ip, attempt + 1));
    }
}

/// Each phase of a lease wakes at its deadline, or earlier when a retransmission
/// is due while renewing or rebinding, and at once when the deadline has passed.
#[kani::proof]
fn leased_timeout_respects_phase_deadline_and_pacing() {
    let mut lease = dummy_lease();
    let Some(timers) = crate::lease::LeaseTimers::new(
        kani::any(),
        if kani::any() { Some(kani::any()) } else { None },
        if kani::any() { Some(kani::any()) } else { None },
    ) else {
        return;
    };
    lease.timers = timers;
    let elapsed: u64 = kani::any();
    let pacer_wait: u64 = kani::any();
    let xid: u32 = kani::any();
    let attempt: u8 = kani::any();

    for (state, deadline, pacing) in [
        (State::bound(lease), timers.t1_secs(), u64::MAX),
        (
            State::renewing(xid, lease, attempt),
            timers.t2_secs(),
            pacer_wait,
        ),
        (
            State::rebinding(xid, lease, attempt),
            timers.lease_secs(),
            pacer_wait,
        ),
    ] {
        let wait = state.next_timeout_secs(elapsed, pacer_wait);
        let deadline = u64::from(deadline);
        if elapsed >= deadline {
            assert_eq!(wait, 0);
        } else {
            let remaining = deadline - elapsed;
            assert!(wait <= remaining);
            assert!(wait <= pacing);
            assert!(wait == remaining || wait == pacing);
        }
    }

    kani::cover!(elapsed < u64::from(timers.t1_secs()) && pacer_wait == 0);
    kani::cover!(
        elapsed < u64::from(timers.t1_secs()) && pacer_wait > u64::from(timers.lease_secs())
    );
    kani::cover!(elapsed == u64::from(timers.lease_secs()));
}

/// The pacer is due before the first transmission, then not until exactly the
/// backoff has passed, for every time, attempt and jitter, without overflow.
#[kani::proof]
fn pacer_enforces_backoff_and_never_overflows() {
    let mut p = PacerState::new();
    let t0: u64 = kani::any();
    let attempt: u8 = kani::any();
    let jitter: u8 = kani::any();
    // Before any transmission, pacer is always due (even at t0 == 0 on early boot).
    assert!(p.due(t0));

    p.record_tx(t0, attempt, jitter);
    let base = [4_u64, 8, 16, 32, 64][usize::from(attempt.min(4))];
    let backoff = base - 1 + u64::from(jitter % 3);
    // Immediately after TX (and for any earlier or sub-backoff timestamp), not due.
    assert!(!p.due(t0));
    if t0 <= u64::MAX - backoff {
        assert!(!p.due(t0 + backoff - 1));
        assert!(p.due(t0 + backoff));
    }

    let remaining: u64 = kani::any();
    p.record_renew_tx(t0, remaining);
    let renew = renew_backoff_secs(remaining);
    assert!(!p.due(t0));
    if t0 <= u64::MAX - renew {
        assert!(!p.due(t0 + renew - 1));
        assert!(p.due(t0 + renew));
    }

    p.reset();
    assert!(p.due(t0));
}

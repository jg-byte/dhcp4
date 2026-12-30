// SPDX-License-Identifier: GPL-3.0-only

//! Exercise the running client's timer, packet and install paths entirely
//! in memory. The model tracks absolute deadlines, independently of retries.

use std::time::Duration;

use proptest::prelude::*;

use super::tests::{self, MAC};
use super::{
    BootTime, ClientConfig, ClientRequest, InstallPolicy, Phase, Received, Session, Start, Timer,
    TimerInput, TransactionId,
};
use crate::client::{MAX_REQUEST_RETRIES, RenewTarget, tests as client_tests};
use crate::lease::{LeaseTimers, UnicastIpv4};
use crate::wire::{self, ClientIdentity, MessageType};

#[derive(Clone, Copy, Debug)]
enum Event {
    Timer(TimerInput),
    Ack,
    OtherServer,
    Stale,
    WrongIp,
    InstallFailure,
    Nak,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckCase {
    Valid,
    WrongXid,
    WrongMac,
    OtherServer,
    WrongIp,
    InstallFailure,
}

fn ack_case() -> impl Strategy<Value = AckCase> {
    prop_oneof![
        Just(AckCase::Valid),
        Just(AckCase::WrongXid),
        Just(AckCase::WrongMac),
        Just(AckCase::OtherServer),
        Just(AckCase::WrongIp),
        Just(AckCase::InstallFailure),
    ]
}

fn history() -> impl Strategy<Value = Vec<(u64, Event)>> {
    let timer = (any::<bool>(), any::<bool>()).prop_map(|(retry_due, manual_renewal)| {
        Event::Timer(TimerInput {
            retry_due,
            manual_renewal,
        })
    });
    let event = prop_oneof![
        8 => timer,
        3 => Just(Event::Ack),
        2 => Just(Event::OtherServer),
        2 => Just(Event::Stale),
        2 => Just(Event::WrongIp),
        2 => Just(Event::InstallFailure),
        1 => Just(Event::Nak),
    ];
    let delay = prop_oneof![8 => 0..=8u64, 1 => Just(60), 1 => Just(90), 1 => Just(120)];
    prop::collection::vec((delay, event), 1..64)
}

#[derive(Clone, Copy)]
struct Request {
    xid: u32,
    first: u64,
    broadcast: bool,
}

proptest! {
    #[test]
    fn lease_and_transaction_follow_the_last_successful_install(
        initial in any::<u32>(), events in history(),
    ) {

        let mut lease = client_tests::sample_lease();
        lease.timers = LeaseTimers::new(120, Some(60), Some(90)).unwrap();
        let mut session = tests::bound(lease, tests::at(0));
        let mut origin = 0;
        let mut now = 0;
        let mut next_id = initial;
        let mut pending: Option<Request> = None;

        for (delay, event) in events {
            now += delay;
            let age = now - origin;
            if let Event::Timer(input) = event {
                let start = pending.is_none() && (input.manual_renewal || age >= 60) && age < 120;
                let mut drew_id = false;
                let tick = session.on_timer(tests::at(now), input, |kind| {
                    assert_eq!(kind, Start::Renewal);
                    drew_id = true;
                    Ok::<_, ()>(TransactionId::new(next_id))
                }).unwrap();
                prop_assert_eq!(drew_id, start);
                if age >= 120 {
                    prop_assert!(matches!(tick, Timer::Expired(_)));
                    break;
                }
                let broadcast = age >= 90;
                let send = start || pending.is_some_and(|r| input.retry_due || r.broadcast != broadcast);
                if send {
                    let r = pending.get_or_insert(Request { xid: next_id, first: now, broadcast });
                    if start {
                        next_id = next_id.wrapping_add(1);
                    }
                    r.broadcast = broadcast;
                    let Timer::Send(tx) = tick else { return Err(TestCaseError::fail("missing request")) };
                    let ClientRequest::Renew { xid, target, remaining_secs, .. } = tx.request else {
                        return Err(TestCaseError::fail("lost the active lease"));
                    };
                    prop_assert_eq!(xid.get(), r.xid);
                    prop_assert_eq!(u64::from(tx.secs), now - r.first);
                    prop_assert_eq!(remaining_secs, (if broadcast {120} else {90}) - age);
                    prop_assert_eq!(target, if broadcast {RenewTarget::Broadcast} else {RenewTarget::Unicast(lease.server_id)});
                } else {
                    prop_assert!(matches!(tick, Timer::Wait));
                }
            } else {
                let xid = pending.map_or(next_id, |r| r.xid);
                let mut reply = tests::packet(lease, xid, MessageType::Ack);
                let mut offered = lease;
                match event {
                    Event::Stale => reply.xid = xid.wrapping_sub(1),
                    Event::WrongIp => reply.yiaddr = [198, 51, 100, 99].into(),
                    Event::OtherServer => {
                        let mut bytes = lease.server_id.get().octets();
                        bytes[3] = 3 - bytes[3];
                        offered.server_id = UnicastIpv4::new(bytes.into()).unwrap();
                        reply.server_id = Some(offered.server_id.get());
                    }
                    Event::Nak => reply.msg_type = MessageType::Nak,
                    _ => (),
                }
                let received = session.on_packet(&reply, tests::at(now));
                if age >= 120 || (pending.is_some() && matches!(event, Event::Nak)) {
                    prop_assert!(matches!(received, Received::Deconfigure(_)));
                    break;
                }
                if let Some(r) = pending
                    && !matches!(event, Event::Stale | Event::WrongIp)
                    && (r.broadcast || offered.server_id == lease.server_id)
                {
                    let Received::Apply(proposal) = received else { return Err(TestCaseError::fail("missing proposal")) };
                    let success = !matches!(event, Event::InstallFailure);
                    let result = proposal.install(tests::at(now), |_, _| Ok::<_, ()>(success)).unwrap();
                    prop_assert_eq!(result.is_some(), success);
                    if success {
                        lease = offered;
                        origin = r.first;
                        pending = None;
                    }
                } else {
                    prop_assert!(matches!(received, Received::Wait));
                }
            }
            prop_assert_eq!(session.state().lease(), Some(lease));
            prop_assert_eq!(session.transaction_id().map(TransactionId::get), pending.map(|r| r.xid));
            prop_assert_eq!(session.applied().unwrap().expires_at.boot_time(), tests::at(origin + 120).0);
            let deadline = origin + pending.map_or(60, |r| if r.broadcast {120} else {90});
            prop_assert_eq!(session.timeout(tests::at(now), Duration::MAX), tests::at(deadline.saturating_sub(now)).0);
        }
    }

    #[test]
    fn acquisition_preserves_identity_and_rejects_delayed_or_mismatched_replies(
        xid in any::<u32>(), gap in 0..100_000u64, offer_delay in 0..60u64,
        retries in 0..=MAX_REQUEST_RETRIES + 1, case in ack_case(),
    ) {
        let lease = client_tests::sample_lease();

        let mut session = Session::new(ClientConfig::new(MAC), None, InstallPolicy::default());
        let tick = |session: &mut Session, now, new: bool| session.on_timer(tests::at(now), TimerInput::RETRY, |start| {
            assert!(new);
            assert_eq!(start, Start::Acquisition);
            Ok::<_, ()>(TransactionId::new(xid))
        }).unwrap();
        let Timer::Send(first) = tick(&mut session, 0, true) else { unreachable!() };
        prop_assert_eq!(first.secs, 0);
        let Timer::Send(discover) = tick(&mut session, gap, false) else { unreachable!() };
        let secs = u16::try_from(gap).unwrap_or(u16::MAX);
        prop_assert_eq!(discover.secs, secs);
        let started = gap + offer_delay;
        let offer = tests::packet(lease, xid, MessageType::Offer);
        let Received::Send(mut tx) = session.on_packet(&offer, tests::at(started)) else { unreachable!() };
        for n in 0..=retries {
            if n > 0 {
                let result = tick(&mut session, started + u64::from(n), false);
                if n > MAX_REQUEST_RETRIES {
                    prop_assert!(matches!(result, Timer::Restart));
                    prop_assert_eq!(session.phase(), Phase::Init);
                    break;
                }
                let Timer::Send(retry) = result else { unreachable!() };
                tx = retry;
            }
            let (buf, len) = tx.request.encode(MAC, tx.secs, &ClientIdentity::default(), &[]);
            let (request, _) = wire::decode_server(&buf[..len]).unwrap();
            prop_assert_eq!((request.xid, request.secs), (xid, secs));
            prop_assert_eq!(request.requested_ip, Some(lease.ip.get()));
            prop_assert_eq!(request.server_id, Some(lease.server_id.get()));
            prop_assert!(request.ciaddr.is_unspecified());
        }
        let mut ack = tests::packet(lease, xid, MessageType::Ack);
        match case {
            AckCase::Valid | AckCase::InstallFailure => (),
            AckCase::WrongXid => ack.xid = xid.wrapping_add(1),
            AckCase::WrongMac => ack.mac[5] ^= 1,
            AckCase::OtherServer => ack.server_id = Some([198, 51, 100, 2].into()),
            AckCase::WrongIp => ack.yiaddr = [198, 51, 100, 99].into(),
        }
        let now = tests::at(started + 10);
        let response = session.on_packet(&ack, now);
        if retries > MAX_REQUEST_RETRIES || !matches!(case, AckCase::Valid | AckCase::InstallFailure) {
            prop_assert!(matches!(response, Received::Wait));
            prop_assert!(session.applied().is_none());
        } else {
            let Received::Apply(proposal) = response else { unreachable!() };
            let success = case == AckCase::Valid;
            let installed = proposal.install(now, |_, _| Ok::<_, ()>(success)).unwrap();
            prop_assert_eq!(session.applied(), installed);
            prop_assert_eq!(session.state().is_leased(), success);
            if let Some(applied) = installed {
                prop_assert_eq!(applied.expires_at.boot_time(), tests::at(started + 3600).0);
            }
        }
    }

    #[test]
    fn timer_wakes_at_the_exact_phase_deadline(
        t1 in 1u32..=3600, second in 1u32..=3600, last in 60u32..=3600,
        nanos in 1u64..=1_000_000_000, retry in 0u64..7200,
    ) {
        let t2 = t1 + second;
        let life = t2 + last;
        let mut lease = client_tests::sample_lease();
        lease.timers = LeaseTimers::new(life, Some(t1), Some(t2)).unwrap();
        let mut session = tests::bound(lease, tests::at(0));
        let remaining = Duration::from_nanos(nanos);
        for deadline in [t1, t2, life] {
            let end = tests::at(u64::from(deadline));
            let before = BootTime(end.0.checked_sub(remaining).unwrap());
            let expected = if deadline == t1 { remaining } else { remaining.min(tests::at(retry).0) };
            prop_assert_eq!(session.timeout(before, tests::at(retry).0), expected);
            prop_assert_eq!(session.timeout(end, tests::at(retry).0), Duration::ZERO);
            let tick = session.on_timer(end, TimerInput::default(), |_| Ok::<_, ()>(TransactionId::new(0))).unwrap();
            if deadline == life {
                prop_assert!(matches!(tick, Timer::Expired(_)));
            } else {
                prop_assert!(matches!(tick, Timer::Send(_)));
            }
        }
    }
}

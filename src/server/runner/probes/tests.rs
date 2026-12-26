// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use std::num::NonZeroU64;

use super::{MAX_ATTEMPTS, MAX_PENDING, PROBE_TIMEOUT, Probe, Probes};
use crate::arp::ipc::{Outcome, Token};
use crate::server::{MonoTime, PendingOffer, PoolId, ProbeId, ProbeOutcome};
use crate::wire::{MessageType, Packet};

fn at(millis: u64) -> MonoTime {
    MonoTime::new(Duration::from_millis(millis))
}

/// A probe of `.last` for a DISCOVER from `..:last`.
fn probe(last: u8, attempt: u8) -> Probe {
    Probe {
        lane: 0,
        pool: 0,
        offer: PendingOffer {
            pool: PoolId(NonZeroU64::MIN),
            id: ProbeId(NonZeroU64::new(u64::from(last) + 1).unwrap()),
            addr: Ipv4Addr::new(192, 0, 2, last),
            packet: Packet {
                op: 1,
                xid: 7,
                secs: 0,
                flags: 0,
                ciaddr: Ipv4Addr::UNSPECIFIED,
                yiaddr: Ipv4Addr::UNSPECIFIED,
                siaddr: Ipv4Addr::UNSPECIFIED,
                giaddr: Ipv4Addr::UNSPECIFIED,
                mac: [2, 0, 0, 0, 0, last],
                msg_type: MessageType::Discover,
                subnet_mask: None,
                router: None,
                mtu: None,
                requested_ip: None,
                lease_time: None,
                server_id: None,
                renewal_time: None,
                rebinding_time: None,
                client_id: None,
                hostname: None,
                param_req_list: None,
                relay_agent_info: None,
            },
        },
        attempt,
    }
}

#[test]
fn answers_match_only_the_probe_they_were_asked_under() {
    let mut probes = Probes::default();
    let a = probes.start(probe(1, 1), at(0));
    let b = probes.start(probe(2, 1), at(0));
    assert_ne!(a, b);
    assert_eq!(probes.answer(Token::new(9_999).unwrap(), at(0)), None);
    assert_eq!(probes.answer(b, at(0)), Some(probe(2, 1)));
    assert_eq!(probes.answer(b, at(0)), None, "answered twice");
    assert_eq!(probes.answer(a, at(0)), Some(probe(1, 1)));
    assert_eq!(probes.len(), 0);
    // A token is never issued again, so a late answer to an old probe
    // cannot match a new one.
    let c = probes.start(probe(1, 1), at(0));
    assert!(c > b);
    assert_eq!(probes.answer(a, at(0)), None);
}

#[test]
fn probes_are_bounded_in_number_and_per_discover() {
    let mut probes = Probes::default();
    assert!(!probes.admits(&probe(1, 0)));
    assert!(!probes.admits(&probe(1, MAX_ATTEMPTS + 1)));
    assert!(probes.admits(&probe(1, MAX_ATTEMPTS)));
    for _ in 0..MAX_PENDING {
        assert!(probes.admits(&probe(1, 1)));
        probes.start(probe(1, 1), at(0));
    }
    assert_eq!(probes.len(), MAX_PENDING);
    assert!(!probes.admits(&probe(1, 1)));
}

#[test]
fn unanswered_probes_expire_after_the_timeout() {
    let mut probes = Probes::default();
    let early = probes.start(probe(1, 1), at(0));
    let late = probes.start(probe(2, 1), at(1_000));
    assert_eq!(
        probes.wait(at(500)),
        PROBE_TIMEOUT.checked_sub(Duration::from_millis(500))
    );
    let timeout = u64::try_from(PROBE_TIMEOUT.as_millis()).unwrap();
    assert_eq!(probes.expire(at(timeout - 1)).collect::<Vec<_>>(), []);
    assert_eq!(
        probes.expire(at(timeout)).collect::<Vec<_>>(),
        [(early, probe(1, 1))]
    );
    assert_eq!(
        probes.answer(early, at(timeout)),
        None,
        "an expired probe was answered"
    );
    assert_eq!(probes.wait(at(timeout)), Some(Duration::from_secs(1)));
    assert_eq!(probes.abandon().collect::<Vec<_>>(), [probe(2, 1)]);
    assert_eq!(probes.answer(late, at(timeout)), None);
    assert_eq!(probes.wait(at(timeout)), None);
}

#[test]
fn queued_answer_cannot_beat_the_probe_deadline() {
    let timeout = u64::try_from(PROBE_TIMEOUT.as_millis()).unwrap();
    let hold = u64::try_from(crate::server::PROBE_HOLD.as_millis()).unwrap();
    for elapsed in [timeout - 1, timeout, timeout + 1, hold - 1, hold] {
        let mut probes = Probes::default();
        let token = probes.start(probe(1, 1), at(100));
        let now = at(100 + elapsed);
        let answer = probes.answer(token, now);
        if elapsed < timeout {
            assert_eq!(answer, Some(probe(1, 1)));
            assert_eq!(probes.expire(now).collect::<Vec<_>>(), []);
        } else {
            assert_eq!(answer, None);
            assert_eq!(
                probes.expire(now).collect::<Vec<_>>(),
                [(token, probe(1, 1))]
            );
        }
        assert_eq!(probes.len(), 0);
    }
}

#[test]
fn only_a_finished_probe_says_anything_about_the_address() {
    for (outcome, expected) in [
        (Outcome::NoConflict, ProbeOutcome::NoConflict),
        (Outcome::Conflict, ProbeOutcome::Conflict),
        (Outcome::Cancelled, ProbeOutcome::Failed),
        (Outcome::Unavailable, ProbeOutcome::Failed),
    ] {
        assert_eq!(ProbeOutcome::from(outcome), expected);
    }
}

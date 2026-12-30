// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use super::{
    Allowed, ETH_ARP_FRAME_LEN, Engine, Limits, Link, Outcome, PROBE_INTERVAL, PROBE_NUM, Probe,
    Request, Response, Token,
};
use crate::arp;
use crate::netlink::IfaceName;
use crate::server::MonoTime;

const OWN: [u8; 6] = [2, 0, 0, 0, 0, 0xaa];
const GUEST: [u8; 6] = [2, 0, 0, 0, 0, 0xbb];
const CLIENT: [u8; 6] = [2, 0, 0, 0, 0, 1];
const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 2];
const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

fn at(millis: u64) -> MonoTime {
    MonoTime::new(Duration::from_millis(millis))
}

fn token(value: u64) -> Token {
    Token::new(value).unwrap()
}

/// `lan`'s pool, .10 to .20, and an address reserved outside it, .5.
fn lan_allowed() -> Allowed {
    let lan = |last| Ipv4Addr::new(192, 0, 2, last);
    Allowed::new([lan(10)..=lan(20), lan(5)..=lan(5)])
}

fn engine(limits: Limits) -> Engine {
    Engine::new(
        vec![
            Link {
                iface: IfaceName::parse("lan").unwrap(),
                mac: OWN,
                allowed: lan_allowed(),
            },
            Link {
                iface: IfaceName::parse("guest").unwrap(),
                mac: GUEST,
                allowed: Allowed::new(std::iter::once(
                    Ipv4Addr::new(198, 51, 100, 100)..=Ipv4Addr::new(198, 51, 100, 101),
                )),
            },
        ],
        limits,
    )
}

fn probe(value: u64, iface: &str, address: Ipv4Addr) -> Request {
    Request::Probe(Probe {
        token: token(value),
        iface: IfaceName::parse(iface).unwrap(),
        address,
        client_mac: CLIENT,
    })
}

fn response(value: u64, outcome: Outcome) -> Response {
    Response {
        token: token(value),
        outcome,
    }
}

/// Advance at `now`, returning the frames sent and the probes ended.
fn advance(
    engine: &mut Engine,
    now: MonoTime,
) -> (Vec<(usize, [u8; ETH_ARP_FRAME_LEN])>, Vec<Response>) {
    let (mut sent, mut done) = (Vec::new(), Vec::new());
    engine.advance(
        now,
        |link, frame| {
            sent.push((link, *frame));
            true
        },
        |r| done.push(r),
    );
    (sent, done)
}

fn receive(engine: &mut Engine, link: usize, frame: &[u8]) -> Vec<Response> {
    let mut done = Vec::new();
    engine.receive(link, frame, |r| done.push(r));
    done
}

#[test]
fn a_probe_sends_its_probes_on_schedule_then_ends_clear() {
    let mut engine = engine(Limits::default());
    assert_eq!(engine.request(probe(1, "lan", ADDRESS), at(0)), None);
    assert_eq!(engine.wait(at(0)), Some(Duration::ZERO));
    let frame = arp::build_arp_probe_frame(OWN, ADDRESS);
    for n in 0..u64::from(PROBE_NUM) {
        let sent_at = n * 400;
        assert_eq!(
            advance(&mut engine, at(sent_at)),
            (vec![(0, frame)], vec![])
        );
        assert_eq!(engine.wait(at(sent_at)), Some(PROBE_INTERVAL));
        assert_eq!(advance(&mut engine, at(sent_at + 399)), (vec![], vec![]));
    }
    assert_eq!(
        advance(&mut engine, at(1200)),
        (vec![], vec![response(1, Outcome::NoConflict)])
    );
    assert_eq!((engine.pending(), engine.wait(at(1200))), (0, None));
}

#[test]
fn queued_frames_delay_only_the_busy_links_clear_result() {
    let mut engine = engine(Limits::default());
    let guest = Ipv4Addr::new(198, 51, 100, 100);
    assert_eq!(engine.request(probe(1, "lan", ADDRESS), at(0)), None);
    assert_eq!(engine.request(probe(2, "guest", guest), at(0)), None);
    for n in 0..u64::from(PROBE_NUM) {
        advance(&mut engine, at(n * 400));
    }
    let now = at(1200);
    let mut done = Vec::new();
    engine.advance_with_backlog(
        now,
        |link| link == 0,
        |_, _| panic!("no more probes due"),
        |r| done.push(r),
    );
    assert_eq!(done, [response(2, Outcome::NoConflict)]);
    assert_eq!(engine.wait(now), Some(Duration::ZERO));
    let claim = arp::build_arp_announce_frame(OTHER, ADDRESS);
    assert_eq!(
        receive(&mut engine, 0, &claim),
        [response(1, Outcome::Conflict)]
    );
    assert_eq!(advance(&mut engine, now), (vec![], vec![]));
}

#[test]
fn another_hosts_arp_for_the_address_is_a_conflict() {
    // Announcing (or answering for) the address, or probing it at the same time.
    for frame in [
        arp::build_arp_announce_frame(OTHER, ADDRESS),
        arp::build_arp_probe_frame(OTHER, ADDRESS),
    ] {
        let mut engine = engine(Limits::default());
        assert_eq!(engine.request(probe(1, "lan", ADDRESS), at(0)), None);
        advance(&mut engine, at(0));
        assert_eq!(receive(&mut engine, 1, &frame), []);
        assert_eq!(
            receive(&mut engine, 0, &frame),
            [response(1, Outcome::Conflict)]
        );
        assert_eq!(engine.pending(), 0);
    }
}

#[test]
fn the_helpers_own_and_the_clients_arp_and_other_frames_are_not_conflicts() {
    let mut engine = engine(Limits::default());
    assert_eq!(engine.request(probe(1, "lan", ADDRESS), at(0)), None);
    let mut not_arp = arp::build_arp_announce_frame(OTHER, ADDRESS);
    not_arp[12..14].copy_from_slice(&[0x08, 0x00]);
    let other_address = arp::build_arp_announce_frame(OTHER, Ipv4Addr::new(192, 0, 2, 11));
    for frame in [
        &arp::build_arp_probe_frame(OWN, ADDRESS)[..],
        &arp::build_arp_announce_frame(CLIENT, ADDRESS),
        &arp::build_arp_probe_frame(CLIENT, ADDRESS),
        &not_arp,
        &other_address,
        &arp::build_arp_announce_frame(OTHER, ADDRESS)[..20],
        &[],
    ] {
        assert_eq!(receive(&mut engine, 0, frame), []);
        assert_eq!(receive(&mut engine, 9, frame), []);
    }
    assert_eq!(engine.pending(), 1);
}

#[test]
fn probes_outside_what_the_engine_serves_are_unavailable() {
    let unavailable = |value| Some(response(value, Outcome::Unavailable));
    let mut engine = engine(Limits::default());
    assert_eq!(
        engine.request(probe(1, "wan", ADDRESS), at(0)),
        unavailable(1)
    );
    // Outside the pool, though inside its network.
    for address in [
        Ipv4Addr::new(192, 0, 3, 10),
        Ipv4Addr::new(192, 0, 2, 0),
        Ipv4Addr::new(192, 0, 2, 4),
        Ipv4Addr::new(192, 0, 2, 6),
        Ipv4Addr::new(192, 0, 2, 9),
        Ipv4Addr::new(192, 0, 2, 21),
        Ipv4Addr::new(192, 0, 2, 255),
    ] {
        assert_eq!(
            engine.request(probe(2, "lan", address), at(0)),
            unavailable(2)
        );
    }
    for (value, last) in [(3, 100), (4, 101)] {
        let address = Ipv4Addr::new(198, 51, 100, last);
        assert_eq!(engine.request(probe(value, "guest", address), at(0)), None);
    }
    assert_eq!(engine.request(probe(5, "lan", ADDRESS), at(0)), None);
    // The same token, or the same address on the same link, twice.
    assert_eq!(
        engine.request(probe(5, "lan", Ipv4Addr::new(192, 0, 2, 11)), at(0)),
        unavailable(5)
    );
    assert_eq!(
        engine.request(probe(6, "lan", ADDRESS), at(0)),
        unavailable(6)
    );
    assert_eq!(engine.pending(), 3);
}

#[test]
fn probes_beyond_the_limits_are_unavailable() {
    let mut engine = engine(Limits {
        per_link: 2,
        total: 3,
    });
    let lan = |last| Ipv4Addr::new(192, 0, 2, last);
    assert_eq!(engine.request(probe(1, "lan", lan(10)), at(0)), None);
    assert_eq!(engine.request(probe(2, "lan", lan(11)), at(0)), None);
    assert_eq!(
        engine.request(probe(3, "lan", lan(12)), at(0)),
        Some(response(3, Outcome::Unavailable))
    );
    let guest = |last| Ipv4Addr::new(198, 51, 100, last);
    assert_eq!(engine.request(probe(4, "guest", guest(100)), at(0)), None);
    assert_eq!(
        engine.request(probe(5, "guest", guest(101)), at(0)),
        Some(response(5, Outcome::Unavailable))
    );
    // A probe that ends frees its place.
    assert_eq!(
        engine.request(Request::Cancel(token(1)), at(0)),
        Some(response(1, Outcome::Cancelled))
    );
    assert_eq!(engine.request(probe(6, "lan", lan(12)), at(0)), None);
}

#[test]
fn cancelling_ends_a_probe_once() {
    let mut engine = engine(Limits::default());
    assert_eq!(engine.request(probe(1, "lan", ADDRESS), at(0)), None);
    assert_eq!(
        engine.request(Request::Cancel(token(1)), at(1)),
        Some(response(1, Outcome::Cancelled))
    );
    assert_eq!(engine.request(Request::Cancel(token(1)), at(2)), None);
    assert_eq!(advance(&mut engine, at(5000)), (vec![], vec![]));
}

#[test]
fn a_probe_that_cannot_be_sent_or_heard_is_unavailable() {
    let mut engine = engine(Limits::default());
    assert_eq!(engine.request(probe(1, "lan", ADDRESS), at(0)), None);
    assert_eq!(
        engine.request(probe(2, "guest", Ipv4Addr::new(198, 51, 100, 100)), at(0)),
        None
    );
    let mut done = Vec::new();
    engine.advance(at(0), |link, _| link == 1, |r| done.push(r));
    assert_eq!(done, [response(1, Outcome::Unavailable)]);

    let mut done = Vec::new();
    engine.fail(1, |r| done.push(r));
    assert_eq!(done, [response(2, Outcome::Unavailable)]);
    assert_eq!(engine.pending(), 0);
}

#[test]
fn allowed_sets_hold_exactly_their_ranges() {
    let a = |last| Ipv4Addr::new(192, 0, 2, last);
    // Overlapping, adjacent, single, empty and unsorted ranges.
    let allowed = Allowed::new([
        a(30)..=a(40),
        a(10)..=a(20),
        a(15)..=a(21),
        a(22)..=a(22),
        a(50)..=a(49),
        a(60)..=a(60),
    ]);
    assert_eq!(
        allowed.ranges().collect::<Vec<_>>(),
        [a(10)..=a(22), a(30)..=a(40), a(60)..=a(60)]
    );
    for last in 0..=255 {
        let expected = (10..=22).contains(&last) || (30..=40).contains(&last) || last == 60;
        assert_eq!(allowed.contains(a(last)), expected, "{last}");
    }
    let everything = Allowed::new(std::iter::once(Ipv4Addr::UNSPECIFIED..=Ipv4Addr::BROADCAST));
    assert!(everything.contains(Ipv4Addr::BROADCAST));
    assert!(Allowed::new([]).is_empty());
    assert!(!Allowed::new([]).contains(Ipv4Addr::UNSPECIFIED));
}

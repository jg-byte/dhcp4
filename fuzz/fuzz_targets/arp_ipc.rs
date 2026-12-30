// SPDX-License-Identifier: GPL-3.0-only

//! Fuzz the ARP helper's side of the `arp-ipc` channel: the strict decoders
//! on arbitrary messages, and the probe engine driven by long sequences of
//! requests, frames from the network, link failures and time, against an
//! independent model of what it must do.
//!
//! Properties:
//! * `Request::decode` and `Response::decode` never panic, and accept only
//!   canonical messages: whatever they accept re-encodes to the same bytes;
//!   every request round-trips;
//! * a probe is accepted exactly when the model accepts it: a known link, an
//!   allowed address, a fresh token, no probe of that address on that link
//!   already, within the limits; otherwise it is answered `Unavailable` at
//!   once, with its token;
//! * every accepted probe is answered exactly once, and nothing else is;
//!   a cancel answers an open probe `Cancelled` and nothing otherwise;
//! * frames are well-formed probes from the link's own address, for an open
//!   probe on that link, and at most `PROBE_NUM` of them per probe;
//! * `NoConflict` only after `PROBE_NUM` frames and a full interval of
//!   listening; `Conflict` exactly for open probes on the link that an
//!   independently parsed ARP frame claims, from neither the helper nor the
//!   client; `Unavailable` only for a probe whose frame failed to send or
//!   whose link failed, and for every probe on a failed link;
//! * nothing due is left waiting, and every probe ends once time passes.

#![no_main]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use arbitrary::Arbitrary;
use dhcp4::arp::engine::{Allowed, Engine, Limits, Link};
use dhcp4::arp::ipc::{Outcome, Probe, REQUEST_LEN, Request, Response, Token};
use dhcp4::arp::{
    ETH_ARP_FRAME_LEN, PROBE_INTERVAL, PROBE_NUM, build_arp_announce_frame, build_arp_probe_frame,
};
use dhcp4::netlink::IfaceName;
use dhcp4::server::MonoTime;
use libfuzzer_sys::fuzz_target;

const MAX_OPS: usize = 256;
const LIMITS: Limits = Limits {
    per_link: 3,
    total: 4,
};
/// The helper's own address on each link.
const OWN: [[u8; 6]; 2] = [[2, 0, 0, 0, 0, 0xaa], [2, 0, 0, 0, 0, 0xbb]];

#[derive(Arbitrary, Debug)]
enum Op {
    RawRequest(Vec<u8>),
    RawResponse(Vec<u8>),
    Probe {
        token: u8,
        iface: u8,
        address: u8,
        client: u8,
    },
    Cancel(u8),
    Frame {
        link: u8,
        bytes: Vec<u8>,
    },
    Claim {
        link: u8,
        address: u8,
        sender: u8,
        probe: bool,
    },
    Advance {
        millis: u16,
        sent: bool,
    },
    Fail(u8),
}

/// The model's own record of what each link may probe.
fn allowed_by_model(link: usize, address: Ipv4Addr) -> bool {
    let [a, b, c, d] = address.octets();
    match link {
        0 => [a, b, c] == [192, 0, 2] && ((10..=20).contains(&d) || d == 5),
        1 => [a, b, c] == [198, 51, 100] && (100..=101).contains(&d),
        _ => false,
    }
}

/// Addresses in and around both links' allowed sets.
fn address(choice: u8) -> Ipv4Addr {
    if choice & 0x80 == 0 {
        Ipv4Addr::new(192, 0, 2, choice % 32)
    } else {
        Ipv4Addr::new(198, 51, 100, 96 + choice % 8)
    }
}

/// A few hosts, including the helper itself, so clients and senders collide.
fn host(choice: u8) -> [u8; 6] {
    match choice % 6 {
        4 => OWN[0],
        5 => OWN[1],
        n => [2, 0, 0, 0, 1, n],
    }
}

fn token(choice: u8) -> Token {
    Token::new(u64::from(choice % 8) + 1).unwrap()
}

/// Independently of the engine: whether `frame` claims `address` against a
/// probe from `own` for `client` (RFC 5227 Section 2.1.1).
fn claims(frame: &[u8], own: [u8; 6], client: [u8; 6], address: Ipv4Addr) -> bool {
    let Some(arp) = frame.get(14..42) else {
        return false;
    };
    let sha: [u8; 6] = arp[8..14].try_into().unwrap();
    let spa = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
    let tpa = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
    let op = u16::from_be_bytes([arp[6], arp[7]]);
    frame[12..14] == [0x08, 0x06]
        && arp[..6] == [0, 1, 8, 0, 6, 4]
        && (op == 1 || op == 2)
        && sha != own
        && sha != client
        && (spa == address || (op == 1 && spa.is_unspecified() && tpa == address))
}

struct Open {
    link: usize,
    address: Ipv4Addr,
    client: [u8; 6],
    sent: u8,
    last: MonoTime,
}

struct Model {
    engine: Engine,
    open: HashMap<Token, Open>,
    now: Duration,
}

impl Model {
    fn now(&self) -> MonoTime {
        MonoTime::new(self.now)
    }

    fn probe(&mut self, probe: Probe) {
        let encoded = Request::Probe(probe).encode();
        assert_eq!(encoded.len(), REQUEST_LEN);
        assert_eq!(Request::decode(&encoded), Ok(Request::Probe(probe)));
        let link = ["lan", "guest"]
            .iter()
            .position(|name| probe.iface == IfaceName::parse(name).unwrap());
        let accept = link.is_some_and(|link| {
            allowed_by_model(link, probe.address)
                && self.open.len() < LIMITS.total
                && self.open.values().filter(|o| o.link == link).count() < LIMITS.per_link
                && !self.open.contains_key(&probe.token)
                && !self
                    .open
                    .values()
                    .any(|o| o.link == link && o.address == probe.address)
        });
        let now = self.now();
        let answer = self.engine.request(Request::Probe(probe), now);
        if accept {
            assert_eq!(answer, None, "refused {probe:?}");
            let open = Open {
                link: link.unwrap(),
                address: probe.address,
                client: probe.client_mac,
                sent: 0,
                last: now,
            };
            self.open.insert(probe.token, open);
        } else {
            let refused = Response {
                token: probe.token,
                outcome: Outcome::Unavailable,
            };
            assert_eq!(answer, Some(refused), "accepted {probe:?}");
        }
    }

    fn cancel(&mut self, token: Token) {
        let answer = self.engine.request(Request::Cancel(token), self.now());
        let expected = self.open.remove(&token).map(|_| Response {
            token,
            outcome: Outcome::Cancelled,
        });
        assert_eq!(answer, expected);
    }

    fn advance(&mut self, sent: bool) {
        let now = self.now();
        let mut unsent = Vec::new();
        let mut done = Vec::new();
        let open = &mut self.open;
        self.engine.advance(
            now,
            |link, frame: &[u8; ETH_ARP_FRAME_LEN]| {
                let address = Ipv4Addr::new(frame[38], frame[39], frame[40], frame[41]);
                let (&token, probe) = open
                    .iter_mut()
                    .find(|(_, o)| o.link == link && o.address == address)
                    .expect("a frame for no open probe");
                assert_eq!(*frame, build_arp_probe_frame(OWN[link], address));
                assert!(probe.sent < PROBE_NUM, "more than {PROBE_NUM} frames");
                assert!(
                    probe.sent == 0 || now.saturating_duration_since(probe.last) >= PROBE_INTERVAL,
                    "a frame before its interval"
                );
                if sent {
                    probe.sent += 1;
                    probe.last = now;
                } else {
                    unsent.push(token);
                }
                sent
            },
            |response| done.push(response),
        );
        for response in done {
            let probe = self
                .open
                .remove(&response.token)
                .expect("an answer to no open probe");
            match response.outcome {
                Outcome::NoConflict => {
                    assert_eq!(probe.sent, PROBE_NUM);
                    assert!(now.saturating_duration_since(probe.last) >= PROBE_INTERVAL);
                }
                Outcome::Unavailable => assert!(unsent.contains(&response.token)),
                outcome => panic!("{outcome:?} from advancing time"),
            }
        }
        if sent {
            assert!(
                self.engine.wait(now).is_none_or(|wait| !wait.is_zero()),
                "a due probe left waiting"
            );
        }
    }

    fn receive(&mut self, link: usize, frame: &[u8]) {
        let mut done = Vec::new();
        self.engine
            .receive(link, frame, |response| done.push(response));
        let own = OWN.get(link).copied();
        let mut expected: Vec<Token> = self
            .open
            .iter()
            .filter(|(_, o)| {
                o.link == link && own.is_some_and(|own| claims(frame, own, o.client, o.address))
            })
            .map(|(&token, _)| token)
            .collect();
        let mut ended: Vec<Token> = done
            .iter()
            .map(|r| {
                assert_eq!(r.outcome, Outcome::Conflict);
                r.token
            })
            .collect();
        expected.sort_unstable();
        ended.sort_unstable();
        assert_eq!(ended, expected, "conflicts for a frame on link {link}");
        for token in ended {
            self.open.remove(&token);
        }
    }

    fn fail(&mut self, link: usize) {
        let mut done = Vec::new();
        self.engine.fail(link, |response| done.push(response));
        let mut expected: Vec<Token> = self
            .open
            .iter()
            .filter(|(_, o)| o.link == link)
            .map(|(&token, _)| token)
            .collect();
        let mut ended: Vec<Token> = done
            .iter()
            .map(|r| {
                assert_eq!(r.outcome, Outcome::Unavailable);
                r.token
            })
            .collect();
        expected.sort_unstable();
        ended.sort_unstable();
        assert_eq!(ended, expected);
        for token in ended {
            self.open.remove(&token);
        }
    }
}

fuzz_target!(|ops: Vec<Op>| {
    let links = vec![
        Link {
            iface: IfaceName::parse("lan").unwrap(),
            mac: OWN[0],
            allowed: Allowed::new([
                Ipv4Addr::new(192, 0, 2, 10)..=Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(192, 0, 2, 5)..=Ipv4Addr::new(192, 0, 2, 5),
            ]),
        },
        Link {
            iface: IfaceName::parse("guest").unwrap(),
            mac: OWN[1],
            allowed: Allowed::new(std::iter::once(
                Ipv4Addr::new(198, 51, 100, 100)..=Ipv4Addr::new(198, 51, 100, 101),
            )),
        },
    ];
    let mut model = Model {
        engine: Engine::new(links, LIMITS),
        open: HashMap::new(),
        now: Duration::ZERO,
    };
    for op in ops.into_iter().take(MAX_OPS) {
        match op {
            Op::RawRequest(bytes) => match Request::decode(&bytes) {
                Ok(request) => {
                    assert_eq!(request.encode()[..], bytes[..], "non-canonical request");
                    match request {
                        Request::Probe(probe) => model.probe(probe),
                        Request::Cancel(token) => model.cancel(token),
                    }
                }
                Err(_) => {}
            },
            Op::RawResponse(bytes) => {
                if let Ok(response) = Response::decode(&bytes) {
                    assert_eq!(response.encode()[..], bytes[..], "non-canonical response");
                }
            }
            Op::Probe {
                token: t,
                iface,
                address: a,
                client,
            } => model.probe(Probe {
                token: token(t),
                iface: IfaceName::parse(["lan", "guest", "wan"][usize::from(iface % 3)]).unwrap(),
                address: address(a),
                client_mac: host(client),
            }),
            Op::Cancel(t) => model.cancel(token(t)),
            Op::Frame { link, bytes } => model.receive(usize::from(link % 3), &bytes),
            Op::Claim {
                link,
                address: a,
                sender,
                probe,
            } => {
                let frame = if probe {
                    build_arp_probe_frame(host(sender), address(a))
                } else {
                    build_arp_announce_frame(host(sender), address(a))
                };
                model.receive(usize::from(link % 2), &frame);
            }
            Op::Advance { millis, sent } => {
                model.now = model
                    .now
                    .saturating_add(Duration::from_millis(u64::from(millis)));
                model.advance(sent);
            }
            Op::Fail(link) => model.fail(usize::from(link % 3)),
        }
        assert_eq!(model.engine.pending(), model.open.len());
    }
    // Every probe ends once time passes.
    for _ in 0..=PROBE_NUM {
        model.now = model.now.saturating_add(PROBE_INTERVAL);
        model.advance(true);
    }
    assert!(model.open.is_empty(), "probes never ended");
});

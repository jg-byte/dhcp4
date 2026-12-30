// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use super::{DecodeError, Outcome, Probe, REQUEST_LEN, RESPONSE_LEN, Request, Response, Token};
use crate::netlink::IfaceName;

fn token(value: u64) -> Token {
    Token::new(value).unwrap()
}

fn probe() -> Request {
    Request::Probe(Probe {
        token: token(0x0102_0304_0506_0708),
        iface: IfaceName::parse("eth0.10").unwrap(),
        address: Ipv4Addr::new(192, 0, 2, 10),
        client_mac: [2, 0, 0, 0, 0, 1],
    })
}

#[test]
fn messages_have_the_documented_layout() {
    let mut expected = [0u8; REQUEST_LEN];
    expected[..21].copy_from_slice(&[
        1, 1, 2, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 192, 0, 2, 10, 7,
    ]);
    expected[21..28].copy_from_slice(b"eth0.10");
    assert_eq!(probe().encode(), expected);

    let mut cancel = [0u8; REQUEST_LEN];
    cancel[..2].copy_from_slice(&[1, 2]);
    cancel[15] = 9;
    assert_eq!(Request::Cancel(token(9)).encode(), cancel);

    let response = Response {
        token: token(9),
        outcome: Outcome::Conflict,
    };
    assert_eq!(
        response.encode(),
        [1, 0x81, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]
    );
}

#[test]
fn messages_decode_to_what_was_encoded() {
    for request in [probe(), Request::Cancel(token(u64::MAX))] {
        assert_eq!(Request::decode(&request.encode()), Ok(request));
    }
    for outcome in [
        Outcome::NoConflict,
        Outcome::Conflict,
        Outcome::Cancelled,
        Outcome::Unavailable,
    ] {
        let response = Response {
            token: token(1),
            outcome,
        };
        assert_eq!(Response::decode(&response.encode()), Ok(response));
    }
}

#[test]
fn malformed_requests_are_refused_whole() {
    let good = probe().encode();
    let with = |at: usize, value: u8| {
        let mut bytes = good;
        bytes[at] = value;
        bytes
    };
    assert_eq!(
        Request::decode(&good[..REQUEST_LEN - 1]),
        Err(DecodeError::Length(REQUEST_LEN - 1, REQUEST_LEN))
    );
    assert_eq!(
        Request::decode(&[good.as_slice(), &[0]].concat()),
        Err(DecodeError::Length(REQUEST_LEN + 1, REQUEST_LEN))
    );
    assert_eq!(Request::decode(&with(0, 2)), Err(DecodeError::Version(2)));
    assert_eq!(Request::decode(&with(1, 3)), Err(DecodeError::Kind(3)));
    assert_eq!(
        Request::decode(&with(1, 0x81)),
        Err(DecodeError::Kind(0x81))
    );
    let mut zero_token = good;
    zero_token[8..16].fill(0);
    assert_eq!(Request::decode(&zero_token), Err(DecodeError::Token));
    for len in [0, 16, 255] {
        assert_eq!(Request::decode(&with(20, len)), Err(DecodeError::Name));
    }
    // A name of the stated length that is not a valid interface name.
    let mut bad_name = good;
    bad_name[21..28].copy_from_slice(b"eth/.10");
    assert_eq!(Request::decode(&bad_name), Err(DecodeError::Name));
    // Bytes past the stated name length, and the trailing padding.
    assert_eq!(
        Request::decode(&with(28, b'x')),
        Err(DecodeError::Padding(28))
    );
    assert_eq!(Request::decode(&with(39, 1)), Err(DecodeError::Padding(39)));

    // A cancel carries only its token.
    let cancel = Request::Cancel(token(1)).encode();
    for at in [2, 7, 16, 20, 21, 35] {
        let mut bytes = cancel;
        bytes[at] = 1;
        assert_eq!(Request::decode(&bytes), Err(DecodeError::Padding(at)));
    }
}

#[test]
fn malformed_responses_are_refused_whole() {
    let good = Response {
        token: token(1),
        outcome: Outcome::NoConflict,
    }
    .encode();
    let with = |at: usize, value: u8| {
        let mut bytes = good;
        bytes[at] = value;
        bytes
    };
    assert_eq!(
        Response::decode(&good[..8]),
        Err(DecodeError::Length(8, RESPONSE_LEN))
    );
    assert_eq!(Response::decode(&with(0, 0)), Err(DecodeError::Version(0)));
    assert_eq!(Response::decode(&with(1, 1)), Err(DecodeError::Kind(1)));
    for code in [0, 5, 255] {
        assert_eq!(
            Response::decode(&with(2, code)),
            Err(DecodeError::Outcome(code))
        );
    }
    assert_eq!(Response::decode(&with(5, 1)), Err(DecodeError::Padding(5)));
    assert_eq!(Response::decode(&with(15, 0)), Err(DecodeError::Token));
}

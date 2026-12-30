// SPDX-License-Identifier: GPL-3.0-only

use std::num::{NonZeroI32, NonZeroU32};

use super::{DecodeError, Hello, Outcome, Policy, REQUEST_LEN, Refusal, Request};
use crate::lease::{Ipv4Cidr, LeaseDeadline, Mtu, PrefixLen, UnicastIpv4};
use crate::netlink::{IfIndex, Ipv4Assignment};
use crate::wire::UnicastMac;

fn ip(s: &str) -> UnicastIpv4 {
    s.parse().unwrap()
}

fn deadline() -> LeaseDeadline {
    LeaseDeadline::from_boot_time(std::time::Duration::from_secs(3600)).unwrap()
}

fn requests() -> Vec<Request> {
    let mac = UnicastMac::new([2, 0, 0, 0, 0, 1]).unwrap();
    let prefix = PrefixLen::new(24).unwrap();
    let metric = NonZeroU32::new(1024).unwrap();
    vec![
        Request::LinkUp,
        Request::SetMac(mac),
        Request::Purge,
        Request::Apply(Ipv4Assignment {
            ip: ip("198.51.100.10"),
            prefix,
            gateway: Some(ip("198.51.100.1")),
            mtu: Mtu::new(1492),
            expires_at: deadline(),
        }),
        Request::Apply(Ipv4Assignment {
            ip: ip("198.51.100.10"),
            prefix: PrefixLen::HOST,
            gateway: None,
            mtu: None,
            expires_at: deadline(),
        }),
        Request::Clear {
            ip: ip("198.51.100.10"),
            prefix,
            gateway: Some(ip("203.0.113.1")),
            metric,
        },
        Request::SetMtu(Mtu::new(1500).unwrap()),
    ]
}

#[test]
fn every_message_round_trips() {
    for request in requests() {
        let bytes = request.encode();
        assert_eq!(Request::decode(&bytes), Ok(request), "{request:?}");
    }
    let errno = NonZeroI32::new(libc_like::EEXIST).unwrap();
    for outcome in [
        Outcome::Done,
        Outcome::Unchanged(errno),
        Outcome::Partial(errno),
        Outcome::Refused,
    ] {
        assert_eq!(Outcome::decode(&outcome.encode()), Ok(outcome));
    }
    let hello = Hello {
        ifindex: IfIndex::new(7).unwrap(),
        metric: NonZeroU32::new(1024).unwrap(),
    };
    assert_eq!(Hello::decode(&hello.encode()), Ok(hello));
}

/// Linux `errno` values, without depending on `libc` off Linux.
mod libc_like {
    pub const EEXIST: i32 = 17;
}

#[test]
fn any_stray_byte_refuses_the_whole_message() {
    for request in requests() {
        let good = request.encode();
        for at in 0..REQUEST_LEN {
            for flip in [1u8, 0x80] {
                let mut bad = good;
                bad[at] ^= flip;
                // A changed byte either fails to decode or decodes to another
                // valid request; it never decodes to this one.
                assert_ne!(Request::decode(&bad), Ok(request), "{request:?} byte {at}");
            }
        }
        assert_eq!(
            Request::decode(&good[..REQUEST_LEN - 1]),
            Err(DecodeError::Size)
        );
        let mut long = good.to_vec();
        long.push(0);
        assert_eq!(Request::decode(&long), Err(DecodeError::Size));
    }
}

#[test]
fn unused_fields_must_be_zero() {
    let mut bytes = Request::LinkUp.encode();
    bytes[20] = 1;
    assert_eq!(Request::decode(&bytes), Err(DecodeError::Unused));
    // A gateway without its flag is not ignored.
    let mut bytes = Request::Apply(Ipv4Assignment {
        ip: ip("198.51.100.10"),
        prefix: PrefixLen::new(24).unwrap(),
        gateway: None,
        mtu: None,
        expires_at: deadline(),
    })
    .encode();
    bytes[16..20].copy_from_slice(&[198, 51, 100, 1]);
    assert_eq!(Request::decode(&bytes), Err(DecodeError::Field("gateway")));
    let mut bytes = Outcome::Done.encode();
    bytes[4] = 1;
    assert_eq!(Outcome::decode(&bytes), Err(DecodeError::Unused));
}

#[test]
fn invalid_values_are_refused() {
    let mut bytes = requests()[3].encode();
    bytes[20..28].fill(0);
    assert_eq!(
        Request::decode(&bytes),
        Err(DecodeError::Field("lease expiry"))
    );
    let mut bytes = Request::SetMtu(Mtu::new(1500).unwrap()).encode();
    bytes[14..16].copy_from_slice(&100u16.to_be_bytes());
    assert_eq!(Request::decode(&bytes), Err(DecodeError::Field("MTU")));
    let mut bytes = Request::Clear {
        ip: ip("198.51.100.10"),
        prefix: PrefixLen::new(24).unwrap(),
        gateway: None,
        metric: NonZeroU32::new(1).unwrap(),
    }
    .encode();
    bytes[20..24].fill(0);
    assert_eq!(Request::decode(&bytes), Err(DecodeError::Field("metric")));
    // A broadcast address is no unicast address.
    bytes[8..12].fill(255);
    assert!(Request::decode(&bytes).is_err());
    let mut bytes = Request::LinkUp.encode();
    bytes[1] = 9;
    assert_eq!(Request::decode(&bytes), Err(DecodeError::Kind));
    let mut bytes = Request::LinkUp.encode();
    bytes[0] = 1;
    assert_eq!(Request::decode(&bytes), Err(DecodeError::Version));
    let mut bytes = Outcome::Unchanged(NonZeroI32::new(1).unwrap()).encode();
    bytes[4..8].fill(0);
    assert_eq!(Outcome::decode(&bytes), Err(DecodeError::Field("errno")));
}

#[test]
fn the_policy_allows_only_the_clients_own_changes() {
    let mac = UnicastMac::new([2, 0, 0, 0, 0, 1]).unwrap();
    let policy = Policy {
        accept_mtu: true,
        require_gateway: false,
        no_default_route: false,
        metric: NonZeroU32::new(1024).unwrap(),
        mac: Some(mac),
        deny_cidrs: vec![Ipv4Cidr::parse("10.0.0.0/8").unwrap()],
    };
    let strict = Policy {
        require_gateway: true,
        ..policy.clone()
    };
    let no_route = Request::Apply(Ipv4Assignment {
        ip: ip("198.51.100.10"),
        prefix: PrefixLen::HOST,
        gateway: None,
        mtu: None,
        expires_at: deadline(),
    });
    assert_eq!(strict.check(&no_route), Err(Refusal::Denied));
    let suppressed = Policy {
        no_default_route: true,
        ..strict.clone()
    };
    for request in requests() {
        assert_eq!(policy.check(&request), Ok(()), "{request:?}");
        let expected = if matches!(
            request,
            Request::Apply(Ipv4Assignment {
                gateway: Some(_),
                ..
            })
        ) {
            Err(Refusal::Denied)
        } else {
            Ok(())
        };
        assert_eq!(suppressed.check(&request), expected, "{request:?}");
    }
    for value in [576, 1279, 1280, 1500, 1501, 9000] {
        let mtu = Mtu::new(value).unwrap();
        for request in [
            Request::SetMtu(mtu),
            Request::Apply(Ipv4Assignment {
                ip: ip("198.51.100.10"),
                prefix: PrefixLen::HOST,
                gateway: None,
                mtu: Some(mtu),
                expires_at: deadline(),
            }),
        ] {
            assert_eq!(
                policy.check(&request).is_ok(),
                (1280..=1500).contains(&value)
            );
            let disabled = Policy {
                accept_mtu: false,
                ..policy.clone()
            };
            assert_eq!(disabled.check(&request), Err(Refusal::Mtu));
        }
    }
    let other = UnicastMac::new([2, 0, 0, 0, 0, 2]).unwrap();
    assert_eq!(policy.check(&Request::SetMac(other)), Err(Refusal::Mac));
    let unset = Policy {
        mac: None,
        ..policy.clone()
    };
    assert_eq!(unset.check(&Request::SetMac(mac)), Err(Refusal::Mac));
    let prefix = PrefixLen::new(24).unwrap();
    for (address, gateway) in [
        (ip("10.1.2.3"), None),
        (ip("198.51.100.10"), Some(ip("10.0.0.1"))),
    ] {
        let apply = Request::Apply(Ipv4Assignment {
            ip: address,
            prefix,
            gateway,
            mtu: None,
            expires_at: deadline(),
        });
        assert_eq!(policy.check(&apply), Err(Refusal::Denied), "{apply:?}");
    }
    // A subnet that covers a denied network is denied too.
    let covering = Request::Apply(Ipv4Assignment {
        ip: ip("12.0.0.1"),
        prefix: PrefixLen::new(8).unwrap(),
        gateway: None,
        mtu: None,
        expires_at: deadline(),
    });
    let deny_12 = Policy {
        deny_cidrs: vec![Ipv4Cidr::parse("12.34.0.0/16").unwrap()],
        ..policy
    };
    assert_eq!(deny_12.check(&covering), Err(Refusal::Denied));
}

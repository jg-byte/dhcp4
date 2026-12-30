// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use super::protocol::{
    self, Counts, DecodeError, Filter, HEADER_LEN, LEASE_LEN, Lease, MAX_RESPONSE_LEN, PAGE_LEN,
    Page, Pool, Probing, Query, REQUEST_LEN, Refusal, Request, Response, Saving, States,
    Statistics, Status, VERSION,
};
use crate::netlink::IfaceName;
use crate::server::AddressState;
use crate::wire::{ClientId, Hostname};

fn iface(name: &str) -> IfaceName {
    IfaceName::parse(name).unwrap()
}

fn client_id(len: usize) -> ClientId {
    ClientId::from_bytes(
        &(0..len)
            .map(|i| u8::try_from(i % 256).unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

fn requests() -> Vec<Request> {
    vec![
        Request::Status,
        Request::Statistics,
        Request::PoolStatistics { cursor: 0 },
        Request::PoolStatistics { cursor: u32::MAX },
        Request::Inventory { cursor: 0 },
        Request::Inventory { cursor: u32::MAX },
        Request::NamedInventory { cursor: 0 },
        Request::NamedInventory { cursor: u32::MAX },
        Request::Pools { cursor: 0 },
        Request::Pools { cursor: u32::MAX },
        Request::Lease(Query::Address(
            iface("eth0.10"),
            Ipv4Addr::new(192, 0, 2, 7),
        )),
        Request::Lease(Query::Hardware([2, 0, 0, 0, 0, 1])),
        Request::Lease(Query::Client(client_id(2))),
        Request::Lease(Query::Client(client_id(255))),
        Request::Leases {
            filter: Filter::default(),
            cursor: 7,
        },
        Request::Leases {
            filter: Filter {
                states: States::NONE
                    .with(AddressState::Bound)
                    .with(AddressState::Quarantined),
                reserved: true,
                iface: Some(iface("sixteen-chars-x")),
            },
            cursor: 0,
        },
    ]
}

fn lease(state: AddressState) -> Lease {
    Lease {
        iface: iface("br-lan"),
        addr: Ipv4Addr::new(192, 0, 2, 10),
        state,
        reserved: true,
        reserved_for: Some([2, 0, 0, 0, 0, 0xaa]),
        mac: Some([2, 0, 0, 0, 0, 0xaa]),
        client_id: Some(client_id(255)),
        hostname: None,
        remaining: Duration::from_secs(3_599),
    }
}

fn named_lease() -> Lease {
    Lease {
        hostname: Hostname::parse("printer"),
        client_id: None,
        reserved_for: None,
        ..lease(AddressState::Bound)
    }
}

fn responses() -> Vec<Response> {
    vec![
        Response::Status(Status {
            version: [0, 1, 1],
            uptime: Duration::from_secs(90_061),
            interfaces: 2,
            pools: 3,
            probing: Probing::HelperLost,
            saving: Saving::Failing,
        }),
        Response::Status(Status {
            version: [1, 0, 0],
            uptime: Duration::ZERO,
            interfaces: 1,
            pools: 1,
            probing: Probing::Ready,
            saving: Saving::Ok,
        }),
        Response::Statistics(Statistics {
            dhcp_received: 1,
            dhcp_malformed: 2,
            dhcp_replies: 3,
            dhcp_send_failed: 4,
            probes_started: 5,
            probes_no_conflict: 6,
            probes_conflict: 7,
            probes_failed: 8,
            saves: 9,
            saves_failed: 10,
            control_requests: 11,
            control_refused: u64::MAX,
        }),
        Response::PoolStatistics(Page {
            items: vec![super::PoolStatistics {
                iface: iface("br-lan"),
                server_id: Ipv4Addr::new(192, 0, 2, 1),
                remote_subnet: None,
                reservations_only: true,
                excluded: 17,
                dynamic_free: 0,
                allocations: crate::server::AllocationStats {
                    exhaustions: 1,
                    failures: u64::MAX,
                },
            }],
            next: Some(64),
            withheld: false,
        }),
        Response::Pools(Page {
            items: vec![Pool {
                iface: iface("br-lan"),
                server_id: Ipv4Addr::new(192, 0, 2, 1),
                prefix_len: 24,
                relay: true,
                start: Ipv4Addr::new(192, 0, 2, 10),
                end: Ipv4Addr::new(192, 0, 2, 250),
                counts: Counts {
                    free: 1,
                    probing: 2,
                    offered: 3,
                    bound: 4,
                    quarantined: 5,
                    reserved: 6,
                },
            }],
            next: None,
            withheld: false,
        }),
        Response::Leases(Page {
            items: vec![lease(AddressState::Free); PAGE_LEN],
            next: Some(64),
            withheld: false,
        }),
        Response::Leases(Page {
            items: [
                AddressState::Probing,
                AddressState::Offered,
                AddressState::Bound,
                AddressState::Quarantined,
            ]
            .map(|s| lease(s).withheld())
            .to_vec(),
            next: None,
            withheld: true,
        }),
        Response::Leases(Page {
            items: Vec::new(),
            next: None,
            withheld: false,
        }),
        Response::Leases(Page {
            items: vec![named_lease()],
            next: None,
            withheld: true,
        }),
        Response::Refused(Refusal::Malformed),
        Response::Refused(Refusal::Version),
        Response::Refused(Refusal::Forbidden),
        Response::Refused(Refusal::Unmanaged),
        Response::Refused(Refusal::NoSuchInterface),
    ]
}

#[test]
fn requests_round_trip_at_their_fixed_length() {
    for request in requests() {
        let bytes = request.encode();
        assert_eq!((bytes[0], bytes.len()), (VERSION, REQUEST_LEN));
        assert_eq!(Request::decode(&bytes), Ok(request), "{request:?}");
    }
}

#[test]
fn request_fields_sit_where_the_layout_says() {
    let bytes =
        Request::Lease(Query::Address(iface("br-lan"), Ipv4Addr::new(192, 0, 2, 7))).encode();
    assert_eq!(&bytes[..2], [VERSION, 4]);
    assert_eq!(bytes[8], 1);
    assert_eq!(&bytes[10..17], b"\x06br-lan");
    assert_eq!(&bytes[26..30], [192, 0, 2, 7]);
    let bytes = Request::Leases {
        filter: Filter::default(),
        cursor: 0x0102_0304,
    }
    .encode();
    assert_eq!(&bytes[4..10], [1, 2, 3, 4, 0b1_1111, 0]);
}

// Each mutation re-parses the entire message, including full lease pages.
// Check field and page boundaries under Miri and every byte natively.
fn mutation_offsets(len: usize) -> impl Iterator<Item = usize> {
    let boundaries = [
        2,
        3,
        HEADER_LEN - 1,
        HEADER_LEN,
        HEADER_LEN + 1,
        HEADER_LEN + LEASE_LEN - 1,
        HEADER_LEN + LEASE_LEN,
        len / 2,
        len - 1,
    ];
    (2..len).filter(move |at| !cfg!(miri) || boundaries.contains(at))
}

#[test]
fn every_noncanonical_request_byte_is_refused() {
    for request in requests() {
        let good = request.encode();
        for at in mutation_offsets(REQUEST_LEN) {
            for flip in [0x01, 0x80] {
                let mut bad = good;
                bad[at] ^= flip;
                if let Ok(decoded) = Request::decode(&bad) {
                    // Only a different request of the same kind may result.
                    assert_ne!(decoded, request, "byte {at} of {request:?} is unchecked");
                    assert_eq!(decoded.encode(), bad, "{request:?} at {at}");
                }
            }
        }
    }
}

#[test]
fn malformed_requests_are_named() {
    let good = Request::Status.encode();
    assert_eq!(
        Request::decode(&good[..REQUEST_LEN - 1]),
        Err(DecodeError::Length)
    );
    assert_eq!(
        Request::decode(&[good.as_slice(), &[0]].concat()),
        Err(DecodeError::Length)
    );
    let mut bad = good;
    bad[0] = VERSION + 1;
    assert_eq!(Request::decode(&bad), Err(DecodeError::Version));
    for kind in [0, 9, 0x81, 0xff] {
        let mut bad = good;
        bad[1] = kind;
        assert_eq!(Request::decode(&bad), Err(DecodeError::Kind));
    }
    let mut bad = good;
    bad[291] = 1;
    assert_eq!(Request::decode(&bad), Err(DecodeError::Invalid(291)));
    // A lease query of no kind, an empty interface, a one-byte client ID.
    let mut bad = Request::Lease(Query::Hardware([2; 6])).encode();
    bad[8] = 4;
    assert_eq!(Request::decode(&bad), Err(DecodeError::Invalid(8)));
    let mut bad = Request::Lease(Query::Address(iface("lo"), Ipv4Addr::LOCALHOST)).encode();
    bad[10..13].fill(0);
    assert_eq!(Request::decode(&bad), Err(DecodeError::Invalid(10)));
    let mut bad = Request::Lease(Query::Client(client_id(2))).encode();
    bad[36] = 1;
    assert_eq!(Request::decode(&bad), Err(DecodeError::Invalid(36)));
    // States beyond the five defined.
    let mut bad = Request::Leases {
        filter: Filter::default(),
        cursor: 0,
    }
    .encode();
    bad[8] |= 0x20;
    assert_eq!(Request::decode(&bad), Err(DecodeError::Invalid(8)));
}

#[test]
fn responses_round_trip_and_fit_one_message() {
    for response in responses() {
        let bytes = response.encode();
        assert!(bytes.len() <= MAX_RESPONSE_LEN, "{response:?}");
        assert_eq!(Response::decode(&bytes), Ok(response.clone()));
    }
    let full = Response::Leases(Page {
        items: vec![lease(AddressState::Bound); PAGE_LEN],
        next: None,
        withheld: false,
    });
    assert_eq!(full.encode().len(), MAX_RESPONSE_LEN);
}

#[test]
fn every_noncanonical_response_byte_is_refused() {
    for response in responses() {
        let good = response.encode();
        for at in mutation_offsets(good.len()) {
            let mut bad = good.clone();
            bad[at] ^= 0x80;
            if let Ok(decoded) = Response::decode(&bad) {
                assert_ne!(decoded, response, "byte {at} of {response:?} is unchecked");
                assert_eq!(decoded.encode(), bad, "{response:?} at {at}");
            }
        }
    }
}

#[test]
fn malformed_responses_are_named() {
    let good = Response::Refused(Refusal::Forbidden).encode();
    assert_eq!(
        Response::decode(&good[..HEADER_LEN - 1]),
        Err(DecodeError::Length)
    );
    let mut bad = good.clone();
    bad[1] = 0x86;
    assert_eq!(Response::decode(&bad), Err(DecodeError::Kind));
    let mut bad = good.clone();
    bad[2] = 6;
    assert_eq!(Response::decode(&bad), Err(DecodeError::Invalid(2)));
    // A page claiming more records than it carries, or more than a page holds.
    let page = Response::Leases(Page {
        items: vec![lease(AddressState::Bound)],
        next: None,
        withheld: false,
    })
    .encode();
    assert_eq!(
        Response::decode(&page[..page.len() - 1]),
        Err(DecodeError::Length)
    );
    let mut bad = page.clone();
    bad[5] = 2;
    assert_eq!(Response::decode(&bad), Err(DecodeError::Length));
    let mut bad = [page.as_slice(), &page[HEADER_LEN..]].concat();
    bad[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert!(Response::decode(&bad).is_ok());
    let mut big = vec![0; HEADER_LEN + (PAGE_LEN + 1) * LEASE_LEN];
    big[..HEADER_LEN].copy_from_slice(&bad[..HEADER_LEN]);
    big[4..6].copy_from_slice(&u16::try_from(PAGE_LEN + 1).unwrap().to_be_bytes());
    assert_eq!(Response::decode(&big), Err(DecodeError::Length));
}

#[test]
fn withholding_keeps_states_and_drops_identities() {
    let shown = lease(AddressState::Bound);
    let withheld = shown.clone().withheld();
    assert_eq!(
        (withheld.state, withheld.reserved, withheld.remaining),
        (shown.state, shown.reserved, shown.remaining)
    );
    assert_eq!(
        (withheld.mac, withheld.reserved_for, withheld.client_id),
        (None, None, None)
    );
}

#[test]
fn counts_add_up_states_and_reservations() {
    let mut counts = Counts::default();
    counts.add(AddressState::Bound, true);
    counts.add(AddressState::Bound, false);
    counts.add(AddressState::Quarantined, false);
    assert_eq!(
        counts,
        Counts {
            bound: 2,
            quarantined: 1,
            reserved: 1,
            ..Counts::default()
        }
    );
}

fn page_of(cursor: u32, next: Option<u32>) -> Response {
    Response::Leases(Page {
        items: vec![lease(AddressState::Free).withheld(); usize::try_from(cursor % 3 + 1).unwrap()],
        next,
        withheld: cursor == 0,
    })
}

#[test]
fn following_pages_joins_them_into_one_answer() {
    let mut asked = Vec::new();
    let whole = protocol::follow(
        Request::Leases {
            filter: Filter::default(),
            cursor: 0,
        },
        |request| {
            let Request::Leases { cursor, .. } = *request else {
                panic!("asked {request:?}");
            };
            asked.push(cursor);
            Ok(page_of(
                cursor,
                [Some(64), Some(128), None][asked.len() - 1],
            ))
        },
    )
    .unwrap();
    assert_eq!(asked, [0, 64, 128]);
    let Response::Leases(page) = whole else {
        panic!("not leases");
    };
    assert_eq!(
        (page.items.len(), page.next, page.withheld),
        (1 + 2 + 3, None, true)
    );
    // One answer is the whole of a request without pages.
    assert_eq!(
        protocol::follow(Request::Status, |_| Ok(Response::Refused(
            Refusal::Forbidden
        )))
        .unwrap(),
        Response::Refused(Refusal::Forbidden)
    );
}

#[test]
fn inventory_checks_each_page_before_joining() {
    let request = Request::Inventory { cursor: 0 };
    let bound = lease(AddressState::Bound).withheld();
    let first = Response::Leases(Page {
        items: vec![bound.clone()],
        next: Some(1),
        withheld: true,
    });
    let fetch = |last: Response| {
        protocol::follow(request, |asked| match asked {
            Request::Inventory { cursor: 0 } => Ok(first.clone()),
            Request::Inventory { cursor: 1 } => Ok(last.clone()),
            _ => panic!("unexpected request {asked:?}"),
        })
    };
    let page = |item, withheld| {
        Response::Leases(Page {
            items: vec![item],
            next: None,
            withheld,
        })
    };
    assert!(fetch(page(bound.clone(), true)).is_ok());
    assert!(fetch(page(named_lease(), true)).is_err());
    assert!(
        protocol::follow(
            Request::Leases {
                filter: Filter::default(),
                cursor: 0
            },
            |_| Ok(page(named_lease(), true))
        )
        .is_err()
    );
    for invalid in [
        page(bound.clone(), false),
        page(lease(AddressState::Bound), true),
        page(lease(AddressState::Free).withheld(), true),
        page(
            Lease {
                state: AddressState::Quarantined,
                mac: Some([2; 6]),
                ..bound
            },
            true,
        ),
    ] {
        assert_eq!(
            fetch(invalid).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn invalid_named_lease_refuses_the_whole_page() {
    let mut mixed = named_lease();
    mixed.client_id = Some(client_id(2));
    let mut no_mac = named_lease();
    no_mac.mac = None;
    let mut multicast = named_lease();
    multicast.mac = Some([1; 6]);
    let mut owner = named_lease();
    owner.reserved_for = owner.mac;
    let mut quarantined = named_lease();
    quarantined.state = AddressState::Quarantined;
    for (row, withheld) in [
        (mixed, true),
        (no_mac, true),
        (multicast, true),
        (owner, true),
        (quarantined, true),
        (named_lease(), false),
    ] {
        let page = Response::Leases(Page {
            items: vec![lease(AddressState::Bound).withheld(), row],
            next: Some(2),
            withheld,
        });
        let (bytes, refused) = page.encode_reply();
        assert!(refused);
        assert_eq!(bytes, Response::Refused(Refusal::Malformed).encode());
        assert_eq!(page.encode(), bytes);
    }
}

#[test]
fn named_inventory_refuses_ambiguous_or_invalid_records() {
    let valid = Response::Leases(Page {
        items: vec![named_lease()],
        next: None,
        withheld: true,
    })
    .encode();
    for end in 0..valid.len() {
        assert!(Response::decode(&valid[..end]).is_err());
    }
    let mut bad = valid.clone();
    bad[3] = 0; // Unredacted page.
    assert!(Response::decode(&bad).is_err());
    // State, holder/owner flags, multicast MAC, overlapping lengths, bad text and padding.
    for (offset, value) in [
        (20, 5),
        (21, 1),
        (21, 7),
        (22, 1),
        (34, 255),
        (40, 7),
        (41, 0xff),
        (42, b' '),
        (43, 0),
        (48, b'x'),
    ] {
        let mut bad = valid.clone();
        bad[HEADER_LEN + offset] = value;
        assert!(Response::decode(&bad).is_err(), "accepted byte {offset}");
    }
}

#[test]
fn following_stops_at_pages_that_do_not_follow() {
    let request = Request::Pools { cursor: 0 };
    let backwards = |r: &Request| match r {
        Request::Pools { cursor: 0 } => Ok(Response::Pools(Page {
            items: Vec::new(),
            next: Some(0),
            withheld: false,
        })),
        _ => panic!("asked again"),
    };
    let e = protocol::follow(request, backwards).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    let mut calls = 0;
    let switching = |_: &Request| {
        calls += 1;
        Ok(if calls == 1 {
            Response::Pools(Page {
                items: Vec::new(),
                next: Some(1),
                withheld: false,
            })
        } else {
            page_of(1, None)
        })
    };
    assert_eq!(
        protocol::follow(request, switching).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    let mut calls = 0;
    let refusing = |_: &Request| {
        calls += 1;
        Ok(if calls == 1 {
            page_of(0, Some(5))
        } else {
            Response::Refused(Refusal::NoSuchInterface)
        })
    };
    let request = Request::Leases {
        filter: Filter::default(),
        cursor: 0,
    };
    assert_eq!(
        protocol::follow(request, refusing).unwrap(),
        Response::Refused(Refusal::NoSuchInterface)
    );
}

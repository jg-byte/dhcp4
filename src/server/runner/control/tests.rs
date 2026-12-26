// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use super::{Context, answer};
use crate::control::{
    Counts, Filter, PAGE_LEN, Page, Probing, Query, Refusal, Request, Response, Saving, States,
    Statistics,
};
use crate::netlink::IfaceName;
use crate::server::runner::Lane;
use crate::server::{AddressState, MonoTime, Pool, parse_pool_spec};
use crate::wire::{ClientId, MessageType, Packet};

const OWNER: [u8; 6] = [2, 0, 0, 0, 0, 0xaa];

fn at(secs: u64) -> MonoTime {
    MonoTime::new(Duration::from_secs(secs))
}

fn iface(name: &str) -> IfaceName {
    IfaceName::parse(name).unwrap()
}

/// `lan0`: 10.0.0.10 to .159 (150 addresses), .10 reserved for [`OWNER`].
fn lanes() -> Vec<Lane> {
    let (name, cfg) = parse_pool_spec(&format!(
        "iface=lan0,server=10.0.0.1,cidr=10.0.0.0/24,lease=600s,\
         start=10.0.0.10,end=10.0.0.159,reserve={}=10.0.0.10",
        OWNER.map(|b| format!("{b:02x}")).join(":")
    ))
    .unwrap();
    vec![Lane::new(name, vec![Pool::new(cfg).unwrap()])]
}

fn packet(mac: [u8; 6], msg_type: MessageType) -> Packet {
    Packet {
        op: 1,
        xid: 1,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac,
        msg_type,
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
    }
}

/// Offer `mac` an address at `now`, and bind it unless `offer_only`.
fn take(
    pool: &mut Pool,
    mac: [u8; 6],
    client_id: Option<&ClientId>,
    offer_only: bool,
    now: MonoTime,
) -> Ipv4Addr {
    let discover = Packet {
        client_id: client_id.copied(),
        ..packet(mac, MessageType::Discover)
    };
    let offer = pool.step_pool(&discover, now).unwrap();
    let crate::server::Reply::Offer(ip) = offer.reply else {
        panic!("not offered: {offer:?}");
    };
    if !offer_only {
        let request = Packet {
            server_id: Some(pool.config().server_id.get()),
            requested_ip: Some(ip),
            ..Packet {
                client_id: client_id.copied(),
                ..packet(mac, MessageType::Request)
            }
        };
        pool.step_pool(&request, now).unwrap();
    }
    ip
}

fn ctx(privileged: bool) -> Context {
    Context {
        access: if privileged {
            super::Access::Owner
        } else {
            super::Access::Observer
        },
        uptime: Duration::from_secs(5),
        probing: Probing::Off,
        saving: false,
        statistics: Statistics::default(),
    }
}

fn leases(response: Response) -> Page<crate::control::Lease> {
    let Response::Leases(page) = response else {
        panic!("not leases: {response:?}");
    };
    page
}

#[test]
fn pools_count_each_state_and_reservation() {
    let mut lanes = lanes();
    let pool = &mut lanes[0].pools[0];
    take(pool, OWNER, None, false, at(1));
    take(pool, [2, 0, 0, 0, 0, 1], None, true, at(1));
    let declined = take(pool, [2, 0, 0, 0, 0, 2], None, false, at(1));
    pool.step_pool(
        &Packet {
            server_id: Some(pool.config().server_id.get()),
            requested_ip: Some(declined),
            ..packet([2, 0, 0, 0, 0, 2], MessageType::Decline)
        },
        at(1),
    );
    let Response::Pools(page) = answer(&Request::Pools { cursor: 0 }, &lanes, &ctx(false), at(2))
    else {
        panic!("not pools");
    };
    assert_eq!((page.items.len(), page.next), (1, None));
    let pool = page.items[0];
    assert_eq!(
        (pool.iface, pool.start, pool.end, pool.prefix_len),
        (
            iface("lan0"),
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(10, 0, 0, 159),
            24
        )
    );
    assert_eq!(
        pool.counts,
        Counts {
            free: 147,
            offered: 1,
            bound: 1,
            quarantined: 1,
            reserved: 1,
            ..Counts::default()
        }
    );
    // Past the last pool, an empty page.
    let Response::Pools(page) = answer(&Request::Pools { cursor: 1 }, &lanes, &ctx(false), at(2))
    else {
        panic!("not pools");
    };
    assert_eq!((page.items.len(), page.next), (0, None));
}

#[test]
fn pages_of_leases_cover_every_address_once() {
    let lanes = lanes();
    let mut cursor = 0;
    let mut seen = Vec::new();
    loop {
        let request = Request::Leases {
            filter: Filter::default(),
            cursor,
        };
        let page = leases(answer(&request, &lanes, &ctx(true), at(1)));
        assert!(page.items.len() <= PAGE_LEN);
        seen.extend(page.items.iter().map(|l| l.addr));
        match page.next {
            Some(next) => cursor = next,
            None => break,
        }
    }
    let expected: Vec<_> = (10..=159).map(|d| Ipv4Addr::new(10, 0, 0, d)).collect();
    assert_eq!(seen, expected);
}

#[test]
fn filters_select_by_state_reservation_and_interface() {
    let mut lanes = lanes();
    let bound = take(
        &mut lanes[0].pools[0],
        [2, 0, 0, 0, 0, 1],
        None,
        false,
        at(1),
    );
    let select = |filter| {
        leases(answer(
            &Request::Leases { filter, cursor: 0 },
            &lanes,
            &ctx(true),
            at(2),
        ))
        .items
        .iter()
        .map(|l| l.addr)
        .collect::<Vec<_>>()
    };
    let bound_only = Filter {
        states: States::NONE.with(AddressState::Bound),
        ..Filter::default()
    };
    assert_eq!(select(bound_only), [bound]);
    let reserved = Filter {
        reserved: true,
        ..Filter::default()
    };
    assert_eq!(select(reserved), [Ipv4Addr::new(10, 0, 0, 10)]);
    let elsewhere = Filter {
        iface: Some(iface("lan9")),
        ..Filter::default()
    };
    assert_eq!(
        answer(
            &Request::Leases {
                filter: elsewhere,
                cursor: 0
            },
            &lanes,
            &ctx(true),
            at(2)
        ),
        Response::Refused(Refusal::NoSuchInterface)
    );
}

#[test]
fn address_queries_tell_unknown_from_unassigned_and_active() {
    let mut lanes = lanes();
    let bound = take(
        &mut lanes[0].pools[0],
        [2, 0, 0, 0, 0, 1],
        None,
        false,
        at(1),
    );
    let ask = |iface_name: &str, addr| {
        answer(
            &Request::Lease(Query::Address(iface(iface_name), addr)),
            &lanes,
            &ctx(true),
            at(2),
        )
    };
    assert_eq!(
        ask("lan0", Ipv4Addr::new(10, 0, 0, 200)),
        Response::Refused(Refusal::Unmanaged)
    );
    assert_eq!(
        ask("lan9", bound),
        Response::Refused(Refusal::NoSuchInterface)
    );
    let free = leases(ask("lan0", Ipv4Addr::new(10, 0, 0, 150)));
    assert_eq!(free.items[0].state, AddressState::Free);
    let active = leases(ask("lan0", bound));
    let lease = active.items[0];
    assert_eq!(
        (lease.state, lease.mac),
        (AddressState::Bound, Some([2, 0, 0, 0, 0, 1]))
    );
    // 600 s granted at 1 s: 599 s left at 2 s.
    assert_eq!(lease.remaining, Duration::from_secs(599));
}

#[test]
fn identities_are_shown_only_to_privileged_peers() {
    let mut lanes = lanes();
    let id = ClientId::from_bytes(&[1, 2, 0, 0, 0, 0, 0, 1]).unwrap();
    let mac = [2, 0, 0, 0, 0, 1];
    let bound = take(&mut lanes[0].pools[0], mac, Some(&id), false, at(1));
    let all = Request::Leases {
        filter: Filter {
            states: States::NONE.with(AddressState::Bound),
            ..Filter::default()
        },
        cursor: 0,
    };

    let shown = leases(answer(&all, &lanes, &ctx(true), at(2)));
    assert!(!shown.withheld);
    assert_eq!(
        (shown.items[0].mac, shown.items[0].client_id),
        (Some(mac), Some(id))
    );
    for query in [Query::Hardware(mac), Query::Client(id)] {
        let found = leases(answer(&Request::Lease(query), &lanes, &ctx(true), at(2)));
        assert_eq!(
            found.items.iter().map(|l| l.addr).collect::<Vec<_>>(),
            [bound]
        );
    }

    let hidden = leases(answer(&all, &lanes, &ctx(false), at(2)));
    assert!(hidden.withheld);
    assert_eq!(hidden.items[0], shown.items[0].withheld());
    for query in [Query::Hardware(mac), Query::Client(id)] {
        assert_eq!(
            answer(&Request::Lease(query), &lanes, &ctx(false), at(2)),
            Response::Refused(Refusal::Forbidden)
        );
    }
    let reserved = Request::Lease(Query::Address(iface("lan0"), Ipv4Addr::new(10, 0, 0, 10)));
    let reserved = leases(answer(&reserved, &lanes, &ctx(false), at(2))).items[0];
    assert_eq!((reserved.reserved, reserved.reserved_for), (true, None));
}

#[test]
fn status_reports_probing_and_saving_and_statistics_add_up_saves() {
    let mut lanes = lanes();
    lanes[0].saves = 3;
    lanes[0].saves_failed = 1;
    let mut context = Context {
        probing: Probing::HelperLost,
        saving: true,
        statistics: Statistics {
            dhcp_received: 9,
            ..Statistics::default()
        },
        ..ctx(false)
    };
    let Response::Status(status) = answer(&Request::Status, &lanes, &context, at(1)) else {
        panic!("not status");
    };
    assert_eq!(
        (
            status.interfaces,
            status.pools,
            status.probing,
            status.saving,
            status.uptime
        ),
        (
            1,
            1,
            Probing::HelperLost,
            Saving::Ok,
            Duration::from_secs(5)
        )
    );
    lanes[0].failed_at = Some(at(1));
    let Response::Status(status) = answer(&Request::Status, &lanes, &context, at(1)) else {
        panic!("not status");
    };
    assert_eq!(status.saving, Saving::Failing);
    context.saving = false;
    let Response::Status(status) = answer(&Request::Status, &lanes, &context, at(1)) else {
        panic!("not status");
    };
    assert_eq!(status.saving, Saving::Off);
    assert_eq!(
        answer(&Request::Statistics, &lanes, &context, at(1)),
        Response::Statistics(Statistics {
            dhcp_received: 9,
            saves: 3,
            saves_failed: 1,
            ..Statistics::default()
        })
    );
}

#[test]
fn time_left_is_rounded_up_to_whole_seconds() {
    assert_eq!(
        super::whole_seconds(Duration::from_millis(1)),
        Duration::from_secs(1)
    );
    assert_eq!(
        super::whole_seconds(Duration::from_secs(2)),
        Duration::from_secs(2)
    );
    assert_eq!(super::whole_seconds(Duration::ZERO), Duration::ZERO);
}

#[test]
fn inventory_is_scoped_to_live_bindings_on_every_page() {
    use super::Access;
    let mut lanes = lanes();
    let id = ClientId::from_bytes(&[1, 2, 3, 4]).unwrap();
    let pool = &mut lanes[0].pools[0];
    take(pool, OWNER, Some(&id), false, at(1));
    take(pool, [2, 0, 0, 0, 0, 7], None, true, at(1));
    let request = Request::Inventory { cursor: 0 };
    assert_eq!(Request::decode(&request.encode()).unwrap(), request);
    let mut reader = ctx(false);
    reader.access = Access::for_peer(912, 903, Some(912));
    assert_eq!(Access::for_peer(912, 903, None), Access::Observer);
    assert_eq!(Access::for_peer(913, 903, Some(912)), Access::Observer);
    for cursor in [0, 1] {
        assert_eq!(
            answer(&Request::Inventory { cursor }, &lanes, &ctx(false), at(2)),
            Response::Refused(Refusal::Forbidden)
        );
    }
    for role in [reader, ctx(true)] {
        let page = leases(answer(&request, &lanes, &role, at(2)));
        assert!(page.withheld);
        assert_eq!(page.items.len(), 1);
        let row = page.items[0];
        assert!(row.reserved);
        assert_eq!(
            (row.mac, row.client_id, row.reserved_for),
            (Some(OWNER), None, None)
        );
    }
    for q in [Query::Client(id), Query::Hardware(OWNER)] {
        assert_eq!(
            answer(&Request::Lease(q), &lanes, &reader, at(2)),
            Response::Refused(Refusal::Forbidden)
        );
    }
    let ordinary = leases(answer(
        &Request::Leases {
            filter: Filter::default(),
            cursor: 0,
        },
        &lanes,
        &reader,
        at(2),
    ));
    assert!(
        ordinary
            .items
            .iter()
            .all(|l| l.mac.is_none() && l.client_id.is_none() && l.reserved_for.is_none())
    );
    assert_eq!(leases(answer(&request, &lanes, &reader, at(700))).items, []);
}

#[test]
fn displaced_clients_are_private_even_before_their_lease_expires() {
    let mut lanes = lanes();
    let old = [2, 0, 0, 0, 0, 7];
    let id = ClientId::from_bytes(&[1, 2, 3, 4]).unwrap();
    assert_eq!(
        lanes[0].pools[0].load_leases("02:00:00:00:00:07 10.0.0.10 300 01020304\n", at(0)),
        1
    );
    let request = Request::Inventory { cursor: 0 };
    let mut monitor = ctx(false);
    monitor.access = super::Access::Inventory;
    for role in [monitor, ctx(true)] {
        let page = leases(answer(&request, &lanes, &role, at(1)));
        assert_eq!(page.items.len(), 1);
        let row = page.items[0];
        assert_eq!(row.state, AddressState::Quarantined);
        assert_eq!(
            (row.mac, row.client_id, row.reserved_for),
            (None, None, None)
        );
        assert_eq!(leases(answer(&request, &lanes, &role, at(300))).items, []);
    }
    for q in [Query::Hardware(old), Query::Client(id)] {
        assert_eq!(
            leases(answer(&Request::Lease(q), &lanes, &ctx(true), at(1))).items,
            []
        );
    }
}

fn json_reply(
    message: &[u8],
    lanes: &mut [Lane],
    context: &Context,
    now: MonoTime,
    enabled: bool,
) -> serde_json::Value {
    let reply = super::dispatch(message, lanes, context, now, enabled);
    let value: serde_json::Value = serde_json::from_slice(&reply.bytes).unwrap();
    assert!(reply.end_batch);
    assert_eq!(reply.refused, value.get("error").is_some());
    value
}

#[test]
fn dispatch_keeps_malformed_requests_in_their_wire_format() {
    let mut links = lanes();
    let ctx = ctx(true);
    for message in [&[2, 2][..], &[2, 2, 0, 0, 0], &[2, 2, 0, 0, 0, 0, 0]] {
        assert_eq!(
            json_reply(message, &mut links, &ctx, at(1), false)["error"],
            "malformed"
        );
    }
    let mut message = Request::Status.encode();
    let status = super::dispatch(&message, &mut links, &ctx, at(1), false);
    assert!(!status.end_batch && !status.refused);
    assert!(matches!(
        Response::decode(&status.bytes),
        Ok(Response::Status(_))
    ));
    message[0] = 99;
    let unknown = super::dispatch(&message, &mut links, &ctx, at(1), false);
    assert!(!unknown.end_batch && unknown.refused);
    assert_eq!(
        Response::decode(&unknown.bytes),
        Ok(Response::Refused(Refusal::Version))
    );
}

fn reload(
    lanes: &mut [Lane],
    context: &Context,
    now: MonoTime,
    doc: &serde_json::Value,
) -> serde_json::Value {
    let mut message = crate::control::RELOAD.to_vec();
    message.extend(doc.to_string().as_bytes());
    let reply = json_reply(&message, lanes, context, now, true);
    crate::control::json::checked_reload(reply).unwrap()
}

#[test]
fn reload_is_atomic_across_pools_and_reports_only_the_blocking_claim() {
    use serde_json::json;
    let mut links = lanes();
    let mut second = lanes().remove(0);
    second.iface = iface("lan1");
    let id = ClientId::from_bytes(&[1, 2, 3]).unwrap();
    take(&mut second.pools[0], OWNER, Some(&id), false, at(0));
    links.push(second);
    let change = json!({"pools": [
        {"iface":"lan0","server":"10.0.0.1","reservations":[]},
        {"iface":"lan1","server":"10.0.0.1","reservations":[
            {"ip":"10.0.0.10","mac":"02:00:00:00:00:bb"}]}
    ]});
    for mac in [
        "00:00:00:00:00:00",
        "01:00:00:00:00:01",
        "ff:ff:ff:ff:ff:ff",
    ] {
        let mut invalid = change.clone();
        invalid["pools"][1]["reservations"][0]["mac"] = json!(mac);
        let result = reload(&mut links, &ctx(true), at(1), &invalid);
        assert_eq!(result["error"], "invalidMac");
        assert_eq!(result["applied"], false);
        for link in &links {
            assert_eq!(link.pools[0].config().reservations[0].0, OWNER);
        }
    }
    let refused = reload(
        &mut links,
        &ctx(true),
        MonoTime::new(Duration::from_millis(1500)),
        &change,
    );
    assert_eq!(
        refused,
        json!({
            "version":2,"applied":false,"error":"conflict","interface":"lan1",
            "server":"10.0.0.1","address":"10.0.0.10","state":"bound","remainingSeconds":599
        })
    );
    for link in &links {
        assert_eq!(link.pools[0].config().reservations[0].0, OWNER);
    }
    let applied = reload(&mut links, &ctx(true), at(600), &change);
    assert_eq!(applied, json!({"version":2,"applied":true,"pools":2}));
    assert_eq!(links[0].pools[0].config().reservations, []);
    assert_eq!(links[1].pools[0].config().reservations[0].0[5], 0xbb);
}

#[test]
fn reload_requires_owner_explicit_enable_and_an_unambiguous_document() {
    use serde_json::json;
    let mut links = lanes();
    let clear = json!({"iface":"lan0","server":"10.0.0.1","reservations":[]});
    let doc = json!({"pools":[clear]});
    let mut reader = ctx(false);
    reader.access = super::Access::Inventory;
    for user in [reader, ctx(false)] {
        assert_eq!(reload(&mut links, &user, at(1), &doc)["error"], "forbidden");
    }
    let mut message = crate::control::RELOAD.to_vec();
    message.extend(doc.to_string().as_bytes());
    let mut padded = message.clone();
    padded.resize(crate::control::MAX_RELOAD_LEN + 3, b' ');
    assert_eq!(
        json_reply(&padded, &mut links, &ctx(true), at(1), true)["error"],
        "invalidLength"
    );
    assert_eq!(
        json_reply(&message, &mut links, &ctx(true), at(1), false)["error"],
        "forbidden"
    );
    for (bad, reason) in [
        (json!({"pools":[clear,clear]}), "duplicatePool"),
        (json!({"pools":[]}), "poolCount"),
        (
            json!({"pools":[{"iface":"lan0","server":"10.0.0.1"}]}),
            "malformed",
        ),
        (json!({"pools":[clear],"leaseDir":"/etc"}), "malformed"),
        (
            json!({"pools":[{"iface":"lan0","server":"10.0.0.2","reservations":[]}]}),
            "unknownPool",
        ),
    ] {
        assert_eq!(reload(&mut links, &ctx(true), at(1), &bad)["error"], reason);
    }
    assert_eq!(links[0].pools[0].config().reservations[0].0, OWNER);
}

#[test]
fn reload_respects_the_arp_helpers_address_scope_even_when_disconnected() {
    let mut links = lanes();
    let change = extra_reservation("02:00:00:00:00:01");
    for probing in [Probing::Ready, Probing::HelperLost] {
        let context = Context {
            probing,
            ..ctx(true)
        };
        assert_eq!(
            reload(&mut links, &context, at(1), &change)["error"],
            "requiresRestart"
        );
    }
    assert_eq!(
        reload(&mut links, &ctx(true), at(1), &change)["applied"],
        true
    );
    assert_eq!(
        take(
            &mut links[0].pools[0],
            [2, 0, 0, 0, 0, 1],
            None,
            false,
            at(2)
        ),
        Ipv4Addr::new(10, 0, 0, 200)
    );
}

#[test]
fn pending_names_expire_without_a_snapshot_or_followup_request() {
    let mut links = lanes();
    let link = &mut links[0];
    let pool = &mut link.pools[0];
    pool.cfg.preserve_client_name = true;
    let mut discover = packet(OWNER, MessageType::Discover);
    discover.hostname = crate::wire::Hostname::parse("test-printer");
    pool.step_pool(&discover, at(1)).unwrap();
    assert_eq!(link.pending_names_in(at(2)), Some(Duration::from_secs(29)));
    link.prune_pending_names(at(31));
    assert_eq!(link.pools[0].slots[0].lease, crate::server::Lease::Free);
    assert_eq!(link.pending_names_in(at(31)), None);
    assert_eq!(link.maintenance_in(at(31)), None);
}

#[test]
fn named_inventory_pages_fit_the_socket_and_keep_v1_unchanged() {
    let mut links = lanes();
    let pool = &mut links[0].pools[0];
    pool.cfg.preserve_client_name = true;
    let label = "a".repeat(63);
    for n in 1..=u8::try_from(PAGE_LEN + 1).unwrap() {
        let mac = [2, 0, 0, 0, 0, n];
        let ip = take(pool, mac, None, false, at(0));
        let renewal = Packet {
            ciaddr: ip,
            hostname: crate::wire::Hostname::parse(&label),
            ..packet(mac, MessageType::Request)
        };
        pool.step_pool(&renewal, at(1)).unwrap();
    }
    let mut reader = ctx(false);
    reader.access = super::Access::Inventory;
    let v1 = leases(answer(
        &Request::Inventory { cursor: 0 },
        &links,
        &reader,
        at(2),
    ));
    assert!(
        !crate::control::json::inventory(&v1)
            .to_string()
            .contains(&label)
    );
    let mut cursor = 0u32;
    for expected in [PAGE_LEN, 1] {
        let mut msg = crate::control::NAMES.to_vec();
        msg.extend(cursor.to_be_bytes());
        let denied = json_reply(&msg, &mut links, &ctx(false), at(2), false);
        assert_eq!(denied["error"], "forbidden");
        let page = json_reply(&msg, &mut links, &reader, at(2), false);
        assert!(page.to_string().len() <= crate::control::MAX_RESPONSE_LEN);
        let rows = page["leases"].as_array().unwrap();
        assert_eq!(rows.len(), expected);
        assert!(rows.iter().all(|row| row["hostname"] == label));
        cursor = u32::try_from(page["next"].as_u64().unwrap_or_default()).unwrap();
    }
    assert_eq!(cursor, 0);
}

fn extra_reservation(mac: &str) -> serde_json::Value {
    serde_json::json!({"pools":[{
        "iface":"lan0", "server":"10.0.0.1",
        "reservations":[{"mac":mac, "ip":"10.0.0.200"}]
    }]})
}

#[test]
fn startup_scope_allows_undo_without_expanding_arp_permissions() {
    let (name, cfg) = parse_pool_spec(
        "iface=lan0,server=10.0.0.1,cidr=10.0.0.0/24,lease=600s,\
         start=10.0.0.10,end=10.0.0.159,reserve=02:00:00:00:00:01=10.0.0.200",
    )
    .unwrap();
    let mut links = vec![Lane::new(name, vec![Pool::new(cfg).unwrap()])];
    let original = extra_reservation("02:00:00:00:00:01");
    let mut clear = original.clone();
    clear["pools"][0]["reservations"] = serde_json::json!([]);
    for probing in [Probing::Ready, Probing::HelperLost] {
        let context = Context {
            probing,
            ..ctx(true)
        };
        for change in [&clear, &original] {
            let result = reload(&mut links, &context, at(1), change);
            assert_eq!(result["applied"], true, "{result}");
        }
    }
}

#[test]
fn withdrawn_address_blocks_the_entire_batch_across_restarts() {
    use serde_json::json;
    let mut links = lanes();
    let addr = Ipv4Addr::new(10, 0, 0, 200);
    let original = extra_reservation("02:00:00:00:00:01");
    assert_eq!(
        reload(&mut links, &ctx(true), at(0), &original)["applied"],
        true
    );
    let pool = &mut links[0].pools[0];
    assert_eq!(take(pool, [2, 0, 0, 0, 0, 1], None, false, at(0)), addr);

    // Neither startup configuration contains the runtime-only reservation.
    let mut saved = pool.dump_leases(at(1));
    for _ in 0..2 {
        links = lanes();
        let pool = &mut links[0].pools[0];
        assert_eq!(
            pool.load_leases_aged(&saved, at(0), Duration::from_secs(5)),
            1
        );
        assert_eq!(pool.index_of(addr), None);
        saved = pool.dump_leases(at(0));
    }
    let mut first = lanes().remove(0);
    first.iface = iface("lan1");
    links.insert(0, first);
    let change = json!({"pools":[
        {"iface":"lan1","server":"10.0.0.1","reservations":[]},
        {"iface":"lan0","server":"10.0.0.1","reservations":[
            {"mac":"02:00:00:00:00:02","ip":addr}]}
    ]});
    assert_eq!(
        reload(&mut links, &ctx(true), at(1), &change),
        json!({
            "version":2,"applied":false,"error":"conflict","interface":"lan0",
            "server":"10.0.0.1","address":addr,"state":"quarantined","remainingSeconds":588
        })
    );
    for link in &links {
        assert_eq!(link.pools[0].config().reservations[0].0, OWNER);
    }
    assert_eq!(links[1].pools[0].dump_leases(at(0)), saved);
    let mut request = packet([2, 0, 0, 0, 0, 2], MessageType::Request);
    request.requested_ip = Some(addr);
    assert!(links[1].pools[0].step_pool(&request, at(1)).is_none());

    assert_eq!(
        reload(&mut links, &ctx(true), at(589), &change)["applied"],
        true
    );
    assert_eq!(links[0].pools[0].config().reservations, []);
    let grant = links[1].pools[0].step_pool(&request, at(589)).unwrap();
    assert_eq!(grant.reply, crate::server::Reply::LeaseAck(addr));
}

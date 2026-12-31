// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::Value;

use super::Context;
use crate::control::{
    Counts, Filter, Lease, PAGE_LEN, Page, Probing, Query, Refusal, Request, Response, Saving,
    States, Statistics, reload,
};
use crate::netlink::IfaceName;
use crate::server::runner::Lane;
use crate::server::{self, AddressState, MonoTime, Pool, PoolConfig, Reply};
use crate::test_support;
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
    let (name, cfg) = server::parse_pool_spec(&format!(
        "iface=lan0,server=10.0.0.1,cidr=10.0.0.0/24,lease=600s,\
         start=10.0.0.10,end=10.0.0.159,reserve={}=10.0.0.10",
        OWNER.map(|b| format!("{b:02x}")).join(":")
    ))
    .unwrap();
    vec![Lane::new(name, vec![Pool::new(cfg).unwrap()])]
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
        ..test_support::client_packet(mac, MessageType::Discover)
    };
    let offer = pool.step_pool(&discover, now).unwrap();
    let Reply::Offer(ip) = offer.reply else {
        panic!("not offered: {offer:?}");
    };
    if !offer_only {
        let request = Packet {
            server_id: Some(pool.config().server_id.get()),
            requested_ip: Some(ip),
            client_id: client_id.copied(),
            ..test_support::client_packet(mac, MessageType::Request)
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

fn leases(response: Response) -> Page<Lease> {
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
            ..test_support::client_packet([2, 0, 0, 0, 0, 2], MessageType::Decline)
        },
        at(1),
    );
    let Response::Pools(page) =
        super::answer(&Request::Pools { cursor: 0 }, &lanes, &ctx(false), at(2))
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
    let Response::Pools(page) =
        super::answer(&Request::Pools { cursor: 1 }, &lanes, &ctx(false), at(2))
    else {
        panic!("not pools");
    };
    assert_eq!((page.items.len(), page.next), (0, None));
}

#[test]
fn pool_statistics_distinguish_exhaustion_probe_failures_and_policy() {
    use crate::server::{Action, AllocationStats, ProbeOutcome};
    let (name, cfg) = server::parse_pool_spec(
        "iface=lan0,server=10.0.0.1,cidr=10.0.0.0/24,lease=600s,\
         start=10.0.0.10,end=10.0.0.12,exclude=10.0.0.11,reserve=02:00:00:00:00:aa=10.0.0.10",
    )
    .unwrap();
    let mut pool = Pool::try_new(cfg.clone()).unwrap();
    let mut restricted = Pool::try_new(PoolConfig {
        reservations_only: true,
        ..cfg
    })
    .unwrap();
    let discover = test_support::client_packet([2, 0, 0, 0, 0, 1], MessageType::Discover);
    assert!(restricted.step_pool(&discover, at(0)).is_none());
    let Some(Action::Probe(first)) = pool.handle_probed(&discover, at(0)) else {
        panic!()
    };
    assert!(pool.handle_probed(&discover, at(1)).is_none());
    assert_eq!(pool.allocation_stats(), AllocationStats::default());
    assert!(
        pool.finish_probe(first, ProbeOutcome::Failed, at(2))
            .is_none()
    );
    take(&mut pool, discover.mac, None, true, at(3));
    let waiting = test_support::client_packet([2, 0, 0, 0, 0, 2], MessageType::Discover);
    assert!(pool.step_pool(&waiting, at(4)).is_none());
    let lanes = [
        Lane::new(name, vec![pool]),
        Lane::new(iface("lan1"), vec![restricted]),
    ];
    let query = Request::PoolStatistics { cursor: 0 };
    let response = super::answer(&query, &lanes, &ctx(false), at(4));
    let json = crate::control::to_json(&Response::decode(&response.encode()).unwrap());
    let rows = &json["items"];
    assert_eq!(rows[0]["dynamicFree"], 0);
    assert_eq!(rows[0]["excluded"], 1);
    assert_eq!(rows[0]["exhaustions"], 1);
    assert_eq!(rows[0]["allocationFailures"], 2);
    assert_eq!(rows[1]["reservationsOnly"], true);
    assert_eq!(rows[1]["dynamicFree"], 0);
    assert_eq!(rows[1]["allocationFailures"], 0);
    let later = crate::control::to_json(&super::answer(&query, &lanes, &ctx(false), at(34)));
    assert_eq!(later["items"][0]["dynamicFree"], 1);
    assert_eq!(later["items"][0]["exhaustions"], 1);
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
        let page = leases(super::answer(&request, &lanes, &ctx(true), at(1)));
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
    lanes.push(Lane::new(iface("lan9"), Vec::new()));
    let bound = take(
        &mut lanes[0].pools[0],
        [2, 0, 0, 0, 0, 1],
        None,
        false,
        at(1),
    );
    let select = |filter| {
        leases(super::answer(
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
        super::answer(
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
    lanes.push(Lane::new(iface("lan9"), Vec::new()));
    let bound = take(
        &mut lanes[0].pools[0],
        [2, 0, 0, 0, 0, 1],
        None,
        false,
        at(1),
    );
    let ask = |iface_name: &str, addr| {
        super::answer(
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
    let lease = &active.items[0];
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

    let shown = leases(super::answer(&all, &lanes, &ctx(true), at(2)));
    assert!(!shown.withheld);
    assert_eq!(
        (shown.items[0].mac, shown.items[0].client_id),
        (Some(mac), Some(id))
    );
    for query in [Query::Hardware(mac), Query::Client(id)] {
        let found = leases(super::answer(
            &Request::Lease(query),
            &lanes,
            &ctx(true),
            at(2),
        ));
        assert_eq!(
            found.items.iter().map(|l| l.addr).collect::<Vec<_>>(),
            [bound]
        );
    }

    let hidden = leases(super::answer(&all, &lanes, &ctx(false), at(2)));
    assert!(hidden.withheld);
    assert_eq!(hidden.items[0], shown.items[0].clone().withheld());
    for query in [Query::Hardware(mac), Query::Client(id)] {
        assert_eq!(
            super::answer(&Request::Lease(query), &lanes, &ctx(false), at(2)),
            Response::Refused(Refusal::Forbidden)
        );
    }
    let reserved = Request::Lease(Query::Address(iface("lan0"), Ipv4Addr::new(10, 0, 0, 10)));
    let reserved = &leases(super::answer(&reserved, &lanes, &ctx(false), at(2))).items[0];
    assert_eq!((reserved.reserved, reserved.reserved_for), (true, None));
}

#[test]
fn status_reports_probing_and_saving_and_statistics_add_up_saves() {
    let mut lanes = lanes();
    // Cleanup failures count towards storage health, but the removed
    // interface no longer receives packets or appears in the inventory.
    lanes.push(Lane::new(iface("lan9"), Vec::new()));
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
    let Response::Status(status) = super::answer(&Request::Status, &lanes, &context, at(1)) else {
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
    lanes[1].failed_at = Some(at(1));
    let Response::Status(status) = super::answer(&Request::Status, &lanes, &context, at(1)) else {
        panic!("not status");
    };
    assert_eq!(status.saving, Saving::Failing);
    context.saving = false;
    let Response::Status(status) = super::answer(&Request::Status, &lanes, &context, at(1)) else {
        panic!("not status");
    };
    assert_eq!(status.saving, Saving::Off);
    assert_eq!(
        super::answer(&Request::Statistics, &lanes, &context, at(1)),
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
            super::answer(&Request::Inventory { cursor }, &lanes, &ctx(false), at(2)),
            Response::Refused(Refusal::Forbidden)
        );
    }
    for role in [reader, ctx(true)] {
        let page = leases(super::answer(&request, &lanes, &role, at(2)));
        assert!(page.withheld);
        assert_eq!(page.items.len(), 1);
        let row = &page.items[0];
        assert!(row.reserved);
        assert_eq!(
            (row.mac, row.client_id, row.reserved_for),
            (Some(OWNER), None, None)
        );
    }
    for q in [Query::Client(id), Query::Hardware(OWNER)] {
        assert_eq!(
            super::answer(&Request::Lease(q), &lanes, &reader, at(2)),
            Response::Refused(Refusal::Forbidden)
        );
    }
    let ordinary = leases(super::answer(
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
    assert_eq!(
        leases(super::answer(&request, &lanes, &reader, at(700))).items,
        []
    );
}

#[test]
fn named_inventory_uses_the_same_permissions_and_cursor_as_plain_inventory() {
    use crate::server::{Assign, LeaseStore, Origin};
    let mut links = lanes();
    let lane = &mut links[0];
    lane.pools[0].cfg.preserve_client_name = true;
    let origin = Origin {
        source: "0.0.0.0:68".parse().unwrap(),
        hops: 0,
    };
    let id = ClientId::from_bytes(&[1, 2, 3]).unwrap();
    for i in 1..=u8::try_from(PAGE_LEN).unwrap() {
        take(&mut lane.pools[0], [2, 0, 0, 0, 0, i], None, false, at(0));
    }
    let mac = [2, 0, 0, 0, 0, 99];
    let ip = take(&mut lane.pools[0], mac, Some(&id), false, at(0));
    let mut renew = Packet {
        ciaddr: ip,
        client_id: Some(id),
        ..test_support::client_packet(mac, MessageType::Request)
    };
    let ask = |lane: &mut Lane, pkt: &Packet, name, now| {
        lane.handle::<dyn LeaseStore>((pkt, name), origin, now, Assign::Directly, None)
    };
    assert!(ask(lane, &renew, Some("printer"), at(1)).is_some());
    let request = Request::NamedInventory { cursor: 0 };
    assert_eq!(
        super::answer(&request, &links, &ctx(false), at(1)),
        Response::Refused(Refusal::Forbidden)
    );
    let reader = Context {
        access: super::Access::Inventory,
        ..ctx(false)
    };
    let read = |request, links: &mut [Lane]| {
        let response = crate::control::follow(request, |q| {
            let reply = super::dispatch(&q.encode(), links, &reader, at(2), false);
            Ok(Response::decode(&reply.bytes).unwrap())
        })
        .unwrap();
        leases(response).items.pop().unwrap()
    };
    let plain = read(Request::Inventory { cursor: 0 }, &mut links);
    let mut named = read(request, &mut links);
    assert_eq!(named.hostname.take().unwrap().as_str(), "printer");
    assert_eq!(plain, named);
    assert_eq!(
        (plain.addr, plain.client_id, plain.reserved_for),
        (ip, None, None)
    );
    renew.mac[5] += 1;
    assert!(ask(&mut links[0], &renew, None, at(2)).is_some());
    assert!(read(request, &mut links).hostname.is_none());
    assert!(ask(&mut links[0], &renew, Some("new-client"), at(3)).is_some());
    links[0].prune(at(603));
    assert!(links[0].names.get(ip).is_none());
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
        let page = leases(super::answer(&request, &lanes, &role, at(1)));
        assert_eq!(page.items.len(), 1);
        let row = &page.items[0];
        assert_eq!(row.state, AddressState::Quarantined);
        assert_eq!(
            (row.mac, row.client_id, row.reserved_for),
            (None, None, None)
        );
        assert_eq!(
            leases(super::answer(&request, &lanes, &role, at(300))).items,
            []
        );
    }
    for q in [Query::Hardware(old), Query::Client(id)] {
        assert_eq!(
            leases(super::answer(&Request::Lease(q), &lanes, &ctx(true), at(1))).items,
            []
        );
    }
}

fn reload(lanes: &mut [Lane], context: &Context, now: MonoTime, doc: &Value) -> Value {
    let result = reload::send(doc.to_string().as_bytes(), |message| {
        let reply = super::dispatch(message, lanes, context, now, true);
        assert!(reply.end_batch);
        Ok(reply.bytes)
    })
    .unwrap();
    reload::report(result)
}

#[test]
fn dispatch_keeps_queries_and_reloads_separate() {
    let mut links = lanes();
    let mut dispatch =
        |msg: &[u8], enabled| super::dispatch(msg, &mut links, &ctx(true), at(1), enabled);
    let mut query = Request::Status.encode();
    let status = dispatch(&query, false);
    assert!(!status.end_batch && !status.refused);
    assert!(matches!(
        Response::decode(&status.bytes),
        Ok(Response::Status(_))
    ));
    query[0] = 99;
    assert_eq!(
        Response::decode(&dispatch(&query, true).bytes),
        Ok(Response::Refused(Refusal::Version))
    );

    let mut message = reload::HEADER.to_vec();
    for (length, enabled, reason) in [
        (0, true, "invalidLength"),
        (1, false, "forbidden"),
        (reload::MAX_LEN + 1, true, "invalidLength"),
    ] {
        message.resize(reload::HEADER.len() + length, b' ');
        let reply = dispatch(&message, enabled);
        assert!(reply.end_batch && reply.refused);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&reply.bytes).unwrap()["error"],
            reason
        );
    }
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
    for (field, value, error) in [
        ("mac", "01:00:00:00:00:01", "invalidMac"),
        ("ip", "10.0.0.1", "invalidAddress"),
        ("ip", "10.0.0.200", "requiresRestart"),
    ] {
        let mut invalid = change.clone();
        invalid["pools"][1]["reservations"][0][field] = json!(value);
        let result = reload(&mut links, &ctx(true), at(1), &invalid);
        assert_eq!(result["error"], error);
        for link in &links {
            assert_eq!(link.pools[0].config().reservations[0].mac.get(), OWNER);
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
        assert_eq!(link.pools[0].config().reservations[0].mac.get(), OWNER);
    }
    links[1].failed_at = Some(at(599));
    let blocked = reload(&mut links, &ctx(true), at(600), &change);
    assert_eq!(blocked["error"], "storageUnavailable");
    assert_eq!(blocked["interface"], "lan1");
    for link in &links {
        assert_eq!(link.pools[0].config().reservations[0].mac.get(), OWNER);
    }
    links[1].failed_at = None;
    let applied = reload(&mut links, &ctx(true), at(600), &change);
    assert_eq!(applied, json!({"version":2,"applied":true,"pools":2}));
    assert_eq!(links[0].pools[0].config().reservations, []);
    assert_eq!(
        links[1].pools[0].config().reservations[0].mac.get()[5],
        0xbb
    );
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
    let ambiguous = br#"{"pools":[{"iface":"lan0","server":"10.0.0.1","reservations":[{"ip":"10.0.0.10","mac":"02:00:00:00:00:ee"}],"reservations":[]}]}"#;
    let message = [reload::HEADER.as_slice(), ambiguous].concat();
    for end in 0..=message.len() {
        let reply = super::dispatch(&message[..end], &mut links, &ctx(true), at(1), true);
        assert!(reply.refused, "accepted ambiguous document at byte {end}");
    }
    for (bad, reason) in [
        (json!({"pools":[clear,clear]}), "duplicatePool"),
        (json!({"pools":[]}), "poolCount"),
        (json!([[clear]]), "malformed"),
        (json!({"pools":[["lan0","10.0.0.1",[]]]}), "malformed"),
        (
            json!({"pools":[{"iface":"lan0","server":"10.0.0.1",
            "reservations":[["02:00:00:00:00:01","10.0.0.10"]]}]}),
            "malformed",
        ),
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
    assert_eq!(links[0].pools[0].config().reservations[0].mac.get(), OWNER);
}

#[test]
fn reload_between_inventory_pages_keeps_the_cursor_on_the_same_address() {
    let (name, cfg) = server::parse_pool_spec(
        "iface=lan0,server=10.0.0.1,cidr=10.0.0.0/24,lease=600s,start=10.0.0.10,end=10.0.0.159,\
         reserve=02:00:00:00:00:fe=10.0.0.200,reserve=02:00:00:00:00:fd=10.0.0.201",
    )
    .unwrap();
    let mut links = vec![Lane::new(name, vec![Pool::new(cfg).unwrap()])];
    let pool = &mut links[0].pools[0];
    // The two fixed addresses straddle the page boundary.
    let last_octets = (1..u8::try_from(PAGE_LEN).unwrap()).chain([0xfe, 0xfd]);
    for id in last_octets {
        take(pool, [2, 0, 0, 0, 0, id], None, false, at(0));
    }
    let expected: Vec<_> = pool
        .addresses(at(1))
        .filter(|v| v.state == AddressState::Bound)
        .map(|v| v.addr)
        .collect();
    let doc = serde_json::json!({"pools":[{"iface":"lan0","server":"10.0.0.1","reservations":[
        {"mac":"02:00:00:00:00:fd","ip":"10.0.0.201"},
        {"mac":"02:00:00:00:00:ee","ip":"10.0.0.150"},
        {"mac":"02:00:00:00:00:fe","ip":"10.0.0.200"}
    ]}]});
    let rows = crate::control::follow(Request::Inventory { cursor: 0 }, |req| {
        if matches!(req, Request::Inventory { cursor } if *cursor != 0) {
            assert_eq!(reload(&mut links, &ctx(true), at(1), &doc)["applied"], true);
        }
        Ok(super::answer(req, &links, &ctx(true), at(1)))
    })
    .unwrap();
    assert_eq!(expected.len(), PAGE_LEN + 1);
    assert_eq!(
        leases(rows)
            .items
            .iter()
            .map(|l| l.addr)
            .collect::<Vec<_>>(),
        expected
    );
}

#[test]
fn shared_server_ids_require_the_client_subnet_for_reload() {
    use serde_json::json;
    let mut links = lanes();
    let (_, cfg) = server::parse_pool_spec(
        "iface=lan0,server=10.0.0.1,cidr=10.1.0.0/24,lease=1h,relay=10.0.0.2=10.1.0.1,\
         start=10.1.0.10,end=10.1.0.20,reserve=02:00:00:00:00:aa=10.1.0.10",
    )
    .unwrap();
    links[0].pools.push(Pool::try_new(cfg).unwrap());
    for query in [
        Request::Pools { cursor: 0 },
        Request::PoolStatistics { cursor: 0 },
    ] {
        let encoded = super::answer(&query, &links, &ctx(true), at(0)).encode();
        let rows = crate::control::to_json(&Response::decode(&encoded).unwrap());
        assert_eq!(rows["items"][1]["serverId"], "10.0.0.1");
        assert_eq!(rows["items"][1]["cidr"], "10.1.0.0/24");
    }
    let mut change = json!({"pools":[{"iface":"lan0","server":"10.0.0.1","reservations":[]}]});
    assert_eq!(
        reload(&mut links, &ctx(true), at(1), &change)["error"],
        "ambiguousPool"
    );
    change["pools"][0]["cidr"] = json!("10.1.0.0/25");
    let err = reload(&mut links, &ctx(true), at(1), &change);
    assert_eq!(err["error"], "unknownPool");
    assert_eq!(err["cidr"], "10.1.0.0/25");
    assert!(
        links[0]
            .pools
            .iter()
            .all(|p| p.config().reservations.len() == 1)
    );
    change["pools"][0]["cidr"] = json!("10.1.0.0/24");
    assert_eq!(
        reload(&mut links, &ctx(true), at(1), &change)["applied"],
        true
    );
    assert_eq!(links[0].pools[0].config().reservations.len(), 1);
    assert_eq!(links[0].pools[1].config().reservations, []);
}

// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::json;

use super::to_json;
use crate::control::{Lease, Page, Refusal, Response};
use crate::netlink::IfaceName;
use crate::server::AddressState;
use crate::wire::ClientId;

fn lease(state: AddressState) -> Lease {
    Lease {
        iface: IfaceName::parse("br-lan").unwrap(),
        addr: Ipv4Addr::new(192, 0, 2, 10),
        state,
        reserved: true,
        reserved_for: Some([2, 0, 0, 0, 0, 0xaa]),
        mac: Some([2, 0, 0, 0, 0, 0xaa]),
        client_id: ClientId::from_bytes(&[1, 2, 0, 0, 0, 0, 0, 0xaa]),
        remaining: Duration::from_secs(60),
    }
}

#[test]
fn leases_carry_their_leasequery_status_and_identities_when_shown() {
    let page = |items, withheld| {
        Response::Leases(Page {
            items,
            next: None,
            withheld,
        })
    };
    assert_eq!(
        to_json(&page(vec![lease(AddressState::Bound)], false)),
        json!({
            "items": [{
                "iface": "br-lan",
                "address": "192.0.2.10",
                "state": "bound",
                "leasequery": "active",
                "reserved": true,
                "reservedFor": "02:00:00:00:00:aa",
                "mac": "02:00:00:00:00:aa",
                "clientId": "01020000000000aa",
                "remainingSeconds": 60,
            }],
            "identitiesWithheld": false,
        })
    );
    let withheld = to_json(&page(vec![lease(AddressState::Offered).withheld()], true));
    let item = &withheld["items"][0];
    assert_eq!(
        (
            &item["leasequery"],
            &item["mac"],
            &item["reservedFor"],
            &item["clientId"]
        ),
        (
            &json!("unassigned"),
            &json!(null),
            &json!(null),
            &json!(null)
        )
    );
    assert_eq!(withheld["identitiesWithheld"], json!(true));
}

#[test]
fn an_unmanaged_address_is_unknown_to_leasequery() {
    assert_eq!(
        to_json(&Response::Refused(Refusal::Unmanaged))["leasequery"],
        json!("unknown")
    );
    assert_eq!(
        to_json(&Response::Refused(Refusal::Forbidden))["leasequery"],
        json!(null)
    );
}

#[test]
fn inventory_exposes_only_bound_address_fields() {
    let row = lease(AddressState::Bound);
    let data = super::inventory(&Page {
        items: vec![row],
        next: None,
        withheld: true,
    });
    assert_eq!(
        data,
        json!({"version":1,"leases":[{
            "role":"server","interface":"br-lan","address":"192.0.2.10",
            "state":"bound","reserved":true,"mac":"02:00:00:00:00:aa","remainingSeconds":60
        }]})
    );
}

#[test]
fn named_inventory_checks_each_page_before_printing_any_rows() {
    use crate::control::PAGE_LEN;
    let bound = super::inventory_lease(
        &lease(AddressState::Bound),
        crate::wire::Hostname::parse("printer"),
    );
    let first = json!({"version":2,"leases":vec![bound.clone(); PAGE_LEN],"next":90});
    let follow = |row| {
        super::named_inventory(|cursor| match cursor {
            0 => Ok(first.clone()),
            90 => Ok(json!({"version":2,"leases":[row],"next":null})),
            _ => unreachable!(),
        })
    };
    let held = super::inventory_lease(
        &lease(AddressState::Quarantined),
        crate::wire::Hostname::parse("old"),
    );
    let result = follow(held.clone()).unwrap();
    assert_eq!(result["leases"][0]["hostname"], "printer");
    assert_eq!(result["leases"][PAGE_LEN]["mac"], json!(null));
    assert!(result["leases"][PAGE_LEN].get("hostname").is_none());
    for key in ["hostname", "mac", "clientId", "reservedFor"] {
        let mut row = held.clone();
        row[key] = json!("unexpected");
        assert!(follow(row).is_err());
    }
    let mut invalid = bound;
    invalid["hostname"] = json!("two labels");
    assert!(follow(invalid).is_err());
}

#[test]
fn named_inventory_does_not_echo_extra_fields_in_a_refusal() {
    let result = super::named_inventory(|_| {
        Ok(json!({
            "version":2, "error":"forbidden", "clientId":"unexpected"
        }))
    })
    .unwrap();
    assert_eq!(result, json!({"version":2,"error":"forbidden"}));
}

#[test]
fn reload_replies_reject_unexpected_fields_and_contradictory_results() {
    for invalid in [
        json!({"version":1,"applied":true,"pools":1}),
        json!({"version":2,"applied":true,"pools":33}),
        json!({"version":2,"applied":true,"pools":1,"error":"forbidden"}),
        json!({"version":2,"applied":false,"error":"unknownPool"}),
        json!({"version":2,"applied":false,"error":"forbidden","clientId":"unexpected"}),
    ] {
        assert!(super::checked_reload(invalid).is_err());
    }
}

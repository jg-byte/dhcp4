// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::json;

use crate::control::{Lease, Page, Refusal, Response};
use crate::netlink::IfaceName;
use crate::server::AddressState;
use crate::wire::{ClientId, Hostname};

fn lease(state: AddressState) -> Lease {
    Lease {
        iface: IfaceName::parse("br-lan").unwrap(),
        addr: Ipv4Addr::new(192, 0, 2, 10),
        state,
        reserved: true,
        reserved_for: Some([2, 0, 0, 0, 0, 0xaa]),
        mac: Some([2, 0, 0, 0, 0, 0xaa]),
        hostname: None,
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
        super::to_json(&page(vec![lease(AddressState::Bound)], false)),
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
    let withheld = super::to_json(&page(vec![lease(AddressState::Offered).withheld()], true));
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
        super::to_json(&Response::Refused(Refusal::Unmanaged))["leasequery"],
        json!("unknown")
    );
    assert_eq!(
        super::to_json(&Response::Refused(Refusal::Forbidden))["leasequery"],
        json!(null)
    );
}

#[test]
fn inventory_exposes_only_bound_address_fields() {
    let row = Lease {
        hostname: Hostname::parse("printer"),
        ..lease(AddressState::Bound)
    };
    let data = super::inventory(
        &Page {
            items: vec![row.clone()],
            next: None,
            withheld: true,
        },
        false,
    );
    let named = super::inventory(
        &Page {
            items: vec![row],
            next: None,
            withheld: true,
        },
        true,
    );
    let mut expected = data.clone();
    expected["version"] = json!(2);
    expected["leases"][0]["hostname"] = json!("printer");
    assert_eq!(named, expected);
    assert_eq!(
        data,
        json!({"version":1,"leases":[{
            "role":"server","interface":"br-lan","address":"192.0.2.10",
            "state":"bound","reserved":true,"mac":"02:00:00:00:00:aa","remainingSeconds":60
        }]})
    );
}

// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;
use std::io;
use std::net::Ipv4Addr;

use super::Messages;
use crate::config::ClientOptions;
use crate::lease::UnicastIpv4;
use crate::wire::{
    self, ClientEncoding, HEADER_LEN, MAX_PACKET_LEN, MessageType, OPT_END, OPT_MESSAGE_TYPE,
    OPT_PARAM_REQ_LIST, OPT_REQUESTED_IP, OPT_SERVER_ID,
};

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[test]
fn saved_address_reuse_requires_the_standard_profile() {
    let saved = Some(UnicastIpv4::new(IP).expect("valid saved address"));
    let opts = ClientOptions::from_json(br#"{"iface":"wan","stateFile":"/run/wan"}"#)
        .expect("valid recovery file");
    let mut messages = Messages::new(&opts);
    assert_eq!(messages.previous_address(saved), None);
    let failed = || Err(io::Error::other("no randomness"));
    assert!(messages.begin_acquisition(failed).is_err());
    assert!(messages.encoding(failed).is_err());

    let file = br#"{
        "iface": "wan", "profile": "standard", "hostname": "gw",
        "clientId": "0102", "vendorClass": "isp"
    }"#;
    let opts = ClientOptions::from_json(file).expect("standard profile accepts identifiers");
    let mut messages = Messages::new(&opts);
    assert_eq!(messages.previous_address(saved), saved);
    messages
        .begin_acquisition(failed)
        .expect("standard list is deterministic");
    let ClientEncoding::Standard(id) = messages
        .encoding(failed)
        .expect("standard encoding needs no randomness")
    else {
        panic!("standard profile lost its configured identity");
    };
    assert_eq!(id.hostname, opts.hostname.as_ref());
    assert_eq!(id.vendor_class, opts.vendor_class.as_ref());
    assert_eq!(id.client_id, opts.client_id.as_ref());
}

// Check the exact option set including options the decoder would ignore.
fn option_codes(packet: &[u8], parameters: &[u8]) -> Vec<u8> {
    let mut options = &packet[HEADER_LEN..];
    let mut codes = Vec::new();
    while options[0] != OPT_END {
        let code = options[0];
        let end = 2 + usize::from(options[1]);
        let value = &options[2..end];
        match code {
            OPT_MESSAGE_TYPE => assert_eq!(value.len(), 1),
            OPT_REQUESTED_IP => assert_eq!(value, IP.octets()),
            OPT_SERVER_ID => assert_eq!(value, SERVER.octets()),
            OPT_PARAM_REQ_LIST => assert_eq!(value, parameters),
            _ => panic!("unexpected option {code} in anonymous packet"),
        }
        codes.push(code);
        options = &options[end..];
    }
    assert!(options[1..].iter().all(|&byte| byte == 0));
    codes
}

fn check_orders(
    kind: MessageType,
    ciaddr: Ipv4Addr,
    expected: &[u8],
    messages: &Messages<'_>,
    encode: impl Fn(ClientEncoding<'_>) -> ([u8; MAX_PACKET_LEN], usize),
) {
    let mut orders = BTreeSet::new();
    // Four option slots, including absent ones, give 4! possible orders.
    for order in 0..24 {
        let encoding = messages.encoding(|| Ok(order)).expect("injected order");
        let (bytes, len) = encode(encoding);
        let packet = &bytes[..len];
        let decoded = wire::decode(packet).expect("valid anonymous packet");
        assert_eq!(decoded.msg_type, kind);
        assert_eq!(decoded.mac, MAC);
        assert_eq!(decoded.ciaddr, ciaddr);
        let codes = option_codes(packet, messages.parameters());
        assert_eq!(codes.len(), expected.len(), "option count for {kind:?}");
        for code in expected {
            assert!(codes.contains(code), "missing option {code} in {kind:?}");
        }
        orders.insert(codes);
    }
    let permutations: usize = (1..=expected.len()).product();
    assert_eq!(orders.len(), permutations, "missing order for {kind:?}");
}

#[test]
fn anonymous_messages_emit_only_profile_options_in_every_order() {
    let opts = ClientOptions::new("wan".parse().expect("valid interface name"));
    let mut messages = Messages::new(&opts);
    messages
        .begin_acquisition(|| Ok(0))
        .expect("injected order");
    let list = messages.parameters();
    let zero = Ipv4Addr::UNSPECIFIED;
    let common = &[OPT_MESSAGE_TYPE, OPT_PARAM_REQ_LIST];
    let selecting = &[
        OPT_REQUESTED_IP,
        OPT_MESSAGE_TYPE,
        OPT_SERVER_ID,
        OPT_PARAM_REQ_LIST,
    ];
    check_orders(MessageType::Discover, zero, common, &messages, |encoding| {
        wire::encode_discover(7, MAC, 0, encoding, list)
    });
    check_orders(
        MessageType::Request,
        zero,
        selecting,
        &messages,
        |encoding| wire::encode_request(7, MAC, 0, zero, Some(IP), Some(SERVER), encoding, list),
    );
    check_orders(MessageType::Request, IP, common, &messages, |encoding| {
        wire::encode_request(7, MAC, 0, IP, None, None, encoding, list)
    });
    let decline = &[OPT_REQUESTED_IP, OPT_MESSAGE_TYPE, OPT_SERVER_ID];
    check_orders(MessageType::Decline, zero, decline, &messages, |encoding| {
        wire::encode_decline(7, MAC, IP, SERVER, encoding)
    });
    let release = &[OPT_MESSAGE_TYPE, OPT_SERVER_ID];
    check_orders(MessageType::Release, IP, release, &messages, |encoding| {
        wire::encode_release(7, MAC, IP, SERVER, encoding)
    });
}

#[test]
fn acquisition_uses_the_supplied_randomness_for_parameter_order() {
    let opts = ClientOptions::new("wan".parse().expect("valid interface name"));
    let parameters = |order| {
        let mut messages = Messages::new(&opts);
        messages
            .begin_acquisition(|| Ok(order))
            .expect("injected order");
        messages.parameters().to_vec()
    };
    assert_ne!(parameters(0), parameters(1));
}

#[cfg(not(any(kani, miri)))]
proptest::proptest! {
    #[test]
    fn requested_parameters_keep_the_same_membership(
        order in proptest::num::u32::ANY, mtu in proptest::bool::ANY, dns in proptest::bool::ANY,
    ) {
        let mut opts = ClientOptions::new("wan".parse().expect("valid interface name"));
        opts.accept_mtu = mtu;
        opts.lease_file = dns.then(|| "/run/lease".into());
        let mut messages = Messages::new(&opts);
        let initial = messages.parameters().to_vec();
        messages.begin_acquisition(|| Ok(order)).expect("injected order");
        let mut shuffled = messages.parameters().to_vec();
        shuffled.sort_unstable();
        assert_eq!(shuffled, initial);
    }
}

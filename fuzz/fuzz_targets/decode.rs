// SPDX-License-Identifier: GPL-3.0-only

//! Fuzz the external attack surface: `wire::decode` on arbitrary UDP payload
//! bytes, at any length up to the libFuzzer input cap.
//!
//! Kani proves `decode` panic-free over a fully symbolic header plus 8 option
//! bytes, and the full 0..=255-byte Option 82 path. This target reaches what
//! CBMC cannot unroll: full-size packets with long PAD runs and dozens of
//! repeated/unknown TLVs, run continuously against a persisted corpus.
//!
//! Properties:
//! * never panic, abort, or hang; deterministic (full `Packet` equality);
//! * differential against an independent TLV walker: on success, every option
//!   `decode` stores is present on the wire iff it was decoded, with exactly
//!   the first occurrence's bytes, and no single-valued option repeats;
//! * fixed header fields are the raw bytes at their RFC 2131 offsets.

#![no_main]

#[path = "common.rs"]
mod common;

use dhcp4::wire::{
    OPT_CLIENT_ID, OPT_HOSTNAME, OPT_LEASE_TIME, OPT_MESSAGE_TYPE, OPT_MTU, OPT_OVERLOAD,
    OPT_PARAM_REQ_LIST, OPT_REBINDING_TIME, OPT_RELAY_AGENT_INFO, OPT_RENEWAL_TIME,
    OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK, Option82, ParamReqList, decode,
    decode_server, has_option,
};
use libfuzzer_sys::fuzz_target;

const STORED: [u8; 13] = [
    OPT_MESSAGE_TYPE,
    OPT_HOSTNAME,
    OPT_SUBNET_MASK,
    OPT_ROUTER,
    OPT_MTU,
    OPT_REQUESTED_IP,
    OPT_LEASE_TIME,
    OPT_SERVER_ID,
    OPT_RENEWAL_TIME,
    OPT_REBINDING_TIME,
    OPT_PARAM_REQ_LIST,
    OPT_CLIENT_ID,
    OPT_RELAY_AGENT_INFO,
];

fuzz_target!(|data: &[u8]| {
    // Check Option 82 independently even when the outer DHCP header is invalid.
    // Each sub-option consumes a two-byte header and its declared payload.
    let mut tail = data;
    let mut valid = (1..=255).contains(&tail.len());
    while valid && !tail.is_empty() {
        match tail {
            [_, count, rest @ ..] if usize::from(*count) <= rest.len() => {
                tail = &rest[usize::from(*count)..];
            }
            _ => valid = false,
        }
    }
    assert_eq!(
        Option82::from_bytes(data).as_ref().map(Option82::as_bytes),
        valid.then_some(data)
    );

    let first = decode(data);
    assert_eq!(first, decode(data), "decode nondeterministic");
    let server = decode_server(data);
    assert_eq!(first.as_ref(), server.as_ref().map(|(packet, _)| packet));
    let Ok((pkt, name)) = server else {
        return;
    };

    // Header.
    assert_eq!(pkt.op, data[0]);
    assert_eq!(
        pkt.xid,
        u32::from_be_bytes([data[4], data[5], data[6], data[7]])
    );
    assert_eq!(pkt.flags, u16::from_be_bytes([data[10], data[11]]));
    assert_eq!(pkt.ciaddr, common::ipv4(&data[12..16]));
    assert_eq!(pkt.yiaddr, common::ipv4(&data[16..20]));
    assert_eq!(pkt.giaddr, common::ipv4(&data[24..28]));
    assert_eq!(pkt.mac, data[28..34]);

    // Success implies well-framed options up to END, no overload, no repeats.
    let (opts, _) = common::walk(data).expect("decode accepted truncated framing");
    assert!(common::find(&opts, OPT_OVERLOAD).is_none());
    for code in STORED {
        let n = opts.iter().filter(|o| o.code == code).count();
        assert!(n <= 1, "duplicate option {code} accepted");
        assert_eq!(
            has_option(data, code),
            n == 1,
            "has_option disagrees on {code}"
        );
    }

    // Typed values are exactly the wire bytes.
    let get = |code| common::find(&opts, code);
    assert_eq!(
        name,
        get(OPT_HOSTNAME).and_then(|v| std::str::from_utf8(v).ok())
    );
    assert_eq!(get(OPT_MESSAGE_TYPE), Some(&[pkt.msg_type as u8][..]));
    assert_eq!(pkt.subnet_mask, get(OPT_SUBNET_MASK).map(common::ipv4));
    assert_eq!(pkt.router, get(OPT_ROUTER).map(common::ipv4));
    assert_eq!(pkt.requested_ip, get(OPT_REQUESTED_IP).map(common::ipv4));
    assert_eq!(pkt.server_id, get(OPT_SERVER_ID).map(common::ipv4));
    assert_eq!(pkt.lease_time, get(OPT_LEASE_TIME).map(common::u32_be));
    assert_eq!(pkt.renewal_time, get(OPT_RENEWAL_TIME).map(common::u32_be));
    assert_eq!(
        pkt.rebinding_time,
        get(OPT_REBINDING_TIME).map(common::u32_be)
    );
    assert_eq!(
        pkt.mtu,
        get(OPT_MTU).map(|d| u16::from_be_bytes([d[0], d[1]]))
    );
    assert_eq!(
        pkt.client_id.as_ref().map(|c| c.as_bytes()),
        get(OPT_CLIENT_ID)
    );
    assert_eq!(
        pkt.param_req_list,
        get(OPT_PARAM_REQ_LIST).and_then(ParamReqList::from_bytes)
    );
    assert_eq!(
        pkt.relay_agent_info.as_ref().map(Option82::as_bytes),
        get(OPT_RELAY_AGENT_INFO)
    );
});

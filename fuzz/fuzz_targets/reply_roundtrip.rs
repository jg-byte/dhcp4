// SPDX-License-Identifier: GPL-3.0-only

//! `encode_reply` against an exact model of its space contract, over arbitrary
//! `ReplyOptions`: every message type, optional mask/router/MTU/lease, 0..N DNS
//! and NTP servers (encoder keeps the first 4), a domain name and DNR payload
//! of any valid size, a ClientId echo of any length 2..=255, and a well-framed
//! Option 82 echo of any length up to 255.
//!
//! Properties (Kani proves the size/presence half for bounded shapes in
//! `encode_reply_never_overflows_for_arbitrary_options`):
//! * `decode(encode_reply(x))` succeeds and preserves every field it parses;
//! * guaranteed options (MessageType, ServerId, Lease/T1/T2, mask, router, DNS,
//!   NTP) are always present with their values, in order;
//! * best-effort options (domain, MTU, DNR, ClientId) appear verbatim exactly
//!   where the model puts them, and are absent only when they would not fit
//!   in front of the reserved Option 82 tail;
//! * Option 82 is echoed verbatim as the last option, END directly after.

#![no_main]

mod common;

use std::net::Ipv4Addr;

use arbitrary::Arbitrary;
use dhcp4::wire::{
    self, ClientId, DnrOption, DomainName, HEADER_LEN, MAX_PACKET_LEN, MIN_PACKET_LEN, MessageType,
    Mtu, OP_BOOTREPLY, OPT_CLIENT_ID, OPT_DNS_SERVER, OPT_DOMAIN_NAME, OPT_LEASE_TIME,
    OPT_MESSAGE_TYPE, OPT_MTU, OPT_NTP_SERVER, OPT_REBINDING_TIME, OPT_RELAY_AGENT_INFO,
    OPT_RENEWAL_TIME, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK, OPT_V4_DNR, Option82,
    ReplyOptions,
};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct ReplyInput {
    xid: u32,
    flags: u16,
    mac: [u8; 6],
    yiaddr: [u8; 4],
    giaddr: [u8; 4],
    server_id: [u8; 4],
    msg_sel: u8,
    subnet_mask: Option<[u8; 4]>,
    router: Option<[u8; 4]>,
    dns: Vec<[u8; 4]>,
    ntp: Vec<[u8; 4]>,
    domain: Option<String>,
    mtu: Option<u16>,
    lease_time: Option<u32>,
    dnr: Option<(u16, Vec<[u8; 4]>, Vec<u8>)>,
    client_id: Option<Vec<u8>>,
    relay_agent_info: Option<Vec<(u8, Vec<u8>)>>,
}

fn msg_type(sel: u8) -> MessageType {
    // Server replies only ever carry OFFER / ACK / NAK.
    match sel % 3 {
        0 => MessageType::Offer,
        1 => MessageType::Ack,
        _ => MessageType::Nak,
    }
}

fn ip_bytes(ips: &[Ipv4Addr]) -> Vec<u8> {
    ips.iter().flat_map(|ip| ip.octets()).collect()
}

fuzz_target!(|input: ReplyInput| {
    let msg_type = msg_type(input.msg_sel);
    let server_id = Ipv4Addr::from(input.server_id);
    let yiaddr = Ipv4Addr::from(input.yiaddr);
    let giaddr = Ipv4Addr::from(input.giaddr);
    let subnet_mask = input.subnet_mask.map(Ipv4Addr::from);
    let router = input.router.map(Ipv4Addr::from);
    let dns: Vec<Ipv4Addr> = input.dns.iter().copied().map(Ipv4Addr::from).collect();
    let ntp: Vec<Ipv4Addr> = input.ntp.iter().copied().map(Ipv4Addr::from).collect();
    let domain = input.domain.as_deref().and_then(DomainName::parse);
    let mtu = input.mtu.and_then(Mtu::new);
    let dnr = input.dnr.as_ref().and_then(|(prio, addrs, svc)| {
        let adn = domain
            .clone()
            .or_else(|| DomainName::parse("dns.example"))?;
        let addrs: Vec<Ipv4Addr> = addrs.iter().copied().map(Ipv4Addr::from).collect();
        DnrOption::encode(*prio, &adn, &addrs, svc)
    });
    let cid = input
        .client_id
        .as_deref()
        .and_then(|v| ClientId::from_bytes(&v[..v.len().min(255)]));
    let rai = input
        .relay_agent_info
        .as_ref()
        .map(|subs| common::opt82_bytes(subs))
        .filter(|r| !r.is_empty());
    if let Some(r) = &rai {
        assert!(
            Option82::from_bytes(r).is_some(),
            "test generator built bad framing"
        );
    }

    let opts = ReplyOptions {
        client_id: cid.as_ref(),
        msg_type,
        server_id,
        subnet_mask,
        router,
        dns_servers: &dns,
        ntp_servers: &ntp,
        domain_name: domain.as_ref(),
        mtu,
        lease_time: input.lease_time,
        dnr: dnr.as_ref(),
        relay_agent_info: rai.as_deref(),
        giaddr,
    };

    let (raw, len) = wire::encode_reply(input.xid, input.flags, input.mac, yiaddr, &opts);
    assert!((MIN_PACKET_LEN..=MAX_PACKET_LEN).contains(&len));
    let wire = &raw[..len];

    // --- Exact layout model -------------------------------------------------
    let (found, end) = common::walk(wire).expect("encoder emitted truncated framing");
    let end = end.expect("encoder omitted END inside len");
    let mut it = found.iter();
    let mut cursor = HEADER_LEN;
    let mut expect = |code: u8, data: &[u8]| {
        let o = it.next().unwrap_or_else(|| panic!("option {code} missing"));
        assert_eq!(
            (o.code, o.at, o.data),
            (code, cursor, data),
            "option {code}"
        );
        cursor += 2 + data.len();
    };

    // Guaranteed options, in order.
    expect(OPT_MESSAGE_TYPE, &[msg_type as u8]);
    expect(OPT_SERVER_ID, &server_id.octets());
    if let Some(lease) = input.lease_time {
        expect(OPT_LEASE_TIME, &lease.to_be_bytes());
        if lease >= 8 {
            expect(OPT_RENEWAL_TIME, &(lease / 2).to_be_bytes());
            expect(OPT_REBINDING_TIME, &(lease - lease / 8).to_be_bytes());
        }
    }
    if let Some(m) = subnet_mask {
        expect(OPT_SUBNET_MASK, &m.octets());
    }
    if let Some(r) = router {
        expect(OPT_ROUTER, &r.octets());
    }
    if !dns.is_empty() {
        expect(OPT_DNS_SERVER, &ip_bytes(&dns[..dns.len().min(4)]));
    }
    if !ntp.is_empty() {
        expect(OPT_NTP_SERVER, &ip_bytes(&ntp[..ntp.len().min(4)]));
    }
    drop(expect);

    // Best-effort options: present iff they fit before the Option 82 tail.
    let tail = rai.as_ref().map_or(0, |r| 2 + r.len());
    let mtu_bytes = mtu.map(|m| m.get().to_be_bytes());
    let best_effort: [(u8, Option<&[u8]>); 4] = [
        (OPT_DOMAIN_NAME, domain.as_ref().map(DomainName::as_bytes)),
        (OPT_MTU, mtu_bytes.as_ref().map(|b| &b[..])),
        (OPT_V4_DNR, dnr.as_ref().map(DnrOption::as_bytes)),
        (OPT_CLIENT_ID, cid.as_ref().map(ClientId::as_bytes)),
    ];
    let mut rest = it.peekable();
    for (code, data) in best_effort {
        let Some(data) = data else { continue };
        // Leave one byte for the End option.
        let fits = cursor + 2 + data.len() + tail < MAX_PACKET_LEN;
        if fits {
            let o = rest
                .next()
                .unwrap_or_else(|| panic!("fitting option {code} dropped"));
            assert_eq!(
                (o.code, o.at, o.data),
                (code, cursor, data),
                "option {code}"
            );
            cursor += 2 + data.len();
        } else {
            assert!(
                rest.peek().is_none_or(|o| o.code != code),
                "option {code} emitted without room"
            );
        }
    }

    // Option 82 last, verbatim; END right after.
    if let Some(r) = &rai {
        let o = rest.next().expect("Option 82 dropped");
        assert_eq!(
            (o.code, o.at, o.data),
            (OPT_RELAY_AGENT_INFO, cursor, &r[..])
        );
        cursor += tail;
    }
    assert!(rest.next().is_none(), "unexpected trailing option");
    assert_eq!(end, cursor);

    // --- Round trip through the real decoder --------------------------------
    let pkt = wire::decode(wire).expect("a well-formed encoded reply must decode");
    assert_eq!(pkt.op, OP_BOOTREPLY);
    assert_eq!(pkt.secs, 0);
    assert_eq!(pkt.ciaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(pkt.xid, input.xid);
    assert_eq!(pkt.flags, input.flags);
    assert_eq!(pkt.mac, input.mac);
    assert_eq!(pkt.yiaddr, yiaddr);
    assert_eq!(pkt.giaddr, giaddr);
    assert_eq!(pkt.msg_type, msg_type);
    assert_eq!(pkt.server_id, Some(server_id));
    assert_eq!(pkt.subnet_mask, subnet_mask);
    assert_eq!(pkt.router, router);
    assert_eq!(pkt.lease_time, input.lease_time);
    assert_eq!(pkt.requested_ip, None);
    assert_eq!(
        pkt.relay_agent_info.as_ref().map(Option82::as_bytes),
        rai.as_deref()
    );
    let has = |code| found.iter().any(|o| o.code == code);
    assert_eq!(pkt.mtu, mtu.filter(|_| has(OPT_MTU)).map(Mtu::get));
    assert_eq!(pkt.client_id, cid.filter(|_| has(OPT_CLIENT_ID)));
});

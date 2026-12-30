// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use super::{
    CLIENT_MAX_MSG_SIZE, CLIENT_PRL_WITH_MTU, ClientId, ClientIdentity, DEFAULT_CLIENT_PRL,
    DecodeError, DnrOption, DomainName, FLAG_BROADCAST, HEADER_LEN, HLEN_ETHERNET, HTYPE_ETHERNET,
    Hostname, InvalidUnicastMac, MAGIC_COOKIE, MAX_CLIENT_OPT_LEN, MAX_DOMAIN_NAME_LEN,
    MAX_HOSTNAME_LEN, MAX_PACKET_LEN, MIN_PACKET_LEN, MessageType, Mtu, OP_BOOTREPLY,
    OP_BOOTREQUEST, OPT_CLIENT_ID, OPT_DNS_SERVER, OPT_DOMAIN_NAME, OPT_END, OPT_HOSTNAME,
    OPT_LEASE_TIME, OPT_MAX_MSG_SIZE, OPT_MESSAGE_TYPE, OPT_MTU, OPT_NTP_SERVER, OPT_OVERLOAD,
    OPT_PARAM_REQ_LIST, OPT_REBINDING_TIME, OPT_RELAY_AGENT_INFO, OPT_RENEWAL_TIME,
    OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK, OPT_V4_DNR, OPT_VENDOR_CLASS,
    OptionOverload, ParamReqList, ReplyOptions, UnicastMac, VendorClass, WanOptions,
};

#[test]
fn rejects_truncated_overlong_duplicate_and_overload() {
    let mut buf = [0u8; HEADER_LEN + 16];
    buf[0] = OP_BOOTREPLY;
    buf[1] = HTYPE_ETHERNET;
    buf[2] = HLEN_ETHERNET;
    buf[236..240].copy_from_slice(&MAGIC_COOKIE);

    buf[HEADER_LEN] = OPT_SERVER_ID;
    buf[HEADER_LEN + 1] = 10;
    assert_eq!(
        super::decode(&buf[..HEADER_LEN + 4]),
        Err(DecodeError::TruncatedOption)
    );

    buf[HEADER_LEN..HEADER_LEN + 5].copy_from_slice(&[OPT_MESSAGE_TYPE, 2, 5, 0, OPT_END]);
    assert_eq!(
        super::decode(&buf),
        Err(DecodeError::BadOptionLength {
            code: OPT_MESSAGE_TYPE,
            len: 2
        })
    );

    buf[HEADER_LEN..HEADER_LEN + 7].copy_from_slice(&[
        OPT_MESSAGE_TYPE,
        1,
        5,
        OPT_MESSAGE_TYPE,
        1,
        2,
        OPT_END,
    ]);
    assert_eq!(
        super::decode(&buf),
        Err(DecodeError::DuplicateOption(OPT_MESSAGE_TYPE))
    );

    buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&[OPT_CLIENT_ID, 1, 1, OPT_END]);
    assert_eq!(
        super::decode(&buf),
        Err(DecodeError::BadOptionLength {
            code: OPT_CLIENT_ID,
            len: 1
        })
    );
    buf[HEADER_LEN..HEADER_LEN + 9].copy_from_slice(&[
        OPT_CLIENT_ID,
        2,
        0,
        1,
        OPT_CLIENT_ID,
        2,
        0,
        2,
        OPT_END,
    ]);
    assert_eq!(
        super::decode(&buf),
        Err(DecodeError::DuplicateOption(OPT_CLIENT_ID))
    );

    buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&[OPT_OVERLOAD, 1, 3, OPT_END]);
    assert_eq!(super::decode(&buf), Err(DecodeError::OverloadForbidden));
}

#[test]
fn release_and_decline_roundtrip() {
    let mac = [0x02, 1, 2, 3, 4, 5];
    let ip = Ipv4Addr::new(198, 51, 100, 10);
    let srv = Ipv4Addr::new(198, 51, 100, 1);
    let id = ClientIdentity::default();

    let (rel, rlen) = super::encode_release(7, mac, ip, srv, &id);
    let p = super::decode(&rel[..rlen]).unwrap();
    assert_eq!(p.msg_type, MessageType::Release);
    assert_eq!(p.ciaddr, ip);
    assert_eq!(p.server_id, Some(srv));

    let (dec, dlen) = super::encode_decline(8, mac, ip, srv, &id);
    let p = super::decode(&dec[..dlen]).unwrap();
    assert_eq!(p.msg_type, MessageType::Decline);
    assert_eq!(p.requested_ip, Some(ip));
    assert_eq!(p.server_id, Some(srv));
}

#[test]
fn encode_reply_roundtrips_all_options() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let yiaddr = Ipv4Addr::new(10, 0, 10, 42);
    let server_id = Ipv4Addr::new(10, 0, 10, 1);
    let mask = Ipv4Addr::new(255, 255, 255, 0);
    let gw = Ipv4Addr::new(10, 0, 10, 1);
    let giaddr = Ipv4Addr::new(10, 0, 20, 1);
    let rai = [1u8, 2, b'p', b'1'];
    let domain = DomainName::parse("home.arpa").unwrap();
    let opts = ReplyOptions {
        msg_type: MessageType::Ack,
        server_id,
        subnet_mask: Some(mask),
        router: Some(gw),
        dns_servers: &[server_id],
        ntp_servers: &[],
        domain_name: Some(&domain),
        mtu: Mtu::new(1500),
        lease_time: Some(3600),
        dnr: None,
        client_id: None,
        relay_agent_info: Some(&rai),
        giaddr,
    };
    let (raw, len) = super::encode_reply(0xdead_beef, FLAG_BROADCAST, mac, yiaddr, &opts);
    let p = super::decode(&raw[..len]).unwrap();
    assert_eq!(p.op, OP_BOOTREPLY);
    assert_eq!(p.xid, 0xdead_beef);
    assert_eq!(p.flags, FLAG_BROADCAST);
    assert_eq!(p.mac, mac);
    assert_eq!(p.yiaddr, yiaddr);
    assert_eq!(p.giaddr, giaddr);
    assert_eq!(p.msg_type, MessageType::Ack);
    assert_eq!(p.server_id, Some(server_id));
    assert_eq!(p.subnet_mask, Some(mask));
    assert_eq!(p.router, Some(gw));
    assert_eq!(p.mtu, Some(1500));
    assert_eq!(p.lease_time, Some(3600));
    assert_eq!(p.renewal_time, Some(1800));
    assert_eq!(p.rebinding_time, Some(3150));
    assert_eq!(p.relay_agent_info.unwrap().as_bytes(), &rai);
}

#[test]
fn famous_pathological_wire_cases_fail_closed() {
    // CVE-2024-3661 (TunnelVision): Option 121 classless static routes are ignored.
    let mut buf = [0u8; HEADER_LEN + 24];
    buf[0] = OP_BOOTREPLY;
    buf[1] = HTYPE_ETHERNET;
    buf[2] = HLEN_ETHERNET;
    buf[236..240].copy_from_slice(&MAGIC_COOKIE);
    buf[HEADER_LEN..HEADER_LEN + 11].copy_from_slice(&[
        OPT_MESSAGE_TYPE,
        1,
        MessageType::Ack as u8,
        121,
        5,
        1,
        0,
        10,
        0,
        0,
        OPT_END,
    ]);
    let pkt = super::decode(&buf).unwrap();
    assert_eq!(pkt.msg_type, MessageType::Ack);
    assert!(pkt.router.is_none());

    // RFC 3046 malformed Option 82 (truncated sub-option length 5 with only 2 bytes).
    let mut bad82 = [0u8; HEADER_LEN + 16];
    bad82[0] = OP_BOOTREQUEST;
    bad82[1] = HTYPE_ETHERNET;
    bad82[2] = HLEN_ETHERNET;
    buf[236..240].copy_from_slice(&MAGIC_COOKIE);
    bad82[236..240].copy_from_slice(&MAGIC_COOKIE);
    bad82[HEADER_LEN..HEADER_LEN + 10].copy_from_slice(&[
        OPT_MESSAGE_TYPE,
        1,
        MessageType::Discover as u8,
        OPT_RELAY_AGENT_INFO,
        4,
        1,
        5,
        b'a',
        b'b',
        OPT_END,
    ]);
    assert_eq!(
        super::decode(&bad82),
        Err(DecodeError::BadOptionLength {
            code: OPT_RELAY_AGENT_INFO,
            len: 4
        })
    );

    // parse_mac pathological inputs.
    assert_eq!(
        super::parse_mac("02:aa:BB:cc:dd:ee"),
        Ok([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
    );
    assert!(super::parse_mac("zz:00:00:00:00:00").is_err());
    assert!(super::parse_mac("02-00-00-00-00-01").is_err());
    assert!(super::parse_mac("02:00:00:00:00").is_err());
    assert!(super::parse_mac("").is_err());
}

#[test]
fn decodes_oversized_packets_above_576_bytes() {
    let mut buf = vec![0u8; HEADER_LEN];
    buf[0] = OP_BOOTREPLY;
    buf[1] = HTYPE_ETHERNET;
    buf[2] = HLEN_ETHERNET;
    buf[16..20].copy_from_slice(&[100, 64, 0, 42]);
    buf[236..240].copy_from_slice(&MAGIC_COOKIE);

    // Two 250-byte unknown vendor options push total packet size past MAX_PACKET_LEN (576).
    for _ in 0..2 {
        buf.push(43);
        buf.push(250);
        buf.extend_from_slice(&[0xaa; 250]);
    }
    buf.extend_from_slice(&[OPT_MESSAGE_TYPE, 1, MessageType::Ack as u8]);
    buf.extend_from_slice(&[OPT_SERVER_ID, 4, 100, 64, 0, 1]);
    buf.extend_from_slice(&[OPT_SUBNET_MASK, 4, 255, 255, 255, 0]);
    buf.extend_from_slice(&[OPT_LEASE_TIME, 4, 0, 0, 14, 16]);
    buf.push(OPT_END);
    assert!(buf.len() > MAX_PACKET_LEN);

    let pkt = super::decode(&buf).unwrap();
    assert_eq!(pkt.msg_type, MessageType::Ack);
    assert_eq!(pkt.yiaddr, Ipv4Addr::new(100, 64, 0, 42));
    assert_eq!(pkt.server_id, Some(Ipv4Addr::new(100, 64, 0, 1)));
    assert_eq!(pkt.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
    assert_eq!(pkt.lease_time, Some(3600));
}

#[test]
fn large_client_id_never_crowds_out_server_options_or_option82() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let yiaddr = Ipv4Addr::new(10, 0, 10, 42);
    let server_id = Ipv4Addr::new(10, 0, 10, 1);
    let mask = Ipv4Addr::new(255, 255, 255, 0);
    let dns = [server_id, Ipv4Addr::new(10, 0, 10, 2)];
    let ntp = [server_id];
    let domain = DomainName::parse("home.arpa").unwrap();
    let dnr = DnrOption::encode(1, &domain, &[server_id], &[]).unwrap();
    let big_cid = ClientId::from_bytes(&[0xff; 255]).unwrap();
    let rai = [1u8, 4, b'p', b'0', b'1', b'2'];

    let opts = ReplyOptions {
        client_id: Some(&big_cid),
        msg_type: MessageType::Ack,
        server_id,
        subnet_mask: Some(mask),
        router: Some(server_id),
        dns_servers: &dns,
        ntp_servers: &ntp,
        domain_name: Some(&domain),
        mtu: Mtu::new(1500),
        lease_time: Some(3600),
        dnr: Some(&dnr),
        relay_agent_info: Some(&rai),
        giaddr: Ipv4Addr::new(10, 0, 20, 1),
    };
    let (raw, len) = super::encode_reply(0x1122_3344, 0, mac, yiaddr, &opts);
    let slice = &raw[..len];
    for opt in [
        OPT_LEASE_TIME,
        OPT_SUBNET_MASK,
        OPT_ROUTER,
        OPT_DNS_SERVER,
        OPT_NTP_SERVER,
        OPT_DOMAIN_NAME,
        OPT_MTU,
        OPT_V4_DNR,
        OPT_RELAY_AGENT_INFO,
    ] {
        assert!(
            super::has_option(slice, opt),
            "missing critical option {opt}"
        );
    }
    let decoded = super::decode(slice).unwrap();
    assert_eq!(decoded.relay_agent_info.unwrap().as_bytes(), &rai);

    // Smaller ClientId alongside Option 82 fits and keeps Option 82 last before OPT_END.
    let small_cid = ClientId::from_bytes(&[1, 2, 3, 4, 5, 6, 7]).unwrap();
    let small_opts = ReplyOptions {
        client_id: Some(&small_cid),
        ..opts
    };
    let (sraw, slen) = super::encode_reply(0x1122_3344, 0, mac, yiaddr, &small_opts);
    let sdecoded = super::decode(&sraw[..slen]).unwrap();
    assert_eq!(sdecoded.client_id, Some(small_cid));
    assert_eq!(sdecoded.relay_agent_info.unwrap().as_bytes(), &rai);

    let mut i = HEADER_LEN;
    let mut last_code = None;
    while i < slen && sraw[i] != OPT_END {
        last_code = Some(sraw[i]);
        i += 2 + usize::from(sraw[i + 1]);
    }
    assert_eq!(last_code, Some(OPT_RELAY_AGENT_INFO));
}

#[test]
fn client_requests_emit_max_msg_size_and_unicast_mac_rejects_multicast_or_zero() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let id = ClientIdentity::default();
    let (disc, dlen) = super::encode_discover(1, mac, 0, &id, DEFAULT_CLIENT_PRL);
    assert!(super::has_option(&disc[..dlen], OPT_MAX_MSG_SIZE));
    let (req, rlen) = super::encode_request(
        1,
        mac,
        0,
        Ipv4Addr::UNSPECIFIED,
        None,
        None,
        &id,
        DEFAULT_CLIENT_PRL,
    );
    assert!(super::has_option(&req[..rlen], OPT_MAX_MSG_SIZE));

    assert_eq!(
        "02:aa:bb:cc:dd:ee".parse::<UnicastMac>().unwrap().get(),
        mac
    );
    assert_eq!(
        "00:00:00:00:00:00".parse::<UnicastMac>(),
        Err(InvalidUnicastMac::Zero)
    );
    assert_eq!(
        "ff:ff:ff:ff:ff:ff".parse::<UnicastMac>(),
        Err(InvalidUnicastMac::Multicast)
    );
    assert_eq!(
        "01:00:5e:00:00:01".parse::<UnicastMac>(),
        Err(InvalidUnicastMac::Multicast)
    );
    assert!(matches!(
        "not-a-mac".parse::<UnicastMac>(),
        Err(InvalidUnicastMac::Format(_))
    ));
}

#[test]
fn param_req_list_decoding_and_client_prl_selection() {
    assert!(ParamReqList::from_bytes(&[]).is_none());
    let prl = ParamReqList::from_bytes(DEFAULT_CLIENT_PRL).unwrap();
    assert!(!prl.contains(OPT_MTU));
    assert!(prl.contains(OPT_SUBNET_MASK));
    assert!(prl.contains(OPT_ROUTER));
    assert!(prl.contains(OPT_RENEWAL_TIME));
    assert!(prl.contains(OPT_REBINDING_TIME));

    let with_mtu = ParamReqList::from_bytes(CLIENT_PRL_WITH_MTU).unwrap();
    assert!(with_mtu.contains(OPT_MTU));
    assert_eq!(super::client_prl(false), DEFAULT_CLIENT_PRL);
    assert_eq!(super::client_prl(true), CLIENT_PRL_WITH_MTU);

    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let (disc, dlen) = super::encode_discover(
        7,
        mac,
        0,
        &ClientIdentity::default(),
        super::client_prl(true),
    );
    let decoded = super::decode(&disc[..dlen]).unwrap();
    assert_eq!(decoded.param_req_list, Some(with_mtu));

    // Duplicate Option 55 must be rejected.
    let mut dup = [0u8; HEADER_LEN + 10];
    dup[0] = OP_BOOTREQUEST;
    dup[1] = HTYPE_ETHERNET;
    dup[2] = HLEN_ETHERNET;
    dup[236..240].copy_from_slice(&MAGIC_COOKIE);
    dup[HEADER_LEN..HEADER_LEN + 10].copy_from_slice(&[
        OPT_MESSAGE_TYPE,
        1,
        1,
        OPT_PARAM_REQ_LIST,
        1,
        OPT_SUBNET_MASK,
        OPT_PARAM_REQ_LIST,
        1,
        OPT_ROUTER,
        OPT_END,
    ]);
    assert_eq!(
        super::decode(&dup),
        Err(DecodeError::DuplicateOption(OPT_PARAM_REQ_LIST))
    );
}

#[test]
fn client_overload_is_opt_in_and_checks_all_fields_together() {
    let mut raw = [0; HEADER_LEN + 7];
    raw[..3].copy_from_slice(&[OP_BOOTREPLY, HTYPE_ETHERNET, HLEN_ETHERNET]);
    raw[236..240].copy_from_slice(&MAGIC_COOKIE);
    raw[240..].copy_from_slice(&[53, 1, 5, 52, 1, 3, 255]);
    raw[108..115].copy_from_slice(&[6, 4, 192, 0, 2, 53, 255]);
    raw[44..50].copy_from_slice(&[15, 3, b'l', b'a', b'n', 255]);
    assert_eq!(super::decode(&raw), Err(DecodeError::OverloadForbidden));
    let (_, options) = super::decode_client(&raw, OptionOverload::Accept).unwrap();
    assert_eq!(options.domain, Some("lan"));
    assert_eq!(
        options.dns_servers().collect::<Vec<_>>(),
        [Ipv4Addr::new(192, 0, 2, 53)]
    );
    raw[44..51].copy_from_slice(&[6, 4, 192, 0, 2, 54, 255]);
    assert!(matches!(
        super::decode_client(&raw, OptionOverload::Accept),
        Err(DecodeError::DuplicateOption(6))
    ));
    raw[44..51].copy_from_slice(&[52, 1, 1, 255, 0, 0, 0]);
    assert!(super::decode_client(&raw, OptionOverload::Accept).is_err());
    raw[44..51].copy_from_slice(&[15, 3, b'l', 0, b'n', 255, 0]);
    assert!(matches!(
        super::decode_client(&raw, OptionOverload::Accept),
        Err(DecodeError::InvalidText(15))
    ));
    raw[44..51].copy_from_slice(&[6, 64, 0, 0, 0, 0, 0]);
    assert!(matches!(
        super::decode_client(&raw, OptionOverload::Accept),
        Err(DecodeError::TruncatedOption)
    ));
    raw[44..51].fill(0);
    assert!(super::decode_client(&raw, OptionOverload::Accept).is_err());
    raw[44] = 255;
    raw[0] = OP_BOOTREQUEST;
    assert!(super::decode_client(&raw, OptionOverload::Accept).is_err());
}

#[test]
fn no_static_route_option_can_supply_or_override_a_gateway() {
    let mut raw = vec![0; HEADER_LEN];
    raw[..3].copy_from_slice(&[OP_BOOTREPLY, HTYPE_ETHERNET, HLEN_ETHERNET]);
    raw[236..240].copy_from_slice(&MAGIC_COOKIE);
    raw.extend([
        53, 1, 5, 121, 5, 0, 192, 0, 2, 66, 33, 8, 0, 0, 0, 0, 192, 0, 2, 67,
    ]);
    for mtu in [false, true] {
        assert!(!super::client_prl(mtu).iter().any(|&n| n == 121 || n == 33));
    }
    for overload in [OptionOverload::Reject, OptionOverload::Accept] {
        let (packet, _) = super::decode_client(&raw, overload).unwrap();
        assert!(packet.router.is_none());
    }
    raw.extend([3, 4, 192, 0, 2, 1, 255]);
    assert_eq!(
        super::decode(&raw).unwrap().router,
        Some(Ipv4Addr::new(192, 0, 2, 1))
    );
}

#[test]
fn option_strings_reject_controls_and_duplicates() {
    let mut raw = vec![0; HEADER_LEN];
    raw[..3].copy_from_slice(&[OP_BOOTREPLY, HTYPE_ETHERNET, HLEN_ETHERNET]);
    raw[236..240].copy_from_slice(&MAGIC_COOKIE);
    raw.extend([53, 1, 5]);
    for code in [OPT_DOMAIN_NAME, OPT_HOSTNAME, OPT_VENDOR_CLASS] {
        for byte in [0, b'\r', b'\n', 127] {
            let mut bad = raw.clone();
            bad.extend([code, 1, byte, 255]);
            assert_eq!(super::decode(&bad), Err(DecodeError::InvalidText(code)));
        }
        let mut dup = raw.clone();
        dup.extend([code, 1, b'a', code, 1, b'b', 255]);
        assert_eq!(super::decode(&dup), Err(DecodeError::DuplicateOption(code)));
    }
}

/// The RFC 1035 and RFC 1123 label grammar, written independently of
/// `is_valid_ascii_domain_bytes`.
fn domain_grammar(s: &str, max_len: usize, allow_underscore: bool) -> bool {
    (1..=max_len).contains(&s.len())
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|c| {
                    c.is_ascii_alphanumeric() || c == b'-' || (allow_underscore && c == b'_')
                })
        })
}

/// Every string of up to five characters over the characters the parsers
/// distinguish: a hex letter, a non-hex letter, the label punctuation, a
/// space, control bytes and a non-ASCII character. Any other character
/// behaves like one of these.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn string_and_hex_parsers_match_their_grammars_exhaustively() {
    const CHARS: [char; 9] = ['a', 'g', '-', '_', '.', ' ', '\x01', '\x7f', '\u{e9}'];
    let mut s = String::new();
    for len in 0..=5u32 {
        for mut n in 0..CHARS.len().pow(len) {
            s.clear();
            for _ in 0..len {
                s.push(CHARS[n % CHARS.len()]);
                n /= CHARS.len();
            }
            assert_eq!(
                DomainName::parse(&s).is_some(),
                domain_grammar(&s, MAX_DOMAIN_NAME_LEN, true),
                "{s:?}"
            );
            assert_eq!(
                Hostname::parse(&s).is_some(),
                domain_grammar(&s, MAX_HOSTNAME_LEN, false),
                "{s:?}"
            );
            let printable = !s.is_empty() && s.bytes().all(|c| (0x20..=0x7e).contains(&c));
            assert_eq!(VendorClass::parse(&s).is_some(), printable, "{s:?}");
            let hex = s.len() >= 4
                && s.len().is_multiple_of(2)
                && s.bytes().all(|c| c.is_ascii_hexdigit());
            assert_eq!(ClientId::from_hex(&s).is_some(), hex, "{s:?}");
        }
    }
}

#[cfg(not(any(kani, miri)))]
proptest::proptest! {
    #[test]
    fn owned_and_borrowed_text_follow_the_same_grammar(
        text in proptest::prop_oneof!["[A-Za-z0-9_. -]{0,255}", ".{0,70}"],
    ) {
        let domain = domain_grammar(&text, 253, true);
        let host = domain_grammar(&text, 63, false);
        let vendor = (1..=64).contains(&text.len()) && text.bytes().all(|b| (32..=126).contains(&b));
        assert_eq!(DomainName::try_from(text.clone()).is_ok(), domain);
        assert_eq!(Hostname::try_from(text.clone()).is_ok(), host);
        assert_eq!(VendorClass::try_from(text.clone()).is_ok(), vendor);
        assert_eq!(text.parse::<DomainName>().is_ok(), domain);
        assert_eq!(text.parse::<Hostname>().is_ok(), host);
        assert_eq!(text.parse::<VendorClass>().is_ok(), vendor);
    }

    #[test]
    fn mac_text_and_bytes_distinguish_syntax_from_unicast_policy(
        mac in proptest::array::uniform6(proptest::num::u8::ANY),
    ) {
        let text = mac.map(|b| format!("{b:02X}")).join(":");
        assert_eq!(super::parse_mac(&text), Ok(mac));
        let expected = (mac != [0; 6] && mac[0] & 1 == 0).then_some(mac);
        assert_eq!(UnicastMac::new(mac).map(UnicastMac::get), expected);
        assert_eq!(text.parse::<UnicastMac>().ok().map(UnicastMac::get), expected);
    }
}

#[test]
fn string_and_hex_parsers_enforce_length_limits() {
    let label = "a".repeat(63);
    assert!(DomainName::parse(&format!("{label}.{label}.{label}.{}", "a".repeat(61))).is_some());
    assert!(DomainName::parse(&format!("{label}.{label}.{label}.{}", "a".repeat(62))).is_none());
    assert!(DomainName::parse(&format!("{label}a.b")).is_none());
    assert!(Hostname::parse(&label).is_some());
    assert!(Hostname::parse(&format!("{label}a")).is_none());
    assert!(VendorClass::parse(&"v".repeat(MAX_CLIENT_OPT_LEN)).is_some());
    assert!(VendorClass::parse(&"v".repeat(MAX_CLIENT_OPT_LEN + 1)).is_none());
    assert!(ClientId::from_hex(&"0f".repeat(255)).is_some());
    assert!(ClientId::from_hex(&"0f".repeat(256)).is_none());

    let id = ClientId::from_hex("00ff7A").unwrap();
    assert_eq!(id.as_bytes(), [0x00, 0xff, 0x7a]);
}

/// With the default identity, discover and request messages carry exactly
/// the message type, the addresses asked for, the parameter request list and
/// the maximum message size, then end: no hostname, vendor class or client
/// identifier.
#[test]
fn default_identity_requests_carry_exactly_the_expected_options() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let id = ClientIdentity::default();
    let requested = Ipv4Addr::new(192, 0, 2, 10);
    let server = Ipv4Addr::new(192, 0, 2, 1);
    let max_size = CLIENT_MAX_MSG_SIZE.to_be_bytes();
    let tail = |prl: &[u8]| {
        let mut out = vec![OPT_PARAM_REQ_LIST, u8::try_from(prl.len()).unwrap()];
        out.extend_from_slice(prl);
        out.extend_from_slice(&[OPT_MAX_MSG_SIZE, 2, max_size[0], max_size[1], OPT_END]);
        out
    };
    for request_mtu in [false, true] {
        let prl = super::client_prl(request_mtu);
        let (disc, dlen) = super::encode_discover(7, mac, 3, &id, prl);
        let mut expected = vec![OPT_MESSAGE_TYPE, 1, MessageType::Discover as u8];
        expected.extend(tail(prl));
        let (req, rlen) = super::encode_request(
            7,
            mac,
            3,
            Ipv4Addr::UNSPECIFIED,
            Some(requested),
            Some(server),
            &id,
            prl,
        );
        let mut expected_req = vec![
            OPT_MESSAGE_TYPE,
            1,
            MessageType::Request as u8,
            OPT_REQUESTED_IP,
            4,
        ];
        expected_req.extend_from_slice(&requested.octets());
        expected_req.extend_from_slice(&[OPT_SERVER_ID, 4]);
        expected_req.extend_from_slice(&server.octets());
        expected_req.extend(tail(prl));
        for ((packet, len), expected) in [((disc, dlen), expected), ((req, rlen), expected_req)] {
            assert_eq!(len, MIN_PACKET_LEN);
            let options = &packet[240..len];
            assert_eq!(&options[..expected.len()], expected.as_slice());
            assert!(options[expected.len()..].iter().all(|&b| b == 0));
            for code in [OPT_HOSTNAME, OPT_VENDOR_CLASS, OPT_CLIENT_ID] {
                assert!(!super::has_option(&packet[..len], code));
            }
        }
    }
}

/// Every byte value at every position of a MAC address: hex digits are
/// accepted (either case) where digits belong and only `:` between them,
/// and accepted text decodes to the bytes it spells. Only 17 bytes parse.
#[test]
fn mac_parser_accepts_exactly_colon_separated_hex() {
    let valid = *b"0A:1b:2C:3d:4E:5f";
    let decoded = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f];
    assert_eq!(super::parse_mac_bytes(&valid), Ok(decoded));
    for position in 0..valid.len() {
        let separator = position % 3 == 2;
        for byte in 0..=u8::MAX {
            let mut text = valid;
            text[position] = byte;
            let accepted = if separator {
                byte == b':'
            } else {
                byte.is_ascii_hexdigit()
            };
            let parsed = super::parse_mac_bytes(&text);
            assert_eq!(parsed.is_ok(), accepted, "{position} {byte:#04x}");
            if let Ok(mac) = parsed {
                let digit = char::from(byte).to_digit(16);
                let mut expected = decoded;
                if let Some(digit) = digit {
                    let nibble = u8::try_from(digit).unwrap();
                    let octet = &mut expected[position / 3];
                    *octet = if position % 3 == 0 {
                        (nibble << 4) | (*octet & 0x0f)
                    } else {
                        (*octet & 0xf0) | nibble
                    };
                }
                assert_eq!(mac, expected, "{position} {byte:#04x}");
            }
        }
    }
    for len in 0..=valid.len() + 1 {
        let text: Vec<u8> = valid.iter().copied().cycle().take(len).collect();
        assert_eq!(super::parse_mac_bytes(&text).is_ok(), len == valid.len());
    }
}

/// A request list holds exactly the codes it was built from, for every pair
/// of codes, and its length is limited to what option 55 can carry.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn request_lists_hold_exactly_their_codes() {
    for a in 0..=u8::MAX {
        for b in 0..=u8::MAX {
            let prl = ParamReqList::from_bytes(&[a, b]).unwrap();
            assert!(!prl.is_empty());
            for q in 0..=u8::MAX {
                assert_eq!(prl.contains(q), q == a || q == b, "{a} {b} {q}");
            }
        }
    }
    let max = usize::from(u8::MAX);
    assert!(ParamReqList::from_bytes(&vec![1; max]).is_some());
    assert!(ParamReqList::from_bytes(&vec![1; max + 1]).is_none());
}

#[test]
fn wan_requests_only_address_route_timers_and_explicit_options() {
    for mtu in [false, true] {
        for telemetry in [false, true] {
            let opts = WanOptions {
                mtu,
                resolver: telemetry,
            }
            .parameter_list();
            assert_eq!(opts.contains(&OPT_MTU), mtu);
            assert_eq!(opts.contains(&OPT_DNS_SERVER), telemetry);
            assert_eq!(opts.contains(&OPT_DOMAIN_NAME), telemetry);
            assert!(!opts.contains(&OPT_NTP_SERVER));
            assert_eq!(
                opts.len(),
                4 + usize::from(mtu) + 2 * usize::from(telemetry)
            );
        }
    }
}

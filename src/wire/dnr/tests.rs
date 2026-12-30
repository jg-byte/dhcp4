// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use super::{DnrOption, MAX_OPTION_LEN};
use crate::wire::DomainName;

#[test]
fn encodes_valid_rfc9463_dnr_and_rejects_bad_adn() {
    let buf =
        super::encode_dnr_option(1, "dns.home.arpa", &[Ipv4Addr::new(10, 0, 10, 1)], &[]).unwrap();
    let data_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    assert_eq!(data_len + 2, buf.len());
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 1);
    assert_eq!(buf[4], 15); // \x03dns\x04home\x04arpa\x00
    assert_eq!(&buf[5..20], b"\x03dns\x04home\x04arpa\x00");
    assert_eq!(buf[20], 4);
    assert_eq!(&buf[21..25], &[10, 0, 10, 1]);

    assert!(super::encode_dnr_option(1, "", &[Ipv4Addr::new(10, 0, 10, 1)], &[]).is_none());
    assert!(
        super::encode_dnr_option(1, "bad..name", &[Ipv4Addr::new(10, 0, 10, 1)], &[]).is_none()
    );
    assert!(
        super::encode_dnr_option(1, "-bad.home.arpa", &[Ipv4Addr::new(10, 0, 10, 1)], &[])
            .is_none()
    );
    assert!(super::encode_dnr_option(1, "dns.home.arpa", &[], &[]).is_none());

    let adn = DomainName::parse("dns.home.arpa").unwrap();
    let opt = DnrOption::encode(1, &adn, &[Ipv4Addr::new(10, 0, 10, 1)], &[]).unwrap();
    assert_eq!(opt.as_bytes(), buf.as_slice());
}

#[test]
fn labels_and_the_whole_option_stop_at_their_length_limits() {
    const MAX_LABEL_LEN: usize = 63;
    let addr = [Ipv4Addr::new(10, 0, 10, 1)];
    let encode =
        |name: &str, svc_params: &[u8]| super::encode_dnr_option(1, name, &addr, svc_params);

    assert!(encode(&"a".repeat(MAX_LABEL_LEN), &[]).is_some());
    assert!(encode(&"a".repeat(MAX_LABEL_LEN + 1), &[]).is_none());

    let room = MAX_OPTION_LEN - encode("a", &[]).unwrap().len();
    let params = [0; MAX_OPTION_LEN];
    assert_eq!(encode("a", &params[..room]).unwrap().len(), MAX_OPTION_LEN);
    assert!(encode("a", &params[..=room]).is_none());
}

// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn encodes_valid_rfc9463_dnr_and_rejects_bad_adn() {
    let buf = encode_dnr_option(1, "dns.home.arpa", &[Ipv4Addr::new(10, 0, 10, 1)], &[]).unwrap();
    let data_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    assert_eq!(data_len + 2, buf.len());
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 1);
    assert_eq!(buf[4], 15); // \x03dns\x04home\x04arpa\x00
    assert_eq!(&buf[5..20], b"\x03dns\x04home\x04arpa\x00");
    assert_eq!(buf[20], 4);
    assert_eq!(&buf[21..25], &[10, 0, 10, 1]);

    assert!(encode_dnr_option(1, "", &[Ipv4Addr::new(10, 0, 10, 1)], &[]).is_none());
    assert!(encode_dnr_option(1, "bad..name", &[Ipv4Addr::new(10, 0, 10, 1)], &[]).is_none());
    assert!(encode_dnr_option(1, "-bad.home.arpa", &[Ipv4Addr::new(10, 0, 10, 1)], &[]).is_none());
    assert!(encode_dnr_option(1, "dns.home.arpa", &[], &[]).is_none());

    let adn = crate::wire::DomainName::parse("dns.home.arpa").unwrap();
    let opt = DnrOption::encode(1, &adn, &[Ipv4Addr::new(10, 0, 10, 1)], &[]).unwrap();
    assert_eq!(opt.as_bytes(), buf.as_slice());
}

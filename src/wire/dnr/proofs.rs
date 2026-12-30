// SPDX-License-Identifier: GPL-3.0-only

//! Kani proof harnesses for the `dnr` module.

use std::net::Ipv4Addr;

use super::{MAX_OPTION_LEN, write_dnr_option};

/// For names of up to five bytes, one address and no service parameters, the
/// encoder never panics, and accepted names give exact length fields, the
/// priority, a null-terminated name and the address. Unit tests check the label
/// and option length limits.
#[kani::proof]
#[kani::unwind(8)]
fn dnr_encode_respects_rfc9463_lengths_and_never_panics() {
    let priority: u16 = kani::any();
    let ip = Ipv4Addr::from(kani::any::<[u8; 4]>());
    let raw: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());

    let mut buf = [0u8; 20];
    let res = write_dnr_option(priority, &raw[..len], &[ip], &[], &mut buf);
    kani::cover!(
        res.is_some(),
        "valid ADN produces RFC 9463 Option 162 payload"
    );
    kani::cover!(res.is_none(), "invalid ADN is rejected");
    if let Some(out_len) = res {
        assert!(out_len <= MAX_OPTION_LEN);
        assert!(out_len >= 10);
        let data_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
        assert_eq!(data_len + 2, out_len);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), priority);
        let adn_len = usize::from(buf[4]);
        assert!(adn_len >= 2 && 5 + adn_len < out_len);
        assert_eq!(buf[5 + adn_len - 1], 0); // DNS root terminator
        assert_eq!(out_len, 10 + adn_len);
        assert_eq!(&buf[6 + adn_len..out_len], &ip.octets());
        assert_eq!(buf[5 + adn_len], 4); // 1 IPv4 address = 4 bytes
    }
}

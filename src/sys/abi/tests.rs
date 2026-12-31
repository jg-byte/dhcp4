// SPDX-License-Identifier: GPL-3.0-only

use std::io;

#[test]
fn only_zero_denotes_an_unbound_interface() {
    for raw in [i32::MIN, -1] {
        assert_eq!(
            super::decode_ifindex(raw).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    assert_eq!(super::decode_ifindex(0).expect("unbound socket"), None);
    for raw in [1, i32::MAX] {
        let index = super::decode_ifindex(raw)
            .expect("valid interface index")
            .expect("bound socket");
        assert_eq!(index.as_i32(), raw);
    }
}

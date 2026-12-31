// SPDX-License-Identifier: GPL-3.0-only

use std::io;

#[test]
fn packet_address_requires_the_exact_reported_length() {
    use std::mem;

    let mut address = super::empty_packet_address();
    address.sll_family = libc::sa_family_t::try_from(libc::AF_PACKET).expect("AF_PACKET");
    address.sll_addr = [2, 1, 2, 3, 4, 5, 6, 7];
    let header = mem::offset_of!(libc::sockaddr_ll, sll_addr);
    for length in 0..=u8::MAX {
        address.sll_halen = length;
        let written = header + usize::from(length);
        for invalid in [written - 1, written + 1] {
            let error = super::decode_packet_name(&address, invalid).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        let result = super::decode_packet_name(&address, written);
        if usize::from(length) > address.sll_addr.len() {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            continue;
        }
        let name = result.expect("complete address");
        assert_eq!(name.mac, (length == 6).then_some([2, 1, 2, 3, 4, 5]));
    }
}

// SPDX-License-Identifier: GPL-3.0-only

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use super::{ArpSocket, UDP_RX_BUF_LEN};
use crate::wire::RX_BUF_LEN;

#[test]
fn udp_ingress_rejects_truncation_empty_datagrams_and_wrong_source_port() {
    let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let tx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dst = rx.local_addr().unwrap();
    let source_port = tx.local_addr().unwrap().port();
    let mut buffer = [0u8; UDP_RX_BUF_LEN];

    for len in [0, RX_BUF_LEN, UDP_RX_BUF_LEN, UDP_RX_BUF_LEN + 16] {
        tx.send_to(&vec![0; len], dst).unwrap();
        let payload = super::recv_dhcp_udp(&rx, &mut buffer, Some(source_port)).unwrap();
        assert_eq!(
            payload.map(|(bytes, from)| (bytes.len(), from.port())),
            (len == RX_BUF_LEN).then_some((len, source_port))
        );
    }
    tx.send_to(&[1], dst).unwrap();
    assert!(
        super::recv_dhcp_udp(&rx, &mut buffer, Some(0))
            .unwrap()
            .is_none()
    );
    tx.send_to(&[1], dst).unwrap();
    assert_eq!(
        super::recv_dhcp_udp(&rx, &mut buffer, None).unwrap(),
        Some((&[1][..], tx.local_addr().unwrap()))
    );
}

/// Owned, never shared: it may move to the thread that serves it.
#[test]
fn arp_sockets_can_move_between_threads() {
    fn assert_send<T: Send>() {}
    assert_send::<ArpSocket>();
}

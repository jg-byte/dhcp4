// SPDX-License-Identifier: GPL-3.0-only

//! Two raw IPv4 datagrams from the same DHCP acquisition. The first byte
//! models two kernel checksum-status flags, followed by a big-endian u16
//! giving the length of the first frame. All remaining bytes form frame two.
#![no_main]

use std::time::Duration;

use dhcp4::client::{
    BootTime, ClientConfig, ClientRequest, InstallPolicy, Phase, Received, Session, Timer,
    TimerInput, TransactionId,
};
use dhcp4::lease::Ipv4Cidr;
use dhcp4::raw::{internet_checksum, with_checksum_status};
use dhcp4::wire::{DHCP_CLIENT_PORT, MessageType, OP_BOOTREPLY, decode};
use libfuzzer_sys::fuzz_target;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const XID: u32 = 0x12345678;

// Reconstruct the declared boundaries from the wire for every accepted frame.
fn check_payload(frame: &[u8], payload: &[u8], partial: bool) {
    assert_eq!(frame[0] >> 4, 4);
    assert_eq!(frame[9], 17);
    assert_eq!(u16::from_be_bytes([frame[6], frame[7]]) & 0x3fff, 0);
    let ihl = usize::from(frame[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
    assert!(ihl >= 20 && total <= frame.len());
    assert_eq!(internet_checksum(&frame[..ihl]), 0);
    let udp = &frame[ihl..total];
    assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), DHCP_CLIENT_PORT);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    assert_eq!(udp_len, udp.len());
    assert!(core::ptr::eq(payload, &udp[8..udp_len]));
    if !partial && udp[6..8] != [0, 0] {
        let mut datagram = frame[12..20].to_vec();
        datagram.extend_from_slice(&[0, 17, udp[4], udp[5]]);
        datagram.extend_from_slice(&udp[..udp_len]);
        assert_eq!(internet_checksum(&datagram), 0);
    }
}

fn receive(input: &[u8]) -> Option<Phase> {
    let [flags, hi, lo, data @ ..] = input else {
        return None;
    };
    let split = usize::from(u16::from_be_bytes([*hi, *lo])).min(data.len());
    let (first, second) = data.split_at(split);
    let denied = [Ipv4Cidr::new([10, 0, 0, 0].into(), 8).unwrap()];
    let cfg = ClientConfig::new(MAC).with_deny_cidrs(&denied);
    let mut client = Session::new(cfg, None, InstallPolicy::default());
    let now = BootTime(Duration::ZERO);
    let timer = client
        .on_timer(now, TimerInput::RETRY, |_| {
            Ok::<_, ()>(TransactionId::new(XID))
        })
        .unwrap();
    assert!(matches!(timer, Timer::Send(_)));
    assert_eq!(client.phase(), Phase::Selecting);
    for (frame, partial) in [(first, flags & 1 != 0), (second, flags & 2 != 0)] {
        let Some(payload) = with_checksum_status(frame, DHCP_CLIENT_PORT, partial) else {
            continue;
        };
        check_payload(frame, payload, partial);
        let Ok(packet) = decode(payload) else {
            continue;
        };
        let before = (client.phase(), client.offer(), client.transaction_id());
        let action = client.on_packet(&packet, now);
        if !matches!(action, Received::Wait) {
            assert_eq!(packet.op, OP_BOOTREPLY);
            assert_eq!(packet.mac, MAC);
            assert_eq!(packet.xid, XID);
        }
        match action {
            Received::Wait => {
                assert_eq!(
                    (client.phase(), client.offer(), client.transaction_id()),
                    before
                );
            }
            Received::Send(tx) => {
                assert_eq!(before.0, Phase::Selecting);
                assert_eq!(packet.msg_type, MessageType::Offer);
                assert_eq!(client.phase(), Phase::Requesting);
                let ClientRequest::Request { offer, .. } = tx.request else {
                    panic!("expected request");
                };
                assert_eq!(client.offer(), Some(offer));
                assert_eq!(offer.ip.get(), packet.yiaddr);
                assert_eq!(Some(offer.server_id.get()), packet.server_id);
                assert!(!denied[0].contains(offer.ip.get()));
            }
            Received::Apply(pending) => {
                assert_eq!(before.0, Phase::Requesting);
                let offer = before.1.unwrap();
                let lease = pending.lease();
                assert_eq!(packet.msg_type, MessageType::Ack);
                assert_eq!(lease.ip, offer.ip);
                assert_eq!(lease.ip.get(), packet.yiaddr);
                assert_eq!(lease.server_id, offer.server_id);
                assert_eq!(Some(lease.server_id.get()), packet.server_id);
                assert!(!denied[0].contains(lease.ip.get()));
                pending
                    .install(now, |_, _| Ok::<_, ()>(true))
                    .unwrap()
                    .unwrap();
                assert_eq!(client.phase(), Phase::Bound);
                assert_eq!(client.live_lease(now), Some(lease));
            }
            Received::Deconfigure(old) => {
                assert!(old.is_none());
                assert_eq!(before.0, Phase::Requesting);
                assert_eq!(packet.msg_type, MessageType::Nak);
                assert_eq!(Some(before.1.unwrap().server_id.get()), packet.server_id);
                assert_eq!(client.phase(), Phase::Init);
            }
        }
    }
    Some(client.phase())
}

fuzz_target!(
    init: {
        let bound = receive(include_bytes!("../seeds/wan_receive/offer-ack"));
        assert_eq!(bound, Some(Phase::Bound));
        let reset = receive(include_bytes!("../seeds/wan_receive/offer-nak-options-partial"));
        assert_eq!(reset, Some(Phase::Init));
    },
    |input: &[u8]| {
        receive(input);
    }
);

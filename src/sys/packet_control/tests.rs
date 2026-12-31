// SPDX-License-Identifier: GPL-3.0-only

use std::io;

use super::PacketControl;

#[test]
fn checksum_offload_requires_a_complete_packet_and_control_message() {
    let mut control = PacketControl::empty();
    let len = PacketControl::LENGTH;
    let space = size_of::<PacketControl>();
    assert!(!control.checksum_pending(0, 0).unwrap());
    control.header.cmsg_level = libc::SOL_PACKET;
    control.header.cmsg_type = libc::PACKET_AUXDATA;
    #[allow(clippy::useless_conversion)]
    {
        control.header.cmsg_len = len.try_into().unwrap();
    }
    assert!(!control.checksum_pending(0, space).unwrap());
    control.data.tp_status = libc::TP_STATUS_CSUMNOTREADY;
    assert!(control.checksum_pending(0, space).unwrap());
    assert!(control.checksum_pending(0, len).unwrap());
    assert_eq!(
        control
            .checksum_pending(libc::MSG_TRUNC, space)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(!control.checksum_pending(libc::MSG_CTRUNC, space).unwrap());
    assert!(!control.checksum_pending(0, len - 1).unwrap());
    assert!(!control.checksum_pending(0, space + 1).unwrap());
    control.header.cmsg_len -= 1;
    assert!(!control.checksum_pending(0, space).unwrap());
    control.header.cmsg_len += 1;
    control.header.cmsg_level = libc::SOL_SOCKET;
    assert!(!control.checksum_pending(0, space).unwrap());
    control.header.cmsg_level = libc::SOL_PACKET;
    control.header.cmsg_type = 0;
    assert!(!control.checksum_pending(0, space).unwrap());
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support recvmsg")]
fn packet_receive_discards_truncated_payload_before_reading_auxdata() {
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;

    let (sender, receiver) = UnixDatagram::pair().unwrap();
    let mut buffer = [0u8; 4];
    sender.send(&[1; 5]).unwrap();
    let error = super::recv_packet(receiver.as_fd(), &mut buffer).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    for payload in [&[2; 3][..], &[3; 4]] {
        sender.send(payload).expect("send complete packet");
        let packet = super::recv_packet(receiver.as_fd(), &mut buffer).expect("complete packet");
        assert_eq!(packet.bytes, payload);
        assert!(!packet.checksum_pending);
    }
}

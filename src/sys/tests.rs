// SPDX-License-Identifier: GPL-3.0-only

use std::io;

use rustix::process::Uid;

use super::{INVALID_CREDENTIALS, PacketControl, Renewals, Shutdown, SignalFd};

#[test]
#[cfg_attr(miri, ignore = "Miri does not support SO_BINDTOIFINDEX")]
fn socket_option_preserves_errno_for_a_pipe() {
    use std::os::fd::AsFd;

    let (reader, _writer) = io::pipe().expect("create pipe");
    let error = super::bound_ifindex(reader.as_fd()).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOTSOCK));
}

#[test]
fn filter_length_must_fit_the_kernel_header_before_installation() {
    use crate::raw::ARP_FILTER;

    let oversized = vec![ARP_FILTER[0]; usize::from(u16::MAX) + 1];
    let result = super::with_filter_program(&oversized, |_| {
        panic!("a truncated instruction count reached the installer")
    });
    assert!(result.is_err());
}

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

#[test]
fn credentials_require_all_three_fields_even_for_root() {
    // A peer outside the receiver's PID namespace can legitimately report all zeros.
    let root = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    assert_eq!(
        super::credential_uid(root).expect("complete credentials"),
        Uid::ROOT
    );
    for cred in [
        INVALID_CREDENTIALS,
        libc::ucred {
            pid: INVALID_CREDENTIALS.pid,
            ..root
        },
        libc::ucred {
            uid: INVALID_CREDENTIALS.uid,
            ..root
        },
        libc::ucred {
            gid: INVALID_CREDENTIALS.gid,
            ..root
        },
    ] {
        assert_eq!(
            super::credential_uid(cred).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn unconnected_socket_has_no_peer_uid() {
    use std::os::fd::AsFd;

    use rustix::net::{self, AddressFamily, SocketType};

    let fd = net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
    let error = super::peer_uid(fd.as_fd()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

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

fn blocked(signal: i32) -> bool {
    let mut mask = super::signal_set(&[]).expect("empty signal mask");
    assert_eq!(
        // SAFETY: A null input queries only this thread and mask is writable.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &raw mut mask) },
        0
    );
    // SAFETY: The query populated mask and callers pass valid signal numbers.
    unsafe { libc::sigismember(&raw const mask, signal) == 1 }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support pthread_sigmask")]
fn invalid_mask_operation_preserves_the_pthread_error() {
    let mask = super::signal_set(&[]).expect("empty signal mask");
    let Err(error) = super::change_mask(-1, &mask) else {
        panic!("pthread_sigmask accepted an invalid operation");
    };
    assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support pthread_sigmask and signalfd")]
fn shutdown_preserves_a_previously_blocked_signal() {
    let signals = [libc::SIGINT, libc::SIGTERM];
    let before = signals.map(blocked);
    let outer = SignalFd::watch(&[libc::SIGINT]).expect("block SIGINT");
    let shutdown = Shutdown::try_new().expect("watch both shutdown signals");
    assert_eq!(signals.map(blocked), [true, true]);

    drop(shutdown);
    assert_eq!(signals.map(blocked), [true, before[1]]);
    drop(outer);
    assert_eq!(signals.map(blocked), before);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support pthread_sigmask and signalfd")]
fn shutdown_is_pollable_until_cleanup_then_restores_the_mask() {
    let before = [libc::SIGINT, libc::SIGTERM].map(blocked);
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let stop = Shutdown::try_new().unwrap();
        assert!(!stop.requested());
        assert!(blocked(signal));
        assert!(
            rustix::io::fcntl_getfd(&stop)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
        // SAFETY: raise targets this thread only, with the signal blocked.
        assert_eq!(unsafe { libc::raise(signal) }, 0);
        assert!(stop.requested());
        assert!(stop.requested());
        drop(stop);
        assert_eq!([libc::SIGINT, libc::SIGTERM].map(blocked), before);
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support pthread_sigmask and signalfd")]
fn client_renewals_are_consumed_independently_of_shutdown() {
    let signals = [libc::SIGINT, libc::SIGTERM, libc::SIGUSR1];
    let before = signals.map(blocked);
    let stop = Shutdown::try_new().unwrap();
    let renewals = Renewals::try_new().unwrap();
    assert!(signals.into_iter().all(blocked));
    for signal in [libc::SIGUSR1, libc::SIGUSR1, libc::SIGTERM] {
        // SAFETY: raise targets only this thread, which blocks these signals.
        assert_eq!(unsafe { libc::raise(signal) }, 0);
    }
    assert!(renewals.take().unwrap());
    assert!(!renewals.take().unwrap());
    assert!(stop.requested());
    drop(stop);
    assert!(blocked(libc::SIGUSR1));
    drop(renewals);
    assert_eq!(signals.map(blocked), before);
}

/// The saved mask belongs to the thread that created [`Shutdown`], so it must
/// not move to, or be shared with, another thread. This fails to compile (the
/// call is ambiguous) if `Shutdown` becomes `Send` or `Sync`.
#[test]
fn shutdown_stays_on_the_thread_that_created_it() {
    trait AmbiguousIf<Marker> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIf<()> for T {}
    struct IsSend;
    struct IsSync;
    impl<T: ?Sized + Send> AmbiguousIf<IsSend> for T {}
    impl<T: ?Sized + Sync> AmbiguousIf<IsSync> for T {}
    <Shutdown as AmbiguousIf<_>>::check();
}

// SPDX-License-Identifier: GPL-3.0-only

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use super::{Channel, Received, ReceivedMessage};

#[test]
fn channels_can_move_between_threads() {
    fn is_send<T: Send>() {}
    is_send::<Channel>();
}

fn pair(kind: SocketType) -> (OwnedFd, OwnedFd) {
    net::socketpair(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None).unwrap()
}

fn channels() -> (Channel, Channel) {
    let (a, b) = pair(SocketType::SEQPACKET);
    (
        super::adopt_channel(a).unwrap(),
        super::adopt_channel(b).unwrap(),
    )
}

fn refusal(fd: OwnedFd) -> String {
    let err = super::adopt_channel(fd).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    err.to_string()
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn messages_cross_whole_and_nothing_blocks() {
    let (a, b) = channels();
    let mut buf = [0; 8];
    assert_eq!(
        b.recv(&mut buf).unwrap(),
        None,
        "an empty channel blocked or read"
    );
    assert!(a.send(b"probe").unwrap());
    assert!(a.send(b"cancel").unwrap());
    assert_eq!(b.recv(&mut buf).unwrap(), Some(Received::Message(5)));
    assert_eq!(&buf[..5], b"probe");
    assert_eq!(b.recv(&mut buf).unwrap(), Some(Received::Message(6)));
    assert_eq!(&buf[..6], b"cancel");
    assert_eq!(b.recv(&mut buf).unwrap(), None);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn oversized_messages_are_discarded_whole() {
    let (a, b) = channels();
    let mut buf = [0; 4];
    assert!(a.send(b"too long").unwrap());
    assert!(a.send(b"ok").unwrap());
    assert_eq!(b.recv(&mut buf).unwrap(), Some(Received::Oversized));
    assert_eq!(b.recv(&mut buf).unwrap(), Some(Received::Message(2)));
    assert_eq!(&buf[..2], b"ok");
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn a_full_channel_refuses_instead_of_blocking() {
    let (a, _b) = channels();
    let message = [0; 40];
    let mut sent = 0;
    while a.send(&message).unwrap() {
        sent += 1;
        assert!(sent < 1_000_000, "the channel never filled");
    }
    assert!(sent > 0);
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn a_closed_peer_is_reported() {
    let (a, b) = channels();
    assert!(a.send(b"last").unwrap());
    drop(a);
    let mut buf = [0; 8];
    assert_eq!(b.recv(&mut buf).unwrap(), Some(Received::Message(4)));
    assert_eq!(b.recv(&mut buf).unwrap(), Some(Received::Closed));
    assert!(b.send(b"anyone?").is_err(), "sent to a closed peer");
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn only_connected_unix_message_sockets_are_adopted() {
    let udp = net::socket(AddressFamily::INET, SocketType::DGRAM, None).unwrap();
    assert_eq!(refusal(udp), "not a Unix (AF_UNIX) socket");
    let file = OwnedFd::from(File::open("/dev/null").unwrap());
    assert_eq!(refusal(file), "not a socket");
    let (stream, _) = pair(SocketType::STREAM);
    assert_eq!(refusal(stream), "not a message (SOCK_SEQPACKET) socket");
    let (datagram, _) = pair(SocketType::DGRAM);
    assert_eq!(refusal(datagram), "not a message (SOCK_SEQPACKET) socket");
    let lone = net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
    assert_eq!(refusal(lone), "not connected to a peer");
}

/// A listening message socket at a fresh path, and the path.
fn listening() -> (OwnedFd, PathBuf) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!(
        "dhcp4-seqpacket-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let fd = net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
    rustix::net::bind(&fd, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    rustix::net::listen(&fd, 4).unwrap();
    (fd, path)
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn named_helper_channel_requires_the_configured_listener_and_attaches_credentials() {
    let (fd, path) = listening();
    assert!(super::adopt_listener_at(fd, &path.with_extension("wrong")).is_err());
    std::fs::remove_file(path).unwrap();
    let (fd, path) = listening();
    let listener = super::adopt_listener_at(fd, &path).unwrap();
    let channel = super::connect_nonblocking_crediting(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    let peer = listener.accept().unwrap().unwrap();
    let mut buf = [0; 10];
    assert_eq!(channel.recv_with_sender(&mut buf).unwrap(), None);
    for _ in 0..2 {
        assert!(peer.channel.send(b"probe").unwrap());
        let uid = rustix::process::getuid().as_raw();
        assert_eq!(
            channel.recv_with_sender(&mut buf).unwrap(),
            Some(ReceivedMessage {
                status: Received::Message(5),
                sender_uid: Some(uid),
            })
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn listeners_accept_connections_with_their_peers_user() {
    let (fd, path) = listening();
    let listener = super::adopt_listener(fd).unwrap();
    assert!(
        listener.accept().unwrap().is_none(),
        "accept blocked or invented a peer"
    );
    let client = super::connect_path(&path, Duration::from_secs(5)).unwrap();
    let peer = listener.accept().unwrap().unwrap();
    assert_eq!(peer.uid, rustix::process::geteuid().as_raw());
    assert!(client.send(b"status").unwrap());
    let mut buf = [0; 16];
    assert_eq!(
        peer.channel.recv(&mut buf).unwrap(),
        Some(Received::Message(6))
    );
    assert!(peer.channel.send(b"ok").unwrap());
    assert_eq!(client.recv(&mut buf).unwrap(), Some(Received::Message(2)));
    std::fs::remove_file(path).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn only_listening_unix_message_sockets_are_adopted_as_listeners() {
    let refused = |fd| super::adopt_listener(fd).unwrap_err().to_string();
    let (stream, _) = pair(SocketType::STREAM);
    assert_eq!(refused(stream), "not a message (SOCK_SEQPACKET) socket");
    let (connected, _) = pair(SocketType::SEQPACKET);
    assert_eq!(refused(connected), "not listening for connections");
    let udp = net::socket(AddressFamily::INET, SocketType::DGRAM, None).unwrap();
    assert_eq!(refused(udp), "not a Unix (AF_UNIX) socket");
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn credentials_are_kernel_supplied_and_preserve_message_boundaries() {
    use std::os::fd::AsFd;
    let (a, b) = channels();
    assert_eq!(
        crate::sys::peer_uid(b.as_fd()).expect("connected socket pair"),
        rustix::process::geteuid()
    );
    let uid = rustix::process::getuid().as_raw();
    let mut buf = [0; 3];
    assert_eq!(b.recv_with_sender(&mut buf).unwrap(), None);
    assert!(a.send(b"123").unwrap());
    assert_eq!(
        b.recv_with_sender(&mut buf).unwrap(),
        Some(ReceivedMessage {
            status: Received::Message(3),
            sender_uid: None,
        })
    );
    rustix::net::sockopt::set_socket_passcred(b.as_fd(), true).unwrap();
    assert!(a.send(b"1234").unwrap());
    assert_eq!(
        b.recv_with_sender(&mut buf).unwrap(),
        Some(ReceivedMessage {
            status: Received::Oversized,
            sender_uid: Some(uid),
        })
    );
    assert!(a.send(b"xyz").unwrap());
    assert_eq!(
        b.recv_with_sender(&mut buf).unwrap(),
        Some(ReceivedMessage {
            status: Received::Message(3),
            sender_uid: Some(uid),
        })
    );
    assert_eq!(&buf, b"xyz");
    drop(a);
    assert_eq!(
        b.recv_with_sender(&mut buf).unwrap(),
        Some(ReceivedMessage {
            status: Received::Closed,
            sender_uid: None,
        })
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Unix SOCK_SEQPACKET")]
fn unexpected_descriptors_are_rejected_and_closed_even_on_truncation() {
    use std::mem::MaybeUninit;
    use std::os::fd::AsFd;

    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};

    // A complete credential must not hide truncated descriptor data.
    for (count, pass_credentials) in [(1, false), (16, false), (1, true)] {
        let (tx, rx) = channels();
        rustix::net::sockopt::set_socket_passcred(&rx, pass_credentials).unwrap();
        let (offered, peer) = channels();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(16))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = vec![offered.as_fd(); count];
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        let msg = [io::IoSlice::new(b"x")];
        net::sendmsg(&tx, &msg, &mut control, SendFlags::empty()).unwrap();
        drop(offered);
        let err = rx.recv_with_sender(&mut [0]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // EOF is observable only after the last copy of the socket has closed.
        assert_eq!(peer.recv(&mut [0]).unwrap(), Some(Received::Closed));
        let sender_uid = pass_credentials.then(|| rustix::process::getuid().as_raw());
        assert!(tx.send(b"ok").unwrap());
        assert_eq!(
            rx.recv_with_sender(&mut [0; 2]).unwrap(),
            Some(ReceivedMessage {
                status: Received::Message(2),
                sender_uid,
            })
        );
    }
}

// SPDX-License-Identifier: GPL-3.0-only

use std::io;

use rustix::process::Uid;

use super::INVALID_CREDENTIALS;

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

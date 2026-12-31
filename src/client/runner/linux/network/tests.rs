// SPDX-License-Identifier: GPL-3.0-only

use std::io;

use super::Network;
use crate::config::{ClientOptions, NetHelper};
use crate::netlink::IfIndex;

#[test]
fn programmatic_settings_cannot_bypass_helper_identity_checks() {
    let mut options = ClientOptions::new("wan".parse().expect("valid interface name"));
    let uid = rustix::process::getuid().as_raw();
    let ifindex = IfIndex::new(1).expect("nonzero index");
    for helper_uid in [uid, 0, u32::MAX] {
        options.net_helper = Some(NetHelper {
            socket: "/run/dhcp4net-test.sock".into(),
            client_uid: uid,
            helper_uid,
        });
        let Err(error) = Network::open(&options, ifindex, None) else {
            panic!("accepted an invalid helper identity");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn helper_connection_keeps_the_error_kind_and_socket_path() {
    let mut options = ClientOptions::new("wan".parse().expect("valid interface name"));
    let uid = rustix::process::getuid().as_raw();
    options.net_helper = Some(NetHelper {
        socket: "/run/dhcp4net-test.sock".into(),
        client_uid: uid.wrapping_add(1),
        helper_uid: uid,
    });
    let ifindex = IfIndex::new(1).expect("nonzero index");
    let Err(error) = Network::open(&options, ifindex, None) else {
        panic!("the helper must reject a different client UID");
    };
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("/run/dhcp4net-test.sock"));
}

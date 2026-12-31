// SPDX-License-Identifier: GPL-3.0-only

use std::os::fd::AsFd;

use rustix::net::{self, AddressFamily, SocketType};

use crate::raw::{ARP_FILTER, DHCP_CLIENT_FILTER};
use crate::sys;

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Linux socket filters")]
fn only_the_expected_locked_filter_is_accepted() {
    let socket = net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("UDP socket");
    let fd = socket.as_fd();
    assert!(super::check_locked_filter(fd, &ARP_FILTER).is_err());
    sys::attach_filter(fd, &ARP_FILTER).expect("attach ARP filter");
    assert!(super::check_locked_filter(fd, &ARP_FILTER).is_err());
    sys::lock_filter(fd).expect("lock ARP filter");
    super::check_locked_filter(fd, &ARP_FILTER).expect("matching locked filter");
    assert!(super::check_locked_filter(fd, &DHCP_CLIENT_FILTER).is_err());
}

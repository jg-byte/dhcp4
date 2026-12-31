// SPDX-License-Identifier: GPL-3.0-only

use std::os::fd::AsFd;

use rustix::net::{self, AddressFamily, SocketType};

use crate::raw::{ARP_FILTER, DHCP_CLIENT_FILTER};
use crate::sys;

#[test]
#[cfg_attr(miri, ignore = "Miri does not support Linux socket filters")]
fn only_the_expected_locked_filter_is_accepted() {
    let fd = net::socket(AddressFamily::INET, SocketType::DGRAM, None).unwrap();
    assert!(super::check_locked_filter(&fd, &ARP_FILTER).is_err());
    sys::attach_filter(fd.as_fd(), &ARP_FILTER).unwrap();
    assert!(super::check_locked_filter(&fd, &ARP_FILTER).is_err());
    sys::lock_filter(fd.as_fd()).unwrap();
    super::check_locked_filter(&fd, &ARP_FILTER).unwrap();
    assert!(super::check_locked_filter(&fd, &DHCP_CLIENT_FILTER).is_err());
}

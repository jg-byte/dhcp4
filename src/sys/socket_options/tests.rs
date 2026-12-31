// SPDX-License-Identifier: GPL-3.0-only

use std::io;

#[test]
#[cfg_attr(miri, ignore = "Miri does not support SO_BINDTOIFINDEX")]
fn socket_option_preserves_errno_for_a_pipe() {
    use std::os::fd::AsFd;

    let (reader, _writer) = io::pipe().expect("create pipe");
    let error = super::bound_ifindex(reader.as_fd()).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOTSOCK));
}

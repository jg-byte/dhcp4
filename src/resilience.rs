// SPDX-License-Identifier: GPL-3.0-only

/// A reply must belong to the current client's transaction before decoding its intent.
pub(crate) fn reply_envelope_matches(is_reply: bool, same_mac: bool, same_xid: bool) -> bool {
    is_reply & same_mac & same_xid
}

/// Direct requests are eligible independently of the relay policy; relayed
/// ones only through an authorized gateway.
pub(crate) fn relay_metadata_allowed(direct: bool, authorized_gateway: bool) -> bool {
    direct || authorized_gateway
}

/// Admit only nonempty, complete UDP datagrams from an expected source port.
#[cfg(target_os = "linux")]
pub(crate) fn udp_datagram_allowed(nonempty: bool, fits: bool, port_matches: bool) -> bool {
    nonempty & fits & port_matches
}

// SPDX-License-Identifier: GPL-3.0-only

use super::{ActivationError, SocketRole};
use crate::netlink::IfaceName;

const PID: u32 = 4242;

fn iface(name: &str) -> IfaceName {
    IfaceName::parse(name).unwrap()
}

fn roles(fdnames: &str) -> Vec<SocketRole> {
    let count = fdnames.split(':').count().to_string();
    super::parse(PID, Some("4242"), Some(&count), Some(fdnames))
        .unwrap()
        .unwrap()
}

#[test]
fn absent_variables_mean_no_activation() {
    assert_eq!(super::parse(PID, None, None, None), Ok(None));
    assert_eq!(
        super::parse(PID, Some("4242"), None, Some("lan0")),
        Ok(None)
    );
}

#[test]
fn sockets_for_another_process_are_ignored() {
    assert_eq!(
        super::parse(PID, Some("1"), Some("1"), Some("lan0")),
        Ok(None)
    );
}

#[test]
fn bare_interface_names_are_dhcp_sockets_in_order() {
    assert_eq!(
        roles("lan10:lan20"),
        [
            SocketRole::Dhcp(iface("lan10")),
            SocketRole::Dhcp(iface("lan20"))
        ]
    );
}

#[test]
fn role_names_map_descriptors_to_roles_in_order() {
    assert_eq!(
        roles("dhcp.br-lan:arp.br-lan:dhcp.br-guest:arp.br-guest:arp-ipc:control"),
        [
            SocketRole::Dhcp(iface("br-lan")),
            SocketRole::Arp(iface("br-lan")),
            SocketRole::Dhcp(iface("br-guest")),
            SocketRole::Arp(iface("br-guest")),
            SocketRole::ArpIpc,
            SocketRole::Control,
        ]
    );
}

#[test]
fn a_role_prefix_ends_at_the_first_period() {
    assert_eq!(
        roles("eth0.10:dhcp.eth0.20:arp.eth0.20"),
        [
            SocketRole::Dhcp(iface("eth0.10")),
            SocketRole::Dhcp(iface("eth0.20")),
            SocketRole::Arp(iface("eth0.20")),
        ]
    );
    // An interface whose name looks like a role is passed with its prefix.
    assert_eq!(
        roles("dhcp.control:dhcp.arp-ipc:dhcp.arp.5"),
        [
            SocketRole::Dhcp(iface("control")),
            SocketRole::Dhcp(iface("arp-ipc")),
            SocketRole::Dhcp(iface("arp.5")),
        ]
    );
}

#[test]
fn roles_display_as_their_canonical_names() {
    for name in ["dhcp.lan0", "arp.eth0.10", "arp-ipc", "control"] {
        assert_eq!(roles(name)[0].to_string(), name);
    }
    assert_eq!(roles("lan0")[0].to_string(), "dhcp.lan0");
}

#[cfg(not(any(kani, miri)))]
proptest::proptest! {
    #[test]
    fn activation_names_preserve_interface_identity(name in "[a-zA-Z0-9._-]{1,15}") {
        if let Some(iface) = IfaceName::parse(&name) {
            for role in [SocketRole::Dhcp(iface), SocketRole::Arp(iface), SocketRole::Packet(iface)] {
                let encoded = role.to_string();
                assert_eq!(roles(&encoded), [role]);
                let duplicate = format!("{encoded}:{encoded}");
                assert!(matches!(super::parse(PID, Some("4242"), Some("2"), Some(&duplicate)),
                                 Err(ActivationError::DuplicateRole(_))));
            }
        }
    }
}

#[test]
fn malformed_variables_are_refused() {
    use ActivationError::*;
    let cases = [
        ((None, Some("1"), Some("lan0")), MissingPid),
        ((Some("x"), Some("1"), Some("lan0")), InvalidPid("x".into())),
        (
            (Some("4242"), Some("0"), Some("")),
            InvalidCount("0".into()),
        ),
        (
            (Some("4242"), Some("-1"), Some("lan0")),
            InvalidCount("-1".into()),
        ),
        (
            (Some("4242"), Some("1025"), Some("lan0")),
            InvalidCount("1025".into()),
        ),
        ((Some("4242"), Some("2"), None), MissingNames(2)),
        (
            (Some("4242"), Some("2"), Some("lan0")),
            NameCount { names: 1, count: 2 },
        ),
        (
            (Some("4242"), Some("1"), Some("lan0:lan1")),
            NameCount { names: 2, count: 1 },
        ),
        (
            (Some("4242"), Some("1"), Some("")),
            InvalidName(String::new()),
        ),
        (
            (Some("4242"), Some("1"), Some("../x")),
            InvalidName("../x".into()),
        ),
        (
            (Some("4242"), Some("1"), Some("dhcp.")),
            InvalidName("dhcp.".into()),
        ),
        (
            (Some("4242"), Some("1"), Some("arp.../x")),
            InvalidName("arp.../x".into()),
        ),
        (
            (Some("4242"), Some("1"), Some("arp.sixteen-chars-xx")),
            InvalidName("arp.sixteen-chars-xx".into()),
        ),
        (
            (Some("4242"), Some("2"), Some("lan0:lan0")),
            DuplicateRole(SocketRole::Dhcp(iface("lan0"))),
        ),
        (
            (Some("4242"), Some("2"), Some("lan0:dhcp.lan0")),
            DuplicateRole(SocketRole::Dhcp(iface("lan0"))),
        ),
        (
            (Some("4242"), Some("2"), Some("arp.lan0:arp.lan0")),
            DuplicateRole(SocketRole::Arp(iface("lan0"))),
        ),
        (
            (Some("4242"), Some("2"), Some("control:control")),
            DuplicateRole(SocketRole::Control),
        ),
        (
            (Some("4242"), Some("2"), Some("arp-ipc:arp-ipc")),
            DuplicateRole(SocketRole::ArpIpc),
        ),
    ];
    for ((pid, fds, fdnames), expected) in cases {
        assert_eq!(
            super::parse(PID, pid, fds, fdnames),
            Err(expected),
            "{pid:?} {fds:?} {fdnames:?}"
        );
    }
}

#[test]
fn roles_can_be_shared_between_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SocketRole>();
}

// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::lease::UnicastIpv4;
use crate::server::Reservation;
use crate::wire::{MessageType, OP_BOOTREQUEST, Packet};

pub(crate) struct TempDirGuard(pub(crate) PathBuf);

impl TempDirGuard {
    pub(crate) fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir();
        let pid = std::process::id();
        loop {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!("dhcp4-{label}-{pid}-{n}"));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => panic!("creating {}: {e}", path.display()),
            }
        }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn client_packet(mac: [u8; 6], msg_type: MessageType) -> Packet {
    Packet {
        op: OP_BOOTREQUEST,
        xid: 1,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac,
        msg_type,
        subnet_mask: None,
        router: None,
        mtu: None,
        requested_ip: None,
        lease_time: None,
        server_id: None,
        renewal_time: None,
        rebinding_time: None,
        client_id: None,
        param_req_list: None,
        relay_agent_info: None,
    }
}

pub(crate) fn reservation(mac: [u8; 6], ip: UnicastIpv4) -> Reservation {
    Reservation::try_new(mac, ip).expect("test clients have unicast hardware addresses")
}

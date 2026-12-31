// SPDX-License-Identifier: GPL-3.0-only

//! Safe entry points to Linux operations that need platform-specific handling.
//!
//! Keep raw kernel layouts private to the wrappers. Check returned lengths
//! before interpreting variable-length data.
#![deny(clippy::multiple_unsafe_ops_per_block)]

mod abi;
mod bpf;
mod credentials;
mod packet_control;
mod packet_name;
mod process;
mod signal_fd;
mod socket_options;

pub(crate) use bpf::{attach_filter, install_seccomp, socket_filter};
pub(crate) use credentials::{peer_uid, recv_with_sender};
pub(crate) use packet_control::{ReceivedPacket, recv_packet};
pub(crate) use packet_name::{PacketName, bind_packet_iface, packet_name};
pub(crate) use process::{boot_time, random_u32, take_inherited_fds};
pub(crate) use signal_fd::{Renewals, Shutdown};
pub(crate) use socket_options::{
    bind_to_device, bind_to_ifindex, bound_device, bound_ifindex, enable_packet_auxdata,
    filter_locked, lock_filter, set_netlink_options,
};

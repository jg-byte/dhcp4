// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 client (`dhcp4c`) and server (`dhcp4d`) for Linux, following RFC 2131.
//!
//! * [`wire`]: decodes and encodes DHCP packets.
//! * [`lease`]: checks the addresses, subnet mask and timers of a lease.
//! * [`client::Session`] manages acquisition, renewal and lease installation.
//! * [`server::Server`] coordinates address pools, relays, probes and lease storage.
//! * [`netcfg`]: the protocol between `dhcp4c` and `dhcp4net`, which makes
//!   `dhcp4c`'s netlink changes so that `dhcp4c` holds no `CAP_NET_ADMIN`.
//! * [`netlink`]: sets IPv4 addresses and routes over `rtnetlink`, without
//!   running other programs.
#![cfg_attr(
    target_os = "linux",
    doc = "* [`dir`] opens files relative to a directory without following symbolic links."
)]
#![warn(missing_docs)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::doc_markdown, clippy::missing_errors_doc)]
#![cfg_attr(
    any(test, kani),
    allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

#[cfg(not(all(
    target_pointer_width = "64",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
)))]
compile_error!("dhcp4 is 64-bit only: build for x86_64, aarch64 or riscv64");

pub mod arp;
pub mod cli;
pub mod client;
pub mod config;
pub mod control;
#[cfg(target_os = "linux")]
pub mod dir;
pub mod lease;
#[cfg(target_os = "linux")]
pub mod lockdown;
pub mod netcfg;
pub mod netlink;
#[cfg(target_os = "linux")]
mod privileges;
pub mod raw;
mod resilience;
#[cfg(target_os = "linux")]
pub mod seqpacket;
pub mod server;
#[cfg(target_os = "linux")]
mod sys;
pub mod wire;

#[cfg(test)]
mod test_support;

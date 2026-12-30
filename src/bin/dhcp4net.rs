// SPDX-License-Identifier: GPL-3.0-only

//! Netlink helper for `dhcp4c`: makes its address, route and MTU changes, so
//! that `dhcp4c` holds no `CAP_NET_ADMIN`.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    let result = dhcp4::netcfg::helper::run();
    #[cfg(not(target_os = "linux"))]
    let result = dhcp4::cli::net_helper(std::env::args_os()).and_then(|options| match options {
        None => Ok(()),
        Some(_) => Err("running the service requires Linux".into()),
    });
    dhcp4::cli::report(env!("CARGO_BIN_NAME"), result)
}

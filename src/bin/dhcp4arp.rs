// SPDX-License-Identifier: GPL-3.0-only

//! ARP conflict-probing helper for `dhcp4d`.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    let result = dhcp4::arp::helper::run();
    #[cfg(not(target_os = "linux"))]
    let result = dhcp4::cli::arp_helper(std::env::args_os()).and_then(|options| match options {
        None => Ok(()),
        Some(_) => Err("running the service requires Linux".into()),
    });
    dhcp4::cli::report(env!("CARGO_BIN_NAME"), result)
}

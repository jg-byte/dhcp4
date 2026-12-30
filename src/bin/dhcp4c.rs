// SPDX-License-Identifier: GPL-3.0-only

//! Foreground `DHCPv4` client.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    let result = dhcp4::client::runner::run();
    #[cfg(not(target_os = "linux"))]
    let result = dhcp4::cli::client(std::env::args_os()).and_then(|options| match options {
        None => Ok(()),
        Some(_) => Err("running the service requires Linux".into()),
    });
    dhcp4::cli::report(env!("CARGO_BIN_NAME"), result)
}

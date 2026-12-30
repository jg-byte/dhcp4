// SPDX-License-Identifier: GPL-3.0-only

//! Management operations on a running `dhcp4d`, printed as JSON.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    let result = dhcp4::control::run();
    #[cfg(not(target_os = "linux"))]
    let result = dhcp4::cli::ctl_action(std::env::args_os())
        .and_then(|_| Err("asking dhcp4d requires Linux".into()));
    dhcp4::cli::report(env!("CARGO_BIN_NAME"), result)
}

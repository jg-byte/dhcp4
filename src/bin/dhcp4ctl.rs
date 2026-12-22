// SPDX-License-Identifier: GPL-3.0-only

//! Read-only management queries to a running `dhcp4d`, printed as JSON.

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    let result = dhcp4::control::run();
    #[cfg(not(target_os = "linux"))]
    let result = dhcp4::cli::ctl(std::env::args_os())
        .and_then(|_| Err("asking dhcp4d requires Linux".into()));
    dhcp4::cli::report(env!("CARGO_BIN_NAME"), result)
}

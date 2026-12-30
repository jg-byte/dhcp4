// SPDX-License-Identifier: GPL-3.0-only

//! Asking `dhcp4d` over its management socket.

use std::fs::File;
use std::io;
use std::path::Path;
use std::time::Duration;

use super::{MAX_RESPONSE_LEN, Request, Response, reload};
use crate::cli::CtlAction;
use crate::seqpacket::{self, Channel, Received};

/// How long `dhcp4d` has to answer.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Ask the `dhcp4d` listening at `path` one question.
///
/// # Errors
///
/// The socket cannot be reached, or the answer is missing or not one this
/// protocol defines.
pub fn query(path: &Path, request: &Request) -> io::Result<Response> {
    super::protocol::checked_reply(
        request,
        ask(&seqpacket::connect_path(path, TIMEOUT)?, request)?,
    )
}

fn ask(channel: &Channel, request: &Request) -> io::Result<Response> {
    let bytes = exchange(channel, &request.encode())?;
    Response::decode(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn exchange(channel: &Channel, message: &[u8]) -> io::Result<Vec<u8>> {
    if !channel.send(message)? {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "dhcp4d is not reading requests",
        ));
    }
    let mut buf = vec![0; MAX_RESPONSE_LEN + 1];
    let len = match channel.recv(&mut buf) {
        Ok(Some(Received::Message(len))) => len,
        Ok(Some(Received::Oversized)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "answer too long",
            ));
        }
        Ok(Some(Received::Closed)) => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "dhcp4d closed the connection",
            ));
        }
        Ok(None) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "dhcp4d did not answer in time",
            ));
        }
        Err(e) => return Err(e),
    };
    buf.truncate(len);
    Ok(buf)
}

/// Run `dhcp4ctl` from process arguments: print the whole answer as JSON.
///
/// # Errors
///
/// Bad arguments, `dhcp4d` cannot be asked, or it refused (after printing).
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let (socket, action) = crate::cli::ctl_action(std::env::args_os())?;
    let failed = |e: io::Error| format!("{}: {e}", socket.display());
    let request = match action {
        CtlAction::Query(request) => *request,
        CtlAction::Reload(file) => {
            let file = File::open(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let result = reload::send(file, |msg| {
                let channel = seqpacket::connect_path(&socket, TIMEOUT)?;
                exchange(&channel, msg)
            })
            .map_err(failed)?;
            println!("{}", reload::report(result));
            return result
                .map(|_| ())
                .map_err(|_| "dhcp4d refused the reload".into());
        }
    };
    let channel = seqpacket::connect_path(&socket, TIMEOUT).map_err(failed)?;
    let response = super::follow(request, |r| ask(&channel, r)).map_err(failed)?;
    if let (Request::Inventory { .. } | Request::NamedInventory { .. }, Response::Leases(page)) =
        (request, &response)
    {
        println!(
            "{}",
            super::json::inventory(page, matches!(request, Request::NamedInventory { .. }))
        );
        return Ok(());
    }
    println!("{:#}", super::to_json(&response));
    match response {
        Response::Refused(refusal) => Err(refusal.into()),
        _ => Ok(()),
    }
}

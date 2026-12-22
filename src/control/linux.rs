// SPDX-License-Identifier: GPL-3.0-only

//! Asking `dhcp4d` over its management socket.

use std::io;
use std::path::Path;
use std::time::Duration;

use super::{MAX_RESPONSE_LEN, Request, Response, follow, to_json};
use crate::seqpacket::{Channel, Received, connect_path};

/// How long `dhcp4d` has to answer.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Ask the `dhcp4d` listening at `path` one question.
///
/// # Errors
///
/// The socket cannot be reached, or the answer is missing or not one this
/// protocol defines.
pub fn query(path: &Path, request: &Request) -> io::Result<Response> {
    ask(&connect_path(path, TIMEOUT)?, request)
}

fn ask(channel: &Channel, request: &Request) -> io::Result<Response> {
    if !channel.send(&request.encode())? {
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
    Response::decode(&buf[..len]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Run `dhcp4ctl` from process arguments: print the whole answer as JSON.
///
/// # Errors
///
/// Bad arguments, `dhcp4d` cannot be asked, or it refused (after printing).
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let (socket, request) = crate::cli::ctl(std::env::args_os())?;
    let failed = |e: io::Error| format!("{}: {e}", socket.display());
    let channel = connect_path(&socket, TIMEOUT).map_err(failed)?;
    let response = follow(request, |r| ask(&channel, r)).map_err(failed)?;
    if let (Request::Inventory { .. }, Response::Leases(page)) = (request, &response) {
        println!("{}", super::json::inventory(page));
        return Ok(());
    }
    println!("{:#}", to_json(&response));
    match response {
        Response::Refused(refusal) => Err(refusal.into()),
        _ => Ok(()),
    }
}

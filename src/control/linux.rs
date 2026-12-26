// SPDX-License-Identifier: GPL-3.0-only

//! Asking `dhcp4d` over its management socket.

use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use super::{MAX_RESPONSE_LEN, Request, Response, follow, to_json};
use crate::cli::CtlAction;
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

fn exchange_json(channel: &Channel, message: &[u8]) -> io::Result<Value> {
    let bytes = exchange(channel, message)?;
    serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn reload(channel: &Channel, file: &Path) -> io::Result<Value> {
    let mut message = super::RELOAD.to_vec();
    std::fs::File::open(file)?
        .take(super::MAX_RELOAD_LEN as u64 + 1)
        .read_to_end(&mut message)?;
    if message.len() > super::RELOAD.len() + super::MAX_RELOAD_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reservation document exceeds 192 KiB",
        ));
    }
    super::json::checked_reload(exchange_json(channel, &message)?)
}

fn named_inventory(channel: &Channel) -> io::Result<Value> {
    super::json::named_inventory(|cursor| {
        let mut message = super::NAMES.to_vec();
        message.extend(cursor.to_be_bytes());
        exchange_json(channel, &message)
    })
}

fn print_result(value: &Value) -> Result<(), Box<dyn std::error::Error>> {
    println!("{value}");
    if value.get("error").is_some() || value["applied"] == false {
        return Err("dhcp4d refused the operation".into());
    }
    Ok(())
}

/// Run `dhcp4ctl` from process arguments: print the whole answer as JSON.
///
/// # Errors
///
/// Bad arguments, `dhcp4d` cannot be asked, or it refused (after printing).
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let (socket, action) = crate::cli::ctl_action(std::env::args_os())?;
    let failed = |e: io::Error| format!("{}: {e}", socket.display());
    let channel = connect_path(&socket, TIMEOUT).map_err(failed)?;
    let request = match action {
        CtlAction::Query(request) => *request,
        CtlAction::Names => return print_result(&named_inventory(&channel).map_err(failed)?),
        CtlAction::Reload(file) => return print_result(&reload(&channel, &file)?),
    };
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

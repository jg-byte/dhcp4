// SPDX-License-Identifier: GPL-3.0-only

//! Independent TLV walker shared by the fuzz targets: a second, deliberately
//! simple reading of RFC 2132 framing to check `decode` / the encoder against.

#![allow(dead_code)]

use std::net::Ipv4Addr;

use dhcp4::wire::{HEADER_LEN, OPT_END, OPT_PAD};

/// One option occurrence: code, offset of the code byte, payload.
pub struct Opt<'payload> {
    pub code: u8,
    pub at: usize,
    pub data: &'payload [u8],
}

/// Options in wire order up to END (or the end of the buffer), plus END's
/// offset if present. `None` if the framing is truncated.
pub fn walk(raw: &[u8]) -> Option<(Vec<Opt<'_>>, Option<usize>)> {
    let mut out = Vec::new();
    let mut i = HEADER_LEN;
    while i < raw.len() {
        match raw[i] {
            OPT_PAD => i += 1,
            OPT_END => return Some((out, Some(i))),
            code => {
                let len = usize::from(*raw.get(i + 1)?);
                let data = raw.get(i + 2..i + 2 + len)?;
                out.push(Opt { code, at: i, data });
                i += 2 + len;
            }
        }
    }
    Some((out, None))
}

/// Payload of the first occurrence of `code`.
pub fn find<'a>(opts: &[Opt<'a>], code: u8) -> Option<&'a [u8]> {
    opts.iter().find(|o| o.code == code).map(|o| o.data)
}

pub fn ipv4(data: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(data[0], data[1], data[2], data[3])
}

pub fn u32_be(data: &[u8]) -> u32 {
    u32::from_be_bytes([data[0], data[1], data[2], data[3]])
}

/// Serialize RFC 3046 sub-options, stopping before the payload would exceed
/// 255 bytes; always well-framed.
pub fn opt82_bytes(subs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, data) in subs {
        let data = &data[..data.len().min(253)];
        if out.len() + 2 + data.len() > 255 {
            break;
        }
        out.push(*code);
        out.push(u8::try_from(data.len()).unwrap());
        out.extend_from_slice(data);
    }
    out
}

// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 packet decoder (RFC 2131, RFC 2132).

use std::net::Ipv4Addr;

use zerocopy::FromBytes;

use super::{
    BootpHeader, ClientId, DecodeError, DomainName, HEADER_LEN, HLEN_ETHERNET, HTYPE_ETHERNET,
    MAGIC_COOKIE, MessageType, OPT_END, OPT_LEASE_TIME, OPT_MESSAGE_TYPE, OPT_MTU, OPT_OVERLOAD,
    OPT_PAD, OPT_PARAM_REQ_LIST, OPT_REBINDING_TIME, OPT_RELAY_AGENT_INFO, OPT_RENEWAL_TIME,
    OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK, Option82, Packet, ParamReqList,
};

fn read_ipv4_at(buf: &[u8], pos: usize) -> Ipv4Addr {
    Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3])
}

fn set_once<T>(slot: &mut Option<T>, code: u8, value: T) -> Result<(), DecodeError> {
    if slot.is_some() {
        return Err(DecodeError::DuplicateOption(code));
    }
    *slot = Some(value);
    Ok(())
}

#[derive(Default)]
struct DecodedOptions<'packet> {
    accept_overload: bool,
    overload: Option<u8>,
    hostname: Option<&'packet [u8]>,
    vendor: Option<&'packet [u8]>,
    dns: Option<&'packet [u8]>,
    domain: Option<&'packet [u8]>,
    client_id: Option<ClientId>,
    msg_type: Option<MessageType>,
    subnet_mask: Option<Ipv4Addr>,
    router: Option<Ipv4Addr>,
    mtu: Option<u16>,
    requested_ip: Option<Ipv4Addr>,
    lease_time: Option<u32>,
    server_id: Option<Ipv4Addr>,
    renewal_time: Option<u32>,
    rebinding_time: Option<u32>,
    raw_param_req_list: Option<&'packet [u8]>,
    raw_relay_agent_info: Option<&'packet [u8]>,
}

fn decode_options<'a>(
    buf: &'a [u8],
    opts: &mut DecodedOptions<'a>,
    primary: bool,
) -> Result<(), DecodeError> {
    let mut i = 0;
    while i < buf.len() {
        let code = buf[i];
        if code == OPT_PAD {
            i += 1;
            continue;
        }
        if code == OPT_END {
            if !primary && buf[i + 1..].iter().any(|&b| b != OPT_PAD) {
                return Err(DecodeError::OverloadForbidden);
            }
            return Ok(());
        }
        if i + 2 > buf.len() {
            return Err(DecodeError::TruncatedOption);
        }
        let len_u8 = buf[i + 1];
        let opt_len = usize::from(len_u8);
        let start = i + 2;
        let end = start + opt_len;
        if end > buf.len() {
            return Err(DecodeError::TruncatedOption);
        }
        // Outer cursor is strictly past this option regardless of match arm.
        i = end;

        match code {
            OPT_MESSAGE_TYPE | OPT_SUBNET_MASK | OPT_ROUTER | OPT_MTU | OPT_REQUESTED_IP
            | OPT_LEASE_TIME | OPT_SERVER_ID | OPT_RENEWAL_TIME | OPT_REBINDING_TIME
            | OPT_PARAM_REQ_LIST | OPT_RELAY_AGENT_INFO => {
                decode_lease_option(opts, code, len_u8, &buf[start..end])?;
            }
            super::OPT_CLIENT_ID => {
                let id = ClientId::from_bytes(&buf[start..end])
                    .ok_or(DecodeError::BadOptionLength { code, len: len_u8 })?;
                set_once(&mut opts.client_id, code, id)?;
            }
            OPT_OVERLOAD => {
                if !opts.accept_overload
                    || !primary
                    || opt_len != 1
                    || !(1..=3).contains(&buf[start])
                {
                    return Err(DecodeError::OverloadForbidden);
                }
                set_once(&mut opts.overload, code, buf[start])?;
            }
            super::OPT_DNS_SERVER => {
                if opt_len == 0 || !opt_len.is_multiple_of(4) {
                    return Err(DecodeError::BadOptionLength { code, len: len_u8 });
                }
                set_once(&mut opts.dns, code, &buf[start..end])?;
            }
            super::OPT_DOMAIN_NAME | super::OPT_HOSTNAME | super::OPT_VENDOR_CLASS => {
                let value = &buf[start..end];
                if value.is_empty() || value.iter().any(u8::is_ascii_control) {
                    return Err(DecodeError::InvalidText(code));
                }
                let slot = match code {
                    super::OPT_DOMAIN_NAME => {
                        if !DomainName::is_valid(value) {
                            return Err(DecodeError::InvalidText(code));
                        }
                        &mut opts.domain
                    }
                    super::OPT_HOSTNAME => &mut opts.hostname,
                    _ => &mut opts.vendor,
                };
                set_once(slot, code, value)?;
            }
            _ => {}
        }
    }
    if primary {
        Ok(())
    } else {
        Err(DecodeError::OverloadForbidden)
    }
}

fn decode_lease_option<'a>(
    opts: &mut DecodedOptions<'a>,
    code: u8,
    len: u8,
    value: &'a [u8],
) -> Result<(), DecodeError> {
    let bad = DecodeError::BadOptionLength { code, len };
    let ip = || {
        <[u8; 4]>::try_from(value)
            .map(Ipv4Addr::from)
            .map_err(|_| bad)
    };
    let seconds = || {
        <[u8; 4]>::try_from(value)
            .map(u32::from_be_bytes)
            .map_err(|_| bad)
    };
    match code {
        OPT_MESSAGE_TYPE => {
            let [byte] = value else {
                return Err(bad);
            };
            let mt = MessageType::from_u8(*byte).ok_or(DecodeError::InvalidMessageType(*byte))?;
            set_once(&mut opts.msg_type, code, mt)
        }
        OPT_SUBNET_MASK => set_once(&mut opts.subnet_mask, code, ip()?),
        OPT_ROUTER if len > 0 && len.is_multiple_of(4) => {
            set_once(&mut opts.router, code, read_ipv4_at(value, 0))
        }
        OPT_MTU => set_once(
            &mut opts.mtu,
            code,
            u16::from_be_bytes(value.try_into().map_err(|_| bad)?),
        ),
        OPT_REQUESTED_IP => set_once(&mut opts.requested_ip, code, ip()?),
        OPT_LEASE_TIME => set_once(&mut opts.lease_time, code, seconds()?),
        OPT_SERVER_ID => set_once(&mut opts.server_id, code, ip()?),
        OPT_RENEWAL_TIME => set_once(&mut opts.renewal_time, code, seconds()?),
        OPT_REBINDING_TIME => set_once(&mut opts.rebinding_time, code, seconds()?),
        OPT_PARAM_REQ_LIST if len > 0 => set_once(&mut opts.raw_param_req_list, code, value),
        OPT_RELAY_AGENT_INFO => set_once(&mut opts.raw_relay_agent_info, code, value),
        _ => Err(bad),
    }
}

/// Borrowed, bounded options. No allocation on the server packet path.
#[derive(Clone, Copy, Debug, Default)]
pub struct ResolverOptions<'packet> {
    dns: Option<&'packet [u8]>,
    /// Domain name, if the packet has one.
    pub domain: Option<&'packet str>,
}

impl ResolverOptions<'_> {
    /// Whether the packet lists DNS servers.
    #[must_use]
    pub const fn has_dns(&self) -> bool {
        self.dns.is_some()
    }

    /// The DNS servers listed, without addresses a host cannot use.
    pub fn dns_servers(&self) -> impl Iterator<Item = Ipv4Addr> {
        self.dns
            .unwrap_or_default()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| read_ipv4_at(b, 0))
            .filter(|ip| crate::lease::is_usable_unicast_ipv4(*ip))
    }
}

/// Decode a DHCPv4 packet from raw UDP payload bytes.
///
/// Rejects options that run past the end of the packet, repeated
/// single-valued options, and Option 52 (option overload).
pub fn decode(buf: &[u8]) -> Result<Packet, DecodeError> {
    decode_packet(buf, OptionOverload::Reject).map(|(packet, _)| packet)
}

/// Whether a server reply may store options in the BOOTP file and server
/// name fields (RFC 2132, Section 9.3). Requests always reject Option 52.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OptionOverload {
    /// Require all options to fit in the primary options field.
    #[default]
    Reject,
    /// Decode the additional fields selected by a valid Option 52.
    Accept,
}

/// Read resolver metadata alongside the packet. Only replies may use overload
/// when enabled. Secondary fields must end with END followed only by padding.
pub fn decode_client(
    buf: &[u8],
    overload: OptionOverload,
) -> Result<(Packet, ResolverOptions<'_>), DecodeError> {
    let (packet, opts) = decode_packet(buf, overload)?;
    Ok((
        packet,
        ResolverOptions {
            dns: opts.dns,
            domain: opts.domain.and_then(|b| std::str::from_utf8(b).ok()),
        },
    ))
}

/// Borrow the client's Option 12 without copying it into a packet or reply.
/// The server validates it only when retaining a name for an accepted lease.
pub fn decode_server(buf: &[u8]) -> Result<(Packet, Option<&str>), DecodeError> {
    let (packet, opts) = decode_packet(buf, OptionOverload::Reject)?;
    Ok((
        packet,
        opts.hostname.and_then(|b| std::str::from_utf8(b).ok()),
    ))
}

fn decode_packet(
    buf: &[u8],
    overload: OptionOverload,
) -> Result<(Packet, DecodedOptions<'_>), DecodeError> {
    let Ok((hdr, _)) = BootpHeader::ref_from_prefix(buf) else {
        return Err(DecodeError::TooShort);
    };
    if hdr.magic_cookie != MAGIC_COOKIE {
        return Err(DecodeError::BadMagicCookie);
    }
    if hdr.htype != HTYPE_ETHERNET || hdr.hlen != HLEN_ETHERNET {
        return Err(DecodeError::BadHardwareType);
    }
    let mut opts = DecodedOptions {
        accept_overload: overload == OptionOverload::Accept && hdr.op == super::OP_BOOTREPLY,
        ..DecodedOptions::default()
    };
    decode_options(&buf[HEADER_LEN..], &mut opts, true)?;
    let overload = opts.overload.unwrap_or_default();
    if overload & 1 != 0 {
        decode_options(&hdr.file, &mut opts, false)?;
    }
    if overload & 2 != 0 {
        decode_options(&hdr.sname, &mut opts, false)?;
    }
    let msg_type = opts.msg_type.ok_or(DecodeError::MissingMessageType)?;
    let param_req_list = match opts.raw_param_req_list {
        Some(raw) => Some(
            ParamReqList::from_bytes(raw).ok_or(DecodeError::BadOptionLength {
                code: OPT_PARAM_REQ_LIST,
                len: u8::try_from(raw.len()).unwrap_or(0),
            })?,
        ),
        None => None,
    };
    let relay_agent_info = match opts.raw_relay_agent_info {
        Some(raw) => Some(
            Option82::from_bytes(raw).ok_or(DecodeError::BadOptionLength {
                code: OPT_RELAY_AGENT_INFO,
                len: u8::try_from(raw.len()).unwrap_or(0),
            })?,
        ),
        None => None,
    };

    let packet = Packet {
        op: hdr.op,
        xid: hdr.xid.get(),
        secs: hdr.secs.get(),
        flags: hdr.flags.get(),
        ciaddr: Ipv4Addr::from(hdr.ciaddr),
        yiaddr: Ipv4Addr::from(hdr.yiaddr),
        siaddr: Ipv4Addr::from(hdr.siaddr),
        giaddr: Ipv4Addr::from(hdr.giaddr),
        mac: [
            hdr.chaddr[0],
            hdr.chaddr[1],
            hdr.chaddr[2],
            hdr.chaddr[3],
            hdr.chaddr[4],
            hdr.chaddr[5],
        ],
        msg_type,
        subnet_mask: opts.subnet_mask,
        router: opts.router,
        mtu: opts.mtu,
        requested_ip: opts.requested_ip,
        lease_time: opts.lease_time,
        server_id: opts.server_id,
        renewal_time: opts.renewal_time,
        rebinding_time: opts.rebinding_time,
        client_id: opts.client_id,
        param_req_list,
        relay_agent_info,
    };
    Ok((packet, opts))
}

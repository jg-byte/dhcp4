// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 packet encoder (RFC 2131, RFC 2132).

use std::net::Ipv4Addr;

use zerocopy::byteorder::big_endian::{U16, U32};
use zerocopy::{FromBytes, IntoBytes};

use super::{
    BootpHeader, CLIENT_MAX_MSG_SIZE, ClientId, DnrOption, DomainName, FLAG_BROADCAST, HEADER_LEN,
    HLEN_ETHERNET, HTYPE_ETHERNET, Hostname, MAGIC_COOKIE, MAX_IP_LIST_ENTRIES, MAX_OPT82_LEN,
    MAX_PACKET_LEN, MIN_PACKET_LEN, MessageType, Mtu, OP_BOOTREPLY, OP_BOOTREQUEST, OPT_CLIENT_ID,
    OPT_DNS_SERVER, OPT_DOMAIN_NAME, OPT_END, OPT_HOSTNAME, OPT_LEASE_TIME, OPT_MAX_MSG_SIZE,
    OPT_MESSAGE_TYPE, OPT_MTU, OPT_NTP_SERVER, OPT_PARAM_REQ_LIST, OPT_REBINDING_TIME,
    OPT_RELAY_AGENT_INFO, OPT_RENEWAL_TIME, OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID,
    OPT_SUBNET_MASK, OPT_V4_DNR, OPT_VENDOR_CLASS, VendorClass,
};

/// Optional client identity options (all `None` by default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientIdentity<'config> {
    /// Host name (Option 12).
    pub hostname: Option<&'config Hostname>,
    /// Vendor class (Option 60).
    pub vendor_class: Option<&'config VendorClass>,
    /// Client identifier (Option 61).
    pub client_id: Option<&'config ClientId>,
}

/// Select the options that accompany a client message. A borrowed
/// [`ClientIdentity`] selects the standard encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientEncoding<'config> {
    /// RFC 7844 §3.1. Supply a fresh random value for each packet, independent
    /// of its transaction ID. The caller supplies the parameter request list.
    Anonymous {
        /// Entropy for the order of the options in this packet.
        order: u32,
    },
    /// Include the configured identity and advertise the receive buffer size.
    Standard(ClientIdentity<'config>),
}

impl<'config> From<&ClientIdentity<'config>> for ClientEncoding<'config> {
    fn from(identity: &ClientIdentity<'config>) -> Self {
        Self::Standard(*identity)
    }
}

// Fisher-Yates using successive mixed-radix digits of a single random word.
// The largest list is the seven-entry WAN parameter request list (7! orders).
pub(crate) fn shuffle<T>(values: &mut [T], order: u32) {
    let mut remaining = order as usize;
    let prefix_lengths = (2..=values.len()).rev();
    for count in prefix_lengths {
        values.swap(count - 1, remaining % count);
        remaining /= count;
    }
}

/// Fixed-size buffer writer so encoding never allocates or panics.
struct Writer {
    buf: [u8; MAX_PACKET_LEN],
    pos: usize,
    reserved_tail: usize,
}

#[inline]
fn write_2(buf: &mut [u8; MAX_PACKET_LEN], offset: usize, data: [u8; 2]) {
    buf[offset] = data[0];
    buf[offset + 1] = data[1];
}

#[inline]
fn write_4(buf: &mut [u8; MAX_PACKET_LEN], offset: usize, data: [u8; 4]) {
    buf[offset] = data[0];
    buf[offset + 1] = data[1];
    buf[offset + 2] = data[2];
    buf[offset + 3] = data[3];
}

#[inline]
fn write_at(buf: &mut [u8; MAX_PACKET_LEN], offset: usize, data: &[u8]) {
    buf[offset..offset + data.len()].copy_from_slice(data);
}

impl Writer {
    fn new_header(
        op: u8,
        xid: u32,
        secs: u16,
        flags: u16,
        ciaddr: Ipv4Addr,
        yiaddr: Ipv4Addr,
        mac: [u8; 6],
    ) -> Self {
        let mut hw_addr = [0u8; 16];
        hw_addr[..6].copy_from_slice(&mac);
        let hdr = BootpHeader {
            op,
            htype: HTYPE_ETHERNET,
            hlen: HLEN_ETHERNET,
            hops: 0,
            xid: U32::new(xid),
            secs: U16::new(secs),
            flags: U16::new(flags),
            ciaddr: ciaddr.octets(),
            yiaddr: yiaddr.octets(),
            siaddr: [0; 4],
            giaddr: [0; 4],
            chaddr: hw_addr,
            sname: [0; 64],
            file: [0; 128],
            magic_cookie: MAGIC_COOKIE,
        };
        let mut buf = [0u8; MAX_PACKET_LEN];
        buf[..HEADER_LEN].copy_from_slice(hdr.as_bytes());
        Self {
            buf,
            pos: HEADER_LEN,
            reserved_tail: 0,
        }
    }

    fn set_giaddr(&mut self, giaddr: Ipv4Addr) {
        if let Ok((hdr, _)) = BootpHeader::mut_from_prefix(&mut self.buf) {
            hdr.giaddr = giaddr.octets();
        }
    }

    #[inline]
    fn push_u8(&mut self, code: u8, val: u8) {
        if self.pos + 3 + self.reserved_tail + 1 > self.buf.len() {
            return;
        }
        self.buf[self.pos] = code;
        self.buf[self.pos + 1] = 1;
        self.buf[self.pos + 2] = val;
        self.pos += 3;
    }

    #[inline]
    fn push_u16(&mut self, code: u8, val: u16) {
        if self.pos + 4 + self.reserved_tail + 1 > self.buf.len() {
            return;
        }
        self.buf[self.pos] = code;
        self.buf[self.pos + 1] = 2;
        write_2(&mut self.buf, self.pos + 2, val.to_be_bytes());
        self.pos += 4;
    }

    #[inline]
    fn push_u32(&mut self, code: u8, val: u32) {
        if self.pos + 6 + self.reserved_tail + 1 > self.buf.len() {
            return;
        }
        self.buf[self.pos] = code;
        self.buf[self.pos + 1] = 4;
        write_4(&mut self.buf, self.pos + 2, val.to_be_bytes());
        self.pos += 6;
    }

    #[inline]
    fn push_ip(&mut self, code: u8, ip: Ipv4Addr) {
        if self.pos + 6 + self.reserved_tail + 1 > self.buf.len() {
            return;
        }
        self.buf[self.pos] = code;
        self.buf[self.pos + 1] = 4;
        write_4(&mut self.buf, self.pos + 2, ip.octets());
        self.pos += 6;
    }

    fn push_opt(&mut self, code: u8, data: &[u8]) {
        let Ok(len) = u8::try_from(data.len()) else {
            return;
        };
        let need = 2 + data.len();
        if self.pos + need + self.reserved_tail + 1 > self.buf.len() {
            return;
        }
        self.buf[self.pos] = code;
        self.buf[self.pos + 1] = len;
        write_at(&mut self.buf, self.pos + 2, data);
        self.pos += need;
    }

    fn push_ip_list(&mut self, code: u8, ips: &[Ipv4Addr]) {
        let count = ips.len().min(MAX_IP_LIST_ENTRIES);
        if count == 0 {
            return;
        }
        let data_len = count * 4;
        let Ok(len_u8) = u8::try_from(data_len) else {
            return;
        };
        let need = 2 + data_len;
        if self.pos + need + self.reserved_tail + 1 > self.buf.len() {
            return;
        }
        self.buf[self.pos] = code;
        self.buf[self.pos + 1] = len_u8;
        let mut cursor = self.pos + 2;
        let mut i = 0usize;
        while i < count {
            write_4(&mut self.buf, cursor, ips[i].octets());
            cursor += 4;
            i += 1;
        }
        self.pos += need;
    }

    fn push_identity(&mut self, id: &ClientIdentity<'_>) {
        if let Some(c) = id.client_id {
            self.push_opt(OPT_CLIENT_ID, c.as_bytes());
        }
        if let Some(h) = id.hostname {
            self.push_opt(OPT_HOSTNAME, h.as_bytes());
        }
        if let Some(v) = id.vendor_class {
            self.push_opt(OPT_VENDOR_CLASS, v.as_bytes());
        }
    }

    fn push_client_options(
        &mut self,
        encoding: ClientEncoding<'_>,
        kind: MessageType,
        requested_ip: Option<Ipv4Addr>,
        server_id: Option<Ipv4Addr>,
        prl: Option<&[u8]>,
    ) {
        enum Field {
            Type,
            Requested(Ipv4Addr),
            Server(Ipv4Addr),
            ClientOptions,
        }
        let mut fields = [
            Some(Field::Type),
            requested_ip.map(Field::Requested),
            server_id.map(Field::Server),
            Some(Field::ClientOptions),
        ];
        if let ClientEncoding::Anonymous { order } = encoding {
            shuffle(&mut fields, order);
        }
        let options = fields.into_iter().flatten();
        for option in options {
            match option {
                Field::Type => self.push_u8(OPT_MESSAGE_TYPE, kind as u8),
                Field::Requested(ip) => self.push_ip(OPT_REQUESTED_IP, ip),
                Field::Server(ip) => self.push_ip(OPT_SERVER_ID, ip),
                Field::ClientOptions => {
                    if let ClientEncoding::Standard(id) = encoding {
                        self.push_identity(&id);
                    }
                    if let Some(list) = prl.filter(|codes| !codes.is_empty()) {
                        self.push_opt(OPT_PARAM_REQ_LIST, list);
                    }
                }
            }
        }
        if matches!(encoding, ClientEncoding::Standard(_)) && prl.is_some() {
            self.push_u16(OPT_MAX_MSG_SIZE, CLIENT_MAX_MSG_SIZE);
        }
    }

    fn finish(mut self) -> ([u8; MAX_PACKET_LEN], usize) {
        self.buf[self.pos] = OPT_END;
        self.pos += 1;
        let len = self.pos.max(MIN_PACKET_LEN);
        (self.buf, len)
    }
}

/// Encode an RFC 2131 `DHCPDISCOVER`.
#[must_use]
pub fn encode_discover<'config>(
    xid: u32,
    mac: [u8; 6],
    secs: u16,
    encoding: impl Into<ClientEncoding<'config>>,
    prl: &[u8],
) -> ([u8; MAX_PACKET_LEN], usize) {
    let mut w = Writer::new_header(
        OP_BOOTREQUEST,
        xid,
        secs,
        FLAG_BROADCAST,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        mac,
    );
    w.push_client_options(
        encoding.into(),
        MessageType::Discover,
        None,
        None,
        Some(prl),
    );
    w.finish()
}

/// Encode an RFC 2131 `DHCPREQUEST`.
#[must_use]
#[expect(clippy::too_many_arguments)]
pub fn encode_request<'config>(
    xid: u32,
    mac: [u8; 6],
    secs: u16,
    ciaddr: Ipv4Addr,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    encoding: impl Into<ClientEncoding<'config>>,
    prl: &[u8],
) -> ([u8; MAX_PACKET_LEN], usize) {
    let flags = if ciaddr.is_unspecified() {
        FLAG_BROADCAST
    } else {
        0
    };
    let mut w = Writer::new_header(
        OP_BOOTREQUEST,
        xid,
        secs,
        flags,
        ciaddr,
        Ipv4Addr::UNSPECIFIED,
        mac,
    );
    w.push_client_options(
        encoding.into(),
        MessageType::Request,
        requested_ip,
        server_id,
        Some(prl),
    );
    w.finish()
}

/// Encode an RFC 2131 Section 4.4.6 `DHCPRELEASE`.
#[must_use]
pub fn encode_release<'config>(
    xid: u32,
    mac: [u8; 6],
    ciaddr: Ipv4Addr,
    server_id: Ipv4Addr,
    encoding: impl Into<ClientEncoding<'config>>,
) -> ([u8; MAX_PACKET_LEN], usize) {
    let mut w = Writer::new_header(
        OP_BOOTREQUEST,
        xid,
        0,
        0,
        ciaddr,
        Ipv4Addr::UNSPECIFIED,
        mac,
    );
    w.push_client_options(
        encoding.into(),
        MessageType::Release,
        None,
        Some(server_id),
        None,
    );
    w.finish()
}

/// Encode an RFC 2131 Section 4.4.1 `DHCPDECLINE`.
#[must_use]
pub fn encode_decline<'config>(
    xid: u32,
    mac: [u8; 6],
    declined_ip: Ipv4Addr,
    server_id: Ipv4Addr,
    encoding: impl Into<ClientEncoding<'config>>,
) -> ([u8; MAX_PACKET_LEN], usize) {
    let mut w = Writer::new_header(
        OP_BOOTREQUEST,
        xid,
        0,
        0,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        mac,
    );
    w.push_client_options(
        encoding.into(),
        MessageType::Decline,
        Some(declined_ip),
        Some(server_id),
        None,
    );
    w.finish()
}

/// Server reply options encoded into `DHCPOFFER` / `DHCPACK` / `DHCPNAK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyOptions<'reply> {
    /// Client identifier to return to the client (Option 61).
    pub client_id: Option<&'reply ClientId>,
    /// Message type (Option 53).
    pub msg_type: MessageType,
    /// The server's address (Option 54).
    pub server_id: Ipv4Addr,
    /// Subnet mask (Option 1).
    pub subnet_mask: Option<Ipv4Addr>,
    /// Default gateway (Option 3).
    pub router: Option<Ipv4Addr>,
    /// DNS servers (Option 6).
    pub dns_servers: &'reply [Ipv4Addr],
    /// NTP servers (Option 42).
    pub ntp_servers: &'reply [Ipv4Addr],
    /// Domain name (Option 15).
    pub domain_name: Option<&'reply DomainName>,
    /// Interface MTU (Option 26).
    pub mtu: Option<Mtu>,
    /// Lease duration in seconds (Option 51).
    pub lease_time: Option<u32>,
    /// Optional RFC 9463 Option 162 (DNR encrypted DNS) encoded payload.
    pub dnr: Option<&'reply DnrOption>,
    /// Optional RFC 3046 Option 82 payload to echo verbatim (placed last before END).
    pub relay_agent_info: Option<&'reply [u8]>,
    /// RFC 2131 Section 4.1 relay agent IP (`giaddr`) copied verbatim from the client request.
    pub giaddr: Ipv4Addr,
}

/// Worst-case size of the options [`encode_reply`] guarantees to emit: header,
/// MessageType, ServerId, LeaseTime + T1 + T2, SubnetMask, Router, full DNS and
/// NTP lists, a maximal 255-byte Option 82 echo, and END.
const GUARANTEED_REPLY_LEN: usize = HEADER_LEN
    + 3
    + 6
    + 3 * 6
    + 6
    + 6
    + 2 * (2 + 4 * MAX_IP_LIST_ENTRIES)
    + (2 + MAX_OPT82_LEN)
    + 1;
const _: () = {
    assert!(GUARANTEED_REPLY_LEN <= MAX_PACKET_LEN);
};

/// Encode a server `BOOTREPLY` (`DHCPOFFER`, `DHCPACK`, or `DHCPNAK`).
///
/// The reply always has space for MessageType, ServerId, LeaseTime/T1/T2,
/// SubnetMask, Router, DNS, NTP and the Option 82 echo, even at their maximum
/// lengths. Kani and the `reply_roundtrip` fuzz target check this guarantee.
/// The encoder reserves the last position before END for the verbatim Option 82
/// echo. It then considers DomainName, MTU, DNR and the ClientId echo in order,
/// skipping any option that does not fit in full.
#[must_use]
pub fn encode_reply(
    xid: u32,
    flags: u16,
    mac: [u8; 6],
    yiaddr: Ipv4Addr,
    opts: &ReplyOptions<'_>,
) -> ([u8; MAX_PACKET_LEN], usize) {
    let mut w = Writer::new_header(
        OP_BOOTREPLY,
        xid,
        0,
        flags,
        Ipv4Addr::UNSPECIFIED,
        yiaddr,
        mac,
    );
    w.set_giaddr(opts.giaddr);
    let rai = opts
        .relay_agent_info
        .filter(|r| !r.is_empty() && r.len() <= MAX_OPT82_LEN);
    w.reserved_tail = rai.map_or(0, |r| 2 + r.len());
    w.push_u8(OPT_MESSAGE_TYPE, opts.msg_type as u8);
    w.push_ip(OPT_SERVER_ID, opts.server_id);
    // Guaranteed options first (see GUARANTEED_REPLY_LEN), then best-effort ones;
    // the client-controlled ClientId echo goes last so it can never crowd out
    // server configuration.
    if let Some(lease) = opts.lease_time {
        w.push_u32(OPT_LEASE_TIME, lease);
        if lease / 2 > 0 && lease - lease / 8 < lease {
            w.push_u32(OPT_RENEWAL_TIME, lease / 2);
            w.push_u32(OPT_REBINDING_TIME, lease - lease / 8);
        }
    }
    if let Some(mask) = opts.subnet_mask {
        w.push_ip(OPT_SUBNET_MASK, mask);
    }
    if let Some(gw) = opts.router {
        w.push_ip(OPT_ROUTER, gw);
    }
    if !opts.dns_servers.is_empty() {
        w.push_ip_list(OPT_DNS_SERVER, opts.dns_servers);
    }
    if !opts.ntp_servers.is_empty() {
        w.push_ip_list(OPT_NTP_SERVER, opts.ntp_servers);
    }
    if let Some(domain) = opts.domain_name {
        w.push_opt(OPT_DOMAIN_NAME, domain.as_bytes());
    }
    if let Some(mtu) = opts.mtu {
        w.push_u16(OPT_MTU, mtu.get());
    }
    if let Some(dnr) = opts.dnr {
        w.push_opt(OPT_V4_DNR, dnr.as_bytes());
    }
    if let Some(id) = opts.client_id {
        w.push_opt(OPT_CLIENT_ID, id.as_bytes());
    }
    // RFC 3046 Section 2.2: Relay Agent Information (Option 82) MUST be echoed verbatim
    // as the last option before OPT_END.
    w.reserved_tail = 0;
    if let Some(rai) = rai {
        w.push_opt(OPT_RELAY_AGENT_INFO, rai);
    }
    w.finish()
}

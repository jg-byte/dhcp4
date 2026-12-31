// SPDX-License-Identifier: GPL-3.0-only

//! Linux system calls for clocks, sockets, credentials, signals and seccomp.
//!
//! Prefer safe `rustix` calls. Use `libc` for Linux socket options, control
//! messages and signal masks that need the kernel's exact data layout.
//! Check returned lengths before interpreting any variable-length output.
#![expect(unsafe_code)]

use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::rc::Rc;
use std::time::Duration;
use std::{io, mem, ptr};

use rustix::io::{Errno, FdFlags};
use rustix::process::Uid;
use rustix::rand::{self, GetRandomFlags};

use crate::netlink::{IfIndex, IfaceName};
use crate::raw::FilterInsn;

/// For libc calls that return 0 on success or -1 with `errno` set on failure.
fn check_libc_status(status: libc::c_int) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn socket_len(bytes: usize) -> io::Result<libc::socklen_t> {
    libc::socklen_t::try_from(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket buffer too large"))
}

fn fill_random(mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match rand::getrandom(&mut *buf, GetRandomFlags::empty()) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "getrandom returned 0 bytes",
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(Errno::INTR) => {}
            Err(e) => return Err(io::Error::from(e)),
        }
    }
    Ok(())
}

pub(crate) fn random_u32() -> io::Result<u32> {
    let mut buf = [0u8; 4];
    fill_random(&mut buf)?;
    Ok(u32::from_ne_bytes(buf))
}

/// A shared time base for the client, helper and lease store. Includes suspend.
/// Use libc's typed entry point. The rustix vDSO dispatch traps on
/// ARM64 kernels that enforce control-flow integrity.
pub(crate) fn boot_time() -> io::Result<Duration> {
    let mut timestamp = libc::timespec {
        tv_sec: -1,
        tv_nsec: -1,
    };
    // SAFETY: `timestamp` is writable for the duration of the call.
    check_libc_status(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut timestamp) })?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid CLOCK_BOOTTIME");
    let secs = u64::try_from(timestamp.tv_sec).map_err(|_| invalid())?;
    let nanos = u32::try_from(timestamp.tv_nsec).map_err(|_| invalid())?;
    if nanos >= 1_000_000_000 {
        return Err(invalid());
    }
    Ok(Duration::new(secs, nanos))
}

/// Take ownership of the `count` descriptors a socket-activating launcher passed,
/// starting at fd 3, and mark them close-on-exec.
///
/// Call once, at startup, before `dhcp4d` opens descriptors of its own. Fails if
/// any of them is not open. The caller must still check what each one is.
pub(crate) fn take_inherited_fds(count: usize) -> io::Result<Vec<OwnedFd>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static TAKEN: AtomicBool = AtomicBool::new(false);
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Err(io::Error::other("inherited descriptors were already taken"));
    }
    let start = crate::server::activation::LISTEN_FDS_START;
    let mut fds = Vec::with_capacity(count);
    for i in 0..count {
        let raw = i32::try_from(i)
            .ok()
            .and_then(|i| start.checked_add(i))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "too many descriptors"))?;
        // SAFETY: F_GETFD only reads the descriptor table entry for `raw`.
        if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("inherited descriptor {raw}: {error}"),
            ));
        }
        // SAFETY: `raw` is open and was handed to this process by the launcher
        // (LISTEN_PID matched). Nothing else in `dhcp4d` refers to descriptors by
        // number, and `TAKEN` ensures each is wrapped in at most one `OwnedFd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        rustix::io::fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
        fds.push(fd);
    }
    Ok(fds)
}

/// Only options whose payload is one native `int`. In particular,
/// `SO_GET_FILTER` counts instructions and must use a separate buffer.
#[derive(Clone, Copy)]
enum IntegerOption {
    BoundInterface,
    FilterLocked,
    PacketAuxdata,
    NetlinkStrictCheck,
    NetlinkCapAck,
}

impl IntegerOption {
    fn level_and_name(self) -> (libc::c_int, libc::c_int) {
        match self {
            Self::BoundInterface => (libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX),
            Self::FilterLocked => (libc::SOL_SOCKET, libc::SO_LOCK_FILTER),
            Self::PacketAuxdata => (libc::SOL_PACKET, libc::PACKET_AUXDATA),
            Self::NetlinkStrictCheck => (libc::SOL_NETLINK, libc::NETLINK_GET_STRICT_CHK),
            Self::NetlinkCapAck => (libc::SOL_NETLINK, libc::NETLINK_CAP_ACK),
        }
    }

    fn read(self, fd: BorrowedFd<'_>) -> io::Result<libc::c_int> {
        let (level, name) = self.level_and_name();
        let mut value: libc::c_int = -1;
        let size = socket_len(size_of::<libc::c_int>())?;
        let mut len = size;
        // SAFETY: Each option writes at most one integer. Both the output
        // and its byte count remain writable for the duration of the call.
        check_libc_status(unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                level,
                name,
                (&raw mut value).cast(),
                &raw mut len,
            )
        })?;
        if len != size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(value)
    }

    fn set(self, fd: BorrowedFd<'_>, value: libc::c_int) -> io::Result<()> {
        let (level, name) = self.level_and_name();
        let len = socket_len(size_of::<libc::c_int>())?;
        // SAFETY: Each option reads one initialized integer, live throughout the call.
        check_libc_status(unsafe {
            libc::setsockopt(fd.as_raw_fd(), level, name, (&raw const value).cast(), len)
        })
    }
}

/// Request strict validation of netlink dumps and abbreviated error replies.
pub(crate) fn set_netlink_options(fd: BorrowedFd<'_>) -> io::Result<()> {
    IntegerOption::NetlinkStrictCheck.set(fd, 1)?;
    IntegerOption::NetlinkCapAck.set(fd, 1)
}

/// Ask Linux to include trusted receive-side checksum status on packet sockets.
pub(crate) fn enable_packet_auxdata(fd: BorrowedFd<'_>) -> io::Result<()> {
    IntegerOption::PacketAuxdata.set(fd, 1)
}

/// Bind `fd` to the network interface `ifindex` via `SO_BINDTOIFINDEX`.
pub(crate) fn bind_to_ifindex(fd: BorrowedFd<'_>, ifindex: IfIndex) -> io::Result<()> {
    IntegerOption::BoundInterface.set(fd, ifindex.as_i32())
}

/// Bind `fd` to a specific Linux network device via `SO_BINDTODEVICE` so multiple
/// VLAN sockets can bind the same port without collision.
pub(crate) fn bind_to_device(fd: BorrowedFd<'_>, iface: &IfaceName) -> io::Result<()> {
    let raw = iface.as_bytes();
    if raw.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name exceeds IFNAMSIZ",
        ));
    }
    let mut buf = [0u8; libc::IFNAMSIZ];
    buf[..raw.len()].copy_from_slice(raw);
    let len = socket_len(raw.len() + 1)?;
    // SAFETY: `fd` is a live socket descriptor; `buf` is a valid NUL-terminated
    // interface name buffer of length `len <= IFNAMSIZ`.
    check_libc_status(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_ptr().cast(),
            len,
        )
    })
}

/// The device `fd` is bound to with `SO_BINDTODEVICE`, or an empty name if none.
pub(crate) fn bound_device(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    use std::ffi::CStr;

    let mut buf = [0u8; libc::IFNAMSIZ];
    let mut len = socket_len(buf.len())?;
    // SAFETY: `fd` is a live descriptor; `buf` is writable for `len` bytes and
    // `len` is a valid in/out length the kernel updates to the bytes written.
    check_libc_status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    })?;
    if len == 0 {
        return Ok(Vec::new());
    }
    let written = usize::try_from(len).map_err(io::Error::other)?;
    let bytes = buf.get(..written).ok_or(io::ErrorKind::InvalidData)?;
    let name = CStr::from_bytes_with_nul(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(name.to_bytes().to_vec())
}

/// Linux uses zero for an unbound socket. Reject negative indices.
fn decode_ifindex(index: libc::c_int) -> io::Result<Option<IfIndex>> {
    let index = u32::try_from(index)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative interface index"))?;
    Ok(IfIndex::new(index))
}

/// The interface `fd` is bound to via `SO_BINDTODEVICE` or `SO_BINDTOIFINDEX`.
pub(crate) fn bound_ifindex(fd: BorrowedFd<'_>) -> io::Result<Option<IfIndex>> {
    decode_ifindex(IntegerOption::BoundInterface.read(fd)?)
}

fn empty_packet_address() -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: 0,
        sll_protocol: 0,
        sll_ifindex: 0,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    }
}

/// What `getsockname` reports for an `AF_PACKET` socket (see `packet(7)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PacketName {
    /// The interface it is bound to, if any.
    pub(crate) ifindex: Option<IfIndex>,
    /// The protocol it receives (`ETH_P_*`), in host byte order.
    pub(crate) protocol: u16,
    /// The interface's hardware type (`ARPHRD_*`), or 0 if unbound.
    pub(crate) hardware_type: u16,
    /// The interface's hardware address, if it is 6 bytes long.
    pub(crate) mac: Option<[u8; 6]>,
}

/// The local address of the `AF_PACKET` socket `fd`: its interface, protocol and
/// that interface's current hardware address.
pub(crate) fn packet_name(fd: BorrowedFd<'_>) -> io::Result<PacketName> {
    let mut len = socket_len(size_of::<libc::sockaddr_ll>())?;
    let mut address = empty_packet_address();
    // SAFETY: The descriptor is live. The kernel can write at most `len` bytes
    // to the address and reports the actual length in `len`.
    check_libc_status(unsafe {
        libc::getsockname(fd.as_raw_fd(), (&raw mut address).cast(), &raw mut len)
    })?;
    decode_packet_name(&address, usize::try_from(len).map_err(io::Error::other)?)
}

// getsockname reports the full length even if the address didn't fit in the buffer.
fn decode_packet_name(address: &libc::sockaddr_ll, written: usize) -> io::Result<PacketName> {
    let header = mem::offset_of!(libc::sockaddr_ll, sll_addr);
    let hardware_len = usize::from(address.sll_halen);
    if written > size_of::<libc::sockaddr_ll>() || written != header + hardware_len {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if libc::c_int::from(address.sll_family) != libc::AF_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not an AF_PACKET socket address",
        ));
    }
    let hardware_address = address
        .sll_addr
        .get(..hardware_len)
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(PacketName {
        ifindex: decode_ifindex(address.sll_ifindex)?,
        protocol: u16::from_be(address.sll_protocol),
        hardware_type: address.sll_hatype,
        mac: hardware_address.try_into().ok(),
    })
}

/// Enable packet delivery only on the selected interface and protocol.
pub(crate) fn bind_packet_iface(
    fd: BorrowedFd<'_>,
    ifindex: IfIndex,
    protocol_be: u16,
) -> io::Result<()> {
    let len = socket_len(size_of::<libc::sockaddr_ll>())?;
    let address = libc::sockaddr_ll {
        sll_family: libc::sa_family_t::try_from(libc::AF_PACKET)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "AF_PACKET out of range"))?,
        sll_protocol: protocol_be,
        sll_ifindex: ifindex.as_i32(),
        ..empty_packet_address()
    };
    // SAFETY: The descriptor is live and the initialized address has size `len`.
    check_libc_status(unsafe { libc::bind(fd.as_raw_fd(), (&raw const address).cast(), len) })
}

/// Own the instruction buffer until the kernel has copied the program.
fn with_filter_program(
    filter: &[FilterInsn],
    install: impl FnOnce(&libc::sock_fprog) -> io::Result<()>,
) -> io::Result<()> {
    let len = u16::try_from(filter.len()).map_err(io::Error::other)?;
    let mut instructions: Vec<libc::sock_filter> = filter
        .iter()
        .map(|insn| libc::sock_filter {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect();
    install(&libc::sock_fprog {
        len,
        filter: instructions.as_mut_ptr(),
    })
}

/// Attach the classic BPF program `filter` to `fd`.
pub(crate) fn attach_filter(fd: BorrowedFd<'_>, filter: &[FilterInsn]) -> io::Result<()> {
    with_filter_program(filter, |program| {
        let len = socket_len(size_of::<libc::sock_fprog>())?;
        // SAFETY: The descriptor is live. The kernel copies the header and
        // its instructions while both are borrowed by this call.
        check_libc_status(unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                ptr::from_ref(program).cast(),
                len,
            )
        })
    })
}

/// Prevent removal or replacement of the socket's filter.
pub(crate) fn lock_filter(fd: BorrowedFd<'_>) -> io::Result<()> {
    IntegerOption::FilterLocked.set(fd, 1)
}

/// Whether `fd`'s filter is locked (`SO_LOCK_FILTER`).
pub(crate) fn filter_locked(fd: BorrowedFd<'_>) -> io::Result<bool> {
    let value = IntegerOption::FilterLocked.read(fd)?;
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// The classic BPF program attached to `fd`, empty if none.
pub(crate) fn socket_filter(fd: BorrowedFd<'_>) -> io::Result<Vec<FilterInsn>> {
    // SO_GET_FILTER counts in instructions: asked with room for none, the
    // kernel answers how many there are.
    let mut count: libc::socklen_t = 0;
    // SAFETY: `fd` is live; with a length of 0 the kernel writes only `count`.
    check_libc_status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_GET_FILTER,
            ptr::null_mut(),
            &raw mut count,
        )
    })?;
    let wanted = usize::try_from(count).map_err(io::Error::other)?;
    if wanted == 0 {
        return Ok(Vec::new());
    }
    if wanted > usize::try_from(libc::BPF_MAXINSNS).map_err(io::Error::other)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let empty = libc::sock_filter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    };
    let mut program = vec![empty; wanted];
    // SAFETY: `fd` is live; `program` is writable for `count` instructions,
    // and the kernel writes back how many it copied.
    check_libc_status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_GET_FILTER,
            program.as_mut_ptr().cast(),
            &raw mut count,
        )
    })?;
    if usize::try_from(count).map_err(io::Error::other)? != wanted {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(program
        .iter()
        .map(|insn| FilterInsn {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect())
}

/// Install `program` as a seccomp filter on every thread of the process
/// (`SECCOMP_FILTER_FLAG_TSYNC`). The caller must already have set
/// `no_new_privs`.
pub(crate) fn install_seccomp(program: &[FilterInsn]) -> io::Result<()> {
    with_filter_program(program, |filter| {
        // SAFETY: The header and its instructions stay live until seccomp
        // finishes copying the program. The kernel retains no pointers.
        match unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_TSYNC,
                ptr::from_ref(filter),
            )
        } {
            0 => Ok(()),
            -1 => Err(io::Error::last_os_error()),
            tid => Err(io::Error::other(format!(
                "thread {tid} could not take the seccomp filter"
            ))),
        }
    })
}

// Linux uses (uid_t)-1 and (gid_t)-1 for missing peer credentials.
// An untouched output buffer must never identify the peer as root.
const INVALID_CREDENTIALS: libc::ucred = libc::ucred {
    pid: -1,
    uid: libc::uid_t::MAX,
    gid: libc::gid_t::MAX,
};

fn credential_uid(credentials: libc::ucred) -> io::Result<Uid> {
    if credentials.pid < 0
        || credentials.uid == INVALID_CREDENTIALS.uid
        || credentials.gid == INVALID_CREDENTIALS.gid
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Uid::from_raw(credentials.uid))
}

/// Linux reports PID 0 when the peer is in a sibling PID namespace. Keep
/// the kernel's signed pid_t in libc::ucred: rustix::UCred requires a nonzero Pid.
pub(crate) fn peer_uid(fd: BorrowedFd<'_>) -> io::Result<Uid> {
    let mut credentials = INVALID_CREDENTIALS;
    let size = socket_len(size_of::<libc::ucred>())?;
    let mut len = size;
    // SAFETY: getsockopt writes at most size bytes to the live ucred. Only
    // inspect the result after a successful, full-length write.
    check_libc_status(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut len,
        )
    })?;
    if len != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    credential_uid(credentials)
}

// SAFETY: CMSG_LEN(0) only calculates the aligned header size.
const CONTROL_HEADER_LEN: usize = unsafe { libc::CMSG_LEN(0) } as usize;

// musl's msghdr has private padding fields, so a struct literal cannot
// initialize it on both libc targets.
fn empty_message() -> libc::msghdr {
    // SAFETY: All fields are integers or raw pointers that may be null.
    unsafe { mem::zeroed() }
}

/// Metadata returned with one `SOCK_SEQPACKET` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReceivedMessage {
    /// Full message length, even when the caller's buffer was too small.
    pub(crate) len: usize,
    /// Absent when Linux did not attach credentials.
    pub(crate) sender: Option<Uid>,
}

/// Read a `SOCK_SEQPACKET` message and its sender across PID namespaces.
/// As in [`peer_uid`], the sender's PID can be zero.
/// Only accept complete credentials. Close any unsolicited descriptors.
pub(crate) fn recv_with_sender(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<ReceivedMessage> {
    // Align for cmsghdr and reserve only the space needed for credentials.
    const WORDS: usize = rustix::cmsg_space!(ScmCredentials(1)).div_ceil(size_of::<usize>());
    let mut payload = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0usize; WORDS];
    let mut message = empty_message();
    message.msg_iov = &raw mut payload;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    #[allow(
        clippy::useless_conversion,
        reason = "socklen_t on musl, size_t on glibc"
    )]
    {
        message.msg_controllen = mem::size_of_val(&control)
            .try_into()
            .map_err(io::Error::other)?;
    }
    // SAFETY: The iovec and both writable buffers stay live for the call.
    // The control buffer is word-aligned and its length is in bytes.
    let received = unsafe {
        libc::recvmsg(
            fd.as_raw_fd(),
            &raw mut message,
            libc::MSG_TRUNC | libc::MSG_CMSG_CLOEXEC,
        )
    };
    let len = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;

    // Even a truncated message can deliver descriptors that we must close.
    let mut sender = None;
    let mut invalid = message.msg_flags & libc::MSG_CTRUNC != 0;
    // SAFETY: recvmsg populated `message` and its aligned control buffer.
    let mut header_ptr = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
    // SAFETY: The CMSG helpers return null or an aligned header in `control`,
    // which stays live and unchanged throughout the loop.
    while let Some(header) = unsafe { header_ptr.as_ref() } {
        // SAFETY: `header_ptr` points to a complete kernel-supplied header.
        let data = unsafe { libc::CMSG_DATA(header_ptr) };
        #[allow(
            clippy::unnecessary_cast,
            reason = "socklen_t on musl, size_t on glibc"
        )]
        let payload_len = (header.cmsg_len as usize)
            .checked_sub(CONTROL_HEADER_LEN)
            .ok_or(io::ErrorKind::InvalidData)?;
        match (header.cmsg_level, header.cmsg_type) {
            (libc::SOL_SOCKET, libc::SCM_CREDENTIALS) => {
                if payload_len != size_of::<libc::ucred>() || sender.is_some() {
                    invalid = true;
                } else {
                    // SAFETY: The kernel supplied exactly one complete ucred.
                    sender = Some(unsafe { data.cast::<libc::ucred>().read_unaligned() });
                }
            }
            (libc::SOL_SOCKET, libc::SCM_RIGHTS) => {
                invalid = true;
                // SAFETY: Linux reported the bytes it copied into the live
                // control buffer. The payload need not be aligned for c_int.
                let bytes = unsafe { std::slice::from_raw_parts(data, payload_len) };
                let (slots, _) = bytes.as_chunks::<{ size_of::<libc::c_int>() }>();
                for &slot in slots {
                    let raw = libc::c_int::from_ne_bytes(slot);
                    // SAFETY: Each complete SCM_RIGHTS entry transfers ownership
                    // of a new descriptor. We consume each entry exactly once.
                    drop(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
            _ => {}
        }
        // SAFETY: `header_ptr` belongs to this message and its length came from Linux.
        header_ptr = unsafe { libc::CMSG_NXTHDR(&raw const message, header_ptr) };
    }
    if invalid {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(ReceivedMessage {
        len,
        sender: sender.map(credential_uid).transpose()?,
    })
}

/// Linux delivers PACKET_AUXDATA in the first control message. Use typed
/// storage so the header and status can be checked without pointer casts.
/// The kernel aligns each message to a machine word even on 64-bit musl,
/// where libc's cmsghdr fields have only four-byte alignment.
#[repr(C, align(8))]
struct PacketControl {
    header: libc::cmsghdr,
    data: libc::tpacket_auxdata,
}

impl PacketControl {
    const LENGTH: usize = mem::offset_of!(Self, data) + size_of::<libc::tpacket_auxdata>();

    fn empty() -> Self {
        // SAFETY: cmsghdr and tpacket_auxdata contain only integer fields.
        unsafe { mem::zeroed() }
    }

    fn checksum_pending(&self, flags: libc::c_int, written: usize) -> io::Result<bool> {
        if flags & libc::MSG_TRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated packet",
            ));
        }
        // Missing or incomplete metadata must never waive UDP verification.
        #[allow(
            clippy::unnecessary_cast,
            reason = "socklen_t on musl, size_t on glibc"
        )]
        let len = self.header.cmsg_len as usize;
        Ok(flags & libc::MSG_CTRUNC == 0
            && written <= size_of::<Self>()
            && (Self::LENGTH..=written).contains(&len)
            && self.header.cmsg_level == libc::SOL_PACKET
            && self.header.cmsg_type == libc::PACKET_AUXDATA
            && self.data.tp_status & libc::TP_STATUS_CSUMNOTREADY != 0)
    }
}

const _: () = {
    assert!(mem::offset_of!(PacketControl, data) == CONTROL_HEADER_LEN);
    assert!(
        size_of::<PacketControl>() >= PacketControl::LENGTH.next_multiple_of(size_of::<usize>())
    );
};

/// A complete frame and its kernel-supplied checksum status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReceivedPacket<'buffer> {
    pub(crate) bytes: &'buffer [u8],
    /// A virtual Ethernet link can deliver a frame before UDP checksum completion.
    pub(crate) checksum_pending: bool,
}

/// Read one frame without blocking. Reject truncation before exposing any bytes.
pub(crate) fn recv_packet<'buffer>(
    fd: BorrowedFd<'_>,
    buf: &'buffer mut [u8],
) -> io::Result<ReceivedPacket<'buffer>> {
    let mut payload = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = PacketControl::empty();
    let mut message = empty_message();
    message.msg_iov = &raw mut payload;
    message.msg_iovlen = 1;
    message.msg_control = (&raw mut control).cast();
    #[allow(
        clippy::useless_conversion,
        reason = "socklen_t on musl, size_t on glibc"
    )]
    {
        message.msg_controllen = size_of::<PacketControl>()
            .try_into()
            .map_err(io::Error::other)?;
    }
    // SAFETY: the iovec and both writable buffers are live, correctly
    // aligned and sized for the entire call. No pointers escape recvmsg.
    let received = unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut message, libc::MSG_DONTWAIT) };
    let len = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
    #[allow(
        clippy::unnecessary_cast,
        reason = "socklen_t on musl, size_t on glibc"
    )]
    let written = message.msg_controllen as usize;
    Ok(ReceivedPacket {
        bytes: buf.get(..len).ok_or(io::ErrorKind::InvalidData)?,
        checksum_pending: control.checksum_pending(message.msg_flags, written)?,
    })
}

/// Level-triggered cancellation for the single-threaded foreground runners.
/// Keep the signal pending until shutdown is complete, so every poll observes
/// cancellation. The saved mask must be restored on the thread that set it.
pub(crate) struct Shutdown(SignalFd);

impl Shutdown {
    pub(crate) fn try_new() -> io::Result<Self> {
        SignalFd::watch(&[libc::SIGTERM, libc::SIGINT]).map(Self)
    }

    #[must_use]
    pub(crate) fn requested(&self) -> bool {
        use rustix::event::{self, PollFd, PollFlags, Timespec};
        let mut fds = [PollFd::new(self, PollFlags::IN)];
        loop {
            match event::poll(&mut fds, Some(&Timespec::default())) {
                Err(Errno::INTR) => {}
                Ok(0) => return false,
                Ok(_) | Err(_) => return true,
            }
        }
    }
}

impl AsFd for Shutdown {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.fd.as_fd()
    }
}

/// The client consumes SIGUSR1 separately so it cannot cancel an ARP probe
/// or hide a pending shutdown.
pub(crate) struct Renewals(SignalFd);

impl Renewals {
    pub(crate) fn try_new() -> io::Result<Self> {
        SignalFd::watch(&[libc::SIGUSR1]).map(Self)
    }

    pub(crate) fn take(&self) -> io::Result<bool> {
        self.0.drain()
    }
}

impl AsFd for Renewals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.fd.as_fd()
    }
}

struct SignalFd {
    fd: OwnedFd,
    unblock: libc::sigset_t,
    // The saved mask belongs to this thread. The marker prevents Send and Sync.
    thread: PhantomData<Rc<()>>,
}

fn signal_set(signals: &[libc::c_int]) -> io::Result<libc::sigset_t> {
    // SAFETY: Linux sigset_t contains only unsigned integers. Initialize
    // even the words that libc leaves untouched.
    let mut set = unsafe { mem::zeroed() };
    // SAFETY: The set is live and exclusively borrowed for each call.
    check_libc_status(unsafe { libc::sigemptyset(&raw mut set) })?;
    for &signal in signals {
        // SAFETY: sigaddset validates the signal and writes to the initialized set.
        check_libc_status(unsafe { libc::sigaddset(&raw mut set, signal) })?;
    }
    Ok(set)
}

/// Apply a mask to the calling thread and return its previous mask.
fn change_mask(how: libc::c_int, set: &libc::sigset_t) -> io::Result<libc::sigset_t> {
    let mut previous = *set;
    // SAFETY: The two masks are initialized and do not overlap.
    match unsafe { libc::pthread_sigmask(how, set, &raw mut previous) } {
        0 => Ok(previous),
        errno => Err(io::Error::from_raw_os_error(errno)),
    }
}

impl SignalFd {
    fn watch(signals: &[libc::c_int]) -> io::Result<Self> {
        // Block first so signals arriving while signalfd opens stay pending.
        let mut set = signal_set(signals)?;
        let previous = change_mask(libc::SIG_BLOCK, &set)?;
        let fd = Self::open(&set).inspect_err(|_| {
            let _ = change_mask(libc::SIG_SETMASK, &previous);
        })?;

        // On drop, unblock only the signals this guard blocked.
        for &signal in signals {
            // SAFETY: sigaddset validated the signal and the saved mask is live.
            if unsafe { libc::sigismember(&raw const previous, signal) } == 1 {
                // SAFETY: signalfd has copied the mask, so we can edit our copy.
                unsafe { libc::sigdelset(&raw mut set, signal) };
            }
        }
        Ok(Self {
            fd,
            unblock: set,
            thread: PhantomData,
        })
    }

    fn open(set: &libc::sigset_t) -> io::Result<OwnedFd> {
        // SAFETY: signalfd reads the initialized set only during this call.
        let fd = unsafe { libc::signalfd(-1, set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Passing -1 created a fresh descriptor owned by this process.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn drain(&self) -> io::Result<bool> {
        // At most two different, coalesced standard signals per descriptor.
        let mut records = [0; 2 * size_of::<libc::signalfd_siginfo>()];
        loop {
            match rustix::io::read(&self.fd, &mut records) {
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(false),
                Ok(n) => return Ok(n != 0),
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Drop for SignalFd {
    fn drop(&mut self) {
        let _ = self.drain();
        let _ = change_mask(libc::SIG_UNBLOCK, &self.unblock);
    }
}

#[cfg(test)]
mod tests;

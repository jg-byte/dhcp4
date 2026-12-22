// SPDX-License-Identifier: GPL-3.0-only

//! The seccomp lock `dhcp4c` applies to itself once it has adopted the sockets
//! a launcher made for it, so that it cannot widen what they allow.
//!
//! A launcher's policy applies from `execve`, so it has to allow what starting
//! up needs: opening netlink sockets, connecting to `dhcp4net`, enabling
//! `PACKET_AUXDATA`. Once that is done, the lock removes what the provided
//! sockets would otherwise still allow an unprivileged holder:
//!
//! * rebinding a packet socket to another interface or protocol (`bind`);
//! * reconfiguring any of them (`setsockopt`, `ioctl`), which includes
//!   `PACKET_QDISC_BYPASS`, a transmit ring, or another device;
//! * sending through another interface: a packet socket's `sendto` can name
//!   any interface, and so can `sendmsg` on the UDP socket, with `IP_PKTINFO`,
//!   despite `SO_BINDTODEVICE`;
//! * new sockets, other than the `NETLINK_ROUTE` link monitor the client
//!   reopens after lost events, and copies of descriptors, which would carry a
//!   provided socket past rules that name its descriptor.
//!
//! What stays allowed on the provided sockets: receiving, `sendto` on the UDP
//! socket (which `SO_BINDTODEVICE` keeps on its interface), and sends without
//! a destination on the two packet sockets, which go out the interface each
//! is bound to. Both are `SOCK_RAW`, so the client writes the Ethernet header
//! itself and needs no destination. Each refused call fails with `EPERM`; a
//! call from another architecture's system call table stops the process.
//!
//! seccomp sees arguments, not the memory they point to, so a rule can test
//! whether a destination was given but not what it names. Hence a socket is
//! either allowed every destination it can reach or none.

use std::io;
use std::os::fd::RawFd;

use crate::raw::FilterInsn;

// Frozen `<linux/seccomp.h>` and `<linux/filter.h>` values.
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
#[cfg(target_arch = "x86_64")]
const BPF_JGE_K: u16 = 0x35;
const BPF_JA: u16 = 0x05;
const BPF_RET_K: u16 = 0x06;
/// `struct seccomp_data`: `nr`, then `arch`, then the instruction pointer,
/// then six 64-bit arguments.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARGS: u32 = 16;

/// The `AUDIT_ARCH_*` value of the system call table this build uses.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;
#[cfg(target_arch = "riscv64")]
const AUDIT_ARCH: u32 = 0xc000_00f3;

/// Calls refused whatever their arguments.
fn denied() -> Vec<libc::c_long> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut calls = vec![
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_pidfd_getfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_bpf,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_execve,
        libc::SYS_execveat,
    ];
    #[cfg(target_arch = "x86_64")]
    calls.push(libc::SYS_dup2);
    calls
}

/// Calls refused on a provided socket's descriptor, their first argument.
const PER_SOCKET: [libc::c_long; 5] = [
    libc::SYS_bind,
    libc::SYS_setsockopt,
    libc::SYS_ioctl,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
];

/// The descriptors of the sockets a launcher made for `dhcp4c`.
#[derive(Clone, Copy, Debug)]
pub struct ProvidedSockets {
    /// The DHCP UDP socket, bound to its interface.
    pub udp: RawFd,
    /// The DHCP packet socket, which may send only without a destination.
    pub packet: RawFd,
    /// The ARP socket, if any, likewise.
    pub arp: Option<RawFd>,
}

/// A jump target in [`Program`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Label {
    Allow,
    Deny,
    Kill,
    Socket,
    Fcntl,
    PerSocket,
    Sendto,
    Addressless,
}

enum Insn {
    Plain(FilterInsn),
    /// `jeq k`, to `on_true` or else to `on_false`; `None` is the next one.
    Jeq {
        k: u32,
        on_true: Option<Label>,
        on_false: Option<Label>,
    },
    #[cfg(target_arch = "x86_64")]
    Jge {
        k: u32,
        on_true: Label,
    },
    Ja(Label),
    Mark(Label),
}

/// A classic BPF program under construction, with symbolic jump targets.
#[derive(Default)]
struct Program(Vec<Insn>);

impl Program {
    fn load(&mut self, offset: u32) {
        self.0.push(Insn::Plain(FilterInsn {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: offset,
        }));
    }

    /// Load the low 32 bits of argument `index`: the whole value the kernel
    /// uses for an `int`, `unsigned int` or `socklen_t` argument.
    fn load_arg(&mut self, index: u32) {
        #[cfg(target_endian = "little")]
        self.load(OFFSET_ARGS + 8 * index);
        #[cfg(target_endian = "big")]
        self.load(OFFSET_ARGS + 8 * index + 4);
    }

    fn jump_if(&mut self, k: u32, to: Label) {
        self.0.push(Insn::Jeq {
            k,
            on_true: Some(to),
            on_false: None,
        });
    }

    fn jump_unless(&mut self, k: u32, to: Label) {
        self.0.push(Insn::Jeq {
            k,
            on_true: None,
            on_false: Some(to),
        });
    }

    fn ret(&mut self, value: u32) {
        self.0.push(Insn::Plain(FilterInsn {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: value,
        }));
    }

    fn mark(&mut self, label: Label) {
        self.0.push(Insn::Mark(label));
    }

    /// Resolve labels into offsets.
    fn assemble(self) -> io::Result<Vec<FilterInsn>> {
        let mut at = Vec::new();
        let mut index = 0usize;
        for insn in &self.0 {
            match insn {
                Insn::Mark(label) => at.push((*label, index)),
                _ => index += 1,
            }
        }
        let target = |label: Label, from: usize| -> io::Result<usize> {
            let to = at
                .iter()
                .find(|(l, _)| *l == label)
                .map(|(_, i)| *i)
                .ok_or_else(|| io::Error::other("seccomp program: missing label"))?;
            to.checked_sub(from + 1)
                .ok_or_else(|| io::Error::other("seccomp program: backward jump"))
        };
        let short = |offset: usize| {
            u8::try_from(offset).map_err(|_| io::Error::other("seccomp program: jump too far"))
        };
        let mut out = Vec::new();
        for insn in self.0 {
            let here = out.len();
            out.push(match insn {
                Insn::Mark(_) => continue,
                Insn::Plain(insn) => insn,
                Insn::Jeq {
                    k,
                    on_true,
                    on_false,
                } => FilterInsn {
                    code: BPF_JEQ_K,
                    jt: on_true.map_or(Ok(0), |l| target(l, here).and_then(short))?,
                    jf: on_false.map_or(Ok(0), |l| target(l, here).and_then(short))?,
                    k,
                },
                #[cfg(target_arch = "x86_64")]
                Insn::Jge { k, on_true } => FilterInsn {
                    code: BPF_JGE_K,
                    jt: short(target(on_true, here)?)?,
                    jf: 0,
                    k,
                },
                Insn::Ja(label) => FilterInsn {
                    code: BPF_JA,
                    jt: 0,
                    jf: 0,
                    k: u32::try_from(target(label, here)?).map_err(io::Error::other)?,
                },
            });
        }
        Ok(out)
    }
}

fn number(call: libc::c_long) -> io::Result<u32> {
    u32::try_from(call).map_err(io::Error::other)
}

fn fd(fd: RawFd) -> io::Result<u32> {
    u32::try_from(fd).map_err(|_| io::Error::other("negative descriptor"))
}

impl ProvidedSockets {
    /// The lock's seccomp program.
    ///
    /// # Errors
    ///
    /// A descriptor is negative, or the program cannot be assembled.
    pub fn program(&self) -> io::Result<Vec<FilterInsn>> {
        use Label::{Addressless, Allow, Deny, Fcntl, Kill, PerSocket, Sendto, Socket};
        let (udp, packet) = (fd(self.udp)?, fd(self.packet)?);
        let arp = self.arp.map(fd).transpose()?;
        let mut p = Program::default();
        p.load(OFFSET_ARCH);
        p.jump_unless(AUDIT_ARCH, Kill);
        p.load(OFFSET_NR);
        // The x32 system call table, reached with this bit set, has its own
        // numbers: refuse it along with other architectures'.
        #[cfg(target_arch = "x86_64")]
        p.0.push(Insn::Jge {
            k: 0x4000_0000,
            on_true: Kill,
        });
        for call in denied() {
            p.jump_if(number(call)?, Deny);
        }
        p.jump_if(number(libc::SYS_socket)?, Socket);
        p.jump_if(number(libc::SYS_fcntl)?, Fcntl);
        for call in PER_SOCKET {
            p.jump_if(number(call)?, PerSocket);
        }
        p.jump_if(number(libc::SYS_sendto)?, Sendto);
        p.ret(SECCOMP_RET_ALLOW);

        // socket(AF_NETLINK, _, NETLINK_ROUTE) only: the link monitor.
        p.mark(Socket);
        p.load_arg(0);
        p.jump_unless(number(libc::AF_NETLINK.into())?, Deny);
        p.load_arg(2);
        p.jump_unless(number(libc::NETLINK_ROUTE.into())?, Deny);
        p.0.push(Insn::Ja(Allow));

        // fcntl, but not F_DUPFD or F_DUPFD_CLOEXEC.
        p.mark(Fcntl);
        p.load_arg(1);
        p.jump_if(number(libc::F_DUPFD.into())?, Deny);
        p.jump_if(number(libc::F_DUPFD_CLOEXEC.into())?, Deny);
        p.0.push(Insn::Ja(Allow));

        p.mark(PerSocket);
        p.load_arg(0);
        p.jump_if(udp, Deny);
        p.jump_if(packet, Deny);
        if let Some(arp) = arp {
            p.jump_if(arp, Deny);
        }
        p.0.push(Insn::Ja(Allow));

        p.mark(Sendto);
        p.load_arg(0);
        p.jump_if(packet, Addressless);
        if let Some(arp) = arp {
            p.jump_if(arp, Addressless);
        }
        p.0.push(Insn::Ja(Allow));

        // A packet socket may send without a destination (an address length
        // of 0), which keeps the frame on the interface it is bound to.
        p.mark(Addressless);
        p.load_arg(5);
        p.jump_unless(0, Deny);

        p.mark(Allow);
        p.ret(SECCOMP_RET_ALLOW);
        p.mark(Deny);
        p.ret(SECCOMP_RET_ERRNO | u32::try_from(libc::EPERM).map_err(io::Error::other)?);
        p.mark(Kill);
        p.ret(SECCOMP_RET_KILL_PROCESS);
        p.assemble()
    }

    /// Lock the calling process (every thread) for good: set `no_new_privs`,
    /// then install [`ProvidedSockets::program`].
    ///
    /// # Errors
    ///
    /// The program cannot be built, or the kernel refused it.
    pub fn lock(&self) -> io::Result<()> {
        let program = self.program()?;
        rustix::thread::set_no_new_privs(true)?;
        crate::sys::install_seccomp(&program)
    }
}

#[cfg(test)]
mod tests;

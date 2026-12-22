// SPDX-License-Identifier: GPL-3.0-only

use super::{AUDIT_ARCH, ProvidedSockets, SECCOMP_RET_ALLOW, SECCOMP_RET_KILL_PROCESS};
use crate::raw::FilterInsn;

const UDP: i32 = 3;
const PACKET: i32 = 4;
const ARP: i32 = 5;
const OTHER: i32 = 9;
const EPERM: u32 = 0x0005_0000 | 1;

const SOCKETS: ProvidedSockets = ProvidedSockets {
    udp: UDP,
    packet: PACKET,
    arp: Some(ARP),
};

/// Run `program` on a `struct seccomp_data`, as the kernel does: the subset
/// of classic BPF a seccomp program may use, with every jump checked.
fn run(program: &[FilterInsn], arch: u32, nr: libc::c_long, args: [u64; 6]) -> u32 {
    let mut data = Vec::new();
    data.extend(u32::try_from(nr).unwrap().to_ne_bytes());
    data.extend(arch.to_ne_bytes());
    data.extend(0u64.to_ne_bytes());
    for arg in args {
        data.extend(arg.to_ne_bytes());
    }
    let mut acc = 0u32;
    let mut pc = 0usize;
    loop {
        let insn = program[pc];
        pc += 1;
        let skip = |offset: u8| usize::from(offset);
        match insn.code {
            0x20 => {
                let at = usize::try_from(insn.k).unwrap();
                assert!(at % 4 == 0 && at + 4 <= data.len(), "load at {at}");
                acc = u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
            }
            0x15 => pc += skip(if acc == insn.k { insn.jt } else { insn.jf }),
            0x35 => pc += skip(if acc >= insn.k { insn.jt } else { insn.jf }),
            0x05 => pc += usize::try_from(insn.k).unwrap(),
            0x06 => return insn.k,
            code => panic!("unexpected instruction {code:#x}"),
        }
        assert!(pc < program.len(), "ran off the end");
    }
}

fn verdict(nr: libc::c_long, args: [u64; 6]) -> u32 {
    run(&SOCKETS.program().unwrap(), AUDIT_ARCH, nr, args)
}

fn fd(fd: i32) -> u64 {
    u64::try_from(fd).unwrap()
}

#[test]
fn provided_sockets_cannot_be_rebound_or_reconfigured() {
    for call in [
        libc::SYS_bind,
        libc::SYS_setsockopt,
        libc::SYS_ioctl,
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
    ] {
        for provided in [UDP, PACKET, ARP] {
            assert_eq!(verdict(call, [fd(provided), 0, 0, 0, 0, 0]), EPERM);
            // The kernel takes the descriptor's low 32 bits; so must the lock.
            let disguised = fd(provided) | 1 << 32;
            assert_eq!(verdict(call, [disguised, 0, 0, 0, 0, 0]), EPERM);
        }
        // The client's own netlink sockets keep working.
        assert_eq!(verdict(call, [fd(OTHER), 0, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
    }
}

#[test]
fn only_address_less_sends_leave_the_packet_sockets() {
    let sendto =
        |socket: i32, addrlen: u64| verdict(libc::SYS_sendto, [fd(socket), 0, 64, 0, 0, addrlen]);
    assert_eq!(sendto(ARP, 0), SECCOMP_RET_ALLOW);
    assert_eq!(sendto(ARP, 20), EPERM);
    assert_eq!(
        sendto(ARP, 1 << 32),
        SECCOMP_RET_ALLOW,
        "addrlen is 32 bits"
    );
    assert_eq!(sendto(PACKET, 0), SECCOMP_RET_ALLOW);
    assert_eq!(sendto(PACKET, 20), EPERM);
    assert_eq!(sendto(PACKET, 12), EPERM);
    assert_eq!(sendto(UDP, 16), SECCOMP_RET_ALLOW);
    assert_eq!(sendto(OTHER, 12), SECCOMP_RET_ALLOW);
    let without_arp = ProvidedSockets {
        arp: None,
        ..SOCKETS
    };
    let program = without_arp.program().unwrap();
    let args = [fd(ARP), 0, 64, 0, 0, 20];
    assert_eq!(
        run(&program, AUDIT_ARCH, libc::SYS_sendto, args),
        SECCOMP_RET_ALLOW
    );
}

#[test]
fn no_new_sockets_but_the_link_monitor() {
    let socket = |domain: i32, protocol: i32| {
        let args = [
            u64::try_from(domain).unwrap(),
            u64::try_from(libc::SOCK_RAW).unwrap(),
            u64::try_from(protocol).unwrap(),
            0,
            0,
            0,
        ];
        verdict(libc::SYS_socket, args)
    };
    assert_eq!(
        socket(libc::AF_NETLINK, libc::NETLINK_ROUTE),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(socket(libc::AF_NETLINK, libc::NETLINK_GENERIC), EPERM);
    assert_eq!(socket(libc::AF_INET, 0), EPERM);
    assert_eq!(socket(libc::AF_UNIX, 0), EPERM);
    assert_eq!(socket(libc::AF_PACKET, 0), EPERM);
    for call in [
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_listen,
        libc::SYS_accept4,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_pidfd_getfd,
        libc::SYS_io_uring_setup,
        libc::SYS_execve,
    ] {
        assert_eq!(verdict(call, [fd(OTHER), 0, 0, 0, 0, 0]), EPERM);
    }
}

#[test]
fn descriptors_cannot_be_copied_past_the_rules() {
    let fcntl = |cmd: i32| {
        let args = [fd(PACKET), u64::try_from(cmd).unwrap(), 10, 0, 0, 0];
        verdict(libc::SYS_fcntl, args)
    };
    assert_eq!(fcntl(libc::F_DUPFD), EPERM);
    assert_eq!(fcntl(libc::F_DUPFD_CLOEXEC), EPERM);
    assert_eq!(fcntl(libc::F_GETFL), SECCOMP_RET_ALLOW);
    assert_eq!(fcntl(libc::F_SETFL), SECCOMP_RET_ALLOW);
}

#[test]
fn ordinary_calls_pass_and_other_tables_stop_the_process() {
    for call in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_recvfrom,
        libc::SYS_recvmsg,
        libc::SYS_openat,
        libc::SYS_close,
    ] {
        assert_eq!(
            verdict(call, [fd(PACKET), 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
    }
    let program = SOCKETS.program().unwrap();
    // AUDIT_ARCH_I386, the compat table on x86_64.
    assert_eq!(
        run(&program, 0x4000_0003, libc::SYS_read, [0; 6]),
        SECCOMP_RET_KILL_PROCESS
    );
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        run(&program, AUDIT_ARCH, 0x4000_0000 | libc::SYS_bind, [0; 6]),
        SECCOMP_RET_KILL_PROCESS
    );
}

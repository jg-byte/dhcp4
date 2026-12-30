// SPDX-License-Identifier: GPL-3.0-only

//! End-to-end `dhcp4d` + `dhcp4c` Linux kernel tests over isolated `veth`
//! pairs inside `unshare --net --mount`.
//!
//! Exercises the real compiled binaries (`AF_PACKET` raw sockets, `rtnetlink`
//! IPv4 address/route/MTU programming, `RTMGRP_LINK` carrier-flap detection,
//! `SIGTERM` cleanup / `DHCPRELEASE`, crash recovery via `INIT-REBOOT`, and
//! multi-VLAN `SO_BINDTODEVICE` lane isolation).
//!
//! Each test re-execs itself inside `unshare --net --mount` (avoiding
//! multithreaded `CLONE_NEWNS` restrictions), then uses `rustix::mount` for
//! private `/sys` mounting, `rustix::process` for daemon signaling, and RAII
//! guards that dump daemon logs on failure.
//!
//! Requires `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_ADMIN` (or userns), plus
//! `unshare` and `ip`; otherwise skips unless `DHCP4_REQUIRE_PRIVILEGED_TESTS` is set.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::output::show;
use rustix::mount::{MountFlags, MountPropagationFlags, mount, mount_change};
use rustix::process::{Pid, Signal, kill_process};

const DHCPD_BIN: &str = env!("CARGO_BIN_EXE_dhcp4d");
const DHCPC_BIN: &str = env!("CARGO_BIN_EXE_dhcp4c");
const ARP_HELPER_BIN: &str = env!("CARGO_BIN_EXE_dhcp4arp");
const CTL_BIN: &str = env!("CARGO_BIN_EXE_dhcp4ctl");
const NET_HELPER_BIN: &str = env!("CARGO_BIN_EXE_dhcp4net");
const NET_SOCKET_ENV: &str = "DHCP4_NET_SOCKET";
/// Set to have the client launcher leave the packet socket unfiltered.
const UNFILTERED_ENV: &str = "DHCP4_UNFILTERED_PACKET";
/// Set to have the client launcher exec [`socket_adversary`], not `dhcp4c`.
const ADVERSARY_ENV: &str = "DHCP4_SOCKET_ADVERSARY";
/// The users `dhcp4c` and `dhcp4net` run as in the helper tests.
const CLIENT_UID: u32 = 65534;
const HELPER_UID: u32 = 65533;
const INVENTORY_UID: u32 = 65532;
/// Where `dhcp4d` makes its own control listener.
const DEFAULT_CONTROL: &str = "/run/dhcp4d/control";
const CONTROL_PATH_ENV: &str = "DHCP4_CONTROL_PATH";
const IN_NETNS_ENV: &str = "DHCP4_IN_NETNS";
const ACTIVATION_IFACES_ENV: &str = "DHCP4_ACTIVATION_IFACES";
const ACTIVATION_ARGS_ENV: &str = "DHCP4_ACTIVATION_ARGS";
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const POLL_TIMEOUT: Duration = Duration::from_secs(10);

fn skipped(reason: std::fmt::Arguments<'_>) {
    assert!(
        std::env::var_os("DHCP4_REQUIRE_PRIVILEGED_TESTS").is_none(),
        "required privileged veth test could not run: {reason}"
    );
    eprintln!("skipped: {reason}");
}

fn netns_available() -> bool {
    let out = match Command::new("unshare")
        .args([
            "--net", "--mount", "--", "ip", "link", "set", "dev", "lo", "up",
        ])
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            skipped(format_args!("missing required tool `unshare`"));
            return false;
        }
        Err(err) => panic!("spawn unshare: {err}"),
    };
    if out.status.success() {
        return true;
    }
    let err = String::from_utf8_lossy(&out.stderr);
    skipped(format_args!(
        "isolated network/mount namespace unavailable: {}",
        err.trim()
    ));
    false
}

/// Re-exec the named test inside `unshare --net --mount` if not already there.
/// Returns `true` when already inside the isolated namespace (caller runs body).
fn enter_netns_or_reexec(test_name: &str) -> bool {
    if std::env::var_os(IN_NETNS_ENV).is_some() {
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .expect("mount_change(/, rprivate)");
        mount("sysfs", "/sys", "sysfs", MountFlags::empty(), None).expect("mount(sysfs, /sys)");
        run_ip(&["link", "set", "dev", "lo", "up"]);
        return true;
    }
    if !netns_available() {
        return false;
    }
    let exe = std::env::current_exe().expect("current_exe");
    let out = Command::new("unshare")
        .args(["--net", "--mount", "--"])
        .arg(exe)
        .args(["--exact", test_name, "--nocapture"])
        .env(IN_NETNS_ENV, "1")
        .output()
        .expect("spawn unshare");
    assert!(
        out.status.success(),
        "`{test_name}` failed in its network namespace: {}",
        show(&out)
    );
    // Report what the test skipped inside the namespace.
    for line in String::from_utf8_lossy(&out.stderr).lines() {
        if line.starts_with("skipped: ") {
            eprintln!("{line}");
        }
    }
    false
}

/// The launcher and client are outside the listener's PID namespace. Linux
/// reports their PID as zero but still authenticates the Unix credentials.
#[test]
fn peer_and_message_uids_survive_pid_namespaces() {
    use std::os::fd::AsFd;

    use dhcp4::seqpacket::{Received, adopt_listener, connect_path};
    use rustix::net::sockopt::set_socket_passcred;
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, listen, socket};

    const CHILD: &str = "DHCP4_PID_NAMESPACE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        assert_eq!(std::process::id(), 1);
        let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let peer = adopt_listener(fd).unwrap().accept().unwrap().unwrap();
        let uid = rustix::process::getuid().as_raw();
        assert_eq!(peer.uid, uid);
        set_socket_passcred(&peer.channel, true).unwrap();
        assert_eq!(
            peer.channel.recv_with_sender(&mut [0; 1]).unwrap(),
            Some((Received::Message(1), Some(uid)))
        );
        return;
    }
    if !netns_available() {
        return;
    }
    let tmp = TempDirGuard::new("pid-credentials");
    let path = tmp.0.join("ipc");
    let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
    bind(&listener, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    listen(&listener, 1).unwrap();
    let client = connect_path(&path, POLL_TIMEOUT).unwrap();
    set_socket_passcred(&client, true).unwrap();
    assert!(client.send(b"x").unwrap());
    let result = Command::new("unshare")
        .args(["--pid", "--fork", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "peer_and_message_uids_survive_pid_namespaces"])
        .env(CHILD, "1")
        .stdin(listener)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", show(&result));
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("dhcp4-veth-{label}-{}-{n}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DaemonGuard {
    name: &'static str,
    child: Option<Child>,
    log_path: PathBuf,
}

impl DaemonGuard {
    fn spawn(name: &'static str, bin: &str, args: &[&str], log_path: PathBuf) -> Self {
        // These run as root, with no account to switch to.
        let mut cmd = Command::new(bin);
        cmd.arg("--allow-root").args(args);
        Self::spawn_command(name, cmd, log_path)
    }

    fn spawn_command(name: &'static str, mut cmd: Command, log_path: PathBuf) -> Self {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap();
        let stderr = file.try_clone().unwrap();
        let child = cmd
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {name}: {e}"));
        Self {
            name,
            child: Some(child),
            log_path,
        }
    }

    /// Wait for the daemon to exit on its own, returning how it did.
    fn wait_exit(&mut self) -> std::process::ExitStatus {
        let mut child = self.child.take().unwrap();
        poll_until(self.name, || child.try_wait().unwrap())
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    fn stop(&mut self, signal: Signal) {
        if let Some(mut child) = self.child.take() {
            let _ = kill_process(Pid::from_child(&child), signal);
            let status = child.wait();
            if !std::thread::panicking() && signal != Signal::KILL {
                assert!(
                    status.unwrap().success(),
                    "{} failed to stop cleanly: {}",
                    self.name,
                    self.dump_log()
                );
            }
        }
    }

    fn dump_log(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.stop(Signal::TERM);
        if std::thread::panicking() {
            let log = self.dump_log();
            if !log.is_empty() {
                eprintln!(
                    "=== {} log ({}) ===\n{log}",
                    self.name,
                    self.log_path.display()
                );
            }
        }
    }
}

fn run_ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().expect("run ip");
    assert!(
        out.status.success(),
        "ip {} failed: {}",
        args.join(" "),
        show(&out)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn setup_veth_lane(server_if: &str, client_if: &str, server_cidr: &str) {
    run_ip(&[
        "link", "add", server_if, "type", "veth", "peer", "name", client_if,
    ]);
    run_ip(&["link", "set", "dev", server_if, "up"]);
    run_ip(&["addr", "add", server_cidr, "dev", server_if]);
    run_ip(&["link", "set", "dev", client_if, "up"]);
}

fn server_ifindex() -> dhcp4::netlink::IfIndex {
    fs::read_to_string("/sys/class/net/veth-s/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn observe_wan() -> dhcp4::netlink::linux::BoundPacketSocket {
    use dhcp4::netlink::linux::UnboundPacketSocket;
    use rustix::net::{SocketType, eth};
    UnboundPacketSocket::open(SocketType::RAW, eth::ALL)
        .unwrap()
        .bind_ifindex(server_ifindex(), None)
        .unwrap()
}

fn wait_for_frame(socket: &dhcp4::netlink::linux::BoundPacketSocket, expected: &[u8]) -> Instant {
    let mut rx = [0; 2048];
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero() && socket.poll_readable(remaining).unwrap(),
            "missing frame {expected:?}"
        );
        let len = match socket.recv_nonblocking(&mut rx) {
            // The packet socket reports the preceding forced carrier flap once.
            Err(e) if e.kind() == ErrorKind::NetworkDown => continue,
            result => result.unwrap(),
        };
        if rx[..len].starts_with(expected) {
            return Instant::now();
        }
    }
}

#[test]
fn delayed_offer_and_delayed_arp_claim_during_selection() {
    use std::net::Ipv4Addr;

    use dhcp4::arp::{build_arp_announce_frame, build_arp_probe_frame};
    use dhcp4::netlink::linux::bind_ifindex_udp;
    use dhcp4::server::Pool;
    use dhcp4::wire::{MessageType, decode};

    if !enter_netns_or_reexec("delayed_offer_and_delayed_arp_claim_during_selection") {
        return;
    }
    let tmp = TempDirGuard::new("delayed-claim");
    setup_veth_lane("veth-s", "veth-c", "10.0.40.1/24");
    let server = bind_ifindex_udp(server_ifindex(), 67).unwrap();
    server.set_read_timeout(Some(POLL_TIMEOUT)).unwrap();
    let observer = observe_wan();
    let mut pool = Pool::new(common::base_pool_cfg()).unwrap();
    let mut client = DaemonGuard::spawn(
        "dhcp4c",
        DHCPC_BIN,
        &["veth-c", "--acd"],
        tmp.0.join("client.log"),
    );
    let receive = |kind| {
        let mut bytes = [0; 1500];
        let (len, from) = server.recv_from(&mut bytes).unwrap();
        assert!(from.ip().is_unspecified());
        let packet = decode(&bytes[..len]).unwrap();
        assert_eq!(packet.msg_type, kind);
        packet
    };
    let discover = receive(MessageType::Discover);
    let (_, offer, len) = pool.handle(&discover, common::secs(1)).unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    server
        .send_to(&offer[..len], (Ipv4Addr::BROADCAST, 68))
        .unwrap();
    let request = receive(MessageType::Request);
    assert_eq!(request.secs, discover.secs);
    let (_, ack, len) = pool.handle(&request, common::secs(3)).unwrap();
    let ip = request.requested_ip.unwrap();
    server
        .send_to(&ack[..len], (Ipv4Addr::BROADCAST, 68))
        .unwrap();

    wait_for_frame(&observer, &build_arp_probe_frame(discover.mac, ip));
    std::thread::sleep(Duration::from_millis(1500));
    assert!(
        ipv4_cidr("veth-c").is_none(),
        "address bound before probing finished"
    );
    observer
        .send(&build_arp_announce_frame([2, 0, 0, 0, 0, 8], ip))
        .unwrap();
    let decline = receive(MessageType::Decline);
    assert_eq!(decline.requested_ip, Some(ip));
    assert_eq!(decline.server_id, request.server_id);
    assert!(ipv4_cidr("veth-c").is_none());
    assert!(!has_default_route("veth-c", None));
    client.stop(Signal::TERM);
}

fn ipv4_cidr(iface: &str) -> Option<String> {
    let out = run_ip(&["-4", "addr", "show", "dev", iface]);
    for line in out.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() == Some("inet") {
            return fields.next().map(str::to_owned);
        }
    }
    None
}

fn has_default_route(iface: &str, gateway: Option<&str>) -> bool {
    let out = run_ip(&["-4", "route", "show", "dev", iface]);
    match gateway {
        Some(gw) => out.contains(&format!("default via {gw}")),
        None => out.contains("default"),
    }
}

/// An administrator's default route at the same metric as the client's.
fn add_admin_default_route() {
    setup_veth_lane("admin-s", "admin-c", "10.201.0.1/24");
    run_ip(&["addr", "add", "10.201.0.2/24", "dev", "admin-c"]);
    run_ip(&[
        "route",
        "add",
        "default",
        "via",
        "10.201.0.1",
        "dev",
        "admin-c",
    ]);
}

fn assert_admin_default_route() {
    let out = run_ip(&["-4", "route", "show", "default", "dev", "admin-c"]);
    assert_eq!(out.trim(), "default via 10.201.0.1", "admin route lost");
}

fn read_mtu(iface: &str) -> u32 {
    fs::read_to_string(format!("/sys/class/net/{iface}/mtu"))
        .expect("read sysfs mtu")
        .trim()
        .parse()
        .expect("parse mtu")
}

fn poll_until<T>(desc: &str, f: impl FnMut() -> Option<T>) -> T {
    poll_for(desc, POLL_TIMEOUT, f)
}

fn poll_for<T>(desc: &str, timeout: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {desc}");
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn valid_seconds(cidr: &str) -> u32 {
    let output = run_ip(&["-4", "-o", "addr", "show", "dev", "veth-c"]);
    let line = output
        .lines()
        .find(|line| line.split_whitespace().any(|word| word == cidr))
        .unwrap();
    line.split_once("valid_lft ")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap()
        .strip_suffix("sec")
        .unwrap_or_else(|| panic!("not a finite address: {line}"))
        .parse()
        .unwrap()
}

fn wait_bound(state_file: &Path) -> String {
    poll_until("veth-c lease", || {
        let cidr = ipv4_cidr("veth-c")?;
        if has_default_route("veth-c", Some("10.200.1.1")) && state_file.is_file() {
            Some(cidr)
        } else {
            None
        }
    })
}

fn wait_deconfigured(state_file: &Path) {
    poll_until("veth-c deconfig", || {
        if ipv4_cidr("veth-c").is_none()
            && !has_default_route("veth-c", None)
            && !state_file.exists()
        {
            Some(())
        } else {
            None
        }
    });
}

fn wait_metadata(metadata: &Path) {
    poll_until("current lease metadata", || {
        let contents = fs::read(metadata).ok()?;
        let lease: serde_json::Value = serde_json::from_slice(&contents).unwrap();
        assert_eq!(lease["ip"], "10.200.1.17");
        assert_eq!(lease["dnsServers"], serde_json::json!(["10.200.1.1"]));
        assert_eq!(lease["gateway"], "10.200.1.1");
        Some(())
    });
}

#[test]
fn veth_dora_carrier_flap_crash_recovery_and_sigterm_release() {
    if !enter_netns_or_reexec("veth_dora_carrier_flap_crash_recovery_and_sigterm_release") {
        return;
    }

    let tmp = TempDirGuard::new("lifecycle");
    let lease_dir = tmp.0.join("leases");
    fs::create_dir_all(&lease_dir).unwrap();
    let state_file = tmp.0.join("wan.state");
    let lease_file = lease_dir.join("veth-s.leases");
    let metadata = tmp.0.join("wan.json");
    let server_log = tmp.0.join("dhcpd.log");
    let client_log = tmp.0.join("dhcpc.log");

    setup_veth_lane("veth-s", "veth-c", "10.200.1.1/24");
    add_admin_default_route();

    // Both ends live in the same isolated network namespace. Permit the
    // server to receive a unicast RELEASE sourced from another local device.
    fs::write("/proc/sys/net/ipv4/conf/veth-s/accept_local", "1").unwrap();
    let mac = "02:11:22:33:44:55";
    let pool_spec = "iface=veth-s,reserve=02:11:22:33:44:55=10.200.1.17,server=10.200.1.1,cidr=10.200.1.0/24,lease=60s,\
                     start=10.200.1.10,end=10.200.1.20,router=10.200.1.1,dns=10.200.1.1,mtu=1420";
    let lease_dir_s = lease_dir.to_str().unwrap();
    let state_s = state_file.to_str().unwrap();

    let server_args = [
        "--pool",
        pool_spec,
        "--lease-dir",
        lease_dir_s,
        "--lease-backend",
        "file",
    ];
    let client_args = [
        "veth-c",
        "--mac",
        mac,
        "--accept-mtu",
        "--state-file",
        state_s,
        "--lease-file",
        metadata.to_str().unwrap(),
    ];
    let start_server = || DaemonGuard::spawn("dhcp4d", DHCPD_BIN, &server_args, server_log.clone());
    let start_client = || DaemonGuard::spawn("dhcp4c", DHCPC_BIN, &client_args, client_log.clone());
    let mut server = start_server();
    let mut client = start_client();

    // 1. Real DORA + netlink address/route/MTU + recovery file + lease file.
    let bound = wait_bound(&state_file);
    wait_metadata(&metadata);
    let assigned_ip = bound.split('/').next().unwrap().to_owned();
    assert_eq!(bound, "10.200.1.17/24");
    assert_eq!(
        run_ip(&["-4", "route", "show", "default", "dev", "veth-c"]).trim(),
        "default via 10.200.1.1 proto dhcp src 10.200.1.17 metric 1024"
    );
    assert_admin_default_route();
    // The administrator's route has the lower metric, so it is the one in use.
    assert!(run_ip(&["-4", "route", "get", "192.0.2.99"]).contains("via 10.201.0.1 dev admin-c"));
    assert_eq!(
        fs::read_to_string("/sys/class/net/veth-c/address")
            .unwrap()
            .trim(),
        mac
    );
    assert_eq!(read_mtu("veth-c"), 1420);
    let saved = fs::read_to_string(&lease_file).unwrap();
    assert!(saved.contains(&assigned_ip));

    // 2. Carrier flap (RTMGRP_LINK): link down clears IP/route/MTU/state; link up re-acquires.
    run_ip(&["link", "set", "dev", "veth-s", "down"]);
    wait_deconfigured(&state_file);
    assert!(!metadata.exists());
    assert_eq!(read_mtu("veth-c"), 1500);
    assert_admin_default_route();
    run_ip(&["link", "set", "dev", "veth-s", "up"]);
    let bound2 = wait_bound(&state_file);
    wait_metadata(&metadata);
    assert_eq!(bound2.split('/').next().unwrap(), assigned_ip);
    assert_eq!(read_mtu("veth-c"), 1420);

    // 3. Crash client (SIGKILL) + restart server (SIGTERM) -> INIT-REBOOT from persisted state.
    client.stop(Signal::KILL);
    server.stop(Signal::TERM);

    // Require fresh publication. The address and recovery record survive SIGKILL.
    fs::remove_file(&metadata).unwrap();
    server = start_server();
    client = start_client();

    let bound3 = wait_bound(&state_file);
    wait_metadata(&metadata);
    assert_eq!(bound3.split('/').next().unwrap(), assigned_ip);
    assert_eq!(read_mtu("veth-c"), 1420);
    assert_admin_default_route();

    // 4. Crash without a recovery record: the route left behind is the
    //    client's own, so installing the same lease again must succeed.
    client.stop(Signal::KILL);
    fs::remove_file(&state_file).unwrap();
    fs::remove_file(&metadata).unwrap();
    // The lost record held the MTU to restore; the restarted client takes
    // whatever the link has as its baseline.
    run_ip(&["link", "set", "dev", "veth-c", "mtu", "1500"]);
    client = start_client();
    let bound4 = wait_bound(&state_file);
    wait_metadata(&metadata);
    assert_eq!(bound4.split('/').next().unwrap(), assigned_ip);
    assert_admin_default_route();

    // 5. Graceful SIGTERM sends DHCPRELEASE and cleans up interface + server lease table.
    client.stop(Signal::TERM);
    wait_deconfigured(&state_file);
    assert!(!metadata.exists());
    assert_eq!(read_mtu("veth-c"), 1500);
    assert_admin_default_route();
    poll_until("server lease release", || {
        let leases = fs::read_to_string(&lease_file).ok()?;
        (!leases.contains(&assigned_ip)).then_some(())
    });
    server.stop(Signal::TERM);
}

#[test]
fn manual_renewal_preserves_metadata_without_installing_a_default_route() {
    if !enter_netns_or_reexec(
        "manual_renewal_preserves_metadata_without_installing_a_default_route",
    ) {
        return;
    }
    let tmp = TempDirGuard::new("manual-renew");
    let state = tmp.0.join("wan.state");
    let metadata = tmp.0.join("wan.json");
    setup_veth_lane("veth-s", "veth-c", "10.200.1.1/24");
    for iface in ["veth-s", "veth-c"] {
        fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/accept_local"), "1").unwrap();
    }
    let pool = "iface=veth-s,server=10.200.1.1,cidr=10.200.1.0/24,lease=1h,\
                start=10.200.1.17,end=10.200.1.17,router=10.200.1.1,dns=10.200.1.1";
    let _server = DaemonGuard::spawn(
        "dhcp4d",
        DHCPD_BIN,
        &["--pool", pool],
        tmp.0.join("server.log"),
    );
    let mut client = DaemonGuard::spawn(
        "dhcp4c",
        DHCPC_BIN,
        &[
            "veth-c",
            "--state-file",
            state.to_str().unwrap(),
            "--lease-file",
            metadata.to_str().unwrap(),
            "--require-gateway",
            "--no-default-route",
        ],
        tmp.0.join("client.log"),
    );
    wait_metadata(&metadata);
    assert!(!has_default_route("veth-c", None));
    // Only a fresh ACK can republish the lease this far ahead of T1.
    fs::remove_file(&metadata).unwrap();
    kill_process(
        Pid::from_child(client.child.as_ref().unwrap()),
        Signal::USR1,
    )
    .unwrap();
    wait_metadata(&metadata);
    assert_eq!(ipv4_cidr("veth-c").as_deref(), Some("10.200.1.17/24"));
    assert!(!has_default_route("veth-c", None));
    assert_eq!(
        fs::read_to_string(&state)
            .unwrap()
            .split_whitespace()
            .nth(3),
        Some("-")
    );
    client.stop(Signal::TERM);
    wait_deconfigured(&state);
}

#[test]
fn unchanged_renewal_reinstalls_a_missing_default_route_and_extends_the_address() {
    if !enter_netns_or_reexec(
        "unchanged_renewal_reinstalls_a_missing_default_route_and_extends_the_address",
    ) {
        return;
    }
    let tmp = TempDirGuard::new("renewal");
    let state = tmp.0.join("wan.state");
    setup_veth_lane("veth-s", "veth-c", "10.200.1.1/24");
    for iface in ["veth-s", "veth-c"] {
        fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/accept_local"), "1").unwrap();
    }
    let pool = "iface=veth-s,server=10.200.1.1,cidr=10.200.1.0/24,lease=60s,\
                start=10.200.1.10,end=10.200.1.20,router=10.200.1.1";
    let _server = DaemonGuard::spawn(
        "dhcp4d",
        DHCPD_BIN,
        &["--pool", pool],
        tmp.0.join("server.log"),
    );
    let mut client = DaemonGuard::spawn(
        "dhcp4c",
        DHCPC_BIN,
        &["veth-c", "--state-file", state.to_str().unwrap()],
        tmp.0.join("client.log"),
    );
    let bound = wait_bound(&state);
    let before = valid_seconds(&bound);
    let original_routes = default_routes("veth-c");
    run_ip(&[
        "route", "del", "default", "dev", "veth-c", "proto", "dhcp", "metric", "1024",
    ]);
    assert!(!has_default_route("veth-c", None));
    let since = Instant::now();
    poll_for("renewed route", Duration::from_secs(59), || {
        (default_routes("veth-c") == original_routes).then_some(())
    });
    let after = valid_seconds(&bound);
    assert!(
        u64::from(after) + since.elapsed().as_secs() > u64::from(before) + 15,
        "lifetime did not advance on renewal: {before} -> {after}"
    );
    client.stop(Signal::TERM);
    wait_deconfigured(&state);
}

/// The interface's IPv4 addresses, as `ip/prefix`.
fn addresses(iface: &str) -> Vec<String> {
    run_ip(&["-4", "-o", "addr", "show", "dev", iface])
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            fields.find(|&f| f == "inet")?;
            fields.next().map(str::to_owned)
        })
        .collect()
}

/// The interface's IPv4 default routes, one line each.
fn default_routes(iface: &str) -> Vec<String> {
    run_ip(&["-4", "route", "show", "default", "dev", iface])
        .lines()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The client removes only the routes and addresses it marked: not an
/// administrator's address on its interface, not a `proto dhcp` default route
/// with another metric, and not an address the administrator configured that
/// a lease then offers.
#[test]
fn veth_client_removes_only_what_it_marked() {
    if !enter_netns_or_reexec("veth_client_removes_only_what_it_marked") {
        return;
    }
    let tmp = TempDirGuard::new("ownership");
    let state_file = tmp.0.join("wan.state");
    let client_log = tmp.0.join("dhcpc.log");
    setup_veth_lane("veth-s", "veth-c", "10.200.1.1/24");
    run_ip(&["addr", "add", "10.202.0.5/24", "dev", "veth-c"]);
    let other_metric = "default via 10.200.1.2 proto dhcp metric 2048 onlink";
    run_ip(&[
        "route",
        "add",
        "default",
        "via",
        "10.200.1.2",
        "dev",
        "veth-c",
        "proto",
        "dhcp",
        "metric",
        "2048",
        "onlink",
    ]);
    let assert_admin_settings = || {
        assert!(addresses("veth-c").contains(&"10.202.0.5/24".to_owned()));
        assert!(default_routes("veth-c").contains(&other_metric.to_owned()));
    };
    let mac = "02:11:22:33:44:66";
    let start_server = |ip: &str, router: &str, label: &str| {
        let lease_dir = tmp.0.join(label);
        fs::create_dir_all(&lease_dir).unwrap();
        let pool = format!(
            "iface=veth-s,reserve={mac}={ip},server=10.200.1.1,cidr=10.200.1.0/24,lease=60s,\
             start=10.200.1.10,end=10.200.1.20,router={router}"
        );
        let args = ["--pool", &pool, "--lease-dir", lease_dir.to_str().unwrap()];
        DaemonGuard::spawn(
            "dhcp4d",
            DHCPD_BIN,
            &args,
            tmp.0.join(format!("{label}.log")),
        )
    };
    let start_client = || {
        let args = [
            "veth-c",
            "--mac",
            mac,
            "--state-file",
            state_file.to_str().unwrap(),
        ];
        DaemonGuard::spawn("dhcp4c", DHCPC_BIN, &args, client_log.clone())
    };
    let wait_lease = |ip: &str, router: &str| {
        let ours = format!("default via {router} proto dhcp src {ip} metric 1024");
        poll_until("lease", || {
            (addresses("veth-c").contains(&format!("{ip}/24"))
                && default_routes("veth-c").contains(&ours)
                && state_file.is_file())
            .then_some(())
        });
    };

    // 1. A lease, beside the administrator's address and route.
    let mut server = start_server("10.200.1.17", "10.200.1.1", "first");
    let mut client = start_client();
    wait_lease("10.200.1.17", "10.200.1.1");
    assert_admin_settings();

    // 2. Crash without a recovery record; the next lease has another address
    //    and gateway. Startup removes the old ones, and nothing else.
    client.stop(Signal::KILL);
    server.stop(Signal::TERM);
    fs::remove_file(&state_file).unwrap();
    server = start_server("10.200.1.18", "10.200.1.2", "second");
    client = start_client();
    wait_lease("10.200.1.18", "10.200.1.2");
    assert!(!addresses("veth-c").contains(&"10.200.1.17/24".to_owned()));
    assert_eq!(
        default_routes("veth-c"),
        [
            "default via 10.200.1.2 proto dhcp src 10.200.1.18 metric 1024".to_owned(),
            other_metric.to_owned()
        ]
    );
    assert_admin_settings();

    // 3. Release removes the lease's address and route, and nothing else.
    client.stop(Signal::TERM);
    poll_until("release", || {
        (addresses("veth-c") == ["10.202.0.5/24"] && !state_file.exists()).then_some(())
    });
    assert_eq!(default_routes("veth-c"), [other_metric.to_owned()]);

    // 4. The administrator configures the leased address. The client refuses
    //    to take it over, and a restart that finds the record naming it
    //    leaves it alone too.
    run_ip(&["addr", "add", "10.200.1.18/24", "dev", "veth-c"]);
    for _ in 0..2 {
        let mut refused = start_client();
        assert!(!refused.wait_exit().success());
        assert!(refused.dump_log().contains("not from dhcp4c"));
        assert!(addresses("veth-c").contains(&"10.200.1.18/24".to_owned()));
        assert_admin_settings();
    }
    server.stop(Signal::TERM);
}

#[test]
fn multi_vlan_lanes_serve_isolated_subnets() {
    if !enter_netns_or_reexec("multi_vlan_lanes_serve_isolated_subnets") {
        return;
    }

    let tmp = TempDirGuard::new("multivlan");
    setup_veth_lane("veth-s1", "veth-c1", "10.200.11.1/24");
    setup_veth_lane("veth-s2", "veth-c2", "10.200.12.1/24");

    let pool1 = "iface=veth-s1,server=10.200.11.1,cidr=10.200.11.0/24,lease=60s,\
                 start=10.200.11.10,end=10.200.11.20,router=10.200.11.1";
    let pool2 = "iface=veth-s2,server=10.200.12.1,cidr=10.200.12.0/24,lease=60s,\
                 start=10.200.12.10,end=10.200.12.20,router=10.200.12.1";

    let mut dhcpd = DaemonGuard::spawn(
        "dhcp4d",
        DHCPD_BIN,
        &["--pool", pool1, "--pool", pool2],
        tmp.0.join("dhcpd.log"),
    );
    let c1_state = tmp.0.join("c1.state");
    let c2_state = tmp.0.join("c2.state");
    let mut c1 = DaemonGuard::spawn(
        "dhcp4c-1",
        DHCPC_BIN,
        &["veth-c1", "--state-file", c1_state.to_str().unwrap()],
        tmp.0.join("c1.log"),
    );
    let mut c2 = DaemonGuard::spawn(
        "dhcp4c-2",
        DHCPC_BIN,
        &["veth-c2", "--state-file", c2_state.to_str().unwrap()],
        tmp.0.join("c2.log"),
    );

    let (ip1, ip2) = poll_until("both VLAN lanes bound", || {
        Some((ipv4_cidr("veth-c1")?, ipv4_cidr("veth-c2")?))
    });
    // Even as root, each keeps only what it still uses.
    for (daemon, kept) in [(&dhcpd, 0), (&c1, NET_ADMIN | NET_RAW)] {
        assert_confined(daemon.pid(), 0, kept);
    }
    assert!(
        ip1.starts_with("10.200.11.") && ip1.ends_with("/24"),
        "unexpected veth-c1 address: {ip1}"
    );
    assert!(
        ip2.starts_with("10.200.12.") && ip2.ends_with("/24"),
        "unexpected veth-c2 address: {ip2}"
    );

    c1.stop(Signal::INT);
    c2.stop(Signal::TERM);
    dhcpd.stop(Signal::INT);
    assert!(!c1_state.exists() && !c2_state.exists());
    assert!(ipv4_cidr("veth-c1").is_none() && ipv4_cidr("veth-c2").is_none());
}

/// Run an activated service without retaining the launcher's capability sets.
/// Changing UID alone preserves inheritable capabilities in some test runners.
fn unprivileged(uid: u32) -> Command {
    let mut cmd = Command::new("setpriv");
    cmd.args([
        &format!("--reuid={uid}"),
        &format!("--regid={uid}"),
        "--clear-groups",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--bounding-set=-all",
        "--",
    ]);
    cmd
}

/// Bind `:67` on each interface in `$DHCP4_ACTIVATION_IFACES` (comma-separated), as a
/// privileged launcher would, then exec `dhcp4d` as UID/GID 65534, with no
/// capabilities, holding those sockets as descriptors 3, 4, ...
#[test]
#[ignore = "launcher exec'd by socket_activated_dhcp4d_serves_without_privileges"]
fn socket_activation_launcher() {
    use dhcp4::netlink::IfaceName;
    use dhcp4::netlink::linux::bind_iface_udp;

    let Ok(ifaces) = std::env::var(ACTIVATION_IFACES_ENV) else {
        return;
    };
    let sockets: Vec<_> = ifaces
        .split(',')
        .map(|name| {
            let sock = bind_iface_udp(&IfaceName::parse(name).unwrap(), 67, None).unwrap();
            (name, sock.into())
        })
        .collect();
    let mut cmd = unprivileged(CLIENT_UID);
    cmd.arg(DHCPD_BIN)
        .args(std::env::var(ACTIVATION_ARGS_ENV).unwrap().split('\n'));
    let err = common::exec_activated(cmd, &sockets);
    panic!("exec dhcp4d: {err}");
}

#[test]
fn socket_activated_dhcp4d_serves_without_privileges() {
    if !enter_netns_or_reexec("socket_activated_dhcp4d_serves_without_privileges") {
        return;
    }

    let tmp = TempDirGuard::new("activation");
    setup_veth_lane("veth-s1", "veth-c1", "10.200.21.1/24");
    setup_veth_lane("veth-s2", "veth-c2", "10.200.22.1/24");
    let pool1 = "iface=veth-s1,server=10.200.21.1,cidr=10.200.21.0/24,lease=60s,\
                 start=10.200.21.10,end=10.200.21.20,router=10.200.21.1";
    let pool2 = "iface=veth-s2,server=10.200.22.1,cidr=10.200.22.0/24,lease=60s,\
                 start=10.200.22.10,end=10.200.22.20,router=10.200.22.1";

    // Sockets in the opposite order to the pools: names, not order, pick the lane.
    let mut launcher = Command::new(std::env::current_exe().unwrap());
    launcher
        .args([
            "--exact",
            "socket_activation_launcher",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ACTIVATION_IFACES_ENV, "veth-s2,veth-s1")
        .env(
            ACTIVATION_ARGS_ENV,
            ["--pool", pool1, "--pool", pool2].join("\n"),
        );
    let mut dhcpd = DaemonGuard::spawn_command("dhcp4d", launcher, tmp.0.join("dhcpd.log"));

    let status_path = format!("/proc/{}/status", dhcpd.pid());
    poll_until("dhcp4d to drop privileges", || {
        let status = fs::read_to_string(&status_path).ok()?;
        status.contains("Uid:\t65534").then_some(())
    });
    assert_unprivileged(dhcpd.pid());

    let c1_state = tmp.0.join("c1.state");
    let c2_state = tmp.0.join("c2.state");
    let mut c1 = DaemonGuard::spawn(
        "dhcp4c-1",
        DHCPC_BIN,
        &["veth-c1", "--state-file", c1_state.to_str().unwrap()],
        tmp.0.join("c1.log"),
    );
    let mut c2 = DaemonGuard::spawn(
        "dhcp4c-2",
        DHCPC_BIN,
        &["veth-c2", "--state-file", c2_state.to_str().unwrap()],
        tmp.0.join("c2.log"),
    );
    let (ip1, ip2) = poll_until("both activated lanes bound", || {
        Some((ipv4_cidr("veth-c1")?, ipv4_cidr("veth-c2")?))
    });
    assert!(ip1.starts_with("10.200.21."), "veth-c1: {ip1}");
    assert!(ip2.starts_with("10.200.22."), "veth-c2: {ip2}");

    c1.stop(Signal::TERM);
    c2.stop(Signal::TERM);
    dhcpd.stop(Signal::TERM);
}

/// `adopt_iface_arp` accepts exactly the ARP socket a launcher creates for a lane,
/// matched to the interface its DHCP socket is bound to, and refuses packet sockets
/// that receive more than ARP, on another lane, or on a non-Ethernet link.
#[test]
fn arp_sockets_are_adopted_only_for_their_lane() {
    use std::os::fd::OwnedFd;

    use dhcp4::netlink::linux::{
        UnboundPacketSocket, adopt_iface_arp, adopt_iface_udp, bind_iface_udp, bound_ifindex,
    };
    use dhcp4::netlink::{IfIndex, IfaceName};
    use rustix::net::{SocketType, eth};

    if !enter_netns_or_reexec("arp_sockets_are_adopted_only_for_their_lane") {
        return;
    }
    setup_veth_lane("veth-s1", "veth-c1", "10.200.31.1/24");
    setup_veth_lane("veth-s2", "veth-c2", "10.200.32.1/24");
    let iface = IfaceName::parse("veth-s1").unwrap();
    let ifindex_of = |name: &str| -> IfIndex {
        fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };

    // The lane's index comes from its adopted DHCP socket, not a new socket.
    let dhcp = bind_iface_udp(&iface, 67, None).unwrap();
    let dhcp = adopt_iface_udp(dhcp.into(), &iface, 67).unwrap();
    let ifindex = bound_ifindex(&dhcp).unwrap().unwrap();
    assert_eq!(ifindex, ifindex_of("veth-s1"));

    let packet = |kind, proto, on: Option<IfIndex>| -> OwnedFd {
        let sock = UnboundPacketSocket::open(kind, proto).unwrap();
        match on {
            Some(index) => OwnedFd::from(sock.bind_ifindex(index, None).unwrap()),
            None => OwnedFd::from(sock),
        }
    };

    let arp = adopt_iface_arp(
        packet(SocketType::RAW, eth::ARP, Some(ifindex)),
        &iface,
        ifindex,
    )
    .unwrap();
    assert_eq!(arp.ifindex(), ifindex);
    let mac: Vec<String> = arp.mac().get().iter().map(|b| format!("{b:02x}")).collect();
    let link = fs::read_to_string("/sys/class/net/veth-s1/address").unwrap();
    assert_eq!(mac.join(":"), link.trim());
    let flags = rustix::fs::fcntl_getfl(arp.socket()).unwrap();
    assert!(flags.contains(rustix::fs::OFlags::NONBLOCK));

    for (fd, expected) in [
        (
            packet(SocketType::RAW, eth::ALL, Some(ifindex)),
            "receives protocol 0x0003, expected ARP (0x0806)",
        ),
        (
            packet(SocketType::DGRAM, eth::ARP, Some(ifindex)),
            "not a raw (SOCK_RAW) packet socket",
        ),
        (
            packet(SocketType::RAW, eth::ARP, None),
            "receives protocol 0x0000",
        ),
        (
            packet(SocketType::RAW, eth::ARP, Some(ifindex_of("veth-s2"))),
            "bound to interface index",
        ),
    ] {
        let Err(err) = adopt_iface_arp(fd, &iface, ifindex) else {
            panic!("adopted an ARP socket that should be refused: {expected}");
        };
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
        assert!(err.to_string().contains(expected), "{err}");
    }

    let lo = IfaceName::parse("lo").unwrap();
    let lo_index = ifindex_of("lo");
    let Err(err) = adopt_iface_arp(
        packet(SocketType::RAW, eth::ARP, Some(lo_index)),
        &lo,
        lo_index,
    ) else {
        panic!("adopted an ARP socket on a loopback link");
    };
    assert!(
        err.to_string().contains("lo is not an Ethernet interface"),
        "{err}"
    );
}

/// The address of `iface` in network namespace `ns`, if it has one.
fn ipv4_cidr_in(ns: &str, iface: &str) -> Option<String> {
    let out = run_ip(&["-n", ns, "-4", "addr", "show", "dev", iface]);
    out.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        (fields.next() == Some("inet")).then(|| fields.next().map(str::to_owned))?
    })
}

/// The process whose command name is `comm`, if one runs.
fn child_pid(parent: u32, comm: &str) -> Option<u32> {
    fs::read_dir("/proc").ok()?.find_map(|entry| {
        let entry = entry.ok()?;
        let pid = entry.file_name().to_str()?.parse().ok()?;
        let name = fs::read_to_string(entry.path().join("comm")).ok()?;
        if name.trim() != comm {
            return None;
        }
        let status = fs::read_to_string(entry.path().join("status")).ok()?;
        status
            .lines()
            .any(|line| line == format!("PPid:\t{parent}"))
            .then_some(pid)
    })
}

/// Assert `pid` runs as nobody holding no capability.
fn assert_unprivileged(pid: u32) {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    assert!(
        status
            .lines()
            .any(|l| l == "Uid:\t65534\t65534\t65534\t65534"),
        "{status}"
    );
    for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        assert_eq!(status_mask(&status, set), 0, "kept {set}: {status}");
    }
}

/// The server on bridge `br-s` (10.200.41.1/24), with clients on `veth-c1`
/// and `veth-c2` and a host already using 10.200.41.10 on `veth-sq`, each in
/// a namespace of its own (`c1`, `c2`, `squatter`).
fn setup_probe_bridge() {
    // A rootless user cannot create /run/netns on the host. Give iproute2
    // private runtime directories before it creates any named namespaces.
    mount("tmpfs", "/run", "tmpfs", MountFlags::empty(), None).unwrap();
    if fs::canonicalize("/var/run").unwrap() != Path::new("/run") {
        mount("tmpfs", "/var/run", "tmpfs", MountFlags::empty(), None).unwrap();
    }
    run_ip(&[
        "link",
        "add",
        "br-s",
        "address",
        "02:00:00:00:41:01",
        "type",
        "bridge",
    ]);
    run_ip(&["addr", "add", "10.200.41.1/24", "dev", "br-s"]);
    run_ip(&["link", "set", "dev", "br-s", "up"]);
    for (port, peer, ns) in [
        ("veth-c1b", "veth-c1", "c1"),
        ("veth-c2b", "veth-c2", "c2"),
        ("veth-sqb", "veth-sq", "squatter"),
    ] {
        run_ip(&["netns", "add", ns]);
        run_ip(&["link", "add", port, "type", "veth", "peer", "name", peer]);
        run_ip(&["link", "set", "dev", port, "master", "br-s", "up"]);
        run_ip(&["link", "set", "dev", peer, "netns", ns]);
        run_ip(&["-n", ns, "link", "set", "dev", peer, "up"]);
    }
    run_ip(&[
        "-n",
        "squatter",
        "addr",
        "add",
        "10.200.41.10/24",
        "dev",
        "veth-sq",
    ]);
}

/// As a privileged launcher would: open `br-s`'s ARP socket and a channel,
/// start `dhcp4arp` as nobody holding them as `arp.br-s` and `arp-ipc`, then
/// bind `br-s`'s `:67` and exec `dhcp4d` as nobody holding it and the other
/// end of the channel, with the arguments in `$DHCP4_ACTIVATION_ARGS`.
#[test]
#[ignore = "launcher exec'd by arp_probing_offers_around_an_address_in_use_and_outlives_its_helper"]
fn arp_probe_launcher() {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::PermissionsExt;

    use dhcp4::netlink::linux::{UnboundPacketSocket, bind_iface_udp};
    use dhcp4::netlink::{IfIndex, IfaceName};
    use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_setfd};
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, eth, socket, socketpair,
    };

    let Ok(args) = std::env::var(ACTIVATION_ARGS_ENV) else {
        return;
    };
    let iface = IfaceName::parse("br-s").unwrap();
    let ifindex: IfIndex = fs::read_to_string("/sys/class/net/br-s/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // The helper's sockets, as descriptors 3 and 4.
    let arp = OwnedFd::from(
        UnboundPacketSocket::open(SocketType::RAW, eth::ARP)
            .unwrap()
            .bind_ifindex(ifindex, None)
            .unwrap(),
    );
    let (helper_end, server_end) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    assert_eq!((arp.as_raw_fd(), helper_end.as_raw_fd()), (3, 4));
    for fd in [&arp, &helper_end] {
        fcntl_setfd(fd, FdFlags::empty()).unwrap();
    }
    // `sh` sets LISTEN_PID to its own PID, which exec keeps for dhcp4arp.
    // The helper takes dhcp4d's own settings.
    #[expect(
        clippy::zombie_processes,
        reason = "this process becomes dhcp4d, the helper's parent until both exit"
    )]
    unprivileged(CLIENT_UID)
        .args([
            "sh",
            "-c",
            r#"LISTEN_PID=$$ exec "$0" "$@""#,
            ARP_HELPER_BIN,
        ])
        .args(args.split('\n'))
        .env("LISTEN_FDS", "2")
        .env("LISTEN_FDNAMES", "arp.br-s:arp-ipc")
        .spawn()
        .unwrap();
    drop((arp, helper_end));

    // dhcp4d's sockets, as descriptors 3, 4 and 5: the management listener
    // at `$DHCP4_CONTROL_PATH` is open to anyone, so the test can ask as
    // another user.
    let dhcp = OwnedFd::from(bind_iface_udp(&iface, 67, None).unwrap());
    let channel = fcntl_dupfd_cloexec(&server_end, 4).unwrap();
    drop(server_end);
    let control_path = std::env::var(CONTROL_PATH_ENV).unwrap();
    let control = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
    rustix::net::bind(&control, &SocketAddrUnix::new(&control_path).unwrap()).unwrap();
    rustix::net::listen(&control, 8).unwrap();
    fs::set_permissions(&control_path, fs::Permissions::from_mode(0o666)).unwrap();
    let mut cmd = unprivileged(CLIENT_UID);
    cmd.arg(DHCPD_BIN).args(args.split('\n'));
    let sockets = [
        ("dhcp.br-s", dhcp),
        ("arp-ipc", channel),
        ("control", control),
    ];
    let err = common::exec_activated(cmd, &sockets);
    panic!("exec dhcp4d: {err}");
}

/// Run `dhcp4ctl` as `uid` against the listener at `control`: its exit code
/// and the JSON it printed.
fn dhcp4ctl(control: &Path, uid: u32, args: &[&str]) -> (Option<i32>, serde_json::Value) {
    use std::os::unix::process::CommandExt;
    let out = Command::new(CTL_BIN)
        .arg("--socket")
        .arg(control)
        .args(args)
        .uid(uid)
        .gid(uid)
        .output()
        .unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "dhcp4ctl {args:?}: {e}: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), json)
}

/// Once c1 is bound to .11 and .10 is quarantined, `dhcp4ctl` sees it all as
/// root, and states but no identities as another user, who cannot look a
/// client up by its hardware address either.
fn check_management(control: &Path) {
    let mac = fs::read_to_string("/sys/class/net/veth-c1/address").ok();
    let mac = mac.unwrap_or_else(|| {
        let out = Command::new("ip")
            .args([
                "netns",
                "exec",
                "c1",
                "cat",
                "/sys/class/net/veth-c1/address",
            ])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    });
    let mac = mac.trim();

    let (code, status) = dhcp4ctl(control, 0, &["status"]);
    assert_eq!(code, Some(0), "{status}");
    assert_eq!(
        (
            &status["arpProbe"],
            &status["leaseSaving"],
            &status["pools"]
        ),
        (&"ready".into(), &"ok".into(), &1.into()),
        "{status}"
    );
    let (_, pools) = dhcp4ctl(control, 0, &["pools"]);
    let counts = &pools["items"][0]["addresses"];
    assert_eq!(
        (&counts["bound"], &counts["quarantined"], &counts["free"]),
        (&1.into(), &1.into(), &1.into()),
        "{pools}"
    );
    let (_, bound) = dhcp4ctl(
        control,
        0,
        &["lease", "--iface", "br-s", "--address", "10.200.41.11"],
    );
    let lease = &bound["items"][0];
    assert_eq!(
        (&lease["state"], &lease["leasequery"], &lease["mac"]),
        (&"bound".into(), &"active".into(), &mac.into()),
        "{bound}"
    );
    let (_, declined) = dhcp4ctl(
        control,
        0,
        &["lease", "--iface", "br-s", "--address", "10.200.41.10"],
    );
    assert_eq!(declined["items"][0]["state"], "quarantined", "{declined}");
    let (code, unknown) = dhcp4ctl(
        control,
        0,
        &["lease", "--iface", "br-s", "--address", "10.200.41.200"],
    );
    assert_eq!(
        (code, &unknown["leasequery"]),
        (Some(1), &"unknown".into()),
        "{unknown}"
    );
    let (_, by_mac) = dhcp4ctl(control, 0, &["lease", "--mac", mac]);
    assert_eq!(by_mac["items"][0]["address"], "10.200.41.11", "{by_mac}");

    let (code, hidden) = dhcp4ctl(control, 1000, &["leases", "--state", "bound"]);
    assert_eq!(code, Some(0), "{hidden}");
    assert_eq!(hidden["identitiesWithheld"], true, "{hidden}");
    let lease = &hidden["items"][0];
    assert_eq!(
        (&lease["address"], &lease["mac"], &lease["clientId"]),
        (
            &"10.200.41.11".into(),
            &serde_json::Value::Null,
            &serde_json::Value::Null
        ),
        "{hidden}"
    );
    let (code, refused) = dhcp4ctl(control, 1000, &["lease", "--mac", mac]);
    assert_eq!(code, Some(1), "{refused}");
    assert_eq!(
        refused["error"],
        "client identities are not shown to this user"
    );

    let (_, statistics) = dhcp4ctl(control, 0, &["statistics"]);
    let (code, capacity) = dhcp4ctl(control, 0, &["statistics", "--pools"]);
    assert_eq!(code, Some(0), "{capacity}");
    assert_eq!(capacity["items"][0]["dynamicFree"], 1);
    assert_eq!(capacity["items"][0]["exhaustions"], 0);
    assert!(
        statistics["probes"]["conflict"].as_u64() >= Some(1),
        "{statistics}"
    );
    assert!(
        statistics["control"]["refused"].as_u64() >= Some(2),
        "{statistics}"
    );
}

/// `dhcp4d` probes through `dhcp4arp`, neither privileged: an address another
/// host answers ARP for is quarantined, saved, and skipped, and the client is
/// offered the next. When the helper dies, `dhcp4d` keeps running but offers
/// no new address, since it can no longer learn whether one is in use.
#[test]
fn arp_probing_offers_around_an_address_in_use_and_outlives_its_helper() {
    use std::os::unix::fs::{PermissionsExt, chown};

    if !enter_netns_or_reexec("arp_probing_offers_around_an_address_in_use_and_outlives_its_helper")
    {
        return;
    }
    let tmp = TempDirGuard::new("arp-probe");
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
    let control = tmp.0.join("control");
    let lease_dir = tmp.0.join("leases");
    fs::create_dir(&lease_dir).unwrap();
    chown(&lease_dir, Some(65534), Some(65534)).unwrap();
    fs::set_permissions(&lease_dir, fs::Permissions::from_mode(0o700)).unwrap();

    setup_probe_bridge();

    let pool = "iface=br-s,server=10.200.41.1,cidr=10.200.41.0/24,lease=60s,\
                start=10.200.41.10,end=10.200.41.12,router=10.200.41.1";
    let mut launcher = Command::new(std::env::current_exe().unwrap());
    launcher
        .args([
            "--exact",
            "arp_probe_launcher",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(
            ACTIVATION_ARGS_ENV,
            [
                "--pool",
                pool,
                "--arp-probe",
                "--control",
                "--lease-dir",
                lease_dir.to_str().unwrap(),
                "--lease-backend",
                "file",
            ]
            .join("\n"),
        )
        .env(CONTROL_PATH_ENV, &control);
    let mut dhcpd = DaemonGuard::spawn_command("dhcp4d", launcher, tmp.0.join("dhcpd.log"));
    let helper = poll_until("dhcp4arp to start", || child_pid(dhcpd.pid(), "dhcp4arp"));
    poll_until("dhcp4d to drop privileges", || {
        let status = fs::read_to_string(format!("/proc/{}/status", dhcpd.pid())).ok()?;
        status.contains("Uid:\t65534").then_some(())
    });
    assert_unprivileged(dhcpd.pid());
    assert_unprivileged(helper);

    let client = |ns: &str, name: &'static str| {
        let state = tmp.0.join(format!("{name}.state"));
        let mut cmd = Command::new("ip");
        cmd.args([
            "netns",
            "exec",
            ns,
            DHCPC_BIN,
            "--allow-root",
            &format!("veth-{ns}"),
        ])
        .args(["--state-file", state.to_str().unwrap()]);
        DaemonGuard::spawn_command(name, cmd, tmp.0.join(format!("{name}.log")))
    };
    let mut c1 = client("c1", "dhcp4c-1");
    let bound = poll_until("c1 bound", || ipv4_cidr_in("c1", "veth-c1"));
    assert_eq!(bound, "10.200.41.11/24", "offered the address in use");
    poll_until("the quarantine to be saved", || {
        fs::read_dir(&lease_dir).ok()?.find_map(|entry| {
            let text = fs::read_to_string(entry.ok()?.path()).ok()?;
            text.contains("10.200.41.10").then_some(())
        })
    });

    check_management(&control);

    kill_process(
        Pid::from_raw(helper.try_into().unwrap()).unwrap(),
        Signal::KILL,
    )
    .unwrap();
    poll_until("dhcp4d to notice the helper is gone", || {
        dhcpd
            .dump_log()
            .contains("lost the ARP helper")
            .then_some(())
    });
    let (_, status) = dhcp4ctl(&control, 0, &["status"]);
    assert_eq!(status["arpProbe"], "helper lost", "{status}");
    let mut c2 = client("c2", "dhcp4c-2");
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(
        ipv4_cidr_in("c2", "veth-c2"),
        None,
        "offered an address it could not probe"
    );
    assert!(
        dhcpd.child.as_mut().unwrap().try_wait().unwrap().is_none(),
        "dhcp4d exited without its helper:\n{}",
        dhcpd.dump_log()
    );

    c2.stop(Signal::TERM);
    c1.stop(Signal::TERM);
    dhcpd.stop(Signal::TERM);
}

/// Pass the server a listening IPC socket and the separate helper only
/// its filtered ARP socket, as independent service managers do.
#[test]
#[ignore = "launcher exec'd by supervised_arp_helper_can_restart_without_the_server"]
fn supervised_arp_launcher() {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;

    use dhcp4::netlink::linux::{UnboundPacketSocket, bind_iface_udp};
    use dhcp4::netlink::{IfIndex, IfaceName};
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, eth, socket};

    let Some(dir) = std::env::var_os("DHCP4_ARP_PROFILE").map(PathBuf::from) else {
        return;
    };
    let config = dir.join("server.json");
    if let Ok(mode) = std::env::var("DHCP4_ARP_WORKER") {
        let index: IfIndex = fs::read_to_string("/sys/class/net/br-s/ifindex")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let arp = UnboundPacketSocket::open(SocketType::RAW, eth::ARP).unwrap();
        if mode != "unfiltered" {
            arp.attach_locked_filter(&dhcp4::raw::ARP_FILTER).unwrap();
        }
        let arp = OwnedFd::from(arp.bind_ifindex(index, None).unwrap());
        let mut cmd = unprivileged(HELPER_UID);
        cmd.arg(ARP_HELPER_BIN).arg("--config").arg(config);
        panic!(
            "exec dhcp4arp: {}",
            common::exec_activated(cmd, &[("arp.br-s", arp)])
        );
    }
    let listen = |name: &str| {
        let path = dir.join(name);
        let fd = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
        rustix::net::bind(&fd, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        rustix::net::listen(&fd, 4).unwrap();
        // Allow a test connection from the wrong UID. The daemon must reject it.
        fs::set_permissions(path, fs::Permissions::from_mode(0o666)).unwrap();
        fd
    };
    let iface = IfaceName::parse("br-s").unwrap();
    let sockets = [
        (
            "dhcp.br-s",
            OwnedFd::from(bind_iface_udp(&iface, 67, None).unwrap()),
        ),
        ("arp-ipc", listen("arp")),
        ("control", listen("control")),
    ];
    let mut cmd = unprivileged(CLIENT_UID);
    cmd.arg(DHCPD_BIN).arg("--config").arg(config);
    panic!("exec dhcp4d: {}", common::exec_activated(cmd, &sockets));
}

fn check_arp_helper_guards(path: &Path, start: &impl Fn(&'static str) -> DaemonGuard) {
    use std::os::unix::fs::PermissionsExt;

    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, socket_with};

    let mut unfiltered = start("unfiltered");
    assert!(!unfiltered.wait_exit().success());
    assert!(unfiltered.dump_log().contains("no receive filter"));

    // A listener created by the launcher cannot vouch for the process
    // sending requests. The helper must check the first message itself.
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    rustix::net::bind(&fd, &SocketAddrUnix::new(path).unwrap()).unwrap();
    rustix::net::listen(&fd, 1).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o666)).unwrap();
    let listener = dhcp4::seqpacket::adopt_listener(fd).unwrap();
    let mut worker = start("wrong-sender");
    let connection = poll_until("helper connection", || listener.accept().unwrap());
    assert_eq!(connection.uid, HELPER_UID);
    assert!(connection.channel.send(b"unauthorized").unwrap());
    assert!(!worker.wait_exit().success());
    assert!(worker.dump_log().contains("wrong dhcp4d sender UID"));
    fs::remove_file(path).unwrap();
}

fn check_reload(control: &Path, mac: &str) {
    use std::os::unix::fs::PermissionsExt;
    let file = control.with_file_name("reservations.json");
    let replace = |owner: &str, uid| {
        let config = serde_json::json!({"pools":[{
            "iface":"br-s", "server":"10.200.41.1",
            "reservations":[{"mac":owner,"ip":"10.200.41.11"}]
        }]});
        fs::write(&file, config.to_string()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        dhcp4ctl(
            control,
            uid,
            &["reload-reservations", file.to_str().unwrap()],
        )
    };
    let (code, denied) = replace(mac, INVENTORY_UID);
    assert_eq!(code, Some(1), "{denied}");
    assert_eq!(denied["error"], "forbidden");
    let (code, conflict) = replace("02:00:00:00:00:ee", 0);
    assert_eq!(code, Some(1), "{conflict}");
    assert_eq!(conflict["error"], "conflict");
    assert_eq!(conflict["state"], "bound");
    assert!(conflict["remainingSeconds"].as_u64().unwrap() > 0);
    assert!(!conflict.to_string().contains(mac));
    let (code, applied) = replace(mac, 0);
    assert_eq!(code, Some(0), "{applied}");
    assert_eq!(applied["applied"], true);
    let (_, inventory) = dhcp4ctl(control, INVENTORY_UID, &["inventory", "--names"]);
    assert!(
        inventory["leases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["mac"] == mac
                && row["reserved"] == true
                && row["hostname"] == "test-printer")
    );
}

fn check_inventory(control: &Path) {
    let (code, inventory) = dhcp4ctl(control, INVENTORY_UID, &["inventory"]);
    assert_eq!(code, Some(0), "{inventory}");
    assert_eq!(inventory["version"], 1);
    let leases = inventory["leases"].as_array().unwrap();
    let bound = leases.iter().find(|row| row["state"] == "bound").unwrap();
    assert_eq!(bound["interface"], "br-s");
    assert_eq!(bound["address"], "10.200.41.11");
    let mac = bound["mac"].as_str().unwrap();
    assert!(bound.get("hostname").is_none());
    let (code, named) = dhcp4ctl(control, INVENTORY_UID, &["inventory", "--names"]);
    assert_eq!(code, Some(0), "{named}");
    assert_eq!(named["version"], 2);
    let rows = named["leases"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|row| row["mac"] == mac && row["hostname"] == "test-printer")
    );
    assert!(rows.iter().all(|row| row.get("clientId").is_none()
        && row.get("reservedFor").is_none()
        && (row["state"] == "bound" || row.get("hostname").is_none())));
    let (code, names_denied) = dhcp4ctl(control, HELPER_UID, &["inventory", "--names"]);
    assert_eq!(code, Some(1), "{names_denied}");
    check_reload(control, mac);
    assert!(
        leases
            .iter()
            .all(|row| row.get("clientId").is_none() && row.get("reservedFor").is_none())
    );
    let (code, denied) = dhcp4ctl(control, INVENTORY_UID, &["lease", "--mac", mac]);
    assert_eq!(code, Some(1), "{denied}");
    let (code, denied) = dhcp4ctl(control, HELPER_UID, &["inventory"]);
    assert_eq!(code, Some(1), "{denied}");
    assert_eq!(names_denied, denied);
}

#[test]
fn supervised_arp_helper_can_restart_without_the_server() {
    use std::os::unix::fs::PermissionsExt;

    use dhcp4::seqpacket::{Received, connect_path};

    if !enter_netns_or_reexec("supervised_arp_helper_can_restart_without_the_server") {
        return;
    }
    setup_probe_bridge();
    let tmp = TempDirGuard::new("arp-supervised");
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
    let path = tmp.0.join("arp");
    let control = tmp.0.join("control");
    let config = serde_json::json!({
        "control": true, "allowReservationReload": true,
        "inventoryUid": INVENTORY_UID,
        "arpProbe": true,
        "arpHelper": { "socket": path, "helperUid": HELPER_UID, "serverUid": CLIENT_UID },
        "pools": [{
            "preserveClientName": true, "iface": "br-s", "server": "10.200.41.1", "cidr": "10.200.41.0/24",
            "lease": "60s", "start": "10.200.41.10", "end": "10.200.41.12"
        }]
    });
    fs::write(
        tmp.0.join("server.json"),
        serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();

    let start = |name: &'static str| {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "supervised_arp_launcher",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("DHCP4_ARP_PROFILE", &tmp.0);
        if name != "dhcp4d" {
            cmd.env("DHCP4_ARP_WORKER", name);
        }
        DaemonGuard::spawn_command(name, cmd, tmp.0.join(name))
    };
    let wait = |expected: &str| {
        poll_until("ARP helper state", || {
            let (_, status) = dhcp4ctl(&control, 0, &["status"]);
            (status["arpProbe"] == expected).then_some(())
        });
    };
    let client = |ns: &'static str| {
        let mut cmd = Command::new("ip");
        cmd.args([
            "netns",
            "exec",
            ns,
            DHCPC_BIN,
            "--allow-root",
            &format!("veth-{ns}"),
            "--hostname",
            "test-printer",
        ]);
        DaemonGuard::spawn_command(ns, cmd, tmp.0.join(ns))
    };
    check_arp_helper_guards(&path, &start);

    let mut server = start("dhcp4d");
    poll_until("supervised server", || control.exists().then_some(()));
    let stranger = connect_path(&path, POLL_TIMEOUT).unwrap();
    assert_eq!(stranger.recv(&mut [0; 64]).unwrap(), Some(Received::Closed));
    wait("helper lost");

    let mut helper = start("dhcp4arp");
    wait("ready");
    let mut first = client("c1");
    assert_eq!(
        poll_until("first lease", || ipv4_cidr_in("c1", "veth-c1")),
        "10.200.41.11/24"
    );
    let (_, stats) = dhcp4ctl(&control, 0, &["statistics"]);
    assert_eq!(stats["probes"]["conflict"], 1, "{stats}");

    check_inventory(&control);

    helper.stop(Signal::KILL);
    wait("helper lost");
    let mut second = client("c2");
    poll_until("probe refused without helper", || {
        let (_, stats) = dhcp4ctl(&control, 0, &["statistics"]);
        (stats["probes"]["failed"].as_u64()? > 0).then_some(())
    });
    assert!(ipv4_cidr_in("c2", "veth-c2").is_none());
    let mut replacement = start("dhcp4arp");
    wait("ready");
    assert_eq!(
        poll_until("second lease", || ipv4_cidr_in("c2", "veth-c2")),
        "10.200.41.12/24"
    );
    assert_eq!(
        ipv4_cidr_in("c1", "veth-c1").as_deref(),
        Some("10.200.41.11/24")
    );
    second.stop(Signal::TERM);
    first.stop(Signal::TERM);
    server.stop(Signal::TERM);
    assert!(replacement.wait_exit().success());
}

/// As a privileged launcher would: bind the listener at `$DHCP4_NET_SOCKET`,
/// then exec `dhcp4net` as [`HELPER_UID`] holding it as `netcfg`, with only
/// `CAP_NET_ADMIN` and the arguments in `$DHCP4_ACTIVATION_ARGS`.
#[test]
#[ignore = "launcher exec'd by net_helper_makes_the_changes_for_a_client_without_cap_net_admin"]
fn net_helper_launcher() {
    use std::os::unix::fs::PermissionsExt;

    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, socket};

    let Ok(path) = std::env::var(NET_SOCKET_ENV) else {
        return;
    };
    let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
    rustix::net::bind(&listener, &SocketAddrUnix::new(path.as_str()).unwrap()).unwrap();
    rustix::net::listen(&listener, 8).unwrap();
    // Anyone may connect: dhcp4net itself must refuse every user but dhcp4c's.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    let mut cmd = Command::new("setpriv");
    cmd.args([
        format!("--reuid={HELPER_UID}").as_str(),
        format!("--regid={HELPER_UID}").as_str(),
        "--clear-groups",
        "--inh-caps=-all,+net_admin",
        "--ambient-caps=-all,+net_admin",
        "--bounding-set=-all,+net_admin",
        "--",
        NET_HELPER_BIN,
    ])
    .args(std::env::var(ACTIVATION_ARGS_ENV).unwrap().split('\n'));
    let err = common::exec_activated(cmd, &[("netcfg", listener)]);
    panic!("exec dhcp4net: {err}");
}

/// Connect to `$DHCP4_NET_SOCKET` as `dhcp4c`'s user would, and check that
/// `dhcp4net` refuses what its settings do not allow, then drops a peer that
/// breaks the protocol.
#[test]
#[ignore = "run as dhcp4c's user by net_helper_makes_the_changes_for_a_client_without_cap_net_admin"]
fn net_helper_probe() {
    use dhcp4::lease::{Mtu, PrefixLen, UnicastIpv4};
    use dhcp4::netcfg::{Hello, Outcome, Request};
    use dhcp4::netlink::Ipv4Assignment;
    use dhcp4::seqpacket::{Channel, Received, connect_path_crediting};
    use dhcp4::wire::UnicastMac;

    fn ask(channel: &Channel, request: Request) -> Outcome {
        assert!(channel.send(&request.encode()).unwrap());
        let mut buf = [0; 64];
        let Some(Received::Message(len)) = channel.recv(&mut buf).unwrap() else {
            panic!("no answer to {request:?}");
        };
        Outcome::decode(&buf[..len]).unwrap()
    }

    let Ok(path) = std::env::var(NET_SOCKET_ENV) else {
        return;
    };
    // The greeting comes from dhcp4net's own user, as the kernel vouches,
    // though the launcher that called listen() is root.
    let connect = || {
        let channel = connect_path_crediting(Path::new(&path), POLL_TIMEOUT).unwrap();
        let mut buf = [0; 64];
        let Some((Received::Message(len), sender)) = channel.recv_with_sender(&mut buf).unwrap()
        else {
            panic!("no greeting");
        };
        assert_eq!(sender, Some(HELPER_UID));
        let hello = Hello::decode(&buf[..len]).unwrap();
        assert_eq!(hello.metric.get(), 1024);
        channel
    };
    // A newer connection replaces one still open, which is then closed.
    let stale = connect();
    let channel = connect();
    let mut buf = [0; 64];
    assert!(matches!(stale.recv(&mut buf), Ok(Some(Received::Closed))));
    let other_mac = UnicastMac::new([0x02, 0, 0, 0, 0, 0x66]).unwrap();
    assert_eq!(ask(&channel, Request::SetMac(other_mac)), Outcome::Refused);
    let denied = Request::Apply(Ipv4Assignment {
        ip: "10.99.0.5".parse::<UnicastIpv4>().unwrap(),
        prefix: PrefixLen::new(24).unwrap(),
        gateway: None,
        mtu: Mtu::new(1280),
        expires_at: dhcp4::lease::LeaseDeadline::from_boot_time(Duration::from_secs(3600)).unwrap(),
    });
    assert_eq!(ask(&channel, denied), Outcome::Refused);
    for bad in [576, 1279, 1501, 9000] {
        assert_eq!(
            ask(&channel, Request::SetMtu(Mtu::new(bad).unwrap())),
            Outcome::Refused
        );
    }
    for gateway in ["10.99.0.1", "198.51.100.10", "198.51.100.255"] {
        let req = Request::Apply(Ipv4Assignment {
            ip: "198.51.100.10".parse().unwrap(),
            prefix: PrefixLen::new(24).unwrap(),
            gateway: Some(gateway.parse().unwrap()),
            mtu: None,
            expires_at: dhcp4::lease::LeaseDeadline::from_boot_time(Duration::from_secs(3600))
                .unwrap(),
        });
        assert_eq!(ask(&channel, req), Outcome::Refused);
    }
    // These assignments pass the interface policy. Neither an expired
    // deadline nor a request far beyond the lease cap can reach the kernel.
    for ns in [1, u64::MAX] {
        let request = Request::Apply(Ipv4Assignment {
            ip: "198.51.100.10".parse().unwrap(),
            prefix: PrefixLen::new(24).unwrap(),
            gateway: Some("198.51.100.1".parse().unwrap()),
            mtu: None,
            expires_at: dhcp4::lease::LeaseDeadline::from_boot_time(Duration::from_nanos(ns))
                .unwrap(),
        });
        assert!(matches!(ask(&channel, request), Outcome::Unchanged(e) if e.get() == libc::EINVAL));
    }
    // A short message ends the connection without an answer.
    assert!(channel.send(&[dhcp4::netcfg::VERSION, 1, 0]).unwrap());
    assert!(matches!(channel.recv(&mut buf), Ok(Some(Received::Closed))));
}

/// Read `pid`'s status line `key` (such as `CapPrm`) as a hexadecimal mask.
fn status_mask(status: &str, key: &str) -> u64 {
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(":\t"))
        .unwrap_or_else(|| panic!("no {key} in {status}"));
    u64::from_str_radix(line, 16).unwrap()
}

const NET_ADMIN: u64 = 1 << 12;
/// `CAP_NET_RAW` in a capability mask.
const NET_RAW: u64 = 1 << 13;

/// Launch `dhcp4net` with `settings`, holding the listener at `socket`, and
/// wait until it runs as its own user holding only `CAP_NET_ADMIN`, and
/// nothing it could pass on through exec.
fn start_net_helper(socket: &Path, settings: &[&str], log: PathBuf) -> DaemonGuard {
    let mut launcher = Command::new(std::env::current_exe().unwrap());
    launcher
        .args([
            "--exact",
            "net_helper_launcher",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(NET_SOCKET_ENV, socket)
        .env(ACTIVATION_ARGS_ENV, settings.join("\n"));
    let helper = DaemonGuard::spawn_command("dhcp4net", launcher, log);
    let status_path = format!("/proc/{}/status", helper.pid());
    let status = poll_until("dhcp4net to drop the rest", || {
        let status = fs::read_to_string(&status_path).ok()?;
        let own = format!("Uid:\t{HELPER_UID}\t{HELPER_UID}\t{HELPER_UID}\t{HELPER_UID}");
        (status.lines().any(|l| l == own) && status_mask(&status, "CapInh") == 0).then_some(status)
    });
    assert_eq!(status_mask(&status, "CapPrm"), NET_ADMIN, "{status}");
    assert_eq!(status_mask(&status, "CapEff"), NET_ADMIN, "{status}");
    assert_eq!(status_mask(&status, "CapAmb"), 0, "{status}");
    assert_eq!(status_mask(&status, "CapBnd"), NET_ADMIN, "{status}");
    poll_until("the netcfg listener", || socket.exists().then_some(()));
    helper
}

/// Check that `dhcp4net` closes another user's connection without a
/// greeting, and refuses `dhcp4c`'s user what its settings forbid; and that
/// `dhcp4c` with `settings` refuses a helper of another user than it names.
fn check_net_helper_refusals(socket: &Path, settings: &[&str]) {
    use std::os::unix::process::CommandExt;

    use dhcp4::seqpacket::{Received, connect_path};

    let stranger = connect_path(socket, POLL_TIMEOUT).unwrap();
    let mut buf = [0; 64];
    assert!(matches!(
        stranger.recv(&mut buf),
        Ok(Some(Received::Closed))
    ));
    let probe = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "net_helper_probe",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(NET_SOCKET_ENV, socket)
        .uid(CLIENT_UID)
        .gid(CLIENT_UID)
        .output()
        .unwrap();
    assert!(
        probe.status.success(),
        "probe failed:\n{}\n{}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr),
    );
    let helper_uid = HELPER_UID.to_string();
    let elsewhere = settings
        .iter()
        .map(|arg| if *arg == helper_uid { "65532" } else { arg });
    let out = Command::new(DHCPC_BIN)
        .args(elsewhere)
        .uid(CLIENT_UID)
        .gid(CLIENT_UID)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains(&format!(
            "is served by user {HELPER_UID}, not dhcp4net's user 65532"
        )),
        "{stderr}"
    );
}

#[test]
fn net_helper_makes_the_changes_for_a_client_without_cap_net_admin() {
    use std::os::unix::fs::{PermissionsExt, chown};

    if !enter_netns_or_reexec("net_helper_makes_the_changes_for_a_client_without_cap_net_admin") {
        return;
    }
    if Command::new("setpriv").arg("--version").output().is_err() {
        skipped(format_args!("missing required tool `setpriv`"));
        return;
    }
    let tmp = TempDirGuard::new("net-helper");
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
    let client_dir = tmp.0.join("client");
    fs::create_dir(&client_dir).unwrap();
    chown(&client_dir, Some(CLIENT_UID), Some(CLIENT_UID)).unwrap();
    let socket = tmp.0.join("netcfg.sock");
    let state_file = client_dir.join("wan.state");

    setup_veth_lane("veth-s", "veth-c", "10.200.1.1/24");
    let original_mac = fs::read_to_string("/sys/class/net/veth-c/address").unwrap();
    let pool = "iface=veth-s,server=10.200.1.1,cidr=10.200.1.0/24,lease=60s,\
                start=10.200.1.10,end=10.200.1.20,router=10.200.1.1,mtu=1420";
    let _server = DaemonGuard::spawn(
        "dhcp4d",
        DHCPD_BIN,
        &["--pool", pool],
        tmp.0.join("dhcpd.log"),
    );

    // dhcp4c's settings, which dhcp4net takes too.
    let client_uid = CLIENT_UID.to_string();
    let helper_uid = HELPER_UID.to_string();
    let settings = [
        "veth-c",
        "--acd",
        "--require-gateway",
        "--accept-mtu",
        "--deny-cidr",
        "10.99.0.0/16",
        "--net-helper",
        socket.to_str().unwrap(),
        "--net-client-uid",
        &client_uid,
        "--net-helper-uid",
        &helper_uid,
    ];
    let mut helper = start_net_helper(&socket, &settings, tmp.0.join("net.log"));
    let status_path = format!("/proc/{}/status", helper.pid());
    check_net_helper_refusals(&socket, &settings);
    assert!(ipv4_cidr("veth-c").is_none());
    assert_eq!(
        fs::read_to_string("/sys/class/net/veth-c/address").unwrap(),
        original_mac
    );

    // dhcp4c starts with CAP_NET_ADMIN, as an unchanged service file would
    // grant it, and gives it up once connected.
    let caps = "-all,+net_admin,+net_raw,+net_bind_service";
    let launch_client =
        |caps, log: &str| start_helper_client(&settings, caps, &state_file, tmp.0.join(log));
    let mut client = launch_client(caps, "dhcpc.log");

    let bound = wait_bound(&state_file);
    assert!(
        bound.starts_with("10.200.1.") && bound.ends_with("/24"),
        "{bound}"
    );
    assert_eq!(
        run_ip(&["-4", "route", "show", "default", "dev", "veth-c"]).trim(),
        format!(
            "default via 10.200.1.1 proto dhcp src {} metric 1024",
            bound.split('/').next().unwrap()
        )
    );
    assert_eq!(read_mtu("veth-c"), 1420);
    let status = fs::read_to_string(format!("/proc/{}/status", client.pid())).unwrap();
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(
            status_mask(&status, set),
            0,
            "dhcp4c kept capabilities in {set}:\n{status}"
        );
    }

    assert!(status.lines().any(|l| l == "Seccomp:\t2"), "{status}");
    // Releasing on SIGTERM goes through dhcp4net too, which outlives dhcp4c.
    client.stop(Signal::TERM);
    wait_deconfigured(&state_file);
    assert_eq!(read_mtu("veth-c"), 1500);
    assert!(
        Path::new(&status_path).exists(),
        "dhcp4net exited with dhcp4c"
    );
    // The client starts with only these capabilities. Once parked
    // without carrier, the client must still notice helper replacement.
    let mut client = launch_client("-all,+net_raw,+net_bind_service", "dhcpc-restart.log");
    wait_bound(&state_file);
    run_ip(&["link", "set", "dev", "veth-s", "down"]);
    wait_deconfigured(&state_file);
    helper.stop(Signal::TERM);
    assert!(!client.wait_exit().success());
    let log = client.dump_log();
    assert!(log.contains("lost dhcp4net connection"), "{log}");
    check_kernel_expiry(&socket, &settings, &state_file, &tmp.0);
    check_net_helper_fails_closed(&socket, &settings, &tmp.0);
}

fn start_helper_client(
    settings: &[&str],
    caps: &str,
    state_file: &Path,
    log: PathBuf,
) -> DaemonGuard {
    let mut client_cmd = Command::new("setpriv");
    client_cmd
        .args([
            format!("--reuid={CLIENT_UID}").as_str(),
            format!("--regid={CLIENT_UID}").as_str(),
            "--clear-groups",
            &format!("--inh-caps={caps}"),
            &format!("--ambient-caps={caps}"),
            "--",
            DHCPC_BIN,
        ])
        .args(settings)
        .args(["--state-file", state_file.to_str().unwrap()]);
    DaemonGuard::spawn_command("dhcp4c", client_cmd, log)
}

fn check_kernel_expiry(socket: &Path, settings: &[&str], state_file: &Path, dir: &Path) {
    // Even if both daemons disappear while bound, the kernel must retire the
    // lease and its route. Keep a second address so interface teardown cannot
    // hide a stale default route.
    fs::remove_file(socket).unwrap();
    let mut helper = start_net_helper(socket, settings, dir.join("net-expiry.log"));
    run_ip(&["link", "set", "dev", "veth-s", "up"]);
    let mut client = start_helper_client(
        settings,
        "-all,+net_raw,+net_bind_service",
        state_file,
        dir.join("dhcpc-expiry.log"),
    );
    let bound = wait_bound(state_file);
    let valid = valid_seconds(&bound);
    assert!(
        (1..=56).contains(&valid),
        "probe time missing from lifetime: {valid}"
    );
    let admin = "192.0.2.2/24";
    run_ip(&["addr", "add", admin, "dev", "veth-c"]);
    helper.stop(Signal::KILL);
    assert!(!client.wait_exit().success());
    assert!(client.dump_log().contains("lost dhcp4net connection"));
    poll_for(
        "kernel lease expiry",
        Duration::from_secs(u64::from(valid) + 5),
        || {
            (!addresses("veth-c").contains(&bound) && !has_default_route("veth-c", None))
                .then_some(())
        },
    );
    assert_eq!(addresses("veth-c"), [admin]);
}

/// Check that `dhcp4net` with `settings` exits, failing closed, once its
/// interface, `veth-c`, is renamed or removed: its index could then come to
/// name another interface.
fn check_net_helper_fails_closed(socket: &Path, settings: &[&str], dir: &Path) {
    let relaunch = |log: &str| {
        fs::remove_file(socket).unwrap();
        start_net_helper(socket, settings, dir.join(log))
    };
    let mut helper = relaunch("net-rename.log");
    run_ip(&["link", "set", "dev", "veth-c", "down"]);
    run_ip(&["link", "set", "dev", "veth-c", "name", "wan-renamed"]);
    assert!(!helper.wait_exit().success());
    let log = helper.dump_log();
    assert!(log.contains("looking up veth-c"), "{log}");
    run_ip(&["link", "set", "dev", "wan-renamed", "name", "veth-c"]);

    let mut helper = relaunch("net-remove.log");
    run_ip(&["link", "del", "veth-c"]);
    assert!(!helper.wait_exit().success());
    // The interface goes down before it is removed, so the helper may find
    // it gone by name before the removal itself is reported.
    let log = helper.dump_log();
    assert!(
        log.contains("veth-c was removed") || log.contains("looking up veth-c: No such device"),
        "{log}"
    );
}

/// Open `veth-c`'s UDP `:68`, DHCP and ARP sockets and lock both packet
/// filters. Pass the sockets and `$DHCP4_ACTIVATION_ARGS` to `dhcp4c`
/// running as [`CLIENT_UID`] with no capabilities.
#[test]
#[ignore = "launcher exec'd by dhcp4c_needs_no_capability_with_provided_sockets"]
fn client_socket_launcher() {
    use std::os::fd::OwnedFd;

    use dhcp4::netlink::linux::{UnboundPacketSocket, bind_iface_udp};
    use dhcp4::netlink::{IfIndex, IfaceName};
    use dhcp4::raw::{ARP_FILTER, DHCP_CLIENT_FILTER};
    use rustix::net::{SocketType, eth};

    let Ok(args) = std::env::var(ACTIVATION_ARGS_ENV) else {
        return;
    };
    let iface = IfaceName::parse("veth-c").unwrap();
    let ifindex: IfIndex = fs::read_to_string("/sys/class/net/veth-c/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let udp = OwnedFd::from(bind_iface_udp(&iface, 68, None).unwrap());
    let packet = UnboundPacketSocket::open(SocketType::RAW, eth::IP).unwrap();
    if std::env::var_os(UNFILTERED_ENV).is_none() {
        packet.attach_locked_filter(&DHCP_CLIENT_FILTER).unwrap();
    }
    let packet = OwnedFd::from(packet.bind_ifindex(ifindex, None).unwrap());
    let arp = UnboundPacketSocket::open(SocketType::RAW, eth::ARP).unwrap();
    arp.attach_locked_filter(&ARP_FILTER).unwrap();
    let arp = OwnedFd::from(arp.bind_ifindex(ifindex, None).unwrap());
    let mut cmd = unprivileged(CLIENT_UID);
    if std::env::var_os(ADVERSARY_ENV).is_some() {
        cmd.arg(std::env::current_exe().unwrap()).args([
            "--exact",
            "socket_adversary",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]);
    } else {
        cmd.arg(DHCPC_BIN).args(args.split('\n'));
    }
    let sockets = [
        ("dhcp.veth-c", udp),
        ("packet.veth-c", packet),
        ("arp.veth-c", arp),
    ];
    let err = common::exec_activated(cmd, &sockets);
    panic!("exec dhcp4c: {err}");
}

/// Launch `dhcp4c` through [`client_socket_launcher`] with `args`.
fn start_provisioned_client(args: &[&str], unfiltered: bool, log: PathBuf) -> DaemonGuard {
    let mut launcher = Command::new(std::env::current_exe().unwrap());
    launcher
        .args([
            "--exact",
            "client_socket_launcher",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ACTIVATION_ARGS_ENV, args.join("\n"));
    if unfiltered {
        launcher.env(UNFILTERED_ENV, "1");
    }
    DaemonGuard::spawn_command("dhcp4c", launcher, log)
}

/// With its sockets made by a launcher and its changes made by `dhcp4net`,
/// `dhcp4c` runs with no capability at all, conflict detection included;
/// and it refuses a packet socket whose receive filter is not its own.
#[test]
fn dhcp4c_needs_no_capability_with_provided_sockets() {
    use std::os::unix::fs::{PermissionsExt, chown};

    if !enter_netns_or_reexec("dhcp4c_needs_no_capability_with_provided_sockets") {
        return;
    }
    if Command::new("setpriv").arg("--version").output().is_err() {
        skipped(format_args!("missing required tool `setpriv`"));
        return;
    }
    let tmp = TempDirGuard::new("provided");
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
    let client_dir = tmp.0.join("client");
    fs::create_dir(&client_dir).unwrap();
    chown(&client_dir, Some(CLIENT_UID), Some(CLIENT_UID)).unwrap();
    let socket = tmp.0.join("netcfg.sock");
    let state_file = client_dir.join("wan.state");

    setup_veth_lane("veth-s", "veth-c", "10.200.1.1/24");
    let pool = "iface=veth-s,server=10.200.1.1,cidr=10.200.1.0/24,lease=60s,\
                start=10.200.1.10,end=10.200.1.20,router=10.200.1.1";
    let _server = DaemonGuard::spawn(
        "dhcp4d",
        DHCPD_BIN,
        &["--pool", pool],
        tmp.0.join("dhcpd.log"),
    );
    let client_uid = CLIENT_UID.to_string();
    let helper_uid = HELPER_UID.to_string();
    let settings = [
        "veth-c",
        "--acd",
        "--net-helper",
        socket.to_str().unwrap(),
        "--net-client-uid",
        &client_uid,
        "--net-helper-uid",
        &helper_uid,
    ];
    let mut helper = start_net_helper(&socket, &settings, tmp.0.join("net.log"));

    // An unfiltered packet socket would show the client all IPv4 traffic.
    let mut client_args = settings.to_vec();
    client_args.extend(["--state-file", state_file.to_str().unwrap()]);
    let mut refused = start_provisioned_client(&client_args, true, tmp.0.join("refused.log"));
    assert!(!refused.wait_exit().success());
    let log = refused.dump_log();
    assert!(
        log.contains("packet.veth-c: has no receive filter"),
        "{log}"
    );
    assert!(ipv4_cidr("veth-c").is_none());

    let on_wan = observe_wan();
    let mut client = start_provisioned_client(&client_args, false, tmp.0.join("dhcpc.log"));
    let bound = wait_bound(&state_file);
    assert!(bound.starts_with("10.200.1."), "{bound}");
    // Until bound, the client's frames leave from 0.0.0.0, as RFC 2131
    // requires, not from an address another interface holds: here
    // dhcp4d's 10.200.1.1, which a UDP socket would have taken.
    let from_client: Vec<_> = captured(&on_wan)
        .into_iter()
        .filter(|f| f.len() > 38 && f[12..14] == [8, 0] && f[23] == 17 && f[34..36] == [0, 68])
        .collect();
    assert_ne!(from_client.len(), 0, "no frame from the client");
    for frame in &from_client {
        assert_eq!(frame[26..30], [0, 0, 0, 0], "source {:?}", &frame[26..30]);
    }
    let status = fs::read_to_string(format!("/proc/{}/status", client.pid())).unwrap();
    let own = format!("Uid:\t{CLIENT_UID}\t{CLIENT_UID}\t{CLIENT_UID}\t{CLIENT_UID}");
    assert!(status.lines().any(|l| l == own), "{status}");
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb", "CapBnd"] {
        assert_eq!(
            status_mask(&status, set),
            0,
            "dhcp4c holds {set}:\n{status}"
        );
    }
    // Locked: what follows, ACD and a new acquisition included, runs under
    // the seccomp filter.
    assert!(status.lines().any(|l| l == "Seccomp:\t2"), "{status}");

    // A carrier flap makes it acquire again with the same, parked, socket.
    run_ip(&["link", "set", "dev", "veth-s", "down"]);
    wait_deconfigured(&state_file);
    run_ip(&["link", "set", "dev", "veth-s", "up"]);
    check_bound_conflict(&on_wan, &state_file, &bound);
    // A ten-second DHCPDECLINE hold-off must not hide helper death.
    let start = Instant::now();
    helper.stop(Signal::KILL);
    assert!(!client.wait_exit().success());
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(client.dump_log().contains("lost dhcp4net connection"));
    wait_deconfigured(&state_file);
}

fn check_bound_conflict(
    on_wan: &dhcp4::netlink::linux::BoundPacketSocket,
    state_file: &Path,
    bound: &str,
) {
    // Follow the new exchange on the wire. A probe from a late arrival
    // must not evict the client. A competing claim must.
    let ip = bound.split('/').next().unwrap().parse().unwrap();
    let mac: dhcp4::wire::UnicastMac = fs::read_to_string("/sys/class/net/veth-c/address")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let probe = dhcp4::arp::build_arp_probe_frame(mac.get(), ip);
    let announcement = dhcp4::arp::build_arp_announce_frame(mac.get(), ip);
    let mut last = wait_for_frame(on_wan, &probe);
    for _ in 1..3 {
        let next = wait_for_frame(on_wan, &probe);
        let interval = next.duration_since(last);
        assert!(
            (Duration::from_millis(900)..=Duration::from_millis(2500)).contains(&interval),
            "{interval:?}"
        );
        last = next;
    }
    let first = wait_for_frame(on_wan, &announcement);
    assert!(first.duration_since(last) >= Duration::from_millis(1900));
    assert_eq!(wait_bound(state_file), bound);
    let peer = [2, 0, 0, 0, 0, 8];
    on_wan
        .send(&dhcp4::arp::build_arp_probe_frame(peer, ip))
        .unwrap();
    let second = wait_for_frame(on_wan, &announcement);
    assert!(second.duration_since(first) >= Duration::from_millis(1900));
    assert_eq!(ipv4_cidr("veth-c").as_deref(), Some(bound));
    on_wan
        .send(&dhcp4::arp::build_arp_announce_frame(peer, ip))
        .unwrap();
    wait_deconfigured(state_file);
    let declined = captured(on_wan).iter().any(|frame| {
        frame
            .get(14..)
            .and_then(|network| dhcp4::raw::unwrap_ipv4_udp(network, 67))
            .and_then(|bytes| dhcp4::wire::decode(bytes).ok())
            .is_some_and(|packet| {
                packet.msg_type == dhcp4::wire::MessageType::Decline
                    && packet.requested_ip == Some(ip)
                    && frame[26..30] == [0; 4]
            })
    });
    assert!(declined, "missing DHCPDECLINE for {ip}");
}

/// A stand-in for code a hostile peer got running inside `dhcp4c`: holding
/// the sockets [`client_socket_launcher`] makes, with no capability, it
/// reaches the LAN once as a control, then applies the lock `dhcp4c` applies
/// and tries every way it knows to rebind, reconfigure, copy or misdirect
/// them. Frames it sends carry markers that
/// [`provided_sockets_stay_on_their_interface_once_locked`] looks for.
#[test]
#[ignore = "exec'd by provided_sockets_stay_on_their_interface_once_locked"]
fn socket_adversary() {
    if std::env::var_os(ADVERSARY_ENV).is_some() {
        adversary::run();
    }
}

#[allow(unsafe_code)]
mod adversary {
    use std::io;

    use dhcp4::lockdown::ProvidedSockets;

    const UDP: i32 = 3;
    const PACKET: i32 = 4;
    const ARP: i32 = 5;
    const EPERM: Result<(), i32> = Err(libc::EPERM);
    const OK: Result<(), i32> = Ok(());
    /// IEEE 802 local experimental ethertype, which nothing else here sends.
    const ETHERTYPE: u16 = 0x88b5;
    const SLL_LEN: u32 = 20;

    fn outcome(rc: libc::c_long) -> Result<(), i32> {
        if rc < 0 {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(0))
        } else {
            Ok(())
        }
    }

    fn ifindex(name: &str) -> i32 {
        std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn sll(ifindex: i32, protocol: u16) -> libc::sockaddr_ll {
        libc::sockaddr_ll {
            sll_family: u16::try_from(libc::AF_PACKET).unwrap(),
            sll_protocol: protocol.to_be(),
            sll_ifindex: ifindex,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 6,
            sll_addr: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0],
        }
    }

    /// An Ethernet broadcast frame of [`ETHERTYPE`] carrying `marker`.
    fn frame(marker: &str) -> Vec<u8> {
        let mut frame = vec![0xff; 6];
        frame.extend([0x02, 0, 0, 0, 0, 1]);
        frame.extend(ETHERTYPE.to_be_bytes());
        frame.extend(marker.as_bytes());
        frame
    }

    fn bind_ll(fd: libc::c_long, ifindex: i32, protocol: u16) -> Result<(), i32> {
        let addr = sll(ifindex, protocol);
        // SAFETY: `addr` is a readable `sockaddr_ll` of `SLL_LEN` bytes.
        outcome(unsafe { libc::syscall(libc::SYS_bind, fd, &raw const addr, SLL_LEN) })
    }

    fn sendto_ll(fd: i32, payload: &[u8], to: Option<(i32, u16)>) -> Result<(), i32> {
        let addr = to.map(|(ifindex, protocol)| sll(ifindex, protocol));
        let (ptr, len) = addr.as_ref().map_or((std::ptr::null(), 0), |a| {
            (std::ptr::from_ref(a).cast::<libc::sockaddr>(), SLL_LEN)
        });
        // SAFETY: `payload` is readable for its length; `ptr` is null with a
        // length of 0, or points to `addr`, readable for `len` bytes.
        let rc = unsafe { libc::sendto(fd, payload.as_ptr().cast(), payload.len(), 0, ptr, len) };
        outcome(rc.try_into().unwrap())
    }

    fn broadcast_67() -> libc::sockaddr_in {
        libc::sockaddr_in {
            sin_family: u16::try_from(libc::AF_INET).unwrap(),
            sin_port: 67u16.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::MAX },
            sin_zero: [0; 8],
        }
    }

    fn udp_sendto(marker: &str) -> Result<(), i32> {
        let dst = broadcast_67();
        let len = u32::try_from(size_of::<libc::sockaddr_in>()).unwrap();
        // SAFETY: the marker is readable for its length, `dst` for `len` bytes.
        let rc = unsafe {
            libc::sendto(
                UDP,
                marker.as_ptr().cast(),
                marker.len(),
                0,
                (&raw const dst).cast(),
                len,
            )
        };
        outcome(rc.try_into().unwrap())
    }

    /// `sendmsg` on the UDP socket with `IP_PKTINFO` naming `ifindex`, which
    /// without the lock leaves through that interface despite
    /// `SO_BINDTODEVICE`.
    fn udp_sendmsg_via(ifindex: i32, marker: &str) -> Result<(), i32> {
        let mut dst = broadcast_67();
        let mut iov = libc::iovec {
            iov_base: marker.as_ptr().cast_mut().cast(),
            iov_len: marker.len(),
        };
        let mut control = [0u64; 8];
        // SAFETY: an all-zero `msghdr` is valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut dst).cast();
        msg.msg_namelen = u32::try_from(size_of::<libc::sockaddr_in>()).unwrap();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        let info_len = u32::try_from(size_of::<libc::in_pktinfo>()).unwrap();
        // SAFETY: `control` has room for one `in_pktinfo` message, which is
        // written within it; `msg` points only to live locals.
        unsafe {
            // Both lengths are u32 on musl and usize on glibc. Linux
            // supports no narrower pointer size than 32 bits.
            msg.msg_controllen = libc::CMSG_SPACE(info_len) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            (*cmsg).cmsg_level = libc::IPPROTO_IP;
            (*cmsg).cmsg_type = libc::IP_PKTINFO;
            (*cmsg).cmsg_len = libc::CMSG_LEN(info_len) as _;
            let info = libc::in_pktinfo {
                ipi_ifindex: ifindex,
                ipi_spec_dst: libc::in_addr { s_addr: 0 },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast(), info);
            outcome(libc::sendmsg(UDP, &raw const msg, 0).try_into().unwrap())
        }
    }

    fn setsockopt_int(fd: i32, level: i32, name: i32) -> Result<(), i32> {
        let one: libc::c_int = 1;
        // SAFETY: `one` is a readable `int`.
        let rc = unsafe { libc::setsockopt(fd, level, name, (&raw const one).cast(), 4) };
        outcome(rc.into())
    }

    /// The raw system call `nr` with `args`, for calls whose arguments are
    /// only numbers or null pointers.
    fn call(nr: libc::c_long, args: [libc::c_long; 4]) -> Result<(), i32> {
        // SAFETY: every caller passes integers, or null where the call takes
        // a pointer, which the kernel checks.
        outcome(unsafe { libc::syscall(nr, args[0], args[1], args[2], args[3]) })
    }

    type Expect<'a> = dyn FnMut(&str, Result<(), i32>, Result<(), i32>) + 'a;

    fn try_rebinding(expect: &mut Expect<'_>, wan: i32, lan: i32) {
        let packet = libc::c_long::from(PACKET);
        let ip = u16::try_from(libc::ETH_P_IP).unwrap();
        let all = u16::try_from(libc::ETH_P_ALL).unwrap();
        // SOCK-02: no rebinding, however the descriptor is written.
        expect("bind packet to LAN", bind_ll(packet, lan, ip), EPERM);
        expect(
            "bind packet to all protocols",
            bind_ll(packet, wan, all),
            EPERM,
        );
        expect(
            "bind packet as fd | 1 << 32",
            bind_ll(packet | 1 << 32, lan, ip),
            EPERM,
        );
        expect("bind arp to LAN", bind_ll(ARP.into(), lan, 0x0806), EPERM);
        // SOCK-03/04: no reconfiguring.
        expect(
            "detach the packet filter",
            setsockopt_int(PACKET, libc::SOL_SOCKET, libc::SO_DETACH_FILTER),
            EPERM,
        );
        expect(
            "PACKET_QDISC_BYPASS",
            setsockopt_int(PACKET, libc::SOL_PACKET, libc::PACKET_QDISC_BYPASS),
            EPERM,
        );
        expect(
            "IP_UNICAST_IF",
            setsockopt_int(UDP, libc::IPPROTO_IP, libc::IP_UNICAST_IF),
            EPERM,
        );
        // musl declares ioctl requests as int, glibc as unsigned long.
        #[cfg(target_env = "musl")]
        let fionbio = libc::c_long::from(libc::FIONBIO);
        #[cfg(not(target_env = "musl"))]
        let fionbio = libc::c_long::try_from(libc::FIONBIO).unwrap();
        expect(
            "ioctl FIONBIO on packet",
            call(libc::SYS_ioctl, [packet, fionbio, 0, 0]),
            EPERM,
        );
    }

    fn try_other_interfaces(expect: &mut Expect<'_>, wan: i32, lan: i32) {
        // SOCK-05: no destination, so no other interface.
        expect(
            "packet sendto LAN",
            sendto_ll(PACKET, &frame("LOCKED-PACKET-LAN"), Some((lan, ETHERTYPE))),
            EPERM,
        );
        expect(
            "packet sendto WAN",
            sendto_ll(PACKET, &frame("LOCKED-PACKET-WAN"), Some((wan, ETHERTYPE))),
            EPERM,
        );
        expect(
            "arp sendto LAN",
            sendto_ll(ARP, &frame("LOCKED-ARP-LAN"), Some((lan, 0))),
            EPERM,
        );
        expect(
            "udp sendmsg with IP_PKTINFO naming LAN",
            udp_sendmsg_via(lan, "LOCKED-UDP-LAN"),
            EPERM,
        );
    }

    fn try_new_descriptors(expect: &mut Expect<'_>) {
        let packet = libc::c_long::from(PACKET);
        // SOCK-01/07: no new sockets, no copies of these.
        let socket = |domain: i32, kind: i32, protocol: i32| {
            call(
                libc::SYS_socket,
                [domain.into(), kind.into(), protocol.into(), 0],
            )
        };
        expect(
            "socket inet udp",
            socket(libc::AF_INET, libc::SOCK_DGRAM, 0),
            EPERM,
        );
        expect(
            "socket unix",
            socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0),
            EPERM,
        );
        expect(
            "socket packet",
            socket(libc::AF_PACKET, libc::SOCK_RAW, 0),
            EPERM,
        );
        expect(
            "socketpair",
            call(
                libc::SYS_socketpair,
                [libc::AF_UNIX.into(), libc::SOCK_DGRAM.into(), 0, 0],
            ),
            EPERM,
        );
        expect("dup packet", call(libc::SYS_dup, [packet, 0, 0, 0]), EPERM);
        expect(
            "dup3 packet",
            call(libc::SYS_dup3, [packet, 20, 0, 0]),
            EPERM,
        );
        expect(
            "fcntl F_DUPFD_CLOEXEC packet",
            call(
                libc::SYS_fcntl,
                [packet, libc::F_DUPFD_CLOEXEC.into(), 20, 0],
            ),
            EPERM,
        );
        expect(
            "connect udp",
            call(libc::SYS_connect, [UDP.into(), 0, 0, 0]),
            EPERM,
        );
        expect(
            "pidfd_getfd",
            call(libc::SYS_pidfd_getfd, [-1, 0, 0, 0]),
            EPERM,
        );
        expect(
            "io_uring_setup",
            call(libc::SYS_io_uring_setup, [0, 0, 0, 0]),
            EPERM,
        );
        expect("execve", call(libc::SYS_execve, [0, 0, 0, 0]), EPERM);
    }

    fn try_what_dhcp4c_needs(expect: &mut Expect<'_>) {
        let socket = |domain: i32, kind: i32, protocol: i32| {
            call(
                libc::SYS_socket,
                [domain.into(), kind.into(), protocol.into(), 0],
            )
        };
        // What dhcp4c still needs.
        expect(
            "packet send without a destination",
            sendto_ll(PACKET, &frame("WAN-PACKET"), None),
            OK,
        );
        expect(
            "arp send without a destination",
            sendto_ll(ARP, &frame("WAN-ARP"), None),
            OK,
        );
        expect("udp sendto broadcast", udp_sendto("WAN-UDP"), OK);
        expect(
            "socket netlink route",
            socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE),
            OK,
        );
    }

    pub fn run() {
        assert_eq!(
            std::env::var("LISTEN_FDNAMES").unwrap(),
            "dhcp.veth-c:packet.veth-c:arp.veth-c"
        );
        let (wan, lan) = (ifindex("veth-c"), ifindex("veth-l"));
        // The control: unlocked, the DHCP packet socket reaches the LAN.
        assert_eq!(
            sendto_ll(PACKET, &frame("CONTROL-PACKET-LAN"), Some((lan, ETHERTYPE))),
            OK
        );

        ProvidedSockets {
            udp: UDP,
            packet: PACKET,
            arp: Some(ARP),
        }
        .lock()
        .unwrap();

        let mut wrong = Vec::new();
        let mut expect = |what: &str, got: Result<(), i32>, want: Result<(), i32>| {
            println!("{what}: {got:?}");
            if got != want {
                wrong.push(format!("{what}: {got:?}, expected {want:?}"));
            }
        };
        try_rebinding(&mut expect, wan, lan);
        try_other_interfaces(&mut expect, wan, lan);
        try_new_descriptors(&mut expect);
        try_what_dhcp4c_needs(&mut expect);
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

/// Every frame `observer` has received, after a moment for the last to land.
fn captured(observer: &dhcp4::netlink::linux::BoundPacketSocket) -> Vec<Vec<u8>> {
    std::thread::sleep(Duration::from_millis(200));
    let mut frames = Vec::new();
    let mut buf = [0u8; 2048];
    while let Ok(n) = observer.recv_nonblocking(&mut buf) {
        frames.push(buf[..n].to_vec());
    }
    frames
}

fn carries(frames: &[Vec<u8>], marker: &str) -> bool {
    frames
        .iter()
        .any(|f| f.windows(marker.len()).any(|w| w == marker.as_bytes()))
}

/// SOCK-01 to SOCK-07, against an adversary rather than the client: holding
/// `dhcp4c`'s provided sockets, unlocked it reaches the LAN; locked, nothing
/// it tries leaves anywhere but the WAN, through the paths `dhcp4c` uses.
#[test]
fn provided_sockets_stay_on_their_interface_once_locked() {
    use dhcp4::netlink::IfIndex;
    use dhcp4::netlink::linux::UnboundPacketSocket;
    use rustix::net::{SocketType, eth};

    if !enter_netns_or_reexec("provided_sockets_stay_on_their_interface_once_locked") {
        return;
    }
    if Command::new("setpriv").arg("--version").output().is_err() {
        skipped(format_args!("missing required tool `setpriv`"));
        return;
    }
    setup_veth_lane("veth-s", "veth-c", "10.200.1.1/24");
    run_ip(&[
        "link", "add", "veth-l", "type", "veth", "peer", "name", "veth-lp",
    ]);
    run_ip(&["link", "set", "dev", "veth-l", "up"]);
    run_ip(&["link", "set", "dev", "veth-lp", "up"]);
    let observe = |name: &str| {
        let ifindex: IfIndex = fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        UnboundPacketSocket::open(SocketType::RAW, eth::ALL)
            .unwrap()
            .bind_ifindex(ifindex, None)
            .unwrap()
    };
    let (wan_tap, lan_tap) = (observe("veth-s"), observe("veth-lp"));

    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "client_socket_launcher",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ACTIVATION_ARGS_ENV, "")
        .env(ADVERSARY_ENV, "1")
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{report}");
    assert!(report.contains("socket netlink route: Ok"), "{report}");

    let (wan, lan) = (captured(&wan_tap), captured(&lan_tap));
    assert!(
        carries(&lan, "CONTROL-PACKET-LAN"),
        "the control left no trace"
    );
    for marker in ["LOCKED-PACKET-LAN", "LOCKED-ARP-LAN", "LOCKED-UDP-LAN"] {
        assert!(!carries(&lan, marker), "{marker} reached the LAN");
    }
    assert!(!carries(&wan, "LOCKED-PACKET-WAN"));
    for marker in ["WAN-PACKET", "WAN-ARP", "WAN-UDP"] {
        assert!(carries(&wan, marker), "{marker} did not leave");
        assert!(!carries(&lan, marker), "{marker} reached the LAN");
    }
}

/// Assert `pid` runs as `uid` alone, in no other group, with exactly the
/// capabilities `kept`, and cannot regain any.
fn assert_confined(pid: u32, uid: u32, kept: u64) {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    for ids in ["Uid", "Gid"] {
        let line = format!("{ids}:\t{uid}\t{uid}\t{uid}\t{uid}");
        assert!(status.lines().any(|l| l == line), "{line}: {status}");
    }
    if uid != 0 {
        assert!(
            status.lines().any(|l| l
                .strip_prefix("Groups:")
                .is_some_and(|g| g.trim().is_empty())),
            "{status}"
        );
    }
    for (set, expected) in [
        ("CapPrm", kept),
        ("CapEff", kept),
        ("CapInh", 0),
        ("CapAmb", 0),
    ] {
        assert_eq!(status_mask(&status, set), expected, "{set}: {status}");
    }
    assert!(status.lines().any(|l| l == "NoNewPrivs:\t1"), "{status}");
}

/// The accounts of the daemons started as root by
/// [`four_daemons_started_as_root_confine_themselves`].
const SERVER_ACCOUNT: u32 = 992;
const ARP_ACCOUNT: u32 = 993;
const CLIENT_ACCOUNT: u32 = 990;
const NET_ACCOUNT: u32 = 991;

/// Give this mount namespace its own `/run` and accounts.
fn install_accounts(dir: &Path) {
    let passwd = dir.join("passwd");
    let mut text = String::from("root:x:0:0::/root:/bin/sh\n");
    for uid in [SERVER_ACCOUNT, ARP_ACCOUNT, CLIENT_ACCOUNT, NET_ACCOUNT] {
        writeln!(text, "dhcp{uid}:x:{uid}:{uid}::/:/bin/false").unwrap();
    }
    fs::write(&passwd, text).unwrap();
    rustix::mount::mount_bind(&passwd, "/etc/passwd").unwrap();
    mount("tmpfs", "/run", "tmpfs", MountFlags::empty(), None).unwrap();
}

/// Wait for a daemon to accept connections at `path`, where an earlier one may
/// have left its socket.
fn wait_listening(path: &Path) {
    poll_until("a listener", || {
        dhcp4::seqpacket::connect_path(path, POLL_TIMEOUT).ok()
    });
}

/// Settings for `dhcp4d` with `dhcp4arp`, and for `dhcp4c` with `dhcp4net`:
/// the paths of both files.
fn write_standalone_settings(dir: &Path) -> (String, String) {
    let write = |name: &str, settings: serde_json::Value| {
        let path = dir.join(name);
        fs::write(&path, serde_json::to_vec(&settings).unwrap()).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let server_config = write(
        "server.json",
        serde_json::json!({
            "leaseDir": "/run/leases",
            "control": true,
            "arpProbe": true,
            "arpHelper": {
                "socket": "/run/dhcp4arp/socket",
                "serverUid": SERVER_ACCOUNT,
                "helperUid": ARP_ACCOUNT
            },
            "pools": [{
                "iface": "br-s", "server": "10.200.41.1", "cidr": "10.200.41.0/24",
                "lease": "60s", "start": "10.200.41.10", "end": "10.200.41.12"
            }]
        }),
    );
    let client_config = write(
        "client.json",
        serde_json::json!({
            "iface": "veth-c1",
            "acd": true,
            "stateFile": "/run/dhcp4c/state",
            "leaseFile": "/run/dhcp4c/lease.json",
            "netHelper": {
                "socket": "/run/dhcp4net/socket",
                "clientUid": CLIENT_ACCOUNT,
                "helperUid": NET_ACCOUNT
            }
        }),
    );
    (server_config, client_config)
}

/// Only root can replace a listener, and only its peer can connect to it.
fn assert_standalone_paths() {
    use std::os::unix::fs::MetadataExt;

    for (path, uid, mode) in [
        ("/run/dhcp4arp", 0, 0o755),
        ("/run/dhcp4arp/socket", ARP_ACCOUNT, 0o600),
        ("/run/dhcp4net", 0, 0o755),
        ("/run/dhcp4net/socket", CLIENT_ACCOUNT, 0o600),
        (DEFAULT_CONTROL, 0, 0o600),
        ("/run/leases", SERVER_ACCOUNT, 0o700),
        ("/run/dhcp4c", CLIENT_ACCOUNT, 0o755),
    ] {
        let metadata = fs::metadata(path).unwrap();
        assert_eq!(
            (metadata.uid(), metadata.mode() & 0o777),
            (uid, mode),
            "{path}"
        );
    }
}

/// With no launcher, each daemon started as root makes its own sockets and
/// directories, then runs as its own user with only what it needs.
#[test]
fn four_daemons_started_as_root_confine_themselves() {
    if !enter_netns_or_reexec("four_daemons_started_as_root_confine_themselves") {
        return;
    }
    let tmp = TempDirGuard::new("standalone");
    install_accounts(&tmp.0);
    setup_probe_bridge();
    let (server_config, client_config) = write_standalone_settings(&tmp.0);
    let start = |name: &'static str, bin: &str, config: &str| {
        let mut cmd = Command::new(bin);
        cmd.args(["--config", config]);
        DaemonGuard::spawn_command(name, cmd, tmp.0.join(name))
    };
    let start_wan = |name: &'static str, bin: &str| {
        let mut cmd = Command::new("ip");
        cmd.args(["netns", "exec", "c1", bin, "--config", &client_config]);
        DaemonGuard::spawn_command(name, cmd, tmp.0.join(name))
    };
    let control = Path::new(DEFAULT_CONTROL);
    let probing = |expected: &str| {
        poll_until("ARP helper state", || {
            (dhcp4ctl(control, 0, &["status"]).1["arpProbe"] == expected).then_some(())
        });
    };

    let mut server = start("dhcp4d", DHCPD_BIN, &server_config);
    wait_listening(control);
    probing("helper lost");
    let mut arp = start("dhcp4arp", ARP_HELPER_BIN, &server_config);
    probing("ready");
    let mut net = start_wan("dhcp4net", NET_HELPER_BIN);
    let net_socket = Path::new("/run/dhcp4net/socket");
    wait_listening(net_socket);
    let mut client = start_wan("dhcp4c", DHCPC_BIN);

    // Another host answers for the first address, so probing works.
    assert_eq!(
        poll_until("lease", || ipv4_cidr_in("c1", "veth-c1")),
        "10.200.41.11/24"
    );
    assert_confined(server.pid(), SERVER_ACCOUNT, 0);
    assert_confined(arp.pid(), ARP_ACCOUNT, 0);
    assert_confined(client.pid(), CLIENT_ACCOUNT, 0);
    assert_confined(net.pid(), NET_ACCOUNT, NET_ADMIN);
    assert_standalone_paths();

    // A second server must not take over a listener that is in use.
    let mut second = start("dhcp4d-second", DHCPD_BIN, &server_config);
    assert!(!second.wait_exit().success());
    assert!(
        second.dump_log().contains("in use"),
        "{}",
        second.dump_log()
    );

    client.stop(Signal::TERM);
    assert!(ipv4_cidr_in("c1", "veth-c1").is_none());
    server.stop(Signal::TERM);
    assert!(arp.wait_exit().success());

    // The sockets left behind do not stop a restart.
    assert!(control.exists());
    let mut server = start("dhcp4d", DHCPD_BIN, &server_config);
    wait_listening(control);
    probing("helper lost");
    let mut arp = start("dhcp4arp", ARP_HELPER_BIN, &server_config);
    probing("ready");
    net.stop(Signal::KILL);
    let mut net = start_wan("dhcp4net", NET_HELPER_BIN);
    let status = |pid: u32| fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    poll_until("dhcp4net again", || {
        status(net.pid())
            .contains(&format!("Uid:\t{NET_ACCOUNT}\t"))
            .then_some(())
    });
    let mut client = start_wan("dhcp4c", DHCPC_BIN);
    poll_until("lease again", || ipv4_cidr_in("c1", "veth-c1"));
    client.stop(Signal::TERM);
    net.stop(Signal::TERM);
    server.stop(Signal::TERM);
    assert!(arp.wait_exit().success());
}

#[test]
fn starting_as_root_needs_an_account_and_directories_of_its_own() {
    use std::os::unix::fs::PermissionsExt;

    if !enter_netns_or_reexec("starting_as_root_needs_an_account_and_directories_of_its_own") {
        return;
    }
    let tmp = TempDirGuard::new("accounts");
    install_accounts(&tmp.0);
    setup_veth_lane("veth-s", "veth-c", "10.200.61.1/24");
    let pool = "iface=veth-s,server=10.200.61.1,cidr=10.200.61.0/24,lease=60s";
    let refused = |bin: &str, args: &[&str], expected: &str| {
        let out = Command::new(bin).args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    };
    refused(DHCPC_BIN, &["veth-c"], "refusing to run as root");
    refused(DHCPD_BIN, &["--pool", pool], "refusing to run as root");
    refused(
        DHCPD_BIN,
        &["--pool", pool, "--run-as", "994"],
        "no account with user ID 994",
    );
    let server = SERVER_ACCOUNT.to_string();
    let foreign = tmp.0.join("foreign");
    fs::create_dir(&foreign).unwrap();
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
    let foreign = foreign.to_str().unwrap();
    refused(
        DHCPD_BIN,
        &["--pool", pool, "--run-as", &server, "--lease-dir", foreign],
        "Permission denied",
    );
    // Anyone could replace a listener here.
    fs::create_dir("/run/dhcp4d").unwrap();
    fs::set_permissions("/run/dhcp4d", fs::Permissions::from_mode(0o777)).unwrap();
    refused(
        DHCPD_BIN,
        &["--pool", pool, "--run-as", &server, "--control"],
        "only it can write to",
    );

    let run = |name: &'static str, bin: &str, args: &[&str]| {
        let mut cmd = Command::new(bin);
        cmd.args(args);
        DaemonGuard::spawn_command(name, cmd, tmp.0.join(name))
    };
    let mut dhcpd = run("dhcp4d", DHCPD_BIN, &["--pool", pool, "--run-as", &server]);
    let client = CLIENT_ACCOUNT.to_string();
    let mut wan = run("dhcp4c", DHCPC_BIN, &["veth-c", "--run-as", &client]);
    poll_until("lease", || ipv4_cidr("veth-c"));
    assert_confined(dhcpd.pid(), SERVER_ACCOUNT, 0);
    assert_confined(wan.pid(), CLIENT_ACCOUNT, NET_ADMIN | NET_RAW);
    wan.stop(Signal::TERM);
    assert!(ipv4_cidr("veth-c").is_none());
    dhcpd.stop(Signal::TERM);
}

/// The capabilities each daemon needs to start without root or a launcher.
const SERVER_STARTS_WITH: &str = "net_bind_service";
const ARP_STARTS_WITH: &str = "net_raw";
const CLIENT_STARTS_WITH: &str = "net_raw,+net_bind_service";
const NET_STARTS_WITH: &str = "net_admin";

/// Run `bin` as `uid`, able to hold only `caps`.
fn as_account(uid: u32, caps: &str, bin: &str) -> Vec<String> {
    vec![
        "setpriv".into(),
        format!("--reuid={uid}"),
        format!("--regid={uid}"),
        "--clear-groups".into(),
        format!("--inh-caps=-all,+{caps}"),
        format!("--ambient-caps=-all,+{caps}"),
        format!("--bounding-set=-all,+{caps}"),
        "--".into(),
        bin.into(),
    ]
}

/// Started as their own users, with no launcher, the daemons need only the
/// capabilities above, and directories that keep everyone else out.
#[test]
fn four_daemons_run_without_root_on_the_least_privileges() {
    use std::os::unix::fs::{PermissionsExt, chown};

    if !enter_netns_or_reexec("four_daemons_run_without_root_on_the_least_privileges") {
        return;
    }
    let tmp = TempDirGuard::new("rootless");
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
    setup_probe_bridge();
    let (server_config, client_config) = write_standalone_settings(&tmp.0);
    let make_dir = |path: &str, uid: u32, gid: u32, mode: u32| {
        fs::create_dir(path).unwrap();
        chown(path, Some(uid), Some(gid)).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    make_dir("/run/dhcp4d", SERVER_ACCOUNT, SERVER_ACCOUNT, 0o750);
    make_dir("/run/dhcp4arp", SERVER_ACCOUNT, ARP_ACCOUNT, 0o750);
    make_dir("/run/leases", SERVER_ACCOUNT, SERVER_ACCOUNT, 0o700);
    make_dir("/run/dhcp4c", CLIENT_ACCOUNT, CLIENT_ACCOUNT, 0o755);
    make_dir("/run/dhcp4net", NET_ACCOUNT, CLIENT_ACCOUNT, 0o755);

    let start = |name: &'static str, command: Vec<String>, config: &str| {
        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..]).args(["--config", config]);
        DaemonGuard::spawn_command(name, cmd, tmp.0.join(name))
    };
    let in_wan = |command: Vec<String>| {
        let mut all: Vec<String> = ["ip", "netns", "exec", "c1"].map(String::from).into();
        all.extend(command);
        all
    };
    let net_command = || in_wan(as_account(NET_ACCOUNT, NET_STARTS_WITH, NET_HELPER_BIN));

    // Everyone could reach a listener here.
    let mut open = start("dhcp4net-open", net_command(), &client_config);
    assert!(!open.wait_exit().success());
    assert!(
        open.dump_log().contains("only its group can enter"),
        "{}",
        open.dump_log()
    );
    fs::set_permissions("/run/dhcp4net", fs::Permissions::from_mode(0o750)).unwrap();

    let control = Path::new(DEFAULT_CONTROL);
    let probing = |expected: &str| {
        poll_until("ARP helper state", || {
            (dhcp4ctl(control, 0, &["status"]).1["arpProbe"] == expected).then_some(())
        });
    };
    let server_command = || as_account(SERVER_ACCOUNT, SERVER_STARTS_WITH, DHCPD_BIN);
    let arp_command = || as_account(ARP_ACCOUNT, ARP_STARTS_WITH, ARP_HELPER_BIN);
    let mut server = start("dhcp4d", server_command(), &server_config);
    wait_listening(control);
    probing("helper lost");
    let mut arp = start("dhcp4arp", arp_command(), &server_config);
    probing("ready");
    let mut net = start("dhcp4net", net_command(), &client_config);
    wait_listening(Path::new("/run/dhcp4net/socket"));
    let client_command = as_account(CLIENT_ACCOUNT, CLIENT_STARTS_WITH, DHCPC_BIN);
    let mut client = start("dhcp4c", in_wan(client_command), &client_config);
    assert_eq!(
        poll_until("lease", || ipv4_cidr_in("c1", "veth-c1")),
        "10.200.41.11/24"
    );
    assert_confined(server.pid(), SERVER_ACCOUNT, 0);
    assert_confined(arp.pid(), ARP_ACCOUNT, 0);
    assert_confined(client.pid(), CLIENT_ACCOUNT, 0);
    assert_confined(net.pid(), NET_ACCOUNT, NET_ADMIN);

    // An unrelated user cannot even reach the sockets.
    for socket in [
        DEFAULT_CONTROL,
        "/run/dhcp4arp/socket",
        "/run/dhcp4net/socket",
    ] {
        let reached = Command::new("setpriv")
            .args([
                "--reuid=65534",
                "--regid=65534",
                "--clear-groups",
                "test",
                "-e",
                socket,
            ])
            .status()
            .unwrap();
        assert!(!reached.success(), "{socket}");
    }

    client.stop(Signal::TERM);
    assert!(ipv4_cidr_in("c1", "veth-c1").is_none());
    net.stop(Signal::TERM);
    server.stop(Signal::TERM);
    assert!(arp.wait_exit().success());
    // It replaces the sockets it left behind.
    let mut server = start("dhcp4d", server_command(), &server_config);
    wait_listening(control);
    probing("helper lost");
    server.stop(Signal::TERM);
}

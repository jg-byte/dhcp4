// SPDX-License-Identifier: GPL-3.0-only

use std::fmt::Display;
use std::process::Command;
use std::str::FromStr;

use dhcp4::config::{ClientOptions, ConfigError, LeaseBackend, ServerOptions};
use dhcp4::server::{self, Pool, PoolError};
use serde_json::Value;

const CLIENT: &str = env!("CARGO_BIN_EXE_dhcp4c");
const SERVER: &str = env!("CARGO_BIN_EXE_dhcp4d");
const NET_HELPER: &str = env!("CARGO_BIN_EXE_dhcp4net");
const ARP_HELPER: &str = env!("CARGO_BIN_EXE_dhcp4arp");

#[test]
fn foreground_services_offer_offline_checks() {
    let split_client = r#"{"iface":"dummy0","netHelper":{"socket":"/absent/socket","clientUid":990,"helperUid":991}}"#;
    for (binary, settings) in [
        (CLIENT, split_client),
        (NET_HELPER, split_client),
        (
            CLIENT,
            r#"{"iface":"dummy0","acd":true,"stateFile":"/absent/state"}"#,
        ),
        (
            SERVER,
            r#"{"pools":[{"iface":"dummy0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"12h"}],"leaseDir":"/absent/leases"}"#,
        ),
    ] {
        let dir = std::env::temp_dir().join(format!("dhcp4-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("settings.json");
        let invoke = |args: &[&str]| Command::new(binary).args(args).output().unwrap();
        for flag in ["--help", "--version"] {
            let output = invoke(&[flag]);
            assert!(output.status.success());
            assert!(String::from_utf8_lossy(&output.stdout).contains("dhcp4"));
            assert_eq!(output.stderr, b"");
        }
        let file = path.to_str().unwrap();
        std::fs::write(&path, settings).unwrap();
        let valid = invoke(&["--check-config", file]);
        assert!(
            valid.status.success(),
            "{}",
            String::from_utf8_lossy(&valid.stderr)
        );
        assert_eq!(
            invoke(&["--config", file, "--check-config", file])
                .status
                .code(),
            Some(2)
        );
        let extra = if binary == SERVER {
            "--arp-probe"
        } else {
            "--acd"
        };
        assert_eq!(invoke(&["-t", file, extra]).status.code(), Some(2));
        std::fs::write(&path, r#"{"bad":true}"#).unwrap();
        let invalid = invoke(&["-t", file]);
        assert_eq!(invalid.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("unknown field"));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}

#[test]
fn helper_checks_reject_standalone_configs_just_like_startup() {
    for (binary, file, required) in [
        (NET_HELPER, "examples/client.json", "netHelper"),
        (ARP_HELPER, "examples/server.json", "arpProbe"),
    ] {
        for mode in ["--check-config", "--config"] {
            let output = Command::new(binary).args([mode, file]).output().unwrap();
            assert_eq!(output.status.code(), Some(1));
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains(required), "{error}");
        }
    }
}

#[test]
fn text_fields_report_their_parser_errors_and_reject_non_strings() {
    use dhcp4::lease::{Ipv4Cidr, UnicastIpv4};
    use dhcp4::netlink::IfaceName;
    use dhcp4::wire::{ClientId, DomainName, Hostname, UnicastMac, VendorClass};

    fn check<T>()
    where
        T: serde::de::DeserializeOwned + FromStr + std::fmt::Debug,
        T::Err: Display,
    {
        let invalid = "\0";
        let expected = invalid.parse::<T>().unwrap_err();
        let error = serde_json::from_value::<T>(invalid.into()).unwrap_err();
        assert_eq!(error.to_string(), expected.to_string());
        assert!(serde_json::from_value::<T>(42.into()).is_err());
    }

    check::<IfaceName>();
    check::<Ipv4Cidr>();
    check::<UnicastIpv4>();
    check::<UnicastMac>();
    check::<ClientId>();
    check::<DomainName>();
    check::<Hostname>();
    check::<VendorClass>();
}

#[test]
fn client_file_and_inline_settings_match() {
    let client = ClientOptions::from_json(br#"{"iface":"eth0","clientId":"0102","vendorClass":"test","mac":"02:00:00:00:00:01","hostname":"gw","acd":true,"acceptMtu":true,"acceptOverload":true,"denyCidrs":["10.0.0.0/8"],"routeMetric":50,"stateFile":"/run/dhcp4c/state","leaseFile":"/run/dhcp4c/lease.json"}"#).unwrap();
    assert_eq!(
        client,
        dhcp4::cli::client([
            "client",
            "eth0",
            "--client-id",
            "0102",
            "--vendor-class",
            "test",
            "--mac",
            "02:00:00:00:00:01",
            "--hostname",
            "gw",
            "--acd",
            "--accept-mtu",
            "--accept-overload",
            "--deny-cidr",
            "10.0.0.0/8",
            "--route-metric",
            "50",
            "--state-file",
            "/run/dhcp4c/state",
            "--lease-file",
            "/run/dhcp4c/lease.json"
        ])
        .unwrap()
        .unwrap()
    );
    assert!(ClientOptions::from_json(br#"{"iface":"eth0","iface":"eth1"}"#).is_err());
    assert!(ClientOptions::from_json(br#"{"iface":"eth0","denyCidrs":["invalid"]}"#).is_err());
}

/// The lease's default route has metric 1024 unless set otherwise, so an
/// administrator's lower-metric route wins; 0 would leave none lower.
#[test]
fn route_metric_defaults_above_the_administrators_and_is_never_zero() {
    let default = dhcp4::netlink::DEFAULT_ROUTE_METRIC;
    assert_eq!(default.get(), 1024);
    let file = ClientOptions::from_json(br#"{"iface":"eth0"}"#).unwrap();
    let flags = dhcp4::cli::client(["client", "eth0"]).unwrap().unwrap();
    assert_eq!((file.route_metric, flags.route_metric), (default, default));
    assert!(ClientOptions::from_json(br#"{"iface":"eth0","routeMetric":0}"#).is_err());
    assert!(dhcp4::cli::client(["client", "eth0", "--route-metric", "0"]).is_err());
}

#[test]
fn persistence_requires_a_directory_and_defaults_to_sqlite() {
    let spec = "iface=eth0,server=192.0.2.1,cidr=192.0.2.0/24,lease=12h";
    let inline = |args: &[&str]| {
        dhcp4::cli::server(
            ["dhcp4d", "--pool", spec]
                .into_iter()
                .chain(args.iter().copied()),
        )
    };
    assert_eq!(inline(&[]).unwrap().unwrap().lease_backend(), None);
    assert!(inline(&["--lease-backend", "sqlite"]).is_err());
    let mut config = serde_json::json!({
        "pools": [{"iface": "eth0", "server": "192.0.2.1", "cidr": "192.0.2.0/24", "lease": "12h"}],
        "leaseBackend": "file"
    });
    let read = |config: &Value| ServerOptions::from_json(&serde_json::to_vec(config).unwrap());
    assert!(matches!(read(&config), Err(ConfigError::MissingLeaseDir)));
    config["leaseDir"] = "/unused".into();
    for (name, backend) in [
        ("file", LeaseBackend::File),
        ("sqlite", LeaseBackend::Sqlite),
    ] {
        config["leaseBackend"] = name.into();
        assert_eq!(read(&config).unwrap().lease_backend(), Some(backend));
        assert_eq!(
            inline(&["--lease-dir", "/unused", "--lease-backend", name])
                .unwrap()
                .unwrap()
                .lease_backend(),
            Some(backend)
        );
    }
    config["leaseBackend"] = "unknown".into();
    assert!(read(&config).is_err());
    config.as_object_mut().unwrap().remove("leaseBackend");
    assert_eq!(
        read(&config).unwrap().lease_backend(),
        Some(LeaseBackend::Sqlite)
    );
}

#[test]
fn server_file_and_inline_settings_match() {
    let server = ServerOptions::from_json(br#"{"pools":[{"iface":"eth0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"12h","relays":[{"source":"198.51.100.7","gateway":"192.0.2.9"}],"hops":2,"router":"192.0.2.1","dns":["192.0.2.2","192.0.2.3"],"ntp":["192.0.2.1"],"domain":"home.arpa","mtu":1500,"dnr":"1:dns.home.arpa:192.0.2.2;192.0.2.3","reservations":[{"mac":"02:00:00:00:00:01","ip":"192.0.2.5"}]}]}"#).unwrap();
    let inline = dhcp4::cli::server(["server","--pool","iface=eth0,server=192.0.2.1,cidr=192.0.2.0/24,lease=12h,relay=198.51.100.7=192.0.2.9,hops=2,router=192.0.2.1,dns=192.0.2.2;192.0.2.3,ntp=192.0.2.1,domain=home.arpa,mtu=1500,dnr=1:dns.home.arpa:192.0.2.2;192.0.2.3,reserve=02:00:00:00:00:01=192.0.2.5"]).unwrap().unwrap();
    assert!(server.pools().eq(inline.pools()));
}

#[test]
fn pool_policy_matches_across_config_and_flags_and_rejects_conflicts() {
    let json = br#"{"pools":[{
        "iface":"lan","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"1h",
        "start":"192.0.2.10","end":"192.0.2.20","reservationsOnly":true,
        "exclusions":["192.0.2.11","192.0.2.12"],
        "reservations":[{"mac":"02:00:00:00:00:01","ip":"192.0.2.14"}]
    }]}"#;
    let file = ServerOptions::from_json(json).unwrap();
    let inline = |policy: &str| {
        let spec = format!(
            "iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h,\
            start=192.0.2.10,end=192.0.2.20,reserve=02:00:00:00:00:01=192.0.2.14,{policy}"
        );
        dhcp4::cli::server(["server", "--pool", &spec])
    };
    let flags = inline("exclude=192.0.2.12,exclude=192.0.2.11,reservationsOnly=true")
        .unwrap()
        .unwrap();
    assert!(file.pools().eq(flags.pools()));
    for invalid in [
        "exclude=192.0.2.11,exclude=192.0.2.11",
        "exclude=192.0.2.9",
        "exclude=192.0.2.14",
        "reservationsOnly=yes",
        "reservationsOnly=true,reservationsOnly=false",
    ] {
        assert!(inline(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn arp_probing_is_off_unless_asked_for_alike_in_files_and_flags() {
    let pools =
        r#""pools":[{"iface":"eth0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"12h"}]"#;
    let spec = "iface=eth0,server=192.0.2.1,cidr=192.0.2.0/24,lease=12h";
    for (json, flags, expected) in [
        (format!("{{{pools}}}"), vec![], false),
        (
            format!(r#"{{"arpProbe":true,{pools}}}"#),
            vec!["--arp-probe"],
            true,
        ),
    ] {
        let file = ServerOptions::from_json(json.as_bytes()).unwrap();
        let args = ["dhcp4d", "--pool", spec].into_iter().chain(flags);
        let inline = dhcp4::cli::server(args).unwrap().unwrap();
        assert_eq!((file.arp_probe(), inline.arp_probe()), (expected, expected));
    }
    assert!(ServerOptions::from_json(format!(r#"{{"arpProbe":1,{pools}}}"#).as_bytes()).is_err());
}

#[test]
fn inventory_access_requires_control_and_a_separate_service_account() {
    let mut config: Value =
        serde_json::from_slice(include_bytes!("../examples/server.json")).unwrap();
    config["arpProbe"] = true.into();
    config["arpHelper"] = serde_json::json!({
        "socket": "/run/dhcp4arp/socket", "serverUid": 100, "helperUid": 101,
    });
    let read = |config: &Value| ServerOptions::from_json(&serde_json::to_vec(config).unwrap());
    config["control"] = true.into();
    for uid in [0, 100, 101, u32::MAX] {
        config["inventoryUid"] = uid.into();
        assert!(matches!(read(&config), Err(ConfigError::InventoryUid)));
    }
    config["inventoryUid"] = 102.into();
    assert!(read(&config).is_ok());
    config["control"] = false.into();
    assert!(matches!(read(&config), Err(ConfigError::InventoryUid)));
}

#[test]
fn named_helpers_require_matching_modes_and_separate_service_accounts() {
    let path = "/run/dhcp4arp/socket";
    let server = |enabled, socket: &str, user: u32, helper: u32| {
        let mut config: Value =
            serde_json::from_slice(include_bytes!("../examples/server.json")).unwrap();
        config["arpProbe"] = serde_json::json!(enabled);
        config["arpHelper"] = serde_json::json!({
            "socket": socket, "serverUid": user, "helperUid": helper,
        });
        ServerOptions::from_json(&serde_json::to_vec(&config).unwrap())
    };
    let checked = server(true, path, 100, 101).unwrap();
    assert_eq!(checked.arp_helper().unwrap().helper_uid, 101);
    assert!(checked.with_arp_probe(false).arp_helper().is_none());
    assert!(matches!(
        server(false, path, 100, 101),
        Err(ConfigError::ArpHelperDisabled)
    ));

    let client = |socket: &str, user: u32, helper: u32| {
        let config = serde_json::json!({
            "iface": "eth0",
            "netHelper": { "socket": socket, "clientUid": user, "helperUid": helper },
        });
        ClientOptions::from_json(&serde_json::to_vec(&config).unwrap())
    };
    for (uid, helper) in [
        (101, 101),
        (0, 101),
        (101, 0),
        (u32::MAX, 101),
        (101, u32::MAX),
    ] {
        assert!(server(true, path, uid, helper).is_err());
        assert!(client(path, uid, helper).is_err());
    }
    for socket in ["", "/", "relative", &format!("/{}", "s".repeat(107))] {
        assert!(server(true, socket, 100, 101).is_err());
        assert!(client(socket, 100, 101).is_err());
    }
}

#[test]
fn the_arp_helper_takes_dhcp4ds_own_settings_and_probes_only_its_pools() {
    use std::net::Ipv4Addr;

    let helper = |args: &[&str]| {
        dhcp4::cli::arp_helper(["dhcp4arp"].iter().chain(args)).map_err(|e| e.to_string())
    };
    let lan = "iface=br-lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h,start=192.0.2.100,\
               end=192.0.2.199,reserve=02:00:00:00:00:01=192.0.2.5";
    let guest = "iface=eth0.10,server=198.51.100.1,cidr=198.51.100.0/25,lease=1h";
    let options = helper(&["--pool", lan, "--pool", guest, "--arp-probe"])
        .unwrap()
        .unwrap();
    let ranges: Vec<_> = options
        .links()
        .iter()
        .map(|(iface, allowed)| (iface.to_string(), allowed.ranges().collect::<Vec<_>>()))
        .collect();
    let a = Ipv4Addr::new;
    assert_eq!(
        ranges,
        [
            (
                "br-lan".to_owned(),
                vec![
                    a(192, 0, 2, 5)..=a(192, 0, 2, 5),
                    a(192, 0, 2, 100)..=a(192, 0, 2, 199)
                ]
            ),
            (
                "eth0.10".to_owned(),
                std::iter::once(a(198, 51, 100, 2)..=a(198, 51, 100, 126)).collect()
            ),
        ]
    );
    assert!(helper(&[]).is_err());
    assert_eq!(
        helper(&["--pool", lan]).unwrap_err(),
        "ARP probing is not enabled in these settings (arpProbe, --arp-probe)"
    );
    // A checked file is not run.
    let dir = std::env::temp_dir().join(format!("dhcp4-arp-helper-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("server.json");
    std::fs::write(
        &file,
        r#"{"arpProbe":true,"pools":[{"iface":"br-lan","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"1h"}]}"#,
    )
    .unwrap();
    assert_eq!(
        helper(&["--check-config", file.to_str().unwrap()]),
        Ok(None)
    );
    let from_file = helper(&["--config", file.to_str().unwrap()])
        .unwrap()
        .unwrap();
    assert_eq!(from_file.links()[0].0.to_string(), "br-lan");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dhcp4ctl_turns_its_arguments_into_one_request() {
    use std::net::Ipv4Addr;

    use dhcp4::control::{Filter, Query, Request, States};
    use dhcp4::server::AddressState;

    let ctl =
        |args: &[&str]| dhcp4::cli::ctl(["dhcp4ctl"].iter().chain(args)).map_err(|e| e.to_string());
    let (socket, request) = ctl(&["status"]).unwrap();
    assert_eq!(ctl(&["statistics"]).unwrap().1, Request::Statistics);
    assert_eq!(
        ctl(&["statistics", "--pools"]).unwrap().1,
        Request::PoolStatistics { cursor: 0 }
    );
    assert_eq!(
        (socket.to_str(), request),
        (Some("/run/dhcp4d/control"), Request::Status)
    );
    assert_eq!(
        ctl(&["--socket", "/tmp/c", "pools"]).unwrap(),
        ("/tmp/c".into(), Request::Pools { cursor: 0 })
    );
    let lease = |args: &[&str]| ctl(&[&["lease"], args].concat()).map(|(_, r)| r);
    assert_eq!(
        lease(&["--iface", "br-lan", "--address", "192.0.2.7"]).unwrap(),
        Request::Lease(Query::Address(
            "br-lan".parse().unwrap(),
            Ipv4Addr::new(192, 0, 2, 7)
        ))
    );
    assert_eq!(
        lease(&["--mac", "02:00:00:00:00:01"]).unwrap(),
        Request::Lease(Query::Hardware([2, 0, 0, 0, 0, 1]))
    );
    assert_eq!(
        lease(&["--client-id", "01020000000001"]).unwrap(),
        Request::Lease(Query::Client("01020000000001".parse().unwrap()))
    );
    for bad in [
        &[][..],
        &["--address", "192.0.2.7"],
        &["--iface", "br-lan"],
        &["--mac", "02:00:00:00:00:01", "--client-id", "0102"],
        &[
            "--mac",
            "02:00:00:00:00:01",
            "--iface",
            "br-lan",
            "--address",
            "192.0.2.7",
        ],
    ] {
        assert!(lease(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        ctl(&[
            "leases",
            "--state",
            "bound",
            "--state",
            "quarantined",
            "--reserved",
            "--iface",
            "br-lan"
        ])
        .unwrap()
        .1,
        Request::Leases {
            filter: Filter {
                states: States::NONE
                    .with(AddressState::Bound)
                    .with(AddressState::Quarantined),
                reserved: true,
                iface: Some("br-lan".parse().unwrap()),
            },
            cursor: 0,
        }
    );
    assert_eq!(
        ctl(&["leases"]).unwrap().1,
        Request::Leases {
            filter: Filter::default(),
            cursor: 0
        }
    );
    assert!(ctl(&["leases", "--state", "gone"]).is_err());
}

#[test]
fn reservation_conflicts_are_segment_scoped() {
    let segment = |iface: &str, net: &str, extra: &str| {
        server::parse_pool_spec(&format!(
            "iface={iface},server={net}.1,cidr={net}.0/24,lease=1h,router={net}.2,\
             start={net}.100,end={net}.199,reserve=02:00:00:00:00:01={net}.5{extra}"
        ))
        .unwrap()
    };
    // A static address may sit outside the dynamic range on each segment.
    let lan = |extra: &str| segment("lan", "192.0.2", extra);
    let guest = segment("guest", "192.0.3", "");
    assert!(ServerOptions::try_new([lan(""), guest], None).is_ok());
    for extra in [
        ",reserve=02:00:00:00:00:01=192.0.2.6",
        ",reserve=02:00:00:00:00:02=192.0.2.5",
        ",reserve=02:00:00:00:00:02=192.0.3.6",
        ",reserve=02:00:00:00:00:02=192.0.2.1",
        ",reserve=02:00:00:00:00:02=192.0.2.2",
        ",relay=198.51.100.1=192.0.2.5",
        ",relay=198.51.100.1=192.0.2.199",
        ",relay=192.0.2.5=192.0.2.3",
        ",relay=192.0.2.199=192.0.2.3",
    ] {
        assert!(
            matches!(
                ServerOptions::try_new([lan(extra)], None),
                Err(ConfigError::Pool { .. })
            ),
            "{extra}"
        );
    }
    let (iface, mut pool) = lan("");
    pool.router = Some(pool.pool_start);
    assert!(matches!(
        ServerOptions::try_new([(iface, pool)], None),
        Err(ConfigError::Pool {
            source: PoolError::IncludesGateway(_),
            ..
        })
    ));
}

#[test]
fn ambiguous_or_invalid_pools_fail_before_startup() {
    assert!(matches!(
        ServerOptions::from_json(br#"{"pools":[]}"#),
        Err(ConfigError::Empty)
    ));
    let spec = "iface=eth0,server=192.0.2.1,cidr=192.0.2.0/24,lease=12h";
    assert!(server::parse_pool_spec(&format!("{spec},lease=60m")).is_err());
    let pool = server::parse_pool_spec(spec).unwrap();
    assert!(matches!(
        ServerOptions::try_new([pool.clone(), pool], None),
        Err(ConfigError::Duplicate(_))
    ));
    for (extra, expected) in [
        (
            r#""start":"192.0.2.1","end":"192.0.2.20""#,
            PoolError::IncludesServer,
        ),
        (
            r#""start":"192.0.2.20","end":"192.0.2.10""#,
            PoolError::Reversed,
        ),
    ] {
        let json = format!(
            r#"{{"pools":[{{"iface":"eth0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"1h",{extra}}}]}}"#
        );
        assert!(
            matches!(ServerOptions::from_json(json.as_bytes()), Err(ConfigError::Pool{source,..}) if source == expected)
        );
    }

    for bad_client in [
        br#"{"iface":"eth0","stateFile":""}"#.as_slice(),
        br#"{"iface":"eth0","stateFile":"/run/a\u0000b"}"#.as_slice(),
    ] {
        assert!(matches!(
            ClientOptions::from_json(bad_client),
            Err(ConfigError::Path("stateFile"))
        ));
    }
    for bad_lease in [
        br#"{"iface":"eth0","leaseFile":""}"#.as_slice(),
        br#"{"iface":"eth0","leaseFile":"/run/a\u0000b"}"#.as_slice(),
    ] {
        assert!(matches!(
            ClientOptions::from_json(bad_lease),
            Err(ConfigError::Path("leaseFile"))
        ));
    }
    assert!(matches!(
        ClientOptions::from_json(br#"{"iface":"eth0","stateFile":"/run/x","leaseFile":"/run/x"}"#),
        Err(ConfigError::Path(_))
    ));
    for bad_server in [
        br#"{"leaseDir":"","pools":[{"iface":"eth0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"1h"}]}"#.as_slice(),
        br#"{"leaseDir":"/run/a\u0000b","pools":[{"iface":"eth0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"1h"}]}"#.as_slice(),
    ] {
        assert!(matches!(
            ServerOptions::from_json(bad_server),
            Err(ConfigError::Path("leaseDir"))
        ));
    }
}

#[test]
fn the_net_helper_needs_a_user_of_its_own() {
    let json = |client: u32, helper: u32| {
        format!(
            r#"{{"iface":"eth0","netHelper":{{"socket":"/run/dhcp4net/socket","clientUid":{client},"helperUid":{helper}}}}}"#
        )
    };
    let options = ClientOptions::from_json(json(990, 991).as_bytes()).unwrap();
    assert_eq!(
        options,
        dhcp4::cli::client([
            "dhcp4c",
            "eth0",
            "--net-helper",
            "/run/dhcp4net/socket",
            "--net-client-uid",
            "990",
            "--net-helper-uid",
            "991",
        ])
        .unwrap()
        .unwrap()
    );
    assert!(matches!(
        ClientOptions::from_json(json(990, 990).as_bytes()),
        Err(ConfigError::NetHelperSameUser)
    ));
    // Each flag needs the others.
    assert!(
        dhcp4::cli::client(["dhcp4c", "eth0", "--net-helper", "/run/dhcp4net/socket"]).is_err()
    );
    // dhcp4net takes dhcp4c's settings, and refuses ones that do not use it.
    assert!(dhcp4::cli::net_helper(["dhcp4net", "eth0"]).is_err());
}

#[test]
fn overload_and_metadata_are_opt_in() {
    let client = ClientOptions::from_json(br#"{"iface":"eth0"}"#).unwrap();
    assert!(!client.accept_overload);
    assert!(client.lease_file.is_none());
    assert_eq!(
        ClientOptions::from_json(
            br#"{"iface":"eth0","acceptOverload":true,"leaseFile":"/run/wan.json"}"#
        )
        .unwrap(),
        dhcp4::cli::client([
            "dhcp4c",
            "eth0",
            "--accept-overload",
            "--lease-file",
            "/run/wan.json"
        ])
        .unwrap()
        .unwrap()
    );
    for extra in [
        r#""stateFile":"x","leaseFile":"x.tmp""#,
        r#""acceptRoutes":true"#,
    ] {
        assert!(
            ClientOptions::from_json(format!(r#"{{"iface":"eth0",{extra}}}"#).as_bytes()).is_err()
        );
    }
}

#[test]
fn shared_relay_interface_requires_disjoint_subnets() {
    let config = |second: &str, relays: &str| {
        format!(
            r#"{{"pools":[
            {{"iface":"eth0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"12h"}},
            {{"iface":"eth0","server":"{second}.1","cidr":"{second}.0/24","lease":"12h"{relays}}}]}}"#
        )
    };
    let relays = r#","relays":[{"source":"192.0.2.2","gateway":"192.0.3.2"}]"#;
    let parse = |json: String| ServerOptions::from_json(json.as_bytes());
    assert_eq!(parse(config("192.0.3", relays)).unwrap().pools().count(), 2);
    // A second pool on an interface serves only the relays it lists.
    assert!(matches!(
        parse(config("192.0.3", "")),
        Err(ConfigError::Duplicate(..))
    ));
    let overlapping = r#","relays":[{"source":"192.0.2.2","gateway":"192.0.2.3"}]"#;
    assert!(matches!(
        parse(config("192.0.2", overlapping)),
        Err(ConfigError::Overlap(..))
    ));
}

/// The examples README shows each file in full, so the copies must match.
#[test]
fn examples_readme_shows_every_file_as_shipped() {
    let readme = include_str!("../examples/README.md");
    let mut shown = 0;
    for entry in std::fs::read_dir("examples").unwrap() {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let block = format!("```json\n{}```", std::fs::read_to_string(&path).unwrap());
            assert!(readme.contains(&block), "{}", path.display());
            shown += 1;
        }
    }
    assert_eq!(shown, readme.matches("```json").count());
}

#[test]
fn client_names_and_live_reservations_are_independent_opt_ins() {
    let spec = "iface=lan0,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h";
    assert!(
        !server::parse_pool_spec(spec)
            .unwrap()
            .1
            .preserve_client_name
    );
    assert!(
        server::parse_pool_spec(&format!("{spec},preserveClientName=true"))
            .unwrap()
            .1
            .preserve_client_name
    );
    assert!(server::parse_pool_spec(&format!("{spec},preserveClientName=maybe")).is_err());
    let json = br#"{"allowReservationReload":true,"pools":[{"iface":"eth0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"1h"}]}"#;
    assert!(matches!(
        ServerOptions::from_json(json),
        Err(ConfigError::ReloadNeedsControl)
    ));
    assert!(dhcp4::cli::server(["dhcp4d", "--pool", spec, "--allow-reservation-reload"]).is_err());
    assert!(
        dhcp4::cli::server([
            "dhcp4d",
            "--pool",
            spec,
            "--control",
            "--allow-reservation-reload"
        ])
        .is_ok()
    );
}

#[test]
fn server_policy_requires_named_settings() {
    let server = br#"[[{"iface":"lan0","server":"10.0.0.1","cidr":"10.0.0.0/24","lease":"600s"}],null,false,null,true,true,null]"#;
    let pool = br#"{"control":true,"pools":[["lan0","10.0.0.1","10.0.0.0/24",null,null,null,"600s",null,[],[],null,null,null,[],true,[],null]]}"#;
    assert!(ServerOptions::from_json(server).is_err());
    assert!(ServerOptions::from_json(pool).is_err());
}

#[test]
fn reservation_owners_must_be_unicast_in_every_configuration_path() {
    let spec = "iface=lan0,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h";
    for mac in [
        "00:00:00:00:00:00",
        "01:00:00:00:00:01",
        "ff:ff:ff:ff:ff:ff",
    ] {
        let json = serde_json::json!({"pools":[{
            "iface":"lan0","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"1h",
            "reservations":[{"mac":mac,"ip":"192.0.2.40"}]
        }]});
        assert!(ServerOptions::from_json(json.to_string().as_bytes()).is_err());
        assert!(server::parse_pool_spec(&format!("{spec},reserve={mac}=192.0.2.40")).is_err());
        let (_, mut cfg) = server::parse_pool_spec(spec).unwrap();
        let entry = (
            dhcp4::wire::parse_mac(mac).unwrap(),
            "192.0.2.40".parse().unwrap(),
        );
        let mut pool = Pool::try_new(cfg.clone()).unwrap();
        cfg.reservations.push(entry);
        assert!(matches!(
            dhcp4::server::Pool::try_new(cfg),
            Err(PoolError::InvalidReservationMac)
        ));
        assert!(
            pool.replace_reservations(vec![entry], dhcp4::server::MonoTime::default())
                .is_err()
        );
    }
}

#[test]
fn relayed_pools_share_a_server_but_never_a_client_subnet() {
    let remote = |cidr: &str, gateway: &str| {
        server::parse_pool_spec(&format!(
            "iface=lan,server=192.0.2.1,cidr={cidr},lease=1h,relay=192.0.2.2={gateway}"
        ))
        .unwrap()
    };
    let lan =
        server::parse_pool_spec("iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h").unwrap();
    let first = remote("10.0.0.0/30", "10.0.0.1");
    let second = remote("10.0.1.0/24", "10.0.1.1");
    let server = ServerOptions::try_new([lan, first.clone(), second.clone()], None).unwrap();
    let pools: Vec<_> = server.pools().map(|(_, cfg)| cfg).collect();
    assert_eq!(pools[1].pool_start.get().octets(), [10, 0, 0, 2]);
    assert_eq!(pools[1].pool_end, pools[1].pool_start);
    assert_eq!(pools[2].pool_start.get().octets(), [10, 0, 1, 100]);
    let overlap = remote("10.0.0.0/23", "10.0.0.1");
    assert!(matches!(
        ServerOptions::try_new([second, overlap], None),
        Err(ConfigError::Overlap(_))
    ));
    let (iface, mut cfg) = first;
    cfg.relays.clear();
    assert!(matches!(
        ServerOptions::try_new([(iface, cfg)], None),
        Err(ConfigError::Pool {
            source: PoolError::MissingRelay,
            ..
        })
    ));
}

#[test]
fn another_pools_server_address_cannot_be_leased_or_reserved() {
    let local = "iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h";
    let remote = server::parse_pool_spec(
        "iface=lan,server=192.0.2.100,cidr=10.0.0.0/24,lease=1h,relay=192.0.2.2=10.0.0.1",
    )
    .unwrap();
    for policy in [
        "",
        ",reservationsOnly=true",
        ",start=192.0.2.10,end=192.0.2.20,reserve=02:00:00:00:00:01=192.0.2.100",
    ] {
        let first = server::parse_pool_spec(&format!("{local}{policy}")).unwrap();
        assert!(matches!(
            ServerOptions::try_new([first, remote.clone()], None),
            Err(ConfigError::ServerAddress(..))
        ));
    }
    let first = server::parse_pool_spec(&format!("{local},exclude=192.0.2.100")).unwrap();
    assert!(ServerOptions::try_new([first, remote], None).is_ok());
}

#[test]
fn relay_sources_are_protected_across_pools_in_either_order() {
    let local = |policy: &str| {
        server::parse_pool_spec(&format!(
            "iface=lan,server=192.0.2.1,cidr=192.0.2.0/24,lease=1h,\
             relay=198.51.100.1=192.0.2.2{policy}"
        ))
        .unwrap()
    };
    let remote = server::parse_pool_spec(
        "iface=lan,server=192.0.2.1,cidr=10.0.0.0/24,lease=1h,relay=192.0.2.100=10.0.0.1",
    )
    .unwrap();
    let source = remote.1.relays[0].source;
    for policy in [
        "",
        ",reservationsOnly=true",
        ",start=192.0.2.10,end=192.0.2.20,reserve=02:00:00:00:00:01=192.0.2.100",
    ] {
        for pools in [
            [local(policy), remote.clone()],
            [remote.clone(), local(policy)],
        ] {
            assert!(matches!(
                ServerOptions::try_new(pools, None),
                Err(ConfigError::Pool { source: PoolError::IncludesRelaySource(ip), .. }) if ip == source
            ));
        }
    }
    assert!(ServerOptions::try_new([local(",exclude=192.0.2.100"), remote.clone()], None).is_ok());
    let guest = ("guest".parse().unwrap(), remote.1);
    assert!(ServerOptions::try_new([local(""), guest], None).is_ok());
}

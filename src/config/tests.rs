// SPDX-License-Identifier: GPL-3.0-only

use super::{ClientOptions, ClientProfile, ConfigError, ServerOptions};

#[test]
fn anonymous_by_default_and_no_implicit_opt_out() {
    use crate::cli;

    let default = ClientOptions::new("wan".parse().expect("valid interface name"));
    assert_eq!(default.profile, ClientProfile::Anonymous);
    assert_eq!(
        ClientOptions::from_json(br#"{"iface":"wan"}"#).expect("minimal configuration"),
        default
    );
    assert_eq!(
        cli::client(["dhcp4c", "wan"]).expect("minimal command line"),
        Some(default)
    );
    for (key, flag, value) in [
        ("hostname", "--hostname", "router"),
        ("vendorClass", "--vendor-class", "isp"),
        ("clientId", "--client-id", "01ab"),
    ] {
        let mut file = serde_json::json!({"iface": "wan", key: value});
        for profile in [None, Some("anonymous")] {
            let mut args = vec!["dhcp4c", "wan", flag, value];
            if let Some(profile) = profile {
                file["profile"] = profile.into();
                args.extend(["--profile", profile]);
            }
            assert!(matches!(
                ClientOptions::from_json(file.to_string().as_bytes()),
                Err(ConfigError::ClientIdentity)
            ));
            assert!(cli::client(args).is_err());
        }
    }
}

#[test]
fn client_helpers_and_relays_require_named_settings() {
    use serde_json::json;
    let helper = json!(["/run/helper", 990, 991]);
    let client = br#"[
        "wan", "anonymous", null, null, null, null, false, false, false, false,
        [], 1024, null, null, false, null
    ]"#;
    assert!(ClientOptions::from_json(client).is_err());
    let client = json!({"iface":"wan", "netHelper":helper});
    assert!(ClientOptions::from_json(client.to_string().as_bytes()).is_err());

    let pool = json!({"iface":"lan","server":"192.0.2.1","cidr":"192.0.2.0/24","lease":"1h"});
    let server = json!({"arpProbe":true, "arpHelper":helper, "pools":[pool]});
    assert!(ServerOptions::from_json(server.to_string().as_bytes()).is_err());
    let mut relay = pool;
    relay["relays"] = json!([["198.51.100.7", "192.0.2.9"]]);
    let server = json!({"pools":[relay]});
    assert!(ServerOptions::from_json(server.to_string().as_bytes()).is_err());
}

#[cfg(not(any(kani, miri)))]
proptest::proptest! {
    #[test]
    fn client_id_hex_accepts_the_same_lengths_in_files_and_flags(
        text in "[a-fA-F0-9]{0,514}",
    ) {
        let json = serde_json::json!({"iface": "wan", "profile": "standard", "clientId": text});
        let file = ClientOptions::from_json(json.to_string().as_bytes());
        let args = ["dhcp4c", "wan", "--profile", "standard", "--client-id", &text];
        let inline = crate::cli::client(args);
        let valid = (4..=510).contains(&text.len()) && text.len().is_multiple_of(2);
        assert_eq!(file.is_ok(), valid);
        assert_eq!(inline.is_ok(), valid);
        if let Ok(options) = file {
            let id = options.client_id.as_ref().expect("the file specifies clientId");
            assert_eq!(id.as_bytes().len() * 2, text.len());
            let octets = id.as_bytes().iter().enumerate();
            for (index, byte) in octets {
                let start = index * 2;
                let pair = &text[start..start + 2];
                assert_eq!(Ok(*byte), u8::from_str_radix(pair, 16));
            }
            assert_eq!(inline.unwrap(), Some(options));
        }
    }
}

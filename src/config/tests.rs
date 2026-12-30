// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn client_helpers_and_relays_require_named_settings() {
    use serde_json::json;
    let helper = json!(["/run/helper", 990, 991]);
    let client =
        br#"["wan",null,null,null,null,false,false,false,false,[],1024,null,null,false,null]"#;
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
        let json = serde_json::json!({"iface":"wan","clientId":text});
        let file = ClientOptions::from_json(json.to_string().as_bytes());
        let inline = crate::cli::client(["dhcp4c","wan","--client-id",&text]);
        let valid = (4..=510).contains(&text.len()) && text.len().is_multiple_of(2);
        assert_eq!(file.is_ok(), valid);
        assert_eq!(inline.is_ok(), valid);
        if let Ok(options) = file {
            assert_eq!(inline.unwrap(), Some(options));
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn reload_replies_reject_unexpected_fields_and_contradictory_results() {
    for invalid in [
        json!({"version":1,"applied":true,"pools":1}),
        json!({"version":2,"applied":true,"pools":33}),
        json!({"version":2,"applied":true,"pools":1,"error":"forbidden"}),
        json!({"version":2,"applied":false,"error":"unknownPool"}),
        json!({"version":2,"applied":false,"error":"forbidden","clientId":"unexpected"}),
    ] {
        assert!(decode(invalid.to_string().as_bytes()).is_err());
    }
    assert!(decode(br#"{"applied":false,"applied":true,"pools":1,"version":2}"#).is_err());
}

#[test]
fn reject_oversize_input_before_contacting_the_server() {
    let result = send(io::repeat(b' '), |_| panic!("oversize request was sent"));
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
}

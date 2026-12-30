// SPDX-License-Identifier: GPL-3.0-only

use std::io;

use serde_json::json;

#[test]
fn reload_replies_reject_unexpected_fields_and_contradictory_results() {
    for invalid in [
        json!({"version":1,"applied":true,"pools":1}),
        json!({"version":2,"applied":true,"pools":33}),
        json!({"version":2,"applied":true,"pools":1,"error":"forbidden"}),
        json!({"version":2,"applied":false,"error":"unknownPool"}),
        json!({"version":2,"applied":false,"error":"forbidden","clientId":"unexpected"}),
    ] {
        assert!(super::decode(invalid.to_string().as_bytes()).is_err());
    }
    for invalid in [
        r#"{"applied":false,"applied":true,"pools":1,"version":2}"#,
        r#"{"applied":true,"pools":1,"p\u006fols":1,"version":2}"#,
        r#"{"applied":false,"version":2,"error":"forbidden","error":"forbidden"}"#,
        r#"{"applied":true,"pools":1,"version":2} {}"#,
    ] {
        assert!(super::decode(invalid.as_bytes()).is_err());
    }
}

#[cfg(not(any(kani, miri)))]
proptest::proptest! {
    #[test]
    fn reload_results_are_independent_of_json_formatting(
        count in super::POOL_COUNT, remaining in proptest::num::u64::ANY,
    ) {
        let success = format!(r#"{{ "version": 2, "pools": {count}, "applied": true }}"#);
        assert!(matches!(super::decode(success.as_bytes()), Ok(Ok(n)) if n == count));
        let conflict = json!({
            "version":2, "applied":false, "error":"conflict", "interface":"lan0",
            "server":"10.0.0.1", "address":"10.0.0.2", "state":"bound",
            "remainingSeconds":remaining
        });
        let bytes = serde_json::to_vec_pretty(&conflict).unwrap();
        assert_eq!(super::report(super::decode(&bytes).unwrap()), conflict);
    }
}

#[test]
fn reject_oversize_input_before_contacting_the_server() {
    let result = super::send(io::repeat(b' '), |_| panic!("oversize request was sent"));
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
}

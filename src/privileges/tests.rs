// SPDX-License-Identifier: GPL-3.0-only

use rustix::process::{Gid, Uid};

use super::Account;

#[test]
fn finds_an_accounts_own_group() {
    let passwd = "root:x:0:0::/root:/bin/sh\nbroken\nd:x:992:985::/:/bin/false\nr:x:7:0::/:\n";
    assert_eq!(
        Account::find_in(passwd, 992),
        Ok(Account {
            uid: Uid::from_raw(992),
            gid: Gid::from_raw(985),
        })
    );
    assert!(Account::find_in(passwd, 0).is_err(), "root must be refused");
    assert!(
        Account::find_in(passwd, 7).is_err(),
        "root's group must be refused"
    );
    let missing = Account::find_in(passwd, 985).expect_err("a group ID cannot identify a user");
    assert!(missing.contains("no account"), "expected a missing account");
}

#[test]
fn malformed_primary_group_stops_at_the_first_matching_account() {
    for entry in [
        "bad:x:992",
        "bad:x:992:",
        "bad:x:992:invalid",
        "bad:x:992:4294967296",
    ] {
        let passwd = format!("{entry}\nother:x:992:985::/:/bin/false\n");
        let error = Account::find_in(&passwd, 992).expect_err("invalid group");
        assert!(
            error.contains("invalid primary GID"),
            "the first matching account must report a malformed primary group"
        );
    }
}

#[test]
fn service_accounts_reject_ids_that_would_skip_a_privilege_drop() {
    let invalid = u32::MAX;
    let passwd = format!(
        "bad-user:x:{invalid}:985::/:/bin/false\nbad-group:x:992:{invalid}::/:/bin/false\n"
    );
    assert!(Account::find_in(&passwd, invalid).is_err());
    assert!(Account::find_in(&passwd, 992).is_err());
}

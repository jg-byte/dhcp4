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
    for refused in [0, 7, 985] {
        assert!(Account::find_in(passwd, refused).is_err(), "{refused}");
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

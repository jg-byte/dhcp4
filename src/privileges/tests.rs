// SPDX-License-Identifier: GPL-3.0-only

use super::Account;

#[test]
fn finds_an_accounts_own_group() {
    let passwd = "root:x:0:0::/root:/bin/sh\nbroken\nd:x:992:985::/:/bin/false\nr:x:7:0::/:\n";
    assert_eq!(
        Account::find_in(passwd, 992),
        Ok(Account { uid: 992, gid: 985 })
    );
    for refused in [0, 7, 985] {
        assert!(Account::find_in(passwd, refused).is_err(), "{refused}");
    }
}

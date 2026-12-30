// SPDX-License-Identifier: GPL-3.0-only

use super::Option82;

/// `Option82::from_bytes` accepts exactly the well-formed sub-option lists of
/// up to eight bytes, and keeps them verbatim.
#[kani::proof]
#[kani::unwind(10)]
fn option82_suboptions_are_validated_and_echoed_verbatim() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    // Independent byte-stream specification. At a boundary, read a code
    // then a length; exactly that many opaque data bytes must follow.
    let mut needs_length = false;
    let mut remaining = 0u8;
    for &byte in &raw[..len] {
        if remaining > 0 {
            remaining -= 1;
        } else if needs_length {
            remaining = byte;
            needs_length = false;
        } else {
            needs_length = true;
        }
    }
    let parsed = Option82::from_bytes(&raw[..len]);
    assert_eq!(
        parsed.is_some(),
        len != 0 && !needs_length && remaining == 0
    );
    kani::cover!(
        parsed.is_some(),
        "valid RFC 3046 Option 82 sub-options are accepted"
    );
    kani::cover!(
        parsed.is_none(),
        "malformed/truncated Option 82 sub-options are rejected"
    );
    if let Some(opt82) = parsed {
        assert_eq!(opt82.as_bytes(), &raw[..len]);
    }
}

# Security Policy

## Supported Versions

Security fixes land on `main`. Include the release tag or commit you tested.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Use [GitHub Private Vulnerability Reporting](https://github.com/jg-byte/dhcp4/security/advisories/new)
to submit a report directly to the maintainer.

Please include:

- The affected version or commit hash.
- Target architecture and Linux kernel version (if applicable).
- A minimal reproduction and the expected and actual behavior. Prefer synthetic
  packets. Remove client identifiers, addresses and secrets from real traces.

## Scope

Security-relevant areas include:

- Wire codec parsing, bounds handling, and option validation (`src/wire/`).
- Raw IPv4/UDP framing and checksum validation (`src/raw/frame.rs`, `src/sys/packet_control.rs`).
- Client lease/timer enforcement, expiry handling, and netlink configuration.
- Helper credentials, activated sockets and management data disclosure.
- Server pool isolation, reservation enforcement, lease persistence paths, and
  rate limiting.

Neither daemon authenticates DHCP peers. See the [protocol checks](../docs/VERIFICATION.md#protocol-checks)
and [RFC 7844 privacy baseline](../docs/RFC-7844.md) for limits on sender
validation and identity disclosure.

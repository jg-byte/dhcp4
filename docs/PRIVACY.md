# Lease privacy

## Current defaults

The server keeps leases in memory unless you set `leaseDir`. It discards
client-advertised hostnames and vendor classes. It has no device history,
automatic DNS registration or lease event stream. The WAN client omits
hostname, vendor class and client ID unless configured to send them.

A client name can identify a person. A stable client ID can link sessions
even when a device changes its MAC address. See [RFC 7819](https://www.rfc-editor.org/rfc/rfc7819.html)
and [RFC 7844](https://www.rfc-editor.org/rfc/rfc7844.html).

## P0 requirements for 0.2.2

- **Keep only current lease obligations.** The server saves the IP, MAC,
  remaining lifetime and optional client ID in a private file per interface
  (mode `0600`). A displaced lease retains its identity so the original
  client can release it. An ordinary decline saves only an IP and timeout.
- **Remove expired records on idle networks.** The server wakes at the
  next expiry and replaces the snapshot without expired records. It checks
  for leases that expired during a same-boot restart. A failed write is
  retried after five seconds. The server still requires a successful save
  before acknowledging a binding.
- **Restrict access.** The control socket defaults to off. With it enabled,
  only root, the server account and the designated inventory reader can
  request inventory. Only active bindings include MACs. Inventory omits
  client IDs and reservation owners. Only root and the server account can
  query by identity. See [access controls](DEPLOYMENT.md#lease-inventory).
- **Minimize diagnostics.** Keep client addresses out of DHCP send errors
  and ARP probe failure messages. Use aggregate pool counts for monitoring.
  Exclude lease files and inventory output from logs and support bundles.

Cleanup applies to the current snapshot of each served interface. It cannot
erase filesystem history, backups or files from interfaces no longer served.
Allow for delayed writes if storage fails. Across a reboot, the server keeps
the saved time remaining because the router may have no reliable clock.
Configured reservations remain until an administrator removes them.

## P1 proposals for a future release

These are design goals. The server does not accept configuration keys for
these proposals.

- Allow authorized administrators to update reservations atomically while
  preserving active lease obligations.
- Allow per-pool, opt-in display of client-advertised names for active leases.
  Default to off, including on guest networks. Keep names in memory, limit
  access to authorized readers, and discard them on release, expiry,
  displacement or reassignment. Keep explicit administrator aliases separate.
- Add pool exhaustion warnings using aggregate counts.
- Send authorized local subscribers a change notification without identifiers.
  Subscribers can refresh their existing view under its usual access controls.

Defer client-ID reservations, persistent names, vendor fingerprinting,
per-device activity history and automatic DNS publication. Avoid inferring
that different randomized MAC addresses belong to one device.

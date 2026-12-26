# Lease privacy

## Current defaults

The server keeps leases in memory unless you set `leaseDir`. By default it
discards client-advertised hostnames. It always discards vendor classes.
It has no device history, automatic DNS registration or lease event stream.
The WAN client omits hostname, vendor class and client ID unless configured
to send them.

A client name can identify a person. A stable client ID can link sessions
even when a device changes its MAC address. See [RFC 7819](https://www.rfc-editor.org/rfc/rfc7819.html)
and [RFC 7844](https://www.rfc-editor.org/rfc/rfc7844.html).

## Lease safeguards in 0.3.0

- **Keep only current lease obligations.** The server saves the IP, MAC,
  remaining lifetime and optional client ID in a private file per interface
  (mode `0600`). A displaced lease retains its identity so the original
  client can release it. This also applies if a restart removes a reserved
  address from a served subnet's pool. The server excludes such addresses
  from inventory. A decline saves only an IP and timeout.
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

## Optional client names

Enable `preserveClientName` only on pools whose users expect it. Leave it off
for guest networks. The server accepts an ASCII Option 12 host name of up
to 63 bytes as a display label. It never uses a label to assign an address,
register DNS or link clients. Keep operator aliases separate.

A DISCOVER can supply a name during a probe or offer. Only a bound lease
can display it through `dhcp4ctl inventory --names`, and only to root,
the server account or `inventoryUid`. An accepted REQUEST can replace the
name. A missing name keeps the existing one only for the same MAC and
client ID. Release, decline, expiry, reassignment or restart discards it.
Names stay out of lease files, DHCP replies, ordinary queries and logs.

## Live updates

The control socket remains read-only unless `allowReservationReload` is
enabled. Only root and the server account can submit a replacement.
[Conflict reports](DEPLOYMENT.md#live-reservation-changes) identify the
pool, address, state and time remaining without client IDs, MACs or names.
Protect the input file like the startup configuration.

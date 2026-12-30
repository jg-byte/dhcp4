# DHCPv4 RFC conformance

Each status applies to the listed behavior in `dhcp4c` or `dhcp4d`. **Supported**
includes opt-in features. **Partial** indicates a known limitation. **TBD**
means unimplemented with no decision on support. **Will not support** records
a deliberate exclusion. **—** means the behavior does not apply to that role.

## Lease management

| RFC | Behavior | Client | Server | Scope |
| --- | --- | --- | --- | --- |
| [2131 §3.1][acquire] | Address allocation | Supported | Supported | DISCOVER, OFFER, REQUEST and ACK. With persistence enabled, the server commits the binding before ACK. |
| [2131 §3.2][reuse] | INIT-REBOOT | Supported | Supported | With `stateFile`, the client requests the saved address and waits for confirmation before use. |
| [2131 §4.4.5][renew] | Renewal, rebinding and expiry | Supported | Supported | The client unicasts at T1 and broadcasts at T2. Expiry takes precedence over a queued ACK. |
| [2131 §3.3][time] | Lease duration | Partial | Partial | The client rejects leases under 60 seconds and caps longer leases, including infinite ones, at 7 days. Server pools accept 60 seconds to 7 days. |
| [2131 §4.3.3][decline] | DHCPDECLINE | Supported | Supported | With `acd`, the client reports conflicts. The server quarantines the address after checking the claim. |
| [2131 §4.3.4][release] | DHCPRELEASE | Supported | Supported | The client releases a live lease on graceful shutdown. The server checks the holder before freeing it. |
| [2131 §4.3.5][inform] | DHCPINFORM | TBD | Supported | The server returns configuration without allocating or extending a lease. |
| [2131 §4.1][messages] | Requests through a relay | — | Supported | The server checks the receiving interface, source, UDP port, `giaddr` and hop count. The project provides no relay agent. |
| [5227 §2][acd] | IPv4 address conflict detection | Supported | — | `acd` enables probing, announcements and monitoring. The server's separate `arpProbe` check covers new offers on directly attached networks. |

## Options and extensions

| RFC | Behavior | Client | Server | Scope |
| --- | --- | --- | --- | --- |
| [2132][options] | Subnet mask and router (1, 3) | Supported | Supported | The client uses the first router. `noDefaultRoute` disables route installation. |
| [2132][options] | DNS servers and domain (6, 15) | Supported | Supported | The client requests these for `leaseFile`. Resolver configuration is external. |
| [2132][options] | Interface MTU (26) | Supported | Supported | `acceptMtu` allows 1280–1500 bytes. The server can advertise 576–9000 bytes. |
| [2132][options] | NTP servers (42) | TBD | Supported | The server advertises the pool's `ntp` list. |
| [2132 §9.3][overload] | Option overload (52) | Supported | TBD | `acceptOverload` permits options in the reply's `file` and `sname` fields. The server rejects overloaded requests and never sends overloaded replies. |
| [2132 §9.8][prl] | Parameter request list (55) | Supported | Supported | The client requests options based on its settings. The server filters optional configuration against the list. |
| [2132 §5.8][static], [3442][classless] | Static routes (33, 121) | Will not support | TBD | The client ignores both options to prevent route injection. |
| [3046 §2.2][relay] | Relay agent information (82) | — | Supported | The server rejects direct requests with Option 82 and echoes accepted relay data last before END. |
| [3118][auth] | DHCP message authentication | TBD | TBD | Neither daemon authenticates DHCP peers. |
| [3396][split] | Long option concatenation | TBD | TBD | The decoder rejects repeated single-valued options instead of joining fragments. |
| [6842 §3][echo] | Client identifier echo (61) | Partial | Partial | The client rejects mismatches only when configured with an ID. The server can omit the echo if it exceeds the 576-byte reply buffer. |
| [7844 §3][anon] | DHCPv4 anonymity profile | Partial | — | [RFC 7844 matrix](RFC-7844.md) covers defaults, identifiers and address reuse. |
| [9463 §5][dnr] | Encrypted DNS resolver discovery (162) | TBD | Partial | The server encodes one resolver instance in at most 255 bytes, subject to reply space. |

See [configuration](CONFIGURATION.md) for defaults and [verification](VERIFICATION.md)
for test coverage, recovery behavior and proof limits.

[acquire]: https://www.rfc-editor.org/rfc/rfc2131.html#section-3.1
[reuse]: https://www.rfc-editor.org/rfc/rfc2131.html#section-3.2
[time]: https://www.rfc-editor.org/rfc/rfc2131.html#section-3.3
[messages]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1
[decline]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3.3
[release]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3.4
[inform]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3.5
[renew]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.5
[options]: https://www.rfc-editor.org/rfc/rfc2132.html
[static]: https://www.rfc-editor.org/rfc/rfc2132.html#section-5.8
[overload]: https://www.rfc-editor.org/rfc/rfc2132.html#section-9.3
[prl]: https://www.rfc-editor.org/rfc/rfc2132.html#section-9.8
[relay]: https://www.rfc-editor.org/rfc/rfc3046.html#section-2.2
[auth]: https://www.rfc-editor.org/rfc/rfc3118.html
[split]: https://www.rfc-editor.org/rfc/rfc3396.html
[classless]: https://www.rfc-editor.org/rfc/rfc3442.html
[acd]: https://www.rfc-editor.org/rfc/rfc5227.html#section-2
[echo]: https://www.rfc-editor.org/rfc/rfc6842.html#section-3
[anon]: https://www.rfc-editor.org/rfc/rfc7844.html#section-3
[dnr]: https://www.rfc-editor.org/rfc/rfc9463.html#section-5

// SPDX-License-Identifier: GPL-3.0-only

//! Monotonic-TTL lease table persistence (`MAC IP REMAINING_SECS [HEX_CLIENT_ID]`).

use std::net::Ipv4Addr;
use std::num::NonZeroU64;
use std::time::Duration;

use crate::lease::MAX_LEASE_SECS;
use crate::wire::{ClientId, parse_mac};

use super::clock::whole_secs_rounded_up;
use super::{Binding, Client, Lease, LeaseEvent, Lifetime, MonoTime, Pool};

fn append_binding(out: &mut String, ip: Ipv4Addr, binding: &Binding, now: MonoTime) {
    use std::fmt::Write as _;
    let remaining = whole_secs_rounded_up(binding.lifetime.remaining(now));
    let mac = binding.client.mac;
    let _ = write!(
        out,
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {ip} {remaining}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    if let Some(id) = &binding.client.id {
        out.push(' ');
        for byte in id.as_bytes() {
            let _ = write!(out, "{byte:02x}");
        }
    }
    out.push('\n');
}

impl<L> Pool<L> {
    /// Append active bindings and quarantines into `out`.
    pub fn append_leases_into(&self, now: MonoTime, out: &mut String) {
        use std::fmt::Write as _;
        for (i, s) in self.slots.iter().enumerate() {
            let active = s.active(now);
            if let Lease::Quarantined(lifetime) = active {
                let _ = writeln!(
                    out,
                    "declined {} {}",
                    self.ip_of(i),
                    whole_secs_rounded_up(lifetime.remaining(now))
                );
            }
            if let Lease::Bound(binding) = active {
                append_binding(out, self.ip_of(i), &binding, now);
            }
        }
        // Keep the existing file format. If a reservation is rolled back, the
        // current binding must win over an older address for the same client.
        for (i, slot) in self.slots.iter().enumerate() {
            if let Lease::Retired(binding) = &slot.lease
                && !binding.lifetime.passed(now)
            {
                append_binding(out, self.ip_of(i), binding, now);
            }
        }
    }

    /// Write active bindings and quarantines into `out`
    /// (clearing `out` first so callers can reuse a single allocation).
    ///
    /// Each entry stores the time left, not a wall-clock expiry, so reading it
    /// back does not depend on the wall clock.
    pub fn dump_leases_into(&self, now: MonoTime, out: &mut String) {
        out.clear();
        self.append_leases_into(now, out);
    }

    /// Snapshot active bindings and quarantines.
    #[must_use]
    pub fn dump_leases(&self, now: MonoTime) -> String {
        let mut out = String::new();
        self.dump_leases_into(now, &mut out);
        out
    }

    /// Validate and insert one persisted lease into monotonic time at `now`.
    ///
    /// A new reservation or a shorter lease policy cannot revoke time
    /// already granted to a client. Hold displaced leases until release or
    /// expiry, without letting them claim a new binding or renew.
    pub(super) fn restore_lease(
        &mut self,
        client: &Client,
        ip: Ipv4Addr,
        remaining: Duration,
        now: MonoTime,
    ) -> bool {
        if remaining.is_zero() {
            return false;
        }
        let Some(idx) = self.index_of(ip) else {
            return false;
        };
        let eligible = self
            .reserved_ip_for_mac(client.mac)
            .is_none_or(|reserved| reserved == ip)
            && self.find_client(client, now).is_none();
        let limit = Duration::from_secs(u64::from(MAX_LEASE_SECS));
        let lifetime = Lifetime::new(now, remaining.min(limit));
        self.slots[idx]
            .on(
                LeaseEvent::Restore {
                    client,
                    lifetime,
                    eligible,
                },
                now,
            )
            .is_some()
    }

    /// Reload persisted `MAC IP REMAINING_SECS` lines into monotonic time at `now`.
    ///
    /// Counts both bindings and quarantines. Ignores malformed or expired
    /// entries, addresses outside this pool and repeated claims on an IP.
    /// A displaced binding is quarantined for its remaining lease time.
    pub fn load_leases(&mut self, text: &str, now: MonoTime) -> usize {
        self.load_leases_aged(text, now, Duration::ZERO)
    }

    /// Restore a snapshot taken `age` ago on the same boot.
    pub fn load_leases_aged(&mut self, text: &str, now: MonoTime, age: Duration) -> usize {
        let mut loaded = 0;
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(mac_s), Some(ip_s), Some(rem_s)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (Ok(ip), Ok(rem_secs)) = (ip_s.parse::<Ipv4Addr>(), rem_s.parse::<NonZeroU64>())
            else {
                continue;
            };
            let remaining = Duration::from_secs(rem_secs.get()).saturating_sub(age);
            if remaining.is_zero() {
                // Rewrite records that expired while the daemon was down,
                // even if the network stays idle after this restart.
                self.dirty |= self.index_of(ip).is_some();
                continue;
            }
            if mac_s == "declined" {
                if parts.next().is_none()
                    && let Some(idx) = self.index_of(ip)
                    && self.slots[idx].active(now) == Lease::Free
                {
                    let quarantine = remaining.min(super::DECLINE_QUARANTINE);
                    self.slots[idx].lease = Lease::Quarantined(Lifetime::new(now, quarantine));
                    loaded += 1;
                }
                continue;
            }
            let Ok(mac) = parse_mac(mac_s) else {
                continue;
            };
            let id = if let Some(hex) = parts.next() {
                let Some(id) = ClientId::from_hex(hex) else {
                    continue;
                };
                if parts.next().is_some() {
                    continue;
                }
                Some(id)
            } else {
                None
            };
            if self.restore_lease(&Client { mac, id }, ip, remaining, now) {
                loaded += 1;
            }
        }
        loaded
    }
}

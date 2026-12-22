// SPDX-License-Identifier: GPL-3.0-only

//! Monotonic-TTL lease table persistence (`MAC IP REMAINING_SECS [HEX_CLIENT_ID]`).

use std::net::Ipv4Addr;
use std::num::NonZeroU64;
use std::time::Duration;

use crate::wire::parse_mac;

use super::clock::whole_secs_rounded_up;
use super::{Client, Lease, LeaseEvent, Lifetime, MonoTime, Pool};
use crate::wire::ClientId;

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
                let ip = self.ip_of(i);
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
    /// Clamps `remaining` to the lease length and rejects out-of-pool IPs,
    /// reservation conflicts, and duplicate claims.
    pub(super) fn restore_lease(
        &mut self,
        client: &Client,
        ip: Ipv4Addr,
        remaining: Duration,
        now: MonoTime,
    ) -> bool {
        let mac = client.mac;
        if remaining.is_zero() {
            return false;
        }
        if self
            .reserved_ip_for_mac(mac)
            .is_some_and(|res_ip| res_ip != ip)
        {
            return false;
        }
        let Some(idx) = self.index_of(ip) else {
            return false;
        };
        if self.find_client(client, now).is_some() {
            return false;
        }
        let clamped = remaining.min(self.cfg.lease_duration());
        self.slots[idx]
            .on(
                LeaseEvent::Restore(client, Lifetime::new(now, clamped)),
                now,
            )
            .is_some()
    }

    /// Reload persisted `MAC IP REMAINING_SECS` lines into monotonic time at `now`.
    ///
    /// Clamps the remaining time to the lease length, ignores zero/malformed lines,
    /// out-of-pool IPs, IPs reserved for another MAC, and duplicate claims.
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

// SPDX-License-Identifier: GPL-3.0-only

//! Interpret one DHCP message, update the pool and select a reply or probe.

mod admission;
mod reply;

pub(super) use admission::route;

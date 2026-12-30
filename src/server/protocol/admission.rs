// SPDX-License-Identifier: GPL-3.0-only

//! Validate a request once and keep exclusive access to the selected pool
//! until the transition. No socket, clock read or persistence is needed here.

mod admitted;
mod routing;

pub(super) use admitted::{Admitted, RequestState};
pub(in crate::server) use routing::route;

// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 client state machine (RFC 2131 Section 4.4).
//!
//! Start a [`Session`] and drive it with timer events and decoded packets.
//! Its [`Phase`] is an observation. Only [`Pending::install`] can establish
//! or replace a binding.
//!
//! Intermediate state and parsed reply types are private. Library users
//! cannot manufacture a binding or skip validation by injecting a reply.
//!
//! ```compile_fail,E0603
//! use dhcp4::client::State;
//! ```
//!
//! ```compile_fail,E0603
//! use dhcp4::client::ServerReply;
//! ```

#[cfg(any(target_os = "linux", test))]
mod messages;
mod pacer_state;
mod reply;
#[cfg(target_os = "linux")]
pub mod runner;
mod session;
mod state;
mod timer;

pub use pacer_state::PacerState;
pub use session::{
    AppliedLease, BootTime, InstallPolicy, MtuOverride, Pending, Phase, Received, Session, Start,
    Timer, Transmission,
};
use state::{AcquireState, LeasePhase, LeaseState, ServerReply, State};
pub use state::{
    ClientConfig, ClientRequest, MAX_REBOOT_RETRIES, MAX_REQUEST_RETRIES, Offer, RenewTarget,
    TransactionId,
};
pub use timer::TimerInput;
use timer::{LeaseAge, Tick};

#[cfg(any(test, kani))]
mod testing;
#[cfg(any(test, kani))]
use testing::Action;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

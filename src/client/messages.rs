// SPDX-License-Identifier: GPL-3.0-only

//! Client wire policy shared by discovery, renewal, decline and release.

use std::io;

use crate::config::{ClientOptions, ClientProfile};
use crate::lease::UnicastIpv4;
use crate::wire::{self, ClientEncoding, ClientIdentity, WanOptions};

pub(super) struct Messages<'config> {
    options: &'config ClientOptions,
    parameters: Vec<u8>,
}

impl<'config> Messages<'config> {
    pub(super) fn new(options: &'config ClientOptions) -> Self {
        let requests = WanOptions {
            mtu: options.accept_mtu,
            resolver: options.lease_file.is_some(),
        };
        Self {
            options,
            parameters: requests.parameter_list().to_vec(),
        }
    }

    // The recovery record identifies an interface, not a network attachment.
    pub(super) fn previous_address(&self, recovered: Option<UnicastIpv4>) -> Option<UnicastIpv4> {
        match self.options.profile {
            ClientProfile::Anonymous => None,
            ClientProfile::Standard => recovered,
        }
    }

    // RFC 2131 §4.4.1 requires the DISCOVER list to carry over to REQUEST.
    // Shuffle once per acquisition, independently of each packet's option order.
    pub(super) fn begin_acquisition(
        &mut self,
        random: impl FnOnce() -> io::Result<u32>,
    ) -> io::Result<()> {
        if self.options.profile == ClientProfile::Anonymous {
            wire::shuffle(&mut self.parameters, random()?);
        }
        Ok(())
    }

    pub(super) fn parameters(&self) -> &[u8] {
        &self.parameters
    }

    pub(super) fn encoding(
        &self,
        random: impl FnOnce() -> io::Result<u32>,
    ) -> io::Result<ClientEncoding<'config>> {
        Ok(match self.options.profile {
            ClientProfile::Anonymous => ClientEncoding::Anonymous { order: random()? },
            ClientProfile::Standard => ClientEncoding::Standard(ClientIdentity {
                hostname: self.options.hostname.as_ref(),
                vendor_class: self.options.vendor_class.as_ref(),
                client_id: self.options.client_id.as_ref(),
            }),
        })
    }
}

#[cfg(test)]
mod tests;

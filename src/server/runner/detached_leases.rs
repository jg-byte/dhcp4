// SPDX-License-Identifier: GPL-3.0-only

//! Saved claims outside the configured pools cannot renew. Their deadlines
//! are fixed at startup, even if a commit fails and has to be retried.

use std::cmp::Reverse;

use crate::server::{LeaseChange, LeaseRecord, Lifetime, MonoTime};

#[derive(Debug)]
struct Expiry {
    slot: usize,
    lifetime: Lifetime,
}

#[derive(Debug, Default)]
pub(super) struct DetachedLeases {
    // Text snapshots encode binding precedence through record order.
    records: Vec<Option<LeaseRecord>>,
    // Earliest deadline last so a successful commit can pop the due entries.
    expiries: Vec<Expiry>,
}

impl DetachedLeases {
    #[must_use]
    pub(super) fn new(records: impl IntoIterator<Item = LeaseRecord>) -> Self {
        let start = MonoTime::default();
        let records = records.into_iter();
        let (capacity, _) = records.size_hint();
        let mut slots = Vec::with_capacity(capacity);
        let mut expiries = Vec::with_capacity(capacity);
        for record in records {
            expiries.push(Expiry {
                slot: slots.len(),
                lifetime: Lifetime::new(start, record.remaining),
            });
            slots.push(Some(record));
        }
        expiries.sort_unstable_by_key(|entry| Reverse(entry.lifetime.remaining(start)));
        Self {
            records: slots,
            expiries,
        }
    }

    #[must_use]
    pub(super) fn next_expiry(&self) -> Option<Lifetime> {
        self.expiries.last().map(|entry| entry.lifetime)
    }

    pub(super) fn changes(&self, now: MonoTime) -> impl Iterator<Item = LeaseChange> {
        self.expiries
            .iter()
            .rev()
            .take_while(move |entry| entry.lifetime.passed(now))
            .filter_map(|entry| self.records[entry.slot].as_ref())
            .map(|record| LeaseChange::Delete(record.address))
    }

    pub(super) fn snapshot(&self, now: MonoTime) -> impl Iterator<Item = LeaseRecord> {
        self.records.iter().flatten().filter_map(move |record| {
            let lifetime = Lifetime::new(MonoTime::default(), record.remaining);
            LeaseRecord::live(record.address, &record.state, lifetime, now)
        })
    }

    pub(super) fn confirm(&mut self, now: MonoTime) {
        while let Some(entry) = self.expiries.pop_if(|entry| entry.lifetime.passed(now)) {
            self.records[entry.slot] = None;
        }
        if self.expiries.is_empty() {
            *self = Self::default();
        }
    }
}

#[cfg(all(test, not(any(kani, miri))))]
mod tests;

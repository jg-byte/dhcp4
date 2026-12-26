// SPDX-License-Identifier: GPL-3.0-only

//! Answer management requests within one pass of the event loop.

use std::time::Duration;

use serde_json::json;

use super::{Lane, reservations::Reload};
use crate::control::{
    self, Counts, DecodeError, Filter, PAGE_LEN, Page, Probing, Query, Refusal, ReloadError,
    Request, Response, Saving, Statistics, Status,
};
use crate::netlink::IfaceName;
use crate::server::{
    AddressState::{Bound, Quarantined},
    AddressView, MonoTime, Slot,
    clock::whole_secs_rounded_up,
};

/// Only the kernel-authenticated peer can select a view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    Observer,
    Inventory,
    Owner,
}

impl Access {
    pub(super) fn for_peer(peer: u32, owner: u32, reader: Option<u32>) -> Self {
        if peer == 0 || peer == owner {
            Self::Owner
        } else if Some(peer) == reader {
            Self::Inventory
        } else {
            Self::Observer
        }
    }
}

/// What answering needs besides the lanes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Context {
    pub access: Access,
    pub uptime: Duration,
    pub probing: Probing,
    /// Leases are saved.
    pub saving: bool,
    /// Counts kept by the event loop; saves are counted by the lanes.
    pub statistics: Statistics,
}

fn whole_seconds(d: Duration) -> Duration {
    Duration::from_secs(whole_secs_rounded_up(d))
}

fn lease(iface: IfaceName, view: &AddressView) -> control::Lease {
    control::Lease {
        iface,
        addr: view.addr,
        state: view.state,
        reserved: view.reserved_for.is_some(),
        reserved_for: view.reserved_for,
        mac: view.holder.map(|(mac, _)| mac),
        client_id: view.holder.and_then(|(_, id)| id),
        remaining: whole_seconds(view.remaining),
    }
}

/// Keep the source slot for opt-in names. Number before filtering so every
/// query uses the same cursor.
fn addresses<L>(
    lanes: &[Lane<L>],
    now: MonoTime,
) -> impl Iterator<Item = (u32, (control::Lease, &Slot))> {
    (0..).zip(lanes.iter().flat_map(move |lane| {
        lane.pools.iter().flat_map(move |pool| {
            pool.addresses_with_slots(now)
                .map(move |(view, slot)| (lease(lane.iface, &view), slot))
        })
    }))
}

/// Take a page from `items`, numbered as the cursor counts, starting at
/// `cursor`: at most [`PAGE_LEN`], and the cursor of the next if any is left.
fn page<T, U>(
    items: impl Iterator<Item = (u32, T)>,
    cursor: u32,
    withheld: bool,
    project: impl Fn(T) -> U,
) -> Page<U> {
    let mut items = items.skip_while(|(n, _)| *n < cursor);
    let taken = items
        .by_ref()
        .take(PAGE_LEN)
        .map(|(_, item)| project(item))
        .collect();
    Page {
        items: taken,
        next: items.next().map(|(n, _)| n),
        withheld,
    }
}

fn status<L>(lanes: &[Lane<L>], ctx: &Context) -> Status {
    let mut version = [0; 3];
    for (part, text) in version.iter_mut().zip(env!("CARGO_PKG_VERSION").split('.')) {
        *part = text.parse().unwrap_or(0);
    }
    Status {
        version,
        uptime: ctx.uptime,
        interfaces: u16::try_from(lanes.len()).unwrap_or(u16::MAX),
        pools: u16::try_from(lanes.iter().map(|l| l.pools.len()).sum::<usize>())
            .unwrap_or(u16::MAX),
        probing: ctx.probing,
        saving: match (ctx.saving, lanes.iter().any(|l| l.failed_at.is_some())) {
            (false, _) => Saving::Off,
            (true, false) => Saving::Ok,
            (true, true) => Saving::Failing,
        },
    }
}

fn pools<L>(lanes: &[Lane<L>], cursor: u32, now: MonoTime) -> Response {
    let all = (0..).zip(
        lanes
            .iter()
            .flat_map(|lane| lane.pools.iter().map(move |pool| (lane.iface, pool))),
    );
    Response::Pools(page(all, cursor, false, |(iface, pool)| {
        let cfg = pool.config();
        let mut counts = Counts::default();
        for view in pool.addresses(now) {
            counts.add(view.state, view.reserved_for.is_some());
        }
        control::Pool {
            iface,
            server_id: cfg.server_id.get(),
            prefix_len: cfg.subnet_mask.get(),
            relay: !cfg.relays.is_empty(),
            start: cfg.pool_start.get(),
            end: cfg.pool_end.get(),
            counts,
        }
    }))
}

fn query<L>(lanes: &[Lane<L>], query: &Query, ctx: &Context, now: MonoTime) -> Response {
    let owner = ctx.access == Access::Owner;
    let limit = match query {
        Query::Address(iface, _) => {
            if !lanes.iter().any(|lane| lane.iface == *iface) {
                return Response::Refused(Refusal::NoSuchInterface);
            }
            1
        }
        Query::Hardware(_) | Query::Client(_) if !owner => {
            return Response::Refused(Refusal::Forbidden);
        }
        _ => PAGE_LEN,
    };
    let items: Vec<_> = addresses(lanes, now)
        .map(|(_, (lease, _))| lease)
        .filter(|lease| match query {
            Query::Address(iface, addr) => lease.iface == *iface && lease.addr == *addr,
            Query::Hardware(mac) => lease.mac == Some(*mac),
            Query::Client(id) => lease.client_id == Some(*id),
        })
        .take(limit)
        .map(|lease| if owner { lease } else { lease.withheld() })
        .collect();
    if items.is_empty() && matches!(query, Query::Address(..)) {
        return Response::Refused(Refusal::Unmanaged);
    }
    Response::Leases(Page {
        items,
        next: None,
        withheld: !owner,
    })
}

fn leases<L>(
    lanes: &[Lane<L>],
    filter: &Filter,
    cursor: u32,
    ctx: &Context,
    now: MonoTime,
) -> Response {
    if let Some(iface) = filter.iface
        && !lanes.iter().any(|lane| lane.iface == iface)
    {
        return Response::Refused(Refusal::NoSuchInterface);
    }
    let selected = addresses(lanes, now).filter(|(_, (lease, _))| {
        filter.iface.is_none_or(|i| i == lease.iface)
            && filter.states.contains(lease.state)
            && (!filter.reserved || lease.reserved)
    });
    let owner = ctx.access == Access::Owner;
    Response::Leases(page(selected, cursor, !owner, |(lease, _)| {
        if owner { lease } else { lease.withheld() }
    }))
}

/// Both inventory versions share the same authorization, redaction and cursor.
fn inventory_page<L, T>(
    lanes: &[Lane<L>],
    cursor: u32,
    access: Access,
    now: MonoTime,
    project: impl Fn(&control::Lease, Option<crate::wire::Hostname>) -> T,
) -> Result<Page<T>, Refusal> {
    if access == Access::Observer {
        return Err(Refusal::Forbidden);
    }
    let leases =
        addresses(lanes, now).filter(|(_, (lease, _))| matches!(lease.state, Bound | Quarantined));
    Ok(page(leases, cursor, true, |(lease, slot)| {
        let mut item = lease.withheld();
        if lease.state == Bound {
            item.mac = lease.mac;
        }
        project(&item, slot.client_name(now).copied())
    }))
}

/// Answer `request` from `lanes` at `now`.
fn answer<L>(request: &Request, lanes: &[Lane<L>], ctx: &Context, now: MonoTime) -> Response {
    match request {
        Request::Status => Response::Status(status(lanes, ctx)),
        Request::Statistics => Response::Statistics(Statistics {
            saves: lanes.iter().map(|l| l.saves).sum(),
            saves_failed: lanes.iter().map(|l| l.saves_failed).sum(),
            ..ctx.statistics
        }),
        Request::Inventory { cursor } => {
            inventory_page(lanes, *cursor, ctx.access, now, |lease, _| *lease)
                .map_or_else(Response::Refused, Response::Leases)
        }
        Request::Pools { cursor } => pools(lanes, *cursor, now),
        Request::Lease(q) => query(lanes, q, ctx, now),
        Request::Leases { filter, cursor } => leases(lanes, filter, *cursor, ctx, now),
    }
}

pub(super) struct Reply {
    pub bytes: Vec<u8>,
    pub refused: bool,
    /// Limit each peer to one potentially expensive operation per wakeup.
    pub end_batch: bool,
}

fn reload<L>(
    payload: &[u8],
    lanes: &mut [Lane<L>],
    ctx: &Context,
    now: MonoTime,
    enabled: bool,
) -> Result<usize, ReloadError> {
    if !enabled || ctx.access != Access::Owner {
        return Err(ReloadError::Forbidden);
    }
    if payload.is_empty() || payload.len() > control::MAX_RELOAD_LEN {
        return Err(ReloadError::InvalidLength);
    }
    let batch: Reload = serde_json::from_slice(payload).map_err(|_| ReloadError::Malformed)?;
    batch.apply(lanes, ctx.probing != Probing::Off, now)
}

/// Select the wire format once, before parsing the body.
pub(super) fn dispatch<L>(
    message: &[u8],
    lanes: &mut [Lane<L>],
    ctx: &Context,
    now: MonoTime,
    allow_reload: bool,
) -> Reply {
    let (value, refused) = match message.split_first_chunk() {
        Some((&control::RELOAD, payload)) => {
            let result = reload(payload, lanes, ctx, now, allow_reload);
            (control::json::reload(result), result.is_err())
        }
        Some((&control::NAMES, cursor)) => {
            let page = match cursor.try_into() {
                Ok(bytes) => inventory_page(
                    lanes,
                    u32::from_be_bytes(bytes),
                    ctx.access,
                    now,
                    control::json::inventory_lease,
                ),
                Err(_) => Err(Refusal::Malformed),
            };
            match page {
                Ok(page) => (
                    json!({"version": 2, "leases": page.items, "next": page.next}),
                    false,
                ),
                Err(Refusal::Forbidden) => (json!({"version": 2, "error": "forbidden"}), true),
                Err(_) => (json!({"version": 2, "error": "malformed"}), true),
            }
        }
        _ => {
            let response = match Request::decode(message) {
                Ok(request) => answer(&request, lanes, ctx, now),
                Err(DecodeError::Version) => Response::Refused(Refusal::Version),
                Err(_) => Response::Refused(Refusal::Malformed),
            };
            return Reply {
                bytes: response.encode(),
                refused: matches!(response, Response::Refused(_)),
                end_batch: false,
            };
        }
    };
    Reply {
        bytes: value.to_string().into_bytes(),
        refused,
        end_batch: true,
    }
}

#[cfg(test)]
mod tests;

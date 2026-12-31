// SPDX-License-Identifier: GPL-3.0-only

//! Answer management requests within one pass of the event loop.

use std::time::Duration;

use super::Lane;
use super::reservations::Reload;
use crate::control::reload::{self, ReloadError};
use crate::control::{
    self, Counts, DecodeError, Filter, PAGE_LEN, Page, Probing, Query, Refusal, Request, Response,
    Saving, Statistics, Status,
};
use crate::netlink::IfaceName;
use crate::server::AddressState::{Bound, Quarantined};
use crate::server::{AddressState, AddressView, MonoTime, Pool};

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

/// The whole seconds left in `d`, rounded up, so nothing reads as lapsed early.
fn whole_seconds(d: Duration) -> Duration {
    Duration::from_secs(d.as_secs() + u64::from(d.subsec_nanos() > 0))
}

/// `view` of an address on `iface`, as the peer may see it.
fn lease(iface: IfaceName, view: &AddressView, privileged: bool) -> control::Lease {
    let lease = control::Lease {
        iface,
        addr: view.addr,
        state: view.state,
        reserved: view.reserved_for.is_some(),
        reserved_for: view.reserved_for,
        mac: view.holder.map(|(mac, _)| mac),
        client_id: view.holder.and_then(|(_, id)| id),
        hostname: None,
        remaining: whole_seconds(view.remaining),
    };
    if privileged { lease } else { lease.withheld() }
}

/// Every managed address, numbered across all lanes and pools in order, with
/// its interface: the order pages of leases follow.
fn addresses<L>(
    lanes: &[Lane<L>],
    now: MonoTime,
) -> impl Iterator<Item = (u32, IfaceName, AddressView)> + '_ {
    entries(lanes, now).map(|(n, lane, view)| (n, lane.iface, view))
}

fn entries<L>(
    lanes: &[Lane<L>],
    now: MonoTime,
) -> impl Iterator<Item = (u32, &Lane<L>, AddressView)> {
    lanes
        .iter()
        .flat_map(move |lane| {
            lane.pools
                .iter()
                .flat_map(move |pool| pool.slot_views(now).map(move |view| (lane, view)))
        })
        .zip(0..)
        .filter_map(|((lane, (visible, view)), n)| visible.then_some((n, lane, view)))
}

/// Take a page from `items`, numbered as the cursor counts, starting at
/// `cursor`: at most [`PAGE_LEN`], and the cursor of the next if any is left.
fn page<T>(items: impl Iterator<Item = (u32, T)>, cursor: u32) -> (Vec<T>, Option<u32>) {
    let mut items = items.skip_while(|(n, _)| *n < cursor);
    let taken: Vec<T> = items
        .by_ref()
        .take(PAGE_LEN)
        .map(|(_, item)| item)
        .collect();
    (taken, items.next().map(|(n, _)| n))
}

// Each part must fit the status protocol at build time.
const PACKAGE_VERSION: [u16; 3] = {
    let (Ok(major), Ok(minor), Ok(patch)) = (
        u16::from_str_radix(env!("CARGO_PKG_VERSION_MAJOR"), 10),
        u16::from_str_radix(env!("CARGO_PKG_VERSION_MINOR"), 10),
        u16::from_str_radix(env!("CARGO_PKG_VERSION_PATCH"), 10),
    ) else {
        panic!("package version does not fit the status protocol")
    };
    [major, minor, patch]
};

fn status<L>(lanes: &[Lane<L>], ctx: &Context) -> Status {
    let interfaces = lanes.iter().filter(|lane| lane.is_configured()).count();
    let pools: usize = lanes.iter().map(|lane| lane.pools.len()).sum();
    Status {
        version: PACKAGE_VERSION,
        uptime: ctx.uptime,
        interfaces: u16::try_from(interfaces).unwrap_or(u16::MAX),
        pools: u16::try_from(pools).unwrap_or(u16::MAX),
        probing: ctx.probing,
        saving: match (ctx.saving, lanes.iter().any(|l| l.failed_at.is_some())) {
            (false, _) => Saving::Off,
            (true, false) => Saving::Ok,
            (true, true) => Saving::Failing,
        },
    }
}

fn pool_page<L, T>(
    lanes: &[Lane<L>],
    cursor: u32,
    row: impl Fn(IfaceName, &Pool<L>) -> T,
) -> Page<T> {
    let all = lanes
        .iter()
        .flat_map(|lane| lane.pools.iter().map(move |pool| (lane.iface, pool)))
        .zip(0..)
        .map(|(pool, n)| (n, pool));
    let (items, next) = page(all, cursor);
    Page {
        items: items
            .into_iter()
            .map(|(iface, pool)| row(iface, pool))
            .collect(),
        next,
        withheld: false,
    }
}

fn pools<L>(lanes: &[Lane<L>], cursor: u32, now: MonoTime) -> Response {
    Response::Pools(pool_page(lanes, cursor, |iface, pool| {
        let cfg = pool.config();
        let mut counts = Counts::default();
        for view in pool.addresses(now) {
            counts.add(view.state, view.reserved_for.is_some());
        }
        control::Pool {
            iface,
            server_id: cfg.server_id.get(),
            prefix_len: cfg.subnet.prefix().get(),
            relay: !cfg.relays.is_empty(),
            start: cfg.pool_start.get(),
            end: cfg.pool_end.get(),
            counts,
        }
    }))
}

fn pool_statistics<L>(lanes: &[Lane<L>], cursor: u32, now: MonoTime) -> Response {
    Response::PoolStatistics(pool_page(lanes, cursor, |iface, pool| {
        let cfg = pool.config();
        let free = pool
            .addresses(now)
            .filter(|view| view.state == AddressState::Free && view.reserved_for.is_none())
            .count();
        control::PoolStatistics {
            iface,
            server_id: cfg.server_id.get(),
            remote_subnet: (!cfg.server_on_link()).then_some(cfg.subnet),
            reservations_only: cfg.reservations_only,
            excluded: u16::try_from(cfg.exclusions.len()).unwrap_or(u16::MAX),
            dynamic_free: u16::try_from(free).unwrap_or(u16::MAX),
            allocations: pool.allocation_stats(),
        }
    }))
}

fn query<L>(lanes: &[Lane<L>], query: &Query, ctx: &Context, now: MonoTime) -> Response {
    let found: Vec<_> = match query {
        Query::Address(iface, addr) => {
            if !lanes.iter().any(|lane| lane.serves(*iface)) {
                return Response::Refused(Refusal::NoSuchInterface);
            }
            addresses(lanes, now)
                .filter(|(_, i, view)| i == iface && view.addr == *addr)
                .take(1)
                .collect()
        }
        // Looking clients up by identity reveals where they are.
        Query::Hardware(_) | Query::Client(_) if ctx.access != Access::Owner => {
            return Response::Refused(Refusal::Forbidden);
        }
        Query::Hardware(mac) => addresses(lanes, now)
            .filter(|(_, _, view)| view.holder.is_some_and(|(m, _)| m == *mac))
            .take(PAGE_LEN)
            .collect(),
        Query::Client(id) => addresses(lanes, now)
            .filter(|(_, _, view)| view.holder.is_some_and(|(_, i)| i == Some(*id)))
            .take(PAGE_LEN)
            .collect(),
    };
    if found.is_empty() && matches!(query, Query::Address(..)) {
        return Response::Refused(Refusal::Unmanaged);
    }
    Response::Leases(Page {
        items: found
            .iter()
            .map(|(_, iface, view)| lease(*iface, view, ctx.access == Access::Owner))
            .collect(),
        next: None,
        withheld: ctx.access != Access::Owner,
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
        && !lanes.iter().any(|lane| lane.serves(iface))
    {
        return Response::Refused(Refusal::NoSuchInterface);
    }
    let selected = addresses(lanes, now).filter(|(_, iface, view)| {
        filter.iface.is_none_or(|i| i == *iface)
            && filter.states.contains(view.state)
            && (!filter.reserved || view.reserved_for.is_some())
    });
    let (items, next) = page(
        selected.map(|(n, iface, view)| (n, lease(iface, &view, ctx.access == Access::Owner))),
        cursor,
    );
    Response::Leases(Page {
        items,
        next,
        withheld: ctx.access != Access::Owner,
    })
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
        Request::Inventory { cursor } | Request::NamedInventory { cursor } => {
            if ctx.access == Access::Observer {
                return Response::Refused(Refusal::Forbidden);
            }
            let names = matches!(request, Request::NamedInventory { .. });
            let rows = entries(lanes, now).filter_map(|(n, lane, view)| {
                matches!(view.state, Bound | Quarantined).then_some((n, (lane, view)))
            });
            let (rows, next) = page(rows, *cursor);
            let items = rows
                .into_iter()
                .map(|(lane, view)| {
                    let mut row = lease(lane.iface, &view, false);
                    if view.state == Bound {
                        row.mac = view.holder.map(|(mac, _)| mac);
                        if names {
                            row.hostname = lane.names.get(view.addr).cloned();
                        }
                    }
                    row
                })
                .collect();
            Response::Leases(Page {
                items,
                next,
                withheld: true,
            })
        }
        Request::Pools { cursor } => pools(lanes, *cursor, now),
        Request::PoolStatistics { cursor } => pool_statistics(lanes, *cursor, now),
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

/// Select the wire format once, before parsing the body.
pub(super) fn dispatch<L>(
    message: &[u8],
    lanes: &mut [Lane<L>],
    ctx: &Context,
    now: MonoTime,
    allow_reload: bool,
) -> Reply {
    if let Some(payload) = message.strip_prefix(&reload::HEADER) {
        let result = if allow_reload && ctx.access == Access::Owner {
            Reload::decode(payload).and_then(|batch| batch.apply(lanes, now))
        } else {
            Err(ReloadError::Forbidden)
        };
        return Reply {
            bytes: reload::report(result).to_string().into_bytes(),
            refused: result.is_err(),
            end_batch: true,
        };
    }
    let response = match Request::decode(message) {
        Ok(request) => answer(&request, lanes, ctx, now),
        Err(DecodeError::Version) => Response::Refused(Refusal::Version),
        Err(_) => Response::Refused(Refusal::Malformed),
    };
    let (bytes, refused) = response.encode_reply();
    Reply {
        bytes,
        refused,
        end_batch: false,
    }
}

#[cfg(test)]
mod tests;

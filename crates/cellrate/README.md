# cellrate

`cellrate` limits requests across a service, per client, or both. It uses
the Generic Cell Rate Algorithm (GCRA) to enforce a sustained rate and a
burst limit. Each decision uses elapsed time, so the limiter needs no
background threads or cleanup timers.

The crate supports weighted requests, refunds, fixed-size key tables and
async retries with a caller-supplied timer. It has no runtime dependencies,
forbids unsafe Rust and works without `std` or an allocator.

## Installation

Add `cellrate` to your project.

```sh
cargo add cellrate --git https://github.com/jg-byte/dhcp4.git
```

Cargo finds `cellrate` in the repository and builds it independently of the
DHCP programs. You can also edit `Cargo.toml` directly.

```toml
[dependencies]
cellrate = { git = "https://github.com/jg-byte/dhcp4.git", version = "0.1.0" }
```

| Cargo feature | Default | Provides |
| --- | --- | --- |
| `std` | On | Thread-safe `RateLimiter` and `Sharded` with a monotonic clock. |
| `async-retry` | On | Runtime-independent `retry` and, with `std`, `acquire` on both shared limiters. |

For `no_std`, add `default-features = false` to the dependency. The core
stores budgets inline and takes elapsed time from the caller. Enable
`features = ["async-retry"]` to use `retry` without `std`.

## Quick start

A failed upstream service can generate thousands of identical log messages.
At startup, create a limiter with `let limit = RateLimiter::try_new_per_second(5)?;`.
Pass `&limit` to each worker. Together they can log five messages immediately,
then one every 200 ms.

```rust
use std::io;

use cellrate::{RateLimiter, Rejection};

pub fn log_connection_error(limit: &RateLimiter, error: &io::Error) -> Result<(), Rejection> {
    if limit.allow()? {
        eprintln!("upstream connection failed: {error}");
    }
    Ok(())
}
```

Creating a new limiter for each error would reset the burst.

| Operation | When capacity is exhausted | When the lock is busy |
| --- | --- | --- |
| `allow()` | Return `Ok(false)`. | Wait for the lock. |
| `try_charge(cost)` | Return `RetryAfter(delay)` for a charge that can fit. | Return `Contended`. |
| `acquire(cost, sleep).await` | Sleep until the next attempt. | Back off for 1 ms and retry. |

### Set the burst independently

A rate of 100 requests per second permits a burst of 100 by default. To
space requests at least 10 ms apart, set the burst to one.

```rust
use cellrate::{InvalidQuota, Quota, RateLimiter};

pub fn upstream_limit() -> Result<RateLimiter, InvalidQuota> {
    let quota = Quota::try_new_per_second(100)?.with_burst(1)?;
    Ok(RateLimiter::new(quota))
}
```

`try_new_per_second` accepts 1 through 1,000,000,000 units per second. Fractional
nanosecond intervals round up so the sustained rate cannot exceed the
requested rate. For a custom interval, use `Quota::new`.

## Features

| Need | API | Behavior |
| --- | --- | --- |
| Limit one stream | `Budget::allow` | Spend one unit if available. |
| Account for variable costs | `try_charge`, `refund` | Spend all requested units together. Return unused units up to a full burst. |
| Preview a request | `check` | Report the minimum retry delay without reserving capacity. |
| Combine policies | `Budget::try_charge_all` | Charge every budget or leave all unchanged. Use the longest applicable delay. |
| Change the rate | `set_quota` | Keep the outstanding time debt. Disabling the limit clears it. |
| Avoid retaining identifiers | `Buckets<N>` | Hash byte strings into a fixed array. Colliding keys share capacity. |
| Isolate keys | `Keyed<K, N>` | Store up to N keys. Reuse only idle entries. Refuse a new key when all slots are busy. |
| Share across threads | `RateLimiter<N>` | Charge one or more quotas under a single lock and one clock. |
| Process independent keys in parallel | `Sharded<K, SHARDS, SLOTS>` | Keep a separate lock and fixed number of exact keys in each shard. |
| Await capacity | `acquire` | Pass an async sleep function. Pending requests reserve no credit. |
| Customize retries | `retry` | Choose a timer, backoff and stopping condition. |

## Limit downloads per account

A download service can give each authenticated account its own quota.
This example uses the `http` crate to distinguish a client over quota
(429) from a service that cannot check the quota (503).

```rust
use cellrate::{InvalidQuota, Quota, Sharded};
use http::StatusCode;

pub type DownloadLimits = Sharded<u64, 16, 64>;

pub fn download_limits() -> Result<DownloadLimits, InvalidQuota> {
    let quota = Quota::try_new_per_second(10)?.with_burst(2)?;
    Ok(DownloadLimits::new(quota))
}

pub fn check_download(limits: &DownloadLimits, account_id: u64) -> Result<(), StatusCode> {
    match limits.allow(account_id) {
        Ok(true) => Ok(()),
        Ok(false) => Err(StatusCode::TOO_MANY_REQUESTS),
        Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}
```

Share the table across request handlers. Each of its 16 shards holds 64
accounts. If a new account maps to a shard with no empty or idle slots,
`allow` returns `Rejection::Full` even if another shard has space.

## Combine quotas

A service can enforce both a per-client quota and a global quota with
`Budget::try_charge_all`. For example, a batch of 20 uploads can spend 20
units from both budgets in one operation. If either budget rejects the
batch, both keep their previous balance.

Use the same clock origin for all budgets in a group. The caller tracks
refunds. Refunding the same work twice can give back credit for other work.

An explicit zero interval in `Quota::new` disables limiting. A burst or
cost cannot be zero. An unrepresentable burst duration fails at construction.
A cost exceeding a full burst returns `ExceedsBurst` even if multiplication
would overflow.

## How GCRA tracks time

For interval `T` and burst `B`, the tolerance is `(B - 1) × T`. Each
accepted unit adds one interval to the outstanding time. Elapsed time
reduces that balance to a minimum of zero. An arrival passes when the
balance is within tolerance. Rejection leaves the state unchanged.
This is the continuous-state form of [ITU-T I.371, Annex A](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-I.371-200403-I%21%21PDF-E&lang=s&type=items#page=95).
Weighted charges, refunds and live quota changes extend that model.

## Clocks

- Pass elapsed time from a monotonic origin. The core never reads wall time.
- Repeated readings and backward steps earn no credit. A budget treats an
  earlier sample as simultaneous with its last update. Retry delays include
  the time needed for a backward clock to catch up.
- A large forward step restores at most one burst. Choose a clock that
  counts suspended time if sleep should restore credit. Extend wrapping
  hardware counters before converting them to durations.
- A retry beyond `Duration::MAX` returns `ClockExhausted`. A retry exactly
  on the final tick is valid. Delays assume no intervening state changes.

## Key storage

`Buckets<N>` requires a nonzero power of two. Its FNV-1a index is predictable.
Use it when shared throttling is acceptable. It retains no keys.

`Keyed<K, N>` scans at most N entries and compares keys by equality. Use
fixed-size keys to bound total storage. Keys can remain until reuse or
`prune_idle`. A custom quota on a resident key is lost when that entry is
reused. Rejected requests never install new keys.

## Threads

Copying a budget creates an independent snapshot. Give workers a reference
to the same limiter or share it through an `Arc`.

- Use `RateLimiter::new(quota)` for one stream or `RateLimiter::new_with_quotas(quotas)`
  for policies that must charge together. The group has one lock.
- Use `Sharded` when different keys can proceed independently. A shard
  can fill while others have room. There is no atomic transaction across
  shards. The table retains keys, so use `Buckets` for anonymous counters.

Each lock protects the clock sample and the budgets. The limiter reads
`Instant` under the lock and clamps elapsed time to the previous maximum.
Use fast, nonblocking key comparisons. A full table or poisoned lock
returns an error even when calling `allow`.

| Outcome | Meaning | Consumer action |
| --- | --- | --- |
| `RetryAfter(delay)` | The quota lacks capacity. | Wait at least the indicated duration or reject the request. |
| `Contended` | Another worker owns the lock. The quota was never checked. | Yield or apply bounded backoff. |
| `Full` | All slots in this table or shard are busy. | Apply the application's overload policy. |
| `ZeroCost` | A charge or refund was zero. | Supply a positive number of units. |
| `ExceedsBurst` | This cost cannot fit under the configured quota. | Reduce the cost or change the quota. |
| `ClockExhausted` | The next admission time cannot be represented. | Check the clock origin and interval. |
| `Poisoned` | A panic left the protected state suspect. | Report the failure and replace the affected limiter. |

## Async retry

A link checker can wait for capacity before checking each URL.
Pass the same limiter to every worker that checks the same host. This
example uses `reqwest` and Tokio's `time` feature.

```rust
use cellrate::{RateLimiter, Rejection};
use reqwest::Client;
use tokio::time;

pub async fn check_links(
    client: &Client,
    limit: &RateLimiter,
    urls: &[&str],
) -> Result<(), Rejection> {
    for &url in urls {
        limit.acquire(1, time::sleep).await?;
        match client.head(url).send().await {
            Ok(response) => println!("{url} {}", response.status()),
            Err(error) => eprintln!("{url} {error}"),
        }
    }
    Ok(())
}
```

The limiter releases the lock before sleeping and checks capacity again
after each wake. Dropping a pending future spends nothing. Refunds and
quota changes do not wake sleeping tasks.

The shared limiters measure elapsed time with `std::time::Instant`. For
virtual time, use `Budget` with `retry` and supply both the clock and timer
from the same time source.

`retry` invokes a synchronous admission attempt. Only `RetryAfter` and
`Contended` reach the supplied async callback. Return `ControlFlow::Continue(())`
after waiting, or `ControlFlow::Break(())` to return the last rejection.
All other errors return immediately.

Set a deadline or attempt limit in the callback. An immediately ready
callback can spin. The helper has no queue, reservations or FIFO guarantee.
Another request can win the race after a timer wakes.

## Verification

Run these checks from the repository root.

```sh
cargo test --locked -p cellrate --no-default-features
PROPTEST_CASES=4096 cargo test --locked -p cellrate --all-features
make prove-cellrate
cargo +nightly miri test --locked -p cellrate --lib --all-features
```

[Property tests](tests/properties.rs) compare single-unit admission with
the virtual scheduling algorithm in Annex A and generated histories with
a signed-credit token bucket. They also check rate rounding, atomic group
charges and per-key deadlines. [Z3](proofs/budget.smt2) verifies the
single-unit equations against virtual scheduling for monotonic time.
It also checks the arithmetic for weighted charges, retry delays, refunds
and quota changes. These proofs cover the model. Tests exercise the Rust
implementation and concurrent callers.
[Kani](src/proofs.rs) checks the Rust implementation over the bounds of each
harness. Miri checks the executed paths for undefined behavior.

## License

[GPL-3.0-only](https://github.com/jg-byte/dhcp4/blob/main/LICENSE)

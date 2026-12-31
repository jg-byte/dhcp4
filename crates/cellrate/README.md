# cellrate

`cellrate` limits incoming requests per client or across a service. It uses
the Generic Cell Rate Algorithm (GCRA) to enforce a sustained rate and a
burst limit. Each request accounts for elapsed time, so the limiter needs
no background threads or cleanup timers.

The crate has no runtime dependencies, forbids unsafe Rust and supports
`no_std` without an allocator.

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

## Limit HTTP requests per account

Create the limiter once at startup and share it across request handlers.
After authentication, call `check_request` with the account ID before
starting expensive work. This example uses the `http` crate for status codes.

Each account can make two requests immediately and earns one more request
every 100 ms, up to a burst of two.

```rust
use cellrate::{InvalidQuota, Quota, Sharded};
use http::StatusCode;

type AccountLimits = Sharded<u64, 16, 64>;

fn account_limits() -> Result<AccountLimits, InvalidQuota> {
    let quota = Quota::try_new_per_second(10)?.with_burst(2)?;
    Ok(AccountLimits::new(quota))
}

fn check_request(limits: &AccountLimits, account_id: u64) -> Result<(), StatusCode> {
    match limits.allow(account_id) {
        Ok(true) => Ok(()),
        Ok(false) => Err(StatusCode::TOO_MANY_REQUESTS),
        Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}
```

A client that exhausts its quota gets **429 Too Many Requests**. If the
server cannot check the quota, it returns **503 Service Unavailable**.
For example, each of the 16 shards has 64 slots. A new account needs an
empty or idle slot in its shard. If none is available, `allow` returns
`Rejection::Full`. Existing accounts keep their budgets.

## Protect a shared service

A search endpoint can cap work across all handlers in one process. Here
the service accepts a burst of 20 searches and sustains 200 per second.
It returns 503 when the budget runs out or the lock is busy.

```rust
use cellrate::{InvalidQuota, Quota, RateLimiter};
use http::StatusCode;

fn search_limit() -> Result<RateLimiter, InvalidQuota> {
    let quota = Quota::try_new_per_second(200)?.with_burst(20)?;
    Ok(RateLimiter::new(quota))
}

fn check_search(limit: &RateLimiter) -> Result<(), StatusCode> {
    limit
        .try_charge(1)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}
```

Choose how requests handle contention and an empty budget. Both
`RateLimiter` and `Sharded` support these operations.

| Operation | When capacity runs out | When the lock is busy |
| --- | --- | --- |
| `allow` | Return `Ok(false)`. | Wait for the lock. |
| `try_charge` | Return `RetryAfter(delay)` if the cost can fit. | Return `Contended`. |
| `acquire` | Sleep and retry. | Back off for 1 ms and retry. |

## Charge an account and the service together

For a batch upload, charge one unit per file to both budgets. Two separate
calls can spend the account's credit even when the service rejects the batch.
`Budget::try_charge_all` makes one decision for the whole group.

```rust
use core::num::NonZeroU32;
use core::time::Duration;

use cellrate::{Budget, Rejection};

fn admit_upload(
    account: &mut Budget,
    service: &mut Budget,
    now: Duration,
    files: NonZeroU32,
) -> Result<(), Rejection> {
    Budget::try_charge_all([account, service], now, files)
}
```

Use elapsed time from the same clock origin for both budgets. Rejection
leaves both unchanged. If the batch can fit, the retry delay covers both
quotas. The caller needs exclusive access to both budgets during the call.
Separate `Sharded` and `RateLimiter` instances cannot charge atomically.

## Limit UDP packets with bounded memory

A UDP collector can discard excess packets before parsing them. This IPv4
example hashes source addresses into 1,024 budgets. It stores no addresses.
Different sources can share a bucket, so one sender can throttle another.

```rust
use std::io;
use std::net::{IpAddr, UdpSocket};
use std::time::Instant;

use cellrate::{Buckets, Quota};

fn collect(socket: &UdpSocket, quota: Quota, mut ingest: impl FnMut(&[u8])) -> io::Result<()> {
    let mut sources = Buckets::<1024>::new(quota);
    let start = Instant::now();
    let mut packet = vec![0; usize::from(u16::MAX)];

    loop {
        let (len, peer) = socket.recv_from(&mut packet)?;
        let IpAddr::V4(address) = peer.ip() else {
            continue;
        };
        if sources.allow(&address.octets(), start.elapsed()) {
            ingest(&packet[..len]);
        }
    }
}
```

`Buckets<N>` needs a nonzero power of two. Its FNV-1a hash is predictable.
Use `Keyed` or `Sharded` when each source needs an independent quota.

## Pace outbound requests

A link checker can wait for capacity before checking each URL. Share a
limiter among workers that contact the same host. This example uses
`reqwest` and Tokio's `time` feature.

```rust
use cellrate::{RateLimiter, Rejection};
use reqwest::Client;
use tokio::time;

async fn check_links(client: &Client, limit: &RateLimiter, urls: &[&str]) -> Result<(), Rejection> {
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
quota changes do not wake sleeping tasks. There is no FIFO guarantee.

For custom deadlines or backoff, `retry` calls your async callback only on
`RetryAfter` or `Contended`. Return `ControlFlow::Continue(())` after waiting
or `ControlFlow::Break(())` to return the last rejection. A callback that
always completes immediately can spin.

## Features

| Cargo feature | Default | Provides |
| --- | --- | --- |
| `std` | On | Thread-safe `RateLimiter` and `Sharded` with a monotonic clock. |
| `async-retry` | On | Runtime-independent `retry` and, with `std`, `acquire` on both shared limiters. |

For `no_std`, add `default-features = false` to the dependency. The core
stores budgets inline and takes elapsed time from the caller. Enable
`features = ["async-retry"]` to use `retry` without `std`.

| Limiter | Storage and concurrency |
| --- | --- |
| `Sharded<K, SHARDS, SLOTS>` | Exact keys with a separate lock and a fixed capacity per shard. |
| `RateLimiter<N>` | One lock and clock for a group of quotas. Use `new_with_quotas` to charge them together. |
| `Budget` | One local budget. Copying it creates an independent snapshot. |
| `Keyed<K, N>` | Up to N exact keys. Reuse only idle entries or remove them with `prune_idle`. |
| `Buckets<N>` | A fixed array of shared budgets indexed by byte strings. |

Use small, fixed-size keys with fast equality checks. `Keyed` scans up to N
entries. Reusing a slot discards any custom quota on the previous key.
Rejected requests never install new keys.

`Budget::check` previews a charge without reserving capacity.
`Budget::refund` returns unused units up to the burst limit. Track refunds
to avoid returning the same credit twice. `Budget::set_quota` preserves
outstanding time debt unless the new quota disables limiting.

## Rate and burst

`Quota::try_new_per_second(rate)` sets the initial burst to `rate`. Use
`with_burst(1)` to space requests one interval apart. Rates range from 1
to 1,000,000,000 units per second. Fractional nanosecond intervals round
up to keep the sustained rate within the requested limit.

`Quota::new` accepts a custom interval. A zero interval disables limiting,
including the burst limit. A burst or cost must be positive. The total
burst duration must fit in `Duration`.

For interval `T` and burst `B`, the tolerance is `(B - 1) × T`. Each
accepted unit adds one interval to the outstanding time. Elapsed time
reduces that balance to a minimum of zero. One unit can pass when the
balance is within tolerance. This is the continuous-state form of
[ITU-T I.371, Annex A](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-I.371-200403-I%21%21PDF-E&lang=s&type=items#page=95).
Weighted charges, refunds and live quota changes extend that model.

## Clocks

- Shared limiters sample `std::time::Instant` under the lock and retain the
  largest elapsed time seen so far. For virtual time, use `Budget` with
  `retry` and supply the clock and timer from the same source.
- Pass elapsed time from a fixed monotonic origin to local budgets. Repeated
  or earlier samples earn no credit. Retry delays include the time needed
  for a backward clock to catch up.
- A forward jump restores at most one burst. Choose a clock that counts
  suspended time if sleep should restore credit. Extend wrapping hardware
  counters before converting them to durations.

## Rejections

| Result | Meaning |
| --- | --- |
| `RetryAfter(delay)` | The earliest retry is `delay` away if the budget stays unchanged. |
| `Contended` | Another worker owns the lock. The quota was never checked. |
| `Full` | The table or shard has no free or idle slot for a new key. |
| `ZeroCost` | A charge or refund must be positive. |
| `ExceedsBurst` | This cost cannot fit even after a full refill. |
| `ClockExhausted` | The next admission time would exceed `Duration::MAX`. |
| `Poisoned` | A panic occurred under the lock. Report the failure and replace the limiter. |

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

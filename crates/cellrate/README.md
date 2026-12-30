# cellrate

`cellrate` is a fixed-capacity rate limiter for Rust. It implements the
Generic Cell Rate Algorithm (GCRA) with no runtime dependencies, background
workers or periodic cleanup. It is an unpublished crate in the dhcp4 workspace.

## Limit one stream

Create the limiter once and share it across requests. This example admits
up to 100 requests immediately and restores one unit every 10 ms.

```rust
use cellrate::RateLimiter;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let limiter = RateLimiter::try_new_per_second(100)?;
    if limiter.allow()? {
        println!("request admitted");
    }
    Ok(())
}
```

| Operation | When capacity is exhausted | When the lock is busy |
| --- | --- | --- |
| `allow()?` | Return `false` for a single unit. | Wait for the lock. |
| `try_charge(cost)` | Return the retry delay for a charge that can fit. | Return `Contended`. |
| `acquire(cost, sleep).await` | Sleep until the next attempt. | Back off for 1 ms and retry. |

### Choose the burst

The rate controls sustained throughput. The burst controls how much work
can pass at once. With the default burst, 100 requests at time zero and
another 99 over the next 990 ms can all pass. To space requests at least
10 ms apart, set the burst to one.

```rust
use cellrate::{Quota, RateLimiter};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let quota = Quota::try_new_per_second(100)?.with_burst(1)?;
    let limiter = RateLimiter::new(quota);
    assert!(limiter.allow()?);
    Ok(())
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

Both Cargo features are enabled by default. `std` provides `RateLimiter`
and `Sharded`. `async-retry` provides `retry` and adds `acquire` to the
thread-safe limiters. The only development dependency is `proptest`.

For `no_std`, set `default-features = false`. The core uses inline storage
and accepts elapsed time from the caller. Enable `async-retry` independently
to use `retry` without a standard library or allocator.

## Charge a client and a service together

A 100 ms interval restores ten units per second. A burst of four admits
two requests of cost two immediately after an idle period.

```rust
use core::num::NonZeroU32;
use core::time::Duration;

use cellrate::{Budget, Quota, Rejection};

let interval = Duration::from_millis(100);
let burst = NonZeroU32::new(4).expect("the burst is positive");
let quota = Quota::new(interval, burst).expect("four intervals fit");
let mut client = Budget::new(quota);
let mut service = Budget::new(quota);
let cost = NonZeroU32::new(2).expect("the cost is positive");
let now = Duration::ZERO;

for _ in 0..2 {
    Budget::try_charge_all([&mut client, &mut service], now, cost).expect("within burst");
}
assert_eq!(client.check(now, cost), Err(Rejection::RetryAfter(interval * 2)));
```

Use the same origin for every budget in a group. The group stages one
duration per budget on the stack. Exclusive borrows prevent an intervening
charge during the decision. The caller tracks refunds. Refunding the same
work twice can give back credit for other work.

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

Pass the application's timer directly. A Tokio application can call
`limiter.acquire(1, tokio::time::sleep).await?`. The limiter holds no lock
while waiting. It checks capacity again after each wake. Dropping a pending
future spends nothing. Refunds and quota changes do not wake sleeping tasks.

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

Run from the repository root.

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

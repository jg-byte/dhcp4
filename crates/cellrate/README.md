# cellrate

`cellrate` is a fixed-capacity rate limiter for Rust. It uses the Generic Cell
Rate Algorithm (GCRA) to make an immediate decision from elapsed time. The
default build runs without `std`, an allocator, a timer task or runtime
dependencies. The crate is an unpublished member of the dhcp4 workspace.

## Limit one stream

Create the budget once. Each successful `allow` spends one unit. This
example permits a burst of four and restores one unit every 100 ms.

```rust
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use cellrate::{Budget, Quota};

let burst = NonZeroU32::new(4).expect("the burst is positive");
let quota = Quota::new(Duration::from_millis(100), burst).expect("four intervals fit");
let mut budget = Budget::new(quota);
let start = Instant::now();

if budget.allow(start.elapsed()) {
    println!("request admitted");
}
```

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
| Share across threads | `Shared<N>` | Charge one or more quotas under a single lock and one clock. |
| Process independent keys in parallel | `Sharded<K, SHARDS, SLOTS>` | Keep a separate lock and fixed number of exact keys in each shard. |
| Await capacity | `retry` | Supply the timer, backoff and stopping condition. Cancellation during a wait spends nothing. |

The optional `std` feature adds `Shared` and `Sharded`. The independent
`async-retry` feature adds `retry` and works in `no_std` builds. Neither adds
a runtime dependency.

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

A zero interval disables limiting. A burst or cost cannot be zero. An
unrepresentable burst duration fails at construction. A cost exceeding a
full burst returns `ExceedsBurst` even if multiplication would overflow.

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

- Use `Shared::new(quota)` for one stream or `Shared::new_with_quotas(quotas)`
  for policies that must charge together. The group has one lock.
- Use `Sharded` when different keys can proceed independently. A shard
  can fill while others have room. There is no atomic transaction across
  shards. The table retains keys, so use `Buckets` for anonymous counters.

Each lock protects a monotonic clock sample as well as the budgets. An
operation tries the lock once, reads elapsed time since construction and
clamps it to the previous maximum. Use fast, nonblocking key comparisons.

| Outcome | Meaning | Consumer action |
| --- | --- | --- |
| `RetryAfter(delay)` | The quota lacks capacity. | Wait at least the indicated duration or reject the request. |
| `Contended` | Another worker owns the lock. The quota was never checked. | Yield or apply bounded backoff. |
| `Full` | All slots in this table or shard are busy. | Apply the application's overload policy. |
| `ExceedsBurst` | This cost cannot fit under the configured quota. | Reduce the cost or change the quota. |
| `ClockExhausted` | The next admission time cannot be represented. | Check the clock origin and interval. |
| `Poisoned` | A panic left the protected state suspect. | Report the failure and replace the affected limiter. |

## Async retry

`retry` invokes a synchronous admission attempt. Only `RetryAfter` and
`Contended` reach the supplied async callback. Return `ControlFlow::Continue(())`
after waiting, or `ControlFlow::Break(())` to return the last rejection.
All other errors return immediately. No lock is held across a wait.

Set a deadline or attempt limit in the callback. An immediately ready
callback can spin. The helper has no queue, reservations or FIFO guarantee.
Another request can win the race after a timer wakes.

## Verification

Run from the repository root.

```sh
cargo test --locked -p cellrate
PROPTEST_CASES=4096 cargo test --locked -p cellrate --all-features
make prove-cellrate
cargo +nightly miri test --locked -p cellrate --lib --all-features
```

[Property tests](tests/properties.rs) compare generated histories with a
signed-credit token bucket, group decisions with independent charges and
keyed admission with per-key deadlines. [Z3](proofs/budget.smt2) checks the
arithmetic model for arbitrary valid states, including the earliest retry,
refunds and quota changes. It proves the equations. The link to Rust and
the behavior of concurrent executions are tested separately.
[Kani](src/proofs.rs) checks the Rust implementation over the bounds of each
harness. Miri checks the executed paths for undefined behavior.

// SPDX-License-Identifier: GPL-3.0-only

//! Compare the public API with a token bucket that stores signed credit in
//! nanoseconds. Negative credit models a reduced burst with work still owed.

use std::num::NonZeroU32;
use std::time::Duration;

use cellrate::{Budget, Keyed, Quota, Rejection};
use proptest::prelude::{Strategy, prop_oneof, proptest};
use proptest::{arbitrary, collection};

const ONE: NonZeroU32 = NonZeroU32::MIN;
const TICK: Duration = Duration::from_nanos(1);

#[derive(Clone, Copy, Debug)]
struct Rate {
    interval: u32,
    burst: NonZeroU32,
}

impl Rate {
    fn quota(self) -> Quota {
        Quota::new(Duration::from_nanos(u64::from(self.interval)), self.burst)
            .expect("the product of two u32 values fits in u64 nanoseconds")
    }

    fn price(self, units: NonZeroU32) -> i128 {
        i128::from(self.interval) * i128::from(units.get())
    }

    fn capacity(self) -> i128 {
        self.price(self.burst)
    }
}

struct Tokens {
    rate: Rate,
    credit: i128,
    latest: u64,
}

impl Tokens {
    fn new(rate: Rate) -> Self {
        Self {
            rate,
            credit: rate.capacity(),
            latest: 0,
        }
    }

    fn available(&self, now: u64) -> i128 {
        let earned = i128::from(now.saturating_sub(self.latest));
        self.rate.capacity().min(self.credit + earned)
    }

    fn charge(&mut self, now: u64, cost: NonZeroU32) -> Result<(), Rejection> {
        let price = self.rate.price(cost);
        if price > self.rate.capacity() {
            return Err(Rejection::ExceedsBurst);
        }
        let remaining = self.available(now) - price;
        if remaining < 0 {
            let delay = i128::from(self.latest.saturating_sub(now)) - remaining;
            let nanos = u64::try_from(delay).expect("generated histories have short delays");
            return Err(Rejection::RetryAfter(Duration::from_nanos(nanos)));
        }
        self.latest = self.latest.max(now);
        self.credit = remaining;
        Ok(())
    }

    fn refund(&mut self, now: u64, units: NonZeroU32) {
        self.credit = self
            .rate
            .capacity()
            .min(self.available(now) + self.rate.price(units));
        self.latest = self.latest.max(now);
    }

    fn change(&mut self, now: u64, rate: Rate) {
        let unused = self.available(now);
        self.credit = if rate.interval == 0 {
            0
        } else {
            unused + rate.capacity() - self.rate.capacity()
        };
        self.latest = self.latest.max(now);
        self.rate = rate;
    }
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Spend(NonZeroU32),
    Refund(NonZeroU32),
    Change(Rate),
}

fn units() -> impl Strategy<Value = NonZeroU32> {
    (1..=12_u32).prop_map(|n| NonZeroU32::new(n).expect("range starts at one"))
}

fn rate() -> impl Strategy<Value = Rate> {
    (0..=32_u32, units()).prop_map(|(interval, burst)| Rate { interval, burst })
}

fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        5 => units().prop_map(Action::Spend),
        2 => units().prop_map(Action::Refund),
        2 => rate().prop_map(Action::Change),
    ]
}

fn check_retry(budget: &Budget, now: Duration, cost: NonZeroU32, delay: Duration) {
    let retry = now + delay;
    assert!(!delay.is_zero());
    assert!(budget.check(retry.saturating_sub(TICK), cost).is_err());
    assert_eq!(budget.check(retry, cost), Ok(()));
}

proptest! {
    // ITU-T I.371, Annex A.1 tracks an absolute theoretical arrival time.
    // The implementation stores only the time still owed at the last charge.
    #[test]
    fn unit_charges_match_virtual_scheduling(
        interval in 1..=32_u64,
        burst in units(),
        steps in collection::vec(0..=32_u64, 1..=64),
    ) {
        let quota = Quota::new(Duration::from_nanos(interval), burst).expect("short intervals");
        let mut budget = Budget::new(quota);
        let tolerance = interval * u64::from(burst.get() - 1);
        let mut arrival = 0;
        let mut theoretical = 0;
        for step in steps {
            arrival += step;
            let conforming = arrival + tolerance >= theoretical;
            assert_eq!(budget.allow(Duration::from_nanos(arrival)), conforming);
            if conforming {
                theoretical = arrival.max(theoretical) + interval;
            }
        }
    }

    #[test]
    fn per_second_uses_the_shortest_safe_interval(units in 1..=1_000_000_000_u32) {
        let quota = Quota::try_new_per_second(units).expect("rate fits nanosecond precision");
        let mut budget = Budget::new(quota);
        let burst = NonZeroU32::new(units).expect("positive rate");
        budget.try_charge(Duration::ZERO, burst).expect("full initial burst");
        let Err(Rejection::RetryAfter(delay)) = budget.check(Duration::ZERO, ONE) else {
            panic!("a full burst must leave no credit");
        };
        check_retry(&budget, Duration::ZERO, ONE, delay);
        let second = Duration::from_secs(1).as_nanos();
        assert!(delay.as_nanos() * u128::from(units) >= second);
        let previous = delay.saturating_sub(TICK);
        assert!(previous.as_nanos() * u128::from(units) < second);
    }

    #[test]
    fn histories_match_signed_token_credit(
        initial in rate(),
        steps in collection::vec((-8_i32..=32, action()), 1..=64),
    ) {
        let mut budget = Budget::new(initial.quota());
        let mut model = Tokens::new(initial);
        let mut time = 0_u64;
        for (step, operation) in steps {
            time = time.saturating_add_signed(i64::from(step));
            let now = Duration::from_nanos(time);
            match operation {
                Action::Spend(cost) => {
                    let before = budget;
                    let expected = model.charge(time, cost);
                    assert_eq!(budget.check(now, cost), expected);
                    assert_eq!(budget.try_charge(now, cost), expected);
                    if expected.is_err() {
                        assert_eq!(budget, before);
                    }
                    if let Err(Rejection::RetryAfter(delay)) = expected {
                        check_retry(&budget, now, cost, delay);
                    }
                }
                Action::Refund(cost) => {
                    model.refund(time, cost);
                    budget.refund(now, cost);
                }
                Action::Change(rate) => {
                    model.change(time, rate);
                    budget.set_quota(now, rate.quota());
                }
            }
            let mut fast = budget;
            let mut weighted = budget;
            assert_eq!(fast.allow(now), weighted.try_charge(now, ONE).is_ok());
            assert_eq!(fast, weighted);
        }
    }

    #[test]
    fn a_group_commits_every_charge_or_none(
        left in rate(), right in rate(),
        requests in collection::vec((0..=200_u64, units()), 1..=32),
    ) {
        let mut a = Budget::new(left.quota());
        let mut b = Budget::new(right.quota());
        for (time, cost) in requests {
            let now = Duration::from_nanos(time);
            let before = [a, b];
            let [mut x, mut y] = before;
            let first = x.try_charge(now, cost);
            let second = y.try_charge(now, cost);
            let result = Budget::try_charge_all([&mut a, &mut b], now, cost);
            let expected = match (first, second) {
                (Err(Rejection::ExceedsBurst), _) | (_, Err(Rejection::ExceedsBurst)) => {
                    Err(Rejection::ExceedsBurst)
                }
                (Err(Rejection::RetryAfter(p)), Err(Rejection::RetryAfter(q))) => {
                    Err(Rejection::RetryAfter(p.max(q)))
                }
                _ => first.and(second),
            };
            assert_eq!(result, expected);
            assert_eq!([a, b], if expected.is_ok() { [x, y] } else { before });
        }
    }

    #[test]
    fn exact_keys_match_independent_deadlines(
        requests in collection::vec((0..=4_usize, 0..=5_u64, arbitrary::any::<bool>()), 1..=64),
    ) {
        const SLOTS: usize = 3;
        let interval = Duration::from_nanos(10);
        let quota = Quota::new(interval, ONE).expect("one interval fits");
        let mut table = Keyed::<_, SLOTS>::new(quota);
        let mut deadlines = [Duration::ZERO; 5];
        let mut now = Duration::ZERO;
        for (key, step, prune) in requests {
            now += Duration::from_nanos(step);
            if prune {
                table.prune_idle(now);
            }
            let busy = deadlines.iter().filter(|&&end| end > now).count();
            let actual = table.try_charge(key, now, ONE);
            let expected = if deadlines[key] > now {
                Err(Rejection::RetryAfter(deadlines[key].saturating_sub(now)))
            } else if busy == SLOTS {
                Err(Rejection::Full)
            } else {
                deadlines[key] = now + interval;
                Ok(())
            };
            assert_eq!(actual, expected);
        }
    }
}

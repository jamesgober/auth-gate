//! The in-memory store from the outside: many threads, clocks out of step,
//! late answers, places given back late, store errors and full pools.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use auth_gate::*;

const V1: [u8; 8] = 1u64.to_be_bytes();
const T0: UnixTime = UnixTime::from_secs(1_700_000_000);
const HOUR: Duration = Duration::from_secs(3_600);

fn k(kind: ThrottleKind, pool: Pool, n: u64) -> ThrottleKey {
    let mut d = [0u8; 32];
    d[..8].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
    d[8..16].copy_from_slice(&n.to_be_bytes());
    ThrottleKey::new(kind, pool, d)
}
fn grow(s: &MemoryThrottle, key: &ThrottleKey, at: UnixTime, n: u32) {
    for _ in 0..n {
        let Take::Place(p) = s.take(key, at, HOUR, 1_000).unwrap() else {
            panic!()
        };
        s.settle(key, p).unwrap();
    }
}
fn at(ms: u64) -> UnixTime {
    UnixTime::from_millis(T0.as_millis() + ms)
}

// ------------------------------------------------- through the limits

struct W {
    l: SignInLimits,
}
fn w(s: MemoryThrottle) -> W {
    let clock = Arc::new(ManualClock::new(T0));
    let l = SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .peer_trust(PeerTrust::Real)
        .throttle_store(Arc::new(s))
        .clock(clock)
        .signals(Arc::new(NoSignals))
        .build()
        .unwrap();
    W { l }
}
fn v4(i: u32) -> Presented<'static> {
    Presented::new().peer(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8) + 1)))
}
fn user(n: u32) -> UserId {
    UserId::from_u128(u128::from(n) + 1)
}
fn ticket(w: &W, u: UserId, p: &Presented<'_>) -> String {
    ticket_of(&w.l, u, p)
}
fn ticket_of(l: &SignInLimits, u: UserId, p: &Presented<'_>) -> String {
    let c = Credential::from_version(&V1);
    match l
        .check("name", Some(u), Some(&c), Steps::PasswordThenCode, p)
        .unwrap()
        .right()
        .unwrap()
    {
        Passed::Code(t) => t.as_str().to_owned(),
        Passed::In(_) => panic!(),
    }
}

/// A spent ticket sent by many threads: the account's places come back, all
/// of them, and nothing is counted twice or lost.
#[test]
fn a_spent_ticket_from_many_threads_leaves_the_accounts_count_alone() {
    for _ in 0..20 {
        let w = w(MemoryThrottle::new());
        let p = v4(1);
        let c = Credential::from_version(&V1);
        let spent = ticket(&w, user(1), &p);
        for _ in 0..3 {
            w.l.check_code(user(1), &spent, &c, &p).unwrap().wrong();
        }
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    for _ in 0..200 {
                        assert!(w.l.check_code(user(1), &spent, &c, &p).is_err());
                    }
                });
            }
        });
        let mut left = 0;
        for _ in 0..5 {
            let t = ticket(&w, user(1), &p);
            for _ in 0..3 {
                left += u32::from(
                    w.l.check_code(user(1), &t, &c, &p)
                        .map(CodeTry::wrong)
                        .is_ok(),
                );
            }
        }
        assert_eq!(left, 7);
    }
}

macro_rules! forward {
    ($t:ty, $s:ident => $inner:expr, $before:ident) => {
        impl ThrottleStore for $t {
            fn take(&$s, k: &ThrottleKey, at: UnixTime, w: Duration, l: u32) -> Result<Take, StoreError> {
                $s.$before("take", k)?;
                let out = $inner.take(k, at, w, l);
                $s.after(k);
                out
            }
            fn give_back(&$s, k: &ThrottleKey, p: Place) -> Result<(), StoreError> {
                $s.$before("give_back", k)?;
                $inner.give_back(k, p)
            }
            fn settle(&$s, k: &ThrottleKey, p: Place) -> Result<(), StoreError> {
                $s.$before("settle", k)?;
                $inner.settle(k, p)
            }
            fn draw(&$s, k: &ThrottleKey, at: UnixTime, e: Duration) -> Result<bool, StoreError> {
                $s.$before("draw", k)?;
                $inner.draw(k, at, e)
            }
            fn refund(&$s, k: &ThrottleKey, e: Duration) -> Result<(), StoreError> {
                $s.$before("refund", k)?;
                $inner.refund(k, e)
            }
            fn pause(&$s, k: &ThrottleKey, at: UnixTime, b: &Backoff) -> Result<UnixTime, StoreError> {
                $s.$before("pause", k)?;
                $inner.pause(k, at, b)
            }
            fn paused_until(&$s, k: &ThrottleKey, at: UnixTime) -> Result<Option<UnixTime>, StoreError> {
                $s.$before("paused_until", k)?;
                $inner.paused_until(k, at)
            }
            fn remember(&$s, k: &ThrottleKey, i: &[u8; 32], at: UnixTime, u: UnixTime, m: u32) -> Result<(), StoreError> {
                $s.$before("remember", k)?;
                $inner.remember(k, i, at, u, m)
            }
            fn remembers(&$s, k: &ThrottleKey, i: &[u8; 32], at: UnixTime) -> Result<bool, StoreError> {
                $s.$before("remembers", k)?;
                $inner.remembers(k, i, at)
            }
            fn mark(&$s, k: &ThrottleKey, at: UnixTime, u: UnixTime) -> Result<(), StoreError> {
                $s.$before("mark", k)?;
                $inner.mark(k, at, u)
            }
            fn marked(&$s, k: &ThrottleKey, at: UnixTime) -> Result<bool, StoreError> {
                $s.$before("marked", k)?;
                $inner.marked(k, at)
            }
            fn clear(&$s, k: &ThrottleKey) -> Result<(), StoreError> {
                $s.$before("clear", k)?;
                $inner.clear(k)
            }
            fn purge(&$s, at: UnixTime) -> usize {
                $inner.purge(at)
            }
            fn crowded(&$s) -> bool {
                $inner.crowded()
            }
        }
    };
}

/// A store that is gone for tickets while `1` is set.
struct NoTickets(MemoryThrottle, AtomicU32);
impl NoTickets {
    fn before(&self, _: &str, k: &ThrottleKey) -> Result<(), StoreError> {
        if k.pool() == Pool::Tickets && self.1.load(Ordering::SeqCst) == 1 {
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }
    fn after(&self, _: &ThrottleKey) {}
}
forward!(NoTickets, self => self.0, before);

/// The store fails between the account's place and the ticket's: no try
/// goes ahead, and the account's place comes back.
#[test]
fn a_store_error_at_the_ticket_costs_the_account_nothing() {
    let s = Arc::new(NoTickets(MemoryThrottle::new(), AtomicU32::new(0)));
    let l = SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .peer_trust(PeerTrust::Real)
        .throttle_store(s.clone())
        .clock(Arc::new(ManualClock::new(T0)))
        .signals(Arc::new(NoSignals))
        .build()
        .unwrap();
    let (p, c) = (v4(1), Credential::from_version(&V1));
    let t = ticket_of(&l, user(1), &p);
    for recovery in [false, true] {
        s.1.store(1, Ordering::SeqCst);
        for _ in 0..1_100 {
            let r = if recovery {
                l.check_recovery_code(user(1), &t, &c, &p)
            } else {
                l.check_code(user(1), &t, &c, &p)
            };
            assert_eq!(
                r.err().map(|r| r.reason()),
                Some(FailureReason::Unavailable)
            );
        }
        s.1.store(0, Ordering::SeqCst);
    }
    let mut left = 0;
    for _ in 0..5 {
        let t = ticket_of(&l, user(1), &p);
        for _ in 0..3 {
            left += u32::from(
                l.check_code(user(1), &t, &c, &p)
                    .map(CodeTry::wrong)
                    .is_ok(),
            );
        }
    }
    assert_eq!(left, 10);
}

// ---------------------------------------------------------- the store

#[test]
fn an_old_place_given_back_after_its_key_went_touches_nothing() {
    let s = MemoryThrottle::with_caps(32, 32, 32, 32);
    let key = k(ThrottleKind::Codes, Pool::Codes, 7);
    let old = s.take(&key, T0, HOUR, 10).unwrap().place().unwrap();
    for i in 0..200 {
        grow(&s, &k(ThrottleKind::Codes, Pool::Codes, 100 + i), at(1), 1);
    }
    let _new = s
        .take(&key, at(2), HOUR, 1)
        .unwrap()
        .place()
        .expect("the key had gone");
    s.give_back(&key, old).unwrap();
    s.settle(&key, old).unwrap();
    assert_eq!(
        s.take(&key, at(3), HOUR, 1).unwrap(),
        Take::Full { settled: 0 }
    );
    s.give_back(&key, old).unwrap();
    assert_eq!(
        s.take(&key, at(3), HOUR, 1).unwrap(),
        Take::Full { settled: 0 }
    );
}

/// Looking at a block doesn't make it longer.
#[test]
fn reading_a_block_never_makes_it_longer() {
    let s = MemoryThrottle::with_caps(64, 64, 64, 64);
    let key = k(ThrottleKind::Pair, Pool::Pairs, 7);
    let b = ThrottlePolicy::default().pair_pause;
    let until = s.pause(&key, T0, &b).unwrap();
    let mut f = 0;
    for sec in 0..900 {
        assert_eq!(s.paused_until(&key, at(sec * 1_000)).unwrap(), Some(until));
        for _ in 0..5 {
            grow(
                &s,
                &k(ThrottleKind::Pair, Pool::Pairs, 1_000 + f),
                at(sec * 1_000),
                2,
            );
            f += 1;
        }
    }
    assert_eq!(s.paused_until(&key, at(900_000)).unwrap(), None);
}

/// A block that outlives the failures behind it (a lock of a day, a name's
/// pressure, a used ration) is no one-time key: new keys don't push it out.
#[test]
fn a_running_block_outlives_its_failures_in_a_full_pool() {
    let day = Duration::from_secs(86_400);
    for what in ["pause", "pressure", "ration"] {
        let s = MemoryThrottle::with_caps(64, 64, 64, 64);
        let kind = match what {
            "pause" => ThrottleKind::Codes,
            "pressure" => ThrottleKind::Pressure,
            _ => ThrottleKind::Slow,
        };
        let key = k(kind, Pool::Accounts, u64::MAX);
        match what {
            "pause" => {
                let mut b = ThrottlePolicy::default().pause;
                b.first = day;
                b.most = day;
                s.pause(&key, T0, &b).unwrap();
            }
            "pressure" => s.mark(&key, T0, T0 + day).unwrap(),
            _ => assert!(s.draw(&key, T0, day).unwrap()),
        }
        for i in 0..500 {
            grow(
                &s,
                &k(ThrottleKind::Misses, Pool::Accounts, i),
                at(7_200_000 + i),
                1,
            );
        }
        let t = at(7_300_000);
        let still = match what {
            "pause" => s.paused_until(&key, t).unwrap().is_some(),
            "pressure" => s.marked(&key, t).unwrap(),
            _ => !s.draw(&key, t, day).unwrap(),
        };
        assert!(still, "{what}");
    }
}

/// Many threads, clocks a little apart and jumping, every call there is.
#[test]
fn many_threads_never_pass_the_bound_and_leave_nothing() {
    let s = MemoryThrottle::with_caps(200, 200, 200, 200);
    let tick = AtomicU64::new(0);
    std::thread::scope(|sc| {
        for th in 0..12u64 {
            let (s, tick) = (&s, &tick);
            sc.spawn(move || {
                let mut r = th + 1;
                let mut place = None;
                for i in 0..60_000u64 {
                    r ^= r << 13;
                    r ^= r >> 7;
                    r ^= r << 17;
                    let t = tick.fetch_add(3, Ordering::Relaxed) + 100_000_000;
                    let t = at(match (r >> 40) & 63 {
                        0 => t.saturating_sub(90_000_000),
                        1 => t + 120_000,
                        x => t - x,
                    });
                    let key = k(ThrottleKind::Pair, Pool::Pairs, r % 700);
                    match (r >> 20) & 15 {
                        0..=5 => {
                            place = s
                                .take(&key, t, Duration::from_millis(r % 9_000), 5)
                                .unwrap()
                                .place()
                                .map(|p| (key, p))
                        }
                        6 => {
                            s.pause(&key, t, &ThrottlePolicy::default().pause).unwrap();
                        }
                        7 => {
                            s.paused_until(&key, t).unwrap();
                        }
                        8 => s
                            .mark(&key, t, t + Duration::from_millis(r % 5_000))
                            .unwrap(),
                        9 => {
                            s.marked(&key, t).unwrap();
                        }
                        10 => {
                            s.draw(&key, t, Duration::from_millis(r % 3_000)).unwrap();
                        }
                        11 => s.refund(&key, Duration::from_millis(r % 3_000)).unwrap(),
                        12 => s.clear(&key).unwrap(),
                        13 => {
                            if i % 500 == 0 {
                                s.purge(t);
                            }
                        }
                        14 => {
                            if let Some((k, p)) = place.take() {
                                s.give_back(&k, p).unwrap()
                            }
                        }
                        _ => s
                            .remember(
                                &key,
                                &[r as u8; 32],
                                t,
                                t + Duration::from_millis(r % 9_000),
                                3,
                            )
                            .unwrap(),
                    }
                    if i % 64 == 0 {
                        assert!(s.len(Pool::Pairs) <= 200);
                    }
                }
            });
        }
    });
    s.purge(at(u64::MAX / 4));
    assert_eq!(s.len(Pool::Pairs), 0);
    for i in 0..1_000 {
        grow(
            &s,
            &k(ThrottleKind::Pair, Pool::Pairs, i),
            at(u64::MAX / 4),
            1 + (i % 2) as u32,
        );
        assert!(s.len(Pool::Pairs) <= 200);
    }
}

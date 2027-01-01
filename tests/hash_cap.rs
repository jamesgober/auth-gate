//! The cap on password hashes at once, under the floods it is for: one
//! connection in a circle, ten addresses in a circle, a stream of made-up
//! addresses, and honest people at the same moment. A hash is a sleep of
//! `HASH` here, about one default Argon2id hash on a slow core.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use auth_gate::*;

const HASH: Duration = Duration::from_millis(100);

/// These tests measure waits, so they run one at a time.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    let guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *log() = Log::default();
    guard
}

/// What the tries saw in this test: when each place was held (up to the
/// end of its hash, not the end of giving it back), how long each give-back
/// took, and when each honest try that `under_flood` makes joined and got
/// one. That no
/// place is ever free while somebody who could take it waits is checked
/// inside the cap itself, under its lock, after every change (in builds
/// with debug assertions, as these tests run).
#[derive(Default)]
struct Log {
    holds: Vec<(Instant, Instant)>,
    gives: Vec<Duration>,
    honest: Vec<(Instant, Instant)>,
    /// Every honest try from call to answer, and whether it got a place.
    asked: Vec<(Instant, Instant, bool)>,
    /// Which holds were honest ones.
    honest_holds: Vec<Instant>,
}

static LOG: std::sync::Mutex<Log> = std::sync::Mutex::new(Log {
    holds: Vec::new(),
    gives: Vec::new(),
    honest: Vec::new(),
    asked: Vec::new(),
    honest_holds: Vec::new(),
});

/// For a slow or refused honest try: what the places did between its call
/// and its answer. The other tries' places that began in that time (ms
/// after the call), and for how long fewer than `places` were held by
/// others, so a place stood open to it.
fn timeline(places: usize) {
    let log = log();
    for &(start, end, got) in &log.asked {
        let w = end - start;
        let others: Vec<(Instant, Instant)> = log
            .holds
            .iter()
            .filter(|(a, _)| !log.honest_holds.contains(a))
            .copied()
            .collect();
        let began: Vec<u128> = others
            .iter()
            .filter(|(a, _)| *a >= start && *a <= end)
            .map(|(a, _)| (*a - start).as_millis())
            .collect();
        if got && w < HASH * 3 && began.len() <= 2 {
            continue;
        }
        // Sample every millisecond: how many places others held.
        let mut open = Duration::ZERO;
        let mut t = start;
        while t < end {
            let held = others.iter().filter(|(a, b)| *a <= t && t < *b).count();
            if held < places {
                open += Duration::from_millis(1);
            }
            t += Duration::from_millis(1);
        }
        println!(
            "  TIMELINE {} after {} ms: others' places began at {began:?} ms; fewer than {places} \
             held by others for {} ms of it",
            if got { "got in" } else { "BUSY" },
            w.as_millis(),
            open.as_millis()
        );
    }
}

/// Every honest try, in order: how long it took, the places others took
/// while it stood in line, and for a `Busy` what it was by its time: at the
/// door (no wait), out of time (the whole wait), or pushed out (between).
/// Gives back the most places to others any try saw.
fn each_try(wait: Duration) -> usize {
    let log = log();
    let mut most = 0;
    for (i, &(start, end, got)) in log.asked.iter().enumerate() {
        let others = log
            .holds
            .iter()
            .filter(|(a, _)| !log.honest_holds.contains(a) && *a > start && *a < end)
            .count();
        most = most.max(others);
        let w = end - start;
        let what = if got {
            "in"
        } else if w < Duration::from_millis(5) {
            "BUSY at the door"
        } else if w >= wait {
            "BUSY out of time"
        } else {
            "BUSY pushed out"
        };
        println!(
            "  try {i}: {what} after {} ms, {others} places to others meanwhile",
            w.as_millis()
        );
    }
    most
}

thread_local! {
    static HONEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn log() -> std::sync::MutexGuard<'static, Log> {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the log says: the longest hash as it really ran (a slow machine
/// makes every stand-in hash longer), the longest give-back, and the most
/// places given to others while an honest try waited.
struct Seen {
    longest_hash: Duration,
    longest_give: Duration,
}

impl Seen {
    /// `n` hashes as they really ran in this test, and a wake-up.
    fn hashes(&self, n: u32) -> Duration {
        self.longest_hash * n + HASH / 2
    }
}

fn seen() -> Seen {
    let log = log();
    let longest_hash = log.holds.iter().map(|(a, b)| *b - *a).max().unwrap_or(HASH);
    let most_before = log
        .honest
        .iter()
        .map(|&(joined, got)| {
            log.holds
                .iter()
                .filter(|(a, _)| *a > joined && *a < got)
                .count()
        })
        .max()
        .unwrap_or(0);
    let longest_give = log.gives.iter().max().copied().unwrap_or_default();
    println!(
        "  longest hash {} ms, longest give-back {} us, most places to others while waiting \
         {most_before}",
        longest_hash.as_millis(),
        longest_give.as_micros()
    );
    Seen {
        longest_hash,
        longest_give,
    }
}

/// Holds `slot` for one stand-in hash, and logs it: the hash ends before
/// the place is given back, so a slow give-back never counts as a long hash.
fn hold(slot: HashSlot<'_>, start: Instant, got: Instant) {
    thread::sleep(HASH);
    let hashed = Instant::now();
    drop(slot);
    let give = hashed.elapsed();
    let mut log = log();
    log.holds.push((got, hashed));
    log.gives.push(give);
    if HONEST.get() {
        log.honest_holds.push(got);
    }
    if HONEST.get() && got > start {
        log.honest.push((start, got));
    }
}

/// The pause a flood thread takes between tries: the floods here measure
/// the cap, not how a busy runner schedules threads that never rest.
const FLOOD_PAUSE: Duration = Duration::from_millis(1);

fn limits(cap: HashCap) -> SignInLimits {
    SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .peer_trust(PeerTrust::Real)
        .hash_cap(cap)
        .build()
        .unwrap()
}

fn addr(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i))
}

fn at(i: u32) -> Presented<'static> {
    Presented::new().peer(addr(i))
}

/// Tries to hash from `p`: how long it waited, or `None` for `Busy`.
fn hash_from(l: &SignInLimits, p: &Presented<'_>) -> Option<Duration> {
    let start = Instant::now();
    let slot = l.hash_slot(p);
    let got = Instant::now();
    if HONEST.get() {
        log().asked.push((start, got, slot.is_ok()));
    }
    match slot {
        Ok(slot) => {
            hold(slot, start, got);
            Some(got - start)
        }
        Err(r) => {
            assert_eq!(r.reason(), FailureReason::Busy);
            assert_eq!(r.to_string(), BUSY_MESSAGE);
            None
        }
    }
}

/// `flood` threads hash in a circle, each from the address `addr_of` gives
/// for its n-th try, while `honest` new browsers come one after another.
/// Returns the honest waits (None for Busy).
fn under_flood(
    l: &SignInLimits,
    flood: u32,
    addr_of: impl Fn(u32, u32) -> u32 + Sync,
    honest: &[Presented<'_>],
) -> Vec<Option<Duration>> {
    under_flood_pausing(l, flood, FLOOD_PAUSE, addr_of, honest)
}

/// `under_flood`, with the flood threads' pause between tries.
fn under_flood_pausing(
    l: &SignInLimits,
    flood: u32,
    pause: Duration,
    addr_of: impl Fn(u32, u32) -> u32 + Sync,
    honest: &[Presented<'_>],
) -> Vec<Option<Duration>> {
    let stop = AtomicBool::new(false);
    thread::scope(|s| {
        for t in 0..flood {
            let (stop, addr_of) = (&stop, &addr_of);
            s.spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    let _ = hash_from(l, &at(addr_of(t, n)));
                    if !pause.is_zero() {
                        thread::sleep(pause);
                    }
                    n += 1;
                }
            });
        }
        // Let the flood fill the places and the line, each address served once.
        thread::sleep(HASH * 8);
        HONEST.set(true);
        let waits = honest
            .iter()
            .map(|p| {
                let w = hash_from(l, p);
                thread::sleep(HASH / 2);
                w
            })
            .collect();
        HONEST.set(false);
        stop.store(true, Ordering::Relaxed);
        waits
    })
}

fn report(what: &str, waits: &[Option<Duration>]) -> (u32, Duration) {
    let busy = waits.iter().filter(|w| w.is_none()).count() as u32;
    let longest = waits.iter().flatten().max().copied().unwrap_or_default();
    println!(
        "{what}: {} tries, {busy} busy, longest wait {} ms",
        waits.len(),
        longest.as_millis()
    );
    (busy, longest)
}

fn new_browsers(n: u32) -> Vec<Presented<'static>> {
    (0..n).map(|i| at(50_000 + i)).collect()
}

#[test]
fn one_connection_in_a_circle_never_holds_sign_in() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let waits = under_flood(&l, 1, |_, _| 1, &new_browsers(20));
    let (busy, longest) = report("one connection in a circle", &waits);
    let record = seen();
    assert_eq!(busy, 0);
    assert!(longest < record.hashes(2), "{longest:?}");
}

#[test]
fn ten_addresses_in_a_circle_wait_their_turn() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let waits = under_flood(&l, 10, |t, _| 100 + t, &new_browsers(20));
    let (busy, longest) = report("ten addresses in a circle", &waits);
    println!(
        "  {:?}",
        waits
            .iter()
            .map(|w| w.map(|d| d.as_millis()))
            .collect::<Vec<_>>()
    );
    let record = seen();
    // A new address goes before the ones served moments ago.
    assert_eq!(busy, 0);
    assert!(longest < record.hashes(2), "{longest:?}");
}

/// Twenty known browsers, one after another, while fifty threads try from
/// a new made-up address every time, pausing `pause` between tries.
fn known_among_made_up(l: &SignInLimits, pause: Duration) -> Vec<Option<Duration>> {
    // Known browsers: a cookie for each of 20 accounts.
    let cookies: Vec<String> = (0..20u32)
        .map(|i| {
            let v = 1u64.to_be_bytes();
            l.password_set(
                UserId::from_u128(u128::from(i) + 1),
                None,
                &Credential::from_version(&v),
                &at(60_000 + i),
            )
            .unwrap()
            .as_str()
            .to_owned()
        })
        .collect();
    let known: Vec<Presented<'_>> = cookies
        .iter()
        .enumerate()
        .map(|(i, c)| {
            Presented::new()
                .peer(addr(70_000 + i as u32))
                .device(Some(c.as_bytes()))
        })
        .collect();
    // Only the known browsers' waits count for the order below.
    log().honest.clear();
    let made_up = AtomicU32::new(2_000_000);
    under_flood_pausing(
        l,
        50,
        pause,
        |_, _| made_up.fetch_add(1, Ordering::Relaxed),
        &known,
    )
}

#[test]
fn made_up_addresses_fill_the_line_but_not_for_known_browsers() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    // Fifty threads, a new address for every try: a thousand and more.
    let made_up = AtomicU32::new(1_000_000);
    let strangers = under_flood(
        &l,
        50,
        |_, _| made_up.fetch_add(1, Ordering::Relaxed),
        &new_browsers(20),
    );
    let (busy, _) = report("made-up addresses, new browsers", &strangers);
    println!("  honest new browsers refused: {busy} of 20");

    let waits = known_among_made_up(&l, FLOOD_PAUSE);
    let (busy, longest) = report("made-up addresses, known browsers", &waits);
    let record = seen();
    assert_eq!(busy, 0, "a known browser was refused");
    // A known browser goes next, unless two known ones just went in a row:
    // at most one stranger before it once it stands in line (counted under
    // the lock in the cap's own tests), and one more given its place while
    // it was on its way in. So at most two hashes as they really ran, and a
    // wake-up.
    assert!(longest < record.hashes(2), "{longest:?}");
}

/// The same with no pause at all: the flood threads do nothing but try.
/// Places are still given back at once, and known browsers still get in.
#[test]
fn a_flood_that_never_pauses_keeps_no_place_from_being_given_back() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let waits = known_among_made_up(&l, Duration::ZERO);
    let (busy, longest) = report("made-up addresses without a pause, known browsers", &waits);
    let record = seen();
    timeline(2);
    assert_eq!(busy, 0, "a known browser was refused");
    assert!(
        record.longest_give < HASH / 2,
        "a place took {:?} to give back",
        record.longest_give
    );
    assert!(longest < record.hashes(2), "{longest:?}");
}

#[test]
fn ten_people_at_the_same_moment_on_two_cores_all_get_in() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let start = Barrier::new(10);
    let waits: Vec<Option<Duration>> = thread::scope(|s| {
        let hs: Vec<_> = (0..10)
            .map(|i| {
                let (l, start) = (&l, &start);
                s.spawn(move || {
                    start.wait();
                    hash_from(l, &at(i))
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let (busy, longest) = report("ten at once, 2 places", &waits);
    let record = seen();
    assert_eq!(busy, 0);
    // The last waits four rounds of two hashes as they really ran.
    assert!(longest < record.hashes(4), "{longest:?}");
}

#[test]
fn eight_people_behind_one_office_address_get_in_trying_again() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let start = Barrier::new(8);
    let tries: Vec<(u32, Duration)> = thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let (l, start) = (&l, &start);
                s.spawn(move || {
                    start.wait();
                    let begun = Instant::now();
                    for n in 1..=5 {
                        match l.hash_slot(&at(7)) {
                            Ok(_slot) => {
                                thread::sleep(HASH);
                                return (n, begun.elapsed());
                            }
                            // What a page does with Busy by itself.
                            Err(r) => thread::sleep(r.retry_after().unwrap()),
                        }
                    }
                    panic!("never got in");
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    // One address gets one place and a share of the line at a time; the
    // rest come back after the pause Busy gives.
    let most = tries.iter().map(|t| t.0).max().unwrap();
    let longest = tries.iter().map(|t| t.1).max().unwrap();
    println!(
        "eight at once behind one address: all in, at most {most} tries, the last after {} ms",
        longest.as_millis()
    );
}

#[test]
fn blocking_never_waits_and_keeps_a_place_for_known_browsers() {
    let _alone = alone();
    let l = limits(HashCap::blocking());
    let v = 1u64.to_be_bytes();
    let cookie = l
        .password_set(
            UserId::from_u128(1),
            None,
            &Credential::from_version(&v),
            &at(1),
        )
        .unwrap();
    let one = l.hash_slot(&at(2)).unwrap();
    // The other place is kept.
    let start = Instant::now();
    assert_eq!(
        l.hash_slot(&at(3)).unwrap_err().reason(),
        FailureReason::Busy
    );
    assert!(start.elapsed() < Duration::from_millis(20));
    let known = Presented::new()
        .peer(addr(4))
        .device(Some(cookie.as_str().as_bytes()));
    let kept = l.hash_slot(&known).unwrap();
    // Full now, for everybody.
    assert!(l.hash_slot(&known).is_err());
    drop((one, kept));
    assert!(l.hash_slot(&at(3)).is_ok());
}

/// Without an address to trust, tries don't share a place by address:
/// they take the places there are.
#[test]
fn without_an_address_tries_take_the_places_there_are() {
    let _alone = alone();
    let l = SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .hash_cap(HashCap::new(4).wait(Duration::ZERO))
        .build()
        .unwrap();
    let held: Vec<_> = (0..4).map(|i| l.hash_slot(&at(i)).unwrap()).collect();
    assert!(l.hash_slot(&at(9)).is_err(), "four places");
    drop(held);
    assert!(l.hash_slot(&at(9)).is_ok());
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

/// Holds the first `take` until told to go on, and counts every call.
struct Held {
    inner: MemoryThrottle,
    held: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    entered: Barrier,
    calls: AtomicU32,
}
impl Held {
    fn before(&self, what: &str, _: &ThrottleKey) -> Result<(), StoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if what == "take" {
            let rx = self.held.lock().unwrap().take();
            if let Some(rx) = rx {
                self.entered.wait();
                let _ = rx.recv();
            }
        }
        Ok(())
    }
    fn after(&self, _: &ThrottleKey) {}
}
forward!(Held, self => self.inner, before);

#[test]
fn the_gate_says_busy_without_looking_the_name_up() {
    let _alone = alone();
    let (go, rx) = std::sync::mpsc::channel();
    let store = Arc::new(Held {
        inner: MemoryThrottle::new(),
        held: std::sync::Mutex::new(Some(rx)),
        entered: Barrier::new(2),
        calls: AtomicU32::new(0),
    });
    let gate = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .peer_trust(PeerTrust::Real)
        .throttle_store(store.clone())
        .hash_cap(HashCap::blocking())
        .build()
        .unwrap();
    gate.create_account(
        "a@x.io",
        "correct horse battery staple",
        Standing::Active,
        &[],
    )
    .unwrap();
    thread::scope(|s| {
        // The first sign-in holds the open place, stuck in the store.
        let first = s.spawn(|| gate.sign_in("a@x.io", "guess", &at(1)));
        store.entered.wait();
        let before = store.calls.load(Ordering::SeqCst);
        for name in ["a@x.io", "nobody@x.io", ""] {
            let SignIn::Failed(f) = gate.sign_in(name, "guess", &at(2)) else {
                panic!("signed in");
            };
            assert_eq!(f.reason(), FailureReason::Busy);
            assert_eq!(f.message(), BUSY_MESSAGE);
        }
        assert_eq!(
            store.calls.load(Ordering::SeqCst),
            before,
            "nothing counted"
        );
        go.send(()).unwrap();
        assert!(matches!(first.join().unwrap(), SignIn::Failed(_)));
    });
    // Free again.
    let SignIn::Failed(f) = gate.sign_in("a@x.io", "guess", &at(2)) else {
        panic!("signed in");
    };
    assert_eq!(f.reason(), FailureReason::WrongPassword);
}

/// An address in the /64 `sub64` of the /48 `2001:db8:net48::/48`.
fn addr6(net48: u16, sub64: u16) -> IpAddr {
    let mut o = [0u8; 16];
    o[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    o[4..6].copy_from_slice(&net48.to_be_bytes());
    o[6..8].copy_from_slice(&sub64.to_be_bytes());
    o[15] = 1;
    IpAddr::V6(std::net::Ipv6Addr::from(o))
}

/// Cookies for accounts `first..first + n`.
fn cookies(l: &SignInLimits, first: u32, n: u32) -> Vec<String> {
    let v = 1u64.to_be_bytes();
    (first..first + n)
        .map(|i| {
            l.password_set(
                UserId::from_u128(u128::from(i)),
                None,
                &Credential::from_version(&v),
                &at(900_000 + i),
            )
            .unwrap()
            .as_str()
            .to_owned()
        })
        .collect()
}

/// Like `hash_from`, for somebody who gets in: the same for the cap, since
/// signing in gives nothing back.
fn sign_in_from(l: &SignInLimits, p: &Presented<'_>) -> Option<Duration> {
    let start = Instant::now();
    let slot = l.hash_slot(p);
    let got = Instant::now();
    if HONEST.get() {
        log().asked.push((start, got, slot.is_ok()));
    }
    hold(slot.ok()?, start, got);
    Some(got - start)
}

/// `flood` threads try in a circle with `next(thread, n)` as their client,
/// while `honest` tries one after another with `try_it`.
fn flood_of<'a>(
    l: &SignInLimits,
    flood: u32,
    next: impl Fn(u32, u32) -> Presented<'a> + Sync,
    honest: impl FnOnce() -> Vec<Option<Duration>>,
) -> Vec<Option<Duration>> {
    let stop = AtomicBool::new(false);
    thread::scope(|s| {
        for t in 0..flood {
            let (stop, next) = (&stop, &next);
            s.spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    let _ = hash_from(l, &next(t, n));
                    thread::sleep(FLOOD_PAUSE);
                    n += 1;
                }
            });
        }
        thread::sleep(HASH * 8);
        let waits = honest();
        stop.store(true, Ordering::Relaxed);
        waits
    })
}

fn one_by_one(
    l: &SignInLimits,
    clients: &[Presented<'_>],
    f: fn(&SignInLimits, &Presented<'_>) -> Option<Duration>,
) -> Vec<Option<Duration>> {
    clients
        .iter()
        .map(|p| {
            let w = f(l, p);
            thread::sleep(HASH / 2);
            w
        })
        .collect()
}

fn a_thousand_accounts(many_addresses: bool) {
    let l = limits(HashCap::new(2));
    let theirs = cookies(&l, 1, 1_000);
    let mine = cookies(&l, 5_000, 20);
    let next = |t: u32, n: u32| {
        let c = &theirs[((t * 997 + n) % 1_000) as usize];
        let ip = if many_addresses {
            addr(3_000_000 + t * 100_000 + n)
        } else {
            addr(1)
        };
        Presented::new().peer(ip).device(Some(c.as_bytes()))
    };
    let label = if many_addresses {
        "many addresses"
    } else {
        "one address"
    };
    let strangers = flood_of(&l, 50, next, || {
        HONEST.set(true);
        let w = one_by_one(&l, &new_browsers(20), hash_from);
        HONEST.set(false);
        w
    });
    let (busy, longest) = report(
        &format!("1,000 accounts, {label}: new browsers"),
        &strangers,
    );
    timeline(2);
    log().asked.clear();
    // From many fresh addresses, once each account's first try is used
    // up, this is a flood of new addresses: new browsers can't be told
    // from it (said in the docs).
    if !many_addresses {
        assert_eq!(busy, 0);
        assert!(longest < Duration::from_secs(1), "{longest:?}");
    }
    let me: Vec<Presented<'_>> = mine
        .iter()
        .map(|c| Presented::new().peer(addr(77)).device(Some(c.as_bytes())))
        .collect();
    let known = flood_of(&l, 50, next, || {
        HONEST.set(true);
        let w = one_by_one(&l, &me, sign_in_from);
        HONEST.set(false);
        w
    });
    let (busy, longest) = report(
        &format!("1,000 accounts, {label}: an honest known browser"),
        &known,
    );
    timeline(2);
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

#[test]
fn a_thousand_accounts_of_one_attacker_from_one_address() {
    let _alone = alone();
    a_thousand_accounts(false);
}

#[test]
fn a_thousand_accounts_of_one_attacker_from_many_addresses() {
    let _alone = alone();
    a_thousand_accounts(true);
}

/// Whatever name a known browser's try comes with, a typo or another
/// account's, it is charged to the account its cookie belongs to, and the
/// cap does the same either way: nothing depends on whether the name has
/// an account.
#[test]
fn a_cookies_try_is_charged_to_its_own_account_whatever_the_name() {
    let _alone = alone();
    let mut seen = Vec::new();
    for other in [None, Some(UserId::from_u128(2))] {
        let l = limits(HashCap::blocking());
        let c = cookies(&l, 1, 2);
        let mine = Presented::new().peer(addr(5)).device(Some(c[0].as_bytes()));
        let theirs = Presented::new().peer(addr(6)).device(Some(c[1].as_bytes()));
        // A stranger holds the open place; only the kept one is left.
        let stranger = l.hash_slot(&at(9)).unwrap();
        let mut got = Vec::new();
        for _ in 0..3 {
            let slot = l.hash_slot(&mine);
            got.push(slot.is_ok());
            if slot.is_ok() {
                // The name is mistyped, or another account's.
                let v = 1u64.to_be_bytes();
                let b = Credential::from_version(&v);
                let t = l.check("b@x.io", other, Some(&b), Steps::Password, &mine);
                drop(t);
            }
        }
        // Two first places for the cookie's own account, then none; the
        // account whose name was tried still has both of its own.
        let theirs_first = l.hash_slot(&theirs).is_ok();
        drop(stranger);
        seen.push((got, theirs_first));
    }
    assert_eq!(seen[0], (vec![true, true, false], true), "a typo");
    assert_eq!(seen[0], seen[1], "the same with another account's name");
}

#[test]
fn a_known_browser_that_tried_twice_waits_like_a_stranger() {
    let _alone = alone();
    let l = limits(HashCap::blocking());
    let a = cookies(&l, 1, 1);
    let with_a = Presented::new().peer(addr(5)).device(Some(a[0].as_bytes()));
    let stranger = l.hash_slot(&at(6)).unwrap();
    // Two tries, right or wrong: the first leaves one first place.
    drop(l.hash_slot(&with_a).unwrap());
    let right = l.hash_slot(&with_a).unwrap();
    drop(right);
    assert!(l.hash_slot(&with_a).is_err(), "both used up");
    drop(stranger);
}

#[test]
fn one_ipv6_48_holds_at_most_its_share() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let next = |t: u32, n: u32| Presented::new().peer(addr6(7, ((t * 1_000 + n) % 65_536) as u16));
    let waits = flood_of(&l, 50, next, || {
        one_by_one(&l, &new_browsers(20), hash_from)
    });
    let (busy, longest) = report("50 threads in one /48, new /64 every try", &waits);
    let record = seen();
    assert_eq!(busy, 0);
    assert!(longest < record.hashes(2), "{longest:?}");
}

#[test]
fn somebody_who_mistypes_gets_in_between_addresses_in_a_circle() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let next = |t: u32, _| at(100 + t);
    let waits = flood_of(&l, 10, next, || {
        (0..3)
            .map(|_| {
                let w = hash_from(&l, &at(42));
                // Typing it again takes a few seconds.
                thread::sleep(Duration::from_millis(2_500));
                w
            })
            .collect()
    });
    let (busy, _) = report("one person, three tries, ten addresses in a circle", &waits);
    assert_eq!(busy, 0);
}

#[test]
fn somebody_who_mistypes_fares_like_a_newcomer_among_new_addresses() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let made_up = AtomicU32::new(5_000_000);
    let next = |_, _| at(made_up.fetch_add(1, Ordering::Relaxed));
    let (mut again, mut new) = (0, 0);
    let _ = flood_of(&l, 50, next, || {
        for i in 0..6 {
            again += u32::from(hash_from(&l, &at(42)).is_none());
            new += u32::from(hash_from(&l, &at(60_000 + i)).is_none());
            thread::sleep(Duration::from_millis(2_500));
        }
        Vec::new()
    });
    println!("among new addresses: typing again refused {again} of 6, newcomers {new} of 6");
    assert!(again <= new + 1, "{again} against {new}");
}

#[test]
fn busy_says_when_to_try_again() {
    let _alone = alone();
    let l = limits(HashCap::blocking());
    let _held = l.hash_slot(&at(1)).unwrap();
    let pauses: Vec<Duration> = (0..20)
        .map(|_| l.hash_slot(&at(2)).unwrap_err().retry_after().unwrap())
        .collect();
    assert!(
        pauses
            .iter()
            .all(|p| *p >= Duration::from_secs(2) && *p <= Duration::from_secs(3))
    );
    assert!(pauses.iter().any(|p| *p != pauses[0]), "not random");
    let other = l.hash_slot(&at(3));
    assert!(other.is_err());
}

#[test]
fn strangers_get_a_place_while_known_browsers_keep_coming() {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    // Sixteen threads of known browsers, each with 50 accounts in turn, so
    // that they keep their first places and stay first in line. Sixteen
    // fit in the line with the 2 places, so none is refused: a refused try
    // uses a first place too, and its thread would soon run out of known
    // accounts.
    let theirs = cookies(&l, 1, 800);
    let stop = AtomicBool::new(false);
    let waits = thread::scope(|s| {
        for (t, all) in theirs.chunks(50).enumerate() {
            let (l, stop) = (&l, &stop);
            s.spawn(move || {
                for c in all.iter().cycle() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let p = Presented::new()
                        .peer(addr(8_000 + t as u32))
                        .device(Some(c.as_bytes()));
                    let _ = sign_in_from(l, &p);
                    thread::sleep(FLOOD_PAUSE);
                }
            });
        }
        thread::sleep(HASH * 8);
        HONEST.set(true);
        let waits = one_by_one(&l, &new_browsers(20), hash_from);
        HONEST.set(false);
        stop.store(true, Ordering::Relaxed);
        waits
    });
    let (busy, longest) = report("sixteen known browsers in a circle: new browsers", &waits);
    // The new browsers come from 10.0.195.80 on, one address each, none of
    // which asked before; the known browsers from 10.0.31.64 on.
    let others = each_try(Duration::from_secs(1));
    let record = seen();
    assert_eq!(busy, 0);
    // Nobody fresh stands ahead of a new browser, so at most 2 places go to
    // others first. A place counts from when its thread woke with it, so
    // the 2 places handed just before a new browser came may count too.
    assert!(others <= 4, "{others} places to others");
    // Every third place goes to a stranger: with 2 places, a hash and a
    // half as they really ran, and room for the rest.
    assert!(longest < record.hashes(4), "{longest:?}");
}

/// An honest known browser mistypes once and gets it right five seconds
/// later, during a flood of 1,000 accounts.
fn mistype_then_right(many_addresses: bool) {
    let _alone = alone();
    let l = limits(HashCap::new(2));
    let theirs = cookies(&l, 1, 1_000);
    // Three honest people, each with one typo.
    let ours = cookies(&l, 5_000, 3);
    let next = |t: u32, n: u32| {
        let c = &theirs[((t * 997 + n) % 1_000) as usize];
        let ip = if many_addresses {
            addr(3_000_000 + t * 100_000 + n)
        } else {
            addr(1)
        };
        Presented::new().peer(ip).device(Some(c.as_bytes()))
    };
    let waits = flood_of(&l, 50, next, || {
        ours.iter()
            .enumerate()
            .flat_map(|(i, c)| {
                let me = Presented::new()
                    .peer(addr(77 + i as u32))
                    .device(Some(c.as_bytes()));
                // Wrong first.
                let wrong = hash_from(&l, &me);
                thread::sleep(Duration::from_secs(5));
                let right = sign_in_from(&l, &me);
                thread::sleep(Duration::from_secs(2));
                [wrong, right]
            })
            .collect()
    });
    let label = if many_addresses {
        "many addresses"
    } else {
        "one address"
    };
    let (busy, longest) = report(
        &format!("1,000 accounts, {label}: known browser, a typo then right"),
        &waits,
    );
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

#[test]
fn a_typo_at_a_known_browser_during_a_flood_from_one_address() {
    mistype_then_right(false);
}

#[test]
fn a_typo_at_a_known_browser_during_a_flood_from_many_addresses() {
    mistype_then_right(true);
}

/// Strangers flooding from `flood_at` (one client each thread), while 20
/// known browsers sign in from `own`, one after another.
fn known_beside_strangers(
    l: &SignInLimits,
    threads: u32,
    flood_at: impl Fn(u32) -> Presented<'static> + Sync,
    own: Presented<'static>,
) -> Vec<Option<Duration>> {
    // Twenty people, since a person has two first places and gets one
    // back a minute.
    let mine = cookies(l, 5_000, 20);
    let me: Vec<Presented<'_>> = mine
        .iter()
        .map(|c| own.device(Some(c.as_bytes())))
        .collect();
    flood_of(
        l,
        threads,
        |t, _| flood_at(t),
        || one_by_one(l, &me, sign_in_from),
    )
}

/// A mobile network or an office: strangers behind the same address as a
/// known browser can't keep it out.
#[test]
fn strangers_at_the_same_address_never_keep_a_known_browser_out() {
    let _alone = alone();
    for threads in [8, 32] {
        let l = limits(HashCap::new(4));
        let waits = known_beside_strangers(&l, threads, |_| at(7), at(7));
        let (busy, longest) = report(
            &format!("{threads} strangers at the known browser's IPv4"),
            &waits,
        );
        assert_eq!(busy, 0);
        assert!(longest < Duration::from_secs(1), "{longest:?}");
    }
    let l = limits(HashCap::new(4));
    let waits = known_beside_strangers(
        &l,
        32,
        |_| Presented::new().peer(addr6(9, 1)),
        Presented::new().peer(addr6(9, 1)),
    );
    let (busy, longest) = report("32 strangers in the known browser's /64", &waits);
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

/// Without addresses there are no rules by address, and a known browser
/// still goes ahead of the strangers.
#[test]
fn without_an_address_a_known_browser_still_gets_in() {
    let _alone = alone();
    let l = SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .hash_cap(HashCap::new(4))
        .build()
        .unwrap();
    let waits = known_beside_strangers(&l, 16, |_| Presented::new(), Presented::new());
    let (busy, longest) = report("16 strangers and a known browser, no addresses", &waits);
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

/// The known browsers at one address share its place among themselves, so
/// many cookies there still hold one place at a time.
#[test]
fn known_browsers_at_one_address_share_its_place() {
    let _alone = alone();
    let l = limits(HashCap::new(4).wait(Duration::ZERO));
    let theirs = cookies(&l, 1, 2);
    fn with(c: &str) -> Presented<'_> {
        Presented::new().peer(addr(3)).device(Some(c.as_bytes()))
    }
    let first = l.hash_slot(&with(&theirs[0])).unwrap();
    assert!(
        l.hash_slot(&with(&theirs[1])).is_err(),
        "one known place per address"
    );
    // A stranger there still has its own.
    let stranger = l.hash_slot(&at(3)).unwrap();
    drop((first, stranger));
}

/// Somebody behind the known browser's address opens 50 accounts and
/// sends their real cookies, each with its two first places, while the
/// owner's known browser signs in.
#[test]
fn fifty_accounts_at_the_known_browsers_address() {
    let _alone = alone();
    let l = limits(HashCap::new(4));
    let theirs = cookies(&l, 1, 50);
    let next = |t: u32, _n: u32| {
        Presented::new()
            .peer(addr(7))
            .device(Some(theirs[t as usize].as_bytes()))
    };
    let mine = cookies(&l, 5_000, 20);
    let me: Vec<Presented<'_>> = mine
        .iter()
        .map(|c| Presented::new().peer(addr(7)).device(Some(c.as_bytes())))
        .collect();
    let started = Instant::now();
    let waits = flood_of(&l, 50, next, || one_by_one(&l, &me, sign_in_from));
    let (busy, longest) = report(
        "50 accounts of one person at the known browser's address",
        &waits,
    );
    println!(
        "  first try: {:?}, all tries over {:?}",
        waits[0],
        started.elapsed()
    );
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

/// The same, paced: three tries at a time (one place and the address's
/// share of the line), each from the next of the 50 accounts.
#[test]
fn fifty_accounts_at_the_known_browsers_address_paced() {
    let _alone = alone();
    let l = limits(HashCap::new(4));
    let theirs = cookies(&l, 1, 50);
    let turn = AtomicU32::new(0);
    let next = |_t: u32, _n: u32| {
        let i = turn.fetch_add(1, Ordering::Relaxed) % 50;
        Presented::new()
            .peer(addr(7))
            .device(Some(theirs[i as usize].as_bytes()))
    };
    let mine = cookies(&l, 5_000, 20);
    let me: Vec<Presented<'_>> = mine
        .iter()
        .map(|c| Presented::new().peer(addr(7)).device(Some(c.as_bytes())))
        .collect();
    let waits = flood_of(&l, 3, next, || one_by_one(&l, &me, sign_in_from));
    let (busy, longest) = report("50 accounts, paced, at the known browser's address", &waits);
    println!("  tries: {waits:?}");
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

/// Both at once behind the known browser's address: 50 accounts paced and
/// strangers without cookies. The 50 accounts keep three known tries going
/// there, which is the address's whole share of the known lane at the
/// default line; past it a known browser waits with the strangers there.
/// A line of 16 gives each address four seats in each lane, as the docs
/// say for an address with many people.
#[test]
fn fifty_accounts_and_strangers_at_the_known_browsers_address() {
    let _alone = alone();
    let l = limits(HashCap::new(4).line(16));
    let theirs = cookies(&l, 1, 50);
    let turn = AtomicU32::new(0);
    let next = |t: u32, _n: u32| {
        let p = Presented::new().peer(addr(7));
        if t < 3 {
            let i = turn.fetch_add(1, Ordering::Relaxed) % 50;
            p.device(Some(theirs[i as usize].as_bytes()))
        } else {
            p
        }
    };
    let mine = cookies(&l, 5_000, 20);
    let me: Vec<Presented<'_>> = mine
        .iter()
        .map(|c| Presented::new().peer(addr(7)).device(Some(c.as_bytes())))
        .collect();
    let waits = flood_of(&l, 11, next, || one_by_one(&l, &me, sign_in_from));
    let (busy, longest) = report(
        "50 accounts paced and 8 strangers at the known browser's address",
        &waits,
    );
    println!("  tries: {waits:?}");
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

fn no_address() -> SignInLimits {
    SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .hash_cap(HashCap::new(4))
        .build()
        .unwrap()
}

/// With no address to trust (a Unix socket, a proxy that sends none), the
/// rules by address don't apply: people signing in at once wait their turn,
/// and under a flood a new browser waits among the strangers.
#[test]
fn without_an_address_there_is_no_share_by_address() {
    let _alone = alone();
    let l = no_address();
    // Six people at once, nobody flooding.
    let calm: Vec<Option<Duration>> = thread::scope(|s| {
        let all: Vec<_> = (0..6)
            .map(|_| s.spawn(|| hash_from(&l, &Presented::new())))
            .collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let (calm_busy, calm_longest) = report("no addresses, six new browsers at once", &calm);
    let record = seen();
    assert_eq!(calm_busy, 0);
    // Four go in, the other two wait for one hash as it really ran.
    assert!(calm_longest < record.hashes(1), "{calm_longest:?}");
    let strangers: Vec<Presented<'_>> = (0..20).map(|_| Presented::new()).collect();
    let waits = flood_of(
        &l,
        16,
        |_, _| Presented::new(),
        || one_by_one(&l, &strangers, hash_from),
    );
    report("no addresses, 16 strangers: a new browser", &waits);
}

/// Without an address, 50 accounts of one person with their cookies can't
/// keep the known browsers' lane: their first places run out.
#[test]
fn without_an_address_fifty_accounts_beside_a_known_browser() {
    let _alone = alone();
    let l = no_address();
    let theirs = cookies(&l, 1, 50);
    let mine = cookies(&l, 5_000, 20);
    let me: Vec<Presented<'_>> = mine
        .iter()
        .map(|c| Presented::new().device(Some(c.as_bytes())))
        .collect();
    let all = |t: u32, _n: u32| Presented::new().device(Some(theirs[t as usize].as_bytes()));
    let waits = flood_of(&l, 50, all, || one_by_one(&l, &me, sign_in_from));
    let (busy, longest) = report(
        "no addresses, 50 accounts of one person: a known browser",
        &waits,
    );
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
    let turn = AtomicU32::new(0);
    let paced = |_t: u32, _n: u32| {
        let i = turn.fetch_add(1, Ordering::Relaxed) % 50;
        Presented::new().device(Some(theirs[i as usize].as_bytes()))
    };
    let waits = flood_of(&l, 12, paced, || one_by_one(&l, &me, sign_in_from));
    let (busy, longest) = report(
        "no addresses, 50 accounts 12 at a time: a known browser",
        &waits,
    );
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

/// A stranger at an address where another stranger keeps going waits in
/// the same share and is mostly told `Busy`; from any other address, or
/// with a known browser, it gets in.
#[test]
fn a_stranger_at_a_flooded_address() {
    let _alone = alone();
    let l = limits(HashCap::new(4));
    let there: Vec<Presented<'_>> = (0..20).map(|_| at(7)).collect();
    let waits = flood_of(&l, 8, |_, _| at(7), || one_by_one(&l, &there, hash_from));
    let (busy, _) = report("8 strangers at an address: a new browser there", &waits);
    let elsewhere: Vec<Presented<'_>> = (0..20).map(|_| at(8)).collect();
    let waits = flood_of(
        &l,
        8,
        |_, _| at(7),
        || one_by_one(&l, &elsewhere, hash_from),
    );
    let (busy_elsewhere, longest) =
        report("8 strangers at an address: a new browser next door", &waits);
    assert!(busy >= 15, "{busy}");
    assert_eq!(busy_elsewhere, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

/// A known try refused at a full /48 still uses one of its account's first
/// places: whatever comes of a try, it is charged.
#[test]
fn a_known_try_refused_at_its_48_still_uses_a_first_place() {
    let _alone = alone();
    let l = limits(HashCap::new(2).kept(1).wait(Duration::from_millis(400)));
    let c = cookies(&l, 1, 7);
    let in_48 = |i: usize| {
        Presented::new()
            .peer(addr6(9, 1 + i as u16))
            .device(Some(c[i].as_bytes()))
    };
    // A stranger holds the open place, a known browser elsewhere the kept
    // one: everybody waits.
    let stranger = l.hash_slot(&at(1)).unwrap();
    let kept = l.hash_slot(&at(2).device(Some(c[0].as_bytes()))).unwrap();
    let got = thread::scope(|s| {
        // Four rested accounts in one /48: two fill its known browsers'
        // share, two more wait with its strangers and fill theirs.
        for i in 1..5 {
            let (l, in_48) = (&l, &in_48);
            s.spawn(move || drop(l.hash_slot(&in_48(i))));
            thread::sleep(Duration::from_millis(30));
        }
        // A fifth, just as rested, finds no room and no one to push out.
        let first = l.hash_slot(&in_48(5)).is_ok();
        thread::sleep(Duration::from_millis(500));
        first
    });
    assert!(!got, "no room in the /48");
    // It used one first place. Now only the kept place is free: its next
    // try takes it as a known browser, the one after can't.
    drop(kept);
    let elsewhere = Presented::new()
        .peer(addr6(77, 1))
        .device(Some(c[5].as_bytes()));
    let next = l.hash_slot(&elsewhere).map(drop).is_ok();
    let after = l.hash_slot(&elsewhere).is_ok();
    drop(stranger);
    assert_eq!(
        (next, after),
        (true, false),
        "two first places, one used when refused"
    );
}

/// Waiting addresses take turns by when they had last asked when they
/// came, and keep that turn: when one asks again while its first try
/// waits, the new try goes behind a later address, and the first stays
/// first.
#[test]
fn a_try_keeps_its_turn_when_its_address_asks_again() {
    let _alone = alone();
    let l = limits(HashCap::new(2).wait(Duration::from_secs(2)));
    let a = l.hash_slot(&at(1)).unwrap();
    let b = l.hash_slot(&at(2)).unwrap();
    let order = std::sync::Mutex::new(Vec::new());
    thread::scope(|s| {
        for (name, from) in [("first", 3), ("second", 4), ("first again", 3)] {
            let (l, order) = (&l, &order);
            s.spawn(move || {
                if let Ok(slot) = l.hash_slot(&at(from)) {
                    order.lock().unwrap().push(name);
                    thread::sleep(HASH * 3);
                    drop(slot);
                }
            });
            thread::sleep(Duration::from_millis(50));
        }
        drop(a);
        thread::sleep(HASH);
        drop(b);
    });
    let order = order.into_inner().unwrap();
    assert_eq!(order, ["first", "second", "first again"]);
}

fn sign_up_from(l: &SignInLimits) -> Option<Duration> {
    let start = Instant::now();
    let slot = l.hash_slot_sign_up().ok()?;
    let got = Instant::now();
    hold(slot, start, got);
    Some(got - start)
}

/// New accounts hold at most half the places, and the rest stay for
/// sign-ins.
#[test]
fn sign_ups_hold_at_most_half_the_places() {
    let _alone = alone();
    let l = limits(HashCap::new(4).wait(Duration::ZERO));
    let ups: Vec<_> = (0..4).filter_map(|_| l.hash_slot_sign_up().ok()).collect();
    assert_eq!(ups.len(), 2);
    let ins: Vec<_> = (0..4).filter_map(|i| l.hash_slot(&at(i)).ok()).collect();
    assert_eq!(ins.len(), 2);
}

/// A flood of sign-ups doesn't keep sign-ins out, and a flood of sign-ins
/// doesn't keep sign-ups out; with addresses and without.
#[test]
fn sign_ups_and_sign_ins_never_crowd_each_other_out() {
    let _alone = alone();
    for addressed in [true, false] {
        let l = if addressed {
            limits(HashCap::new(4))
        } else {
            no_address()
        };
        let who = |i: u32| {
            if addressed {
                at(60_000 + i)
            } else {
                Presented::new()
            }
        };
        let newcomers: Vec<Presented<'_>> = (0..20).map(who).collect();
        let strangers = |t: u32, _n: u32| {
            if addressed {
                at(70_000 + t)
            } else {
                Presented::new()
            }
        };
        let waits = flood_of(&l, 16, strangers, || {
            let mut w = Vec::new();
            for _ in 0..20 {
                w.push(sign_up_from(&l));
                thread::sleep(HASH / 2);
            }
            w
        });
        let label = if addressed {
            "addresses"
        } else {
            "no addresses"
        };
        let (busy, longest) = report(&format!("{label}, 16 strangers: sign-ups"), &waits);
        assert_eq!(busy, 0);
        assert!(longest < Duration::from_secs(1), "{longest:?}");
        let stop = AtomicBool::new(false);
        let waits = thread::scope(|s| {
            for _ in 0..16 {
                let (l, stop) = (&l, &stop);
                s.spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = sign_up_from(l);
                        thread::sleep(FLOOD_PAUSE);
                    }
                });
            }
            thread::sleep(HASH * 8);
            let waits = one_by_one(&l, &newcomers, hash_from);
            stop.store(true, Ordering::Relaxed);
            waits
        });
        let (busy, longest) = report(&format!("{label}, 16 sign-ups: new browsers"), &waits);
        assert_eq!(busy, 0);
        assert!(longest < Duration::from_secs(1), "{longest:?}");
    }
}

/// A password change by somebody who proved who they are counts like their
/// known browser, charged to their account: strangers at the same address
/// don't keep it out, and it uses their first places.
#[test]
fn a_password_change_counts_as_the_accounts_known_browser() {
    let _alone = alone();
    let l = limits(HashCap::new(4));
    let changes: Vec<UserId> = (0..20).map(|i| UserId::from_u128(7_000 + i)).collect();
    let waits = flood_of(
        &l,
        16,
        |_, _| at(7),
        || {
            changes
                .iter()
                .map(|u| {
                    let start = Instant::now();
                    let slot = l.hash_slot_for(*u, &at(7)).ok()?;
                    let waited = start.elapsed();
                    thread::sleep(HASH);
                    drop(slot);
                    thread::sleep(HASH / 2);
                    Some(waited)
                })
                .collect()
        },
    );
    let (busy, longest) = report("16 strangers at the address: password changes", &waits);
    assert_eq!(busy, 0);
    assert!(longest < Duration::from_secs(1), "{longest:?}");
    // Charged to the account: two first places, then it waits like a
    // stranger (here, for the kept place it can no longer take).
    let l = limits(HashCap::blocking());
    let u = UserId::from_u128(1);
    let _stranger = l.hash_slot(&at(9)).unwrap();
    let got: Vec<bool> = (0..3)
        .map(|_| l.hash_slot_for(u, &at(5)).map(drop).is_ok())
        .collect();
    assert_eq!(got, [true, true, false]);
}

/// Known browsers fill their lane and the strangers fill theirs: a rested
/// account takes the place in line of one that used a first place just
/// before, and goes first.
#[test]
fn a_rested_account_makes_room_in_a_full_known_lane() {
    let _alone = alone();
    let l = limits(HashCap::new(2).line(2).wait(Duration::from_secs(1)));
    let c = cookies(&l, 1, 3);
    let who = |i: usize| {
        Presented::new()
            .peer(addr(10 + i as u32))
            .device(Some(c[i].as_bytes()))
    };
    // Two accounts used a first place just before.
    for i in 0..2 {
        drop(l.hash_slot(&who(i)).unwrap());
    }
    let one = l.hash_slot(&at(1)).unwrap();
    let two = l.hash_slot(&at(2)).unwrap();
    let got = thread::scope(|s| {
        let mut all = Vec::new();
        // Both used accounts fill the known lane, two strangers theirs.
        for p in [who(0), who(1), at(20), at(21)] {
            let l = &l;
            all.push(s.spawn(move || l.hash_slot(&p).map(drop).is_ok()));
            thread::sleep(Duration::from_millis(30));
        }
        let rested = {
            let l = &l;
            let p = who(2);
            s.spawn(move || {
                let b = Instant::now();
                l.hash_slot(&p).map(|slot| {
                    let w = b.elapsed();
                    drop(slot);
                    w
                })
            })
        };
        thread::sleep(Duration::from_millis(30));
        drop(one);
        let rested = rested.join().unwrap();
        drop(two);
        let others: Vec<bool> = all.into_iter().map(|t| t.join().unwrap()).collect();
        (rested, others)
    });
    let (rested, others) = got;
    assert!(rested.is_ok(), "the rested account got a place");
    assert_eq!(others.iter().filter(|g| !**g).count(), 1, "{others:?}");
}

/// A new account below its share of the places goes before strangers who
/// came first.
#[test]
fn a_sign_up_below_its_share_goes_first() {
    let _alone = alone();
    let l = limits(HashCap::new(2).wait(Duration::from_secs(2)));
    let one = l.hash_slot(&at(1)).unwrap();
    let two = l.hash_slot(&at(2)).unwrap();
    let order = std::sync::Mutex::new(Vec::new());
    thread::scope(|s| {
        for name in ["stranger", "sign-up"] {
            let (l, order) = (&l, &order);
            s.spawn(move || {
                let slot = if name == "sign-up" {
                    l.hash_slot_sign_up()
                } else {
                    l.hash_slot(&at(3))
                };
                if let Ok(slot) = slot {
                    order.lock().unwrap().push(name);
                    thread::sleep(HASH * 3);
                    drop(slot);
                }
            });
            thread::sleep(Duration::from_millis(50));
        }
        drop(one);
        thread::sleep(HASH);
        drop(two);
    });
    let order = order.into_inner().unwrap();
    assert_eq!(order, ["sign-up", "stranger"]);
}

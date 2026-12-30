//! The sign-in limits against guessing from many addresses at once, on a
//! simulated clock: how many guesses one name gets in a day, and how long
//! its owner waits. The numbers in the docs come from this test; run it
//! with `--nocapture` to print the table.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use auth_gate::*;

const PW: &str = "correct horse battery staple";
const NAME: &str = "owner@x.io";
const DAY: u64 = 24 * 3600;

/// Notes when the name comes under pressure, the one thing the attacker
/// could learn by watching which guesses are answered quickly.
#[derive(Default)]
struct Pressure(AtomicBool);

impl SignalSink for Pressure {
    fn signal(&self, s: &Signal) {
        if s.kind == SignalKind::NameUnderPressure {
            self.0.store(true, Ordering::Relaxed);
        }
    }
}

struct Sim {
    gate: AuthGate,
    clock: Arc<ManualClock>,
    pressure: Arc<Pressure>,
    t: u64,
}

impl Sim {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
        let pressure = Arc::new(Pressure::default());
        let gate = AuthGate::builder(GateKeys::derive(&[5; 32]).unwrap())
            .password_policy(PasswordPolicy::insecure_for_tests())
            .clock(clock.clone())
            .signals(pressure.clone())
            .peer_trust(PeerTrust::Real)
            .build()
            .unwrap();
        gate.create_account(NAME, PW, Standing::Active, &[])
            .unwrap();
        Self {
            gate,
            clock,
            pressure,
            t: 0,
        }
    }

    fn tick(&mut self) {
        self.t += 1;
        self.clock.advance(Duration::from_secs(1));
    }

    fn pressed(&self) -> bool {
        self.pressure.0.load(Ordering::Relaxed)
    }

    /// One guess from the attacker's address `i`: true when it was checked.
    fn guess(&self, i: u32) -> bool {
        let p = Presented::new().peer(attacker(i));
        matches!(self.gate.sign_in(NAME, "a guess", &p), SignIn::Failed(f) if f.reason() == FailureReason::WrongPassword)
    }

    fn owner(&self, p: &Presented<'_>) -> bool {
        matches!(self.gate.sign_in(NAME, PW, p), SignIn::Verified(_))
    }
}

/// Address `i` of the attacker, each in its own /24.
fn attacker(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8) + 1))
}

/// The most checked guesses at the name in a day from `n` addresses, each
/// used as fast as the limits allow. Addresses that haven't failed on the
/// name yet go first, while they last.
fn guesses_per_day(n: u32) -> u32 {
    let mut s = Sim::new();
    let policy = *s.gate.throttle_policy();
    let clean_every = policy.clean_every.as_secs();
    let dirty_every = policy.dirty_every.as_secs();
    let mut fresh = 0..n;
    let mut dirty: Vec<(u32, u64)> = Vec::new(); // (address, next try)
    let mut next_fresh: Option<u32> = None;
    let (mut clean_at, mut dirty_at, mut rr) = (0u64, 0u64, 0usize);
    let mut checked = 0;
    while s.t < DAY {
        // An address that hasn't failed here yet.
        if s.t >= clean_at {
            if let Some(i) = next_fresh.take().or_else(|| fresh.next()) {
                if s.guess(i) {
                    checked += 1;
                    dirty.push((i, s.t + 1));
                    clean_at = if s.pressed() { s.t + clean_every } else { s.t };
                } else {
                    next_fresh = Some(i);
                    clean_at = s.t + 1;
                }
            }
        }
        // One that has.
        if s.t >= dirty_at && !dirty.is_empty() {
            let ready = (0..dirty.len())
                .map(|k| (rr + k) % dirty.len())
                .find(|&k| dirty[k].1 <= s.t);
            if let Some(k) = ready {
                rr = k + 1;
                if s.guess(dirty[k].0) {
                    checked += 1;
                    dirty[k].1 = s.t + 1;
                    dirty_at = if s.pressed() { s.t + dirty_every } else { s.t };
                } else {
                    dirty[k].1 = s.t + 60;
                    dirty_at = s.t + 1;
                }
            }
        }
        s.tick();
    }
    checked
}

/// How long the owner waits on a new browser at a new place, when an
/// attacker with `n` addresses spends them all to hold the owner out:
/// enough to put the name under pressure, then each remaining fresh one on
/// the ration the moment it fills, ahead of the owner. The owner tries
/// once a minute. `None`: held out for the whole day. Also checks that the
/// owner at home (an address that signed in before) and on a known browser
/// get straight in all along.
fn owner_waits(n: u32) -> Option<u64> {
    let mut s = Sim::new();
    let home = Presented::new().peer("192.0.2.10".parse().unwrap());
    let SignIn::Verified(v) = s.gate.sign_in(NAME, PW, &home) else {
        panic!()
    };
    let cookie = s.gate.device_token(&v).unwrap();
    let clean_every = s.gate.throttle_policy().clean_every.as_secs();
    let new_place = Presented::new().peer("198.51.100.9".parse().unwrap());
    let home_today = Presented::new().peer("192.0.2.77".parse().unwrap());
    let known = Presented::new()
        .peer("203.0.113.40".parse().unwrap())
        .device(Some(cookie.as_str().as_bytes()));
    // Pressure first, from as few addresses as it takes.
    let mut used = 0;
    while !s.pressed() && used < n {
        for _ in 0..policy_pair(&s) {
            s.guess(used);
        }
        used += 1;
    }
    if !s.pressed() {
        assert!(s.owner(&new_place));
        return Some(0);
    }
    let start = s.t;
    let mut clean_at = s.t;
    while s.t < start + DAY {
        if s.t >= clean_at && used < n {
            // Refused unchecked, an address stays fresh: try it again.
            if s.guess(used) {
                clean_at = s.t + clean_every;
                used += 1;
            } else {
                clean_at = s.t + 1;
            }
        }
        if (s.t - start) % 60 == 0 {
            if s.owner(&new_place) {
                return Some(s.t - start);
            }
            if (s.t - start) % 3600 == 0 {
                assert!(s.owner(&home_today), "home waits at {}", s.t - start);
                assert!(s.owner(&known), "a known browser waits at {}", s.t - start);
            }
        }
        s.tick();
    }
    None
}

/// As [`owner_waits`], but the attacker sends a guess from every one of
/// its `n` addresses within one minute, then keeps sending from each that
/// is still fresh (refused unchecked) the moment the ration fills, always
/// ahead of the owner. The owner arrives when the minute is over and tries
/// once a minute; the wait counts from then.
fn owner_waits_after_burst(n: u32) -> Option<u64> {
    let mut s = Sim::new();
    let home = Presented::new().peer("192.0.2.10".parse().unwrap());
    let SignIn::Verified(v) = s.gate.sign_in(NAME, PW, &home) else {
        panic!()
    };
    let cookie = s.gate.device_token(&v).unwrap();
    let clean_every = s.gate.throttle_policy().clean_every.as_secs();
    let new_place = Presented::new().peer("198.51.100.9".parse().unwrap());
    let home_today = Presented::new().peer("192.0.2.77".parse().unwrap());
    let known = Presented::new()
        .peer("203.0.113.40".parse().unwrap())
        .device(Some(cookie.as_str().as_bytes()));
    let mut fresh: Vec<u32> = Vec::new();
    let mut clean_at = 0;
    for t in 0..DAY {
        if t < 60 {
            // The burst: this second's share of the addresses.
            let from = u32::try_from(u64::from(n) * t / 60).unwrap();
            let to = u32::try_from(u64::from(n) * (t + 1) / 60).unwrap();
            for i in from..to {
                if !s.guess(i) {
                    fresh.push(i);
                }
            }
            if s.pressed() {
                clean_at = t + 1;
            }
        } else if t >= clean_at && !fresh.is_empty() {
            let i = fresh[0];
            if s.guess(i) {
                fresh.remove(0);
                clean_at = t + clean_every;
            } else {
                clean_at = t + 1;
            }
        }
        if t >= 60 && t % 60 == 0 {
            if s.owner(&new_place) {
                return Some(t - 60);
            }
            if t % 3600 == 60 {
                assert!(s.owner(&home_today), "home waits at {t}");
                assert!(s.owner(&known), "a known browser waits at {t}");
            }
        }
        s.tick();
    }
    None
}

fn policy_pair(s: &Sim) -> u32 {
    s.gate.throttle_policy().pair.failures
}

#[test]
fn guessing_from_many_addresses() {
    let mut table = Vec::new();
    for n in [1u32, 10, 100, 1_000, 10_000] {
        let g = guesses_per_day(n);
        let w = owner_waits(n);
        table.push((n, g, w));
    }
    println!("| Addresses | Checked guesses a day | Owner on a new browser, new place |");
    println!("|---|---|---|");
    for (n, g, w) in &table {
        let wait = match w {
            Some(0) => "no wait".to_owned(),
            Some(s) => format!("{} min", s.div_ceil(60)),
            None => "held out all day".to_owned(),
        };
        println!("| {n} | {g} | {wait} |");
    }
    // The bounds the docs promise.
    let policy = ThrottlePolicy::default();
    let cap = (DAY / policy.clean_every.as_secs() + DAY / policy.dirty_every.as_secs()) as u32
        + policy.pressure.failures;
    let row = |n| table.iter().find(|r| r.0 == n).copied().unwrap();
    assert!(row(1).1 <= 40, "one address: {}", row(1).1);
    assert_eq!(row(1).2, Some(0));
    let dirty_cap = (DAY / policy.dirty_every.as_secs()) as u32;
    assert!(
        row(10).1 <= dirty_cap + policy.pressure.failures + 10,
        "ten addresses: {}",
        row(10).1
    );
    assert!(row(10).2.unwrap() <= 5 * 60);
    assert!(row(1_000).2.unwrap() <= 1_000 * policy.clean_every.as_secs() + 60);
    assert!(row(10_000).1 <= cap, "{} over the cap {cap}", row(10_000).1);
    assert_eq!(row(10_000).2, None);

    // Every address at once, in one minute: the worst wait for an owner on
    // a new browser at a new place, with no passkey and no email link.
    println!();
    println!("| Addresses, all in one minute | Owner on a new browser, new place |");
    println!("|---|---|");
    let mut burst = Vec::new();
    for n in [10u32, 100, 1_000] {
        let w = owner_waits_after_burst(n);
        let wait = match w {
            Some(0) => "no wait".to_owned(),
            Some(s) => format!("{} min", s.div_ceil(60)),
            None => "held out all day".to_owned(),
        };
        println!("| {n} | {wait} |");
        burst.push((n, w));
    }
    // About one ration (30 s) per fresh address, never more.
    for (n, w) in burst {
        let most = u64::from(n) * policy.clean_every.as_secs() + 60;
        assert!(
            w.is_some_and(|w| w <= most),
            "{n} addresses: {w:?} over {most} s"
        );
    }
}

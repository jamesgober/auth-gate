//! Password checks that take longer than the wait: a small server whose
//! cores go to a flood, so each check takes seconds instead of a fifth of
//! one. A check is a sleep here. Known browsers in their own lane wait
//! `known_wait` (4 s by default), everybody else `wait`.

use std::{
    net::{IpAddr, Ipv4Addr},
    thread,
    time::{Duration, Instant},
};

use auth_gate::*;

fn limits(cap: HashCap) -> SignInLimits {
    SignInLimits::builder(GateKeys::derive(&[12; 32]).unwrap())
        .peer_trust(PeerTrust::Real)
        .hash_cap(cap)
        .build()
        .unwrap()
}

fn at(i: u32) -> Presented<'static> {
    Presented::new().peer(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)))
}

fn known_at(i: u32, cookie: &str) -> Presented<'_> {
    at(i).device(Some(cookie.as_bytes()))
}

fn cookie(l: &SignInLimits, account: u128) -> String {
    l.password_set(
        UserId::from_u128(account),
        None,
        &Credential::from_version(&1u64.to_be_bytes()),
        &at(900_000),
    )
    .unwrap()
    .as_str()
    .to_owned()
}

fn until(t0: Instant, ms: u64) {
    let t = t0 + Duration::from_millis(ms);
    let now = Instant::now();
    if t > now {
        thread::sleep(t - now);
    }
}

/// Holds places from `t0`: each `(address, from ms, for ms)`.
fn holders<'s, 'e>(
    s: &'s thread::Scope<'s, 'e>,
    l: &'e SignInLimits,
    t0: Instant,
    holds: &[(u32, u64, u64)],
) {
    for &(i, from, hold) in holds {
        s.spawn(move || {
            until(t0, from);
            let slot = l.hash_slot(&at(i)).unwrap();
            thread::sleep(Duration::from_millis(hold));
            drop(slot);
        });
    }
}

#[test]
fn a_known_browser_gets_in_when_checks_take_longer_than_the_wait() {
    let l = limits(HashCap::new(2).wait(Duration::from_secs(1)));
    let known = cookie(&l, 1);
    let t0 = Instant::now();
    thread::scope(|s| {
        holders(s, &l, t0, &[(10, 0, 1500), (11, 0, 1500)]);
        until(t0, 100);
        let start = Instant::now();
        let slot = l.hash_slot(&known_at(20, &known));
        assert!(
            slot.is_ok(),
            "a known browser waited {:?} while both places were held 1.5 s, and was told Busy",
            start.elapsed()
        );
    });
}

#[test]
fn a_stranger_still_waits_only_the_wait() {
    let l = limits(HashCap::new(2).wait(Duration::from_millis(300)));
    let t0 = Instant::now();
    thread::scope(|s| {
        holders(s, &l, t0, &[(10, 0, 1000), (11, 0, 1000)]);
        until(t0, 100);
        let start = Instant::now();
        assert!(l.hash_slot(&at(20)).is_err(), "both places held: Busy");
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_millis(300) && waited < Duration::from_millis(700),
            "a stranger waited {waited:?}"
        );
    });
}

#[test]
fn a_known_browser_past_the_known_lane_waits_only_the_wait() {
    let l = limits(HashCap::new(2).wait(Duration::from_millis(300)));
    // Two rested accounts from one address fill its share of the known lane
    // (2 seats with the default line); a third from there waits in the
    // other lane, as a stranger of that address, for the plain wait.
    let cookies: Vec<String> = (1..=3).map(|a| cookie(&l, a)).collect();
    let t0 = Instant::now();
    thread::scope(|s| {
        holders(s, &l, t0, &[(10, 0, 1500), (11, 0, 1500)]);
        for c in &cookies[..2] {
            let l = &l;
            s.spawn(move || {
                until(t0, 100);
                drop(l.hash_slot(&known_at(40, c)));
            });
        }
        until(t0, 200);
        let start = Instant::now();
        assert!(l.hash_slot(&known_at(40, &cookies[2])).is_err(), "Busy");
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_millis(300) && waited < Duration::from_millis(700),
            "past the known lane it waited {waited:?}, not the plain wait"
        );
    });
}

#[test]
fn blocking_still_answers_at_once() {
    let l = limits(HashCap::blocking());
    let known = cookie(&l, 1);
    let one = l.hash_slot(&at(10)).unwrap();
    let kept = l.hash_slot(&known_at(11, &known)).unwrap();
    let start = Instant::now();
    assert!(l.hash_slot(&known_at(12, &known)).is_err());
    assert!(l.hash_slot(&at(13)).is_err());
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "{:?}",
        start.elapsed()
    );
    drop((one, kept));
}

/// Checks that were fast and turn slow, as when a flood starts: a known
/// browser still gets in.
#[test]
fn fast_checks_then_slow_ones() {
    let l = limits(HashCap::new(2));
    let known = cookie(&l, 1);
    for i in 0..20 {
        let slot = l.hash_slot(&at(100 + i)).unwrap();
        thread::sleep(Duration::from_millis(20));
        drop(slot);
    }
    let t0 = Instant::now();
    thread::scope(|s| {
        holders(s, &l, t0, &[(10, 0, 2500), (11, 0, 2500)]);
        until(t0, 100);
        assert!(
            l.hash_slot(&known_at(20, &known)).is_ok(),
            "fast checks, then slow: the known browser was told Busy"
        );
    });
}

/// One unlucky moment: a known browser that signed in lately tries while
/// both places are held longer than the strangers' wait. It waits in the
/// known lane and gets in, instead of using its last first place on a
/// `Busy` and waiting as a stranger next time.
#[test]
fn one_unlucky_moment_leaves_a_known_browser_in() {
    let l = limits(HashCap::new(2).wait(Duration::from_millis(300)));
    let known = cookie(&l, 2);
    // Signed in once before: one of the account's two first places used.
    drop(l.hash_slot(&known_at(30, &known)).unwrap());
    let t0 = Instant::now();
    thread::scope(|s| {
        holders(s, &l, t0, &[(10, 0, 800), (11, 0, 800)]);
        until(t0, 50);
        let start = Instant::now();
        let slot = l.hash_slot(&known_at(30, &known));
        let waited = start.elapsed();
        assert!(
            slot.is_ok(),
            "both places held 800 ms: Busy after {waited:?}"
        );
        assert!(waited > Duration::from_millis(300), "{waited:?}");
    });
}

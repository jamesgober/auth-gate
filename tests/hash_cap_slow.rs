//! Password checks that take longer than the wait: a small server whose
//! cores go to a flood, so each check takes seconds instead of a fifth of
//! one. A check is a sleep here.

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

#[test]
fn a_known_browser_gets_in_when_checks_take_longer_than_the_wait() {
    let check = Duration::from_millis(1500);
    let l = limits(HashCap::new(2).wait(Duration::from_secs(1)));
    let known = cookie(&l, 1);
    // One check of this length first, so the cap has seen how long they take.
    let first = l.hash_slot(&at(5)).unwrap();
    thread::sleep(check);
    drop(first);
    thread::scope(|s| {
        for i in 0..2 {
            let l = &l;
            s.spawn(move || {
                let slot = l.hash_slot(&at(10 + i)).unwrap();
                thread::sleep(check);
                drop(slot);
            });
        }
        thread::sleep(Duration::from_millis(100));
        let start = Instant::now();
        let p = at(20).device(Some(known.as_bytes()));
        let slot = l.hash_slot(&p);
        assert!(
            slot.is_ok(),
            "a known browser waited {:?} while both places were held {check:?}, and was told Busy",
            start.elapsed()
        );
    });
}

fn until(t0: Instant, ms: u64) {
    let t = t0 + Duration::from_millis(ms);
    let now = Instant::now();
    if t > now {
        thread::sleep(t - now);
    }
}

#[test]
fn one_unlucky_busy_leaves_a_known_browser_known() {
    let l = limits(HashCap::new(2).wait(Duration::from_millis(300)));
    let known = cookie(&l, 2);
    let mine = at(30).device(Some(known.as_bytes()));
    // Signed in once before: one of the account's two first places used.
    drop(l.hash_slot(&mine).unwrap());
    let t0 = Instant::now();
    thread::scope(|s| {
        let l = &l;
        // Both places held 800 ms, then again, one freed at 1,100 ms and
        // the other at 1,450 ms.
        for (i, from, hold) in [(10, 0, 800), (11, 0, 800), (20, 850, 250), (21, 850, 600)] {
            s.spawn(move || {
                until(t0, from);
                let slot = l.hash_slot(&at(i)).unwrap();
                thread::sleep(Duration::from_millis(hold));
                drop(slot);
            });
        }
        // Somebody new comes at 900 ms and waits until 1,200 ms; a place it
        // gets it holds for half a second.
        let new_one = s.spawn(move || {
            until(t0, 900);
            let r = l.hash_slot(&at(12));
            if r.is_ok() {
                thread::sleep(Duration::from_millis(500));
            }
            r.is_ok()
        });
        // The known browser tries at 50 ms while both places are held, and
        // its wait runs out.
        until(t0, 50);
        assert!(l.hash_slot(&mine).is_err(), "both places held: Busy");
        // It tries again at 950 ms, before the place freed at 1,100 ms: as a
        // known browser it goes before somebody new.
        until(t0, 950);
        let again = l.hash_slot(&mine).is_ok();
        let new_one = new_one.join().unwrap();
        assert!(
            again,
            "after one Busy the known browser waited like a stranger: the place went to somebody new ({new_one})"
        );
    });
}

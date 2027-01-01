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

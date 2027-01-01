//! `refuse_early`: a sign-in refused before its body is read, only when
//! somebody new would be refused too.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::mpsc,
    thread,
    time::Duration,
};

use auth_gate::*;

fn limits(cap: HashCap) -> SignInLimits {
    SignInLimits::builder(GateKeys::derive(&[13; 32]).unwrap())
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

/// Two places, a line of two in each lane, a long wait.
fn small() -> SignInLimits {
    limits(HashCap::new(2).line(2).wait(Duration::from_secs(5)))
}

/// Holds both places and fills the other lane with waiters from
/// `waiters`, then runs `f`, then lets everybody go.
fn full_with(l: &SignInLimits, waiters: &[u32], f: impl FnOnce()) {
    let a = l.hash_slot(&at(1)).unwrap();
    let b = l.hash_slot(&at(2)).unwrap();
    thread::scope(|s| {
        let (tx, rx) = mpsc::channel();
        for &i in waiters {
            let tx = tx.clone();
            s.spawn(move || {
                tx.send(()).unwrap();
                drop(l.hash_slot(&at(i)));
            });
        }
        for _ in waiters {
            rx.recv().unwrap();
        }
        // In line by now: each sent before it asked, and asking takes
        // microseconds.
        thread::sleep(Duration::from_millis(200));
        f();
        drop((a, b));
    });
}

#[test]
fn nobody_is_refused_early_while_there_is_room() {
    let l = small();
    assert_eq!(l.refuse_early(&at(5)), None);
    let a = l.hash_slot(&at(1)).unwrap();
    assert_eq!(l.refuse_early(&at(5)), None, "one place free");
    let b = l.hash_slot(&at(2)).unwrap();
    assert_eq!(l.refuse_early(&at(5)), None, "a seat in line");
    drop((a, b));
}

#[test]
fn a_full_line_of_new_addresses_refuses_early() {
    let l = small();
    full_with(&l, &[3, 4], || {
        let pause = l.refuse_early(&at(5)).expect("refused early");
        assert!(
            (Duration::from_secs(2)..=Duration::from_secs(3)).contains(&pause),
            "{pause:?}"
        );
    });
}

#[test]
fn a_known_browser_is_never_refused_early() {
    let l = small();
    let known = cookie(&l, 7);
    full_with(&l, &[3, 4], || {
        assert_eq!(l.refuse_early(&at(5).device(Some(known.as_bytes()))), None);
        assert!(l.refuse_early(&at(5)).is_some());
    });
}

#[test]
fn a_waiter_somebody_new_could_push_out_keeps_the_front_open() {
    let l = small();
    // Address 3 asks, then waits: it ranks as having asked, so somebody
    // new would push it out and take its seat.
    drop(l.hash_slot(&at(3)).unwrap());
    full_with(&l, &[3, 4], || {
        assert_eq!(l.refuse_early(&at(5)), None);
    });
}

#[test]
fn a_refusal_early_counts_as_having_asked() {
    let l = small();
    full_with(&l, &[3, 4], || {
        assert!(l.refuse_early(&at(5)).is_some());
    });
    // Both waiters are in by now and gone. Address 5 asked a moment ago,
    // so a waiter from there is one somebody new may push out.
    let a = l.hash_slot(&at(1)).unwrap();
    let b = l.hash_slot(&at(2)).unwrap();
    thread::scope(|s| {
        let (tx, rx) = mpsc::channel();
        for i in [5, 6] {
            let tx = tx.clone();
            let l = &l;
            s.spawn(move || {
                tx.send(()).unwrap();
                drop(l.hash_slot(&at(i)));
            });
        }
        rx.recv().unwrap();
        rx.recv().unwrap();
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            l.refuse_early(&at(7)),
            None,
            "the waiter from address 5 ranks as having asked"
        );
        drop((a, b));
    });
}

#[test]
fn blocking_refuses_early_when_no_open_place_is_left() {
    let l = limits(HashCap::blocking());
    let known = cookie(&l, 7);
    let a = l.hash_slot(&at(1)).unwrap();
    // The other place is kept for known browsers.
    assert!(l.refuse_early(&at(5)).is_some());
    assert_eq!(l.refuse_early(&at(5).device(Some(known.as_bytes()))), None);
    drop(a);
    assert_eq!(l.refuse_early(&at(5)), None);
}

#[test]
fn no_cap_never_refuses_early() {
    let l = limits(HashCap::none());
    let _held: Vec<_> = (1..50).map(|i| l.hash_slot(&at(i)).unwrap()).collect();
    assert_eq!(l.refuse_early(&at(99)), None);
}

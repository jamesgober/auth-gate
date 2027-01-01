//! Sign-in limits: guessing stays expensive, and nobody can shut a person
//! out of their own account.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Barrier,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use auth_gate::*;

const PW: &str = "correct horse battery staple";

struct World {
    gate: AuthGate,
    clock: Arc<ManualClock>,
    signals: Arc<MemorySignals>,
}

fn world_with(trust: PeerTrust, store: Arc<dyn ThrottleStore>) -> World {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let signals = Arc::new(MemorySignals::new(100_000));
    let gate = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .signals(signals.clone())
        .peer_trust(trust)
        .throttle_store(store)
        // These tests send many tries at once from one address; the hash
        // cap has tests of its own.
        .hash_cap(HashCap::none())
        .build()
        .unwrap();
    World {
        gate,
        clock,
        signals,
    }
}

fn world() -> World {
    world_with(PeerTrust::Real, Arc::new(MemoryThrottle::new()))
}

fn from(ip: &str) -> Presented<'static> {
    Presented::new().peer(ip.parse().unwrap())
}

/// The `i`th address of a crowd, each in its own /24.
fn crowd(i: u32) -> Presented<'static> {
    Presented::new().peer(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8) + 1)))
}

fn reason(out: SignIn) -> Option<FailureReason> {
    match out {
        SignIn::Failed(f) => Some(f.reason()),
        _ => None,
    }
}

fn account(w: &World, who: &str) -> UserId {
    w.gate
        .create_account(who, PW, Standing::Active, &[])
        .unwrap()
}

#[test]
fn one_stranger_never_holds_the_owner_out() {
    let w = world();
    account(&w, "a@x.io");
    for _ in 0..200 {
        let _ = w.gate.sign_in("a@x.io", "guess", &from("203.0.113.66"));
    }
    // The pair paused after a few; the name never came under pressure.
    assert!(w.signals.kinds().contains(&SignalKind::SourcePaused));
    assert!(!w.signals.kinds().contains(&SignalKind::NameUnderPressure));
    let out = w.gate.sign_in("a@x.io", PW, &from("198.51.100.1"));
    assert!(matches!(out, SignIn::Verified(_)), "{out:?}");
}

#[test]
fn a_pair_pause_does_not_double() {
    let w = world();
    account(&w, "a@x.io");
    let stranger = from("203.0.113.66");
    let fails = |n: usize| {
        (0..n)
            .map(|_| reason(w.gate.sign_in("a@x.io", "guess", &stranger)))
            .collect::<Vec<_>>()
    };
    let mut first = fails(6);
    assert_eq!(first.pop(), Some(Some(FailureReason::Throttled)));
    assert!(
        first
            .iter()
            .all(|r| *r == Some(FailureReason::WrongPassword))
    );
    // Even the right password waits while the pair is paused.
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &stranger)),
        Some(FailureReason::Throttled)
    );
    w.clock.advance(Duration::from_secs(15 * 60));
    let mut second = fails(6);
    assert_eq!(second.pop(), Some(Some(FailureReason::Throttled)));
    // The second pause is 15 minutes too: the pair's day limit bounds it.
    w.clock.advance(Duration::from_secs(14 * 60));
    assert_eq!(fails(1), [Some(FailureReason::Throttled)]);
    w.clock.advance(Duration::from_secs(60));
    assert_eq!(fails(1), [Some(FailureReason::WrongPassword)]);
}

#[test]
fn a_right_password_never_clears_the_address_count() {
    let w = world();
    account(&w, "mine@x.io");
    let stranger = from("203.0.113.66");
    let limit = w.gate.throttle_policy().address.failures;
    // Wrong passwords for many names, and every so often a right one for
    // an account of the stranger's own.
    let mut checked = 0;
    for i in 0..limit * 2 {
        if i % 10 == 9 {
            let _ = w.gate.sign_in("mine@x.io", PW, &stranger);
        }
        let name = format!("victim{i}@x.io");
        if reason(w.gate.sign_in(&name, "guess", &stranger)) == Some(FailureReason::UnknownAccount)
        {
            checked += 1;
        }
    }
    assert_eq!(checked, limit, "the address count kept every failure");
    // Another account from that address is refused. The stranger's own
    // account remembers the address, which has its own allowance.
    account(&w, "other@x.io");
    assert_eq!(
        reason(w.gate.sign_in("other@x.io", PW, &stranger)),
        Some(FailureReason::Throttled)
    );
    assert_eq!(reason(w.gate.sign_in("mine@x.io", PW, &stranger)), None);
}

#[test]
fn an_office_signs_in_together_behind_one_address() {
    let w = world();
    let names: Vec<String> = (0..50).map(|i| format!("staff{i}@x.io")).collect();
    for n in &names {
        account(&w, n);
    }
    let office = from("192.0.2.10");
    for _round in 0..3 {
        let start = Barrier::new(names.len());
        let ok = AtomicU32::new(0);
        std::thread::scope(|s| {
            for n in &names {
                let (gate, start, ok, office) = (&w.gate, &start, &ok, &office);
                s.spawn(move || {
                    start.wait();
                    if matches!(gate.sign_in(n, PW, office), SignIn::Verified(_)) {
                        ok.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(ok.load(Ordering::SeqCst), 50);
    }
    assert!(!w.signals.kinds().contains(&SignalKind::SourcePaused));
}

#[test]
fn wrong_passwords_sent_together_never_pass_the_address_limit() {
    let w = world();
    let stranger = from("203.0.113.66");
    let limit = w.gate.throttle_policy().address.failures;
    let threads = 80;
    let start = Barrier::new(threads);
    let checked = AtomicU32::new(0);
    std::thread::scope(|s| {
        for i in 0..threads {
            let (gate, start, checked, stranger) = (&w.gate, &start, &checked, &stranger);
            s.spawn(move || {
                start.wait();
                let name = format!("n{i}@x.io");
                if reason(gate.sign_in(&name, "guess", stranger))
                    == Some(FailureReason::UnknownAccount)
                {
                    checked.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(checked.load(Ordering::SeqCst), limit);
}

#[test]
fn every_refusal_reads_the_same_even_for_a_right_password() {
    let w = world();
    account(&w, "a@x.io");
    let stranger = from("203.0.113.66");
    for _ in 0..5 {
        let _ = w.gate.sign_in("a@x.io", "guess", &stranger);
    }
    let SignIn::Failed(refused) = w.gate.sign_in("a@x.io", PW, &stranger) else {
        panic!()
    };
    assert_eq!(refused.reason(), FailureReason::Throttled);
    let SignIn::Failed(wrong) = w.gate.sign_in("a@x.io", "guess", &from("198.51.100.1")) else {
        panic!()
    };
    let SignIn::Failed(nobody) = w
        .gate
        .sign_in("nobody@x.io", "guess", &from("198.51.100.1"))
    else {
        panic!()
    };
    assert_eq!(refused.message(), wrong.message());
    assert_eq!(refused.message(), nobody.message());
    assert_eq!(refused.message(), FAILURE_MESSAGE);
    assert!(FAILURE_MESSAGE.contains("browser you've signed in with before"));
}

#[test]
fn under_pressure_addresses_that_never_failed_go_first() {
    let w = world();
    account(&w, "a@x.io");
    // A crowd, three wrong passwords each (the third marks the address as
    // having failed here): the name comes under pressure.
    let pressure = w.gate.throttle_policy().pressure.failures;
    let after = w.gate.throttle_policy().failed_after;
    for _ in 0..after {
        for i in 0..pressure + 1 {
            let _ = w.gate.sign_in("a@x.io", "guess", &crowd(i));
            w.clock.advance(Duration::from_secs(31));
        }
    }
    assert!(w.signals.kinds().contains(&SignalKind::NameUnderPressure));
    w.clock.advance(Duration::from_secs(31));
    // Every address that failed here keeps trying: they share one slower
    // ration, so at most one of them is checked.
    let checked = (0..=pressure)
        .filter(|&i| {
            reason(w.gate.sign_in("a@x.io", "guess", &crowd(i)))
                == Some(FailureReason::WrongPassword)
        })
        .count();
    assert_eq!(checked, 1);
    // The owner, from an address that never failed, still gets in.
    let out = w.gate.sign_in("a@x.io", PW, &from("198.51.100.1"));
    assert!(matches!(out, SignIn::Verified(_)), "{out:?}");
}

#[test]
fn an_address_that_signed_in_before_skips_the_ration() {
    let w = world();
    account(&w, "a@x.io");
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &from("198.51.100.5")),
        SignIn::Verified(_)
    ));
    let pressure = w.gate.throttle_policy().pressure.failures;
    for i in 0..pressure + 1 {
        let _ = w.gate.sign_in("a@x.io", "guess", &crowd(i));
    }
    // Fresh addresses take the clean ration as fast as it fills.
    for i in 100..110 {
        let _ = w.gate.sign_in("a@x.io", "guess", &crowd(i));
    }
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &from("192.0.2.200"))),
        Some(FailureReason::Throttled),
        "a new place waits"
    );
    // Home is a new address in the same /24 today, on a new browser.
    let out = w.gate.sign_in("a@x.io", PW, &from("198.51.100.77"));
    assert!(matches!(out, SignIn::Verified(_)), "{out:?}");
}

#[test]
fn ipv6_counts_the_48_too() {
    let w = world();
    account(&w, "a@x.io");
    let wide = w.gate.throttle_policy().pair_wide.failures;
    let mut refused_at = None;
    for i in 0..wide + 5 {
        let ip = format!("2001:db8:7:{i:x}::1");
        if reason(w.gate.sign_in("a@x.io", "guess", &from(&ip))) == Some(FailureReason::Throttled) {
            refused_at = Some(i);
            break;
        }
    }
    assert_eq!(refused_at, Some(wide), "a /64 each, one /48");
    // Another /48 is somebody else.
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", "guess", &from("2001:db8:8::1"))),
        Some(FailureReason::WrongPassword)
    );
}

#[test]
fn a_known_browser_has_its_own_allowance_and_then_signs_in_the_normal_way() {
    let w = world();
    account(&w, "a@x.io");
    let SignIn::Verified(v) = w.gate.sign_in("a@x.io", PW, &from("198.51.100.1")) else {
        panic!()
    };
    let cookie = w.gate.device_token(&v).unwrap();
    let thief = from("203.0.113.66").device(Some(cookie.as_str().as_bytes()));
    let allowance = w.gate.throttle_policy().device.failures;
    for _ in 0..allowance {
        assert_eq!(
            reason(w.gate.sign_in("a@x.io", "guess", &thief)),
            Some(FailureReason::WrongPassword)
        );
    }
    // Past it: paused, and the browser falls back to the normal way, where
    // the pair's own count applies.
    let next = reason(w.gate.sign_in("a@x.io", "guess", &thief));
    assert_eq!(next, Some(FailureReason::WrongPassword));
    assert!(w.signals.kinds().contains(&SignalKind::DevicePaused));
    let owner = from("192.0.2.40").device(Some(cookie.as_str().as_bytes()));
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &owner),
        SignIn::Verified(_)
    ));
}

#[test]
fn a_known_browser_gets_in_while_a_crowd_presses_the_name() {
    let w = world_with(PeerTrust::Unknown, Arc::new(MemoryThrottle::new()));
    account(&w, "a@x.io");
    let SignIn::Verified(v) = w.gate.sign_in("a@x.io", PW, &Presented::new()) else {
        panic!()
    };
    let cookie = w.gate.device_token(&v).unwrap();
    for _ in 0..500 {
        let _ = w.gate.sign_in("a@x.io", "guess", &Presented::new());
    }
    // Without a trusted address there's one ration, and the stranger took
    // its place: a new browser waits.
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &Presented::new())),
        Some(FailureReason::Throttled)
    );
    let known = Presented::new().device(Some(cookie.as_str().as_bytes()));
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &known),
        SignIn::Verified(_)
    ));
}

#[test]
fn a_cookie_is_void_after_a_password_change_and_for_other_accounts() {
    let w = world_with(PeerTrust::Unknown, Arc::new(MemoryThrottle::new()));
    let user = account(&w, "a@x.io");
    account(&w, "b@x.io");
    let SignIn::Verified(v) = w.gate.sign_in("a@x.io", PW, &Presented::new()) else {
        panic!()
    };
    let cookie = w.gate.device_token(&v).unwrap();
    let mut forged = cookie.as_str().as_bytes().to_vec();
    forged[10] ^= 1;
    let press = |who: &str| {
        for _ in 0..30 {
            let _ = w.gate.sign_in(who, "guess", &Presented::new());
        }
    };
    let with = |c: &[u8], who: &str, pw: &str| {
        reason(w.gate.sign_in(who, pw, &Presented::new().device(Some(c))))
    };
    press("b@x.io");
    assert_eq!(
        with(cookie.as_str().as_bytes(), "b@x.io", PW),
        Some(FailureReason::Throttled),
        "another account's cookie gives nothing"
    );
    press("a@x.io");
    assert_eq!(with(&forged, "a@x.io", PW), Some(FailureReason::Throttled));
    assert_eq!(with(cookie.as_str().as_bytes(), "a@x.io", PW), None);
    w.gate
        .change_password(user, "a brand new passphrase", &Presented::new())
        .unwrap();
    assert_eq!(
        with(
            cookie.as_str().as_bytes(),
            "a@x.io",
            "a brand new passphrase"
        ),
        Some(FailureReason::Throttled),
        "void after the password changed"
    );
}

/// A throttle store that cannot answer.
struct Down;

impl ThrottleStore for Down {
    fn take(&self, _: &ThrottleKey, _: UnixTime, _: Duration, _: u32) -> Result<Take, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn give_back(&self, _: &ThrottleKey, _: Place) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn settle(&self, _: &ThrottleKey, _: Place) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn draw(&self, _: &ThrottleKey, _: UnixTime, _: Duration) -> Result<bool, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn refund(&self, _: &ThrottleKey, _: Duration) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn pause(&self, _: &ThrottleKey, _: UnixTime, _: &Backoff) -> Result<UnixTime, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn paused_until(&self, _: &ThrottleKey, _: UnixTime) -> Result<Option<UnixTime>, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn mark(&self, _: &ThrottleKey, _: UnixTime, _: UnixTime) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn marked(&self, _: &ThrottleKey, _: UnixTime) -> Result<bool, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn remember(
        &self,
        _: &ThrottleKey,
        _: &[u8; 32],
        _: UnixTime,
        _: UnixTime,
        _: u32,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn remembers(&self, _: &ThrottleKey, _: &[u8; 32], _: UnixTime) -> Result<bool, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn clear(&self, _: &ThrottleKey) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn purge(&self, _: UnixTime) -> usize {
        0
    }
}

#[test]
fn when_the_store_is_down_sign_in_waits_and_signed_in_people_go_on() {
    let ok = world();
    account(&ok, "a@x.io");
    let SignIn::Verified(v) = ok.gate.sign_in("a@x.io", PW, &from("198.51.100.1")) else {
        panic!()
    };
    let token = ok
        .gate
        .issue(v, Payload::EMPTY, &from("198.51.100.1"))
        .unwrap();
    // The same accounts and sessions, with the limits' store gone.
    let down = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(ok.clock.clone())
        .identities(ok.gate.identities().clone())
        .sessions(ok.gate.sessions().clone())
        .peer_trust(PeerTrust::Real)
        .throttle_store(Arc::new(Down))
        .build()
        .unwrap();
    assert_eq!(
        reason(down.sign_in("a@x.io", PW, &from("198.51.100.1"))),
        Some(FailureReason::Unavailable)
    );
    let visit = from("198.51.100.1").token(Some(token.token.as_str().as_bytes()));
    assert!(matches!(
        down.authenticate(&visit),
        Authentication::Member(_)
    ));
}

#[test]
fn nearly_every_request_from_one_address_raises_a_signal() {
    let w = world();
    for i in 0..120 {
        let _ = w
            .gate
            .sign_in(&format!("n{i}@x.io"), "guess", &from("10.9.9.9"));
        w.clock.advance(Duration::from_secs(1));
    }
    assert!(w.signals.kinds().contains(&SignalKind::AddressShared));
}

/// Wrong passwords from fresh addresses until the name is under pressure
/// and the clean ration is spent.
fn press(w: &World, who: &str, from_crowd: u32) {
    let pressure = w.gate.throttle_policy().pressure.failures;
    for i in 0..pressure + 10 {
        let _ = w.gate.sign_in(who, "guess", &crowd(from_crowd + i));
    }
}

#[test]
fn a_known_address_has_a_small_budget_then_waits_with_the_others() {
    let w = world();
    account(&w, "a@x.io");
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &from("198.51.100.5")),
        SignIn::Verified(_)
    ));
    press(&w, "a@x.io", 0);
    // Strangers behind the same /24 (a mobile network, an office) spend
    // its budget with wrong passwords, each from its own address.
    let budget = w.gate.throttle_policy().known_address.failures;
    for i in 0..budget {
        assert_eq!(
            reason(
                w.gate
                    .sign_in("a@x.io", "guess", &from(&format!("198.51.100.{}", 100 + i)))
            ),
            Some(FailureReason::WrongPassword),
            "checked inside the budget"
        );
    }
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &from("198.51.100.200"))),
        Some(FailureReason::Throttled),
        "past the budget the known address waits like any other"
    );
}

#[test]
fn a_right_password_alone_never_makes_an_address_known() {
    let w = world();
    let user = account(&w, "a@x.io");
    let secret = w.gate.enroll_totp(user).unwrap();
    let code = totp_now(&secret, w.clock.now()).unwrap();
    assert!(w.gate.confirm_totp(user, &code).unwrap());
    w.clock.advance(Duration::from_secs(30));
    // The password from 198.51.100.0/24, the code step never finished.
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &from("198.51.100.5")),
        SignIn::NeedsSecondFactor(_)
    ));
    // The whole sign-in from 192.0.2.0/24.
    let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &from("192.0.2.5")) else {
        panic!()
    };
    let code = totp_now(&secret, w.clock.now()).unwrap();
    assert!(matches!(
        w.gate
            .second_factor(&c.to_text(), &code, &from("192.0.2.5")),
        SignIn::Verified(_)
    ));
    w.clock.advance(Duration::from_secs(31));
    press(&w, "a@x.io", 0);
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &from("198.51.100.6"))),
        Some(FailureReason::Throttled),
        "a password without its code is not a complete sign-in"
    );
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &from("192.0.2.6")),
        SignIn::NeedsSecondFactor(_)
    ));
}

#[test]
fn an_account_remembers_its_last_five_addresses() {
    let w = world();
    account(&w, "a@x.io");
    let most = w.gate.throttle_policy().known_addresses;
    for i in 0..=most {
        assert!(matches!(
            w.gate
                .sign_in("a@x.io", PW, &from(&format!("192.0.{}.1", 10 + i))),
            SignIn::Verified(_)
        ));
        w.clock.advance(Duration::from_secs(60));
    }
    press(&w, "a@x.io", 0);
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &from("192.0.10.2"))),
        Some(FailureReason::Throttled),
        "the oldest was forgotten"
    );
    for i in 1..=most {
        let out = w
            .gate
            .sign_in("a@x.io", PW, &from(&format!("192.0.{}.2", 10 + i)));
        assert!(matches!(out, SignIn::Verified(_)), "{i}: {out:?}");
    }
}

#[test]
fn known_addresses_go_at_a_password_change_after_90_days_and_on_request() {
    let check = |w: &World, ip: &str, pw: &str| reason(w.gate.sign_in("a@x.io", pw, &from(ip)));
    let new_pw = "a brand new passphrase";

    // A password change.
    let w = world();
    let user = account(&w, "a@x.io");
    assert_eq!(check(&w, "198.51.100.5", PW), None);
    w.gate
        .change_password(user, new_pw, &Presented::new())
        .unwrap();
    press(&w, "a@x.io", 0);
    assert_eq!(
        check(&w, "198.51.100.6", new_pw),
        Some(FailureReason::Throttled)
    );

    // 90 days.
    let w = world();
    account(&w, "a@x.io");
    assert_eq!(check(&w, "198.51.100.5", PW), None);
    w.clock
        .advance(w.gate.throttle_policy().remember_address + Duration::from_secs(1));
    press(&w, "a@x.io", 0);
    assert_eq!(
        check(&w, "198.51.100.6", PW),
        Some(FailureReason::Throttled)
    );

    // The account deleted: the program forgets them.
    let w = world();
    let user = account(&w, "a@x.io");
    assert_eq!(check(&w, "198.51.100.5", PW), None);
    w.gate.forget_known_addresses(user).unwrap();
    press(&w, "a@x.io", 0);
    assert_eq!(
        check(&w, "198.51.100.6", PW),
        Some(FailureReason::Throttled)
    );
}

#[test]
fn with_unknown_trust_no_address_is_remembered() {
    let w = world_with(PeerTrust::Unknown, Arc::new(MemoryThrottle::new()));
    account(&w, "a@x.io");
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &from("198.51.100.5")),
        SignIn::Verified(_)
    ));
    for _ in 0..40 {
        let _ = w.gate.sign_in("a@x.io", "guess", &from("203.0.113.9"));
    }
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &from("198.51.100.5"))),
        Some(FailureReason::Throttled)
    );
}

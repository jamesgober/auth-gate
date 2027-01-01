//! The sign-in limits at their edges: a full store, people signing in
//! together, a clock that jumped, the owner during an attack, and stores
//! that fail halfway.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Barrier, Mutex,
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

fn world_on(trust: PeerTrust, store: Arc<dyn ThrottleStore>) -> World {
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
    world_on(PeerTrust::Real, Arc::new(MemoryThrottle::new()))
}

fn from(ip: &str) -> Presented<'static> {
    Presented::new().peer(ip.parse().unwrap())
}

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

fn press(w: &World, who: &str, at: u32) {
    for i in 0..30 {
        let _ = w.gate.sign_in(who, "guess", &crowd(at + i));
    }
}

fn with_totp(w: &World, user: UserId) -> TotpSecret {
    let secret = w.gate.enroll_totp(user).unwrap();
    let code = totp_now(&secret, w.clock.now()).unwrap();
    assert!(w.gate.confirm_totp(user, &code).unwrap());
    w.clock.advance(Duration::from_secs(60));
    secret
}

// ---------------------------------------------------------- the store

/// Fill the store the way a site with that many people does: each complete
/// sign-in leaves one remembered-address list for 90 days. The same lists
/// go into the accounts' own pool too, as a store that kept them there
/// would, to show that long-lived keys never push out a running count.
fn many_people(store: &MemoryThrottle, n: u32, at: UnixTime) {
    for pool in [Pool::Homes, Pool::Accounts] {
        for i in 0..n {
            let mut d = [0u8; 32];
            d[..4].copy_from_slice(&i.to_be_bytes());
            d[4] = 0xee;
            let k = ThrottleKey::new(ThrottleKind::KnownAddress, pool, d);
            store
                .remember(&k, &[1; 32], at, at + Duration::from_secs(90 * 86_400), 5)
                .unwrap();
        }
    }
}

/// Codes checked in one hour by somebody who has the password.
fn codes_checked(w: &World, prompts: u32) -> u32 {
    let mut checked = 0;
    for p in 0..prompts {
        let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &from("203.0.113.66"))
        else {
            continue;
        };
        for i in 0..3 {
            let code = format!("{:06}", p * 3 + i);
            if reason(
                w.gate
                    .second_factor(&c.to_text(), &code, &from("203.0.113.66")),
            ) == Some(FailureReason::WrongCode)
            {
                checked += 1;
            }
        }
    }
    checked
}

#[test]
fn a_big_site_keeps_the_code_limit() {
    let store = Arc::new(MemoryThrottle::new());
    let w = world_on(PeerTrust::Real, store.clone());
    let user = account(&w, "a@x.io");
    let _secret = with_totp(&w, user);
    many_people(&store, 100_000, w.clock.now());
    let n = codes_checked(&w, 100);
    println!("codes checked in one moment on a full pool: {n}");
    assert!(n <= 10, "{n} codes checked, limit 10");
}

#[test]
fn a_small_site_keeps_the_code_limit() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _secret = with_totp(&w, user);
    assert_eq!(codes_checked(&w, 100), 10);
}

#[test]
fn a_big_site_keeps_the_name_ration() {
    let store = Arc::new(MemoryThrottle::new());
    let w = world_on(PeerTrust::Real, store.clone());
    account(&w, "a@x.io");
    many_people(&store, 100_000, w.clock.now());
    let mut n = 0;
    for i in 0..200 {
        if i % 2 == 0 {
            // Somebody else signs in, as people do.
            let _ = w.gate.sign_in("b@x.io", "guess", &crowd(5_000 + i));
        }
        if reason(w.gate.sign_in("a@x.io", "guess", &crowd(i)))
            == Some(FailureReason::WrongPassword)
        {
            n += 1;
        }
    }
    println!("checked in one moment on a full pool, 200 addresses: {n}");
    assert!(n <= 21, "{n} checked, limit 20 and one draw");
}

/// The same through real sign-ins only, with a smaller store.
#[test]
fn a_big_site_keeps_the_code_limit_through_the_gate() {
    let store = Arc::new(MemoryThrottle::with_caps(300, 600, 300, 600));
    let w = world_on(PeerTrust::Real, store);
    let user = account(&w, "a@x.io");
    let _secret = with_totp(&w, user);
    for i in 0..400 {
        let who = format!("p{i}@x.io");
        account(&w, &who);
        assert!(matches!(
            w.gate.sign_in(&who, PW, &crowd(i)),
            SignIn::Verified(_)
        ));
    }
    let n = codes_checked(&w, 100);
    println!("codes checked, 400 people, cap 300: {n}");
    assert!(n <= 10, "{n} codes checked, limit 10");
}

/// Each check takes a while (Argon2id does): places are held meanwhile.
struct Slow(MemoryThrottle, Barrier);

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

impl Slow {
    fn before(&self, _: &str, _: &ThrottleKey) -> Result<(), StoreError> {
        Ok(())
    }
    /// Everybody has taken the address place before anybody goes on.
    fn after(&self, k: &ThrottleKey) {
        if k.kind() == ThrottleKind::Address {
            self.1.wait();
        }
    }
}
forward!(Slow, self => self.0, before);

/// Counts the calls the gate makes.
#[derive(Default)]
struct Calls(MemoryThrottle, Mutex<Vec<String>>);
impl Calls {
    fn before(&self, what: &str, k: &ThrottleKey) -> Result<(), StoreError> {
        self.1
            .lock()
            .unwrap()
            .push(format!("{what}:{:?}", k.kind()));
        Ok(())
    }
    fn after(&self, _: &ThrottleKey) {}
}
forward!(Calls, self => self.0, before);

#[test]
fn sixty_right_passwords_together_never_pause_an_office() {
    let people = 60;
    let w = world_on(
        PeerTrust::Real,
        Arc::new(Slow(MemoryThrottle::new(), Barrier::new(people))),
    );
    for i in 0..people {
        account(&w, &format!("s{i}@x.io"));
    }
    let ok = AtomicU32::new(0);
    std::thread::scope(|s| {
        for i in 0..people {
            let (gate, ok) = (&w.gate, &ok);
            s.spawn(move || {
                if matches!(
                    gate.sign_in(&format!("s{i}@x.io"), PW, &from("192.0.2.10")),
                    SignIn::Verified(_)
                ) {
                    ok.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    println!("signed in: {}", ok.load(Ordering::SeqCst));
    assert!(
        !w.signals.kinds().contains(&SignalKind::SourcePaused),
        "nobody typed a wrong password, and the address is paused for 15 minutes"
    );
}

#[test]
fn names_with_and_without_an_account_do_the_same_store_work() {
    let store = Arc::new(Calls::default());
    let w = world_on(PeerTrust::Real, store.clone());
    account(&w, "a@x.io");
    press(&w, "a@x.io", 0);
    press(&w, "nobody@x.io", 0);
    let work = |who: &str| {
        store.1.lock().unwrap().clear();
        let r = reason(w.gate.sign_in(who, "guess", &from("198.51.100.1")));
        assert_eq!(r, Some(FailureReason::Throttled));
        store.1.lock().unwrap().clone()
    };
    let (real, none) = (work("a@x.io"), work("nobody@x.io"));
    println!("real:    {real:?}\nunknown: {none:?}");
    assert_eq!(real, none);
}

#[test]
fn a_clock_that_jumped_and_came_back_does_not_hold_people_out() {
    let w = world();
    account(&w, "a@x.io");
    let start = w.clock.now();
    // The clock reads a year ahead for a moment while a stranger guesses.
    w.clock.set(start + Duration::from_secs(365 * 86_400));
    press(&w, "a@x.io", 0);
    w.clock.set(start + Duration::from_secs(60));
    let mut waited = 0;
    while waited < 48 * 60 {
        if matches!(
            w.gate.sign_in("a@x.io", PW, &from("198.51.100.1")),
            SignIn::Verified(_)
        ) {
            break;
        }
        waited += 1;
        w.clock.advance(Duration::from_secs(60));
    }
    println!("waited {waited} minutes, with nobody guessing");
    assert!(waited <= 15, "held out {waited} minutes and more");
}

// ----------------------------------------------------- the owner

#[test]
fn recovery_codes_still_work_while_somebody_has_the_password() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    let codes = w.gate.new_recovery_codes(user).unwrap();
    // A stranger with the password types ten made-up recovery codes an hour.
    let stranger = from("203.0.113.66");
    for _ in 0..4 {
        let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &stranger) else {
            panic!()
        };
        for _ in 0..3 {
            let _ = w
                .gate
                .second_factor(&c.to_text(), "AAAA-BBBB-CCCC-DDDD", &stranger);
        }
    }
    println!(
        "told that the code step is under attack: {}",
        w.signals.kinds().contains(&SignalKind::CodeStepLocked)
    );
    let owner = from("198.51.100.1");
    let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &owner) else {
        panic!()
    };
    let out = w.gate.second_factor(&c.to_text(), &codes[0], &owner);
    assert!(matches!(out, SignIn::Verified(_)), "{out:?}");
}

#[test]
fn somebody_with_the_password_is_noticed_below_the_code_limit() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    let mut checked = 0;
    // Nine wrong codes an hour, for a day.
    for _ in 0..24 {
        checked += codes_checked(&w, 3);
        w.clock.advance(Duration::from_secs(3_601));
    }
    println!("{checked} wrong codes in a day behind the right password");
    assert!(w.signals.kinds().contains(&SignalKind::WrongCodes));
}

#[test]
fn an_owner_who_changes_the_password_under_attack_gets_back_in() {
    let w = world();
    let user = account(&w, "a@x.io");
    let home = from("198.51.100.1");
    let SignIn::Verified(v) = w.gate.sign_in("a@x.io", PW, &home) else {
        panic!()
    };
    let cookie = w.gate.device_token(&v).unwrap();
    press(&w, "a@x.io", 0);
    let owner = home.device(Some(cookie.as_str().as_bytes()));
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &owner),
        SignIn::Verified(_)
    ));
    // "Somebody has your password, change it": from the same browser,
    // which gets a new cookie for the new password.
    let fresh = w
        .gate
        .change_password(user, "a brand new one", &owner)
        .unwrap();
    // The guessing goes on.
    press(&w, "a@x.io", 100);
    let owner = home.device(Some(fresh.as_str().as_bytes()));
    let out = w.gate.sign_in("a@x.io", "a brand new one", &owner);
    assert!(matches!(out, SignIn::Verified(_)), "{out:?}");
    // The old cookie is void: at a new place it gives nothing.
    let old = from("192.0.2.200").device(Some(cookie.as_str().as_bytes()));
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", "a brand new one", &old)),
        Some(FailureReason::Throttled)
    );
    assert_eq!(
        reason(
            w.gate
                .sign_in("a@x.io", "a brand new one", &from("192.0.2.200"))
        ),
        Some(FailureReason::Throttled)
    );
}

#[test]
fn a_cookie_made_while_the_hash_is_renewed_works() {
    let w = world();
    account(&w, "a@x.io");
    // The same accounts under a gate with another cost.
    let stronger = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::new())
        .clock(w.clock.clone())
        .identities(w.gate.identities().clone())
        .peer_trust(PeerTrust::Real)
        .build()
        .unwrap();
    let home = from("198.51.100.1");
    let SignIn::Verified(v) = stronger.sign_in("a@x.io", PW, &home) else {
        panic!()
    };
    let cookie = stronger.device_token(&v).unwrap();
    for i in 0..30 {
        let _ = stronger.sign_in("a@x.io", "guess", &crowd(i));
    }
    let out = stronger.sign_in(
        "a@x.io",
        PW,
        &from("192.0.2.7").device(Some(cookie.as_str().as_bytes())),
    );
    assert!(matches!(out, SignIn::Verified(_)), "{out:?}");
}

#[test]
fn an_address_that_signed_in_before_gets_straight_in_past_a_neighbour() {
    let w = world();
    account(&w, "a@x.io");
    let office = from("192.0.2.10");
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &office),
        SignIn::Verified(_)
    ));
    // Somebody behind the same address types six wrong passwords.
    for _ in 0..6 {
        let _ = w.gate.sign_in("a@x.io", "guess", &office);
    }
    let out = w.gate.sign_in("a@x.io", PW, &office);
    assert!(matches!(out, SignIn::Verified(_)), "{out:?}");
}

#[test]
fn nat64_clients_are_not_one_customer() {
    let w = world();
    account(&w, "a@x.io");
    // 50 wrong passwords from one IPv4 client behind 64:ff9b::/96.
    for i in 0..51 {
        let _ = w
            .gate
            .sign_in(&format!("n{i}@x.io"), "guess", &from("64:ff9b::cb00:7142"));
    }
    let out = w.gate.sign_in("a@x.io", PW, &from("64:ff9b::c633:6401"));
    assert!(matches!(out, SignIn::Verified(_)), "{out:?}");
}

#[test]
fn real_without_an_address_is_noticed() {
    let w = world();
    account(&w, "a@x.io");
    for _ in 0..200 {
        let _ = w.gate.sign_in("a@x.io", "guess", &Presented::new());
    }
    assert!(
        w.signals.kinds().contains(&SignalKind::AddressesNotTrusted),
        "PeerTrust::Real, and no request carried an address"
    );
}

#[test]
fn fifty_wrong_passwords_behind_a_proxy_marked_real() {
    // How bad a wrong `Real` is: one stranger, everybody on a new browser.
    let w = world();
    for i in 0..5 {
        account(&w, &format!("p{i}@x.io"));
    }
    let proxy = from("10.0.0.1");
    for i in 0..51 {
        let _ = w.gate.sign_in(&format!("n{i}@x.io"), "guess", &proxy);
    }
    println!(
        "warned: {}",
        w.signals.kinds().contains(&SignalKind::AddressShared)
    );
    let out: Vec<_> = (0..5)
        .map(|i| reason(w.gate.sign_in(&format!("p{i}@x.io"), PW, &proxy)))
        .collect();
    println!("{out:?}");
    assert!(w.signals.kinds().contains(&SignalKind::AddressShared));
}

// ------------------------------------------- sent together (these hold)

#[test]
fn codes_sent_together_never_pass_the_limit() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    let prompts: Vec<String> = (0..20)
        .map(|_| {
            let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &from("203.0.113.66"))
            else {
                panic!()
            };
            c.to_text()
        })
        .collect();
    let (start, checked) = (Barrier::new(60), AtomicU32::new(0));
    std::thread::scope(|s| {
        for i in 0..60 {
            let (w, start, checked, c) = (&w, &start, &checked, &prompts[i / 3]);
            s.spawn(move || {
                start.wait();
                let code = format!("{i:06}");
                if reason(w.gate.second_factor(c, &code, &from("203.0.113.66")))
                    == Some(FailureReason::WrongCode)
                {
                    checked.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(checked.load(Ordering::SeqCst), 10);
}

#[test]
fn passwords_sent_together_from_a_crowd_never_pass_the_name_limit() {
    let w = world();
    account(&w, "a@x.io");
    let (start, checked) = (Barrier::new(100), AtomicU32::new(0));
    std::thread::scope(|s| {
        for i in 0..100 {
            let (w, start, checked) = (&w, &start, &checked);
            s.spawn(move || {
                start.wait();
                if reason(w.gate.sign_in("a@x.io", "guess", &crowd(i)))
                    == Some(FailureReason::WrongPassword)
                {
                    checked.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    let n = checked.load(Ordering::SeqCst);
    println!("checked together: {n}");
    // 20 places, one clean draw, and one dirty draw at most.
    assert!((20..=22).contains(&n), "{n}");
}

// ------------------------------------- cover for what the tests miss

/// Fails every call from the `n`th on.
struct Fails(MemoryThrottle, AtomicU32);
impl Fails {
    fn before(&self, _: &str, _: &ThrottleKey) -> Result<(), StoreError> {
        let left = self.1.load(Ordering::SeqCst);
        if left == 0 {
            return Err(StoreError::Unavailable);
        }
        self.1.store(left - 1, Ordering::SeqCst);
        Ok(())
    }
    fn after(&self, _: &ThrottleKey) {}
}
forward!(Fails, self => self.0, before);

#[test]
fn a_store_that_fails_at_any_point_of_the_decision_refuses() {
    let store = Arc::new(Fails(MemoryThrottle::new(), AtomicU32::new(u32::MAX)));
    let w = world_on(PeerTrust::Real, store.clone());
    account(&w, "a@x.io");
    press(&w, "a@x.io", 0);
    w.clock.advance(Duration::from_secs(31));
    // A failure at any call of the decision refuses; after the check the
    // calls only settle, so the sign-in that gets that far goes through.
    let mut n = 0;
    loop {
        store.1.store(n, Ordering::SeqCst);
        let out = w.gate.sign_in("a@x.io", PW, &from("198.51.100.1"));
        store.1.store(u32::MAX, Ordering::SeqCst);
        if matches!(out, SignIn::Verified(_)) {
            break;
        }
        assert_eq!(
            reason(out),
            Some(FailureReason::Unavailable),
            "failing at call {n}"
        );
        n += 1;
        assert!(n < 100);
    }
    println!("the decision made {n} store calls");
    assert!(n >= 8, "{n}");
}

#[test]
fn a_cookie_ends_after_a_year_and_a_paused_browser_has_no_allowance() {
    let w = world();
    account(&w, "a@x.io");
    let SignIn::Verified(v) = w.gate.sign_in("a@x.io", PW, &from("198.51.100.1")) else {
        panic!()
    };
    let cookie = w.gate.device_token(&v).unwrap();
    let c = Some(cookie.as_str().as_bytes());
    // Six wrong ones pause the browser; after the places run out, still in
    // the second pause, it goes the normal way.
    let mut thief = 0;
    for hour in 0..24u32 {
        for i in 0..6 {
            let p = crowd(1_000 + hour * 10 + i).device(c);
            thief += u32::from(
                reason(w.gate.sign_in("a@x.io", "guess", &p)) == Some(FailureReason::WrongPassword),
            );
        }
        w.clock.advance(Duration::from_secs(3_600));
    }
    let paused = w
        .signals
        .kinds()
        .iter()
        .filter(|k| **k == SignalKind::DevicePaused)
        .count();
    assert!(
        paused <= 7,
        "paused {paused} times in a day: the pause doubles; {thief} checked"
    );
    w.clock.advance(DEVICE_TTL);
    press(&w, "a@x.io", 5_000);
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &from("192.0.2.9").device(c))),
        Some(FailureReason::Throttled),
        "a year later the cookie gives nothing"
    );
}

// ------------------------------------------- each limit, one at a time

/// `n` wrong codes from somebody with the password, three per prompt.
fn wrong_codes(w: &World, n: u32) {
    let mut done = 0;
    while done < n {
        let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &from("203.0.113.66"))
        else {
            panic!()
        };
        for _ in 0..3 {
            if done < n {
                let _ = w
                    .gate
                    .second_factor(&c.to_text(), "000000", &from("203.0.113.66"));
                done += 1;
            }
        }
    }
}

#[test]
fn the_code_step_stays_locked_for_an_hour() {
    let w = world();
    let user = account(&w, "a@x.io");
    let secret = with_totp(&w, user);
    let limit = w.gate.throttle_policy().codes.failures;
    wrong_codes(&w, limit + 1);
    assert!(w.signals.kinds().contains(&SignalKind::CodeStepLocked));
    let try_right = |w: &World| {
        let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &from("198.51.100.1"))
        else {
            panic!()
        };
        let code = totp_now(&secret, w.clock.now()).unwrap();
        reason(
            w.gate
                .second_factor(&c.to_text(), &code, &from("198.51.100.1")),
        )
    };
    w.clock.advance(Duration::from_secs(59 * 60));
    assert_eq!(try_right(&w), Some(FailureReason::CodeStepLocked));
    w.clock.advance(Duration::from_secs(2 * 60));
    assert_eq!(try_right(&w), None);
}

#[test]
fn recovery_codes_have_a_limit() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    let limit = w.gate.throttle_policy().recovery.failures;
    let stranger = from("203.0.113.66");
    let mut tried = 0;
    let mut refused = None;
    while refused.is_none() && tried <= limit {
        let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &stranger) else {
            panic!()
        };
        // A recovery code uses up its prompt, right or wrong.
        let code = format!("{tried:05}-bbbbb");
        match reason(w.gate.second_factor(&c.to_text(), &code, &stranger)) {
            Some(FailureReason::WrongCode) => tried += 1,
            other => refused = other,
        }
    }
    assert_eq!(tried, limit, "{refused:?}");
    assert_eq!(refused, Some(FailureReason::CodeStepLocked));
    assert!(w.signals.kinds().contains(&SignalKind::CodeStepLocked));
}

#[test]
fn an_ipv6_48_has_a_limit_across_names() {
    let w = world();
    let limit = w.gate.throttle_policy().address_wide.failures;
    // A new /64 for every name, all in one /48.
    let ip = |i: u32| from(&format!("2001:db8:9:{:x}::1", i));
    let mut checked = 0;
    for i in 0..limit + 20 {
        if reason(w.gate.sign_in(&format!("v{i}@x.io"), "guess", &ip(i)))
            == Some(FailureReason::UnknownAccount)
        {
            checked += 1;
        }
    }
    assert_eq!(checked, limit);
}

#[test]
fn a_right_password_gives_its_ration_draw_back() {
    let w = world();
    account(&w, "a@x.io");
    press(&w, "a@x.io", 0);
    w.clock.advance(Duration::from_secs(31));
    // The owner takes the clean draw and gives it back by being right.
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &from("198.51.100.1")),
        SignIn::Verified(_)
    ));
    // So a fresh address is still checked in the same moment.
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", "guess", &from("198.51.100.2"))),
        Some(FailureReason::WrongPassword)
    );
}

#[test]
fn purge_empties_the_limits_store() {
    let store = Arc::new(MemoryThrottle::new());
    let w = world_on(PeerTrust::Real, store.clone());
    account(&w, "a@x.io");
    press(&w, "a@x.io", 0);
    assert!(store.len(Pool::Pairs) > 0 && store.len(Pool::Addresses) > 0);
    w.clock.advance(Duration::from_secs(3 * 86_400));
    assert!(w.gate.purge() > 0);
    for pool in [Pool::Pairs, Pool::Addresses, Pool::Accounts] {
        assert_eq!(store.len(pool), 0, "{pool:?}");
    }
}

#[test]
fn wrong_passwords_on_a_blocked_account_are_counted() {
    let w = world();
    let user = account(&w, "a@x.io");
    let until = w.clock.now() + Duration::from_secs(86_400);
    w.gate
        .set_standing(user, Standing::Locked { until })
        .unwrap();
    let limit = w.gate.throttle_policy().pair.failures;
    let here = from("203.0.113.66");
    let checked = (0..limit + 3)
        .filter(|_| reason(w.gate.sign_in("a@x.io", "guess", &here)) == Some(FailureReason::Locked))
        .count();
    assert_eq!(checked, limit as usize);
}

#[test]
fn a_full_store_is_reported() {
    let store = Arc::new(MemoryThrottle::with_caps(50, 50, 50, 50));
    let w = world_on(PeerTrust::Real, store);
    for i in 0..60u32 {
        let who = format!("p{i}@x.io");
        account(&w, &who);
        for _ in 0..2 {
            let _ = w.gate.sign_in(&who, "guess", &crowd(i));
        }
    }
    let full = w
        .signals
        .kinds()
        .iter()
        .filter(|k| **k == SignalKind::ThrottleFull)
        .count();
    assert_eq!(full, 1, "once an hour at most");
}

#[test]
fn sign_ups_never_push_out_the_code_limit() {
    // Free sign-ups: a stranger makes many accounts and fails on each.
    let store = Arc::new(MemoryThrottle::with_caps(200, 400, 200, 400));
    let w = world_on(PeerTrust::Real, store);
    let user = account(&w, "a@x.io");
    let _secret = with_totp(&w, user);
    let mut checked = codes_checked(&w, 2);
    for i in 0..1_000u32 {
        let who = format!("s{i}@x.io");
        account(&w, &who);
        let _ = w.gate.sign_in(&who, PW, &crowd(i));
        let _ = w.gate.sign_in(&who, "guess", &crowd(i));
    }
    checked += codes_checked(&w, 100);
    assert!(checked <= 10, "{checked}");
}

#[test]
fn a_signed_in_person_confirms_the_password_and_the_browser_is_known() {
    let w = world();
    account(&w, "a@x.io");
    let home = from("198.51.100.1");
    let SignIn::Verified(v) = w.gate.sign_in("a@x.io", PW, &home) else {
        panic!()
    };
    let issued = w.gate.issue(v, Payload::EMPTY, &home).unwrap();
    let Authentication::Member(m) = w
        .gate
        .authenticate(&home.token(Some(issued.token.as_str().as_bytes())))
    else {
        panic!()
    };
    // A wrong password is refused and counted on its own.
    let wrong = w
        .gate
        .confirm_password(m.user(), m.session_id(), "guess", &home)
        .unwrap_err();
    assert_eq!(wrong.reason(), FailureReason::WrongPassword);
    let cookie = w
        .gate
        .confirm_password(m.user(), m.session_id(), PW, &home)
        .unwrap();
    // Under attack, that browser gets straight in from anywhere.
    press(&w, "a@x.io", 100);
    let known = from("192.0.2.200").device(Some(cookie.as_str().as_bytes()));
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &known),
        SignIn::Verified(_)
    ));
    // Its own count: past it, refused without a check.
    let mut refused = None;
    for _ in 0..20 {
        if let Err(f) = w
            .gate
            .confirm_password(m.user(), m.session_id(), "guess", &home)
        {
            if f.reason() != FailureReason::WrongPassword {
                refused = Some(f.reason());
                break;
            }
        }
    }
    assert_eq!(refused, Some(FailureReason::Locked));
}

/// Sessions that fail every second `use_once` while armed: in
/// `second_factor` that is the call that consumes the challenge, after the
/// code's place is taken and the code was found right.
struct Flaky {
    inner: MemorySessions,
    armed: std::sync::atomic::AtomicBool,
    calls: AtomicU32,
    /// `end_all` fails this many more times.
    end_all_fails: AtomicU32,
}

impl SessionStore for Flaky {
    fn find(&self, d: &TokenDigest) -> Result<Found, StoreError> {
        self.inner.find(d)
    }
    fn insert(&self, d: TokenDigest, r: SessionRecord) -> Result<(), StoreError> {
        self.inner.insert(d, r)
    }
    fn update(&self, d: &TokenDigest, r: &SessionRecord) -> Result<bool, StoreError> {
        self.inner.update(d, r)
    }
    fn end(
        &self,
        d: &TokenDigest,
        r: EndReason,
        at: UnixTime,
    ) -> Result<Option<SessionRecord>, StoreError> {
        self.inner.end(d, r, at)
    }
    fn end_all(&self, u: UserId, r: EndReason, at: UnixTime) -> Result<u32, StoreError> {
        let left = self.end_all_fails.load(Ordering::SeqCst);
        if left > 0 {
            self.end_all_fails.store(left - 1, Ordering::SeqCst);
            return Err(StoreError::Unavailable);
        }
        self.inner.end_all(u, r, at)
    }
    fn sessions_of(&self, u: UserId) -> Result<Vec<SessionInfo>, StoreError> {
        self.inner.sessions_of(u)
    }
    fn use_once(&self, key: [u8; 32], until: UnixTime, now: UnixTime) -> Result<bool, StoreError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.armed.load(Ordering::SeqCst) && n % 2 == 1 {
            return Err(StoreError::Unavailable);
        }
        self.inner.use_once(key, until, now)
    }
}

#[test]
fn a_store_error_after_a_right_code_gives_its_place_back() {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let sessions = Arc::new(Flaky {
        inner: MemorySessions::new(),
        armed: std::sync::atomic::AtomicBool::new(false),
        calls: AtomicU32::new(0),
        end_all_fails: AtomicU32::new(0),
    });
    let gate = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .sessions(sessions.clone())
        .peer_trust(PeerTrust::Real)
        .build()
        .unwrap();
    let user = gate
        .create_account("a@x.io", PW, Standing::Active, &[])
        .unwrap();
    let secret = gate.enroll_totp(user).unwrap();
    gate.confirm_totp(user, &totp_now(&secret, clock.now()).unwrap())
        .unwrap();
    clock.advance(Duration::from_secs(31));
    let here = from("198.51.100.1");
    let limit = gate.throttle_policy().codes.failures;
    // More right codes than the limit, each hitting the store error.
    for i in 0..limit + 2 {
        let SignIn::NeedsSecondFactor(c) = gate.sign_in("a@x.io", PW, &here) else {
            panic!()
        };
        sessions.calls.store(0, Ordering::SeqCst);
        sessions.armed.store(true, Ordering::SeqCst);
        let code = totp_now(&secret, clock.now()).unwrap();
        let out = reason(gate.second_factor(&c.to_text(), &code, &here));
        sessions.armed.store(false, Ordering::SeqCst);
        assert_eq!(out, Some(FailureReason::Unavailable), "try {i}");
    }
    // Nothing was judged, so nothing was used up.
    let SignIn::NeedsSecondFactor(c) = gate.sign_in("a@x.io", PW, &here) else {
        panic!()
    };
    let code = totp_now(&secret, clock.now()).unwrap();
    assert!(matches!(
        gate.second_factor(&c.to_text(), &code, &here),
        SignIn::Verified(_)
    ));
}

#[test]
fn a_password_change_says_when_the_sessions_are_still_there() {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let sessions = Arc::new(Flaky {
        inner: MemorySessions::new(),
        armed: std::sync::atomic::AtomicBool::new(false),
        calls: AtomicU32::new(0),
        end_all_fails: AtomicU32::new(0),
    });
    let gate = AuthGate::builder(GateKeys::derive(&[12; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .sessions(sessions.clone())
        .peer_trust(PeerTrust::Real)
        .build()
        .unwrap();
    let user = gate
        .create_account("a@x.io", PW, Standing::Active, &[])
        .unwrap();
    let here = from("198.51.100.1");
    let signed_in = |pw: &str| match gate.sign_in("a@x.io", pw, &here) {
        SignIn::Verified(v) => gate.issue(v, Payload::EMPTY, &here).is_ok(),
        _ => false,
    };
    assert!(signed_in(PW));
    assert_eq!(gate.sessions_of(user).unwrap().len(), 1);
    // One failure: tried again, all done.
    sessions.end_all_fails.store(1, Ordering::SeqCst);
    assert!(
        gate.change_password(user, "second password 2", &here)
            .is_ok()
    );
    assert!(gate.sessions_of(user).unwrap().is_empty());
    // It keeps failing: the password is changed, and the error says the
    // sessions are still there.
    assert!(signed_in("second password 2"));
    assert_eq!(gate.sessions_of(user).unwrap().len(), 1);
    sessions.end_all_fails.store(2, Ordering::SeqCst);
    assert!(matches!(
        gate.change_password(user, "third password 3", &here),
        Err(AuthError::SessionsLeft(_))
    ));
    assert_eq!(gate.sessions_of(user).unwrap().len(), 1);
    assert!(signed_in("third password 3"));
    assert_eq!(gate.sign_out_everywhere(user).unwrap(), 2);
}

/// A pair that fills its places again and again waits the same pause each
/// time: its day limit already bounds it, so the pause doesn't grow, and an
/// owner behind the same address isn't held out longer and longer.
#[test]
fn a_pair_pause_stays_the_same_length() {
    let w = world();
    account(&w, "a@x.io");
    let here = from("198.51.100.7");
    let mut gaps = Vec::new();
    for _ in 0..3 {
        // Wrong passwords until the pair is paused.
        let mut sent = 0;
        while reason(w.gate.sign_in("a@x.io", "guess", &here)) == Some(FailureReason::WrongPassword)
        {
            sent += 1;
            assert!(sent <= 10, "never paused");
        }
        // Once a minute until the pair takes a try again.
        let mut waited = 0u64;
        loop {
            w.clock.advance(Duration::from_secs(60));
            waited += 1;
            assert!(waited < 24 * 60, "held out all day");
            if reason(w.gate.sign_in("a@x.io", "guess", &here)) != Some(FailureReason::Throttled) {
                break;
            }
        }
        gaps.push(waited);
    }
    println!("pair pauses, minutes: {gaps:?}");
    assert!(gaps.iter().all(|&g| g <= 16), "{gaps:?}");
}

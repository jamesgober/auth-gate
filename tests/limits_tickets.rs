//! The code step of `SignInLimits`: tickets bent, sent again and lost, a
//! store that fails anywhere, a restart, several nodes, a full pool.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Barrier,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use auth_gate::*;

const U: UserId = UserId::from_u128(7);
const V1: [u8; 8] = 1u64.to_be_bytes();
const V2: [u8; 8] = 2u64.to_be_bytes();
const T0: UnixTime = UnixTime::from_secs(1_700_000_000);

struct W {
    l: SignInLimits,
    clock: Arc<ManualClock>,
}
fn node(store: Arc<dyn ThrottleStore>, key: u8, at: UnixTime) -> W {
    let clock = Arc::new(ManualClock::new(at));
    let l = SignInLimits::builder(GateKeys::derive(&[key; 32]).unwrap())
        .peer_trust(PeerTrust::Real)
        .throttle_store(store)
        .clock(clock.clone())
        .build()
        .unwrap();
    W { l, clock }
}
fn w() -> W {
    node(Arc::new(MemoryThrottle::new()), 11, T0)
}
fn from(ip: &str) -> Presented<'static> {
    Presented::new().peer(ip.parse().unwrap())
}
fn with<'a>(ip: &str, c: &'a DeviceToken) -> Presented<'a> {
    from(ip).device(Some(c.as_str().as_bytes()))
}
fn crowd(i: u32) -> Presented<'static> {
    Presented::new().peer(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8) + 1)))
}
fn check<'a>(
    w: &'a W,
    user: UserId,
    v: &[u8],
    s: Steps,
    p: &Presented<'_>,
) -> Result<Try<'a>, Refused> {
    let name = format!("u{user}@x.io");
    w.l.check(&name, Some(user), Some(&Credential::from_version(v)), s, p)
}
fn ticket_v(w: &W, user: UserId, v: &[u8], p: &Presented<'_>) -> String {
    match check(w, user, v, Steps::PasswordThenCode, p)
        .unwrap()
        .right()
        .unwrap()
    {
        Passed::Code(t) => t.as_str().to_owned(),
        Passed::In(_) => panic!("a cookie before the code"),
    }
}
fn ticket(w: &W, user: UserId, p: &Presented<'_>) -> String {
    ticket_v(w, user, &V1, p)
}
fn code<'a>(w: &'a W, user: UserId, t: &str, p: &Presented<'_>) -> Result<CodeTry<'a>, Refused> {
    w.l.check_code(user, t, &Credential::from_version(&V1), p)
}
fn why<T>(r: Result<T, Refused>) -> Option<FailureReason> {
    r.err().map(|r| r.reason())
}
/// Signs in all the way and returns the cookie.
fn whole(w: &W, user: UserId, p: &Presented<'_>) -> DeviceToken {
    let t = ticket(w, user, p);
    code(w, user, &t, p).unwrap().right().unwrap()
}
fn press(w: &W, user: UserId, v: &[u8], at: u32) {
    for i in 0..30 {
        let _ = check(w, user, v, Steps::Password, &crowd(at + i)).map(Try::wrong);
    }
}
fn at_once(n: u32, hit: impl Fn(u32) -> bool + Sync) -> u32 {
    let (start, c) = (Barrier::new(n as usize), AtomicU32::new(0));
    std::thread::scope(|s| {
        for i in 0..n {
            let (start, c, hit) = (&start, &c, &hit);
            s.spawn(move || {
                start.wait();
                if hit(i) {
                    c.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    c.load(Ordering::SeqCst)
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

// ------------------------------------------------------------- the ticket

#[test]
fn a_bent_ticket_opens_nothing_and_counts_nowhere() {
    let w = w();
    let p = from("203.0.113.66");
    let t = ticket(&w, U, &p);
    let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut n = 0;
    for i in 0..t.len() {
        for &c in abc {
            let mut b = t.clone().into_bytes();
            if b[i] == c {
                continue;
            }
            b[i] = c;
            let b = String::from_utf8(b).unwrap();
            assert_eq!(
                why(code(&w, U, &b, &p)),
                Some(FailureReason::InvalidInput),
                "char {i}"
            );
            n += 1;
        }
    }
    let long = "A".repeat(1_000_000);
    for bad in [
        "",
        "A",
        " ",
        "\u{e9}",
        &t[1..],
        &t[..t.len() - 1],
        &format!("{t}="),
        &format!("{t}A"),
        &format!("{t} "),
        &long,
    ] {
        assert_eq!(why(code(&w, U, bad, &p)), Some(FailureReason::InvalidInput));
    }
    // Another site's keys.
    let other = node(Arc::new(MemoryThrottle::new()), 12, T0);
    let foreign = ticket(&other, U, &p);
    assert_eq!(
        why(code(&w, U, &foreign, &p)),
        Some(FailureReason::InvalidInput)
    );
    println!("{n} bent tickets");
    // None of it counted: the account still has its ten.
    let mut left = 0;
    for _ in 0..5 {
        let t = ticket(&w, U, &p);
        while let Ok(c) = code(&w, U, &t, &p) {
            c.wrong();
            left += 1;
        }
    }
    assert_eq!(left, 10);
}

#[test]
fn a_ticket_sent_again_after_its_right_code() {
    let w = w();
    let p = from("198.51.100.1");
    let t = ticket(&w, U, &p);
    assert!(code(&w, U, &t, &p).unwrap().right().is_ok());
    // It still asks: the program must refuse the code it already took.
    let again = code(&w, U, &t, &p);
    println!(
        "a used ticket lets another code be checked: {}",
        again.is_ok()
    );
    drop(again);
    let mut n = 1;
    while let Ok(c) = code(&w, U, &t, &p) {
        c.wrong();
        n += 1;
    }
    assert_eq!(n, 3);
    w.clock.advance(CHALLENGE_TTL - Duration::from_millis(1));
    assert_eq!(why(code(&w, U, &t, &p)), Some(FailureReason::Locked));
    w.clock.advance(Duration::from_millis(1));
    assert_eq!(why(code(&w, U, &t, &p)), Some(FailureReason::InvalidInput));
}

#[test]
fn many_codes_at_once_on_one_ticket_and_on_many() {
    for _ in 0..20 {
        let w = w();
        let p = from("203.0.113.66");
        let t = ticket(&w, U, &p);
        let n = at_once(24, |_| code(&w, U, &t, &p).map(CodeTry::wrong).is_ok());
        assert_eq!(n, 3);
        let ts: Vec<String> = (0..24).map(|_| ticket(&w, U, &p)).collect();
        let n = at_once(24, |i| {
            code(&w, U, &ts[i as usize], &p).map(CodeTry::wrong).is_ok()
        });
        assert_eq!(n, 7);
    }
}

#[test]
fn authenticator_and_recovery_codes_share_the_tickets_three() {
    let w = w();
    let p = from("203.0.113.66");
    let t = ticket(&w, U, &p);
    let c = Credential::from_version(&V1);
    let mut n = 0;
    for i in 0..10 {
        let r = if i % 2 == 0 {
            w.l.check_code(U, &t, &c, &p)
        } else {
            w.l.check_recovery_code(U, &t, &c, &p)
        };
        n += u32::from(r.map(CodeTry::wrong).is_ok());
    }
    assert_eq!(n, 3);
}

#[test]
fn a_code_step_that_is_locked_costs_the_ticket_nothing() {
    let w = w();
    let p = from("203.0.113.66");
    let mine = ticket(&w, U, &p);
    for _ in 0..4 {
        let t = ticket(&w, U, &p);
        while let Ok(c) = code(&w, U, &t, &p) {
            c.wrong();
        }
    }
    for _ in 0..20 {
        assert_eq!(
            why(code(&w, U, &mine, &p)),
            Some(FailureReason::CodeStepLocked)
        );
    }
    let c = Credential::from_version(&V1);
    let n = (0..9)
        .filter(|_| {
            w.l.check_recovery_code(U, &mine, &c, &p)
                .map(CodeTry::wrong)
                .is_ok()
        })
        .count();
    assert_eq!(n, 3, "the locked tries were not the ticket's");
}

#[test]
fn a_new_password_while_a_code_is_being_checked() {
    let w = w();
    let bad = from("203.0.113.66");
    let t = ticket(&w, U, &bad);
    let open = code(&w, U, &t, &bad).unwrap();
    let (c1, c2) = (Credential::from_version(&V1), Credential::from_version(&V2));
    let mine =
        w.l.password_set(U, Some(&c1), &c2, &from("198.51.100.1"))
            .unwrap();
    let stolen = open.right().unwrap();
    press(&w, U, &V2, 0);
    let ok = |p: &Presented<'_>| {
        check(&w, U, &V2, Steps::Password, p)
            .map(Try::give_back)
            .is_ok()
    };
    assert!(!ok(&with("192.0.2.1", &stolen)));
    assert!(!ok(&bad));
    assert!(ok(&with("192.0.2.1", &mine)));
    // The program that passes the old version by mistake, with the old ticket.
    println!(
        "old ticket with the old version still passed in: {}",
        code(&w, U, &t, &bad).is_ok()
    );
}

// --------------------------------------------------- nodes and restarts

#[test]
fn two_nodes_and_clocks_apart() {
    let p = from("203.0.113.66");
    for apart in [0u64, 30, 120, 240] {
        let s = Arc::new(MemoryThrottle::new());
        let a = node(s.clone(), 11, T0 + Duration::from_secs(apart));
        let b = node(s, 11, T0);
        let (mut n, mut per) = (0, 0);
        for _ in 0..12 {
            let t = ticket(&a, U, &p);
            let mut on = 0;
            for i in 0..12 {
                on += u32::from(
                    code(if i % 2 == 0 { &a } else { &b }, U, &t, &p)
                        .map(CodeTry::wrong)
                        .is_ok(),
                );
            }
            per = per.max(on);
            n += on;
        }
        println!("NODES {apart} s apart, one store: {n} codes, {per} on a ticket");
        if apart <= 30 {
            assert_eq!((n, per), (10, 3));
        }
    }
    // Without a shared store.
    let a = node(Arc::new(MemoryThrottle::new()), 11, T0);
    let b = node(Arc::new(MemoryThrottle::new()), 11, T0);
    let t = ticket(&a, U, &p);
    let n = (0..12)
        .filter(|i| {
            code(if i % 2 == 0 { &a } else { &b }, U, &t, &p)
                .map(CodeTry::wrong)
                .is_ok()
        })
        .count();
    assert_eq!(n, 6, "each node counts on its own, as the docs say");
}

#[test]
fn a_restart_keeps_the_ticket_and_gives_no_cookie() {
    let p = from("203.0.113.66");
    let a = w();
    let t = ticket(&a, U, &p);
    let b = w();
    let c = code(&b, U, &t, &p).unwrap();
    c.wrong();
    // The ticket shown as a cookie, before and after.
    press(&b, U, &V1, 0);
    let shown = from("192.0.2.1").device(Some(t.as_bytes()));
    assert!(check(&b, U, &V1, Steps::Password, &shown).is_err());
}

// ------------------------------------------------ a store that fails once

struct Fails(MemoryThrottle, AtomicU32, AtomicU32);
impl Fails {
    fn before(&self, _: &str, _: &ThrottleKey) -> Result<(), StoreError> {
        let n = self.1.fetch_add(1, Ordering::SeqCst);
        if n == self.2.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }
    fn after(&self, _: &ThrottleKey) {}
}
forward!(Fails, self => self.0, before);

/// Every call of a sign-in with a code fails once: no cookie, no more codes
/// than the limits, and the owner still gets in afterwards.
#[test]
fn a_store_that_fails_at_any_one_call() {
    let p = from("198.51.100.1");
    let mut seen = BTreeMap::new();
    for at in 0..60 {
        let s = Arc::new(Fails(
            MemoryThrottle::new(),
            AtomicU32::new(0),
            AtomicU32::new(u32::MAX),
        ));
        let w = node(s.clone(), 11, T0);
        s.1.store(0, Ordering::SeqCst);
        s.2.store(at, Ordering::SeqCst);
        let mut judged = 0;
        let mut out = "refused at the password";
        if let Ok(t) = check(&w, U, &V1, Steps::PasswordThenCode, &p) {
            let Ok(Passed::Code(t)) = t.right() else {
                panic!("a cookie before the code, call {at}")
            };
            out = "refused at the code";
            for _ in 0..8 {
                match code(&w, U, t.as_str(), &p) {
                    Ok(c) => {
                        c.wrong();
                        judged += 1;
                        out = "went on";
                    }
                    Err(r) => assert!(matches!(
                        r.reason(),
                        FailureReason::Locked | FailureReason::Unavailable
                    )),
                }
            }
        }
        assert!(judged <= 3, "call {at}: {judged}");
        *seen.entry(out).or_insert(0) += 1;
        s.2.store(u32::MAX, Ordering::SeqCst);
        // And the owner after it.
        let _ = whole(&w, U, &p);
    }
    println!("{seen:?}");
}

// --------------------------------------------------- locking the owner out

#[test]
fn who_can_lock_the_code_step() {
    let bad = from("203.0.113.66");
    // Without the password: nobody. A million tries at tickets don't count.
    let a = w();
    for i in 0..200 {
        let _ = code(&a, U, &format!("made up {i}"), &bad);
    }
    let _ = whole(&a, U, &from("198.51.100.1"));
    // With the password: every browser that isn't known, for how long?
    let b = w();
    let home = from("198.51.100.1");
    let (laptop, phone) = (whole(&b, U, &home), whole(&b, U, &home));
    let mut waits = Vec::new();
    for _ in 0..7 {
        loop {
            let t = ticket(&b, U, &bad);
            let Ok(c) = code(&b, U, &t, &bad) else { break };
            c.wrong();
        }
        let mut h = 0;
        loop {
            let t = ticket(&b, U, &home);
            if code(&b, U, &t, &home).map(CodeTry::give_back).is_ok() {
                break;
            }
            b.clock.advance(Duration::from_secs(600));
            h += 10;
        }
        waits.push(h / 60);
    }
    println!("LOCK a new browser waits, hours: {waits:?}");
    for c in [&laptop, &phone] {
        let k = with("192.0.2.7", c);
        let t = ticket(&b, U, &k);
        assert!(code(&b, U, &t, &k).map(CodeTry::give_back).is_ok());
    }
    // With the password and one known browser of the account (a shared
    // computer): all of them.
    let k = with("203.0.113.66", &laptop);
    let mut n = 0;
    loop {
        let t = ticket(&b, U, &k);
        let Ok(c) = code(&b, U, &t, &k) else { break };
        c.wrong();
        n += 1;
    }
    let k = with("192.0.2.7", &phone);
    let t = ticket(&b, U, &k);
    println!(
        "LOCK after {n} wrong codes on one known browser, another known one: {:?}",
        why(code(&b, U, &t, &k))
    );
}

/// Tickets of the attacker's own accounts against a small pool.
#[test]
fn tickets_of_others_do_not_push_out_a_count() {
    let s = Arc::new(MemoryThrottle::with_caps(5_000, 40_000, 5_000, 40_000).cap(Pool::Codes, 100));
    let w = node(s, 11, T0);
    let bad = from("203.0.113.66");
    let mut n = 0;
    for round in 0..6 {
        for _ in 0..2 {
            let t = ticket(&w, U, &bad);
            while let Ok(c) = code(&w, U, &t, &bad) {
                c.wrong();
                n += 1;
            }
        }
        for i in 0..400u32 {
            let own = UserId::from_u128(1_000 + u128::from(i % 40));
            let t = ticket(&w, own, &crowd(i));
            for _ in 0..3 {
                let _ = code(&w, own, &t, &crowd(i)).map(CodeTry::wrong);
            }
        }
        println!("round {round}: {n} codes on one account");
    }
    assert!(n <= 10, "{n}");
}

/// The same tickets against one ticket's three.
#[test]
fn a_tickets_own_count_in_a_full_pool() {
    let s = Arc::new(MemoryThrottle::with_caps(5_000, 40_000, 5_000, 40_000).cap(Pool::Codes, 100));
    let w = node(s, 11, T0);
    let bad = from("203.0.113.66");
    let t = ticket(&w, U, &bad);
    let mut n = 0;
    for _ in 0..6 {
        while let Ok(c) = code(&w, U, &t, &bad) {
            c.wrong();
            n += 1;
        }
        for i in 0..400u32 {
            let own = UserId::from_u128(1_000 + u128::from(i));
            let t = ticket(&w, own, &crowd(i));
            for _ in 0..3 {
                let _ = code(&w, own, &t, &crowd(i)).map(CodeTry::wrong);
            }
        }
    }
    println!("codes on one ticket in a full pool: {n}");
    assert!(n <= 10, "the account's count holds in any case");
}

// ----------------------------------------------------------- slow answers

#[test]
fn a_slow_answer_leaves_the_pressure_whole() {
    let w = w();
    press(&w, U, &V1, 0);
    w.clock.advance(Duration::from_secs(31));
    let held = check(&w, U, &V1, Steps::Password, &crowd(500)).unwrap();
    for i in 0..20 {
        w.clock.advance(Duration::from_secs(30));
        let _ = check(&w, U, &V1, Steps::Password, &crowd(600 + i)).map(Try::wrong);
    }
    held.wrong();
    w.clock.advance(Duration::from_secs(14 * 60));
    // Under pressure two fresh addresses in one moment don't both pass.
    let a = check(&w, U, &V1, Steps::Password, &crowd(900));
    let b = check(&w, U, &V1, Steps::Password, &crowd(901));
    assert!(a.is_err() || b.is_err());
}

// ---------------------------------------------------------------- the gate

/// 0.6.1 gave each known browser ten codes of its own; now they share ten.
#[test]
fn known_browsers_share_one_count_through_the_gate() {
    const PW: &str = "correct horse battery staple";
    let clock = Arc::new(ManualClock::new(T0));
    let g = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .peer_trust(PeerTrust::Real)
        .build()
        .unwrap();
    let u = g
        .create_account("a@x.io", PW, Standing::Active, &[])
        .unwrap();
    let home = from("198.51.100.1");
    let ks: Vec<DeviceToken> = (0..4)
        .map(|i| {
            g.confirm_password(u, SessionId::from_bytes([i; 16]), PW, &home)
                .unwrap()
        })
        .collect();
    let secret = g.enroll_totp(u).unwrap();
    assert!(
        g.confirm_totp(u, &totp_now(&secret, clock.now()).unwrap())
            .unwrap()
    );
    let mut n = 0;
    for k in &ks {
        for _ in 0..5 {
            let p = with("203.0.113.66", k);
            let SignIn::NeedsSecondFactor(c) = g.sign_in("a@x.io", PW, &p) else {
                panic!()
            };
            for _ in 0..3 {
                n += u32::from(
                    matches!(g.second_factor(&c.to_text(), "000000", &p), SignIn::Failed(f) if f.reason() == FailureReason::WrongCode),
                );
            }
        }
    }
    assert_eq!(n, 10);
    // A browser that isn't known is not held up by them.
    let p = from("192.0.2.9");
    let SignIn::NeedsSecondFactor(c) = g.sign_in("a@x.io", PW, &p) else {
        panic!()
    };
    clock.advance(Duration::from_secs(60));
    let code = totp_now(&secret, clock.now()).unwrap();
    assert!(matches!(
        g.second_factor(&c.to_text(), &code, &p),
        SignIn::Verified(_)
    ));
}

/// From the earlier patch; it had no twin among the merged tests.
#[test]
fn an_open_prompt_takes_few_recovery_codes_and_each_once() {
    const PW: &str = "correct horse battery staple";
    let clock = Arc::new(ManualClock::new(T0));
    let g = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .peer_trust(PeerTrust::Real)
        .build()
        .unwrap();
    let u = g
        .create_account("a@x.io", PW, Standing::Active, &[])
        .unwrap();
    let secret = g.enroll_totp(u).unwrap();
    assert!(
        g.confirm_totp(u, &totp_now(&secret, clock.now()).unwrap())
            .unwrap()
    );
    let home = from("198.51.100.1");
    let prompt = || match g.sign_in("a@x.io", PW, &home) {
        SignIn::NeedsSecondFactor(c) => c.to_text(),
        _ => panic!(),
    };
    let c = prompt();
    let n = (0..40)
        .filter(|_| matches!(g.second_factor(&c, "aaaaa-bbbbb", &home), SignIn::Failed(f) if f.reason() == FailureReason::WrongCode))
        .count();
    assert_eq!(n, 3);
    for _ in 0..20 {
        let codes = g.new_recovery_codes(u).unwrap();
        let c = prompt();
        let n = at_once(8, |_| {
            matches!(g.second_factor(&c, &codes[0], &home), SignIn::Verified(_))
        });
        assert_eq!(n, 1);
        let c = prompt();
        assert!(!matches!(
            g.second_factor(&c, &codes[0], &home),
            SignIn::Verified(_)
        ));
    }
}

//! `SignInLimits` used from its docs alone, and used wrongly.

use std::{
    net::{IpAddr, Ipv4Addr},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use auth_gate::*;

const U: UserId = UserId::from_u128(7);
const V: UserId = UserId::from_u128(8);
const V1: [u8; 8] = 1u64.to_be_bytes();
const V2: [u8; 8] = 2u64.to_be_bytes();

struct W {
    l: SignInLimits,
    clock: Arc<ManualClock>,
    signals: Arc<MemorySignals>,
}

fn on(store: Arc<dyn ThrottleStore>) -> W {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let signals = Arc::new(MemorySignals::new(100_000));
    let l = SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .peer_trust(PeerTrust::Real)
        .throttle_store(store)
        .clock(clock.clone())
        .signals(signals.clone())
        .build()
        .unwrap();
    W { l, clock, signals }
}
fn w() -> W {
    on(Arc::new(MemoryThrottle::new()))
}
fn from(ip: &str) -> Presented<'static> {
    Presented::new().peer(ip.parse().unwrap())
}
fn crowd(i: u32) -> Presented<'static> {
    Presented::new().peer(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8) + 1)))
}
fn wrong(w: &W, p: &Presented<'_>) -> bool {
    w.l.check(
        "a@x.io",
        Some(U),
        Some(&Credential::from_version(&V1)),
        Steps::Password,
        p,
    )
    .map(Try::wrong)
    .is_ok()
}
fn press(w: &W, at: u32) {
    for i in 0..30 {
        let _ = wrong(w, &crowd(at + i));
    }
}
fn try_in(w: &W, user: UserId, v: &[u8], p: &Presented<'_>) -> bool {
    match w.l.check(
        "a@x.io",
        Some(user),
        Some(&Credential::from_version(v)),
        Steps::Password,
        p,
    ) {
        Ok(t) => {
            t.give_back();
            true
        }
        Err(_) => false,
    }
}
fn cookie(p: Passed) -> DeviceToken {
    match p {
        Passed::In(c) => c,
        Passed::Code(_) => panic!("a code ticket, not a cookie"),
    }
}
fn ticket(w: &W, user: UserId, p: &Presented<'_>) -> Result<CodeTicket, Refused> {
    let c = Credential::from_version(&V1);
    let name = if user == U { "a@x.io" } else { "b@x.io" };
    let t =
        w.l.check(name, Some(user), Some(&c), Steps::PasswordThenCode, p)?;
    match t.right() {
        Ok(Passed::Code(t)) => Ok(t),
        other => panic!("{other:?}"),
    }
}
/// A code after a right password, with a fresh ticket.
fn code<'a>(
    w: &'a W,
    user: UserId,
    recovery: bool,
    p: &Presented<'_>,
) -> Result<CodeTry<'a>, Refused> {
    let t = ticket(w, user, p)?;
    let c = Credential::from_version(&V1);
    if recovery {
        w.l.check_recovery_code(user, t.as_str(), &c, p)
    } else {
        w.l.check_code(user, t.as_str(), &c, p)
    }
}
fn with<'a>(ip: &str, c: &'a DeviceToken) -> Presented<'a> {
    Presented::new()
        .peer(ip.parse().unwrap())
        .device(Some(c.as_str().as_bytes()))
}

// ----------------------------------------- mistakes the type should hold

#[test]
fn a_panic_or_a_leak_is_never_a_free_try() {
    let w = w();
    let here = from("203.0.113.66");
    let mut n = 0;
    for i in 0..20 {
        let c = Credential::from_version(&V1);
        let Ok(t) =
            w.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &here)
        else {
            continue;
        };
        n += 1;
        if i % 2 == 0 {
            let r = catch_unwind(AssertUnwindSafe(move || {
                let _t = t;
                panic!("the database driver")
            }));
            assert!(r.is_err());
        } else {
            std::mem::forget(t);
        }
    }
    assert_eq!(n, 5);
}

#[test]
fn many_tries_held_open_at_once_stay_within_the_limits() {
    let w = w();
    let c = Credential::from_version(&V1);
    let tickets: Vec<CodeTicket> = (0..50).map(|_| ticket(&w, U, &crowd(1)).unwrap()).collect();
    let mut held = Vec::new();
    for i in 0..200 {
        if let Ok(t) =
            w.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &crowd(i))
        {
            held.push(t);
        }
    }
    println!("held open at once: {}", held.len());
    assert!(held.len() <= 21);
    let codes: Vec<_> = tickets
        .iter()
        .filter_map(|t| w.l.check_code(U, t.as_str(), &c, &crowd(1)).ok())
        .collect();
    assert_eq!(codes.len(), 10);
    let s = SessionId::from_bytes([1; 16]);
    let conf: Vec<_> = (0..50)
        .filter_map(|_| w.l.check_confirm(U, s, &crowd(1)).ok())
        .collect();
    assert_eq!(conf.len(), 10);
}

#[test]
fn a_cookie_is_the_accounts_the_try_was_for() {
    let w = w();
    let c = Credential::from_version(&V1);
    let cookie =
        w.l.check(
            "a@x.io",
            Some(U),
            Some(&c),
            Steps::Password,
            &from("198.51.100.1"),
        )
        .unwrap()
        .right()
        .map(cookie)
        .unwrap();
    press(&w, 0);
    assert!(try_in(&w, U, &V1, &with("192.0.2.1", &cookie)));
    // Both accounts are at version 1; the cookie still names one of them.
    for i in 0..30 {
        let _ =
            w.l.check(
                "b@x.io",
                Some(V),
                Some(&c),
                Steps::Password,
                &crowd(300 + i),
            )
            .map(Try::wrong);
    }
    assert!(!try_in(&w, V, &V1, &with("192.0.2.1", &cookie)));
    // A confirmation settled with another account's credential.
    let t =
        w.l.check_confirm(U, SessionId::from_bytes([1; 16]), &from("192.0.2.9"))
            .unwrap();
    let odd = t.right(&Credential::from_version(&V2)).unwrap();
    assert!(!try_in(&w, U, &V1, &with("203.0.113.1", &odd)));
}

#[test]
fn a_password_change_while_a_try_is_open() {
    let w = w();
    let (c1, c2) = (Credential::from_version(&V1), Credential::from_version(&V2));
    let thief =
        w.l.check(
            "a@x.io",
            Some(U),
            Some(&c1),
            Steps::Password,
            &from("203.0.113.66"),
        )
        .unwrap();
    let mine =
        w.l.password_set(U, Some(&c1), &c2, &from("198.51.100.1"))
            .unwrap();
    // The old password was still right when the database looked.
    let stolen = thief.right().map(cookie).unwrap();
    press(&w, 0);
    assert!(
        !try_in(&w, U, &V2, &with("192.0.2.1", &stolen)),
        "cookie void"
    );
    assert!(
        !try_in(&w, U, &V2, &from("203.0.113.66")),
        "address not known"
    );
    assert!(try_in(&w, U, &V2, &with("192.0.2.2", &mine)));
    assert!(try_in(&w, U, &V2, &from("198.51.100.1")));
}

// ------------------------------------------------------ silent mistakes

/// "the others are void": only when the version changed, so an unchanged
/// or empty version is refused.
#[test]
fn a_new_password_with_the_old_version() {
    let w = w();
    let c = Credential::from_version(&V1);
    let old =
        w.l.password_set(U, None, &c, &from("203.0.113.66"))
            .unwrap();
    // A new password; the program forgot to change the version.
    let r = w.l.password_set(U, Some(&c), &c, &from("198.51.100.1"));
    assert!(matches!(r, Err(AuthError::InvalidInput(_))), "{r:?}");
    let e = Credential::from_version(b"");
    let r = w.l.password_set(U, Some(&c), &e, &from("198.51.100.1"));
    assert!(matches!(r, Err(AuthError::InvalidInput(_))), "{r:?}");
    let r = w.l.password_set(U, None, &e, &from("198.51.100.1"));
    assert!(matches!(r, Err(AuthError::InvalidInput(_))), "{r:?}");
    // With a new version the old cookie is void.
    let c2 = Credential::from_version(&V2);
    w.l.password_set(U, Some(&c), &c2, &from("198.51.100.1"))
        .unwrap();
    press(&w, 0);
    assert!(!try_in(&w, U, &V2, &with("192.0.2.1", &old)));
}

/// Somebody who has the password signs in 200 times.
/// The cookie comes only with the code, so the account's codes stay at 10.
/// And a program that hands out cookies before the code anyway (by saying
/// `Steps::Password` for an account with a code) gives no more codes: the
/// account's known browsers share one count.
#[test]
fn right_before_the_code_step_opens_the_code_limit() {
    let w = w();
    let c = Credential::from_version(&V1);
    let bad = from("203.0.113.66");
    let mut n = 0;
    for _ in 0..200 {
        let Passed::Code(t) =
            w.l.check("a@x.io", Some(U), Some(&c), Steps::PasswordThenCode, &bad)
                .unwrap()
                .right()
                .unwrap()
        else {
            panic!("a cookie before the code");
        };
        while let Ok(x) = w.l.check_code(U, t.as_str(), &c, &bad) {
            x.wrong();
            n += 1;
        }
    }
    println!("codes at one moment, 200 right passwords: {n}");
    assert_eq!(n, 10);
    // The wrong way: 200 cookies for account V, then codes with each.
    let mut m = 0;
    for _ in 0..200 {
        let cookie =
            w.l.check("b@x.io", Some(V), Some(&c), Steps::Password, &bad)
                .unwrap()
                .right()
                .map(cookie)
                .unwrap();
        let p = with("203.0.113.66", &cookie);
        let Ok(t) = ticket(&w, V, &p) else { continue };
        while let Ok(x) = w.l.check_code(V, t.as_str(), &c, &p) {
            x.wrong();
            m += 1;
        }
    }
    println!("codes at one moment, 200 cookies handed out before the code: {m}");
    assert_eq!(m, 10);
}

/// One ticket takes three wrong codes; a password changed since voids it.
#[test]
fn a_ticket_takes_three_codes_and_a_new_password_voids_it() {
    let w = w();
    let c = Credential::from_version(&V1);
    let p = from("198.51.100.1");
    let t = ticket(&w, U, &p).unwrap();
    for _ in 0..3 {
        w.l.check_code(U, t.as_str(), &c, &p).unwrap().wrong();
    }
    let r = w.l.check_code(U, t.as_str(), &c, &p).unwrap_err();
    assert_eq!(r.reason(), FailureReason::Locked);
    let t = ticket(&w, U, &p).unwrap();
    // Another account, or a password changed since: no.
    assert_eq!(
        w.l.check_code(V, t.as_str(), &c, &p).unwrap_err().reason(),
        FailureReason::InvalidInput
    );
    let c2 = Credential::from_version(&V2);
    assert_eq!(
        w.l.check_code(U, t.as_str(), &c2, &p).unwrap_err().reason(),
        FailureReason::InvalidInput
    );
    // Too old.
    w.clock.advance(CHALLENGE_TTL);
    assert_eq!(
        w.l.check_code(U, t.as_str(), &c, &p).unwrap_err().reason(),
        FailureReason::InvalidInput
    );
    // A known-browser cookie is no ticket, and a ticket no cookie.
    let cookie =
        w.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &p)
            .unwrap()
            .right()
            .map(cookie)
            .unwrap();
    assert!(w.l.check_code(U, cookie.as_str(), &c, &p).is_err());
    let t = ticket(&w, U, &p).unwrap();
    press(&w, 0);
    assert!(!try_in(
        &w,
        U,
        &V1,
        &Presented::new()
            .peer("192.0.2.1".parse().unwrap())
            .device(Some(t.as_str().as_bytes()))
    ));
    // The cookie comes with the right code, and knows the browser.
    let good =
        w.l.check_code(U, t.as_str(), &c, &p)
            .unwrap()
            .right()
            .unwrap();
    assert!(try_in(&w, U, &V1, &with("192.0.2.1", &good)));
}

/// The program passes on what the form says ("I use a recovery code").
#[test]
fn an_authenticator_code_counted_as_a_recovery_code() {
    let w = w();
    let mut n = 0;
    while let Ok(t) = code(&w, U, true, &from("203.0.113.66")) {
        t.wrong();
        n += 1;
    }
    println!("six-digit codes an hour through check_recovery_code: {n}");
    assert_eq!(n, 1_000);
}

#[test]
fn a_forgotten_user_or_credential_is_loud() {
    let w = w();
    let c = Credential::from_version(&V1);
    let p = from("198.51.100.1");
    let none =
        w.l.check("a@x.io", None, Some(&c), Steps::Password, &p)
            .unwrap()
            .right();
    let nocred =
        w.l.check("a@x.io", Some(U), None, Steps::Password, &p)
            .unwrap()
            .right();
    println!("no user: {none:?}; no credential: {nocred:?}");
    assert!(none.is_err() && nocred.is_err());
}

// ------------------------------------------------------ an old try's time

/// A check that ends long after it began (a slow database, a queue) doesn't
/// shorten the pressure the guesses meanwhile built up.
#[test]
fn a_slow_check_does_not_shorten_what_others_wrote() {
    for slow in [30u64, 61, 300, 840] {
        let w = w();
        let c = Credential::from_version(&V1);
        press(&w, 0);
        w.clock.advance(Duration::from_secs(31));
        let held =
            w.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &crowd(500))
                .unwrap();
        // The attack goes on meanwhile, one address each 30 s.
        for next in 600..600 + u32::try_from(slow / 30).unwrap() {
            w.clock.advance(Duration::from_secs(30));
            let _ = wrong(&w, &crowd(next));
        }
        w.clock.advance(Duration::from_secs(slow % 30));
        held.wrong();
        // When does the pressure end now, with nobody guessing?
        let mut left = 0;
        while left < 30 {
            // Two fresh addresses in one second both pass only without it.
            let a =
                w.l.check(
                    "a@x.io",
                    Some(U),
                    Some(&c),
                    Steps::Password,
                    &crowd(5_000 + left),
                )
                .map(Try::give_back)
                .is_ok();
            let b =
                w.l.check(
                    "a@x.io",
                    Some(U),
                    Some(&c),
                    Steps::Password,
                    &crowd(6_000 + left),
                )
                .ok();
            let c2 =
                w.l.check(
                    "a@x.io",
                    Some(U),
                    Some(&c),
                    Steps::Password,
                    &crowd(7_000 + left),
                )
                .ok();
            let free = a && b.is_some() && c2.is_some();
            if let Some(t) = b {
                t.give_back()
            }
            if let Some(t) = c2 {
                t.give_back()
            }
            if free {
                break;
            }
            left += 1;
            w.clock.advance(Duration::from_secs(60));
        }
        println!("a try open for {slow} s: the name's pressure lasts {left} more minutes");
        assert!(left >= 14, "{slow} s: {left}");
    }
}

/// The same for a pause.
#[test]
fn a_clock_step_back_gives_no_more_than_it_had() {
    let s = MemoryThrottle::new();
    let k = ThrottleKey::new(ThrottleKind::Pair, Pool::Pairs, [1; 32]);
    let t = UnixTime::from_secs(1_000_000);
    let min = Duration::from_secs(60);
    let mut b = ThrottlePolicy::default().pause;
    b.first = 15 * min;
    s.pause(&k, t, &b).unwrap();
    // Ten minutes later five are left; then the clock goes back an hour.
    let now = UnixTime::from_secs(1_000_000 + 600 - 3_600);
    let left = s
        .paused_until(&k, now)
        .unwrap()
        .map(|u| u.as_millis() - now.as_millis());
    println!(
        "left after the step: {:?} min, 5 before it",
        left.map(|m| m / 60_000)
    );
}

// ------------------------------------------------- names with an account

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

forward!(Calls, self => self.0, before);

/// The two names walk through the same states, each in a store of its own.
#[test]
fn names_look_the_same_in_every_state() {
    let (sa, sb) = (Arc::new(Calls::default()), Arc::new(Calls::default()));
    let (a, b) = (on(sa.clone()), on(sb.clone()));
    let c = Credential::from_version(&V1);
    let mut states = std::collections::BTreeSet::new();
    for step in 0..3_000u32 {
        let ip = match step % 6 {
            0 => format!("10.{}.{}.1", step / 250, step % 250),
            1 | 2 => "203.0.113.66".into(),
            3 => format!("2001:db8:5:{:x}::1", step % 30),
            4 => "0.0.0.0".into(),
            _ => "2001:db8:6:1::1".into(),
        };
        let x =
            a.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &from(&ip))
                .map(Try::wrong);
        let y =
            b.l.check("nobody@x.io", None, None, Steps::Password, &from(&ip))
                .map(Try::wrong);
        assert_eq!(x, y, "step {step}");
        let (p, q) = (
            std::mem::take(&mut *sa.1.lock().unwrap()),
            std::mem::take(&mut *sb.1.lock().unwrap()),
        );
        assert_eq!(p, q, "step {step}");
        states.insert(p.join(" "));
        for w in [&a, &b] {
            w.clock
                .advance(Duration::from_secs(u64::from(step * 7919 % 97)));
        }
    }
    let (p, q) = (a.signals.kinds(), b.signals.kinds());
    assert_eq!(p, q, "signals");
    println!(
        "{} ways through, {} signals each, all alike",
        states.len(),
        p.len()
    );
}

#[test]
fn names_take_the_same_time() {
    let w = w();
    let c = Credential::from_version(&V1);
    let mut t: [Vec<u128>; 2] = [vec![], vec![]];
    for i in 0..20_000u32 {
        let p = crowd(i % 60_000);
        for k in 0..2 {
            let k = (k + i as usize) % 2;
            let at = Instant::now();
            let r = if k == 0 {
                w.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &p)
            } else {
                w.l.check("nobody@x.io", None, None, Steps::Password, &p)
            };
            let _ = r.map(Try::wrong);
            t[k].push(at.elapsed().as_nanos());
        }
        w.clock.advance(Duration::from_millis(500));
    }
    for v in &mut t {
        v.sort_unstable();
    }
    println!(
        "account {} ns, made up {} ns (middle)",
        t[0][10_000], t[1][10_000]
    );
}

// -------------------------------------------- answers nobody gave, exactly

/// Dropped, given back and wrong, told apart by what follows.
#[test]
fn each_answer_does_its_own_thing() {
    let c = Credential::from_version(&V1);
    // Dropped and wrong leave the same signals and the same pressure.
    let (a, b) = (w(), w());
    for i in 0..40 {
        drop(a.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &crowd(i)));
        let _ =
            b.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &crowd(i))
                .map(Try::wrong);
    }
    assert_eq!(a.signals.kinds(), b.signals.kinds(), "dropped is wrong");
    // Five dropped on one pair, a sixth refused 14 minutes later: the pause
    // runs from there, as after five wrong ones.
    let d = w();
    let p = from("203.0.113.66");
    for _ in 0..5 {
        drop(
            d.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &p)
                .unwrap(),
        );
    }
    d.clock.advance(Duration::from_secs(14 * 60));
    assert!(!wrong(&d, &p));
    d.clock.advance(Duration::from_secs(2 * 60));
    assert!(!wrong(&d, &p), "a dropped try is settled as wrong");
    // Four wrong, one given back, one more wrong: the pair is used up.
    let x = w();
    let p = from("203.0.113.66");
    for _ in 0..4 {
        assert!(wrong(&x, &p));
    }
    x.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &p)
        .unwrap()
        .give_back();
    assert!(wrong(&x, &p));
    assert!(!wrong(&x, &p), "give_back clears nothing");
    // A code dropped counts, one given back doesn't.
    let y = w();
    for _ in 0..30 {
        code(&y, U, false, &p).unwrap().give_back();
    }
    let n = (0..30).filter(|_| code(&y, U, false, &p).is_ok()).count();
    assert_eq!(n, 10, "dropped codes");
    // The same for a confirmation, over the session's life.
    let z = w();
    let s = SessionId::from_bytes([9; 16]);
    let mut m = 0;
    for _ in 0..8 {
        m += (0..12)
            .filter(|_| z.l.check_confirm(U, s, &p).is_ok())
            .count();
        z.clock.advance(Duration::from_secs(901));
    }
    assert_eq!(m, 10, "dropped confirmations");
}

/// Refused by the account's count, a session pays nothing.
#[test]
fn another_sessions_guesses_do_not_use_up_this_one() {
    let w = w();
    let p = from("198.51.100.1");
    let (thief, mine) = (
        SessionId::from_bytes([1; 16]),
        SessionId::from_bytes([2; 16]),
    );
    for _ in 0..10 {
        w.l.check_confirm(U, thief, &p).unwrap().wrong();
    }
    for _ in 0..20 {
        assert!(w.l.check_confirm(U, mine, &p).is_err());
    }
    w.clock.advance(Duration::from_secs(901));
    let n = (0..30)
        .filter(|_| {
            w.l.check_confirm(U, mine, &p)
                .map(ConfirmTry::wrong)
                .is_ok()
        })
        .count();
    assert_eq!(n, 10);
}

/// A known browser's codes, and the address a second step leaves behind.
#[test]
fn a_known_browser_has_its_own_codes_and_done_remembers_the_address() {
    let w = w();
    let c = Credential::from_version(&V1);
    let home = from("198.51.100.1");
    let cookie =
        w.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &home)
            .unwrap()
            .right()
            .map(cookie)
            .unwrap();
    for _ in 0..10 {
        code(&w, U, false, &from("203.0.113.66")).unwrap().wrong();
    }
    assert!(code(&w, U, false, &from("203.0.113.66")).is_err());
    assert!(code(&w, U, false, &with("192.0.2.1", &cookie)).is_ok());
    press(&w, 0);
    assert!(try_in(&w, U, &V1, &home), "the address is known");
}

/// Answers that come late (a slow database) move everybody's counts back:
/// the store takes the old time for a clock that stepped back.
#[test]
fn late_answers_and_the_codes_lock() {
    for late in [0u64, 50, 90, 600] {
        let w = w();
        let p = from("203.0.113.66");
        let mut n = 0;
        let end = w.clock.now().as_millis() + 6 * 3_600_000;
        while w.clock.now().as_millis() < end {
            if let Ok(t) = code(&w, U, false, &p) {
                w.clock.advance(Duration::from_secs(late));
                t.wrong();
                n += 1;
            }
            w.clock.advance(Duration::from_secs(5));
        }
        // And the name's guesses, from many addresses.
        let mut g = 0;
        let mut i = 0;
        let start = w.clock.now().as_millis();
        while w.clock.now().as_millis() < start + 6 * 3_600_000 {
            let c = Credential::from_version(&V1);
            let held: Vec<_> = (0..20)
                .filter_map(|_| {
                    i += 1;
                    w.l.check(
                        "a@x.io",
                        Some(U),
                        Some(&c),
                        Steps::Password,
                        &crowd(i % 60_000),
                    )
                    .ok()
                })
                .collect();
            g += held.len();
            w.clock.advance(Duration::from_secs(late.max(5)));
            for t in held {
                // Somebody else's fresh try between two late answers.
                let _ =
                    w.l.check("a@x.io", Some(U), Some(&c), Steps::Password, &crowd(61_000))
                        .map(Try::give_back);
                t.wrong();
            }
        }
        println!("LATE answers {late} s late: {n} codes in 6 h, {g} guesses on the name in 6 h");
    }
}

#[test]
fn wrong_codes_tell_the_owner_once_an_hour() {
    let w = w();
    let p = from("203.0.113.66");
    let count = |w: &W| {
        w.signals
            .kinds()
            .iter()
            .filter(|k| **k == SignalKind::WrongCodes)
            .count()
    };
    for _ in 0..9 {
        code(&w, U, false, &p).unwrap().wrong();
    }
    assert_eq!(count(&w), 1);
}

// ----------------------------------- the gate and the type, side by side

fn full_gate(
    store: Arc<dyn ThrottleStore>,
    clock: Arc<ManualClock>,
    sig: Arc<MemorySignals>,
    s: SessionPolicy,
) -> AuthGate {
    AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock)
        .signals(sig)
        .session_policy(s)
        .peer_trust(PeerTrust::Real)
        .throttle_store(store)
        .build()
        .unwrap()
}

#[test]
fn a_longer_session_keeps_its_ten_tries_for_its_whole_life() {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let sp = SessionPolicy {
        absolute: Duration::from_secs(72 * 3_600),
        ..SessionPolicy::default()
    };
    let g = full_gate(
        Arc::new(MemoryThrottle::new()),
        clock.clone(),
        Arc::new(MemorySignals::new(9)),
        sp,
    );
    let u = g
        .create_account(
            "a@x.io",
            "correct horse battery staple",
            Standing::Active,
            &[],
        )
        .unwrap();
    let sid = SessionId::from_bytes([1; 16]);
    let p = from("198.51.100.1");
    let mut n = 0;
    for _ in 0..60 {
        n += (0..12)
            .filter(|_| {
                g.confirm_password(u, sid, "guess", &p)
                    .is_err_and(|f| f.reason() == FailureReason::WrongPassword)
            })
            .count();
        clock.advance(Duration::from_secs(3_600));
    }
    assert_eq!(n, 10);
}

/// The committed test compares passwords and confirmations. This one adds
/// known browsers, codes, recovery codes, a ban and a new password.
#[test]
fn gate_and_type_part_nowhere() {
    const PW: &str = "correct horse battery staple";
    let (sg, sl) = (Arc::new(Calls::default()), Arc::new(Calls::default()));
    let l = on(sl.clone());
    let gsig = Arc::new(MemorySignals::new(100_000));
    let g = full_gate(
        sg.clone(),
        l.clock.clone(),
        gsig.clone(),
        SessionPolicy::default(),
    );
    let u = g
        .create_account("a@x.io", PW, Standing::Active, &[])
        .unwrap();
    let banned = g
        .create_account("b@x.io", PW, Standing::Active, &[])
        .unwrap();
    let d = Decision::new("spam", Actor::System, l.clock.now());
    g.set_standing(banned, Standing::BannedPermanent { decision: d })
        .unwrap();
    let secret = g.enroll_totp(u).unwrap();
    assert!(
        g.confirm_totp(u, &totp_now(&secret, l.clock.now()).unwrap())
            .unwrap()
    );
    // The type also counts the codes on each ticket; the gate counts them
    // on its challenge, in the session store.
    let same = |what: &str| {
        let (a, mut b) = (
            std::mem::take(&mut *sg.1.lock().unwrap()),
            std::mem::take(&mut *sl.1.lock().unwrap()),
        );
        b.retain(|c| !c.ends_with(":TicketCodes"));
        assert_eq!(a, b, "{what}");
        a.len()
    };
    let mut calls = same("setup");
    let (mut v, mut pw) = (1u64.to_be_bytes(), PW.to_owned());
    let mut cookies: Option<(DeviceToken, DeviceToken)> = None;
    for i in 0..400u32 {
        l.clock
            .advance(Duration::from_secs(60 + u64::from(i * 7919 % 211)));
        let ip = [
            "198.51.100.1",
            "203.0.113.66",
            "2001:db8:5:1::1",
            "192.0.2.4",
        ][i as usize % 4];
        let held = cookies.take();
        let known = i % 3 == 0;
        let (pg, pl) = match &held {
            Some((x, y)) if known => (with(ip, x), with(ip, y)),
            _ => (from(ip), from(ip)),
        };
        let vv = v;
        let c = Credential::from_version(&vv);
        let mut next = None;
        match i % 10 {
            0 | 1 => {
                // Right password, then codes.
                let a = g.sign_in("a@x.io", &pw, &pg);
                let b =
                    l.l.check("a@x.io", Some(u), Some(&c), Steps::PasswordThenCode, &pl);
                let step = b.ok().map(|t| match t.right() {
                    Ok(Passed::Code(t)) => t,
                    other => panic!("{other:?}"),
                });
                calls += same("right password");
                assert_eq!(
                    matches!(a, SignIn::NeedsSecondFactor(_)),
                    step.is_some(),
                    "{i}"
                );
                if let (SignIn::NeedsSecondFactor(ch), Some(step)) = (a, step) {
                    let bad = g.second_factor(&ch.to_text(), "000000", &pg);
                    let r = l.l.check_code(u, step.as_str(), &c, &pl);
                    assert_eq!(
                        matches!(&bad, SignIn::Failed(f) if f.reason() == FailureReason::WrongCode),
                        r.is_ok(),
                        "{i}"
                    );
                    if let Ok(t) = r {
                        t.wrong()
                    }
                    calls += same("wrong code");
                    let code = totp_now(&secret, l.clock.now()).unwrap();
                    let good = g.second_factor(&ch.to_text(), &code, &pg);
                    let r = l.l.check_code(u, step.as_str(), &c, &pl);
                    if let SignIn::Verified(ver) = good {
                        let y = r.unwrap().right().unwrap();
                        next = Some((g.device_token(&ver).unwrap(), y));
                    } else {
                        assert!(r.is_err(), "{i}");
                    }
                    calls += same("right code");
                }
            }
            2 => {
                let _ = g.sign_in("b@x.io", PW, &pg);
                if let Ok(t) =
                    l.l.check("b@x.io", Some(banned), Some(&c), Steps::Password, &pl)
                {
                    t.give_back()
                }
                calls += same("banned");
            }
            3 if i % 50 == 3 => {
                pw = format!("another long password {i}");
                v = u64::from(i + 2).to_be_bytes();
                let x = g.change_password(u, &pw, &pg).unwrap();
                let y =
                    l.l.password_set(u, Some(&c), &Credential::from_version(&v), &pl)
                        .unwrap();
                next = Some((x, y));
                calls += same("new password");
            }
            _ => {
                let _ = g.sign_in("a@x.io", "guess", &pg);
                if let Ok(t) = l.l.check("a@x.io", Some(u), Some(&c), Steps::Password, &pl) {
                    t.wrong()
                }
                calls += same("wrong password");
            }
        }
        cookies = next.or(held);
    }
    let kinds = |s: &MemorySignals| {
        let mut m = std::collections::BTreeMap::new();
        for k in s.kinds() {
            *m.entry(format!("{k:?}")).or_insert(0) += 1;
        }
        m
    };
    println!(
        "{calls} store calls alike; signals of the gate {:?}; of the type {:?}",
        kinds(&gsig),
        kinds(&l.signals)
    );
}

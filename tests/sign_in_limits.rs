//! The sign-in limits without the gate, for a program that checks passwords
//! itself, and proof that the gate runs the same code.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use auth_gate::*;

const PW: &str = "correct horse battery staple";

fn keys() -> GateKeys {
    GateKeys::derive(&[11; 32]).unwrap()
}

fn start() -> UnixTime {
    UnixTime::from_secs(1_700_000_000)
}

fn limits_on(store: Arc<dyn ThrottleStore>, clock: Arc<ManualClock>) -> SignInLimits {
    SignInLimits::builder(keys())
        .peer_trust(PeerTrust::Real)
        .throttle_store(store)
        .clock(clock)
        .build()
        .unwrap()
}

fn cookie(p: Passed) -> DeviceToken {
    match p {
        Passed::In(c) => c,
        Passed::Code(_) => panic!("a code ticket, not a cookie"),
    }
}

fn ticket(l: &SignInLimits, cred: &Credential<'_>, p: &Presented<'_>) -> CodeTicket {
    match l
        .check("a@x.io", Some(USER), Some(cred), Steps::PasswordThenCode, p)
        .unwrap()
        .right()
        .unwrap()
    {
        Passed::Code(t) => t,
        Passed::In(_) => panic!("a cookie before the code"),
    }
}

fn limits() -> (SignInLimits, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(start()));
    (
        limits_on(Arc::new(MemoryThrottle::new()), clock.clone()),
        clock,
    )
}

fn from(ip: &str) -> Presented<'static> {
    Presented::new().peer(ip.parse().unwrap())
}

const USER: UserId = UserId::from_u128(7);

/// Wrong passwords from one place until it is refused; how many were taken.
fn wrong_until_refused(l: &SignInLimits, p: &Presented<'_>, cred: &Credential<'_>) -> u32 {
    let mut n = 0;
    while let Ok(t) = l.check("a@x.io", Some(USER), Some(cred), Steps::Password, p) {
        t.wrong();
        n += 1;
        assert!(n < 100, "never refused");
    }
    n
}

#[test]
fn five_wrong_passwords_pause_the_pair() {
    let (l, clock) = limits();
    let v = 1u64.to_be_bytes();
    let cred = Credential::from_version(&v);
    let here = from("198.51.100.7");
    assert_eq!(wrong_until_refused(&l, &here, &cred), 5);
    let r = l
        .check("a@x.io", Some(USER), Some(&cred), Steps::Password, &here)
        .unwrap_err();
    assert_eq!(r.reason(), FailureReason::Throttled);
    assert_eq!(r.to_string(), FAILURE_MESSAGE);
    // Another address isn't held up.
    let t = l.check(
        "a@x.io",
        Some(USER),
        Some(&cred),
        Steps::Password,
        &from("203.0.113.9"),
    );
    assert!(t.is_ok());
    drop(t);
    clock.advance(Duration::from_secs(15 * 60));
    assert!(
        l.check("a@x.io", Some(USER), Some(&cred), Steps::Password, &here)
            .is_ok()
    );
}

#[test]
fn a_dropped_try_counts_as_wrong() {
    let (l, _) = limits();
    let v = 1u64.to_be_bytes();
    let cred = Credential::from_version(&v);
    let here = from("198.51.100.7");
    for _ in 0..5 {
        let _t = l
            .check("a@x.io", Some(USER), Some(&cred), Steps::Password, &here)
            .unwrap();
    }
    assert!(
        l.check("a@x.io", Some(USER), Some(&cred), Steps::Password, &here)
            .is_err()
    );
}

#[test]
fn given_back_tries_cost_nothing() {
    let (l, _) = limits();
    let v = 1u64.to_be_bytes();
    let cred = Credential::from_version(&v);
    let here = from("198.51.100.7");
    for _ in 0..50 {
        l.check("a@x.io", Some(USER), Some(&cred), Steps::Password, &here)
            .unwrap()
            .give_back();
    }
    assert_eq!(wrong_until_refused(&l, &here, &cred), 5);
}

#[test]
fn names_without_an_account_are_counted_too() {
    let (l, _) = limits();
    let here = from("198.51.100.7");
    let mut n = 0;
    while let Ok(t) = l.check("nobody@x.io", None, None, Steps::Password, &here) {
        t.wrong();
        n += 1;
        assert!(n < 100);
    }
    assert_eq!(n, 5);
}

#[test]
fn a_name_the_gate_would_not_take_is_refused_uncounted() {
    let (l, _) = limits();
    let here = from("198.51.100.7");
    for _ in 0..20 {
        let r = l.check("", None, None, Steps::Password, &here).unwrap_err();
        assert_eq!(r.reason(), FailureReason::InvalidInput);
    }
    assert!(
        l.check("a@x.io", None, None, Steps::Password, &here)
            .is_ok()
    );
}

#[test]
fn the_cookie_from_a_right_password_is_a_known_browser() {
    let (l, _) = limits();
    let v = 1u64.to_be_bytes();
    let cred = Credential::from_version(&v);
    let home = from("198.51.100.7");
    let cookie = l
        .check("a@x.io", Some(USER), Some(&cred), Steps::Password, &home)
        .unwrap()
        .right()
        .map(cookie)
        .unwrap();
    // A stranger pauses the pair at a café.
    let cafe = from("203.0.113.9");
    assert_eq!(wrong_until_refused(&l, &cafe, &cred), 5);
    // The owner's browser there still gets in.
    let known = Presented::new()
        .peer("203.0.113.9".parse().unwrap())
        .device(Some(cookie.as_str().as_bytes()));
    assert!(
        l.check("a@x.io", Some(USER), Some(&cred), Steps::Password, &known)
            .is_ok()
    );
    // A new password voids the cookie.
    let v2 = 2u64.to_be_bytes();
    let cred2 = Credential::from_version(&v2);
    assert!(
        l.check("a@x.io", Some(USER), Some(&cred2), Steps::Password, &known)
            .is_err()
    );
}

#[test]
fn password_set_knows_this_browser_and_voids_the_others() {
    let (l, _) = limits();
    let v = 1u64.to_be_bytes();
    let old = l
        .password_set(
            USER,
            None,
            &Credential::from_version(&v),
            &from("198.51.100.7"),
        )
        .unwrap();
    let v2 = 2u64.to_be_bytes();
    let cred2 = Credential::from_version(&v2);
    let new = l
        .password_set(
            USER,
            Some(&Credential::from_version(&v)),
            &cred2,
            &from("198.51.100.7"),
        )
        .unwrap();
    let cafe = from("203.0.113.9");
    assert_eq!(wrong_until_refused(&l, &cafe, &cred2), 5);
    let new_text = new.as_str().to_owned();
    let old_text = old.as_str().to_owned();
    let p_new = Presented::new()
        .peer("203.0.113.9".parse().unwrap())
        .device(Some(new_text.as_bytes()));
    let p_old = Presented::new()
        .peer("203.0.113.9".parse().unwrap())
        .device(Some(old_text.as_bytes()));
    assert!(
        l.check("a@x.io", Some(USER), Some(&cred2), Steps::Password, &p_new)
            .is_ok()
    );
    assert!(
        l.check("a@x.io", Some(USER), Some(&cred2), Steps::Password, &p_old)
            .is_err()
    );
}

#[test]
fn a_session_gets_ten_wrong_confirmations() {
    let (l, clock) = limits();
    let v = 1u64.to_be_bytes();
    let cred = Credential::from_version(&v);
    let here = from("198.51.100.7");
    let session = SessionId::from_bytes([3; 16]);
    // Right ones give the session's place back.
    for _ in 0..5 {
        let cookie = l.check_confirm(USER, session, &here).unwrap().right(&cred);
        assert!(cookie.is_ok());
    }
    clock.advance(Duration::from_secs(15 * 60));
    let mut wrong = 0;
    loop {
        match l.check_confirm(USER, session, &here) {
            Ok(t) => {
                t.wrong();
                wrong += 1;
            }
            Err(r) => {
                assert_eq!(r.reason(), FailureReason::Locked);
                // The account's 10 per 15 minutes come back; the session's
                // don't.
                if clock.now() > start() + Duration::from_secs(5 * 3600) {
                    break;
                }
                clock.advance(Duration::from_secs(15 * 60));
            }
        }
        assert!(wrong <= 10, "{wrong}");
    }
    assert_eq!(wrong, 10);
    // Another session of the account still can.
    assert!(
        l.check_confirm(USER, SessionId::from_bytes([4; 16]), &here)
            .is_ok()
    );
}

#[test]
fn ten_wrong_codes_lock_the_code_step() {
    let (l, _) = limits();
    let here = from("198.51.100.7");
    let v = 1u64.to_be_bytes();
    let cred = Credential::from_version(&v);
    for _ in 0..10 {
        let t = ticket(&l, &cred, &here);
        l.check_code(USER, t.as_str(), &cred, &here)
            .unwrap()
            .wrong();
    }
    let t = ticket(&l, &cred, &here);
    let r = l.check_code(USER, t.as_str(), &cred, &here).unwrap_err();
    assert_eq!(r.reason(), FailureReason::CodeStepLocked);
    // Recovery codes have their own count.
    assert!(
        l.check_recovery_code(USER, t.as_str(), &cred, &here)
            .is_ok()
    );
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

/// Records the store calls, by kind.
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
fn the_gate_and_the_limits_do_the_same_store_work() {
    let (gate_store, lim_store) = (Arc::new(Calls::default()), Arc::new(Calls::default()));
    let clock = Arc::new(ManualClock::new(start()));
    let gate = AuthGate::builder(keys())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .peer_trust(PeerTrust::Real)
        .throttle_store(gate_store.clone())
        .build()
        .unwrap();
    let user = gate
        .create_account("a@x.io", PW, Standing::Active, &[])
        .unwrap();
    let l = limits_on(lim_store.clone(), clock.clone());
    let v = 1u64.to_be_bytes();
    let cred = Credential::from_version(&v);
    let session = SessionId::from_bytes([3; 16]);

    // name, address, right password
    let script: Vec<(&str, &str, bool)> = (0..8)
        .map(|_| ("a@x.io", "198.51.100.7", false))
        .chain((0..8).map(|_| ("nobody@x.io", "198.51.100.8", false)))
        .chain([("a@x.io", "203.0.113.1", true)])
        .chain((0..30).map(|i| {
            if i % 2 == 0 {
                ("a@x.io", "192.0.2.5", false)
            } else {
                ("nobody@x.io", "192.0.2.6", false)
            }
        }))
        .chain([("a@x.io", "203.0.113.1", true)])
        .collect();
    for (step, (name, ip, right)) in script.iter().enumerate() {
        let p = from(ip);
        let pw = if *right { PW } else { "guess" };
        let _ = gate.sign_in(name, pw, &p);
        let (u, c) = if *name == "a@x.io" {
            (Some(user), Some(&cred))
        } else {
            (None, None)
        };
        if let Ok(t) = l.check(name, u, c, Steps::Password, &p) {
            if *right {
                let _ = t.right().unwrap();
            } else {
                t.wrong();
            }
        }
        if step % 7 == 0 {
            clock.advance(Duration::from_secs(61));
        }
    }
    for right in [false, true, false, false] {
        let p = from("203.0.113.1");
        let _ = gate.confirm_password(user, session, if right { PW } else { "guess" }, &p);
        if let Ok(t) = l.check_confirm(user, session, &p) {
            if right {
                t.right(&cred).unwrap();
            } else {
                t.wrong();
            }
        }
    }
    let (g, s) = (
        gate_store.1.lock().unwrap().clone(),
        lim_store.1.lock().unwrap().clone(),
    );
    println!("{} store calls each", g.len());
    assert!(g.len() > 100);
    assert_eq!(g, s);
}

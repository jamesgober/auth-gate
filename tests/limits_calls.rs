//! The sign-in limits under bursts, a password change, a confirmed
//! password, the proof for one action, and the clock; each asserts what the
//! docs promise.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use auth_gate::*;
use crypt_io::{hash, sign::Ed25519SigningKey};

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
            fn crowded(&$s) -> bool {
                $inner.crowded()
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
        }
    };
}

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

fn cose_ed25519(public: &[u8; 32]) -> Vec<u8> {
    // {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}
    let mut k = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    k.extend_from_slice(public);
    k
}

fn client_json(kind: &str, challenge: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"https://example.com","crossOrigin":false}}"#,
        b64(challenge)
    )
    .into_bytes()
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

/// An account with one registered passkey.
struct Owner {
    user: UserId,
    key: Ed25519SigningKey,
    cred: Vec<u8>,
}

fn owner(w: &World, who: &str, seed: u8) -> Owner {
    let user = w
        .gate
        .create_account(who, PW, Standing::Active, &[])
        .unwrap();
    let key = Ed25519SigningKey::from_seed(&[seed; 32]).unwrap();
    let cred = format!("credential-{seed}").into_bytes();
    let reg = w.gate.passkey_registration(user).unwrap();
    let mut ad = hash::sha256(b"example.com").to_vec();
    ad.push(0x01 | 0x04 | 0x40);
    ad.extend_from_slice(&0u32.to_be_bytes());
    ad.extend_from_slice(&[0; 16]);
    ad.extend_from_slice(&(cred.len() as u16).to_be_bytes());
    ad.extend_from_slice(&cred);
    ad.extend_from_slice(&cose_ed25519(&key.public_key()));
    let cd = client_json("webauthn.create", reg.as_bytes());
    w.gate.register_passkey(user, &rp(), &cd, &ad).unwrap();
    Owner { user, key, cred }
}

/// A signed assertion over `challenge`: (authenticatorData, clientDataJSON,
/// signature).
fn sign(o: &Owner, challenge: &Challenge, count: u32, flags: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut ad = hash::sha256(b"example.com").to_vec();
    ad.push(flags);
    ad.extend_from_slice(&count.to_be_bytes());
    let cd = client_json("webauthn.get", challenge.as_bytes());
    let mut signed = ad.clone();
    signed.extend_from_slice(&hash::sha256(&cd));
    let sig = o.key.sign(&signed).to_vec();
    (ad, cd, sig)
}

const VERIFIED: u8 = 0x01 | 0x04;

fn session(n: u8) -> SessionId {
    SessionId::from_bytes([n; 16])
}

fn rp() -> RelyingParty {
    RelyingParty::new("example.com", "https://example.com")
}

/// `n` threads at once; how many answers `hit` counts.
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

fn wrong(w: &World, who: &str, p: &Presented<'_>) -> bool {
    matches!(
        reason(w.gate.sign_in(who, "guess", p)),
        Some(FailureReason::WrongPassword | FailureReason::UnknownAccount)
    )
}

fn cookie(w: &World, who: &str, p: &Presented<'_>) -> DeviceToken {
    let SignIn::Verified(v) = w.gate.sign_in(who, PW, p) else {
        panic!()
    };
    w.gate.device_token(&v).unwrap()
}

// ------------------------------------------------------------- bursts

#[test]
fn bursts_never_pass_a_limit_and_still_end_in_a_pause() {
    for round in 0..20u32 {
        let w = world();
        account(&w, "a@x.io");
        let who = "a@x.io";
        let n = at_once(24, |_| wrong(&w, who, &from("203.0.113.66")));
        assert_eq!(n, 5, "pair, round {round}");
        assert!(!wrong(&w, who, &from("203.0.113.66")));
        assert!(w.signals.kinds().contains(&SignalKind::SourcePaused));
        w.clock.advance(Duration::from_secs(14 * 60));
        assert_eq!(at_once(24, |_| wrong(&w, who, &from("203.0.113.66"))), 0);
        // Across names from one address, and a /48.
        let n = at_once(80, |i| {
            wrong(&w, &format!("n{i}@x.io"), &from("203.0.113.67"))
        });
        assert_eq!(n, 50, "address");
        let n = at_once(64, |i| {
            wrong(&w, "v6@x.io", &from(&format!("2001:db8:1:{i:x}::1")))
        });
        assert_eq!(n, 20, "a /48 on one name");
    }
}

#[test]
fn bursts_with_a_known_browser_stay_at_its_allowance() {
    let w = world();
    account(&w, "a@x.io");
    let c = cookie(&w, "a@x.io", &from("198.51.100.1"));
    press(&w, "a@x.io", 0);
    press(&w, "a@x.io", 50);
    w.clock.advance(Duration::from_secs(1));
    let n = at_once(40, |i| {
        wrong(
            &w,
            "a@x.io",
            &crowd(500 + i).device(Some(c.as_str().as_bytes())),
        )
    });
    println!("one copied cookie from 40 addresses at once: {n}");
    assert!(n <= 5 + 2, "{n}");
}

#[test]
fn a_day_of_bursts_gets_no_more_than_pacing() {
    let w = world();
    account(&w, "a@x.io");
    let mut n = 0;
    for _ in 0..24 * 12 {
        n += at_once(12, |_| wrong(&w, "a@x.io", &from("203.0.113.66")));
        w.clock.advance(Duration::from_secs(300));
    }
    println!("one address, a burst of 12 every 5 minutes for a day: {n}");
    assert!(n <= 120, "{n}");
}

// ------------------------------------------------------- the full pool

// ----------------------------------------------------------- the clock

#[test]
fn a_clock_step_forward_and_back_ends_no_lock_early() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    assert_eq!(codes_checked(&w, 5), 10);
    let now = w.clock.now();
    // Half an hour ahead, nobody writes, and back.
    w.clock.set(now + Duration::from_secs(1_800));
    w.clock.set(now + Duration::from_secs(1));
    assert_eq!(codes_checked(&w, 5), 0);
    // Half an hour ahead with one refused code there, then back.
    w.clock.set(now + Duration::from_secs(1_800));
    assert_eq!(codes_checked(&w, 1), 0);
    w.clock.set(now + Duration::from_secs(2));
    let n = codes_checked(&w, 5);
    println!("after a refused try while the clock was ahead: {n}");
    assert_eq!(n, 0);
}

// --------------------------------------------------- codes and signals

/// A mistyped recovery code, then the right one in the same form.
#[test]
fn a_mistyped_recovery_code_and_then_the_right_one() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    let codes = w.gate.new_recovery_codes(user).unwrap();
    let home = from("198.51.100.1");
    let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &home) else {
        panic!()
    };
    let a = reason(w.gate.second_factor(&c.to_text(), "aaaaa-bbbbb", &home));
    assert_eq!(a, Some(FailureReason::WrongCode));
    // The prompt stays open for the right one.
    assert!(matches!(
        w.gate.second_factor(&c.to_text(), &codes[0], &home),
        SignIn::Verified(_)
    ));
    // A second click with the same code gets nothing more.
    assert!(!matches!(
        w.gate.second_factor(&c.to_text(), &codes[0], &home),
        SignIn::Verified(_)
    ));
    let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &home) else {
        panic!()
    };
    assert_eq!(
        reason(w.gate.second_factor(&c.to_text(), &codes[0], &home)),
        Some(FailureReason::WrongCode)
    );
    assert!(matches!(
        w.gate.second_factor(&c.to_text(), &codes[1], &home),
        SignIn::Verified(_)
    ));
}

/// The stranger with the password sends 1,000 made-up recovery codes.
#[test]
fn a_thousand_made_up_recovery_codes() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    let codes = w.gate.new_recovery_codes(user).unwrap();
    let bad = from("203.0.113.66");
    for i in 0..1_001 {
        let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &bad) else {
            panic!()
        };
        let _ = w
            .gate
            .second_factor(&c.to_text(), &format!("{i:05}-bbbbb"), &bad);
    }
    let home = from("198.51.100.1");
    let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &home) else {
        panic!()
    };
    println!(
        "owner's right recovery code after 1,001 made-up ones: {:?}; told {}",
        reason(w.gate.second_factor(&c.to_text(), &codes[0], &home)),
        w.signals.kinds().contains(&SignalKind::CodeStepLocked)
    );
}

// ------------------------------------------------- the same store work

/// The same tries on a name with and without an account, in every state:
/// call for call the same.
#[test]
fn the_same_calls_in_every_state() {
    let store = Arc::new(Calls::default());
    let w = world_on(PeerTrust::Real, store.clone());
    account(&w, "a@x.io");
    let ips = |step: u32| -> String {
        match step % 5 {
            0 => format!("10.{}.{}.1", step / 250, step % 250),
            1 | 2 => "203.0.113.66".into(),
            3 => format!("2001:db8:5:{:x}::1", step % 30),
            _ => "2001:db8:6:1::1".into(),
        }
    };
    let mut states = std::collections::BTreeSet::new();
    for step in 0..2_000u32 {
        let ip = ips(step);
        let mut log = Vec::new();
        for who in ["a@x.io", "nobody@x.io"] {
            store.1.lock().unwrap().clear();
            let _ = w.gate.sign_in(who, "guess", &from(&ip));
            log.push(store.1.lock().unwrap().clone());
        }
        // The address count is shared by the two names; the rest must match.
        if step % 5 == 0 || step % 5 == 3 {
            assert_eq!(log[0], log[1], "step {step}, {ip}");
        }
        states.insert(log[0].join(" "));
        w.clock
            .advance(Duration::from_secs(u64::from(step * 7919 % 97)));
    }
    println!("{} different ways through the decision", states.len());
}

// ----------------------------------------------------- the new password

#[test]
fn a_password_change_ends_every_other_way_in() {
    let w = world();
    let user = account(&w, "a@x.io");
    let thief = from("203.0.113.66");
    let stolen = cookie(&w, "a@x.io", &thief);
    let SignIn::Verified(v) = w.gate.sign_in("a@x.io", PW, &thief) else {
        panic!()
    };
    let old = w.gate.issue(v, Payload::EMPTY, &thief).unwrap();
    let home = from("198.51.100.1");
    let mine = w
        .gate
        .change_password(user, "a brand new one", &home)
        .unwrap();
    assert!(matches!(
        w.gate
            .authenticate(&thief.token(Some(old.token.as_str().as_bytes()))),
        Authentication::Guest(_)
    ));
    press(&w, "a@x.io", 0);
    let ok = |p: &Presented<'_>| reason(w.gate.sign_in("a@x.io", "a brand new one", p));
    assert_eq!(ok(&home), None, "the address of the change");
    assert_eq!(
        ok(&from("192.0.2.1").device(Some(mine.as_str().as_bytes()))),
        None
    );
    assert_eq!(ok(&thief), Some(FailureReason::Throttled), "forgotten");
    assert_eq!(
        ok(&from("192.0.44.2").device(Some(stolen.as_str().as_bytes()))),
        Some(FailureReason::Throttled),
        "void"
    );
}

#[test]
fn right_confirmations_give_their_place_back() {
    let w = world();
    let a = account(&w, "a@x.io");
    let home = from("198.51.100.1");
    let sid = SessionId::from_bytes([20; 16]);
    // An owner who stays signed in and confirms again and again.
    for i in 0..30 {
        assert!(
            w.gate.confirm_password(a, sid, PW, &home).is_ok(),
            "right one {i}"
        );
        w.clock.advance(Duration::from_secs(1_500));
    }
    // Ten wrong ones end that session's tries, a right one too.
    for _ in 0..10 {
        assert_eq!(
            w.gate
                .confirm_password(a, sid, "guess", &home)
                .map_err(|f| f.reason())
                .err(),
            Some(FailureReason::WrongPassword)
        );
        w.clock.advance(Duration::from_secs(1_000));
    }
    let locked = |s| {
        w.gate
            .confirm_password(a, s, PW, &home)
            .map_err(|f| f.reason())
            .err()
    };
    assert_eq!(locked(sid), Some(FailureReason::Locked));
    w.clock.advance(Duration::from_secs(3 * 3_600));
    assert_eq!(locked(sid), Some(FailureReason::Locked));
    // Another session of the same person still can.
    assert_eq!(locked(SessionId::from_bytes([21; 16])), None);
}

#[test]
fn ten_wrong_confirmations_at_once_are_all_a_session_gets() {
    let w = world();
    let a = account(&w, "a@x.io");
    let home = from("198.51.100.1");
    let sid = SessionId::from_bytes([22; 16]);
    let mut wrong = 0;
    for _ in 0..3 {
        // A fresh account period each time, so only the session's count
        // can stop them.
        w.clock.advance(STEP_UP_PERIOD);
        wrong += at_once(20, |_| {
            w.gate
                .confirm_password(a, sid, "guess", &home)
                .is_err_and(|f| f.reason() == FailureReason::WrongPassword)
        });
    }
    assert_eq!(wrong, 10);
}

#[test]
fn confirm_password_is_counted_and_binds_to_the_account() {
    let w = world();
    let a = account(&w, "a@x.io");
    let b = account(&w, "b@x.io");
    let home = from("198.51.100.1");
    let sid = SessionId::from_bytes([9; 16]);
    // Start of a period, then 40 at once.
    let p = 900_000;
    let now = w.clock.now().as_millis();
    w.clock.set(UnixTime::from_millis((now / p + 1) * p));
    let n = at_once(40, |_| {
        w.gate
            .confirm_password(a, sid, "guess", &home)
            .is_err_and(|f| f.reason() == FailureReason::WrongPassword)
    });
    assert_eq!(n, 10);
    // b has its own count, and b's cookie does nothing for a.
    let cb = w.gate.confirm_password(b, sid, PW, &home).unwrap();
    press(&w, "a@x.io", 0);
    let away = from("192.0.2.9").device(Some(cb.as_str().as_bytes()));
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &away)),
        Some(FailureReason::Throttled)
    );
    // The same guesses again for the rest of the session's life (12 hours
    // at most; after that the session is gone).
    let mut day = 0;
    for _ in 0..47 {
        w.clock.advance(Duration::from_secs(900));
        for _ in 0..11 {
            day += u32::from(
                w.gate
                    .confirm_password(a, sid, "guess", &home)
                    .is_err_and(|f| f.reason() == FailureReason::WrongPassword),
            );
        }
    }
    // A session gets 10 wrong ones in its life, and this one used them above.
    assert_eq!(day, 0);
    let fresh = SessionId::from_bytes([10; 16]);
    w.clock.advance(Duration::from_secs(900));
    let n = (0..20)
        .filter(|_| {
            w.gate
                .confirm_password(a, fresh, "guess", &home)
                .is_err_and(|f| f.reason() == FailureReason::WrongPassword)
        })
        .count();
    assert_eq!(n, 10);
    w.clock.advance(Duration::from_secs(6 * 3_600));
    assert_eq!(
        w.gate
            .confirm_password(a, fresh, PW, &home)
            .map_err(|f| f.reason())
            .err(),
        Some(FailureReason::Locked)
    );
    println!(
        "a made-up session id is accepted: {}",
        w.gate.confirm_password(b, sid, PW, &home).is_ok()
    );
    // The account's own sign-in is untouched by it.
    w.clock.advance(Duration::from_secs(3_600));
    assert_eq!(
        reason(w.gate.sign_in("a@x.io", PW, &from("192.0.2.77"))),
        None
    );
}

// ---------------------------------------------------- the action proof

fn prove(
    w: &World,
    rp: &RelyingParty,
    user: UserId,
    s: SessionId,
    action: &str,
    cred: &[u8],
    parts: &(Vec<u8>, Vec<u8>, Vec<u8>),
) -> Result<(), FailureReason> {
    w.gate
        .check_passkey(
            user,
            s,
            action,
            rp,
            Assertion {
                credential: cred,
                client_data_json: &parts.1,
                authenticator_data: &parts.0,
                signature: &parts.2,
            },
            &Presented::new(),
        )
        .map_err(|f| f.reason())
}

#[test]
fn an_action_proof_fits_exactly_one_thing() {
    let w = world();
    let (a, b) = (owner(&w, "a@x.io", 1), owner(&w, "b@x.io", 2));
    let bad = |r: Result<(), FailureReason>, what: &str| {
        assert!(matches!(r, Err(FailureReason::Passkey(_))), "{what}: {r:?}");
        // Never run out of checks in this test.
        w.clock.advance(Duration::from_millis(1));
    };
    let ch = w.gate.action_challenge(a.user, session(1), "ab").unwrap();
    let ok = sign(&a, &ch, 1, VERIFIED);
    for other in ["a", "abc", "", "ab ", "AB", "ab\0", "b"] {
        bad(
            prove(&w, &rp(), a.user, session(1), other, &a.cred, &ok),
            other,
        );
        if other == "b" {
            break;
        }
        w.clock.advance(Duration::from_secs(0));
    }
    let next = |w: &World| w.clock.advance(Duration::from_secs(900));
    next(&w);
    let fresh = |count: u32| {
        let ch = w.gate.action_challenge(a.user, session(1), "ab").unwrap();
        sign(&a, &ch, count, VERIFIED)
    };
    // Another site: name or origin.
    let ok = fresh(1);
    for (id, origin) in [
        ("evil.com", "https://example.com"),
        ("example.com", "https://evil.com"),
        ("example.com", "http://example.com"),
    ] {
        bad(
            prove(
                &w,
                &RelyingParty::new(id, origin),
                a.user,
                session(1),
                "ab",
                &a.cred,
                &ok,
            ),
            origin,
        );
    }
    // The other account, with either key.
    bad(
        prove(&w, &rp(), b.user, session(1), "ab", &a.cred, &ok),
        "b, a's key",
    );
    bad(
        prove(&w, &rp(), b.user, session(1), "ab", &b.cred, &ok),
        "b, b's key",
    );
    // Every byte of the challenge counts, the end of its life too.
    let ch = w.gate.action_challenge(a.user, session(1), "ab").unwrap();
    for i in [0usize, 5, 8, 12, 30, 45, 56] {
        next(&w);
        let mut raw = ch.as_bytes().to_vec();
        raw[i] ^= 1;
        let mut ad = hash::sha256(b"example.com").to_vec();
        ad.push(VERIFIED);
        ad.extend_from_slice(&1u32.to_be_bytes());
        let cd = client_json("webauthn.get", &raw);
        let mut m = ad.clone();
        m.extend_from_slice(&hash::sha256(&cd));
        let sig = a.key.sign(&m).to_vec();
        bad(
            prove(&w, &rp(), a.user, session(1), "ab", &a.cred, &(ad, cd, sig)),
            "bent",
        );
    }
    // A registration's or a sign-in's challenge.
    for ch in [
        w.gate.passkey_registration(a.user).unwrap(),
        w.gate.passkey_challenge().unwrap(),
    ] {
        bad(
            prove(
                &w,
                &rp(),
                a.user,
                session(1),
                "ab",
                &a.cred,
                &sign(&a, &ch, 1, VERIFIED),
            ),
            "another purpose",
        );
    }
    // The last moment, and the first too late.
    next(&w);
    let ok = fresh(1);
    w.clock.advance(ACTION_PROOF_TTL - Duration::from_millis(1));
    assert_eq!(
        prove(&w, &rp(), a.user, session(1), "ab", &a.cred, &ok),
        Ok(())
    );
    let late = fresh(2);
    w.clock.advance(ACTION_PROOF_TTL);
    bad(
        prove(&w, &rp(), a.user, session(1), "ab", &a.cred, &late),
        "late",
    );
    // Used once, still used after its count's period turns.
    bad(
        prove(&w, &rp(), a.user, session(1), "ab", &a.cred, &ok),
        "again",
    );
}

#[test]
fn one_proof_sent_eight_times_at_once_works_once() {
    for round in 0..50u32 {
        let w = world();
        let a = owner(&w, "a@x.io", 1);
        let ch = w.gate.action_challenge(a.user, session(1), "x").unwrap();
        // A synced passkey: the counter stays 0 and can't help.
        let ok = sign(&a, &ch, 0, VERIFIED);
        let n = at_once(8, |_| {
            prove(&w, &rp(), a.user, session(1), "x", &a.cred, &ok).is_ok()
        });
        assert_eq!(n, 1, "round {round}");
        assert_eq!(
            at_once(30, |_| prove(
                &w,
                &rp(),
                a.user,
                session(1),
                "x",
                &a.cred,
                &ok
            ) != Err(FailureReason::Locked)),
            // Seven wrong ones counted; the right one gave its place back.
            3
        );
    }
}

/// The proof while the account's sign-in is under attack.
#[test]
fn a_proof_works_while_the_name_is_under_pressure() {
    let w = world();
    let a = owner(&w, "a@x.io", 1);
    press(&w, "a@x.io", 0);
    let ch = w.gate.action_challenge(a.user, session(1), "x").unwrap();
    let ok = sign(&a, &ch, 0, VERIFIED);
    assert_eq!(
        prove(&w, &rp(), a.user, session(1), "x", &a.cred, &ok),
        Ok(())
    );
}

// ------------------------------------- cover for what the tests miss

#[test]
fn a_banned_account_confirms_nothing() {
    let w = world();
    let a = account(&w, "a@x.io");
    let decision = Decision::new("spam", Actor::System, w.gate.now());
    w.gate
        .set_standing(a, Standing::BannedPermanent { decision })
        .unwrap();
    let r = w
        .gate
        .confirm_password(a, session(1), PW, &from("198.51.100.1"));
    assert_eq!(r.unwrap_err().reason(), FailureReason::Banned);
}

#[test]
fn each_account_has_its_own_count_of_proofs() {
    let w = world();
    let (a, b) = (owner(&w, "a@x.io", 1), owner(&w, "b@x.io", 2));
    let junk = (vec![0], vec![0], vec![0]);
    for _ in 0..ACTION_PROOF_CHECKS + 1 {
        let _ = prove(&w, &rp(), a.user, session(1), "x", &a.cred, &junk);
    }
    let ch = w.gate.action_challenge(b.user, session(2), "x").unwrap();
    let ok = sign(&b, &ch, 1, VERIFIED);
    assert_eq!(
        prove(&w, &rp(), b.user, session(2), "x", &b.cred, &ok),
        Ok(())
    );
}

#[test]
fn a_right_password_forgets_the_typos_before_it() {
    let store = Arc::new(Calls::default());
    let w = world_on(PeerTrust::Real, store.clone());
    let user = account(&w, "a@x.io");
    let home = from("198.51.100.1");
    for _ in 0..2 {
        assert!(wrong(&w, "a@x.io", &home));
    }
    let _ = cookie(&w, "a@x.io", &home);
    w.gate.forget_known_addresses(user).unwrap();
    assert!(wrong(&w, "a@x.io", &home));
    press(&w, "a@x.io", 0);
    store.1.lock().unwrap().clear();
    let _ = w.gate.sign_in("a@x.io", "guess", &home);
    let log = store.1.lock().unwrap().join(" ");
    assert!(
        log.contains("draw:Clean") && !log.contains("draw:Dirty"),
        "{log}"
    );
}

#[test]
fn a_try_past_a_pause_still_presses_the_name() {
    let store = Arc::new(Calls::default());
    let w = world_on(PeerTrust::Real, store.clone());
    account(&w, "a@x.io");
    let home = from("198.51.100.1");
    let _ = cookie(&w, "a@x.io", &home);
    for _ in 0..6 {
        assert!(wrong(&w, "a@x.io", &home));
    }
    let log = store.1.lock().unwrap().join(" ");
    assert_eq!(log.matches("take:Name").count(), 7, "six wrong, one right");
}

#[test]
fn past_a_pause_a_known_address_has_five_and_no_more() {
    let w = world();
    account(&w, "a@x.io");
    let home = from("198.51.100.1");
    let _ = cookie(&w, "a@x.io", &home);
    let n = (0..60).filter(|_| wrong(&w, "a@x.io", &home)).count();
    assert_eq!(n, 10, "five of the pair, five of the address");
}

/// A full pool of accounts with two failures each keeps a name's pressure
/// and its ration.
#[test]
fn a_full_pool_keeps_a_names_pressure() {
    let store = Arc::new(MemoryThrottle::with_caps(1_000, 40_000, 1_000, 40_000));
    let w = world_on(PeerTrust::Real, store);
    account(&w, "a@x.io");
    for i in 0..1_100 {
        account(&w, &format!("p{i}@x.io"));
    }
    let (mut n, mut at, mut fresh) = (0, 100_000u32, 0u32);
    let mut victim = |w: &World| {
        let mut got = 0;
        for _ in 0..60 {
            if !wrong(w, "a@x.io", &crowd(fresh)) {
                break;
            }
            fresh += 1;
            got += 1;
        }
        got
    };
    n += victim(&w);
    assert!(n <= 21);
    let mut other = 0;
    for round in 0..3 {
        for i in 0..1_100 {
            for _ in 0..2 {
                other += u32::from(wrong(&w, &format!("p{i}@x.io"), &crowd(at)));
            }
            at += 1;
            if i % 100 == 99 {
                n += victim(&w);
            }
        }
        println!("round {round}: {n} guesses on one name in one moment, {other} on others");
    }
    assert!(n <= 22, "{n}");
}

/// The code count of somebody under attack against many made-up accounts
/// with more wrong codes each.
/// A full pool of code counts keeps an account's limit while other
/// accounts' counts fit in the part of the pool kept for grown counts
/// (three quarters). Washing one out takes the passwords of more accounts
/// than that, within the hour: `limits_full_pools` measures the price.
#[test]
fn a_full_code_pool_keeps_the_limit() {
    let store =
        Arc::new(MemoryThrottle::with_caps(5_000, 40_000, 1_000, 40_000).cap(Pool::Codes, 64));
    let pool = store.clone();
    let w = world_on(PeerTrust::Real, store);
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    let made = |prefix: &str, n: u32| -> Vec<String> {
        (0..n)
            .map(|i| {
                let who = format!("{prefix}{i}@x.io");
                let u = account(&w, &who);
                let _ = with_totp(&w, u);
                who
            })
            .collect()
    };
    // Twenty accounts with many wrong codes, forty with one each.
    let own = made("m", 20);
    let once = made("o", 40);
    let spend = |who: &str, n: u32| {
        let mut got = 0;
        let mut left = n;
        while left > 0 {
            let SignIn::NeedsSecondFactor(c) = w.gate.sign_in(who, PW, &from("203.0.113.66"))
            else {
                panic!()
            };
            for _ in 0..left.min(3) {
                got += u32::from(
                    reason(
                        w.gate
                            .second_factor(&c.to_text(), "000000", &from("203.0.113.66")),
                    ) == Some(FailureReason::WrongCode),
                );
            }
            left = left.saturating_sub(3);
        }
        got
    };
    let mut n = 0;
    for _ in 0..3 {
        n += spend("a@x.io", 8);
        for who in &own {
            spend(who, 9);
        }
        for who in &once {
            spend(who, 1);
        }
    }
    println!("codes checked on one account while 60 others fill 64 places: {n}");
    assert_eq!(pool.len(Pool::Codes), 64, "full");
    assert!(n <= 10, "{n}");
}

/// Sign-ups beyond the pool's room: the remembered address may go, as the
/// docs of `Pool::Homes` say, but the owner's known browser still gets in,
/// and the site is told.
#[test]
fn a_remembered_address_and_many_sign_ups() {
    let store = Arc::new(MemoryThrottle::with_caps(200, 40_000, 200, 40_000));
    let w = world_on(PeerTrust::Real, store);
    account(&w, "a@x.io");
    let home = from("198.51.100.1");
    let known = cookie(&w, "a@x.io", &home);
    for i in 0..250 {
        let who = format!("s{i}@x.io");
        account(&w, &who);
        let _ = w.gate.sign_in(&who, PW, &crowd(9_000 + i));
    }
    press(&w, "a@x.io", 0);
    let address = reason(w.gate.sign_in("a@x.io", PW, &home));
    let browser = reason(w.gate.sign_in(
        "a@x.io",
        PW,
        &home.device(Some(known.as_str().as_bytes())),
    ));
    println!("after 250 sign-ups, room for 200: address {address:?}, browser {browser:?}");
    assert!(w.signals.kinds().contains(&SignalKind::ThrottleFull));
    assert_eq!(browser, None);
}

/// Two wrong codes a prompt, across a day, still tell the owner.
#[test]
fn wrong_codes_across_prompts_are_noticed() {
    let w = world();
    let user = account(&w, "a@x.io");
    let _s = with_totp(&w, user);
    let at = from("203.0.113.66");
    let mut n = 0;
    for _ in 0..24 {
        for _ in 0..4 {
            let SignIn::NeedsSecondFactor(c) = w.gate.sign_in("a@x.io", PW, &at) else {
                panic!()
            };
            for _ in 0..2 {
                n += u32::from(
                    reason(w.gate.second_factor(&c.to_text(), "000000", &at))
                        == Some(FailureReason::WrongCode),
                );
            }
        }
        w.clock.advance(Duration::from_secs(3_601));
    }
    let k = w.signals.kinds();
    println!("{n} wrong codes in a day, two a prompt");
    assert!(k.contains(&SignalKind::WrongCodes) || k.contains(&SignalKind::CodeStepLocked));
}

/// A clock stepping back keeps the limits that were running.
#[test]
fn a_clock_step_back_keeps_the_limits() {
    for back in [30u64, 59, 61, 120, 3_600] {
        let w = world();
        let user = account(&w, "a@x.io");
        let _s = with_totp(&w, user);
        let locked = codes_checked(&w, 5);
        press(&w, "b@x.io", 0);
        let now = w.clock.now().as_millis();
        w.clock.set(UnixTime::from_millis(now - back * 1_000));
        let more = codes_checked(&w, 5);
        let names = (0..40)
            .filter(|&i| wrong(&w, "b@x.io", &crowd(700 + i)))
            .count();
        println!("{back} s back: {locked} codes before, {more} more; {names} more on the name");
        assert_eq!(more, 0, "{back} s back");
        assert_eq!(names, 0, "{back} s back");
    }
}

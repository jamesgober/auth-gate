//! `AuthGate::check_totp`: a fresh authenticator code from a signed-in
//! account, on its own count.

use std::{
    net::IpAddr,
    sync::{Arc, Barrier},
    time::Duration,
};

use auth_gate::*;

const PW: &str = "correct horse battery staple";
const LIMIT: u32 = 10;

struct World {
    gate: AuthGate,
    clock: Arc<ManualClock>,
    signals: Arc<MemorySignals>,
}

fn world() -> World {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let signals = Arc::new(MemorySignals::new(100_000));
    let gate = AuthGate::builder(GateKeys::derive(&[9; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .lockout_policy(LockoutPolicy {
            failures: LIMIT,
            ..LockoutPolicy::default()
        })
        .clock(clock.clone())
        .signals(signals.clone())
        .build()
        .unwrap();
    World {
        gate,
        clock,
        signals,
    }
}

fn client() -> Presented<'static> {
    let ip: IpAddr = "198.51.100.9".parse().unwrap();
    Presented::new().peer(ip)
}

/// An account with a confirmed authenticator, its enrolment step behind it.
fn with_totp(w: &World) -> (UserId, TotpSecret) {
    let user = w
        .gate
        .create_account("a@example.com", PW, Standing::Active, &[])
        .unwrap();
    let secret = w.gate.enroll_totp(user).unwrap();
    let code = totp_now(&secret, w.gate.now()).unwrap();
    assert!(w.gate.confirm_totp(user, &code).unwrap());
    w.clock.advance(Duration::from_secs(30));
    (user, secret)
}

/// A code wrong for every step the check accepts at `now`.
fn wrong_code(secret: &TotpSecret, now: UnixTime) -> String {
    let valid: Vec<String> = [-30i64, 0, 30]
        .iter()
        .map(|d| {
            totp_now(
                secret,
                UnixTime::from_secs((now.as_secs() as i64 + d) as u64),
            )
            .unwrap()
        })
        .collect();
    (0..)
        .map(|i| format!("{i:06}"))
        .find(|c| !valid.contains(c))
        .unwrap()
}

fn locked(w: &World, user: UserId) -> bool {
    let a = w.gate.identities().account(user).unwrap().unwrap();
    a.locked_until.is_some_and(|t| w.gate.now() < t)
}

fn reason(r: Result<(), Failure>) -> FailureReason {
    r.expect_err("refused").reason()
}

#[test]
fn a_fresh_code_passes_once() {
    let w = world();
    let (user, secret) = with_totp(&w);
    let code = totp_now(&secret, w.gate.now()).unwrap();
    assert_eq!(w.gate.check_totp(user, &code, &client()), Ok(()));
    let again = w.gate.check_totp(user, &code, &client());
    assert_eq!(reason(again), FailureReason::Replayed);
    assert!(w.signals.kinds().contains(&SignalKind::FactorReplayed));
}

#[test]
fn checks_are_capped_per_period_without_locking_the_account() {
    let w = world();
    let (user, secret) = with_totp(&w);
    let wrong = wrong_code(&secret, w.gate.now());
    for _ in 0..STEP_UP_CHECKS {
        let r = w.gate.check_totp(user, &wrong, &client());
        assert_eq!(reason(r), FailureReason::WrongCode);
    }
    // The period's checks are used up: even the right code waits.
    let right = totp_now(&secret, w.gate.now()).unwrap();
    assert_eq!(
        reason(w.gate.check_totp(user, &right, &client())),
        FailureReason::Locked
    );
    // The account itself is not locked: sign-in works.
    assert!(!locked(&w, user));
    assert!(matches!(
        w.gate.sign_in("a@example.com", PW, &client()),
        SignIn::NeedsSecondFactor(_)
    ));
    // The next period checks again.
    w.clock.advance(STEP_UP_PERIOD);
    let right = totp_now(&secret, w.gate.now()).unwrap();
    assert_eq!(w.gate.check_totp(user, &right, &client()), Ok(()));
}

#[test]
fn sign_in_failures_and_step_up_codes_never_block_each_other() {
    let w = world();
    let (user, secret) = with_totp(&w);
    // Wrong codes here don't count toward the sign-in lock.
    let wrong = wrong_code(&secret, w.gate.now());
    for _ in 0..STEP_UP_CHECKS {
        let _ = w.gate.check_totp(user, &wrong, &client());
    }
    for _ in 0..LIMIT - 1 {
        let _ = w
            .gate
            .sign_in("a@example.com", "not the password", &client());
    }
    assert!(
        !locked(&w, user),
        "step-up codes are not on the sign-in count"
    );
    // A stranger's wrong passwords lock sign-in; the signed-in owner's
    // step-up check still works.
    let _ = w
        .gate
        .sign_in("a@example.com", "not the password", &client());
    assert!(locked(&w, user));
    w.clock.advance(STEP_UP_PERIOD);
    let right = totp_now(&secret, w.gate.now()).unwrap();
    assert_eq!(w.gate.check_totp(user, &right, &client()), Ok(()));
}

#[test]
fn a_right_code_clears_the_sign_in_count() {
    let w = world();
    let (user, secret) = with_totp(&w);
    for _ in 0..LIMIT - 1 {
        let _ = w
            .gate
            .sign_in("a@example.com", "not the password", &client());
    }
    let right = totp_now(&secret, w.gate.now()).unwrap();
    assert_eq!(w.gate.check_totp(user, &right, &client()), Ok(()));
    // The count started again: one more wrong password does not lock.
    let _ = w
        .gate
        .sign_in("a@example.com", "not the password", &client());
    assert!(!locked(&w, user));
}

#[test]
fn every_refusal_reads_the_same() {
    let w = world();
    let (user, secret) = with_totp(&w);
    let codes = w.gate.new_recovery_codes(user).unwrap();
    let wrong = wrong_code(&secret, w.gate.now());
    let right = totp_now(&secret, w.gate.now()).unwrap();
    assert_eq!(w.gate.check_totp(user, &right, &client()), Ok(()));
    let refusals = [
        w.gate.check_totp(user, &wrong, &client()),
        w.gate.check_totp(user, &right, &client()),
        w.gate.check_totp(user, &codes[0], &client()),
        w.gate.check_totp(UserId::from_u128(1), &right, &client()),
    ];
    let reasons: Vec<_> = refusals.iter().map(|r| r.unwrap_err().reason()).collect();
    assert_eq!(
        reasons,
        [
            FailureReason::WrongCode,
            FailureReason::Replayed,
            FailureReason::WrongCode,
            FailureReason::UnknownAccount,
        ]
    );
    for r in refusals {
        assert_eq!(r.unwrap_err().message(), FAILURE_MESSAGE);
    }
}

#[test]
fn recovery_codes_are_not_accepted() {
    let w = world();
    let (user, _) = with_totp(&w);
    let codes = w.gate.new_recovery_codes(user).unwrap();
    let r = w.gate.check_totp(user, &codes[0], &client());
    assert_eq!(reason(r), FailureReason::WrongCode);
}

#[test]
fn an_account_without_a_confirmed_authenticator_is_refused() {
    let w = world();
    let user = w
        .gate
        .create_account("b@example.com", PW, Standing::Active, &[])
        .unwrap();
    let secret = w.gate.enroll_totp(user).unwrap();
    // Enrolled but never confirmed: the code is right, the check still says no.
    let code = totp_now(&secret, w.gate.now()).unwrap();
    assert_eq!(
        reason(w.gate.check_totp(user, &code, &client())),
        FailureReason::WrongCode
    );
}

#[test]
fn a_banned_account_is_refused() {
    let w = world();
    let (user, secret) = with_totp(&w);
    w.gate
        .set_standing(
            user,
            Standing::BannedPermanent {
                decision: Decision::new("spam", Actor::System, w.gate.now()),
            },
        )
        .unwrap();
    let code = totp_now(&secret, w.gate.now()).unwrap();
    assert_eq!(
        reason(w.gate.check_totp(user, &code, &client())),
        FailureReason::Banned
    );
}

/// Two requests with one code at the same moment: exactly one passes, in
/// every round.
#[test]
fn two_requests_racing_with_one_code() {
    let w = world();
    let (user, secret) = with_totp(&w);
    for round in 0..200 {
        let code = totp_now(&secret, w.gate.now()).unwrap();
        let start = Barrier::new(2);
        let results: Vec<Result<(), Failure>> = std::thread::scope(|s| {
            let racers: Vec<_> = (0..2)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        w.gate.check_totp(user, &code, &client())
                    })
                })
                .collect();
            racers.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let passed = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(passed, 1, "round {round}: {results:?}");
        let loser = results.into_iter().find(Result::is_err).unwrap();
        assert_eq!(reason(loser), FailureReason::Replayed, "round {round}");
        w.clock.advance(STEP_UP_PERIOD);
    }
}

/// Many wrong codes at once: no more than the period's checks are ever
/// made; the rest are refused unchecked, and the account stays unlocked.
#[test]
fn a_burst_of_wrong_codes_never_gets_past_the_limit() {
    let w = world();
    let (user, secret) = with_totp(&w);
    let wrong = wrong_code(&secret, w.gate.now());
    let threads = 32;
    let start = Barrier::new(threads);
    let reasons: Vec<FailureReason> = std::thread::scope(|s| {
        let racers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    reason(w.gate.check_totp(user, &wrong, &client()))
                })
            })
            .collect();
        racers.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let checked = reasons
        .iter()
        .filter(|r| **r == FailureReason::WrongCode)
        .count();
    assert_eq!(
        checked,
        usize::from(STEP_UP_CHECKS),
        "{checked} codes checked"
    );
    assert!(
        reasons
            .iter()
            .all(|r| matches!(r, FailureReason::WrongCode | FailureReason::Locked))
    );
    assert!(!locked(&w, user), "step-up codes never lock the account");
}

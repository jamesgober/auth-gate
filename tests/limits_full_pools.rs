//! Every limit with its pool full: of one-time counts, of grown ones, and
//! of both, through the gate and through `SignInLimits`. A full pool may
//! push out old counts, but never the counts somebody is guessing against
//! right now, and never one try's counts each other.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use auth_gate::*;

const PW: &str = "correct horse battery staple";
const V1: [u8; 8] = 1u64.to_be_bytes();

/// What fills a pool.
#[derive(Clone, Copy, Debug)]
enum Fill {
    /// One-time counts: one failure each.
    Fresh,
    /// Grown counts: three failures each.
    Grown,
    /// Both, in turn.
    Mixed,
}

const FILLS: [Fill; 3] = [Fill::Fresh, Fill::Grown, Fill::Mixed];

impl Fill {
    fn tries(self, i: u32) -> u32 {
        match self {
            Self::Fresh => 1,
            Self::Grown => 3,
            Self::Mixed => 1 + 2 * (i % 2),
        }
    }
}

fn store(cap: usize) -> Arc<MemoryThrottle> {
    Arc::new(
        MemoryThrottle::with_caps(cap, cap, cap, cap)
            .cap(Pool::Homes, cap)
            .cap(Pool::Codes, cap)
            .cap(Pool::Tickets, cap),
    )
}

fn crowd(i: u32) -> Presented<'static> {
    Presented::new().peer(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8) + 1)))
}

fn from(ip: &str) -> Presented<'static> {
    Presented::new().peer(ip.parse().unwrap())
}

// ------------------------------------------------------------- the gate

struct Gate {
    gate: AuthGate,
    clock: Arc<ManualClock>,
}

fn gate(s: Arc<MemoryThrottle>) -> Gate {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let gate = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .signals(Arc::new(NoSignals))
        .peer_trust(PeerTrust::Real)
        .throttle_store(s)
        .build()
        .unwrap();
    Gate { gate, clock }
}

fn wrong_in(g: &Gate, who: &str, p: &Presented<'_>) -> bool {
    matches!(
        g.gate.sign_in(who, "a wrong guess", p),
        SignIn::Failed(f) if f.reason() == FailureReason::WrongPassword
    )
}

fn with_totp(g: &Gate, who: &str) {
    let user = g
        .gate
        .create_account(who, PW, Standing::Active, &[])
        .unwrap();
    let secret = g.gate.enroll_totp(user).unwrap();
    let code = totp_now(&secret, g.clock.now()).unwrap();
    assert!(g.gate.confirm_totp(user, &code).unwrap());
}

/// Wrong codes through the gate for `who` from `p`, at most `n`; how many
/// were checked.
fn wrong_codes(g: &Gate, who: &str, n: u32, p: &Presented<'_>) -> u32 {
    let mut got = 0;
    let mut left = n;
    while left > 0 {
        let SignIn::NeedsSecondFactor(c) = g.gate.sign_in(who, PW, p) else {
            return got;
        };
        for _ in 0..left.min(3) {
            let out = g.gate.second_factor(&c.to_text(), "000000", p);
            if matches!(out, SignIn::Failed(f) if f.reason() == FailureReason::WrongCode) {
                got += 1;
            }
        }
        left = left.saturating_sub(3);
    }
    got
}

/// A pair's limit (5 failures in 15 minutes) holds while the pair's pool
/// fills between the tries.
#[test]
fn a_pair_keeps_its_limit_in_a_full_pool() {
    for fill in FILLS {
        let s = store(64);
        let g = gate(s.clone());
        g.gate
            .create_account("v@x.io", PW, Standing::Active, &[])
            .unwrap();
        for i in 0..200 {
            g.gate
                .create_account(&format!("f{i}@x.io"), PW, Standing::Active, &[])
                .unwrap();
        }
        let mut f = 0u32;
        let mut filler = |n: u32| {
            for _ in 0..n {
                let who = format!("f{}@x.io", f % 200);
                for _ in 0..fill.tries(f) {
                    let _ = wrong_in(&g, &who, &crowd(1_000 + f));
                }
                f += 1;
            }
        };
        filler(100);
        assert_eq!(s.len(Pool::Pairs), 64, "{fill:?}: full");
        let at = from("203.0.113.66");
        let mut got = 0;
        for _ in 0..30 {
            got += u32::from(wrong_in(&g, "v@x.io", &at));
            filler(5);
        }
        assert!(
            got <= 5,
            "{fill:?}: {got} wrong passwords checked on one pair"
        );
    }
}

/// The name's pressure holds (about 20 guesses, then a ration) while the
/// accounts' pool fills between the tries.
#[test]
fn a_names_pressure_holds_in_a_full_pool() {
    for fill in FILLS {
        let s = store(64);
        let g = gate(s.clone());
        g.gate
            .create_account("v@x.io", PW, Standing::Active, &[])
            .unwrap();
        for i in 0..300 {
            g.gate
                .create_account(&format!("f{i}@x.io"), PW, Standing::Active, &[])
                .unwrap();
        }
        let mut f = 0u32;
        let mut filler = |n: u32| {
            for _ in 0..n {
                let who = format!("f{}@x.io", f % 300);
                for _ in 0..fill.tries(f) {
                    let _ = wrong_in(&g, &who, &crowd(100_000 + f));
                }
                f += 1;
            }
        };
        filler(150);
        assert_eq!(s.len(Pool::Accounts), 64, "{fill:?}: full");
        let mut got = 0;
        for i in 0..60 {
            got += u32::from(wrong_in(&g, "v@x.io", &crowd(500_000 + i)));
            filler(4);
        }
        assert!(
            got <= 22,
            "{fill:?}: {got} guesses on one name at one moment"
        );
    }
}

/// An account's code count (10 an hour) holds while the code pool fills
/// with other accounts' counts between the tries.
#[test]
fn a_code_count_holds_in_a_full_pool_through_the_gate() {
    for fill in FILLS {
        let s = store(64);
        let g = gate(s.clone());
        with_totp(&g, "v@x.io");
        for i in 0..80 {
            with_totp(&g, &format!("f{i}@x.io"));
        }
        g.clock.advance(Duration::from_secs(60));
        let mut f = 0u32;
        let mut filler = |n: u32| {
            for _ in 0..n {
                let who = format!("f{}@x.io", f % 80);
                let _ = wrong_codes(&g, &who, fill.tries(f), &crowd(2_000 + f));
                f += 1;
            }
        };
        filler(80);
        assert_eq!(s.len(Pool::Codes), 64, "{fill:?}: full");
        let at = from("203.0.113.66");
        let mut got = 0;
        for _ in 0..20 {
            got += wrong_codes(&g, "v@x.io", 1, &at);
            filler(3);
        }
        assert!(got <= 10, "{fill:?}: {got} codes checked on one account");
    }
}

// ------------------------------------------------- SignInLimits

struct Lim {
    l: SignInLimits,
}

fn lim(s: Arc<MemoryThrottle>) -> Lim {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let l = SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .peer_trust(PeerTrust::Real)
        .throttle_store(s)
        .clock(clock)
        .build()
        .unwrap();
    Lim { l }
}

fn user(n: u32) -> UserId {
    UserId::from_u128(u128::from(n) + 1)
}

fn ticket(l: &Lim, u: UserId, p: &Presented<'_>) -> String {
    let c = Credential::from_version(&V1);
    match l
        .l
        .check(
            &format!("u{u}"),
            Some(u),
            Some(&c),
            Steps::PasswordThenCode,
            p,
        )
        .unwrap()
        .right()
        .unwrap()
    {
        Passed::Code(t) => t.as_str().to_owned(),
        Passed::In(_) => panic!("a cookie before the code"),
    }
}

/// One wrong code on `t`; whether it was checked.
fn code(l: &Lim, u: UserId, t: &str, p: &Presented<'_>) -> bool {
    match l.l.check_code(u, t, &Credential::from_version(&V1), p) {
        Ok(c) => {
            c.wrong();
            true
        }
        Err(_) => false,
    }
}

/// `n` filler accounts' tries: a ticket and its wrong codes each.
fn fill_codes(l: &Lim, fill: Fill, from_n: u32, n: u32) {
    for i in from_n..from_n + n {
        let u = user(10_000 + i % 400);
        let t = ticket(l, u, &crowd(i));
        for _ in 0..fill.tries(i) {
            let _ = code(l, u, &t, &crowd(i));
        }
    }
}

/// One ticket gives 3 codes and the account 10, with the pools of codes
/// and tickets full of other accounts' counts between the tries.
#[test]
fn a_ticket_and_its_account_hold_in_full_pools() {
    for fill in FILLS {
        let s = store(64);
        let l = lim(s.clone());
        fill_codes(&l, fill, 0, 100);
        assert_eq!(s.len(Pool::Codes), 64, "{fill:?}: codes full");
        assert_eq!(s.len(Pool::Tickets), 64, "{fill:?}: tickets full");
        let at = from("203.0.113.66");
        let v = user(1);
        let mut on_one = 0;
        let mut in_all = 0;
        let mut f = 1_000;
        for round in 0..10 {
            let t = ticket(&l, v, &at);
            let mut here = 0;
            for _ in 0..20 {
                here += u32::from(code(&l, v, &t, &at));
                fill_codes(&l, fill, f, 2);
                f += 2;
            }
            if round == 0 {
                on_one = here;
            }
            in_all += here;
        }
        assert!(on_one <= 3, "{fill:?}: {on_one} codes on one ticket");
        assert!(in_all <= 10, "{fill:?}: {in_all} codes on one account");
    }
}

/// A pair's limit through `SignInLimits`, as through the gate.
#[test]
fn a_pair_keeps_its_limit_in_a_full_pool_without_the_gate() {
    for fill in FILLS {
        let s = store(64);
        let l = lim(s.clone());
        let c = Credential::from_version(&V1);
        let wrong = |u: UserId, p: &Presented<'_>| {
            l.l.check(&format!("u{u}"), Some(u), Some(&c), Steps::Password, p)
                .map(Try::wrong)
                .is_ok()
        };
        let mut f = 0u32;
        let mut filler = |n: u32| {
            for _ in 0..n {
                for _ in 0..fill.tries(f) {
                    let _ = wrong(user(20_000 + f % 200), &crowd(1_000 + f));
                }
                f += 1;
            }
        };
        filler(100);
        assert_eq!(s.len(Pool::Pairs), 64, "{fill:?}: full");
        let at = from("203.0.113.66");
        let mut got = 0;
        for _ in 0..30 {
            got += u32::from(wrong(user(1), &at));
            filler(5);
        }
        assert!(
            got <= 5,
            "{fill:?}: {got} wrong passwords checked on one pair"
        );
    }
}

/// Pools set to one or two keys still keep every limit: a bound that
/// small is raised to `THROTTLE_LEAST_KEYS`.
#[test]
fn pools_of_one_and_two_keys_keep_every_limit() {
    for cap in [1usize, 2] {
        let s = store(cap);
        let l = lim(s.clone());
        let at = from("203.0.113.66");
        let c = Credential::from_version(&V1);
        let mut pair = 0;
        for i in 0..30 {
            pair += u32::from(
                l.l.check("u1", Some(user(1)), Some(&c), Steps::Password, &at)
                    .map(Try::wrong)
                    .is_ok(),
            );
            let _ =
                l.l.check("u2", Some(user(2)), Some(&c), Steps::Password, &crowd(i))
                    .map(Try::wrong);
        }
        assert!(pair <= 5, "cap {cap}: {pair} on one pair");
        let v = user(3);
        let mut codes = 0;
        for i in 0..10 {
            let t = ticket(&l, v, &at);
            let mut here = 0;
            for _ in 0..5 {
                here += u32::from(code(&l, v, &t, &at));
                fill_codes(&l, Fill::Mixed, 100 + i * 7, 2);
            }
            assert!(here <= 3, "cap {cap}: {here} on one ticket");
            codes += here;
        }
        assert!(codes <= 10, "cap {cap}: {codes} on one account");
        assert!(s.len(Pool::Codes) <= THROTTLE_LEAST_KEYS);
    }
}

/// What it costs to wash out an account's grown code count: writes of
/// other accounts' grown counts after the count's last try, at least two
/// for each key of three quarters of the pool.
#[test]
fn washing_out_a_code_count_costs_most_of_the_pool() {
    let cap = 64;
    let at = from("203.0.113.66");
    let v = user(1);
    // A fresh pool for each number of other accounts, so that looking at
    // the account's count never renews it.
    let washed_after = (1..200u32)
        .find(|&others| {
            let s = store(cap);
            let l = lim(s);
            fill_codes(&l, Fill::Grown, 0, 100);
            let mut spent = 0;
            for _ in 0..3 {
                let t = ticket(&l, v, &at);
                for _ in 0..3 {
                    spent += u32::from(code(&l, v, &t, &at));
                }
            }
            assert_eq!(spent, 9);
            fill_codes(&l, Fill::Grown, 5_000, others);
            let t = ticket(&l, v, &at);
            code(&l, v, &t, &at) && code(&l, v, &t, &at)
        })
        .expect("washed out at some point");
    // Each other account writes two grown keys (its count and its warning
    // count) and its tries: a pool of 64 keeps 48 grown keys.
    println!(
        "an account's count washed out after {washed_after} other accounts in a pool of {cap}"
    );
    assert!(washed_after * 2 >= 40, "{washed_after}");
}

/// The case that found the fault, as first written: one ticket while 400
/// other accounts' tickets go through a pool of 100 code counts, 200 times
/// over, each run with its own random order of keys. The tickets' own pool
/// keeps the accounts' bound here; with that one small too, 400 accounts'
/// passwords between two tries wash out both counts, the price
/// `washing_out_a_code_count_costs_most_of_the_pool` measures.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn one_ticket_in_a_full_pool_200_times() {
    let mut most = 0;
    for _ in 0..200 {
        let s =
            Arc::new(MemoryThrottle::with_caps(5_000, 40_000, 5_000, 40_000).cap(Pool::Codes, 100));
        let l = lim(s);
        let bad = from("203.0.113.66");
        let v = user(7);
        let t = ticket(&l, v, &bad);
        let mut n = 0;
        'all: for _ in 0..6 {
            while code(&l, v, &t, &bad) {
                n += 1;
                if n > 1_000 {
                    break 'all;
                }
            }
            for i in 0..400u32 {
                let own = user(1_000 + i);
                let t = ticket(&l, own, &crowd(i));
                for _ in 0..3 {
                    let _ = code(&l, own, &t, &crowd(i));
                }
            }
        }
        most = most.max(n);
    }
    assert!(most <= 3, "{most} codes on one ticket at most");
}

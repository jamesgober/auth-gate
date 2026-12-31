//! A day of guessing through the real gate, with an attacker that keeps its
//! own books and never wastes a try: from the start of an attack, at the
//! owner's own address, and across a password change.
//!
//! Slow in debug builds: `cargo test --release --test limits_day_more -- --nocapture`.

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use auth_gate::*;

const PW: &str = "correct horse battery staple";
const NEW: &str = "a brand new passphrase";
const DAY: u64 = 86_400;
const Q: u64 = 900;

struct Sim {
    gate: AuthGate,
    clock: Arc<ManualClock>,
    user: UserId,
}

fn sim(trust: PeerTrust) -> Sim {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let gate = AuthGate::builder(GateKeys::derive(&[5; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .signals(Arc::new(NoSignals))
        .peer_trust(trust)
        .build()
        .unwrap();
    let user = gate
        .create_account("o@x.io", PW, Standing::Active, &[])
        .unwrap();
    Sim { gate, clock, user }
}

fn v4(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8) + 1))
}
fn v6(k: u32) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 7, k as u16, 0, 0, 0, 1))
}
fn owner_ip() -> IpAddr {
    "198.51.100.9".parse().unwrap()
}

impl Sim {
    fn why(&self, pw: &str, ip: IpAddr) -> Option<FailureReason> {
        match self.gate.sign_in("o@x.io", pw, &Presented::new().peer(ip)) {
            SignIn::Failed(f) => Some(f.reason()),
            _ => None,
        }
    }
    fn guess(&self, ip: IpAddr) -> bool {
        self.why("a guess", ip) == Some(FailureReason::WrongPassword)
    }
    fn tick(&self) {
        self.clock.advance(Duration::from_secs(1));
    }
}

/// `n` addresses and what each has failed.
struct Crowd {
    fails: Vec<VecDeque<u64>>,
    fresh: usize,
    clean_at: u64,
    dirty_at: u64,
    slow_at: u64,
    #[allow(dead_code)]
    name: VecDeque<u64>,
    pressed_until: u64,
    done: u32,
    ip: fn(u32) -> IpAddr,
}

impl Crowd {
    fn new(n: u32, ip: fn(u32) -> IpAddr) -> Self {
        Self {
            fails: vec![VecDeque::new(); n as usize],
            fresh: 0,
            clean_at: 0,
            dirty_at: 0,
            slow_at: 0,
            name: VecDeque::new(),
            pressed_until: 0,
            done: 0,
            ip,
        }
    }
    fn room(&self, i: usize, t: u64) -> bool {
        self.fails[i].iter().filter(|&&f| t - f <= Q).count() < 5
    }
    fn day(&self, i: usize, t: u64) -> usize {
        self.fails[i].iter().filter(|&&f| t - f <= DAY).count()
    }
    fn go(&mut self, s: &Sim, i: usize, t: u64) -> bool {
        let ok = s.guess((self.ip)(i as u32));
        if ok {
            self.done += 1;
            self.fails[i].push_back(t);
            if self.fails[i].len() > 60 {
                self.fails[i].pop_front();
            }
        }
        ok
    }
    /// Bring the name under pressure with as few addresses as it takes.
    fn open(&mut self, s: &Sim, t: u64) {
        for i in 0..self.fails.len().min(5) {
            for _ in 0..5 {
                if self.room(i, t) {
                    self.go(s, i, t);
                }
            }
        }
        self.fresh = self.fails.len().min(5);
        self.pressed_until = t + Q;
    }
    /// One second under pressure: every ration that is open is drawn.
    fn press(&mut self, s: &Sim, t: u64, one_each: bool) {
        let most = if one_each { 1 } else { 3 };
        if t >= self.clean_at {
            while self.fresh < self.fails.len() && self.day(self.fresh, t) >= most {
                self.fresh += 1;
            }
            if self.fresh < self.fails.len() && self.go(s, self.fresh, t) {
                self.clean_at = t + 30;
            }
        }
        if t >= self.dirty_at {
            let n = self.fails.len();
            if let Some(i) = (0..n).find(|&i| {
                let d = self.day(i, t);
                (3..20).contains(&d) && self.room(i, t)
            }) {
                if self.go(s, i, t) {
                    self.dirty_at = t + 120;
                }
            }
        }
        if t >= self.slow_at {
            let n = self.fails.len();
            if let Some(i) = (0..n).find(|&i| self.day(i, t) >= 20 && self.room(i, t)) {
                if self.go(s, i, t) {
                    self.slow_at = t + Q;
                }
            }
        }
    }
}

/// Pressing for the first `press_q` quarters, then 20 a quarter on the name,
/// spread over the addresses, and the slow ration besides.
fn day(n: u32, press_q: u64, ip: fn(u32) -> IpAddr) -> u32 {
    let s = sim(PeerTrust::Real);
    let mut c = Crowd::new(n, ip);
    if press_q > 0 {
        c.open(&s, 0);
    }
    let mut next = 0usize;
    for t in 0..DAY {
        if t < press_q * Q {
            c.press(&s, t, false);
        } else if t >= (press_q + u64::from(press_q > 0)) * Q && t % (Q + 1) == 0 {
            let mut left = 20;
            for _ in 0..n * 5 {
                if left == 0 {
                    break;
                }
                let i = next % n as usize;
                next += 1;
                let d = c.day(i, t);
                if d < 20 && c.room(i, t) && c.go(&s, i, t) {
                    left -= 1;
                }
            }
            // Used up for the day: one at the slow ration.
            if left > 0 {
                if let Some(i) = (0..n as usize).find(|&i| c.day(i, t) >= 20 && c.room(i, t)) {
                    c.go(&s, i, t);
                }
            }
        }
        s.tick();
    }
    c.done
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn guesses_in_a_day() {
    for n in [1u32, 4, 10, 100, 1_000, 3_000] {
        let all: Vec<(u64, u32)> = [0u64, 10, 40, 96]
            .iter()
            .map(|&q| (q, day(n, q, v4)))
            .collect();
        println!("GUESS {n} addresses: (quarters pressed, guesses) {all:?}");
    }
    let all: Vec<u32> = [0u64, 96].iter().map(|&q| day(400, q, v6)).collect();
    println!("GUESS one /48, 400 /64s: {all:?}");
    let s = sim(PeerTrust::Unknown);
    let mut d = 0;
    for _ in 0..DAY {
        d += u32::from(s.guess(v4(1)));
        s.tick();
    }
    println!("GUESS Unknown: {d}");
}

/// Minutes the owner waits at a new address, one try a minute.
fn wait(n: u32, typo: bool, early: u64, ip: fn(u32) -> IpAddr) -> Option<u64> {
    let s = sim(PeerTrust::Real);
    let mut c = Crowd::new(n, ip);
    c.open(&s, 0);
    let mut typed = !typo;
    for t in 0..DAY + early {
        c.press(&s, t, false);
        if t >= early && (t - early) % 60 == 0 {
            if !typed {
                typed = s.why("correct hoarse", owner_ip()) == Some(FailureReason::WrongPassword);
            } else if s.why(PW, owner_ip()).is_none() {
                return Some((t - early) / 60);
            }
        }
        s.tick();
    }
    None
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn owner_at_a_new_place() {
    for n in [1u32, 4, 10, 20, 100, 1_000] {
        for early in [0, 3_600] {
            println!(
                "WAIT {n} addresses, attack {early} s old: right {:?}, typo {:?} min",
                wait(n, false, early, v4),
                wait(n, true, early, v4)
            );
        }
    }
    println!(
        "WAIT one /48: right {:?}, typo {:?} min",
        wait(400, false, 0, v6),
        wait(400, true, 0, v6)
    );
}

/// An attacker behind the owner's own address (`near`: the same IPv4), who
/// presses every second (`silent`: only tries the pair has room for).
fn same_address(near: bool, known: bool, silent: bool, seed: u64) -> (Option<u64>, u32) {
    let s = sim(PeerTrust::Real);
    let home = owner_ip();
    if known {
        assert!(s.why(PW, home).is_none());
    }
    let bad: IpAddr = if near {
        home
    } else {
        "198.51.100.77".parse().unwrap()
    };
    let mut done = 0;
    let mut when: VecDeque<u64> = VecDeque::new();
    let mut in_at = None;
    // An hour of attack first; then the owner, once a minute.
    for t in 0..DAY + 3_600 {
        let lately = when.iter().filter(|&&w| t - w <= Q).count();
        let idle = silent && lately >= if known { 10 } else { 5 };
        if !idle && s.guess(bad) {
            when.push_back(t);
            if when.len() > 40 {
                when.pop_front();
            }
            if t < DAY {
                done += 1;
            }
        }
        // Seeds below 60 try at that second of every minute, others at a
        // second of their own each minute, as a person does.
        let phase = if seed < 60 {
            seed
        } else {
            (seed ^ (t / 60)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40
        } % 60;
        if t >= 3_600 && in_at.is_none() && t % 60 == phase && s.why(PW, home).is_none() {
            in_at = Some((t - 3_600) / 60);
            return (in_at, done);
        }
        s.tick();
    }
    (in_at, done)
}

/// Checked guesses a day from the owner's address with nobody else there.
fn same_address_guesses(known: bool, silent: bool) -> u32 {
    let s = sim(PeerTrust::Real);
    if known {
        assert!(s.why(PW, owner_ip()).is_none());
    }
    let (mut done, mut when) = (0, VecDeque::new());
    for t in 0..DAY {
        while when.front().is_some_and(|w| t - w > Q) {
            when.pop_front();
        }
        if !(silent && when.len() >= if known { 10 } else { 5 }) && s.guess(owner_ip()) {
            done += 1;
            when.push_back(t);
        }
        s.tick();
    }
    done
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn attacker_at_the_owners_address() {
    for near in [true, false] {
        for known in [false, true] {
            for silent in [false, true] {
                let w: Vec<Option<u64>> = [0, 17, 43]
                    .iter()
                    .map(|&p| same_address(near, known, silent, p).0)
                    .collect();
                println!(
                    "SAME near={near} known={known} silent={silent}: owner in after {w:?} min"
                );
            }
        }
    }
    for known in [false, true] {
        println!(
            "SAME guesses known={known}: pressing {}, silent {}",
            same_address_guesses(known, false),
            same_address_guesses(known, true)
        );
    }
}

/// The owner changes the password in the middle of a 1,000-address attack.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn password_change_in_the_middle() {
    let s = sim(PeerTrust::Real);
    let mut c = Crowd::new(1_000, v4);
    c.open(&s, 0);
    let home = owner_ip();
    let mut cookie: Option<DeviceToken> = None;
    let (mut refused_known, mut refused_home, mut in_other) = (0, 0, 0);
    for t in 0..DAY {
        c.press(&s, t, false);
        if t == 3_600 {
            cookie = Some(
                s.gate
                    .change_password(s.user, NEW, &Presented::new().peer(home))
                    .unwrap(),
            );
        }
        if t > 3_600 && t % 600 == 0 {
            let k = cookie.as_ref().unwrap();
            let p = Presented::new()
                .peer("192.0.2.200".parse().unwrap())
                .device(Some(k.as_str().as_bytes()));
            refused_known += u32::from(matches!(
                s.gate.sign_in("o@x.io", NEW, &p),
                SignIn::Failed(_)
            ));
            refused_home += u32::from(s.why(NEW, home).is_some());
            in_other += u32::from(s.why(NEW, "203.0.113.5".parse().unwrap()).is_none());
        }
        s.tick();
    }
    println!(
        "CHANGE known browser refused {refused_known}, from the address refused {refused_home}, a new place got in {in_other} of 137"
    );
    assert_eq!((refused_known, refused_home), (0, 0));
}

/// How long, for forty owners who each try at a random second a minute.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn attacker_at_the_owners_address_spread() {
    for known in [false, true] {
        for silent in [false, true] {
            let mut w: Vec<u64> = (0..40)
                .map(|i| {
                    same_address(true, known, silent, 1_000 + i * 7_919)
                        .0
                        .unwrap_or(1_440)
                })
                .collect();
            w.sort_unstable();
            println!(
                "SPREAD known={known} silent={silent}: median {} min, nine in ten within {}, over an hour {} of 40, all day {} of 40",
                w[20],
                w[36],
                w.iter().filter(|&&m| m > 60).count(),
                w.iter().filter(|&&m| m >= 1_440).count()
            );
        }
    }
}

/// The same, with an attacker who only tries every `gap` seconds.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn a_slow_attacker_at_the_owners_address() {
    for known in [false, true] {
        for gap in [7u64, 10, 11, 13, 60] {
            let mut w: Vec<u64> = (0..20u64)
                .map(|seed| {
                    let s = sim(PeerTrust::Real);
                    if known {
                        assert!(s.why(PW, owner_ip()).is_none());
                    }
                    for t in 0..DAY + 3_600 {
                        if t % gap == 0 {
                            let _ = s.guess(owner_ip());
                        }
                        let at = ((seed + 77) ^ (t / 60)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40;
                        if t >= 3_600 && t % 60 == at % 60 && s.why(PW, owner_ip()).is_none() {
                            return (t - 3_600) / 60;
                        }
                        s.tick();
                    }
                    1_440
                })
                .collect();
            w.sort_unstable();
            println!(
                "SLOW known={known}, a try every {gap} s: median {} min, longest {}",
                w[10], w[19]
            );
        }
    }
}

//! A day of guessing against one account, through the real gate with its
//! default limits, by an attacker who knows the rules and paces itself;
//! and how long the owner waits meanwhile. The README's tables come from
//! here, and each number it promises is asserted.
//!
//! Slow in debug builds: `cargo test --release --test limits_day -- --nocapture`.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use auth_gate::*;

const PW: &str = "correct horse battery staple";
const DAY: u64 = 86_400;
const QUARTER: u64 = 900;
const KINDS: usize = 5;

struct Sim {
    gate: AuthGate,
    clock: Arc<ManualClock>,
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
    gate.create_account("o@x.io", PW, Standing::Active, &[])
        .unwrap();
    Sim { gate, clock }
}

fn v4(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8) + 1))
}

/// Addresses in one IPv6 /48, one /64 each.
fn v6(i: u32) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(
        0x2001,
        0xdb8,
        7,
        u16::try_from(i).unwrap(),
        0,
        0,
        0,
        1,
    ))
}

impl Sim {
    fn why(&self, who: &str, pw: &str, p: &Presented<'_>) -> Option<FailureReason> {
        match self.gate.sign_in(who, pw, p) {
            SignIn::Failed(f) => Some(f.reason()),
            _ => None,
        }
    }
    fn tick(&self) {
        self.clock.advance(Duration::from_secs(1));
    }
}

/// How the attacker plays.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Play {
    /// Never more than the name's 20 in 15 minutes: no pressure, no ration.
    Quiet,
    /// Into pressure, then every ration as it refills.
    Press,
}

/// The attacker's own books: when each address was checked and failed.
struct Attacker {
    n: u32,
    ip: fn(u32) -> IpAddr,
    play: Play,
    fails: Vec<VecDeque<u64>>,
    /// Per kind of address (no failure today, one, two, three to nineteen,
    /// twenty and more): which is ready when. Each kind may draw on its own
    /// ration, so the attacker tries one of each every second; a refused
    /// try costs it nothing.
    ready: [BinaryHeap<Reverse<(u64, u32)>>; KINDS],
    fresh: u32,
    /// Whether addresses with no, one and two failures are told apart, or
    /// tried as one kind.
    split: bool,
    /// Checked failures on the name in the last 15 minutes.
    name: VecDeque<u64>,
    checked: u32,
}

impl Attacker {
    fn new(n: u32, ip: fn(u32) -> IpAddr, play: Play, split: bool) -> Self {
        Self {
            n,
            ip,
            play,
            fails: (0..n).map(|_| VecDeque::new()).collect(),
            ready: std::array::from_fn(|_| BinaryHeap::new()),
            fresh: 0,
            split,
            name: VecDeque::new(),
            checked: 0,
        }
    }

    fn kind(&self, a: u32, t: u64) -> usize {
        let today = self.fails[a as usize]
            .iter()
            .filter(|&&f| t - f < DAY)
            .count();
        match today {
            0..=2 if self.split => today,
            0..=2 => 0,
            3..=19 => 3,
            _ => 4,
        }
    }

    /// When `a` may fail again without filling its pair (5 in 15 minutes).
    fn next_ok(&self, a: u32, t: u64) -> u64 {
        let recent: Vec<u64> = self.fails[a as usize]
            .iter()
            .copied()
            .filter(|&f| t - f < QUARTER)
            .collect();
        if recent.len() < 5 {
            t + 1
        } else {
            recent[recent.len() - 5] + QUARTER
        }
    }

    fn pick(&mut self, kind: usize, t: u64) -> Option<u32> {
        if let Some(Reverse((at, a))) = self.ready[kind].peek().copied() {
            if at <= t {
                self.ready[kind].pop();
                return Some(a);
            }
        }
        if kind == 0 && self.fresh < self.n {
            self.fresh += 1;
            return Some(self.fresh - 1);
        }
        None
    }

    /// One second of play. Returns the number of checked guesses.
    fn second(&mut self, s: &Sim, t: u64) -> u32 {
        while self.name.front().is_some_and(|&f| t - f >= QUARTER) {
            self.name.pop_front();
        }
        let mut got = 0;
        for kind in 0..KINDS {
            if self.play == Play::Quiet && self.name.len() >= 20 {
                break;
            }
            let Some(a) = self.pick(kind, t) else {
                continue;
            };
            let p = Presented::new().peer((self.ip)(a));
            let checked = s.why("o@x.io", "a guess", &p) == Some(FailureReason::WrongPassword);
            if checked {
                self.fails[a as usize].push_back(t);
                self.name.push_back(t);
                self.checked += 1;
                got += 1;
            }
            let k = self.kind(a, t);
            let at = if checked { self.next_ok(a, t) } else { t + 1 };
            self.ready[k].push(Reverse((at, a)));
        }
        got
    }
}

/// Checked guesses against one account in a day.
fn day(n: u32, ip: fn(u32) -> IpAddr, play: Play, split: bool) -> u32 {
    let s = sim(PeerTrust::Real);
    let mut a = Attacker::new(n, ip, play, split);
    for t in 0..DAY {
        a.second(&s, t);
        s.tick();
    }
    a.checked
}

/// The most of three ways to play.
fn best(n: u32, ip: fn(u32) -> IpAddr) -> u32 {
    [
        (Play::Quiet, false),
        (Play::Press, false),
        (Play::Press, true),
    ]
    .iter()
    .map(|&(play, split)| day(n, ip, play, split))
    .max()
    .unwrap()
}

/// The owner on a new browser at a new address, trying once a minute,
/// while `n` addresses press, from `start` seconds into the attack. `typo`: the first
/// checked try is a wrong password. Minutes, or None for all day.
fn owner_waits(n: u32, typo: bool, start: u64) -> Option<u64> {
    let s = sim(PeerTrust::Real);
    let mut a = Attacker::new(n, v4, Play::Press, false);
    let owner = Presented::new().peer("198.51.100.9".parse().unwrap());
    let mut typed = !typo;
    for t in 0..DAY + start {
        a.second(&s, t);
        if t >= start && t % 60 == 0 {
            if !typed {
                typed =
                    s.why("o@x.io", "correct hoarse", &owner) == Some(FailureReason::WrongPassword);
            } else if s.why("o@x.io", PW, &owner).is_none() {
                return Some((t - start) / 60);
            }
        }
        s.tick();
    }
    None
}

/// One attacker behind the owner's own address (the same IPv4 address)
/// presses for a day. The owner there: on a new browser, at an address
/// the account signed in from before, or with a known browser. Returns
/// the attacker's checked guesses and the owner's longest wait (minutes).
fn neighbour(owner_has: &str) -> (u32, Option<u64>) {
    let s = sim(PeerTrust::Real);
    let shared: IpAddr = "198.51.100.9".parse().unwrap();
    let mut cookie = None;
    if owner_has != "nothing" {
        let SignIn::Verified(v) = s.gate.sign_in("o@x.io", PW, &Presented::new().peer(shared))
        else {
            panic!()
        };
        if owner_has == "known browser" {
            cookie = Some(s.gate.device_token(&v).unwrap());
        }
    }
    let mut a = Attacker::new(1, |_| "198.51.100.9".parse().unwrap(), Play::Press, false);
    // The owner tries each hour; how long until they get in from there?
    let mut longest = 0;
    let mut ever = false;
    let mut since: Option<u64> = None;
    for t in 0..DAY {
        a.second(&s, t);
        if t % 3_600 == 1_800 || since.is_some() && t % 60 == 30 {
            let p = Presented::new()
                .peer(shared)
                .device(cookie.as_ref().map(|c| c.as_str().as_bytes()));
            if s.why("o@x.io", PW, &p).is_none() {
                ever = true;
                if let Some(from) = since.take() {
                    longest = longest.max((t - from) / 60);
                }
            } else if since.is_none() {
                since = Some(t);
            }
        }
        s.tick();
    }
    if let Some(from) = since {
        longest = longest.max((DAY - from) / 60);
    }
    (a.checked, ever.then_some(longest))
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn guesses_against_one_account_in_a_day() {
    println!("| Addresses | Checked guesses a day |");
    println!("|---|---|");
    let mut rows = Vec::new();
    for n in [1u32, 2, 4, 10, 100, 1_000, 3_000, 10_000] {
        let g = best(n, v4);
        println!("| {n} | {g} |");
        rows.push((n, g));
    }
    let six = best(1_000, v6);
    println!("| one IPv6 /48, any number of /64s | {six} |");
    let s = sim(PeerTrust::Unknown);
    let mut unknown = 0;
    for _ in 0..DAY {
        unknown += u32::from(
            s.why("o@x.io", "a guess", &Presented::new().peer(v4(1)))
                == Some(FailureReason::WrongPassword),
        );
        s.tick();
    }
    println!("| `PeerTrust::Unknown`, any number | {unknown} |");
    // What the README says, with room for the simulation's rounding.
    let at = |n: u32| rows.iter().find(|r| r.0 == n).unwrap().1;
    assert!(at(1) <= 120, "one address: {}", at(1));
    assert!(at(4) <= 200, "four: {}", at(4));
    assert!(at(10) <= 320, "ten: {}", at(10));
    assert!(at(100) <= 2_100, "a hundred: {}", at(100));
    assert!(at(10_000) <= 3_800, "ten thousand: {}", at(10_000));
    assert!(
        six <= at(1_000),
        "a /48 is no more than its addresses: {six}"
    );
    assert!(unknown <= 3_000, "unknown: {unknown}");
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn how_long_the_owner_waits_on_a_new_browser() {
    println!("| Attacking addresses | Attack | First try right | One typo first |");
    println!("|---|---|---|---|");
    let show = |w: Option<u64>| w.map_or("all day".to_owned(), |m| format!("{m} min"));
    let mut rows = Vec::new();
    for n in [1u32, 5, 10, 100, 1_000] {
        for (start, when) in [(60, "a minute old"), (3_600, "an hour old")] {
            let (right, typo) = (owner_waits(n, false, start), owner_waits(n, true, start));
            println!("| {n} | {when} | {} | {} |", show(right), show(typo));
            rows.push((n, right, typo));
        }
    }
    for (n, right, typo) in &rows {
        if *n <= 10 {
            assert!(right.is_some_and(|m| m <= 15), "{n}: {right:?}");
            assert!(typo.is_some_and(|m| m <= 30), "{n} with a typo: {typo:?}");
        }
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug builds: run with --release")]
fn one_attacker_behind_the_owners_own_address() {
    for has in ["nothing", "the address", "known browser"] {
        let (guesses, wait) = neighbour(has);
        println!(
            "neighbour presses for a day: {guesses} checked; the owner there with {has} waits at most {}",
            wait.map_or("all day".to_owned(), |m| format!("{m} min"))
        );
        if has == "known browser" {
            assert_eq!(wait, Some(0), "a known browser never waits");
        }
        assert!(guesses <= 600, "{guesses}");
    }
}

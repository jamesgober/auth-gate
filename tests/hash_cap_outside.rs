//! The hash cap from the outside: a mistyped name in a flood, rested and
//! used accounts at every kind of address, and the cap through every door.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use auth_gate::*;

const HASH: Duration = Duration::from_millis(100);
const PW: &str = "correct horse battery staple";
static REAL: std::sync::OnceLock<AuthGate> = std::sync::OnceLock::new();
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
fn alone() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

fn limits(cap: HashCap, trust: PeerTrust) -> SignInLimits {
    SignInLimits::builder(GateKeys::derive(&[11; 32]).unwrap())
        .peer_trust(trust)
        .hash_cap(cap)
        .signals(Arc::new(NoSignals))
        .build()
        .unwrap()
}
fn v4(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i))
}
/// An address in /64 `sub` of the /48 `net`.
fn v6(net: u32, sub: u32) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(
        (0x2001_0000_u128 << 96) + (u128::from(net) << 80) + (u128::from(sub) << 64) + 1,
    ))
}
fn cookies(l: &SignInLimits, first: u32, n: u32) -> Vec<String> {
    (first..first + n)
        .map(|i| {
            let c = Credential::from_version(&[1; 8]);
            let p = Presented::new().peer(v4(900_000 + i));
            l.password_set(UserId::from_u128(u128::from(i)), None, &c, &p)
                .unwrap()
                .as_str()
                .to_owned()
        })
        .collect()
}
/// One try: how long it waited, `None` for `Busy`.
fn one(
    l: &SignInLimits,
    peer: Option<IpAddr>,
    cookie: Option<&str>,
    right: bool,
) -> Option<Duration> {
    let mut p = Presented::new();
    if let Some(a) = peer {
        p = p.peer(a);
    }
    let p = p.device(cookie.map(str::as_bytes));
    let start = Instant::now();
    let slot = l.hash_slot(&p).ok()?;
    let waited = start.elapsed();
    match REAL.get() {
        // A real Argon2id check, outside this cap.
        Some(g) => drop(g.sign_in("nobody@x.io", "guess guess", &Presented::new())),
        None => thread::sleep(HASH),
    }
    // Right or wrong, the cap gives nothing back for it.
    let _ = right;
    drop(slot);
    Some(waited)
}

/// Known browsers whose owners mistype the name once, during a flood of
/// strangers at their address. Ten people, each once: a person has two
/// first places and gets one back a minute, so one person ten times in two
/// seconds would measure that, not the typo.
#[test]
fn a_mistyped_name() {
    let _alone = alone();
    let l = limits(HashCap::new(4), PeerTrust::Real);
    let mut line = String::new();
    let mut seen = Vec::new();
    for (typo, first) in [(false, 1), (true, 100)] {
        let mine = cookies(&l, first, 10);
        let stop = AtomicBool::new(false);
        thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = one(&l, Some(v4(7)), None, false);
                        thread::sleep(Duration::from_millis(1));
                    }
                });
            }
            thread::sleep(Duration::from_secs(1));
            let mut busy = 0;
            for c in &mine {
                if typo {
                    let p = Presented::new().peer(v4(7)).device(Some(c.as_bytes()));
                    let _ = l.check("ownre@x.io", None, None, Steps::Password, &p);
                }
                busy += u32::from(one(&l, Some(v4(7)), Some(c), true).is_none());
                thread::sleep(Duration::from_millis(200));
            }
            stop.store(true, Ordering::Relaxed);
            line += &format!("  after a mistyped name {typo}: Busy {busy} of 10");
            seen.push(busy);
        });
    }
    println!("TYPO strangers at the known browser's address:{line}");
    assert_eq!(seen, [0, 0]);
}

// ---------------------------------------------------------- through the gate

fn gate(cap: HashCap, real: bool) -> AuthGate {
    let b = AuthGate::builder(GateKeys::derive(&[11; 32]).unwrap())
        .hash_cap(cap)
        .signals(Arc::new(NoSignals))
        .peer_trust(PeerTrust::Real);
    if real {
        b
    } else {
        b.password_policy(PasswordPolicy::insecure_for_tests())
    }
    .build()
    .unwrap()
}

// ------------------------------------------------------------------ the cap

/// Never more places held than there are, every thread given up or served
/// in time, and all places back at the end: mixed clients, panics and
/// drops.
#[test]
fn never_more_than_the_places_and_all_come_back() {
    let _alone = alone();
    for (cap, places, line) in [
        (HashCap::new(2), 2, 8),
        (HashCap::new(5), 5, 8),
        (HashCap::blocking(), 2, 0),
        (HashCap::new(3).line(3).kept(1), 3, 3),
    ] {
        let l = limits(
            cap.wait(if line == 0 {
                Duration::ZERO
            } else {
                Duration::from_millis(60)
            }),
            PeerTrust::Real,
        );
        let c = cookies(&l, 1, 200);
        let (now, most, inside) = (
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        );
        let slowest = Mutex::new(Duration::ZERO);
        thread::scope(|s| {
            for th in 0..40u64 {
                let (l, c, now, most, slowest, inside) = (&l, &c, &now, &most, &slowest, &inside);
                s.spawn(move || {
                    let mut r = th + 1;
                    for _ in 0..400 {
                        r ^= r << 13;
                        r ^= r >> 7;
                        r ^= r << 17;
                        let mut p = Presented::new();
                        p = match r % 4 {
                            0 => p,
                            1 => p.peer(v4((r as u32 >> 8) & 15)),
                            2 => p.peer(v6((r as u32 >> 8) & 3, (r as u32 >> 12) & 3)),
                            _ => p.peer(v6((r as u32 >> 8) & 0xffff, 1)),
                        };
                        if (r >> 30) & 1 == 0 {
                            p = p.device(Some(c[(r >> 32) as usize % 200].as_bytes()));
                        }
                        let b = Instant::now();
                        inside.fetch_add(1, Ordering::SeqCst);
                        let slot = l.hash_slot(&p);
                        inside.fetch_sub(1, Ordering::SeqCst);
                        let took = b.elapsed();
                        let mut m = slowest.lock().unwrap();
                        *m = (*m).max(took);
                        drop(m);
                        if let Ok(slot) = slot {
                            let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(n, Ordering::SeqCst);
                            thread::sleep(Duration::from_micros((r >> 40) & 1_023));
                            now.fetch_sub(1, Ordering::SeqCst);
                            if (r >> 51) & 15 == 0 {
                                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                    move || {
                                        let _held = slot;
                                        std::panic::resume_unwind(Box::new(()));
                                    },
                                ));
                            }
                        }
                    }
                });
            }
        });
        let most = most.load(Ordering::SeqCst);
        println!(
            "CAP {places} places, line {line}: at most {most} at once, longest call {:?}",
            slowest.lock().unwrap()
        );
        assert!(most <= places);
        let free: Vec<_> = (0..places as u32 + 1)
            .filter_map(|i| {
                let id = 900 + i;
                let k = cookies(&l, id, 1);
                l.hash_slot(
                    &Presented::new()
                        .peer(v4(3_000 + i))
                        .device(Some(k[0].as_bytes())),
                )
                .ok()
            })
            .collect();
        assert_eq!(free.len(), places, "all places came back");
    }
}

/// What a refused try costs beside a hash.
#[test]
fn a_refused_try_is_cheap() {
    let _alone = alone();
    for (what, cap) in [
        ("no line", HashCap::blocking()),
        ("the address's line full", HashCap::new(2)),
    ] {
        let l = limits(cap, PeerTrust::Real);
        let c = cookies(&l, 1, 1);
        let held: Vec<_> = (0..2)
            .filter_map(|i| l.hash_slot(&Presented::new().peer(v4(1 + i))).ok())
            .collect();
        thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| l.hash_slot(&Presented::new().peer(v4(1))).is_ok());
            }
            thread::sleep(Duration::from_millis(100));
            for cookie in [None, Some(c[0].as_bytes())] {
                if cookie.is_some() && what != "no line" {
                    continue;
                }
                let b = Instant::now();
                let n = 20_000u32;
                let mut busy = 0;
                for _ in 0..n {
                    busy += u32::from(
                        l.hash_slot(&Presented::new().peer(v4(1)).device(cookie))
                            .is_err(),
                    );
                }
                println!(
                    "COST {what}, cookie {}: {:?} each, {busy} of {n} refused",
                    cookie.is_some(),
                    b.elapsed() / n
                );
            }
        });
        drop(held);
    }
}

/// One address's known browsers fill their share, with accounts that used a
/// first place just before. The next known browser there used none, so it
/// takes the place of one of them. The same for IPv4, a /64 and a /48.
#[test]
fn a_rested_account_goes_before_used_ones_at_every_kind_of_address() {
    let _alone = alone();
    let mut wrong = Vec::new();
    for (what, theirs, mine) in [
        ("IPv4", v4(7), v4(7)),
        ("/64", v6(7, 1), v6(7, 1)),
        ("/48", v6(7, 1), v6(7, 2)),
    ] {
        let l = limits(HashCap::new(4), PeerTrust::Real);
        let c = cookies(&l, 1, 4);
        let who = |i: usize, a: IpAddr| Presented::new().peer(a).device(Some(c[i].as_bytes()));
        for i in 0..3 {
            drop(l.hash_slot(&who(i, theirs)).unwrap());
        }
        let held = l.hash_slot(&who(0, theirs)).unwrap();
        let got = thread::scope(|s| {
            for i in 1..3 {
                let (l, who) = (&l, &who);
                s.spawn(move || l.hash_slot(&who(i, theirs)).is_ok());
            }
            thread::sleep(Duration::from_millis(100));
            let me = s.spawn(|| l.hash_slot(&who(3, mine)).is_ok());
            thread::sleep(Duration::from_millis(100));
            drop(held);
            me.join().unwrap()
        });
        println!("RESTED {what}: got a place {got}");
        if !got {
            wrong.push(what);
        }
    }
    assert!(wrong.is_empty(), "Busy at {wrong:?}");
}

/// A name without an account is a typo, not somebody else's account: the
/// known browser still goes first.
#[test]
fn a_mistyped_name_keeps_the_first_place() {
    let _alone = alone();
    let l = limits(HashCap::blocking(), PeerTrust::Real);
    let c = cookies(&l, 1, 1);
    let p = Presented::new().peer(v4(7)).device(Some(c[0].as_bytes()));
    let slot = l.hash_slot(&p).unwrap();
    l.check("ownre@x.io", None, None, Steps::Password, &p)
        .unwrap()
        .wrong();
    drop(slot);
    let _stranger = l.hash_slot(&Presented::new().peer(v4(8))).unwrap();
    assert!(l.hash_slot(&p).is_ok(), "the kept place");
}

/// A wrong password uses a first place up; two of them, and the account
/// waits like a stranger.
#[test]
fn two_first_places_and_no_more() {
    let _alone = alone();
    let l = limits(HashCap::blocking(), PeerTrust::Real);
    let c = cookies(&l, 1, 1);
    let p = Presented::new().peer(v4(7)).device(Some(c[0].as_bytes()));
    let _stranger = l.hash_slot(&Presented::new().peer(v4(8))).unwrap();
    for n in 0..4 {
        assert_eq!(l.hash_slot(&p).is_ok(), n < 2, "{n}");
    }
}

/// The gate never hashes more at once than there are places: sign-in with
/// and without an account, a confirmation, a new account, a new password.
/// One place is held by a store that waits.
#[test]
fn every_door_of_the_gate_takes_a_place() {
    let _alone = alone();
    let g = gate(HashCap::new(2).line(0).wait(Duration::ZERO), false);
    let u = g
        .create_account("a@x.io", PW, Standing::Active, &[])
        .unwrap();
    // Both places taken by threads that hash for long: many sign-ins.
    let stop = AtomicBool::new(false);
    let (mut busy, mut of) = ([0u32; 5], 0u32);
    thread::scope(|s| {
        for t in 0..8 {
            let (g, stop) = (&g, &stop);
            s.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = g.sign_in("a@x.io", PW, &Presented::new().peer(v4(100 + t)));
                }
            });
        }
        while of < 2_000 {
            let p = Presented::new().peer(v4(5_000 + of));
            of += 1;
            let b = |r: SignIn| {
                u32::from(matches!(r, SignIn::Failed(f) if f.reason() == FailureReason::Busy))
            };
            busy[0] += b(g.sign_in("a@x.io", "guess", &p));
            busy[1] += b(g.sign_in("nobody@x.io", "guess", &p));
            busy[2] += u32::from(
                matches!(g.confirm_password(u, SessionId::from_bytes([1; 16]), "guess", &p), Err(f) if f.reason() == FailureReason::Busy),
            );
            busy[3] += u32::from(matches!(
                g.create_account("a@x.io", PW, Standing::Active, &[]),
                Err(AuthError::Busy)
            ));
            busy[4] += u32::from(matches!(g.hash_password(PW), Err(AuthError::Busy)));
        }
        stop.store(true, Ordering::Relaxed);
    });
    println!(
        "DOORS Busy of {of}: sign-in {}, no account {}, confirmation {}, new account {}, new password {}",
        busy[0], busy[1], busy[2], busy[3], busy[4]
    );
    assert!(busy.iter().all(|b| *b > 0), "{busy:?}");
}

/// The known browsers of an address fill their share, one with an account
/// that used a first place and one that used none: a rested one pushes out
/// the used one, not the other.
#[test]
fn the_account_that_used_most_makes_room() {
    let _alone = alone();
    let l = limits(HashCap::new(4), PeerTrust::Real);
    let c = cookies(&l, 1, 4);
    let who = |i: usize| Presented::new().peer(v4(7)).device(Some(c[i].as_bytes()));
    drop(l.hash_slot(&who(1)).unwrap());
    let held = l.hash_slot(&who(0)).unwrap();
    let got = thread::scope(|s| {
        let all: Vec<_> = (1..4)
            .map(|i| {
                let (l, who) = (&l, &who);
                let t = s.spawn(move || l.hash_slot(&who(i)).is_ok());
                thread::sleep(Duration::from_millis(50));
                t
            })
            .collect();
        drop(held);
        all.into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(got, [false, true, true]);
}

/// A known browser past its address's share of the known lane waits with
/// the strangers of its address, and like them a newcomer from an address
/// that hasn't asked pushes it out when that lane is full.
#[test]
fn a_known_browser_waiting_with_the_strangers_can_be_pushed_out() {
    let _alone = alone();
    let l = limits(HashCap::new(2).line(2), PeerTrust::Real);
    let c = cookies(&l, 1, 4);
    let who = |i: usize| Presented::new().peer(v4(7)).device(Some(c[i].as_bytes()));
    let other = l.hash_slot(&Presented::new().peer(v4(30))).unwrap();
    let held = l.hash_slot(&who(0)).unwrap();
    let got = thread::scope(|s| {
        let mut all = Vec::new();
        for i in 1..6 {
            let p = if i < 4 {
                who(i)
            } else {
                Presented::new().peer(v4(40 + i as u32))
            };
            let l = &l;
            all.push(s.spawn(move || l.hash_slot(&p).is_ok()));
            thread::sleep(Duration::from_millis(50));
        }
        drop((held, other));
        all.into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    // Known browsers 1 and 2 fill their address's share of the known lane;
    // 3 waits in the other lane, and the second newcomer pushes it out.
    assert_eq!(got, [true, true, false, true, true]);
}

/// One account holds one place at a time, from any address.
#[test]
fn one_place_for_one_account() {
    let _alone = alone();
    let l = limits(HashCap::new(3).wait(Duration::ZERO), PeerTrust::Real);
    let c = cookies(&l, 1, 1);
    let who = |a| Presented::new().peer(v4(a)).device(Some(c[0].as_bytes()));
    let _held = l.hash_slot(&who(1)).unwrap();
    assert!(l.hash_slot(&who(2)).is_err());
}

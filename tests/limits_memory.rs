//! Memory and time of a full in-memory limits store. Run in release with
//! `--nocapture` to see the numbers the docs give.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::{Duration, Instant},
};

use auth_gate::*;

struct Count;
static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let n = NOW.fetch_add(l.size(), Relaxed) + l.size();
        PEAK.fetch_max(n, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Count = Count;

fn key(kind: ThrottleKind, pool: Pool, i: u32) -> ThrottleKey {
    let mut d = [7u8; 32];
    d[..4].copy_from_slice(&i.to_be_bytes());
    ThrottleKey::new(kind, pool, d)
}

fn fill(per_address: u32, homes: u32) -> (usize, usize) {
    let base = NOW.load(Relaxed);
    PEAK.store(base, Relaxed);
    let s = MemoryThrottle::new();
    let t = UnixTime::from_secs(1_700_000_000);
    let w = Duration::from_secs(900);
    for i in 0..100_000 {
        let k = key(ThrottleKind::KnownAddress, Pool::Homes, i);
        for h in 0..homes {
            s.remember(&k, &[u8::try_from(h).unwrap(); 32], t, t + 90 * 96 * w, 5)
                .unwrap();
        }
        s.take(&key(ThrottleKind::Pair, Pool::Unknown, i), t, w, 5)
            .unwrap();
    }
    for i in 0..200_000 {
        s.take(&key(ThrottleKind::Pair, Pool::Pairs, i), t, w, 5)
            .unwrap();
        for _ in 0..per_address {
            s.take(&key(ThrottleKind::Address, Pool::Addresses, i), t, w, 200)
                .unwrap();
        }
    }
    (NOW.load(Relaxed) - base, PEAK.load(Relaxed) - base)
}

/// The code counts and tickets alone, full: an account's code count, its
/// warning count, and a ticket with `codes` wrong codes each.
fn fill_codes(codes: u32) -> usize {
    let base = NOW.load(Relaxed);
    let s = MemoryThrottle::new();
    let t = UnixTime::from_secs(1_700_000_000);
    let hour = Duration::from_secs(3_600);
    let five = Duration::from_secs(300);
    for i in 0..50_000 {
        for _ in 0..codes {
            s.take(&key(ThrottleKind::Codes, Pool::Codes, i), t, hour, 10)
                .unwrap();
            s.take(
                &key(ThrottleKind::WrongCodes, Pool::Codes, (i + 1) << 20),
                t,
                hour,
                10,
            )
            .unwrap();
            s.take(
                &key(ThrottleKind::TicketCodes, Pool::Tickets, i),
                t,
                five,
                3,
            )
            .unwrap();
        }
    }
    assert_eq!(s.len(Pool::Codes), 50_000);
    assert_eq!(s.len(Pool::Tickets), 50_000);
    NOW.load(Relaxed) - base
}

#[test]
fn full() {
    for codes in [1, 3] {
        println!(
            "codes and tickets full, {codes} wrong codes each: {} MB held",
            fill_codes(codes) / 1_000_000
        );
    }
    for (what, a, h) in [
        ("one failure per key, one home", 1, 1),
        ("five failures per address, five homes", 5, 5),
        ("fifty failures per address, five homes", 50, 5),
    ] {
        let (held, peak) = fill(a, h);
        println!(
            "{what}: {} MB held, {} MB at the peak",
            held / 1_000_000,
            peak / 1_000_000
        );
    }
    let s = MemoryThrottle::new();
    let t = UnixTime::from_secs(1_700_000_000);
    let w = Duration::from_secs(900);
    for i in 0..200_000 {
        s.take(&key(ThrottleKind::Address, Pool::Addresses, i), t, w, 50)
            .unwrap();
        if i < 100_000 {
            s.take(&key(ThrottleKind::Name, Pool::Accounts, i), t, w, 50)
                .unwrap();
        }
    }
    for (kind, pool) in [
        (ThrottleKind::Address, Pool::Addresses),
        (ThrottleKind::Name, Pool::Accounts),
    ] {
        let start = Instant::now();
        for i in 0..200 {
            s.take(&key(kind, pool, 1_000_000 + i), t, w, 50).unwrap();
        }
        println!("{pool:?} full: {:?} per new key", start.elapsed() / 200);
    }
}

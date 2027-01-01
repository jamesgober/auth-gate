//! A cap on password hashes at once: each costs about 19 MiB and a core for
//! tens of milliseconds, so a flood of made-up names would otherwise slow
//! the whole program. Fair by address, known browsers first within bounds,
//! and a short, bounded line.

use core::fmt;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, PoisonError};
use std::time::Instant;

use crate::id::UserId;
use crate::sync::{Condvar, Mutex, MutexGuard};

/// How many password hashes may run at once, and how long a try waits for
/// one. Set it with `AuthGateBuilder::hash_cap` or
/// `SignInLimitsBuilder::hash_cap`.
///
/// Each place is one hash at a time: about 19 MiB and one core at the
/// default cost, so `places` x 19 MiB bounds the memory hashing takes.
///
/// - **Addresses.** One place at a time per address (an IPv4 address, an
///   IPv6 /64), and at most a quarter of the places (at least one) per IPv6
///   /48, since one customer often has a whole /48. In line, at most a
///   quarter of the line (at least 2) per address and per /48. An address
///   that keeps asking goes behind those that don't.
/// - **Known browsers** (told by the cookie's signature and age alone,
///   before any lookup, whatever name comes with it) wait in a lane of
///   their own and go first, one at a time per account. Going first is
///   used up: each account has two first places and gets one back a
///   minute, and every try as a known browser uses one, whatever comes of
///   it. With none left the account waits like a stranger. When known
///   browsers fill their share, the account that used the most first
///   places lately makes room. While strangers wait, at least one place in
///   every three goes to one of them. A cookie from before a password
///   change, or of an account that was signed out everywhere or deleted,
///   counts until it ages ([`DEVICE_TTL`](crate::DEVICE_TTL)).
/// - **Known browsers and strangers count apart** for the address rules,
///   so strangers behind a known browser's address (a mobile network, an
///   office) can't keep it out.
/// - **A password change** by somebody who proved who they are counts like
///   a try from the account's known browser
///   ([`hash_slot_for`](crate::SignInLimits::hash_slot_for)).
/// - **New accounts** hold at most half the places that aren't kept and
///   wait in at most half the line, and always find that half, so sign-ups
///   and sign-ins can't crowd each other out
///   ([`hash_slot_sign_up`](crate::SignInLimits::hash_slot_sign_up)). With
///   a single open place they share it.
/// - **No address** (`PeerTrust::Unknown`, or none given): the rules by
///   address don't apply, only the places, the lanes and the rules per
///   account. People signing in at once wait their turn. Say
///   `PeerTrust::Real` where you can.
///
/// A try that finds no place waits in line for at most `wait`; past it, or
/// with no room in line, it gets
/// [`FailureReason::Busy`](crate::FailureReason::Busy), [`BUSY_MESSAGE`]
/// and a short, slightly random pause after which a page may try again by
/// itself, with nothing checked or counted.
///
/// What it can't promise:
///
/// - A flood from many fresh addresses on many real networks can't be told
///   from new visitors, who get `Busy` while it lasts. So can't one that
///   keeps asking with no address to trust.
/// - Somebody on a new browser at a shared address (an office, a mobile
///   network) waits in the same share as every stranger there: while one
///   of them keeps asking, that person is mostly told `Busy`.
/// - Known browsers get in against strangers, but not against everybody:
///   somebody with hundreds of accounts of their own, signing in to each
///   with its password, can keep some known browsers waiting past the
///   wait for as long as their accounts last.
/// - New accounts share their half without rules by address, so a few
///   requests from one address can keep other sign-ups `Busy`. A program
///   with open sign-up limits sign-ups per address in front of it.
///
/// Passkeys need no password check and no place.
///
/// Waiting holds the caller's thread, and on an event loop that holds
/// every connection of that thread. So the default is for sign-ins handled
/// on a thread pool (with web-net 0.17 or later, routes marked
/// `.work(WorkClass::Io)`), and [`threads`](Self::threads) must leave that
/// pool threads for its other work. A handler on an event loop takes
/// [`blocking`](Self::blocking).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashCap {
    places: u16,
    kept: u16,
    line: u16,
    wait: Duration,
}

/// What a try that found no place shows: it depends on how busy the
/// program is, never on the name or the password.
pub const BUSY_MESSAGE: &str = "Too many sign-ins at the moment. Try again.";

/// Each account has `FIRSTS` first places, and gets one back each
/// `FIRST_BACK`: every try as a known browser uses one, whatever comes of
/// it. With none left, the account waits like a stranger.
const FIRSTS: u32 = 2;
const FIRST_BACK: Duration = Duration::from_secs(60);
/// A turn this long ago no longer counts against an address.
const RECENT: Duration = Duration::from_secs(2);
/// While strangers wait, known browsers get at most this many places in a
/// row.
const KNOWN_IN_A_ROW: u32 = 2;
/// Remembered turns and used-up firsts, at most this many each.
const REMEMBERED: usize = 4096;

impl Default for HashCap {
    /// A quarter of the cores at once, from 2 to 8; 8 strangers and 8 known
    /// browsers waiting, each for up to a second. So it holds at most 24
    /// threads on any machine (see [`threads`](HashCap::threads)), and ten
    /// people signing in at the same moment on 2 cores all get through.
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Self::new(u16::try_from(cores / 4).unwrap_or(8).clamp(2, 8))
    }
}

impl HashCap {
    /// `places` hashes at once (at least 2), 8 waiting in each lane, each
    /// for up to a second.
    #[must_use]
    pub fn new(places: u16) -> Self {
        Self {
            places: places.clamp(2, u16::MAX - 1),
            kept: 0,
            line: 8,
            wait: Duration::from_secs(1),
        }
    }

    /// For a program that hashes on a thread that serves connections, such
    /// as one PC's: 2 places, one of them only for known browsers, and
    /// nobody waits.
    #[must_use]
    pub fn blocking() -> Self {
        Self::new(2).line(0).wait(Duration::ZERO).kept(1)
    }

    /// No cap: every hash runs at once, nobody waits. For a program that
    /// bounds and shares out its hashing in front of this, and for tests.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            places: u16::MAX,
            kept: 0,
            line: 0,
            wait: Duration::ZERO,
        }
    }

    /// How many strangers may wait for a place (known browsers may wait
    /// past it, up to as many again).
    #[must_use]
    pub const fn line(mut self, line: u16) -> Self {
        self.line = line;
        self
    }

    /// How long a try waits for a place, counted from when it stands in
    /// line.
    #[must_use]
    pub const fn wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// How many places only known browsers may take (at most all but one).
    /// Default none: with a line they go first anyway. Without one
    /// ([`blocking`](Self::blocking)) a kept place is their way in.
    #[must_use]
    pub fn kept(mut self, kept: u16) -> Self {
        self.kept = kept.min(self.places.saturating_sub(1));
        self
    }

    /// Hashes at once.
    #[must_use]
    pub const fn places(&self) -> u16 {
        self.places
    }

    /// The most threads the cap may hold at once: its places and both
    /// lanes of waiters. A pool that runs sign-ins needs more threads than
    /// this, or waiters fill it before the cap can choose. At most 24 with
    /// the default on any machine; 0 for [`none`](Self::none).
    ///
    /// A server of your own needs three things in front of sign-in: a fixed
    /// pool of threads that call it, each request read and parsed before the
    /// call, and every `Busy` answer sent back before that connection asks
    /// again.
    #[must_use]
    pub const fn threads(&self) -> usize {
        if self.places == u16::MAX {
            return 0;
        }
        self.places as usize + 2 * self.line as usize
    }

    const fn per_wide(&self) -> usize {
        let q = self.places as usize / 4;
        if q == 0 { 1 } else { q }
    }

    const fn line_share(&self) -> usize {
        let q = self.line as usize / 4;
        if q < 2 { 2 } else { q }
    }

    /// The most places new accounts hold at once: half of those that
    /// aren't kept, at least one.
    const fn sign_up_places(&self) -> usize {
        let q = (self.places - self.kept) as usize / 2;
        if q == 0 { 1 } else { q }
    }

    /// The most new accounts waiting: half the line, at least one.
    const fn sign_up_line(&self) -> usize {
        let q = self.line as usize / 2;
        if q == 0 { 1 } else { q }
    }
}

/// Who asks for a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Claim {
    /// The account a known-browser cookie names.
    pub(crate) account: Option<UserId>,
    /// The address (IPv4, or IPv6 /64); `None` for every try without one.
    pub(crate) near: Option<[u8; 17]>,
    /// The IPv6 /48.
    pub(crate) wide: Option<[u8; 17]>,
    /// Non-zero for a new account's password: each its own.
    pub(crate) each: u64,
}

impl Claim {
    /// Somebody signing in or changing a password, not a new account.
    const fn client(&self) -> bool {
        self.each == 0
    }

    /// A new account's password.
    const fn sign_up(&self) -> bool {
        !self.client()
    }

    /// A client with an address the rules by address can go by.
    const fn addressed(&self) -> bool {
        self.client() && self.near.is_some()
    }
}

#[cfg_attr(test, derive(Clone))]
struct Waiter {
    id: u64,
    claim: Claim,
    /// Goes first as a known browser.
    known: bool,
    /// Waits in the known browsers' lane.
    known_lane: bool,
    /// A known browser waiting with the strangers of its address, because
    /// the known browsers there fill their share: it goes before them.
    vouched: bool,
    /// When it came.
    came: Instant,
    /// When its address asked before that, if lately.
    before: Option<Instant>,
    /// Wakes this waiter alone: for a place handed to it, or pushed out.
    wake: Arc<Condvar>,
    /// Places taken by anybody when it joined.
    #[cfg(test)]
    joined_at: u64,
}

impl Waiter {
    /// A stranger with an address, not a known browser in any lane: the
    /// one a strangers' turn is for.
    fn stranger(&self) -> bool {
        !self.known && !self.vouched && self.claim.client()
    }
}

#[derive(Default)]
#[cfg_attr(test, derive(Clone))]
struct State {
    /// Who holds a place now, and whether as a known browser.
    holding: Vec<(Claim, bool)>,
    waiting: Vec<Waiter>,
    next: u64,
    /// When each address last asked for a place.
    tried: HashMap<[u8; 17], Instant>,
    /// Accounts that used first places: when they have them all back.
    used_up: HashMap<UserId, Instant>,
    /// Places given to known browsers in a row while strangers waited.
    known_in_a_row: u32,
    /// Waiters pushed out of a full line.
    pushed_out: Vec<u64>,
    /// Waiters handed a place: it is in `holding` already, theirs.
    handed: Vec<u64>,
    /// Places taken by anybody, ever.
    #[cfg(test)]
    taken: u64,
    /// For each waiter handed a place: whether known, and how many places
    /// others took between its joining and its own.
    #[cfg(test)]
    passed: Vec<(bool, u64)>,
    /// Every place taken: whether it went before strangers, whether a
    /// client's, and whether a stranger who could take it was waiting.
    #[cfg(test)]
    takes: Vec<(bool, bool, bool)>,
}

/// Keeps `map` below `REMEMBERED`: drops what `stale` says is over, and
/// everything when that isn't enough (rare, and cheap over many inserts).
fn make_room<K: Copy + Eq + core::hash::Hash>(
    map: &mut HashMap<K, Instant>,
    stale: impl Fn(Instant) -> bool,
) {
    if map.len() < REMEMBERED {
        return;
    }
    map.retain(|_, t| !stale(*t));
    if map.len() >= REMEMBERED / 2 {
        map.clear();
    }
}

pub(crate) struct Cap {
    cap: HashCap,
    state: Mutex<State>,
    /// Taken by a new try only while it waits for `state`: so at most one
    /// new try at a time competes with a place being freed and a waiter
    /// taking it, however many arrive. Freeing and waking never take it.
    door: Mutex<()>,
}

impl fmt::Debug for Cap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cap")
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

/// A place for hashing: hash while it is held; dropping it frees the place
/// for the next in line. A slot that is never dropped (`mem::forget`)
/// keeps its place for good, and a second slot asked for from the same
/// address while holding one waits for the first.
#[must_use = "hash while you hold it"]
pub struct HashSlot<'a> {
    cap: Option<&'a Cap>,
    claim: Claim,
    known: bool,
}

impl fmt::Debug for HashSlot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashSlot(..)")
    }
}

impl Drop for HashSlot<'_> {
    fn drop(&mut self) {
        if let Some(cap) = self.cap {
            cap.free(self.claim, self.known);
        }
    }
}

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether `account` has a first place left.
fn has_first(s: &State, account: UserId, now: Instant) -> bool {
    s.used_up
        .get(&account)
        .is_none_or(|all_back| all_back.saturating_duration_since(now) <= FIRST_BACK * (FIRSTS - 1))
}

/// How long until `account` has all its first places back: how many it
/// used lately, in time.
fn used_lately(s: &State, account: Option<UserId>, now: Instant) -> Duration {
    account
        .and_then(|a| s.used_up.get(&a))
        .map_or(Duration::ZERO, |e| e.saturating_duration_since(now))
}

/// Uses one of `account`'s first places.
fn use_first(s: &mut State, account: UserId, now: Instant) {
    make_room(&mut s.used_up, |t| t <= now);
    let e = s.used_up.entry(account).or_insert(now);
    *e = (*e).max(now) + FIRST_BACK;
}

impl Cap {
    pub(crate) fn new(cap: HashCap) -> Self {
        Self {
            cap,
            state: Mutex::new(State::default()),
            door: Mutex::new(()),
        }
    }

    /// The state's lock for a new try: through the door.
    fn enter(&self) -> MutexGuard<'_, State> {
        let _door = self.door.lock().unwrap_or_else(PoisonError::into_inner);
        lock(&self.state)
    }

    pub(crate) const fn config(&self) -> &HashCap {
        &self.cap
    }

    const fn off(&self) -> bool {
        self.cap.places == u16::MAX
    }

    /// A claim of its own, for a new account's password.
    pub(crate) fn sign_up(&self) -> Claim {
        let mut s = self.enter();
        s.next += 1;
        Claim {
            account: None,
            near: None,
            wide: None,
            each: s.next,
        }
    }

    /// Whether `claim` could take a place now (as a known browser when
    /// `known`). Addresses count known browsers and strangers apart, so
    /// strangers at a known browser's address can't keep it out.
    fn room(&self, s: &State, claim: Claim, known: bool) -> bool {
        let used = s.holding.len();
        let open = usize::from(self.cap.places - self.cap.kept);
        if claim.sign_up() {
            let theirs = s.holding.iter().filter(|(c, _)| c.sign_up()).count();
            return used < open && theirs < self.cap.sign_up_places();
        }
        if claim.addressed() {
            let same = |f: &dyn Fn(&Claim) -> bool| {
                s.holding
                    .iter()
                    .filter(|(c, k)| c.client() && *k == known && f(c))
                    .count()
            };
            if same(&|c| c.near == claim.near) >= 1 {
                return false;
            }
            if claim.wide.is_some() && same(&|c| c.wide == claim.wide) >= self.cap.per_wide() {
                return false;
            }
        }
        let account = claim.account;
        if account.is_some() && s.holding.iter().any(|(c, _)| c.account == account) {
            return false;
        }
        used < open || (known && used < usize::from(self.cap.places))
    }

    /// When `claim`'s address last asked, if lately.
    fn rank(s: &State, claim: Claim, now: Instant) -> Option<Instant> {
        claim
            .near
            .filter(|_| claim.client())
            .and_then(|n| s.tried.get(&n).copied())
            .filter(|t| now.duration_since(*t) < RECENT)
    }

    /// A waiter's rank: when its address asked before it came, or later if
    /// the address asked again while it waits. An address that keeps
    /// asking always has the newest.
    fn waiter_rank(s: &State, w: &Waiter, now: Instant) -> Option<Instant> {
        match Self::rank(s, w.claim, now) {
            Some(t) if t > w.came => Some(t),
            _ => w.before.filter(|t| now.duration_since(*t) < RECENT),
        }
    }

    /// Whose turn it is among those waiting who could take a place now:
    /// new accounts below their share of the places; then known browsers,
    /// unless they had their share in a row, the account that used the
    /// fewest first places first; then the address that asked longest ago;
    /// then the earliest.
    ///
    /// A known browser that waits with the strangers of its address
    /// (`vouched`) still goes before strangers, so it counts as a known
    /// browser for the turns in a row, and a strangers' turn is never its.
    fn turn(&self, s: &State, now: Instant) -> Option<u64> {
        let fits = |w: &&Waiter| self.room(s, w.claim, w.known);
        let strangers_turn = s.known_in_a_row >= KNOWN_IN_A_ROW
            && s.waiting.iter().filter(fits).any(Waiter::stranger);
        s.waiting
            .iter()
            .filter(fits)
            .filter(|w| !strangers_turn || w.stranger())
            .min_by_key(|w| {
                let used = if w.known {
                    used_lately(s, w.claim.account, now)
                } else {
                    Duration::ZERO
                };
                (
                    w.claim.client(),
                    !w.known,
                    !w.vouched,
                    used,
                    Self::waiter_rank(s, w, now),
                    w.id,
                )
            })
            .map(|w| w.id)
    }

    /// Takes a place for `claim` (as a known browser when `known`);
    /// `first` when it goes before strangers: a known browser, or one that
    /// waits with the strangers of its address.
    fn take_place(&self, s: &mut State, claim: Claim, known: bool, first: bool) {
        #[cfg(test)]
        {
            s.taken += 1;
            let stranger_fits = s
                .waiting
                .iter()
                .any(|w| w.stranger() && self.room(s, w.claim, w.known));
            s.takes.push((first, claim.client(), stranger_fits));
        }
        if first {
            if s.waiting.iter().any(Waiter::stranger) {
                s.known_in_a_row += 1;
            }
        } else if claim.client() {
            s.known_in_a_row = 0;
        }
        s.holding.push((claim, known));
    }

    const fn slot(&self, claim: Claim, known: bool) -> HashSlot<'_> {
        HashSlot {
            cap: Some(self),
            claim,
            known,
        }
    }

    /// Gives free places to whoever's turn it is, as long as somebody
    /// waiting fits, and wakes only them. It runs under the lock whenever a
    /// place is freed, the only thing that lets a waiter in: so a place is
    /// never free while somebody who could take it waits, however slowly
    /// that one wakes up.
    fn hand_over(&self, s: &mut State, now: Instant) {
        while let Some(id) = self.turn(s, now) {
            let Some(i) = s.waiting.iter().position(|w| w.id == id) else {
                break;
            };
            let w = s.waiting.swap_remove(i);
            #[cfg(test)]
            s.passed.push((w.known, s.taken - w.joined_at));
            self.take_place(s, w.claim, w.known, w.known || w.vouched);
            s.handed.push(id);
            w.wake.notify_one();
        }
        self.check(s);
    }

    /// No place is free while somebody waiting could take it. Checked
    /// after every change in builds with debug assertions.
    fn check(&self, s: &State) {
        debug_assert!(
            !s.waiting.iter().any(|w| self.room(s, w.claim, w.known)),
            "a place is free while somebody who could take it waits"
        );
    }

    pub(crate) fn acquire(&self, claim: Claim) -> Option<HashSlot<'_>> {
        if self.off() {
            return Some(HashSlot {
                cap: None,
                claim,
                known: false,
            });
        }
        let mut s = self.enter();
        // After the lock: time spent getting it is not taken from the wait.
        let now = Instant::now();
        match self.arrive(&mut s, claim, now) {
            Arrival::In(known) => {
                drop(s);
                Some(self.slot(claim, known))
            }
            Arrival::Refused => None,
            Arrival::Waits(id, wake, known) => InLine {
                cap: self,
                s: Some(s),
                id,
                claim,
                known,
                wake,
                done: false,
            }
            .wait(now + self.cap.wait),
        }
    }

    /// What a try finds when it comes, under the lock: a place, `Busy`, or
    /// a place in line. Every rule of the cap is here, with no thread and
    /// no clock of its own, so the rules can be tested step by step.
    fn arrive(&self, s: &mut State, claim: Claim, now: Instant) -> Arrival {
        let mine = Self::rank(s, claim, now);
        if let Some(n) = claim.near.filter(|_| claim.client()) {
            make_room(&mut s.tried, |t| now.duration_since(t) >= RECENT);
            s.tried.insert(n, now);
        }
        let mut known = claim.account.is_some_and(|a| has_first(s, a, now));
        let mut vouched = false;
        let used = used_lately(s, claim.account, now);
        // Every try as a known browser uses one of the account's first
        // places, whatever comes of it.
        if let (true, Some(a)) = (known, claim.account) {
            use_first(s, a, now);
        }
        // Straight in only when nobody waits who could take this place.
        if self.room(s, claim, known) && self.turn(s, now).is_none() {
            self.take_place(s, claim, known, known);
            return Arrival::In(known);
        }
        if self.cap.wait.is_zero() {
            return self.refuse(s);
        }
        // At most a share of the line per address and per /48, known
        // browsers and strangers apart. Without an address there is no
        // share to keep.
        if claim.addressed() {
            let share = self.cap.line_share();
            let count = |s: &State, known: bool| {
                let near = s
                    .waiting
                    .iter()
                    .filter(|w| w.known == known && w.claim.near == claim.near)
                    .count();
                let wide = claim.wide.map_or(0, |wd| {
                    s.waiting
                        .iter()
                        .filter(|w| w.known == known && w.claim.wide == Some(wd))
                        .count()
                });
                (near, wide)
            };
            // The known browsers of its /64 or its /48 fill their share: the
            // account there that used most makes room, as often as needed.
            while known {
                let (near, wide) = count(s, true);
                if near < share && wide < share {
                    break;
                }
                let of_near = near >= share;
                let same = |w: &Waiter| {
                    if of_near {
                        w.claim.near == claim.near
                    } else {
                        w.claim.wide == claim.wide
                    }
                };
                if !self.push_out_known(s, same, used, now) {
                    // None of them used more: this try waits with the
                    // strangers of its address instead, ahead of them.
                    known = false;
                    vouched = true;
                    if self.room(s, claim, false) && self.turn(s, now).is_none() {
                        self.take_place(s, claim, false, true);
                        return Arrival::In(false);
                    }
                }
            }
            if !known {
                loop {
                    let (near, wide) = count(s, false);
                    if near < share && wide < share {
                        break;
                    }
                    if !vouched || !self.push_out_stranger(s, claim, near >= share) {
                        return self.refuse(s);
                    }
                }
            }
        }
        // Two lanes of `line` each: known browsers, and everybody else. In
        // a full known lane the account that used most makes room.
        let line = usize::from(self.cap.line);
        let mut in_known = s.waiting.iter().filter(|w| w.known_lane).count();
        if known && in_known >= line && self.push_out_known(s, |w| w.known_lane, used, now) {
            in_known -= 1;
        }
        let known_lane = known && in_known < line;
        if !known_lane {
            let others = s.waiting.len() - in_known;
            if claim.sign_up() {
                // New accounts wait in at most half the line, and always
                // find that half.
                let ups = s.waiting.iter().filter(|w| w.claim.sign_up()).count();
                if ups >= self.cap.sign_up_line()
                    || (others >= line && !self.push_out_for_sign_up(s))
                {
                    return self.refuse(s);
                }
            } else if others >= line && !self.push_out(s, mine, now) {
                return self.refuse(s);
            }
        }
        let (id, wake) = Self::join(s, claim, known, known_lane, vouched, now, mine);
        // It found no room, so it isn't handed a place here; the check says
        // so in builds with debug assertions.
        self.check(s);
        Arrival::Waits(id, wake, known)
    }

    /// Puts a waiter in line: its id, and what wakes it alone.
    fn join(
        s: &mut State,
        claim: Claim,
        known: bool,
        known_lane: bool,
        vouched: bool,
        now: Instant,
        before: Option<Instant>,
    ) -> (u64, Arc<Condvar>) {
        let id = s.next;
        s.next += 1;
        let wake = Arc::new(Condvar::new());
        s.waiting.push(Waiter {
            id,
            claim,
            known,
            known_lane,
            vouched,
            came: now,
            before,
            wake: Arc::clone(&wake),
            #[cfg(test)]
            joined_at: s.taken,
        });
        (id, wake)
    }

    /// Takes waiter `id` out of the line, under the lock: true if a place
    /// was handed to it (the place is its own then), false if it was pushed
    /// out or leaves with nothing. Whoever leaves, nobody else fits any
    /// better for it: only a freed place lets a waiter in.
    fn leave(&self, s: &mut State, id: u64) -> bool {
        if let Some(i) = s.handed.iter().position(|w| *w == id) {
            s.handed.swap_remove(i);
            return true;
        }
        if let Some(i) = s.pushed_out.iter().position(|w| *w == id) {
            s.pushed_out.swap_remove(i);
            return false;
        }
        s.waiting.retain(|w| w.id != id);
        self.check(s);
        false
    }

    /// A refused try can move the order (its address asked, its account
    /// used a first place), but it frees no place, so it lets nobody in.
    fn refuse(&self, s: &State) -> Arrival {
        self.check(s);
        Arrival::Refused
    }

    /// A full line: a newcomer whose address hasn't asked lately (or asked
    /// longer ago) takes the place of the stranger whose address asked
    /// most recently, which gets `Busy`. So addresses trying in a circle
    /// can't keep a full line to themselves. New accounts keep their half.
    fn push_out(&self, s: &mut State, mine: Option<Instant>, now: Instant) -> bool {
        let newest = s
            .waiting
            .iter()
            .filter(|w| !w.known_lane && !w.vouched && w.claim.client())
            .map(|w| (Self::waiter_rank(s, w, now), w.id))
            .max();
        match newest {
            Some((Some(at), out)) if mine.is_none_or(|m| m < at) => {
                Self::push_id(s, out);
                true
            }
            _ => false,
        }
    }

    /// Known browsers fill their share of the line (of an address, a /48,
    /// or the lane): one whose account used fewer first places lately (not
    /// counting the try a waiter waits with) takes the place of the one
    /// that used most (of those, the one that came first), which gets
    /// `Busy`. So many accounts of one person soon wait behind the rest.
    fn push_out_known(
        &self,
        s: &mut State,
        of: impl Fn(&Waiter) -> bool,
        used: Duration,
        now: Instant,
    ) -> bool {
        let most = s
            .waiting
            .iter()
            .filter(|w| w.known && of(w))
            .map(|w| {
                // Its account's places before the try it waits with.
                let before = used_lately(s, w.claim.account, now).saturating_sub(FIRST_BACK);
                (before, core::cmp::Reverse(w.id))
            })
            .max()
            .map(|(used, core::cmp::Reverse(id))| (used, id));
        match most {
            Some((theirs, out)) if used < theirs => {
                Self::push_id(s, out);
                true
            }
            _ => false,
        }
    }

    /// A known browser joins the strangers of its address (`of_near`) or
    /// its /48, whose share of the line is full: the stranger there that
    /// came last gets `Busy`.
    fn push_out_stranger(&self, s: &mut State, claim: Claim, of_near: bool) -> bool {
        let last = s
            .waiting
            .iter()
            .filter(|w| {
                !w.known
                    && !w.vouched
                    && if of_near {
                        w.claim.near == claim.near
                    } else {
                        w.claim.wide == claim.wide
                    }
            })
            .map(|w| w.id)
            .max();
        self.push(s, last)
    }

    /// A new account finds the line full, with fewer than half of it new
    /// accounts: the stranger that came last gets `Busy`.
    fn push_out_for_sign_up(&self, s: &mut State) -> bool {
        let last = s
            .waiting
            .iter()
            .filter(|w| !w.known_lane && !w.known && !w.vouched && w.claim.client())
            .map(|w| w.id)
            .max();
        self.push(s, last)
    }

    /// Takes `out` out of the line, if any: it gets `Busy`.
    fn push(&self, s: &mut State, out: Option<u64>) -> bool {
        let Some(out) = out else {
            return false;
        };
        Self::push_id(s, out);
        true
    }

    /// Takes waiter `out` out of the line and wakes it: it gets `Busy`.
    fn push_id(s: &mut State, out: u64) {
        if let Some(i) = s.waiting.iter().position(|w| w.id == out) {
            let w = s.waiting.swap_remove(i);
            s.pushed_out.push(out);
            w.wake.notify_one();
        }
    }

    /// Frees a place.
    fn free(&self, claim: Claim, known: bool) {
        let mut s = lock(&self.state);
        self.release(&mut s, claim, known);
    }

    /// Frees a place under the lock, and hands it to the next in line.
    fn release(&self, s: &mut State, claim: Claim, known: bool) {
        self.release_at(s, claim, known, Instant::now());
    }

    /// `release`, at the time given.
    fn release_at(&self, s: &mut State, claim: Claim, known: bool, now: Instant) {
        if let Some(i) = s
            .holding
            .iter()
            .position(|(c, k)| *c == claim && *k == known)
        {
            s.holding.swap_remove(i);
        }
        self.hand_over(s, now);
    }
}

/// What a try found when it came.
enum Arrival {
    /// A place, as a known browser or not.
    In(bool),
    Refused,
    /// A place in line: its id, what wakes it, and whether it waits as a
    /// known browser.
    Waits(u64, Arc<Condvar>, bool),
}

/// A try waiting in line. However the wait ends (a place handed to it,
/// pushed out, its time up, or a panic on its thread), it leaves the line
/// in one piece: a place handed to it is taken, or freed for the next one,
/// never lost.
struct InLine<'a> {
    cap: &'a Cap,
    /// The lock, while this thread holds it.
    s: Option<MutexGuard<'a, State>>,
    id: u64,
    claim: Claim,
    known: bool,
    wake: Arc<Condvar>,
    done: bool,
}

impl<'a> InLine<'a> {
    fn wait(mut self, until: Instant) -> Option<HashSlot<'a>> {
        let cap: &'a Cap = self.cap;
        let (id, claim, known) = (self.id, self.claim, self.known);
        loop {
            let mut s = match self.s.take() {
                Some(s) => s,
                None => lock(&cap.state),
            };
            let now = Instant::now();
            // A place handed over goes before the end of the wait: under
            // the lock, the two can't both happen and lose the place.
            if s.handed.contains(&id) || s.pushed_out.contains(&id) || now >= until {
                let got = cap.leave(&mut s, id);
                self.done = true;
                drop(s);
                // Never `then_some`: a slot built and dropped frees a place.
                return if got {
                    Some(cap.slot(claim, known))
                } else {
                    None
                };
            }
            let (s, _) = self
                .wake
                .wait_timeout(s, until - now)
                .unwrap_or_else(PoisonError::into_inner);
            self.s = Some(s);
        }
    }
}

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // Only when the thread panicked while waiting.
        let cap = self.cap;
        let mut s = match self.s.take() {
            Some(s) => s,
            None => lock(&cap.state),
        };
        if cap.leave(&mut s, self.id) {
            cap.release(&mut s, self.claim, self.known);
        }
    }
}

/// A short, slightly random pause before a page tries again by itself after
/// `Busy`: 1 to 3 seconds.
pub(crate) fn retry_pause() -> Duration {
    let r = crate::rand::bytes::<2>().map_or(0, u16::from_le_bytes);
    Duration::from_millis(1_000 + u64::from(r % 2_001))
}

/// For the model checks only (`RUSTFLAGS="--cfg loom"`), never part of a
/// normal build: a place is freed at the moment its one waiter runs out of
/// time. The waiter either takes it or it stays free; it is never lost or
/// held twice.
#[cfg(loom)]
#[doc(hidden)]
#[allow(clippy::expect_used)]
pub fn model_hand_over_against_time_out() {
    let cap = Arc::new(Cap::new(HashCap::new(2)));
    let one = cap.acquire(test_claim(1)).expect("a place");
    let two = cap.acquire(test_claim(2)).expect("a place");
    let (id, wake) = cap.enqueue(test_claim(3));
    let (claim, known) = (one.claim, one.known);
    core::mem::forget(one);
    let other = Arc::clone(&cap);
    let freeing = loom::thread::spawn(move || other.free(claim, known));
    let line = InLine {
        cap: &cap,
        s: None,
        id,
        claim: test_claim(3),
        known: false,
        wake,
        done: false,
    };
    // Its time is up already.
    let got = line.wait(Instant::now());
    freeing.join().expect("freed");
    {
        let s = lock(&cap.state);
        assert!(s.waiting.is_empty() && s.handed.is_empty() && s.pushed_out.is_empty());
        let mine = s
            .holding
            .iter()
            .filter(|(c, _)| *c == test_claim(3))
            .count();
        assert_eq!(mine, usize::from(got.is_some()));
        assert_eq!(s.holding.len(), 1 + mine);
    }
    drop(got);
    drop(two);
    assert!(lock(&cap.state).holding.is_empty());
}

/// A stranger at IPv4 address `i`.
#[cfg(any(test, loom))]
fn test_claim(i: u8) -> Claim {
    let mut near = [0; 17];
    near[0] = 4;
    near[1] = i;
    Claim {
        account: None,
        near: Some(near),
        wide: None,
        each: 0,
    }
}

#[cfg(any(test, loom))]
impl Cap {
    /// Puts a stranger in line by hand, with no thread waiting yet.
    fn enqueue(&self, claim: Claim) -> (u64, Arc<Condvar>) {
        let mut s = lock(&self.state);
        Self::join(&mut s, claim, false, false, false, Instant::now(), None)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::thread;

    use super::test_claim as at;

    fn line(cap: &Cap, id: u64, wake: Arc<Condvar>, claim: Claim) -> InLine<'_> {
        InLine {
            cap,
            s: None,
            id,
            claim,
            known: false,
            wake,
            done: false,
        }
    }

    /// A freed place is in the next waiter's hands before `drop` returns:
    /// under the lock there is no moment with a free place and somebody
    /// waiting who fits it.
    #[test]
    fn a_freed_place_is_handed_over_under_the_lock() {
        let cap = Cap::new(HashCap::new(2));
        let one = cap.acquire(at(1)).unwrap();
        let _two = cap.acquire(at(2)).unwrap();
        let (id, _wake) = cap.enqueue(at(3));
        drop(one);
        let s = lock(&cap.state);
        assert!(s.waiting.is_empty());
        assert_eq!(s.handed, [id]);
        assert!(s.holding.iter().any(|(c, _)| *c == at(3)));
        assert_eq!(s.holding.len(), 2);
    }

    /// Two places freed, two waiters that fit: both are handed one.
    #[test]
    fn every_place_freed_goes_to_somebody_who_fits() {
        let cap = Cap::new(HashCap::new(2));
        let one = cap.acquire(at(1)).unwrap();
        let two = cap.acquire(at(2)).unwrap();
        let (a, _wa) = cap.enqueue(at(3));
        let (b, _wb) = cap.enqueue(at(4));
        drop(one);
        drop(two);
        let mut s = lock(&cap.state);
        s.handed.sort_unstable();
        assert_eq!(s.handed, [a, b]);
        assert!(s.waiting.is_empty());
    }

    /// The wait ends at the moment a place is handed over: the place is
    /// taken, not lost.
    #[test]
    fn a_place_handed_over_as_the_wait_ends_is_taken() {
        let cap = Cap::new(HashCap::new(2));
        let one = cap.acquire(at(1)).unwrap();
        let two = cap.acquire(at(2)).unwrap();
        let (id, wake) = cap.enqueue(at(3));
        drop(one);
        let got = line(&cap, id, wake, at(3)).wait(Instant::now());
        assert!(got.is_some(), "handed over before the time ran out");
        drop(got);
        drop(two);
        let s = lock(&cap.state);
        assert!(s.holding.is_empty() && s.handed.is_empty());
    }

    /// Time runs out with no place for it: it leaves the line and holds
    /// nothing.
    #[test]
    fn a_wait_that_runs_out_leaves_nothing_behind() {
        let cap = Cap::new(HashCap::new(2));
        let _one = cap.acquire(at(1)).unwrap();
        let _two = cap.acquire(at(2)).unwrap();
        let (id, wake) = cap.enqueue(at(3));
        assert!(line(&cap, id, wake, at(3)).wait(Instant::now()).is_none());
        let s = lock(&cap.state);
        assert!(s.waiting.is_empty() && s.handed.is_empty());
        assert_eq!(s.holding.len(), 2);
    }

    /// A waiter pushed out is woken and gets `Busy` at once, not at the end
    /// of its wait.
    #[test]
    fn a_waiter_pushed_out_is_woken_at_once() {
        let cap = Cap::new(HashCap::new(2).wait(Duration::from_secs(30)));
        let _one = cap.acquire(at(1)).unwrap();
        let _two = cap.acquire(at(2)).unwrap();
        let took = thread::scope(|s| {
            let waiter = s.spawn(|| {
                let b = Instant::now();
                let got = cap.acquire(at(3)).is_some();
                (got, b.elapsed())
            });
            let id = loop {
                if let Some(w) = lock(&cap.state).waiting.first() {
                    break w.id;
                }
                thread::yield_now();
            };
            {
                let mut s = lock(&cap.state);
                assert!(cap.push(&mut s, Some(id)));
            }
            waiter.join().unwrap()
        });
        assert!(!took.0, "pushed out");
        assert!(took.1 < Duration::from_secs(5), "{:?}", took.1);
    }

    /// A thread that panics while it waits leaves the line, and a place
    /// handed to it goes to the next one.
    #[test]
    fn a_waiter_that_panics_passes_its_place_on() {
        let cap = Cap::new(HashCap::new(2));
        let one = cap.acquire(at(1)).unwrap();
        let _two = cap.acquire(at(2)).unwrap();
        let (gone, wake) = cap.enqueue(at(3));
        let (next, _wake) = cap.enqueue(at(4));
        drop(one);
        // The first in line was handed the place; its thread unwinds
        // before it takes it.
        assert_eq!(lock(&cap.state).handed, [gone]);
        drop(line(&cap, gone, wake, at(3)));
        let s = lock(&cap.state);
        assert_eq!(s.handed, [next]);
        assert!(s.holding.iter().any(|(c, _)| *c == at(4)));
        assert!(!s.holding.iter().any(|(c, _)| *c == at(3)));
        assert!(s.waiting.is_empty());
    }

    /// A stranger at made-up IPv4 address `n`.
    fn made_up(n: u32) -> Claim {
        let mut near = [0; 17];
        near[0] = 4;
        near[1..5].copy_from_slice(&n.to_be_bytes());
        Claim {
            account: None,
            near: Some(near),
            wide: None,
            each: 0,
        }
    }

    /// A known browser of its own account, at its own address.
    fn known_at(n: u32) -> Claim {
        Claim {
            account: Some(UserId::from_u128(u128::from(n))),
            ..made_up(n)
        }
    }

    /// Known browsers one after another while fifty threads try from a new
    /// made-up address every time, with no pause: counted under the lock,
    /// a known browser in line sees at most one place go to somebody else
    /// (a strangers' turn after two known ones in a row) before its own.
    #[test]
    fn a_known_browser_in_line_lets_at_most_one_other_go_first() {
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        let cap = Cap::new(HashCap::new(2));
        let stop = AtomicBool::new(false);
        let next = AtomicU32::new(1_000_000);
        let hash = Duration::from_millis(30);
        thread::scope(|sc| {
            for _ in 0..50 {
                sc.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let claim = made_up(next.fetch_add(1, Ordering::Relaxed));
                        if let Some(slot) = cap.acquire(claim) {
                            thread::sleep(hash);
                            drop(slot);
                        }
                    }
                });
            }
            thread::sleep(hash * 8);
            for n in 0..20 {
                if let Some(slot) = cap.acquire(known_at(5_000 + n)) {
                    thread::sleep(hash);
                    drop(slot);
                }
                thread::sleep(hash / 2);
            }
            stop.store(true, Ordering::Relaxed);
        });
        let s = lock(&cap.state);
        let most = s
            .passed
            .iter()
            .filter(|(known, _)| *known)
            .map(|(_, n)| *n)
            .max()
            .unwrap_or(0);
        println!("  most places to others while a known browser stood in line: {most}");
        assert!(most <= 1, "{most} places to others first");
    }

    /// One address's known browsers of many accounts, some waiting as known
    /// browsers and the rest with the strangers of their address: together
    /// they go first at most two in a row while a stranger waits, so a
    /// stranger from elsewhere gets the third place.
    #[test]
    fn known_browsers_of_one_address_in_both_lanes_leave_strangers_a_turn() {
        let cap = Cap::new(HashCap::new(2));
        let one = |n: u32| Claim {
            account: Some(UserId::from_u128(u128::from(n))),
            ..at(1)
        };
        // A known browser and a stranger of address 1 hold both places.
        let known = cap.acquire(one(1)).unwrap();
        let other = cap.acquire(at(1)).unwrap();
        // The known lane of address 1 fills, then its known browsers wait
        // with its strangers, ahead of them.
        let (_, _w2) = {
            let mut s = lock(&cap.state);
            Cap::join(&mut s, one(2), true, true, false, Instant::now(), None)
        };
        let (_, _w3) = {
            let mut s = lock(&cap.state);
            Cap::join(&mut s, one(3), false, false, true, Instant::now(), None)
        };
        let (_, _w4) = {
            let mut s = lock(&cap.state);
            Cap::join(&mut s, one(4), true, true, false, Instant::now(), None)
        };
        let (_, _w5) = {
            let mut s = lock(&cap.state);
            Cap::join(&mut s, one(5), false, false, true, Instant::now(), None)
        };
        let (stranger, _ws) = cap.enqueue(at(9));
        drop(known);
        drop(other);
        // Two places went to address 1 in a row; the next is the stranger's.
        let (a, b) = {
            let s = lock(&cap.state);
            (s.holding[0], s.holding[1])
        };
        let released = [a, b];
        for (c, k) in released {
            cap.free(c, k);
        }
        let s = lock(&cap.state);
        assert!(
            s.handed.contains(&stranger),
            "the stranger had no turn: {:?}",
            s.holding
        );
    }

    /// The rules alone, with no thread and no clock: from an empty cap,
    /// every order of coming (known browsers of fresh accounts, known
    /// browsers whose account tried a moment ago, strangers, new accounts,
    /// at two addresses), freeing and giving up, to a depth. After every
    /// step: no place free while somebody who could take it waits; at most
    /// two places in a row before strangers while a stranger who could take
    /// the place waits; no known browser refused because of a stranger;
    /// every share holds.
    mod rules {
        use super::*;
        use std::collections::HashMap;

        #[derive(Clone, Copy, Debug)]
        enum Come {
            Known(u8),
            Tired(u8),
            Stranger(u8),
            SignUp,
        }

        #[derive(Clone, Copy, Debug)]
        enum Step {
            Come(Come),
            Free(usize),
            GiveUp(usize),
        }

        struct World<'a> {
            cap: &'a Cap,
            base: Instant,
            /// Each state reached, with the most steps still to go from it.
            seen: HashMap<Vec<u64>, usize>,
            /// The first example of each fault.
            faults: HashMap<&'static str, String>,
            accounts: u128,
        }

        impl World<'_> {
            fn fault(&mut self, what: &'static str, path: &[Step]) {
                self.faults
                    .entry(what)
                    .or_insert_with(|| format!("{what}: {path:?}"));
            }

            fn claim_of(&mut self, s: &mut State, c: Come, now: Instant) -> Claim {
                self.accounts += 1;
                let account = UserId::from_u128(self.accounts);
                match c {
                    Come::Known(a) => Claim {
                        account: Some(account),
                        ..at(a)
                    },
                    Come::Tired(a) => {
                        // Its account tried a moment ago: one first place
                        // left, and it used as much as anybody.
                        s.used_up.insert(account, now + FIRST_BACK);
                        Claim {
                            account: Some(account),
                            ..at(a)
                        }
                    }
                    Come::Stranger(a) => at(a),
                    Come::SignUp => {
                        s.next += 1;
                        Claim {
                            account: None,
                            near: None,
                            wide: None,
                            each: s.next,
                        }
                    }
                }
            }

            fn apply(&mut self, s: &mut State, run: &mut u8, step: Step, path: &[Step]) {
                let now = self.base + Duration::from_millis(path.len() as u64);
                let takes = s.takes.len();
                match step {
                    Step::Come(c) => {
                        let claim = self.claim_of(s, c, now);
                        let known = claim.account.is_some_and(|a| has_first(s, a, now));
                        let before = s.clone();
                        let refused = matches!(self.cap.arrive(s, claim, now), Arrival::Refused);
                        if refused && known {
                            let mut without = before;
                            without.waiting.retain(|w| !w.stranger());
                            if !matches!(
                                self.cap.arrive(&mut without, claim, now),
                                Arrival::Refused
                            ) {
                                self.fault("a known browser refused for a stranger", path);
                            }
                        }
                    }
                    Step::Free(i) => {
                        let (c, k) = s.holding[i];
                        self.cap.release_at(s, c, k, now);
                    }
                    Step::GiveUp(i) => {
                        let mut ids: Vec<u64> = s.waiting.iter().map(|w| w.id).collect();
                        ids.sort_unstable();
                        let _ = self.cap.leave(s, ids[i]);
                    }
                }
                // The waiters handed a place or pushed out see it.
                let done: Vec<u64> = s.handed.iter().chain(&s.pushed_out).copied().collect();
                for id in done {
                    let _ = self.cap.leave(s, id);
                }
                for &(first, client, fits) in &s.takes[takes..] {
                    if !client {
                        continue;
                    }
                    if first && fits {
                        *run += 1;
                    } else {
                        *run = 0;
                    }
                    if *run > 2 {
                        self.fault(
                            "three places in a row before a stranger who could take them",
                            path,
                        );
                    }
                }
                self.check(s, path);
            }

            fn check(&mut self, s: &State, path: &[Step]) {
                let cap = self.cap;
                let c = &cap.cap;
                if s.waiting.iter().any(|w| cap.room(s, w.claim, w.known)) {
                    self.fault("a place free while somebody who could take it waits", path);
                }
                let mut shares = s.holding.len() <= usize::from(c.places)
                    && s.holding.iter().filter(|(h, _)| h.sign_up()).count() <= c.sign_up_places();
                for (h, k) in &s.holding {
                    if h.addressed() {
                        let same = s
                            .holding
                            .iter()
                            .filter(|(o, ok)| o.addressed() && o.near == h.near && ok == k)
                            .count();
                        shares &= same <= 1;
                    }
                    if h.account.is_some() {
                        shares &= s
                            .holding
                            .iter()
                            .filter(|(o, _)| o.account == h.account)
                            .count()
                            == 1;
                    }
                }
                for w in &s.waiting {
                    if w.claim.addressed() {
                        let same = s
                            .waiting
                            .iter()
                            .filter(|o| o.known == w.known && o.claim.near == w.claim.near)
                            .count();
                        shares &= same <= c.line_share();
                    }
                }
                let lane = s.waiting.iter().filter(|w| w.known_lane).count();
                shares &= lane <= usize::from(c.line)
                    && s.waiting.len() - lane <= usize::from(c.line)
                    && s.waiting.iter().filter(|w| w.claim.sign_up()).count() <= c.sign_up_line();
                if !shares {
                    self.fault("a share broken", path);
                }
            }

            /// The state as the rules see it: kinds, order and times by rank.
            fn key(s: &State, run: u8) -> Vec<u64> {
                let tag = |c: &Claim| {
                    let near = c.near.map_or(0, |n| u64::from(n[1]));
                    near * 4 + u64::from(c.account.is_some()) * 2 + u64::from(c.sign_up())
                };
                let mut times: Vec<Instant> = s.tried.values().copied().collect();
                for w in &s.waiting {
                    times.push(w.came);
                    times.extend(w.before);
                    if let Some(e) = w.claim.account.and_then(|a| s.used_up.get(&a)) {
                        times.push(*e);
                    }
                }
                times.sort_unstable();
                times.dedup();
                let r = |t: &Instant| times.binary_search(t).map_or(0, |i| i as u64 + 1);
                let mut key = vec![u64::from(run), u64::from(s.known_in_a_row.min(2))];
                let mut holding: Vec<u64> = s
                    .holding
                    .iter()
                    .map(|(c, k)| tag(c) * 2 + u64::from(*k))
                    .collect();
                holding.sort_unstable();
                key.push(99);
                key.extend(holding);
                let mut waiting: Vec<&Waiter> = s.waiting.iter().collect();
                waiting.sort_unstable_by_key(|w| w.id);
                for w in waiting {
                    let used = w.claim.account.and_then(|a| s.used_up.get(&a));
                    let tired = used.is_some_and(|e| e.duration_since(w.came) > FIRST_BACK * 3 / 2);
                    key.extend([
                        98,
                        tag(&w.claim),
                        u64::from(w.known),
                        u64::from(w.known_lane),
                        u64::from(w.vouched),
                        u64::from(tired),
                        r(&w.came),
                        w.before.as_ref().map_or(0, r),
                        used.map_or(0, r),
                    ]);
                }
                let mut tried: Vec<(u8, u64)> = s.tried.iter().map(|(n, t)| (n[1], r(t))).collect();
                tried.sort_unstable();
                key.push(97);
                for (n, t) in tried {
                    key.extend([u64::from(n), t]);
                }
                key
            }

            fn explore(&mut self, s: &State, run: u8, left: usize, path: &mut Vec<Step>) {
                if left == 0 {
                    return;
                }
                let mut steps: Vec<Step> = [
                    Come::Known(1),
                    Come::Known(2),
                    Come::Tired(1),
                    Come::Tired(2),
                    Come::Stranger(1),
                    Come::Stranger(2),
                    Come::SignUp,
                ]
                .into_iter()
                .map(Step::Come)
                .collect();
                steps.extend((0..s.holding.len()).map(Step::Free));
                steps.extend((0..s.waiting.len()).map(Step::GiveUp));
                for step in steps {
                    let mut next = s.clone();
                    let mut r = run;
                    path.push(step);
                    self.apply(&mut next, &mut r, step, path);
                    let key = Self::key(&next, r);
                    if self.seen.get(&key).is_none_or(|&d| d < left - 1) {
                        self.seen.insert(key, left - 1);
                        self.explore(&next, r, left - 1, path);
                    }
                    path.pop();
                }
            }
        }

        #[test]
        fn every_order_of_coming_freeing_and_giving_up_keeps_the_rules() {
            for (places, depth) in [(2u16, 8usize), (3, 7)] {
                let cap = Cap::new(HashCap::new(places).line(4));
                let mut world = World {
                    cap: &cap,
                    base: Instant::now(),
                    seen: HashMap::new(),
                    faults: HashMap::new(),
                    accounts: 0,
                };
                world.explore(&State::default(), 0, depth, &mut Vec::new());
                println!(
                    "  {places} places, {depth} steps: {} states",
                    world.seen.len()
                );
                let mut faults: Vec<&String> = world.faults.values().collect();
                faults.sort();
                assert!(
                    faults.is_empty(),
                    "{places} places:\n{}",
                    faults
                        .iter()
                        .map(|f| f.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
        }
    }
}

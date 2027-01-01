//! A cap on password hashes at once: each costs about 19 MiB and a core for
//! tens of milliseconds, so a flood of made-up names would otherwise slow
//! the whole program.
//!
//! The rules are written out in the docs of [`HashCap`].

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
/// The rules, all of them:
///
/// 1. Two lanes. Known browsers (a signed cookie whose account has a first
///    place left) wait in one, everybody else in the other. A known browser
///    that finds no room in the known lane waits in the other lane as a
///    stranger of its address: behind everybody new, and ahead of every
///    address that asked lately, unless its own address did too. New
///    accounts hold at most half the places that aren't kept and wait in at
///    most half the other lane, and always find that half.
/// 2. A freed place goes to the first in line who can take it: new accounts
///    below their share, then known browsers, then the others. After two
///    known places in a row while others signing in waited, the next goes to
///    the first of them who can take it.
/// 3. In each lane an address (an IPv4 address, an IPv6 /64) holds at most
///    one place and waits with at most a quarter of the line (at least 2);
///    an IPv6 /48 holds at most a quarter of the places (at least one), with
///    the same share of the line. First among known browsers is the account
///    that used the fewest first places lately; among the others, the one
///    whose network (the IPv4 address, the IPv6 /48) had asked longest ago
///    when it came; then whoever came first. Where the known lane
///    or a share of it is full, a known browser whose account used fewer
///    first places pushes out the one that used the most. Where the other
///    lane is full, a newcomer whose network asked longer ago pushes out the
///    one whose network asked last, and a new account below its half pushes
///    out the last. The one pushed out gets `Busy`. A full share of the other
///    lane takes nobody more from that address.
///
/// - **First places.** Each account has two and gets one back a minute,
///   and every try as a known browser uses one, whatever comes of it. So
///   somebody who mistypes once still goes first, ahead of strangers, while
///   many cookies in one
///   person's hands soon wait like strangers. A cookie counts for its own
///   account whatever name comes with it. A cookie from before a password
///   change, or of an account that was signed out everywhere or deleted,
///   counts until it ages ([`DEVICE_TTL`](crate::DEVICE_TTL)).
/// - **A password change** by somebody who proved who they are counts like
///   a try from the account's known browser
///   ([`hash_slot_for`](crate::SignInLimits::hash_slot_for)).
/// - **New accounts** go through
///   [`hash_slot_sign_up`](crate::SignInLimits::hash_slot_sign_up). With a
///   single open place they share it.
/// - **No address** (`PeerTrust::Unknown`, or none given): the rules by
///   address don't apply, only the places, the lanes and the rules per
///   account. People signing in at once wait their turn. Say
///   `PeerTrust::Real` where you can.
///
/// What that gives, counted in places that go to others while a try is the
/// first of its kind in line and could take them: a known browser sees at
/// most 1, anybody else signing in at most 2, a new account below its share
/// at most 1. Places to new accounts come on top of that for the others.
///
/// Behind one address, such as an office in the morning, known browsers
/// have one place and two seats in the known lane at the default line of 8,
/// and past that one place and two seats in the other lane. With 50 ms a
/// hash and nobody else asking, of 30 people signing in within two to three
/// seconds nearly all get in without a `Busy`; within one second a few may
/// be told `Busy` (fewer than 1 in the mean). While a flood fills the other lane,
/// only the known lane is theirs: of 30 people within two seconds about 3
/// are told `Busy`, and their pages try again. What limits them is the
/// seats in line: a line of 16 gives each address four seats in each lane,
/// and an office that signs in all at once on slow hashes wants a line of
/// 32 (eight seats, up to 66 threads with 2 places).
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
///   of them keeps asking, that person is mostly told `Busy`. So is a known
///   browser when the known lane, or its address's share of it, is full.
/// - Known browsers get in against strangers, but not against everybody:
///   somebody with hundreds of accounts of their own, signing in to each
///   with its password, can keep some known browsers waiting past the
///   wait for as long as their accounts last, and far fewer are enough
///   when checks are slow. Limits at sign-up are what stops that.
/// - A check slower than about [`known_wait`](Self::known_wait) refuses
///   known browsers too, and while checks are slow most tries from new
///   browsers are refused: the turns count places, not seconds. See
///   [`known_wait`](Self::known_wait) for how to set it.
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
    known_wait: Duration,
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
    /// browsers waiting, strangers for up to a second and known browsers
    /// for up to four. So it holds at most 24
    /// threads on any machine (see [`threads`](HashCap::threads)), and ten
    /// people signing in at the same moment on 2 cores all get through.
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Self::new(u16::try_from(cores / 4).unwrap_or(8).clamp(2, 8))
    }
}

impl HashCap {
    /// `places` hashes at once (at least 2), 8 waiting in each lane:
    /// strangers for up to a second, known browsers for up to four.
    #[must_use]
    pub fn new(places: u16) -> Self {
        Self {
            places: places.clamp(2, u16::MAX - 1),
            kept: 0,
            line: 8,
            wait: Duration::from_secs(1),
            known_wait: Duration::from_secs(4),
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
            known_wait: Duration::ZERO,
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
    /// line: the moment it takes to get there isn't counted. Known browsers
    /// in their own lane wait [`known_wait`](Self::known_wait) instead.
    #[must_use]
    pub const fn wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// How long a known browser waits in the known lane: 4 seconds by
    /// default, never less than [`wait`](Self::wait), and nobody waits when
    /// `wait` is zero. A known browser may be passed over once, so it can
    /// need about two password checks, and a check is slowest when the
    /// server is busiest. Set it to three checks or more, timed on your
    /// server while it is busy. It costs nothing while checks are fast: a
    /// waiter leaves as soon as it gets a place.
    #[must_use]
    pub const fn known_wait(mut self, wait: Duration) -> Self {
        self.known_wait = wait;
        self
    }

    /// How long a waiter in the known lane waits.
    const fn known_deadline(&self) -> Duration {
        if self.wait.is_zero() {
            Duration::ZERO
        } else if self.known_wait.as_nanos() > self.wait.as_nanos() {
            self.known_wait
        } else {
            self.wait
        }
    }

    /// How many places only known browsers may take (at most all but one).
    /// Default none: with a line they go first anyway. Without one
    /// ([`blocking`](Self::blocking)) a kept place is their way in. A kept
    /// place is outside every count: it goes only to a known browser,
    /// whoever waits, so known browsers that keep coming can hold all of
    /// them, and neither the turns for strangers nor the counts for new
    /// accounts apply.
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

    /// Whose asks count together for the order: an IPv4 address, or an
    /// IPv6 /48, since one customer often has a whole /48.
    fn network(&self) -> Option<[u8; 17]> {
        self.wide.or(self.near).filter(|_| self.client())
    }
}

#[cfg_attr(test, derive(Clone))]
struct Waiter {
    id: u64,
    claim: Claim,
    /// Waits in the known browsers' lane, and goes first as one.
    known: bool,
    /// When it came.
    #[cfg(test)]
    came: Instant,
    /// Its rank in the other lane, fixed when it came: when its network
    /// asked before that, if lately, or the moment it came for a known
    /// browser without room in the known lane.
    before: Option<Instant>,
    /// Wakes this waiter alone: for a place handed to it, or pushed out.
    wake: Arc<Condvar>,
    /// Places taken by anybody when it joined.
    #[cfg(test)]
    joined_at: u64,
}

impl Waiter {
    /// Somebody in the other lane signing in, with an address or without:
    /// the one a strangers' turn is for.
    const fn stranger(&self) -> bool {
        !self.known && self.claim.client()
    }

    /// Known browser, any other client, or a new account.
    #[cfg(test)]
    const fn kind(&self) -> u8 {
        if self.claim.sign_up() {
            2
        } else if self.known {
            0
        } else {
            1
        }
    }
}

#[derive(Default)]
#[cfg_attr(test, derive(Clone))]
struct State {
    /// Who holds a place now, and whether as a known browser.
    holding: Vec<(Claim, bool)>,
    waiting: Vec<Waiter>,
    next: u64,
    /// When each network (an IPv4 address, an IPv6 /48) last asked for a
    /// place.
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
    /// For each waiter: places given to others while it could take them
    /// and was the first of its kind in line.
    #[cfg(test)]
    over: HashMap<u64, u32>,
    /// For each waiter: places that went to somebody of its kind who came
    /// later, while it could take them: those it was promised not to see,
    /// and all.
    #[cfg(test)]
    overtaken: HashMap<u64, (u32, u32)>,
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

    /// When `claim`'s network (its IPv4 address or IPv6 /48) last asked,
    /// if lately.
    fn rank(s: &State, claim: Claim, now: Instant) -> Option<Instant> {
        claim
            .network()
            .and_then(|n| s.tried.get(&n).copied())
            .filter(|t| now.duration_since(*t) < RECENT)
    }

    /// A waiter's rank, fixed when it came, so that standing in line never
    /// moves it ahead of somebody or behind.
    const fn waiter_rank(w: &Waiter) -> Option<Instant> {
        w.before
    }

    /// Whose turn it is among those waiting who could take a place now:
    /// the first of them in [`order`](Self::order), except that after two
    /// known places in a row the first of the others signing in goes, if one
    /// of them can. On that turn new accounts wait too, for one place.
    fn turn(&self, s: &State, now: Instant) -> Option<u64> {
        let fits = |w: &&Waiter| self.room(s, w.claim, w.known);
        let strangers_turn = s.known_in_a_row >= KNOWN_IN_A_ROW
            && s.waiting.iter().filter(fits).any(Waiter::stranger);
        s.waiting
            .iter()
            .filter(fits)
            .filter(|w| !strangers_turn || w.stranger())
            .min_by_key(|w| Self::order(s, w, now))
            .map(|w| w.id)
    }

    /// The order in line, first first: new accounts (while below their
    /// share of the places), then known browsers, then the others; among
    /// known browsers the account that used the fewest first places lately;
    /// then the network that had asked longest ago when it came (a known
    /// browser past the known lane by its address's last ask if lately,
    /// else ahead of every address that asked lately); then whoever came
    /// first.
    fn order(s: &State, w: &Waiter, now: Instant) -> (bool, bool, Duration, Option<Instant>, u64) {
        let used = if w.known {
            used_lately(s, w.claim.account, now)
        } else {
            Duration::ZERO
        };
        (w.claim.client(), !w.known, used, Self::waiter_rank(w), w.id)
    }

    /// In tests, before a place is taken for `claim`: a waiter that could
    /// have taken it and is the first of its kind among those who could is
    /// passed over once more; one that could and isn't first starts again
    /// from none. A new account's place counts only against other new
    /// accounts, and a place for a waiter's own account (its other try,
    /// from another tab) starts its count again.
    ///
    /// For a place handed to waiter `taker` it also counts, for each waiter
    /// of the same kind who could have taken it, whether it came first: a
    /// place that went to somebody later. A known browser whose account is
    /// rested, and a stranger whose network hasn't asked lately, are
    /// promised never to see a place go to one of their kind who came later
    /// or ranks behind them; a broken promise is counted apart.
    #[cfg(test)]
    fn count_passes(&self, s: &mut State, claim: Claim, taker: Option<&Waiter>, now: Instant) {
        let fits: Vec<&Waiter> = s
            .waiting
            .iter()
            .filter(|w| self.room(s, w.claim, w.known))
            .collect();
        let firsts: Vec<(u64, bool)> = fits
            .iter()
            .filter(|w| !claim.sign_up() || w.claim.sign_up())
            .map(|w| {
                let mine = Self::order(s, w, now);
                // The one taking the place has left the line already: a
                // waiter behind it in the order wasn't passed over.
                let behind_taker =
                    taker.is_some_and(|t| t.kind() == w.kind() && Self::order(s, t, now) < mine);
                let own = claim.account.is_some() && w.claim.account == claim.account;
                let first = !own
                    && !behind_taker
                    && !fits.iter().any(|o| {
                        o.id != w.id && o.kind() == w.kind() && Self::order(s, o, now) < mine
                    });
                (w.id, first)
            })
            .collect();
        let rested = |w: &Waiter| used_lately(s, w.claim.account, now) <= FIRST_BACK;
        let fresh = |w: &Waiter| Self::waiter_rank(w).is_none();
        let later: Vec<(u64, bool, bool)> = taker
            .map(|t| {
                fits.iter()
                    .filter(|o| o.kind() == t.kind())
                    .map(|o| {
                        let first = o.came < t.came;
                        let broken = if o.known {
                            rested(o) && (first || !rested(t))
                        } else {
                            o.stranger() && fresh(o) && (first || !fresh(t))
                        };
                        (o.id, first, broken)
                    })
                    .collect()
            })
            .unwrap_or_default();
        for (id, first) in firsts {
            let over = s.over.entry(id).or_insert(0);
            *over = if first { *over + 1 } else { 0 };
        }
        for (id, first, broken) in later {
            let o = s.overtaken.entry(id).or_insert((0, 0));
            o.0 += u32::from(broken);
            o.1 += u32::from(first);
        }
    }

    /// Takes a place for `claim`, as a known browser when `known`.
    fn take_place(&self, s: &mut State, claim: Claim, known: bool) {
        #[cfg(test)]
        {
            s.taken += 1;
            let stranger_fits = s
                .waiting
                .iter()
                .any(|w| w.stranger() && self.room(s, w.claim, w.known));
            s.takes.push((known, claim.client(), stranger_fits));
        }
        if known {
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
            #[cfg(test)]
            self.count_passes(s, w.claim, Some(&w), now);
            self.take_place(s, w.claim, w.known);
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

    /// Before a sign-in's body is read, under the lock: whether a try with
    /// no account of its own would be refused even from a new address. If
    /// so, the try counts as having asked, as a refusal in
    /// [`arrive`](Self::arrive) does. Tries with an account, new accounts
    /// and a cap that is off always go on.
    pub(crate) fn refuse_early(&self, claim: Claim) -> bool {
        if self.off() || claim.account.is_some() || claim.sign_up() {
            return false;
        }
        let mut s = self.enter();
        let now = Instant::now();
        if !self.full_for_fresh(&s, now) {
            return false;
        }
        if let Some(n) = claim.network() {
            make_room(&mut s.tried, |t| now.duration_since(t) >= RECENT);
            s.tried.insert(n, now);
        }
        true
    }

    /// Whether somebody signing in from an address that holds nothing,
    /// waits nowhere and hasn't asked lately would be refused: no place
    /// for it, and no seat in the other lane, which is full of waiters it
    /// can't push out (everybody there is fresh too, or a new account).
    /// Such a try ranks first among the others, so anybody else would be
    /// refused as well.
    fn full_for_fresh(&self, s: &State, now: Instant) -> bool {
        let fresh = Claim {
            account: None,
            near: None,
            wide: None,
            each: 0,
        };
        if self.room(s, fresh, false) && self.turn(s, now).is_none() {
            return false;
        }
        if self.cap.wait.is_zero() {
            return true;
        }
        let others = s.waiting.iter().filter(|w| !w.known).count();
        others >= usize::from(self.cap.line)
            && !s
                .waiting
                .iter()
                .any(|w| w.stranger() && Self::waiter_rank(w).is_some())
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
            .wait(
                now + if known {
                    self.cap.known_deadline()
                } else {
                    self.cap.wait
                },
            ),
        }
    }

    /// What a try finds when it comes, under the lock: a place, `Busy`, or
    /// a place in line. Every rule of the cap is here, with no thread and
    /// no clock of its own, so the rules can be tested step by step.
    fn arrive(&self, s: &mut State, claim: Claim, now: Instant) -> Arrival {
        let mut mine = Self::rank(s, claim, now);
        if let Some(n) = claim.network() {
            make_room(&mut s.tried, |t| now.duration_since(t) >= RECENT);
            s.tried.insert(n, now);
        }
        let mut known = claim.account.is_some_and(|a| has_first(s, a, now));
        let used = used_lately(s, claim.account, now);
        // Every try as a known browser uses one of the account's first
        // places, whatever comes of it.
        if let (true, Some(a)) = (known, claim.account) {
            use_first(s, a, now);
        }
        // Straight in only when nobody waits who could take this place.
        if self.room(s, claim, known) && self.turn(s, now).is_none() {
            #[cfg(test)]
            self.count_passes(s, claim, None, now);
            self.take_place(s, claim, known);
            return Arrival::In(known);
        }
        if self.cap.wait.is_zero() {
            return self.refuse(s);
        }
        // Without room in the known lane a known browser waits in the other
        // lane as a stranger of its address: behind anybody fresh, but
        // ahead of every address that asked lately unless its own did.
        if known && !self.known_lane_room(s, claim, used, now) {
            known = false;
            mine = Some(mine.unwrap_or_else(|| now.checked_sub(RECENT).unwrap_or(now)));
            if self.room(s, claim, false) && self.turn(s, now).is_none() {
                #[cfg(test)]
                self.count_passes(s, claim, None, now);
                self.take_place(s, claim, false);
                return Arrival::In(false);
            }
        }
        if !known {
            // The address's share of the other lane: a newcomer from there
            // is its last, so it makes no room.
            if claim.addressed() {
                let (near, wide) = self.in_line_at(s, claim, false);
                if near >= self.cap.line_share() || wide >= self.cap.line_share() {
                    return self.refuse(s);
                }
            }
            let line = usize::from(self.cap.line);
            let others = s.waiting.iter().filter(|w| !w.known).count();
            if claim.sign_up() {
                // New accounts wait in at most half of it, and always find
                // that half.
                let ups = s.waiting.iter().filter(|w| w.claim.sign_up()).count();
                if ups >= self.cap.sign_up_line()
                    || (others >= line && !Self::push_last(s, true, None))
                {
                    return self.refuse(s);
                }
            } else if others >= line && !Self::push_last(s, false, mine) {
                return self.refuse(s);
            }
        }
        let (id, wake) = Self::join(s, claim, known, mine);
        #[cfg(test)]
        {
            if let Some(w) = s.waiting.iter_mut().find(|w| w.id == id) {
                w.came = now;
            }
        }
        // It found no room, so it isn't handed a place here; the check says
        // so in builds with debug assertions.
        self.check(s);
        Arrival::Waits(id, wake, known)
    }

    /// How many wait in one lane (the known one when `known`) from
    /// `claim`'s address and from its /48.
    fn in_line_at(&self, s: &State, claim: Claim, known: bool) -> (usize, usize) {
        let mine = s.waiting.iter().filter(|w| w.known == known);
        let near = mine
            .clone()
            .filter(|w| w.claim.addressed() && w.claim.near == claim.near)
            .count();
        let wide = claim.wide.map_or(0, |wd| {
            mine.filter(|w| w.claim.addressed() && w.claim.wide == Some(wd))
                .count()
        });
        (near, wide)
    }

    /// Whether a known browser finds room in the known lane: in its
    /// address's share, its /48's and the whole lane, where the account
    /// that used the most first places lately makes room for one that used
    /// fewer, as often as needed.
    fn known_lane_room(&self, s: &mut State, claim: Claim, used: Duration, now: Instant) -> bool {
        let share = self.cap.line_share();
        while claim.addressed() {
            // Each pass pushes one out, or ends.
            let (near, wide) = self.in_line_at(s, claim, true);
            if near < share && wide < share {
                break;
            }
            let of_near = near >= share;
            let same = |w: &Waiter| {
                w.claim.addressed()
                    && if of_near {
                        w.claim.near == claim.near
                    } else {
                        w.claim.wide == claim.wide
                    }
            };
            if !self.push_out_known(s, same, used, now) {
                return false;
            }
        }
        let lane = s.waiting.iter().filter(|w| w.known).count();
        lane < usize::from(self.cap.line) || self.push_out_known(s, |_| true, used, now)
    }

    /// Puts a waiter in line: its id, and what wakes it alone.
    fn join(
        s: &mut State,
        claim: Claim,
        known: bool,
        before: Option<Instant>,
    ) -> (u64, Arc<Condvar>) {
        let id = s.next;
        s.next += 1;
        let wake = Arc::new(Condvar::new());
        s.waiting.push(Waiter {
            id,
            claim,
            known,
            #[cfg(test)]
            came: Instant::now(),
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

    /// A refused try can move the order (its network asked, its account
    /// used a first place), but it frees no place, so it lets nobody in.
    fn refuse(&self, s: &State) -> Arrival {
        self.check(s);
        Arrival::Refused
    }

    /// A full other lane makes room by pushing out its last in the order
    /// among those signing in, which gets `Busy`: for a newcomer signing in
    /// (`mine`, when its network last asked) only if that one ranks behind
    /// it, its network having asked more recently; for a new account below
    /// its half, always. So networks trying in a circle can't keep the line
    /// to themselves, and new accounts keep their half.
    fn push_last(s: &mut State, sign_up: bool, mine: Option<Instant>) -> bool {
        let last = s
            .waiting
            .iter()
            .filter(|w| w.stranger())
            .map(|w| (Self::waiter_rank(w), w.id))
            .max();
        match last {
            Some((at, out)) if sign_up || at.is_some_and(|at| mine.is_none_or(|m| m < at)) => {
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
/// `Busy`: 2 to 3 seconds, so that a try that follows it comes back after
/// its address no longer counts as asking again.
pub(crate) fn retry_pause() -> Duration {
    let r = crate::rand::bytes::<2>().map_or(0, u16::from_le_bytes);
    Duration::from_millis(2_000 + u64::from(r % 1_001))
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

/// For the model checks only: a refusal before the body races a place
/// being freed and handed to the one waiter. The refusal sees the cap
/// either before the hand-over (full: refused, and the address counts as
/// asked) or after it (a seat in line: not refused, nothing recorded), and
/// no place is lost or held twice.
#[cfg(loom)]
#[doc(hidden)]
#[allow(clippy::expect_used)]
pub fn model_refuse_early_against_hand_over() {
    let cap = Arc::new(Cap::new(HashCap::new(2).line(1)));
    let one = cap.acquire(test_claim(1)).expect("a place");
    let two = cap.acquire(test_claim(2)).expect("a place");
    let (id, wake) = cap.enqueue(test_claim(3));
    let (claim, known) = (one.claim, one.known);
    core::mem::forget(one);
    let other = Arc::clone(&cap);
    let freeing = loom::thread::spawn(move || other.free(claim, known));
    let refused = cap.refuse_early(test_claim(9));
    let line = InLine {
        cap: &cap,
        s: None,
        id,
        claim: test_claim(3),
        known: false,
        wake,
        done: false,
    };
    let got = line.wait(Instant::now());
    freeing.join().expect("freed");
    {
        let s = lock(&cap.state);
        assert!(s.waiting.is_empty() && s.handed.is_empty() && s.pushed_out.is_empty());
        let nine = test_claim(9).network().expect("an address");
        assert_eq!(s.tried.contains_key(&nine), refused);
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
        Self::join(&mut s, claim, false, None)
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
                Cap::push_id(&mut s, id);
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
            let mut got = 0;
            for n in 0..20 {
                if let Some(slot) = cap.acquire(known_at(5_000 + n)) {
                    got += 1;
                    thread::sleep(hash);
                    drop(slot);
                }
                thread::sleep(hash / 2);
            }
            stop.store(true, Ordering::Relaxed);
            assert_eq!(got, 20, "a known browser was refused");
        });
        let s = lock(&cap.state);
        let known: Vec<u64> = s
            .passed
            .iter()
            .filter(|(known, _)| *known)
            .map(|(_, n)| *n)
            .collect();
        assert!(!known.is_empty(), "no known browser ever stood in line");
        let most = known.iter().max().copied().unwrap_or_default();
        println!(
            "  {} known browsers stood in line; most places to others first: {most}",
            known.len()
        );
        assert!(most <= 1, "{most} places to others first");
    }

    /// A try as it comes, under the lock.
    fn come(cap: &Cap, claim: Claim) -> Arrival {
        let mut s = lock(&cap.state);
        cap.arrive(&mut s, claim, Instant::now())
    }

    fn account_at(n: u32, a: u8) -> Claim {
        Claim {
            account: Some(UserId::from_u128(u128::from(n))),
            ..at(a)
        }
    }

    /// Known browsers past their address's share of the known lane wait in
    /// the other lane as strangers of that address, within its share there.
    #[test]
    fn a_known_browser_past_its_addresss_share_waits_as_a_stranger_there() {
        let cap = Cap::new(HashCap::new(2));
        assert!(matches!(come(&cap, account_at(1, 1)), Arrival::In(true)));
        assert!(matches!(come(&cap, at(1)), Arrival::In(false)));
        assert!(matches!(
            come(&cap, account_at(2, 1)),
            Arrival::Waits(_, _, true)
        ));
        assert!(matches!(
            come(&cap, account_at(3, 1)),
            Arrival::Waits(_, _, true)
        ));
        // The accounts waiting are as rested as the next one: it waits in
        // the other lane.
        assert!(matches!(
            come(&cap, account_at(4, 1)),
            Arrival::Waits(_, _, false)
        ));
        assert!(matches!(come(&cap, at(1)), Arrival::Waits(_, _, false)));
        // The address's share there is full too, and a newcomer is its last.
        assert!(matches!(come(&cap, account_at(5, 1)), Arrival::Refused));
        assert!(matches!(come(&cap, at(2)), Arrival::Waits(_, _, false)));
    }

    /// A known lane full of rested accounts from a few addresses: an honest
    /// known browser from a quiet address of its own waits in the other
    /// lane, behind anybody fresh but ahead of the addresses that asked
    /// lately, those that fill the known lane included.
    #[test]
    fn a_known_browser_from_a_quiet_address_goes_before_the_busy_ones() {
        let cap = Cap::new(HashCap::new(2));
        assert!(matches!(come(&cap, at(50)), Arrival::In(false)));
        assert!(matches!(come(&cap, at(51)), Arrival::In(false)));
        for n in 0..8 {
            assert!(matches!(
                come(&cap, account_at(n + 1, 1 + n as u8 / 2)),
                Arrival::Waits(_, _, true)
            ));
        }
        // Two more fresh accounts from the same addresses: no room in the
        // known lane, so they wait in the other one.
        let Arrival::Waits(busy_one, _, false) = come(&cap, account_at(9, 1)) else {
            panic!("waits in the other lane");
        };
        let Arrival::Waits(busy_two, _, false) = come(&cap, account_at(10, 2)) else {
            panic!("waits in the other lane");
        };
        let Arrival::Waits(honest, _, false) = come(&cap, account_at(11, 30)) else {
            panic!("waits in the other lane");
        };
        // Two known places in a row, then the others' turn.
        let mut s = lock(&cap.state);
        cap.release_at(&mut s, at(50), false, Instant::now());
        cap.release_at(&mut s, at(51), false, Instant::now());
        let first_known = s.holding.iter().position(|(_, k)| *k);
        assert!(first_known.is_some(), "{:?}", s.handed);
        let (c, k) = s.holding[0];
        cap.release_at(&mut s, c, k, Instant::now());
        let last = *s.handed.last().unwrap();
        assert_eq!(
            last, honest,
            "the others' turn went to {last}, not the honest one ({honest}); busy ones {busy_one}, {busy_two}"
        );
    }

    /// A full other lane pushes out its last, whoever that is: a known
    /// browser waiting there as well as a stranger.
    #[test]
    fn nobody_in_line_is_kept_from_being_pushed_out() {
        let cap = Cap::new(HashCap::new(2).line(2));
        let _one = come(&cap, at(5));
        let _two = come(&cap, at(6));
        assert!(matches!(
            come(&cap, account_at(1, 1)),
            Arrival::Waits(_, _, true)
        ));
        assert!(matches!(
            come(&cap, account_at(2, 1)),
            Arrival::Waits(_, _, true)
        ));
        let Arrival::Waits(past, _, false) = come(&cap, account_at(3, 1)) else {
            panic!("waits in the other lane");
        };
        let Arrival::Waits(plain, _, false) = come(&cap, at(1)) else {
            panic!("waits");
        };
        // New addresses: address 1 asked last, so its waiters go.
        assert!(matches!(come(&cap, at(9)), Arrival::Waits(_, _, false)));
        assert!(matches!(come(&cap, at(10)), Arrival::Waits(_, _, false)));
        let s = lock(&cap.state);
        assert!(s.pushed_out.contains(&plain), "{:?}", s.pushed_out);
        assert!(s.pushed_out.contains(&past), "{:?}", s.pushed_out);
    }

    /// Two known places in a row, then a place that a known browser and a
    /// stranger both fit: the strangers' turn is the stranger's.
    #[test]
    fn a_strangers_turn_goes_to_a_stranger() {
        let cap = Cap::new(HashCap::new(2));
        assert!(matches!(come(&cap, account_at(1, 1)), Arrival::In(true)));
        assert!(matches!(come(&cap, account_at(2, 2)), Arrival::In(true)));
        for (n, a) in [(3, 1), (4, 2), (5, 1)] {
            assert!(matches!(
                come(&cap, account_at(n, a)),
                Arrival::Waits(_, _, true)
            ));
        }
        let Arrival::Waits(stranger, _, false) = come(&cap, at(9)) else {
            panic!("waits");
        };
        cap.free(account_at(1, 1), true);
        cap.free(account_at(2, 2), true);
        // Both went to known browsers; one of address 1 holds a place, the
        // other still fits the next.
        let held = lock(&cap.state).holding.clone();
        let (c, k) = held
            .iter()
            .copied()
            .find(|(c, _)| c.near == at(1).near)
            .unwrap();
        cap.free(c, k);
        let s = lock(&cap.state);
        assert!(
            s.handed.contains(&stranger),
            "the strangers' turn went elsewhere: {:?}",
            s.holding
        );
    }

    /// People behind one address (an office in the morning), each with a
    /// known browser of their own account and nobody else asking, sign in
    /// within `spread` milliseconds with 2 places and a line of `line`,
    /// each hash taking `hash` milliseconds: how many are told `Busy`. The
    /// times come from the sequence `seed`.
    fn office(people: u32, spread: u64, hash: u64, line: u16, seed: u64) -> u32 {
        let cap = Cap::new(HashCap::new(2).line(line));
        let base = Instant::now();
        let ms = |t: u64| base + Duration::from_millis(t);
        let mut seed = seed;
        let mut comes: Vec<u64> = (0..people)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (seed >> 33) % spread
            })
            .collect();
        comes.sort_unstable();
        let mut s = State::default();
        let mut holds: Vec<(u64, Claim, bool)> = Vec::new();
        let mut waits: Vec<(u64, u64, Claim)> = Vec::new();
        let (mut busy, mut next) = (0, 0);
        loop {
            let free_at = holds.iter().map(|h| h.0).min();
            let come_at = comes.get(next as usize).copied();
            let give_up = waits.iter().map(|w| w.0).min();
            let Some(t) = [free_at, come_at, give_up].into_iter().flatten().min() else {
                break;
            };
            if free_at == Some(t) {
                let i = holds.iter().position(|h| h.0 == t).unwrap();
                let (_, c, k) = holds.swap_remove(i);
                cap.release_at(&mut s, c, k, ms(t));
            } else if come_at == Some(t) {
                next += 1;
                let claim = account_at(next, 1);
                match cap.arrive(&mut s, claim, ms(t)) {
                    Arrival::In(k) => holds.push((t + hash, claim, k)),
                    Arrival::Refused => busy += 1,
                    Arrival::Waits(id, _, _) => waits.push((t + 1_000, id, claim)),
                }
            } else {
                let i = waits.iter().position(|w| w.0 == t).unwrap();
                let (_, id, _) = waits.swap_remove(i);
                let _ = cap.leave(&mut s, id);
                busy += 1;
            }
            // Those handed a place take it; those pushed out are told Busy.
            waits.retain(|&(_, id, claim)| {
                if !s.handed.contains(&id) && !s.pushed_out.contains(&id) {
                    return true;
                }
                if cap.leave(&mut s, id) {
                    let k = s.holding.iter().any(|(c, k)| *c == claim && *k);
                    holds.push((t + hash, claim, k));
                } else {
                    busy += 1;
                }
                false
            });
        }
        busy
    }

    /// Sixteen known browsers in a circle, each from its own address with
    /// 50 accounts in turn, coming back 1 ms after each answer, and a new
    /// browser every half second from an address that never asked, on 2
    /// places and the default line, each hash taking `hash` milliseconds.
    /// For each new browser: the places others took while it stood, those
    /// of them that went to known browsers waiting in the other lane, and
    /// when it came, how many stood ahead of it in the other lane and how
    /// many of those counted as fresh. Prints them, and gives back the
    /// most places to others, how many were told `Busy`, and how many saw
    /// more places go to others than three for each fresh one ahead of it
    /// and two more.
    fn sixteen_in_a_circle(hash: u64) -> (usize, u32, u32) {
        let cap = Cap::new(HashCap::new(2));
        let base = Instant::now();
        let ms = |t: u64| base + Duration::from_millis(t);
        let mut s = State::default();
        // Each thread: when it comes next, or the id it waits with.
        let mut next: Vec<Option<u64>> = (0..16).map(Some).collect();
        let mut tries = [0u32; 16];
        let mut waiting: Vec<(u64, u64, usize, Claim)> = Vec::new();
        let mut holds: Vec<(u64, Claim, bool, usize)> = Vec::new();
        // New browsers: (came, takes when it came, places to overflow, ahead, fresh ahead).
        let mut new: Vec<(u64, usize, usize, usize, usize)> = Vec::new();
        let mut answers: Vec<String> = Vec::new();
        let mut overflow = 0usize;
        let (mut most, mut busy, mut broken) = (0, 0, 0);
        let thread_of = |who: usize| who < 16;
        let mut t_new = 800;
        loop {
            let come = next
                .iter()
                .enumerate()
                .filter_map(|(i, c)| c.map(|c| (c, i)))
                .min();
            let free = holds.iter().map(|h| h.0).min();
            let give_up = waiting.iter().map(|w| w.0).min();
            let newcomer = (new.len() < 20).then_some(t_new);
            let Some(t) = [come.map(|c| c.0), free, give_up, newcomer]
                .into_iter()
                .flatten()
                .min()
            else {
                break;
            };
            if t > 800 + 20 * 500 + 2_000 {
                break;
            }
            if free == Some(t) {
                let i = holds.iter().position(|h| h.0 == t).unwrap();
                let (_, c, k, who) = holds.swap_remove(i);
                cap.release_at(&mut s, c, k, ms(t));
                if thread_of(who) {
                    next[who] = Some(t + 1);
                }
            } else if newcomer == Some(t) {
                t_new += 500;
                let i = new.len();
                let claim = made_up(50_000 + i as u32);
                let takes = s.takes.len();
                match cap.arrive(&mut s, claim, ms(t)) {
                    Arrival::In(_) => {
                        answers.push("in at once".to_string());
                        new.push((t, takes, overflow, 0, 0));
                        holds.push((t + hash, claim, false, 16 + i));
                    }
                    Arrival::Refused => {
                        busy += 1;
                        answers.push("BUSY at the door".to_string());
                        new.push((t, takes, overflow, 0, 0));
                    }
                    Arrival::Waits(id, _, _) => {
                        let me = s.waiting.iter().find(|w| w.id == id).unwrap();
                        let mine = Cap::order(&s, me, ms(t));
                        let ahead: Vec<&Waiter> = s
                            .waiting
                            .iter()
                            .filter(|w| !w.known && w.id != id && Cap::order(&s, w, ms(t)) < mine)
                            .collect();
                        let fresh = ahead
                            .iter()
                            .filter(|w| Cap::waiter_rank(w).is_none())
                            .count();
                        new.push((t, takes, overflow, ahead.len(), fresh));
                        answers.push(String::new());
                        waiting.push((t + 1_000, id, 16 + i, claim));
                    }
                }
            } else if let Some((_, who)) = come.filter(|c| c.0 == t) {
                next[who] = None;
                tries[who] += 1;
                let claim = Claim {
                    account: Some(UserId::from_u128(
                        1_000 + who as u128 * 50 + u128::from(tries[who] % 50),
                    )),
                    ..made_up(8_000 + who as u32)
                };
                match cap.arrive(&mut s, claim, ms(t)) {
                    Arrival::In(k) => {
                        if !k {
                            overflow += 1;
                        }
                        holds.push((t + hash, claim, k, who));
                    }
                    Arrival::Refused => next[who] = Some(t + 1),
                    Arrival::Waits(id, _, _) => waiting.push((t + 1_000, id, who, claim)),
                }
            } else {
                let i = waiting.iter().position(|w| w.0 == t).unwrap();
                let (_, id, who, _) = waiting.swap_remove(i);
                let _ = cap.leave(&mut s, id);
                if thread_of(who) {
                    next[who] = Some(t + 1);
                } else {
                    let (_, takes, over, ahead, fresh) = new[who - 16];
                    let others = s.takes.len() - takes;
                    most = most.max(others);
                    busy += 1;
                    broken += u32::from(others > 3 * fresh + 2);
                    answers[who - 16] = format!(
                        "BUSY out of time, {others} places to others ({} to known browsers \
                         in the other lane), {ahead} ahead when it came, {fresh} of them fresh",
                        overflow - over
                    );
                }
            }
            // Those handed a place take it; those pushed out hear Busy.
            let mut done = Vec::new();
            waiting.retain(|&(_, id, who, claim)| {
                if !s.handed.contains(&id) && !s.pushed_out.contains(&id) {
                    return true;
                }
                done.push((id, who, claim));
                false
            });
            for (id, who, claim) in done {
                let got = cap.leave(&mut s, id);
                let known = got && s.holding.iter().any(|(c, k)| *c == claim && *k);
                if thread_of(who) {
                    if got {
                        if !known {
                            overflow += 1;
                        }
                        holds.push((t + hash, claim, known, who));
                    } else {
                        next[who] = Some(t + 1);
                    }
                } else {
                    let (came, takes, over, ahead, fresh) = new[who - 16];
                    let others = s.takes.len() - takes - usize::from(got);
                    most = most.max(others);
                    busy += u32::from(!got);
                    broken += u32::from(others > 3 * fresh + 2);
                    answers[who - 16] = format!(
                        "{} after {} ms, {others} places to others ({} to known browsers in \
                         the other lane), {ahead} ahead when it came, {fresh} of them fresh",
                        if got { "in" } else { "BUSY pushed out" },
                        t - came,
                        overflow - over
                    );
                    if got {
                        holds.push((t + hash, claim, false, who));
                    }
                }
            }
        }
        println!("  sixteen known browsers in a circle, {hash} ms a hash:");
        for (i, a) in answers.iter().enumerate() {
            println!("    new browser {i}: {a}");
        }
        (most, busy, broken)
    }

    /// The circle of sixteen at four hash times: every new browser gets in,
    /// and none sees more than three places go to others for each fresh
    /// one ahead of it, and two more. Known browsers waiting in the other
    /// lane stand behind everybody fresh, however long they wait.
    #[test]
    fn sixteen_known_browsers_in_a_circle() {
        for hash in [50, 90, 130, 200] {
            let (most, busy, broken) = sixteen_in_a_circle(hash);
            println!("  {hash} ms: most places to others {most}, {busy} busy");
            assert_eq!((busy, broken), (0, 0), "{hash} ms a hash");
        }
    }

    /// Thirty known browsers from one address, with no flood, over 200
    /// sequences each: the mean and the most told `Busy`.
    #[test]
    fn thirty_people_behind_one_address() {
        let runs = |spread: u64, hash: u64, line: u16| {
            let busy: Vec<u32> = (1..=200)
                .map(|seed| office(30, spread, hash, line, seed))
                .collect();
            let mean = f64::from(busy.iter().sum::<u32>()) / 200.0;
            let most = busy.iter().copied().max().unwrap_or_default();
            println!(
                "  30 people within {spread} ms, {hash} ms a hash, line {line}: {mean:.1} told \
                 Busy in the mean, {most} at most"
            );
            (mean, most)
        };
        assert_eq!(runs(3_000, 50, 8).1, 0);
        assert!(runs(2_000, 50, 8).1 <= 2);
        let (mean, most) = runs(1_000, 50, 8);
        assert!(mean <= 1.5 && most <= 6, "{mean} {most}");
        assert!(runs(3_000, 100, 8).0 <= 0.5);
        let (slow, _) = runs(1_000, 100, 8);
        let (wider, _) = runs(1_000, 100, 32);
        assert!(wider < 1.0 && wider < slow, "{wider} {slow}");
    }

    /// Four IPv6 /48s, each trying from a new /64 every time, fill the
    /// other lane: they count as networks that asked, so a new browser from
    /// an address that hasn't pushes one of them out.
    #[test]
    fn a_48_that_keeps_asking_goes_behind_like_one_address() {
        let cap = Cap::new(HashCap::new(2));
        let _one = come(&cap, at(5));
        let _two = come(&cap, at(6));
        let mut sub = 0u8;
        let mut roam = |net: u8| {
            sub += 1;
            let mut near = [0; 17];
            near[0] = 6;
            near[1] = net;
            near[2] = sub;
            let mut wide = [0; 17];
            wide[0] = 0x46;
            wide[1] = net;
            Claim {
                account: None,
                near: Some(near),
                wide: Some(wide),
                each: 0,
            }
        };
        for net in [41, 42, 43, 44] {
            for _ in 0..2 {
                assert!(matches!(come(&cap, roam(net)), Arrival::Waits(_, _, false)));
            }
        }
        assert!(matches!(come(&cap, at(9)), Arrival::Waits(_, _, false)));
        assert_eq!(lock(&cap.state).pushed_out.len(), 1);
    }

    /// The rules alone, with no thread and no clock of their own. From an
    /// empty cap and from prepared lines, every order of tries coming,
    /// places given back, waits running out and the clock moving, to a
    /// depth, with states seen before skipped; then long random walks from
    /// the same starts, each with its seed. After every step it checks the
    /// shares; that no place is free while somebody could take it; that
    /// each waiter is in one place only; how many places each kind of
    /// waiter sees go to others while it could take them and is first of
    /// its kind; that a rested known browser and a stranger whose network
    /// hasn't asked lately never see a place go to one of their kind who
    /// came later or ranks behind them; and that a stranger or a new
    /// account is never turned away while somebody behind it holds a seat
    /// in line. Each limit must be reached and each way a try can end must
    /// happen, or the model tested nothing.
    mod rules {
        use super::*;

        /// Who comes: at an address by number (below 10 IPv4, 11 and 12 two
        /// /64 of one /48), roaming a /48, or with none.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(super) enum Who {
            /// A known browser of an account that hasn't tried lately.
            Known(u8),
            /// A known browser whose account tried a moment ago: one first
            /// place left.
            Tired(u8),
            /// A known browser with no first place left: any other client.
            Spent(u8),
            /// A browser with no cookie.
            Plain(u8),
            /// A browser with no cookie from a new /64 of the /48 numbered
            /// each time.
            Roam(u8),
            SignUp,
            KnownBare,
            PlainBare,
            /// A known browser of the one account that tries again and
            /// again, from this address: known while it has a first place.
            Same(u8),
        }

        /// One thing that happens: a try comes, a place is freed, a waiter
        /// gives up, or the clock moves on so many milliseconds.
        #[derive(Clone, Copy, Debug)]
        pub(super) enum Step {
            Come(Who),
            Free(usize),
            GiveUp(usize),
            Later(u64),
        }

        /// The most places a waiter of each kind may see go to others while
        /// it could take them and is first of its kind: known browsers,
        /// other clients, new accounts.
        pub(super) type Limits = [u32; 3];

        pub(super) struct Setting {
            pub(super) places: u16,
            pub(super) kept: u16,
            pub(super) line: u16,
            pub(super) who: Vec<Who>,
            /// Clock steps, in milliseconds.
            pub(super) later: Vec<u64>,
            /// Lines to start from, each as the steps that make it.
            pub(super) starts: Vec<Vec<Step>>,
            /// Every order, this many steps from each start.
            pub(super) steps: usize,
            /// Random walks: how many, how long, the first seed.
            pub(super) walks: u64,
            pub(super) walk: usize,
            pub(super) seed: u64,
            pub(super) limits: Limits,
        }

        /// What a run saw.
        pub(super) struct Seen {
            /// The most each kind was passed over.
            pub(super) most: [u32; 3],
            /// The most places each kind saw go to one of its kind who came
            /// later.
            pub(super) later: [u32; 3],
            /// How often a try went in, stood in line, was refused, was
            /// pushed out, and the others had their turn.
            pub(super) ends: [u32; 5],
            /// How often a try without an account would have been refused
            /// before its body was read.
            pub(super) early: u32,
            pub(super) states: usize,
            /// Stopped at `MOST_STATES`: not finished, whatever it found.
            pub(super) stopped: bool,
            pub(super) faults: Vec<String>,
        }

        #[derive(Clone)]
        struct Node {
            s: State,
            now: Instant,
            /// First takes in a row while a stranger who fits waits.
            run: u8,
            /// When each network asked, lately: the model's own record.
            asked: HashMap<[u8; 17], Vec<Instant>>,
            /// Waiting in the other lane: known browsers that found no room
            /// in theirs, and tries whose network hadn't asked lately (or
            /// that have none) when they came.
            overflow: Vec<u64>,
            fresh: Vec<u64>,
            /// Each client waiting in the other lane, not a new account:
            /// its rank by the model's own record, fixed when it came.
            rank: Vec<(u64, Option<Instant>)>,
        }

        struct World<'a> {
            cap: &'a Cap,
            set: &'a Setting,
            /// Each state reached, as a 16-byte fingerprint, with the steps
            /// that were still left from it.
            seen: HashMap<u128, usize>,
            /// The sweep reached `MOST_STATES` and stopped looking deeper.
            stopped: bool,
            faults: HashMap<String, String>,
            most: [u32; 3],
            later: [u32; 3],
            ends: [u32; 5],
            early: u32,
            accounts: u128,
            roams: u32,
        }

        /// The most states one sweep keeps: 16-byte fingerprints with a
        /// step count, about 33 bytes a slot, so the table stays under
        /// 4.5 GB (under 7 GB while it grows once), never near 8 GB.
        const MOST_STATES: usize = 100_000_000;

        /// A state's 16-byte fingerprint: two SipHash sums of its key.
        fn fingerprint(key: &[u64]) -> u128 {
            use std::hash::{DefaultHasher, Hash, Hasher};
            let mut a = DefaultHasher::new();
            key.hash(&mut a);
            let mut b = DefaultHasher::new();
            0x9E37_79B9_7F4A_7C15_u64.hash(&mut b);
            key.hash(&mut b);
            (u128::from(a.finish()) << 64) | u128::from(b.finish())
        }

        /// The account of `Who::Same`.
        const SAME: UserId = UserId::from_u128(999_999);

        /// When `claim`'s network last asked, if lately: the model's own
        /// record.
        fn rank_of(n: &Node, claim: Claim) -> Option<Instant> {
            net(claim)
                .and_then(|k| n.asked.get(&k))
                .and_then(|times| times.iter().max().copied())
        }

        /// `RECENT` before `now`: ahead of every network that asked lately.
        fn past(now: Instant) -> Instant {
            now.checked_sub(RECENT).unwrap_or(now)
        }

        /// The network a client's asks count for, as the rules say it:
        /// the IPv6 /48, or the IPv4 address. Worked out here, not by
        /// the code under test.
        fn net(claim: Claim) -> Option<[u8; 17]> {
            if claim.client() {
                claim.wide.or(claim.near)
            } else {
                None
            }
        }

        fn near(code: u8) -> Claim {
            let mut near = [0; 17];
            near[0] = if code >= 10 { 6 } else { 4 };
            near[1] = code;
            let wide = (code >= 10).then(|| {
                let mut w = [0; 17];
                w[0] = 0x46;
                w[1] = 99;
                w
            });
            Claim {
                account: None,
                near: Some(near),
                wide,
                each: 0,
            }
        }

        const KINDS: [&str; 3] = ["a known browser", "a stranger", "a new account"];

        impl World<'_> {
            fn fault(&mut self, what: &str, path: &[Step], from: &str) {
                self.faults
                    .entry(what.to_owned())
                    .or_insert_with(|| format!("{what} ({from}): {path:?}"));
            }

            fn claim(&mut self, s: &mut State, who: Who, now: Instant) -> Claim {
                self.accounts += 1;
                let account = UserId::from_u128(self.accounts);
                let bare = Claim {
                    account: None,
                    near: None,
                    wide: None,
                    each: 0,
                };
                let with = |c: Claim| Claim {
                    account: Some(account),
                    ..c
                };
                match who {
                    Who::Known(a) => with(near(a)),
                    Who::Tired(a) => {
                        s.used_up.insert(account, now + FIRST_BACK);
                        with(near(a))
                    }
                    Who::Spent(a) => {
                        s.used_up.insert(account, now + FIRST_BACK * 2);
                        with(near(a))
                    }
                    Who::Plain(a) => near(a),
                    Who::Roam(a) => {
                        self.roams += 1;
                        let mut n = [0; 17];
                        n[0] = 6;
                        n[1] = 200;
                        n[2..6].copy_from_slice(&self.roams.to_be_bytes());
                        let mut w = [0; 17];
                        w[0] = 0x46;
                        w[1] = a;
                        Claim {
                            near: Some(n),
                            wide: Some(w),
                            ..bare
                        }
                    }
                    Who::SignUp => {
                        s.next += 1;
                        Claim {
                            each: s.next,
                            ..bare
                        }
                    }
                    Who::KnownBare => with(bare),
                    Who::PlainBare => bare,
                    Who::Same(a) => Claim {
                        account: Some(SAME),
                        ..near(a)
                    },
                }
            }

            fn steps(&self, n: &Node) -> Vec<Step> {
                let mut steps: Vec<Step> = self.set.who.iter().copied().map(Step::Come).collect();
                steps.extend((0..n.s.holding.len()).map(Step::Free));
                steps.extend((0..n.s.waiting.len()).map(Step::GiveUp));
                steps.extend(self.set.later.iter().copied().map(Step::Later));
                steps
            }

            fn step(&mut self, n: &mut Node, step: Step, path: &[Step], from: &str) {
                n.now += Duration::from_millis(1);
                let before: Vec<(u64, Claim)> =
                    n.s.waiting.iter().map(|w| (w.id, w.claim)).collect();
                let takes = n.s.takes.len();
                let in_a_row = n.s.known_in_a_row;
                match step {
                    Step::Come(who) => {
                        let now = n.now;
                        let claim = self.claim(&mut n.s, who, now);
                        // A new account of its own, or one with a first
                        // place left: a known browser when it comes.
                        let known = matches!(who, Who::Known(_) | Who::Tired(_) | Who::KnownBare)
                            || matches!(who, Who::Same(_)) && has_first(&n.s, SAME, now);
                        let owed = if known {
                            self.door_owed_known(n, claim, now)
                        } else {
                            self.door_owed(n, claim)
                        };
                        let fresh = net(claim).is_none_or(|k| !n.asked.contains_key(&k));
                        let mine = rank_of(n, claim);
                        // Refused before its body is read: only where
                        // somebody new would be refused too, and this try
                        // is refused by the cap itself.
                        let early = claim.client()
                            && claim.account.is_none()
                            && self.cap.full_for_fresh(&n.s, now);
                        if early {
                            self.early += 1;
                            let mut t = n.s.clone();
                            let new = Claim {
                                account: None,
                                near: None,
                                wide: None,
                                each: 0,
                            };
                            if !matches!(self.cap.arrive(&mut t, new, now), Arrival::Refused) {
                                self.fault(
                                    "refused early where somebody new gets a place or a seat",
                                    path,
                                    from,
                                );
                            }
                        }
                        let arrival = self.cap.arrive(&mut n.s, claim, now);
                        if early && !matches!(arrival, Arrival::Refused) {
                            self.fault(
                                "refused early where the cap gives a place or a seat",
                                path,
                                from,
                            );
                        }
                        match arrival {
                            Arrival::In(_) => self.ends[0] += 1,
                            Arrival::Waits(id, _, false) if claim.client() => {
                                self.ends[1] += 1;
                                if known {
                                    n.overflow.push(id);
                                    n.rank.push((id, Some(mine.unwrap_or_else(|| past(now)))));
                                } else {
                                    if fresh {
                                        n.fresh.push(id);
                                    }
                                    if !claim.sign_up() {
                                        n.rank.push((id, mine));
                                    }
                                }
                            }
                            Arrival::Waits(..) => self.ends[1] += 1,
                            Arrival::Refused => {
                                self.ends[2] += 1;
                                if owed {
                                    self.fault(
                                        if known {
                                            "a known browser refused while one ranked behind it waits"
                                        } else {
                                            "turned away while somebody behind it holds a seat"
                                        },
                                        path,
                                        from,
                                    );
                                }
                            }
                        }
                        if let Some(k) = net(claim) {
                            n.asked.entry(k).or_default().push(now);
                        }
                    }
                    Step::Free(i) => {
                        let (c, k) = n.s.holding[i];
                        self.cap.release_at(&mut n.s, c, k, n.now);
                    }
                    Step::GiveUp(i) => {
                        let mut ids: Vec<u64> = n.s.waiting.iter().map(|w| w.id).collect();
                        ids.sort_unstable();
                        let _ = self.cap.leave(&mut n.s, ids[i]);
                        n.s.over.remove(&ids[i]);
                        n.s.overtaken.remove(&ids[i]);
                    }
                    Step::Later(ms) => {
                        // Nobody waits longer than `wait`, or `known_wait`
                        // in the known lane: every wait that runs out by
                        // then ends first.
                        let by = n.now + Duration::from_millis(ms);
                        let ids: Vec<u64> =
                            n.s.waiting
                                .iter()
                                .filter(|w| {
                                    let most = if w.known {
                                        self.cap.cap.known_deadline()
                                    } else {
                                        self.cap.cap.wait
                                    };
                                    by.duration_since(w.came) >= most
                                })
                                .map(|w| w.id)
                                .collect();
                        for id in ids {
                            let _ = self.cap.leave(&mut n.s, id);
                            n.s.over.remove(&id);
                            n.s.overtaken.remove(&id);
                        }
                        n.now = by;
                    }
                }
                // A known browser in the other lane never takes a place
                // there while somebody fresh who could have taken it waits.
                for id in n.s.handed.clone() {
                    let Some(&(_, taker)) = before.iter().find(|(w, _)| *w == id) else {
                        continue;
                    };
                    if !n.overflow.contains(&id) {
                        continue;
                    }
                    let mut without = n.s.clone();
                    if let Some(i) = without.holding.iter().position(|h| *h == (taker, false)) {
                        without.holding.swap_remove(i);
                    }
                    let passed = n.s.waiting.iter().any(|w| {
                        !w.known
                            && n.fresh.contains(&w.id)
                            && self.cap.room(&without, w.claim, false)
                    });
                    if passed {
                        self.fault(
                            "a known browser took a place in the other lane from somebody fresh",
                            path,
                            from,
                        );
                    }
                }
                let now = n.now;
                for times in n.asked.values_mut() {
                    times.retain(|t| now.duration_since(*t) < RECENT);
                }
                n.asked.retain(|_, times| !times.is_empty());
                if !n.s.pushed_out.is_empty() {
                    self.ends[3] += 1;
                }
                for &(known, client, _) in &n.s.takes[takes..] {
                    if client && !known && in_a_row >= KNOWN_IN_A_ROW {
                        self.ends[4] += 1;
                    }
                }
                self.check(n, path, from);
                // The waiters handed a place or pushed out see it.
                let done: Vec<u64> = n.s.handed.iter().chain(&n.s.pushed_out).copied().collect();
                for id in done {
                    let _ = self.cap.leave(&mut n.s, id);
                    n.s.over.remove(&id);
                    n.s.overtaken.remove(&id);
                }
                let waiting: Vec<u64> = n.s.waiting.iter().map(|w| w.id).collect();
                n.overflow.retain(|id| waiting.contains(id));
                n.fresh.retain(|id| waiting.contains(id));
                n.rank.retain(|(id, _)| waiting.contains(id));
                for &(first, client, fits) in &n.s.takes[takes..] {
                    if client {
                        n.run = if first && fits { n.run + 1 } else { 0 };
                    }
                }
            }

            /// Whether a try that isn't a known browser must get a seat in
            /// line if it finds no place (one past the known lane is never
            /// fresh): a client whose network (an IPv4 address, an IPv6 /48) hasn't
            /// asked lately and whose shares have room, while somebody in
            /// the other lane signing in wasn't fresh when it came (its
            /// network had asked lately, or it is a known browser past the
            /// known lane); or a new account below its half of the line.
            /// Somebody fresh when it came stays fresh while it waits, so
            /// that an honest neighbour isn't pushed out because somebody
            /// else on its network asks after it. From the model's own
            /// record of asks.
            fn door_owed(&self, n: &Node, claim: Claim) -> bool {
                let c = &self.cap.cap;
                let s = &n.s;
                let lane: Vec<&Waiter> = s.waiting.iter().filter(|w| !w.known).collect();
                if claim.sign_up() {
                    return lane.iter().filter(|w| w.claim.sign_up()).count() < c.sign_up_line();
                }
                if !claim.addressed() {
                    return false;
                }
                let asked = |k: Option<[u8; 17]>, but: Option<Instant>| {
                    k.and_then(|k| n.asked.get(&k))
                        .is_some_and(|times| times.iter().any(|t| Some(*t) != but))
                };
                if asked(net(claim), None) {
                    return false;
                }
                let (near, wide) = self.cap.in_line_at(s, claim, false);
                if near >= c.line_share() || wide >= c.line_share() {
                    return false;
                }
                lane.iter()
                    .any(|w| !w.claim.sign_up() && !n.fresh.contains(&w.id))
            }

            /// Whether a known browser must get a seat in the other lane if
            /// the known lane has no room for it: it ranks there by when its
            /// network last asked, or, if that wasn't lately, ahead of every
            /// network that did. So it is owed a seat while its shares there
            /// have room and somebody waiting there, not a new account,
            /// ranks behind it. From the model's own record of asks.
            fn door_owed_known(&self, n: &Node, claim: Claim, now: Instant) -> bool {
                let c = &self.cap.cap;
                if !claim.addressed() || c.wait.is_zero() {
                    return false;
                }
                let (near, wide) = self.cap.in_line_at(&n.s, claim, false);
                if near >= c.line_share() || wide >= c.line_share() {
                    return false;
                }
                let mine = Some(rank_of(n, claim).unwrap_or_else(|| past(now)));
                n.rank.iter().any(|&(_, r)| r > mine)
            }

            fn check(&mut self, n: &Node, path: &[Step], from: &str) {
                let cap = self.cap;
                let c = &cap.cap;
                let s = &n.s;
                if s.waiting.iter().any(|w| cap.room(s, w.claim, w.known)) {
                    self.fault(
                        "a place free while somebody who could take it waits",
                        path,
                        from,
                    );
                }
                // Each waiter in one place only; each one handed a place
                // holds it.
                let mut ids: Vec<u64> = s.waiting.iter().map(|w| w.id).collect();
                ids.extend(&s.handed);
                ids.extend(&s.pushed_out);
                let all = ids.len();
                ids.sort_unstable();
                ids.dedup();
                if ids.len() != all || s.handed.len() > s.holding.len() {
                    self.fault(
                        "a waiter in two places, or handed a place it doesn't hold",
                        path,
                        from,
                    );
                }
                let open = usize::from(c.places - c.kept);
                let mut shares = s.holding.len() <= usize::from(c.places)
                    && s.holding.iter().filter(|(_, k)| !k).count() <= open
                    && s.holding.iter().filter(|(h, _)| h.sign_up()).count() <= c.sign_up_places();
                for (h, k) in &s.holding {
                    let kind = |f: &dyn Fn(&Claim) -> bool| -> usize {
                        s.holding
                            .iter()
                            .filter(|(o, ok)| o.addressed() && ok == k && f(o))
                            .count()
                    };
                    if h.addressed() {
                        shares &= kind(&|o: &Claim| o.near == h.near) <= 1;
                        if h.wide.is_some() {
                            shares &= kind(&|o: &Claim| o.wide == h.wide) <= c.per_wide();
                        }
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
                        let (near, wide) = cap.in_line_at(s, w.claim, w.known);
                        shares &= near <= c.line_share() && wide <= c.line_share();
                    }
                }
                let lane = s.waiting.iter().filter(|w| w.known).count();
                shares &= lane <= usize::from(c.line)
                    && s.waiting.len() - lane <= usize::from(c.line)
                    && s.waiting.iter().filter(|w| w.claim.sign_up()).count() <= c.sign_up_line();
                if !shares {
                    self.fault("a share broken", path, from);
                }
                for w in &s.waiting {
                    let k = usize::from(w.kind());
                    let over = s.over.get(&w.id).copied().unwrap_or(0);
                    self.most[k] = self.most[k].max(over);
                    if over > self.set.limits[k] {
                        let what = format!("{} passed over {over} times", KINDS[k]);
                        self.fault(&what, path, from);
                    }
                    let (broken, later) = s.overtaken.get(&w.id).copied().unwrap_or_default();
                    self.later[k] = self.later[k].max(later);
                    if broken > 0 {
                        let what = format!("{} went behind one who came later", KINDS[k]);
                        self.fault(&what, path, from);
                    }
                }
                if n.run > 2 {
                    self.fault(
                        "three places in a row before a stranger who could take them",
                        path,
                        from,
                    );
                }
            }

            /// The state as the rules see it: kinds, order, and times by
            /// rank and by which windows they are still in.
            fn key(&self, n: &Node) -> Vec<u64> {
                let s = &n.s;
                let now = n.now;
                let tag = |c: &Claim| {
                    let near = c.near.map_or(0, |x| u64::from(x[1]));
                    let wide = c.wide.map_or(0, |x| u64::from(x[1]));
                    (((near * 256 + wide) * 4 + u64::from(c.account.is_some()) * 2)
                        + u64::from(c.sign_up()))
                        * 2
                        + u64::from(c.account == Some(SAME))
                };
                let recent = |t: Instant| now.duration_since(t) < RECENT;
                let mut times: Vec<Instant> =
                    s.tried.values().filter(|t| recent(**t)).copied().collect();
                times.extend(n.asked.values().flatten().copied());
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
                let class = |e: &Instant| {
                    if *e <= now {
                        0
                    } else if e.duration_since(now) <= FIRST_BACK {
                        1
                    } else {
                        2
                    }
                };
                // The account that tries again and again: how many first
                // places it has left.
                let same = s.used_up.get(&SAME).map_or(3, class);
                let mut key = vec![
                    u64::from(n.run.min(3)),
                    u64::from(s.known_in_a_row.min(2)),
                    same,
                ];
                let mut holding: Vec<u64> = s
                    .holding
                    .iter()
                    .map(|(c, k)| tag(c) * 2 + u64::from(*k))
                    .collect();
                holding.sort_unstable();
                key.push(u64::MAX);
                key.extend(holding);
                let mut waiting: Vec<&Waiter> = s.waiting.iter().collect();
                waiting.sort_unstable_by_key(|w| w.id);
                for w in waiting {
                    let used = w.claim.account.and_then(|a| s.used_up.get(&a));
                    let (broken, later) = s.overtaken.get(&w.id).copied().unwrap_or_default();
                    key.extend([
                        u64::MAX - 1,
                        tag(&w.claim),
                        u64::from(w.known),
                        r(&w.came),
                        u64::from(recent(w.came)),
                        w.before.as_ref().map_or(0, r),
                        u64::from(n.overflow.contains(&w.id)),
                        u64::from(n.fresh.contains(&w.id)),
                        n.rank
                            .iter()
                            .find(|(id, _)| *id == w.id)
                            .and_then(|(_, t)| t.as_ref())
                            .map_or(0, r),
                        used.map_or(0, r),
                        used.map_or(3, class),
                        u64::from(s.over.get(&w.id).copied().unwrap_or(0).min(9)),
                        u64::from(broken.min(1)),
                        u64::from(later.min(9)),
                    ]);
                }
                let mut tried: Vec<(u8, u8, u64)> = s
                    .tried
                    .iter()
                    .filter(|(_, t)| recent(**t))
                    .map(|(x, t)| (x[0], x[1], r(t)))
                    .collect();
                tried.sort_unstable();
                key.push(u64::MAX - 2);
                for (a, b, t) in tried {
                    key.extend([u64::from(a), u64::from(b), t]);
                }
                let mut asked: Vec<Vec<u64>> = n
                    .asked
                    .iter()
                    .map(|(k, times)| {
                        let mut v = vec![u64::from(k[0]), u64::from(k[1])];
                        v.extend(times.iter().map(r));
                        v
                    })
                    .collect();
                asked.sort_unstable();
                key.push(u64::MAX - 3);
                for a in asked {
                    key.extend(a);
                    key.push(u64::MAX - 4);
                }
                key
            }

            fn explore(&mut self, n: &Node, left: usize, path: &mut Vec<Step>) {
                if left == 0 {
                    return;
                }
                for step in self.steps(n) {
                    let mut next = n.clone();
                    path.push(step);
                    self.step(&mut next, step, path, "every order");
                    let key = fingerprint(&self.key(&next));
                    if self.seen.get(&key).is_none_or(|&d| d < left - 1) {
                        if self.seen.len() >= MOST_STATES {
                            self.stopped = true;
                        } else {
                            self.seen.insert(key, left - 1);
                            self.explore(&next, left - 1, path);
                        }
                    }
                    path.pop();
                }
            }

            fn walk(&mut self, start: &Node, seed: u64) {
                let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
                let mut rand = move || {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x
                };
                let from = format!("walk, seed {seed}");
                let mut n = start.clone();
                let mut path = Vec::new();
                for _ in 0..self.set.walk {
                    let steps = self.steps(&n);
                    let (later, rest): (Vec<Step>, Vec<Step>) =
                        steps.into_iter().partition(|s| matches!(s, Step::Later(_)));
                    let r = rand();
                    let step = if r & 15 == 0 && !later.is_empty() {
                        later[(r / 16) as usize % later.len()]
                    } else {
                        rest[(r / 16) as usize % rest.len()]
                    };
                    path.push(step);
                    self.step(&mut n, step, &path, &from);
                }
            }
        }

        /// Runs one setting.
        pub(super) fn run(set: &Setting) -> Seen {
            let cap = Cap::new(HashCap::new(set.places).kept(set.kept).line(set.line));
            let mut world = World {
                cap: &cap,
                set,
                seen: HashMap::new(),
                stopped: false,
                faults: HashMap::new(),
                most: [0; 3],
                later: [0; 3],
                ends: [0; 5],
                early: 0,
                accounts: 0,
                roams: 0,
            };
            let empty = Node {
                s: State::default(),
                now: Instant::now(),
                run: 0,
                asked: HashMap::new(),
                overflow: Vec::new(),
                fresh: Vec::new(),
                rank: Vec::new(),
            };
            let mut starts = Vec::new();
            for steps in &set.starts {
                let mut n = empty.clone();
                let mut path = Vec::new();
                for step in steps {
                    path.push(*step);
                    world.step(&mut n, *step, &path, "a start");
                }
                starts.push(n);
            }
            for n in &starts {
                world.explore(n, set.steps, &mut Vec::new());
            }
            for i in 0..set.walks {
                let n = &starts[i as usize % starts.len()];
                world.walk(n, set.seed + i);
            }
            let mut faults: Vec<String> = world.faults.into_values().collect();
            faults.sort();
            Seen {
                most: world.most,
                later: world.later,
                ends: world.ends,
                early: world.early,
                states: world.seen.len(),
                stopped: world.stopped,
                faults,
            }
        }
    }

    /// The most places a waiter sees go to others while it could take them
    /// and is first of its kind: a known browser 1, any other client 2, a
    /// new account below its share 1 (places to new accounts not counted
    /// for the others). The docs give these numbers.
    const LIMITS: rules::Limits = [1, 2, 1];

    /// Lines to start from, for 2 or more places: known browsers of two
    /// addresses with full shares, a stranger and a new account; the same
    /// with a full other lane; two /48s roaming; strangers holding the
    /// places; a full known lane with a known browser past it, whose
    /// address asked long enough ago to be old when it comes or while it
    /// stands.
    fn starts() -> Vec<Vec<rules::Step>> {
        use rules::{Step::*, Who::*};
        let tries = |all: Vec<rules::Who>| all.into_iter().map(Come).collect::<Vec<_>>();
        // A full known lane, and a known browser of address 1 past it, whose
        // address last asked 2.1 s before (aged when it comes) or 1.4 s
        // before (ageing while it stands).
        let overflow = |gap: usize| {
            let mut all = vec![Come(Known(1)), Come(Known(2))];
            all.extend((0..gap).map(|_| Later(700)));
            all.extend(tries(vec![
                Known(2),
                Known(2),
                KnownBare,
                KnownBare,
                Known(1),
            ]));
            all
        };
        vec![
            vec![],
            tries(vec![
                Known(1),
                Known(2),
                Known(1),
                Known(1),
                Known(2),
                Known(2),
                Plain(3),
                SignUp,
            ]),
            tries(vec![
                Known(1),
                Known(2),
                Known(1),
                Known(2),
                Plain(3),
                Plain(3),
                Plain(4),
                SignUp,
            ]),
            tries(vec![
                Known(1),
                Known(2),
                Roam(21),
                Roam(21),
                Roam(22),
                Roam(22),
            ]),
            tries(vec![
                Plain(1),
                Plain(3),
                Known(1),
                Known(2),
                Tired(1),
                SignUp,
                SignUp,
            ]),
            overflow(3),
            {
                let mut ageing = overflow(2);
                ageing.push(Later(700));
                ageing
            },
        ]
    }

    fn setting(places: u16, kept: u16, line: u16, wide: bool) -> rules::Setting {
        use rules::Who::*;
        let mut who = vec![
            Known(1),
            Known(2),
            Tired(1),
            Spent(2),
            Plain(1),
            Plain(3),
            Plain(4),
            Roam(21),
            Roam(22),
            SignUp,
            KnownBare,
            PlainBare,
            Same(1),
        ];
        if wide {
            who.extend([Known(3), Tired(2), Known(11), Plain(11), Plain(12)]);
        }
        let release = !cfg!(debug_assertions);
        rules::Setting {
            places,
            kept,
            line,
            who,
            later: vec![700, 2_000, 60_000],
            starts: starts(),
            steps: if wide { 6 } else { 4 },
            walks: match (wide, release) {
                (true, _) => 50_000,
                (false, true) => 20_000,
                (false, false) => 2_000,
            },
            walk: 40,
            seed: 1,
            limits: LIMITS,
        }
    }

    /// Many places and a long line, by random walks only: 8 places, 16 in
    /// each lane, and walks long enough to fill them. No limit has to be
    /// reached here, but none may be passed.
    #[test]
    fn eight_places_and_a_long_line_keep_the_rules() {
        let mut set = setting(8, 0, 16, false);
        set.steps = 0;
        set.walk = 200;
        set.walks = if cfg!(debug_assertions) { 200 } else { 4_000 };
        let seen = rules::run(&set);
        println!(
            "  8 places, line 16: most passed over {:?}; most to later ones {:?}; in, in line, \
             refused, pushed out, others' turn {:?}",
            seen.most, seen.later, seen.ends
        );
        assert!(seen.faults.is_empty(), "{}", seen.faults.join("\n"));
        assert!(
            seen.ends[2] > 0 && seen.ends[3] > 0,
            "the line never filled: {:?}",
            seen.ends
        );
    }

    /// The rules model on small settings, in every test run. It fails if
    /// any limit is passed, if any limit is never reached, or if a try
    /// never goes in, waits, is refused or pushed out, is refused before
    /// its body is read, or the others never have their turn.
    #[test]
    fn every_order_of_tries_keeps_the_rules() {
        let mut report = Vec::new();
        let (mut most, mut ends, mut early) = ([0; 3], [0; 5], 0);
        for (places, kept, line) in [(2, 0, 4), (2, 0, 2), (3, 0, 4)] {
            let seen = rules::run(&setting(places, kept, line, false));
            println!(
                "  {places} places, kept {kept}, line {line}: {} states; most passed over \
                 (known, stranger, new account) {:?}; most to later ones {:?}; in, in line, \
                 refused, pushed out, others' turn {:?}; refused early {}",
                seen.states, seen.most, seen.later, seen.ends, seen.early
            );
            early += seen.early;
            for (m, s) in most.iter_mut().zip(seen.most) {
                *m = (*m).max(s);
            }
            for (e, s) in ends.iter_mut().zip(seen.ends) {
                *e += s;
            }
            for f in seen.faults {
                report.push(format!("{places}/{kept}/{line}: {f}"));
            }
        }
        assert!(report.is_empty(), "{}", report.join("\n"));
        assert_eq!(
            most, LIMITS,
            "the limits were never reached: the model saw too little"
        );
        assert!(
            ends.iter().all(|e| *e > 0),
            "some ending never happened: {ends:?}"
        );
        assert!(early > 0, "no try was ever refused early");
    }

    /// The wider sweep for one number of places: three addresses, a /48,
    /// tries without an address, kept places, lines of 2 to 8, deeper. Each
    /// setting keeps at most `MOST_STATES` states; one that reaches it is
    /// not finished, and the test fails with what it saw so far.
    fn wide(places: u16) {
        let mut report = Vec::new();
        for kept in [0, 1] {
            for line in [2, 4, 8] {
                let seen = rules::run(&setting(places, kept, line, true));
                println!(
                    "  {places} places, kept {kept}, line {line}: {} states; most passed over \
                     {:?}; most to later ones {:?}; ends {:?}; {} faults",
                    seen.states,
                    seen.most,
                    seen.later,
                    seen.ends,
                    seen.faults.len()
                );
                if seen.stopped {
                    report.push(format!(
                        "{places}/{kept}/{line}: stopped at {} states, {}, not finished",
                        seen.states,
                        if seen.faults.is_empty() {
                            "nothing found so far"
                        } else {
                            "faults found"
                        }
                    ));
                }
                if kept == 0 {
                    for f in seen.faults {
                        report.push(format!("{places}/{kept}/{line}: {f}"));
                    }
                } else {
                    for f in seen.faults {
                        println!("    with a kept place (not promised): {f}");
                    }
                }
            }
        }
        assert!(report.is_empty(), "{}", report.join("\n"));
    }

    /// The wide sweep with 2 places. Run alone, in release, with --ignored.
    #[test]
    #[ignore = "the rules model, wide: run alone with --ignored, in release"]
    fn every_order_of_tries_keeps_the_rules_wide_2() {
        wide(2);
    }

    /// The wide sweep with 3 places.
    #[test]
    #[ignore = "the rules model, wide: run alone with --ignored, in release"]
    fn every_order_of_tries_keeps_the_rules_wide_3() {
        wide(3);
    }

    /// The wide sweep with 4 places.
    #[test]
    #[ignore = "the rules model, wide: run alone with --ignored, in release"]
    fn every_order_of_tries_keeps_the_rules_wide_4() {
        wide(4);
    }
}

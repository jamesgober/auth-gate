//! A cap on password hashes at once: each costs about 19 MiB and a core for
//! tens of milliseconds, so a flood of made-up names would otherwise slow
//! the whole program. Fair by address, known browsers first within bounds,
//! and a short, bounded line.

use core::fmt;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::id::UserId;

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

    /// How long a try waits for a place.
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

#[derive(Clone, Copy)]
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
}

#[derive(Default)]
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
    freed: Condvar,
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
            freed: Condvar::new(),
        }
    }

    pub(crate) const fn config(&self) -> &HashCap {
        &self.cap
    }

    const fn off(&self) -> bool {
        self.cap.places == u16::MAX
    }

    /// A claim of its own, for a new account's password.
    pub(crate) fn sign_up(&self) -> Claim {
        let mut s = lock(&self.state);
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
    fn turn(&self, s: &State, now: Instant) -> Option<u64> {
        let fits = |w: &&Waiter| self.room(s, w.claim, w.known);
        let strangers_turn = s.known_in_a_row >= KNOWN_IN_A_ROW
            && s.waiting
                .iter()
                .filter(fits)
                .any(|w| !w.known && w.claim.client());
        s.waiting
            .iter()
            .filter(fits)
            .filter(|w| !strangers_turn || !w.known)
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

    fn take(&self, s: &mut State, claim: Claim, known: bool) -> HashSlot<'_> {
        if known {
            if s.waiting.iter().any(|w| !w.known && w.claim.client()) {
                s.known_in_a_row += 1;
            }
        } else if claim.client() {
            s.known_in_a_row = 0;
        }
        s.holding.push((claim, known));
        HashSlot {
            cap: Some(self),
            claim,
            known,
        }
    }

    pub(crate) fn acquire(&self, claim: Claim) -> Option<HashSlot<'_>> {
        if self.off() {
            return Some(HashSlot {
                cap: None,
                claim,
                known: false,
            });
        }
        let now = Instant::now();
        let mut s = lock(&self.state);
        let mine = Self::rank(&s, claim, now);
        if let Some(n) = claim.near.filter(|_| claim.client()) {
            make_room(&mut s.tried, |t| now.duration_since(t) >= RECENT);
            s.tried.insert(n, now);
        }
        let mut known = claim.account.is_some_and(|a| has_first(&s, a, now));
        let mut vouched = false;
        let used = used_lately(&s, claim.account, now);
        // Every try as a known browser uses one of the account's first
        // places, whatever comes of it.
        if let (true, Some(a)) = (known, claim.account) {
            use_first(&mut s, a, now);
        }
        // Straight in only when nobody waits who could take this place.
        if self.room(&s, claim, known) && self.turn(&s, now).is_none() {
            return Some(self.take(&mut s, claim, known));
        }
        if self.cap.wait.is_zero() {
            return self.refuse(&s, now);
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
                let (near, wide) = count(&s, true);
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
                if !self.push_out_known(&mut s, same, used, now) {
                    // None of them used more: this try waits with the
                    // strangers of its address instead, ahead of them.
                    known = false;
                    vouched = true;
                    if self.room(&s, claim, false) && self.turn(&s, now).is_none() {
                        return Some(self.take(&mut s, claim, false));
                    }
                }
            }
            if !known {
                loop {
                    let (near, wide) = count(&s, false);
                    if near < share && wide < share {
                        break;
                    }
                    if !vouched || !self.push_out_stranger(&mut s, claim, near >= share) {
                        return self.refuse(&s, now);
                    }
                }
            }
        }
        // Two lanes of `line` each: known browsers, and everybody else. In
        // a full known lane the account that used most makes room.
        let line = usize::from(self.cap.line);
        let mut in_known = s.waiting.iter().filter(|w| w.known_lane).count();
        if known && in_known >= line && self.push_out_known(&mut s, |w| w.known_lane, used, now) {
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
                    || (others >= line && !self.push_out_for_sign_up(&mut s))
                {
                    return self.refuse(&s, now);
                }
            } else if others >= line && !self.push_out(&mut s, mine, now) {
                return self.refuse(&s, now);
            }
        }
        let id = s.next;
        s.next += 1;
        s.waiting.push(Waiter {
            id,
            claim,
            known,
            known_lane,
            vouched,
            came: now,
            before: mine,
        });
        // The turn may have moved to somebody who is asleep again.
        self.freed.notify_all();
        let until = now + self.cap.wait;
        loop {
            if let Some(i) = s.pushed_out.iter().position(|w| *w == id) {
                s.pushed_out.swap_remove(i);
                return None;
            }
            let now = Instant::now();
            if self.turn(&s, now) == Some(id) {
                s.waiting.retain(|w| w.id != id);
                let slot = self.take(&mut s, claim, known);
                // Somebody else may fit too.
                self.freed.notify_all();
                return Some(slot);
            }
            if now >= until {
                s.waiting.retain(|w| w.id != id);
                self.freed.notify_all();
                return None;
            }
            s = self
                .freed
                .wait_timeout(s, until - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// A refused try can still move the turn: its address asked, its
    /// account used a first place, or the addresses remembered were cleared.
    /// If that leaves somebody whose turn it is with a free place, they are
    /// woken now, not at the next place freed.
    fn refuse(&self, s: &State, now: Instant) -> Option<HashSlot<'_>> {
        if self.turn(s, now).is_some() {
            self.freed.notify_all();
        }
        None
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
                s.waiting.retain(|w| w.id != out);
                s.pushed_out.push(out);
                self.freed.notify_all();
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
                s.waiting.retain(|w| w.id != out);
                s.pushed_out.push(out);
                self.freed.notify_all();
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
        s.waiting.retain(|w| w.id != out);
        s.pushed_out.push(out);
        self.freed.notify_all();
        true
    }

    /// Frees a place.
    fn free(&self, claim: Claim, known: bool) {
        let mut s = lock(&self.state);
        if let Some(i) = s
            .holding
            .iter()
            .position(|(c, k)| *c == claim && *k == known)
        {
            s.holding.swap_remove(i);
        }
        drop(s);
        self.freed.notify_all();
    }
}

/// A short, slightly random pause before a page tries again by itself after
/// `Busy`: 1 to 3 seconds.
pub(crate) fn retry_pause() -> Duration {
    let r = crate::rand::bytes::<2>().map_or(0, u16::from_le_bytes);
    Duration::from_millis(1_000 + u64::from(r % 2_001))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn at(i: u8) -> Claim {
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

    /// A place comes free while the turn belongs to a waiter that has gone
    /// back to sleep (the other's address asked again in between). A try
    /// that joins the line wakes the waiters, so the one whose turn it is
    /// takes the place at once instead of at the end of its wait.
    #[test]
    fn joining_the_line_wakes_the_waiter_whose_turn_it_is() {
        let cap = Cap::new(HashCap::new(2).wait(Duration::from_secs(3)));
        let held = cap.acquire(at(1)).unwrap();
        let _other = cap.acquire(at(2)).unwrap();
        let waited = thread::scope(|s| {
            let first = s.spawn(|| cap.acquire(at(3)).map(drop));
            while lock(&cap.state).waiting.is_empty() {
                thread::yield_now();
            }
            let second = s.spawn(|| {
                let b = Instant::now();
                cap.acquire(at(4)).map(|slot| {
                    let w = b.elapsed();
                    drop(slot);
                    w
                })
            });
            while lock(&cap.state).waiting.len() < 2 {
                thread::yield_now();
            }
            thread::sleep(Duration::from_millis(50));
            // Free a place without waking anybody, and let the first
            // waiter's address ask again: the turn is the second's now.
            {
                let mut s = lock(&cap.state);
                let i = s.holding.iter().position(|(c, _)| *c == at(1)).unwrap();
                s.holding.swap_remove(i);
                let near = at(3).near.unwrap();
                s.tried.insert(near, Instant::now());
            }
            core::mem::forget(held);
            // Somebody else joins the line.
            let third = s.spawn(|| cap.acquire(at(5)).map(drop));
            let waited = second.join().unwrap();
            drop(_other);
            let _ = (first.join(), third.join());
            waited
        });
        let waited = waited.expect("the second got in");
        assert!(waited < Duration::from_secs(1), "{waited:?}");
    }

    /// A place comes free without waking anybody. A try from an address
    /// that already has its share of the line is refused, and since that
    /// address asked again, the turn moves to the waiter from another
    /// address. The refused try wakes the waiters, so that one takes the
    /// place at once instead of at the end of a wait.
    #[test]
    fn a_refused_try_wakes_the_waiter_whose_turn_it_is() {
        let cap = Cap::new(HashCap::new(2).wait(Duration::from_secs(3)));
        let held = cap.acquire(at(1)).unwrap();
        let other = cap.acquire(at(2)).unwrap();
        let waiting = |n: usize| {
            while lock(&cap.state).waiting.len() < n {
                thread::yield_now();
            }
        };
        let waited = thread::scope(|s| {
            let first = s.spawn(|| cap.acquire(at(3)).map(drop));
            waiting(1);
            let second = s.spawn(|| cap.acquire(at(3)).map(drop));
            waiting(2);
            let elsewhere = s.spawn(|| {
                let b = Instant::now();
                cap.acquire(at(4)).map(|slot| {
                    let w = b.elapsed();
                    drop(slot);
                    w
                })
            });
            waiting(3);
            thread::sleep(Duration::from_millis(50));
            // Free a place without waking anybody.
            {
                let mut s = lock(&cap.state);
                let i = s.holding.iter().position(|(c, _)| *c == at(1)).unwrap();
                s.holding.swap_remove(i);
            }
            core::mem::forget(held);
            // The first address has its share of the line: refused.
            assert!(cap.acquire(at(3)).is_none());
            let waited = elsewhere.join().unwrap();
            drop(other);
            let _ = (first.join(), second.join());
            waited
        });
        let waited = waited.expect("the other address got in");
        assert!(waited < Duration::from_secs(1), "{waited:?}");
    }
}

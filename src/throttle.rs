//! Sign-in limits: by account name, by address, and by known browser.
//!
//! Guessing stays expensive, and nobody can lock a person out of their own
//! account by typing wrong passwords for it: a browser that signed in
//! before and a passkey always get in. Every limit counts a place before
//! the password is checked, and a right password gives its places back.
//!
//! - **One address and one name** (strict): a few failures pause that pair.
//!   The pause doubles while it keeps happening, up to a day. Past a daily
//!   number the pair is rationed instead, never refused for good.
//! - **One address across all names** (strict): many failures pause the
//!   address. A right password from it gives back its own place, never the
//!   others', so signing in to an account of one's own doesn't reset it.
//! - **The name alone** (never a lock): past a number of failures the name
//!   is under pressure, and checks are rationed. Addresses that haven't
//!   failed on this name three times draw from their own share ahead of
//!   those that have, and addresses that signed in to it before have an
//!   allowance of their own.
//! - **A known browser** (one that signed in to the account before, shown by
//!   its cookie) skips all of that and has a small allowance of its own. Past
//!   it, the browser signs in the normal way.
//!
//! The address limits only work when the program says the address is real,
//! with [`PeerTrust::Real`]. Raw addresses and names are never stored: every
//! key is a keyed digest.

use core::{fmt, net::IpAddr, time::Duration};
use std::collections::{BTreeMap, HashMap};

use crypt_io::mac;

use crate::{
    device::Known, error::StoreError, id::Identifier, id::UserId, keys::GateKeys,
    signal::SignalKind, sync::Mutex, time::UnixTime,
};

/// Whether [`Presented::peer`](crate::Presented::peer) is the real client
/// address. Say [`Real`](Self::Real) only when it is: the direct peer with
/// no proxy in front, or the address a proxy you run put in a header you
/// trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PeerTrust {
    /// The address may be a proxy's, shared by everybody (the default).
    /// The limits by address are off, and only the name and known browsers
    /// count. With `PeerTrust::Unknown` there's only one bucket, so one
    /// stranger takes every place from an owner on a new browser. A browser
    /// that signed in before and a passkey still get in.
    #[default]
    Unknown,
    /// The address is the client's own. Every limit is on. Said by mistake
    /// behind a proxy, one stranger with 50 wrong passwords pauses the
    /// proxy's address and with it every new browser. An address taken from
    /// a header must come from a proxy that overwrites the header, or a
    /// client picks its own.
    Real,
}

/// A number of failures within a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    /// Failures allowed within the window.
    pub failures: u32,
    /// The window.
    pub window: Duration,
}

impl Limit {
    /// `failures` within `window`.
    #[must_use]
    pub const fn new(failures: u32, window: Duration) -> Self {
        Self { failures, window }
    }
}

/// A pause that doubles each time it comes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    /// The first pause.
    pub first: Duration,
    /// The longest pause.
    pub most: Duration,
    /// After this long without a pause, the next one is the first again.
    pub forget_after: Duration,
}

impl Backoff {
    /// The pause after `strikes` pauses in a row (1 is the first).
    #[must_use]
    pub fn after(&self, strikes: u32) -> Duration {
        let factor = 1u32
            .checked_shl(strikes.saturating_sub(1))
            .unwrap_or(u32::MAX);
        self.first.saturating_mul(factor).min(self.most)
    }
}

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

/// The sign-in limits. Start from the default and change fields:
/// `let mut p = ThrottlePolicy::default(); p.clean_every = Duration::from_secs(60);`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ThrottlePolicy {
    /// Failures from one address (IPv4, or an IPv6 /64) across every name.
    /// Default 50 in 15 minutes.
    pub address: Limit,
    /// The same for an IPv6 /48. Default 200 in 15 minutes.
    pub address_wide: Limit,
    /// Failures from one address on one name. Default 5 in 15 minutes.
    pub pair: Limit,
    /// The same for an IPv6 /48 on one name. Default 20 in 15 minutes.
    pub pair_wide: Limit,
    /// Failures from one address on one name in a day. Past it the pair
    /// isn't refused: each try waits for the name's slow ration
    /// ([`slow_every`](Self::slow_every)), so somebody behind the same
    /// address still gets in. Default 20 a day.
    pub pair_day: Limit,
    /// How long an address is paused when its failures fill its limit.
    /// Default 15 minutes, doubling up to a day, forgotten after a day.
    pub pause: Backoff,
    /// How long a pair (an address on one name) is paused when its failures
    /// fill its limit. Default 15 minutes each time: the pair's day limit
    /// ([`pair_day`](Self::pair_day)) already bounds it, so the pause
    /// doesn't grow.
    pub pair_pause: Backoff,
    /// Failures on one name, from anywhere, before checks on it are
    /// rationed. Default 20 in 15 minutes. The name stays under pressure
    /// while failures go on, and never locks.
    pub pressure: Limit,
    /// Under pressure, one check per this long for addresses that haven't
    /// failed on the name (or for everybody, without a real address).
    /// Default 30 seconds.
    pub clean_every: Duration,
    /// Under pressure, one check per this long for addresses that have
    /// failed on the name. Default 2 minutes.
    pub dirty_every: Duration,
    /// One check per this long for addresses past
    /// [`pair_day`](Self::pair_day) on the name, whether or not it is under
    /// pressure. Default 15 minutes.
    pub slow_every: Duration,
    /// Failures on a name before an address counts as having failed on it
    /// and moves to the [`dirty_every`](Self::dirty_every) ration, so one
    /// typo doesn't. Default 3.
    pub failed_after: u32,
    /// How long an address counts as having failed on a name. Default a day.
    pub remember_failure: Duration,
    /// How long an address that completed a sign-in to an account (an IPv4
    /// /24 or an IPv6 /48) is remembered for it. Default 90 days. A password
    /// change remembers the address it was made from, and forgets the rest.
    pub remember_address: Duration,
    /// How many addresses each account remembers; the oldest goes first.
    /// Default 5.
    pub known_addresses: u32,
    /// A remembered address skips the ration under pressure, and a pause or
    /// a full count of its address, for this many failures; then it waits
    /// with the others (a mobile network or an office puts strangers behind
    /// the same address). Default 5 in 15 minutes.
    pub known_address: Limit,
    /// Failures one known browser may have on its account before it signs
    /// in the normal way. Default 5 in 15 minutes, paused like an address.
    pub device: Limit,
    /// Wrong authenticator codes at sign-in, per account, with one count of
    /// their own for all the account's known browsers. Default 10 in an
    /// hour.
    pub codes: Limit,
    /// How long the code step stays locked past [`codes`](Self::codes).
    /// Default an hour, doubling up to a day. Recovery codes and passkeys
    /// still work meanwhile.
    pub codes_pause: Backoff,
    /// Recovery codes tried per account. Default 1,000 an hour: a recovery
    /// code has about 57 bits, so this count only stops a flood, and the
    /// owner's own code still works while somebody who has the password
    /// tries made-up ones.
    pub recovery: Limit,
}

impl Default for ThrottlePolicy {
    fn default() -> Self {
        let pause = Backoff {
            first: 15 * MINUTE,
            most: DAY,
            forget_after: DAY,
        };
        Self {
            address: Limit::new(50, 15 * MINUTE),
            address_wide: Limit::new(200, 15 * MINUTE),
            pair: Limit::new(5, 15 * MINUTE),
            pair_wide: Limit::new(20, 15 * MINUTE),
            pair_day: Limit::new(20, DAY),
            pause,
            pair_pause: Backoff {
                first: 15 * MINUTE,
                most: 15 * MINUTE,
                forget_after: DAY,
            },
            pressure: Limit::new(20, 15 * MINUTE),
            clean_every: Duration::from_secs(30),
            dirty_every: 2 * MINUTE,
            slow_every: 15 * MINUTE,
            failed_after: 3,
            remember_failure: DAY,
            remember_address: 90 * DAY,
            known_addresses: 5,
            known_address: Limit::new(5, 15 * MINUTE),
            device: Limit::new(5, 15 * MINUTE),
            codes: Limit::new(10, HOUR),
            codes_pause: Backoff {
                first: HOUR,
                most: DAY,
                forget_after: DAY,
            },
            recovery: Limit::new(1_000, HOUR),
        }
    }
}

// ------------------------------------------------------------------ keys

/// What a [`ThrottleKey`] counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ThrottleKind {
    /// Failures from one address across every name (places, pause).
    Address,
    /// Failures from one IPv6 /48 across every name (places, pause).
    AddressWide,
    /// Failures from one address on one name (places, pause).
    Pair,
    /// Failures from one IPv6 /48 on one name (places, pause).
    PairWide,
    /// Failures on one name (places).
    Name,
    /// The name is under pressure (a mark).
    Pressure,
    /// The ration for addresses that haven't failed on the name (a bucket).
    Clean,
    /// The ration for addresses that have (a bucket).
    Dirty,
    /// The one ration without a real address (a bucket).
    Single,
    /// This address failed on this name (a mark).
    Failed,
    /// This IPv6 /48 failed on this name (a mark).
    FailedWide,
    /// The addresses that completed a sign-in to this account (a short
    /// list of keyed digests; personal data).
    KnownAddress,
    /// One remembered address's allowance (places).
    KnownBudget,
    /// One known browser's failures (places, pause).
    Device,
    /// Wrong codes at sign-in (places, pause).
    Codes,
    /// Recovery codes tried (places).
    Recovery,
    /// Failures from one address on one name before it counts as failed
    /// (places).
    Misses,
    /// The same for an IPv6 /48 (places).
    MissesWide,
    /// Failures from one address on one name in a day (places).
    PairDay,
    /// The ration for addresses past their day on the name (a bucket).
    Slow,
    /// Wrong codes of one account in an hour, for the warning (places,
    /// mark).
    WrongCodes,
    /// Passkey proofs for one action of one account (places; a right one
    /// gives its place back).
    ActionProofs,
    /// Wrong passwords in one signed-in session, for `confirm_password`
    /// (places; a right one gives its place back).
    SessionConfirms,
    /// Password confirmations of one account, right or wrong (places).
    Confirms,
    /// Wrong codes on one code ticket (places).
    TicketCodes,
}

/// Which bounded map a key lives in, so keys that anybody can make up never
/// push out the ones that protect real accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pool {
    /// A real account's own counts (its name, rations, browsers).
    Accounts,
    /// Pairs of a real account and an address.
    Pairs,
    /// Everything about names that have no account.
    Unknown,
    /// Addresses across every name.
    Addresses,
    /// The addresses each account signed in from, and their allowances.
    /// They last 90 days, so they have a pool of their own and never push
    /// out a running count.
    ///
    /// Size it for the accounts that sign in within 90 days: every sign-in
    /// with a right password writes a key here, and so does a sign-up. When
    /// it is full, the shortest and oldest lists go first, and their owners
    /// lose the allowance of a known address until they sign in again. A
    /// known browser and a passkey still get in.
    ///
    /// "Shortest and oldest": lists of one address that fill a quarter of
    /// the pool or more go first, oldest sign-in first, then the longer
    /// lists, oldest sign-in first.
    Homes,
    /// Codes at sign-in, and password confirmations in signed-in sessions.
    /// Only somebody with the password, or signed in, makes these.
    ///
    /// Size it for the accounts with an authenticator that sign in within
    /// an hour, plus the sessions that confirm a password within their
    /// life. Each such account keeps up to two entries here for an hour
    /// (its code count and the count for the warning), each session one
    /// for its life; 50,000 keys take about 15 MB. When it is full, a count
    /// that was pushed out starts over, and [`ThrottleStore::crowded`] says
    /// so. Every code tried renews the account's count, so it stays while
    /// codes are tried.
    Codes,
    /// Wrong codes on one code ticket. A right password makes a ticket, and
    /// one password makes as many as it likes, so tickets have a pool of
    /// their own and never push out an account's count.
    ///
    /// Size it for the sign-ins with a code step within 5 minutes: each
    /// keeps one small entry for its ticket, for 5 minutes; 50,000 keys
    /// take about 15 MB. When it is full, a ticket's count that was pushed
    /// out starts over; the account's count in [`Pool::Codes`] still holds.
    Tickets,
}

impl Pool {
    const ALL: [Self; POOLS] = [
        Self::Accounts,
        Self::Pairs,
        Self::Unknown,
        Self::Addresses,
        Self::Homes,
        Self::Codes,
        Self::Tickets,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Accounts => 0,
            Self::Pairs => 1,
            Self::Unknown => 2,
            Self::Addresses => 3,
            Self::Homes => 4,
            Self::Codes => 5,
            Self::Tickets => 6,
        }
    }
}

/// How many pools there are.
const POOLS: usize = 7;

/// One counted thing: a keyed digest, never a raw address or name.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ThrottleKey {
    kind: ThrottleKind,
    pool: Pool,
    digest: [u8; 32],
}

impl ThrottleKey {
    /// A key from its parts (for store tests and adapters).
    #[must_use]
    pub const fn new(kind: ThrottleKind, pool: Pool, digest: [u8; 32]) -> Self {
        Self { kind, pool, digest }
    }

    /// What it counts.
    #[must_use]
    pub const fn kind(&self) -> ThrottleKind {
        self.kind
    }

    /// The bounded map it lives in.
    #[must_use]
    pub const fn pool(&self) -> Pool {
        self.pool
    }

    /// The keyed digest.
    #[must_use]
    pub const fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

impl fmt::Debug for ThrottleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThrottleKey")
            .field("kind", &self.kind)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// A place taken in a key's count, to give back when the check was right
/// or settle when it was wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Place(u64);

impl Place {
    /// A place from a store's own id. Unique per key while it is held.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// The store's id.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// What [`ThrottleStore::take`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Take {
    /// A place in the count.
    Place(Place),
    /// The count is full. `settled` of its places are finished failures;
    /// the rest belong to checks still running.
    Full {
        /// Places that were settled as failures.
        settled: u32,
    },
}

impl Take {
    /// The place, when there was room.
    #[must_use]
    pub const fn place(self) -> Option<Place> {
        match self {
            Self::Place(p) => Some(p),
            Self::Full { .. } => None,
        }
    }
}

// ----------------------------------------------------------------- store

/// Where sign-in limits are counted. Every method is atomic for its key.
/// Multi-node programs pass one shared store, or each node counts on its
/// own and every limit is multiplied by the number of nodes.
///
/// A store keeps four kinds of state per key: places (counted within a
/// window, each given back or settled by id), a bucket (one draw per
/// interval), a pause (doubling), and a mark (true until a time). Each key
/// uses one or two of them; [`ThrottleKind`] says which.
///
/// Rules for every store:
/// - Keep [`Pool`]s apart, so keys anybody can make never push out the
///   ones that protect real accounts.
/// - Either never drop a key before its time (a store with room for
///   everything, or one that refuses with [`StoreError`] when full, so the
///   sign-in is refused as unavailable), or drop in this order, and say
///   so through [`crowded`](Self::crowded) when a count that was still
///   running went:
///   1. what has expired;
///   2. then, if the pool's fresh keys (one place or none, no running
///      pause, no running ration or pressure) fill a quarter of it or
///      more, the fresh key written longest ago;
///   3. else the grown key written longest ago.
///
///   "Written" means every call on the key that carries a time (take,
///   draw, pause, mark, remember and the reads), a refused take too;
///   giving back, settling and refunding may leave its age as it was.
///   One sign-in writes several keys into one pool, and each try at a
///   name renews its counts, so in this order a full pool never drops the
///   counts somebody is guessing against now, and never one sign-in's
///   counts each other. Ties go by a counter
///   that rises with every write; never by the order of a hash map, and
///   never the smallest count first.
/// - State written more than a minute after `at` is from a clock that was
///   ahead or stepped back: move its times back by the difference, so what
///   was running keeps the time it had left, neither cleared nor longer.
/// - One sign-in makes about ten calls in a row. A store over the network
///   needs a short timeout on each, since a sign-in waits for all of them.
pub trait ThrottleStore: Send + Sync {
    /// Take a place in `key`'s count, or [`Take::Full`] when `limit` places
    /// taken within `window` before `at` are still held.
    ///
    /// # Errors
    ///
    /// [`StoreError`]; the sign-in is then refused as unavailable.
    fn take(
        &self,
        key: &ThrottleKey,
        at: UnixTime,
        window: Duration,
        limit: u32,
    ) -> Result<Take, StoreError>;

    /// Give a place back: its check was right. Nothing happens for a place
    /// that has gone.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn give_back(&self, key: &ThrottleKey, place: Place) -> Result<(), StoreError>;

    /// Settle a place: its check was wrong. It stays until its window ends,
    /// now as a finished failure (see [`Take::Full`]).
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn settle(&self, key: &ThrottleKey, place: Place) -> Result<(), StoreError>;

    /// Draw from `key`'s bucket, which holds one draw and refills one per
    /// `every`. `false` when it is empty.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn draw(&self, key: &ThrottleKey, at: UnixTime, every: Duration) -> Result<bool, StoreError>;

    /// Put a draw back (its check was right).
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn refund(&self, key: &ThrottleKey, every: Duration) -> Result<(), StoreError>;

    /// Pause `key` and return when the pause ends. A pause still running is
    /// returned as it is; otherwise the next one is `backoff.after(n)`, where
    /// `n` counts pauses since the last gap of `backoff.forget_after`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn pause(
        &self,
        key: &ThrottleKey,
        at: UnixTime,
        backoff: &Backoff,
    ) -> Result<UnixTime, StoreError>;

    /// When `key`'s pause ends, if one is running at `at`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn paused_until(&self, key: &ThrottleKey, at: UnixTime)
    -> Result<Option<UnixTime>, StoreError>;

    /// Remember `item` in `key`'s short list until `until`, keeping at most
    /// `most`: past that, the one that ends soonest goes. Remembering an item
    /// again moves its end.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn remember(
        &self,
        key: &ThrottleKey,
        item: &[u8; 32],
        at: UnixTime,
        until: UnixTime,
        most: u32,
    ) -> Result<(), StoreError>;

    /// Whether `item` is in `key`'s list at `at`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn remembers(
        &self,
        key: &ThrottleKey,
        item: &[u8; 32],
        at: UnixTime,
    ) -> Result<bool, StoreError>;

    /// Mark `key` until `until` (a later mark wins). `at` is now, so a full
    /// store can forget what has expired.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn mark(&self, key: &ThrottleKey, at: UnixTime, until: UnixTime) -> Result<(), StoreError>;

    /// Whether `key` is marked at `at`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn marked(&self, key: &ThrottleKey, at: UnixTime) -> Result<bool, StoreError>;

    /// Forget everything about `key`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn clear(&self, key: &ThrottleKey) -> Result<(), StoreError>;

    /// Drop what has expired at `at`; returns how many keys went. Called
    /// from a timer, never per request.
    fn purge(&self, at: UnixTime) -> usize;

    /// Whether the store had to drop a count that was still running (a
    /// full pool) since the last call. The gate reports
    /// [`SignalKind::ThrottleFull`] at most once an hour when it does.
    fn crowded(&self) -> bool {
        false
    }
}

/// State written this far after `at` is from a clock that was ahead, or
/// the clock stepped back: its times move back by the step, so what was
/// running keeps the time it had left, neither cleared nor made longer.
const AHEAD_MS: u64 = 60_000;

/// The settled flag in a place's id.
const SETTLED: u64 = 1 << 63;

#[derive(Default)]
struct Entry {
    /// (taken at, Unix ms; place id, with [`SETTLED`] once it failed)
    places: Vec<(u64, u64)>,
    /// The bucket's next draw, Unix ms.
    next_draw: u64,
    paused_until: u64,
    strikes: u32,
    marked_until: u64,
    /// A short list: (item, until, Unix ms).
    items: Vec<([u8; 32], u64)>,
    /// Nothing in the entry matters after this, Unix ms.
    keep_until: u64,
    /// The last write, Unix ms.
    written: u64,
    /// The map's write counter at the last write: its place in the order
    /// of [`Map::fresh`] or [`Map::grown`]. 0 before the first.
    seq: u64,
    /// Which of the two it is filed under.
    grown: bool,
}

impl Entry {
    fn keep(&mut self, until: u64) {
        self.keep_until = self.keep_until.max(until);
    }

    /// Written by a clock that was ahead of `now`.
    const fn ahead(&self, now: u64) -> bool {
        self.written > now.saturating_add(AHEAD_MS)
    }

    /// Move an entry written ahead of `now` back by the step.
    fn rebase(&mut self, now: u64) {
        if !self.ahead(now) {
            return;
        }
        let step = self.written - now;
        let back = |t: &mut u64| *t = t.saturating_sub(step);
        for (t, _) in &mut self.places {
            back(t);
        }
        for (_, u) in &mut self.items {
            back(u);
        }
        back(&mut self.next_draw);
        back(&mut self.paused_until);
        back(&mut self.marked_until);
        back(&mut self.keep_until);
        self.written = now;
    }

    /// Grown: two or more places, items, a draw or a mark in it, or a
    /// running pause. A name's pressure and its rations count as grown
    /// while they run: they are small but hold a name under guessing back.
    /// Everything else is fresh, one-time keys among them.
    fn is_grown(&self, kind: ThrottleKind, now: u64) -> bool {
        if self.keep_until <= now {
            return false;
        }
        let size = self.places.len()
            + self.items.iter().filter(|(_, u)| *u > now).count()
            + usize::from(self.next_draw > now)
            + usize::from(self.marked_until > now);
        let holds = match kind {
            ThrottleKind::Pressure => self.marked_until > now,
            ThrottleKind::Clean
            | ThrottleKind::Dirty
            | ThrottleKind::Single
            | ThrottleKind::Slow => self.next_draw > now,
            _ => false,
        };
        size >= 2 || self.paused_until > now || holds
    }

    /// Still counting something: pushing it out loses a count.
    fn running(&self, now: u64) -> bool {
        self.keep_until > now
            && (!self.places.is_empty()
                || self.paused_until > now
                || self.next_draw > now
                || self.marked_until > now
                || self.items.iter().any(|(_, u)| *u > now))
    }
}

/// One pool. Its keys are filed in two orders by their last write: fresh
/// and grown (see [`Entry::is_grown`]). When the pool is full, what has
/// expired goes first; then the oldest fresh key while fresh keys hold
/// their share ([`fresh_share`]) or more, else the oldest grown key.
/// One-time keys only run through the fresh share, and one attempt's keys
/// are always the newest, so they never push each other out.
#[derive(Default)]
struct Map {
    keys: HashMap<ThrottleKey, Entry>,
    /// Fresh keys by write counter, oldest first.
    fresh: BTreeMap<u64, ThrottleKey>,
    /// Grown keys by write counter, oldest first.
    grown: BTreeMap<u64, ThrottleKey>,
    /// Rises with every write.
    seq: u64,
    tidied: u64,
    next_id: u64,
}

/// The fewest keys the fresh share holds: more than one attempt writes
/// into one pool (a pair's counts are the most, up to eight).
const FRESH_LEAST: usize = 8;

/// The smallest pool [`MemoryThrottle`] keeps; a smaller bound is raised to
/// it.
pub const THROTTLE_LEAST_KEYS: usize = 4 * FRESH_LEAST;

/// Fresh keys a pool of `cap` keeps before the oldest of them goes.
const fn fresh_share(cap: usize) -> usize {
    let quarter = cap / 4;
    if quarter < FRESH_LEAST {
        FRESH_LEAST
    } else {
        quarter
    }
}

impl Map {
    /// File `key` again after a change, with a new write counter when
    /// `renew`. `now` decides fresh or grown.
    fn file(&mut self, key: &ThrottleKey, now: u64, renew: bool) {
        let Self {
            keys,
            fresh,
            grown,
            seq,
            ..
        } = self;
        let Some(e) = keys.get_mut(key) else {
            return;
        };
        if e.seq != 0 {
            if e.grown {
                grown.remove(&e.seq);
            } else {
                fresh.remove(&e.seq);
            }
        }
        if renew || e.seq == 0 {
            *seq += 1;
            e.seq = *seq;
        }
        e.grown = e.is_grown(key.kind(), now);
        if e.grown {
            grown.insert(e.seq, *key);
        } else {
            fresh.insert(e.seq, *key);
        }
    }

    /// Drop `key` and its place in the order.
    fn drop_key(&mut self, key: &ThrottleKey) -> Option<Entry> {
        let e = self.keys.remove(key)?;
        if e.grown {
            self.grown.remove(&e.seq);
        } else {
            self.fresh.remove(&e.seq);
        }
        Some(e)
    }

    /// Drop everything that has expired.
    fn sweep(&mut self, now: u64) -> usize {
        let Self {
            keys, fresh, grown, ..
        } = self;
        let before = keys.len();
        keys.retain(|_, e| {
            e.rebase(now);
            let keep = e.keep_until > now;
            if !keep {
                if e.grown {
                    grown.remove(&e.seq);
                } else {
                    fresh.remove(&e.seq);
                }
            }
            keep
        });
        before - keys.len()
    }
}

/// Wrong codes in an account's hour before `SignalKind::WrongCodes`.
const WARN_AFTER: u32 = 3;

/// Bytes one tracked key takes, about (the entry, the map slot, its place
/// in the order of what goes first, and room for a few places). The
/// address and pair counts hold at most their limit in places, 16 bytes
/// each, and an account's known addresses at most
/// [`ThrottlePolicy::known_addresses`] items, 40 bytes each. See
/// [`MemoryThrottle::new`] for whole pools.
pub const THROTTLE_ENTRY_BYTES: usize = 288;

/// The in-memory [`ThrottleStore`]: one bounded map per [`Pool`]. When a map
/// is full, it drops in the order [`ThrottleStore`] gives: what has
/// expired, then the oldest one-time keys while they fill a quarter of the
/// pool, else the oldest grown ones. Every write renews a key, so a count
/// somebody is guessing against stays while they guess. Dropping a running
/// count is reported through [`crowded`](ThrottleStore::crowded).
pub struct MemoryThrottle {
    maps: [Mutex<Map>; POOLS],
    caps: [usize; POOLS],
    crowded: core::sync::atomic::AtomicBool,
}

impl fmt::Debug for MemoryThrottle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryThrottle")
            .field("caps", &self.caps)
            .finish_non_exhaustive()
    }
}

impl Default for MemoryThrottle {
    fn default() -> Self {
        Self::new()
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn poisoned<T>(_: T) -> StoreError {
    StoreError::Unavailable
}

impl MemoryThrottle {
    /// Default bounds: 100,000 account keys, 200,000 pairs, 100,000 keys for
    /// names without an account, 200,000 addresses, 100,000 accounts'
    /// remembered addresses, 50,000 code counts and 50,000 code tickets.
    ///
    /// Full, the pairs, addresses, names without an account and remembered
    /// addresses take about 210 MB with one failure per key, 240 MB with
    /// five failures per address and five remembered addresses per account,
    /// and 420 MB with fifty failures per address; the code counts and
    /// tickets about 35 MB more, the account keys about 30 MB, so all seven
    /// pools take about 275 MB (see [`THROTTLE_ENTRY_BYTES`]). A pool
    /// fills only under a large attack or on a very large site; set smaller
    /// caps with [`with_caps`](Self::with_caps) and [`cap`](Self::cap). A
    /// new key in a full pool costs a few microseconds; once a second it
    /// sweeps what has expired, a few milliseconds for 200,000 keys.
    #[must_use]
    pub fn new() -> Self {
        Self::with_caps(100_000, 200_000, 100_000, 200_000)
            .cap(Pool::Codes, 50_000)
            .cap(Pool::Tickets, 50_000)
    }

    /// Custom bounds for the four main pools. [`Pool::Homes`],
    /// [`Pool::Codes`] and [`Pool::Tickets`] get the accounts' bound; change
    /// them with [`cap`](Self::cap). A bound under
    /// [`THROTTLE_LEAST_KEYS`] is raised to it.
    #[must_use]
    pub fn with_caps(accounts: usize, pairs: usize, unknown: usize, addresses: usize) -> Self {
        let at_least = |n: usize| n.max(THROTTLE_LEAST_KEYS);
        let accounts = at_least(accounts);
        Self {
            maps: Default::default(),
            caps: [
                accounts,
                at_least(pairs),
                at_least(unknown),
                at_least(addresses),
                accounts,
                accounts,
                accounts,
            ],
            crowded: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The bound of one pool; one under [`THROTTLE_LEAST_KEYS`] is raised
    /// to it, so one sign-in's keys always fit.
    #[must_use]
    pub fn cap(mut self, pool: Pool, keys: usize) -> Self {
        self.caps[pool.index()] = keys.max(THROTTLE_LEAST_KEYS);
        self
    }

    /// Keys held now in `pool`.
    #[must_use]
    pub fn len(&self, pool: Pool) -> usize {
        self.maps[pool.index()].lock().map_or(0, |m| m.keys.len())
    }

    fn read<T>(
        &self,
        key: &ThrottleKey,
        now: u64,
        f: impl FnOnce(&Entry) -> T,
    ) -> Result<Option<T>, StoreError> {
        let mut map = self.maps[key.pool.index()].lock().map_err(poisoned)?;
        let Some(e) = map.keys.get_mut(key) else {
            return Ok(None);
        };
        e.rebase(now);
        let out = f(e);
        // Looked at for a try: as new as a write, so a pause or a name's
        // pressure that is only read stays while the guessing goes on.
        map.file(key, now, true);
        Ok(Some(out))
    }

    fn change<T>(
        &self,
        key: &ThrottleKey,
        f: impl FnOnce(&mut Entry) -> T,
    ) -> Result<Option<T>, StoreError> {
        let mut map = self.maps[key.pool.index()].lock().map_err(poisoned)?;
        let Some(e) = map.keys.get_mut(key) else {
            return Ok(None);
        };
        let at = e.written;
        let out = f(e);
        map.file(key, at, false);
        Ok(Some(out))
    }

    /// Write to `key`'s entry, making room when the pool is full. `f` gets
    /// the entry and a fresh place id.
    fn write<T>(
        &self,
        key: &ThrottleKey,
        now: u64,
        f: impl FnOnce(&mut Entry, u64) -> T,
    ) -> Result<T, StoreError> {
        let cap = self.caps[key.pool.index()];
        let mut map = self.maps[key.pool.index()].lock().map_err(poisoned)?;
        if map.keys.len() >= cap
            && !map.keys.contains_key(key)
            && Self::make_room(&mut map, cap, now)
        {
            self.crowded
                .store(true, core::sync::atomic::Ordering::Relaxed);
        }
        map.next_id = map.next_id.wrapping_add(1) & !SETTLED;
        let id = map.next_id;
        let e = map.keys.entry(*key).or_default();
        e.rebase(now);
        e.written = e.written.max(now);
        let out = f(e, id);
        map.file(key, now, true);
        Ok(out)
    }

    /// Room for one more key in a full map: what has expired (a full sweep
    /// at most once a second), then the oldest fresh key while fresh keys
    /// hold their share or more, else the oldest grown one. True when a
    /// key that was still counting went.
    fn make_room(map: &mut Map, cap: usize, now: u64) -> bool {
        if now.saturating_sub(map.tidied) >= 1000 || now < map.tidied {
            map.tidied = now;
            map.sweep(now);
        }
        let share = fresh_share(cap);
        let mut running = false;
        while map.keys.len() >= cap {
            let from_fresh = map.fresh.len() >= share || map.grown.is_empty();
            let first = if from_fresh {
                map.fresh.first_key_value()
            } else {
                map.grown.first_key_value()
            };
            let Some((_, key)) = first.map(|(s, k)| (*s, *k)) else {
                break;
            };
            let Some(e) = map.keys.get_mut(&key) else {
                // Not in the map: only the order held it.
                if from_fresh {
                    map.fresh.pop_first();
                } else {
                    map.grown.pop_first();
                }
                continue;
            };
            e.rebase(now);
            let (live, grown, counting) = (
                e.keep_until > now,
                e.is_grown(key.kind(), now),
                e.running(now),
            );
            if !from_fresh && live && !grown {
                // Grew lighter with time: file it with the fresh ones, at
                // the same age.
                map.file(&key, now, false);
                continue;
            }
            running |= counting;
            map.drop_key(&key);
        }
        running
    }
}

impl ThrottleStore for MemoryThrottle {
    fn take(
        &self,
        key: &ThrottleKey,
        at: UnixTime,
        window: Duration,
        limit: u32,
    ) -> Result<Take, StoreError> {
        let (now, span) = (at.as_millis(), ms(window));
        self.write(key, now, |e, id| {
            e.places.retain(|&(t, _)| now.saturating_sub(t) < span);
            if e.places.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
                let settled = e.places.iter().filter(|p| p.1 & SETTLED != 0).count();
                return Take::Full {
                    settled: u32::try_from(settled).unwrap_or(u32::MAX),
                };
            }
            e.places.push((now, id));
            e.keep(now.saturating_add(span));
            Take::Place(Place(id))
        })
    }

    fn give_back(&self, key: &ThrottleKey, place: Place) -> Result<(), StoreError> {
        self.change(key, |e| {
            e.places.retain(|&(_, id)| id & !SETTLED != place.0);
        })
        .map(drop)
    }

    fn settle(&self, key: &ThrottleKey, place: Place) -> Result<(), StoreError> {
        self.change(key, |e| {
            if let Some(p) = e.places.iter_mut().find(|p| p.1 & !SETTLED == place.0) {
                p.1 |= SETTLED;
            }
        })
        .map(drop)
    }

    fn draw(&self, key: &ThrottleKey, at: UnixTime, every: Duration) -> Result<bool, StoreError> {
        let now = at.as_millis();
        self.write(key, now, |e, _| {
            if now < e.next_draw {
                return false;
            }
            e.next_draw = now.saturating_add(ms(every));
            let next = e.next_draw;
            e.keep(next);
            true
        })
    }

    fn refund(&self, key: &ThrottleKey, every: Duration) -> Result<(), StoreError> {
        self.change(key, |e| {
            e.next_draw = e.next_draw.saturating_sub(ms(every));
        })
        .map(drop)
    }

    fn pause(
        &self,
        key: &ThrottleKey,
        at: UnixTime,
        backoff: &Backoff,
    ) -> Result<UnixTime, StoreError> {
        let now = at.as_millis();
        self.write(key, now, |e, _| {
            if e.paused_until > now {
                return UnixTime::from_millis(e.paused_until);
            }
            let recent =
                e.strikes > 0 && now.saturating_sub(e.paused_until) < ms(backoff.forget_after);
            e.strikes = if recent {
                e.strikes.saturating_add(1)
            } else {
                1
            };
            e.paused_until = now.saturating_add(ms(backoff.after(e.strikes)));
            let keep = e.paused_until.saturating_add(ms(backoff.forget_after));
            e.keep(keep);
            UnixTime::from_millis(e.paused_until)
        })
    }

    fn paused_until(
        &self,
        key: &ThrottleKey,
        at: UnixTime,
    ) -> Result<Option<UnixTime>, StoreError> {
        let now = at.as_millis();
        Ok(self
            .read(key, now, |e| e.paused_until)?
            .filter(|&u| u > now)
            .map(UnixTime::from_millis))
    }

    fn mark(&self, key: &ThrottleKey, at: UnixTime, until: UnixTime) -> Result<(), StoreError> {
        let (now, until) = (at.as_millis(), until.as_millis());
        self.write(key, now, |e, _| {
            e.marked_until = e.marked_until.max(until);
            e.keep(until);
        })
    }

    fn remember(
        &self,
        key: &ThrottleKey,
        item: &[u8; 32],
        at: UnixTime,
        until: UnixTime,
        most: u32,
    ) -> Result<(), StoreError> {
        let (now, until) = (at.as_millis(), until.as_millis());
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        self.write(key, now, |e, _| {
            e.items.retain(|(_, u)| *u > now);
            if let Some(slot) = e.items.iter_mut().find(|(i, _)| i == item) {
                slot.1 = until;
            } else {
                e.items.push((*item, until));
            }
            while e.items.len() > most {
                if let Some(k) = (0..e.items.len()).min_by_key(|&k| e.items[k].1) {
                    e.items.swap_remove(k);
                }
            }
            e.keep(until);
        })
    }

    fn remembers(
        &self,
        key: &ThrottleKey,
        item: &[u8; 32],
        at: UnixTime,
    ) -> Result<bool, StoreError> {
        let now = at.as_millis();
        Ok(self
            .read(key, now, |e| {
                e.items.iter().any(|(i, u)| i == item && *u > now)
            })?
            .unwrap_or(false))
    }

    fn marked(&self, key: &ThrottleKey, at: UnixTime) -> Result<bool, StoreError> {
        let now = at.as_millis();
        Ok(self
            .read(key, now, |e| e.marked_until > now)?
            .unwrap_or(false))
    }

    fn clear(&self, key: &ThrottleKey) -> Result<(), StoreError> {
        let mut map = self.maps[key.pool.index()].lock().map_err(poisoned)?;
        map.drop_key(key);
        Ok(())
    }

    fn purge(&self, at: UnixTime) -> usize {
        let now = at.as_millis();
        Pool::ALL
            .iter()
            .map(|p| {
                self.maps[p.index()].lock().map_or(0, |mut m| {
                    let gone = m.sweep(now);
                    m.keys.shrink_to_fit();
                    gone
                })
            })
            .sum()
    }

    fn crowded(&self) -> bool {
        self.crowded
            .swap(false, core::sync::atomic::Ordering::Relaxed)
    }
}

// ------------------------------------------------------------- addresses

/// An address prefix, masked: family and length, then the bytes.
type Prefix = [u8; 17];

fn mask(family: u8, bytes: &[u8], bits: u32) -> Prefix {
    let mut p = [0u8; 17];
    p[0] = family;
    for (i, b) in bytes.iter().enumerate() {
        let start = u32::try_from(i).unwrap_or(u32::MAX).saturating_mul(8);
        let keep = bits.saturating_sub(start).min(8);
        let m = if keep == 0 { 0 } else { 0xffu8 << (8 - keep) };
        p[1 + i] = b & m;
    }
    p
}

/// The prefixes one address counts under.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Prefixes {
    /// IPv4 /32, IPv6 /64: one customer.
    near: Prefix,
    /// IPv6 /48: a customer's whole allocation. None for IPv4.
    wide: Option<Prefix>,
    /// IPv4 /24, IPv6 /48: where an owner signed in before (home addresses
    /// change within these).
    home: Prefix,
}

/// An IPv4 address carried in IPv6: mapped (`::ffff:a.b.c.d`) or behind
/// the well-known NAT64 prefix (`64:ff9b::/96`).
fn embedded_v4(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let o = v6.octets();
                return IpAddr::V4(core::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
            ip
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Whether `ip` can be a client's own address: never unspecified
/// (`0.0.0.0`, `::`) or loopback, which mean a proxy or no address at all.
fn usable(ip: IpAddr) -> bool {
    let ip = embedded_v4(ip);
    !ip.is_unspecified() && !ip.is_loopback()
}

pub(crate) fn prefixes(ip: IpAddr) -> Prefixes {
    match embedded_v4(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Prefixes {
                near: mask(4, &o, 32),
                wide: None,
                home: mask(4 | 0x80, &o, 24),
            }
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let wide = mask(6 | 0x40, &o, 48);
            Prefixes {
                near: mask(6, &o, 64),
                wide: Some(wide),
                home: mask(6 | 0x80, &o, 48),
            }
        }
    }
}

// ---------------------------------------------------------------- limits

/// Whose name a sign-in is for.
#[derive(Clone, Copy)]
pub(crate) enum Subject<'a> {
    Account(UserId),
    Unknown(&'a Identifier),
}

impl Subject<'_> {
    fn own_pool(self) -> Pool {
        match self {
            Self::Account(_) => Pool::Accounts,
            Self::Unknown(_) => Pool::Unknown,
        }
    }

    fn pair_pool(self) -> Pool {
        match self {
            Self::Account(_) => Pool::Pairs,
            Self::Unknown(_) => Pool::Unknown,
        }
    }
}

fn digest(
    keys: &GateKeys,
    kind: ThrottleKind,
    subject: Option<Subject<'_>>,
    rest: &[u8],
) -> [u8; 32] {
    let mut h = mac::Blake3Mac::new(&keys.throttle);
    h.update(&[kind as u8]);
    match subject {
        Some(Subject::Account(u)) => {
            h.update(b"a");
            h.update(&u.to_bytes());
        }
        Some(Subject::Unknown(id)) => {
            h.update(b"u");
            let s = id.as_str().as_bytes();
            h.update(&u64::try_from(s.len()).unwrap_or(u64::MAX).to_be_bytes());
            h.update(s);
        }
        None => {
            h.update(b"-");
        }
    }
    h.update(rest);
    h.finalize()
}

fn key(
    keys: &GateKeys,
    kind: ThrottleKind,
    pool: Pool,
    subject: Option<Subject<'_>>,
    rest: &[u8],
) -> ThrottleKey {
    ThrottleKey::new(kind, pool, digest(keys, kind, subject, rest))
}

/// One sign-in's places, to settle when its check is done.
#[must_use]
pub(crate) struct Ticket {
    places: Vec<(ThrottleKey, Place)>,
    drew: Option<(ThrottleKey, Duration)>,
    /// The pair's keys: cleared by a right password.
    pairs: Vec<ThrottleKey>,
    /// Per prefix: the mark that this address failed on this name, and the
    /// count of failures before it is set.
    failed: Vec<(ThrottleKey, ThrottleKey)>,
    /// The name's pressure mark, when the name is under pressure.
    pressure: Option<ThrottleKey>,
    /// The known browser this check runs under.
    device: Option<ThrottleKey>,
}

impl Ticket {
    fn empty() -> Self {
        Self {
            places: Vec::new(),
            drew: None,
            pairs: Vec::new(),
            failed: Vec::new(),
            pressure: None,
            device: None,
        }
    }
}

/// A remembered address: the account's list, the address's item in it, and
/// its allowance.
#[derive(Clone, Copy)]
struct Home {
    list: ThrottleKey,
    item: [u8; 32],
    budget: ThrottleKey,
}

/// The home keys for `subject` at `prefix`. Names without an account get
/// keys that never exist, so asking costs the same store call.
fn home(keys: &GateKeys, subject: Subject<'_>, prefix: &Prefix, password: [u8; 8]) -> Home {
    let mut h = mac::Blake3Mac::new(&keys.throttle);
    h.update(b"home");
    h.update(prefix);
    h.update(&password);
    Home {
        list: key(
            keys,
            ThrottleKind::KnownAddress,
            Pool::Homes,
            Some(subject),
            &[],
        ),
        item: h.finalize(),
        budget: key(
            keys,
            ThrottleKind::KnownBudget,
            Pool::Homes,
            Some(subject),
            prefix,
        ),
    }
}

/// Whether a code at sign-in may be checked.
pub(crate) enum CodeAdmission {
    Go(ThrottleKey, Place),
    /// The code step is locked for this account (or browser), or recovery
    /// codes have run out for now.
    Locked,
}

/// A watch on where sign-in requests come from: nearly all from one address
/// means the address is a proxy's, not the client's.
#[derive(Default)]
struct Watch {
    start: u64,
    total: u32,
    by: HashMap<Prefix, u32>,
    warned: bool,
}

const WATCH_WINDOW_MS: u64 = 15 * 60 * 1000;
const WATCH_MIN: u32 = 50;
const WATCH_KEYS: usize = 1024;

impl Watch {
    /// Count one request from `near`; true the first time in a window that
    /// it holds nine in ten of at least fifty.
    fn note(&mut self, near: Prefix, now: u64) -> bool {
        if now.saturating_sub(self.start) >= WATCH_WINDOW_MS || now < self.start {
            *self = Self {
                start: now,
                ..Self::default()
            };
        }
        self.total = self.total.saturating_add(1);
        let n = if let Some(n) = self.by.get_mut(&near) {
            *n = n.saturating_add(1);
            *n
        } else if self.by.len() < WATCH_KEYS {
            self.by.insert(near, 1);
            1
        } else {
            0
        };
        if self.warned || self.total < WATCH_MIN || u64::from(n) * 10 < u64::from(self.total) * 9 {
            return false;
        }
        self.warned = true;
        true
    }
}

/// The gate's sign-in limits.
pub(crate) struct Limits {
    pub(crate) store: std::sync::Arc<dyn ThrottleStore>,
    pub(crate) policy: ThrottlePolicy,
    pub(crate) trust: PeerTrust,
    watch: std::sync::Mutex<Watch>,
    /// `PeerTrust::Real` met a request without a usable address.
    no_address: core::sync::atomic::AtomicBool,
    /// When a full store was last reported, Unix ms.
    crowded_at: core::sync::atomic::AtomicU64,
}

/// Signals the limits raise, for the gate to report.
pub(crate) type Report<'a> = &'a dyn Fn(SignalKind, u8);

/// How one counted key ended in [`Limits::admit`].
enum Counted {
    Taken,
    /// Paused, or full: refused unless the address is remembered.
    Shut,
}

impl Limits {
    pub(crate) fn new(
        store: std::sync::Arc<dyn ThrottleStore>,
        policy: ThrottlePolicy,
        trust: PeerTrust,
    ) -> Self {
        Self {
            store,
            policy,
            trust,
            watch: std::sync::Mutex::default(),
            no_address: core::sync::atomic::AtomicBool::new(false),
            crowded_at: core::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The prefixes `peer` counts under, when it is a real client address.
    fn address(&self, peer: Option<IpAddr>) -> Option<Prefixes> {
        match self.trust {
            PeerTrust::Real => peer.filter(|ip| usable(*ip)).map(prefixes),
            PeerTrust::Unknown => None,
        }
    }

    /// The addresses `peer` counts as for the hash cap: its /64 (or IPv4
    /// address) and its IPv6 /48, `None` when it isn't a usable client
    /// address.
    pub(crate) fn near(&self, peer: Option<IpAddr>) -> (Option<[u8; 17]>, Option<[u8; 17]>) {
        self.address(peer)
            .map_or((None, None), |p| (Some(p.near), p.wide))
    }

    fn give_back_all(&self, places: &[(ThrottleKey, Place)]) {
        for (k, p) in places {
            let _ = self.store.give_back(k, *p);
        }
    }

    /// Signals about the setup and the store, before the decision.
    fn watch(&self, addr: Option<&Prefixes>, now: u64, report: Report<'_>) {
        use core::sync::atomic::Ordering::Relaxed;
        if self.store.crowded() {
            let last = self.crowded_at.load(Relaxed);
            if last == 0 || now.saturating_sub(last) >= ms(HOUR) || now < last {
                self.crowded_at.store(now.max(1), Relaxed);
                report(SignalKind::ThrottleFull, 90);
            }
        }
        if self.trust != PeerTrust::Real {
            return;
        }
        match addr {
            Some(a) => {
                let warn = self.watch.lock().is_ok_and(|mut w| w.note(a.near, now));
                if warn {
                    report(SignalKind::AddressShared, 90);
                }
            }
            None => {
                // Real, but no address, or one that is no client's own:
                // everybody shares one ration. Said once.
                if !self.no_address.swap(true, Relaxed) {
                    report(SignalKind::AddressesNotTrusted, 90);
                }
            }
        }
    }

    /// Decide whether a sign-in for `subject` may be checked, taking its
    /// places: `None` when it is refused unchecked. Store errors refuse it as
    /// unavailable (`Err`), with every place taken so far given back.
    #[allow(clippy::too_many_arguments)] // crate-private; each is one input of the decision
    pub(crate) fn admit(
        &self,
        keys: &GateKeys,
        subject: Subject<'_>,
        password: Option<[u8; 8]>,
        device: Option<Known>,
        peer: Option<IpAddr>,
        now: UnixTime,
        report: Report<'_>,
    ) -> Result<Option<Ticket>, StoreError> {
        let s = &*self.store;
        let p = &self.policy;
        let addr = self.address(peer);
        self.watch(addr.as_ref(), now.as_millis(), report);

        // A known browser: its own allowance, ahead of everything else.
        if let Some(d) = device {
            let k = key(
                keys,
                ThrottleKind::Device,
                subject.own_pool(),
                Some(subject),
                &d.id,
            );
            if s.paused_until(&k, now)?.is_none() {
                match s.take(&k, now, p.device.window, p.device.failures)? {
                    Take::Place(place) => {
                        let mut t = Ticket::empty();
                        t.places.push((k, place));
                        t.device = Some(k);
                        return Ok(Some(t));
                    }
                    Take::Full { settled } => {
                        if settled >= p.device.failures {
                            s.pause(&k, now, &p.pause)?;
                            report(SignalKind::DevicePaused, 70);
                        }
                    }
                }
            }
            // Paused or full: the browser signs in the normal way.
        }

        let mut t = Ticket::empty();
        let decided = self.decide(keys, subject, password, addr, now, report, &mut t);
        match decided {
            Ok(true) => Ok(Some(t)),
            Ok(false) => {
                self.give_back_all(&t.places);
                report(SignalKind::SignInThrottled, 50);
                Ok(None)
            }
            Err(e) => {
                self.give_back_all(&t.places);
                Err(e)
            }
        }
    }

    /// The address counts, then the name. True when the check may run;
    /// the places taken are in `t` either way.
    #[allow(clippy::too_many_arguments)] // crate-private; each is one input of the decision
    fn decide(
        &self,
        keys: &GateKeys,
        subject: Subject<'_>,
        password: Option<[u8; 8]>,
        addr: Option<Prefixes>,
        now: UnixTime,
        report: Report<'_>,
        t: &mut Ticket,
    ) -> Result<bool, StoreError> {
        let s = &*self.store;
        let p = &self.policy;
        let mut known: Option<Home> = None;
        let mut over_day = false;
        if let Some(a) = addr {
            // The remembered address: one store call, for names with and
            // without an account alike.
            let tag = password.unwrap_or([0; 8]);
            let h = home(keys, subject, &a.home, tag);
            let remembered = s.remembers(&h.list, &h.item, now)?;
            if remembered && password.is_some() && matches!(subject, Subject::Account(_)) {
                known = Some(h);
            }

            let pair_pool = subject.pair_pool();
            let pair = key(keys, ThrottleKind::Pair, pair_pool, Some(subject), &a.near);
            let mut counted: Vec<(ThrottleKey, Limit)> = vec![
                (
                    key(keys, ThrottleKind::Address, Pool::Addresses, None, &a.near),
                    p.address,
                ),
                (pair, p.pair),
            ];
            t.failed.push((
                key(
                    keys,
                    ThrottleKind::Failed,
                    pair_pool,
                    Some(subject),
                    &a.near,
                ),
                key(
                    keys,
                    ThrottleKind::Misses,
                    pair_pool,
                    Some(subject),
                    &a.near,
                ),
            ));
            if let Some(w) = a.wide {
                counted.insert(
                    1,
                    (
                        key(keys, ThrottleKind::AddressWide, Pool::Addresses, None, &w),
                        p.address_wide,
                    ),
                );
                counted.push((
                    key(keys, ThrottleKind::PairWide, pair_pool, Some(subject), &w),
                    p.pair_wide,
                ));
                t.failed.push((
                    key(keys, ThrottleKind::FailedWide, pair_pool, Some(subject), &w),
                    key(keys, ThrottleKind::MissesWide, pair_pool, Some(subject), &w),
                ));
            }

            let mut outcome = Counted::Taken;
            for (k, _) in &counted {
                if s.paused_until(k, now)?.is_some() {
                    outcome = Counted::Shut;
                    break;
                }
            }
            if matches!(outcome, Counted::Taken) {
                for (k, limit) in &counted {
                    match s.take(k, now, limit.window, limit.failures)? {
                        Take::Place(place) => {
                            t.places.push((*k, place));
                            if matches!(k.kind(), ThrottleKind::Pair | ThrottleKind::PairWide) {
                                t.pairs.push(*k);
                            }
                        }
                        Take::Full { settled } => {
                            // Only finished failures pause; checks still
                            // running (people signing in together) don't.
                            if settled >= limit.failures {
                                let pause = match k.kind() {
                                    ThrottleKind::Pair | ThrottleKind::PairWide => &p.pair_pause,
                                    _ => &p.pause,
                                };
                                s.pause(k, now, pause)?;
                                report(SignalKind::SourcePaused, 80);
                            }
                            outcome = Counted::Shut;
                            break;
                        }
                    }
                }
            }
            if matches!(outcome, Counted::Shut) {
                // A remembered address uses its own allowance past a pause
                // or a full count; anybody else is refused.
                self.give_back_all(&t.places);
                t.places.clear();
                t.pairs.clear();
                let Some(h) = known else {
                    return Ok(false);
                };
                let l = p.known_address;
                let Take::Place(place) = s.take(&h.budget, now, l.window, l.failures)? else {
                    return Ok(false);
                };
                t.places.push((h.budget, place));
                self.press_name(keys, subject, now, report, t)?;
                return Ok(true);
            }

            let day = key(
                keys,
                ThrottleKind::PairDay,
                pair_pool,
                Some(subject),
                &a.near,
            );
            match s.take(&day, now, p.pair_day.window, p.pair_day.failures)? {
                Take::Place(place) => t.places.push((day, place)),
                Take::Full { .. } => over_day = true,
            }
            t.pairs.push(day);
        }

        // The name: never a lock, a ration under pressure.
        let pressed = self.press_name(keys, subject, now, report, t)?;
        if !pressed && !over_day {
            return Ok(true);
        }
        if let Some(h) = known {
            let l = p.known_address;
            if let Take::Place(place) = s.take(&h.budget, now, l.window, l.failures)? {
                t.places.push((h.budget, place));
                return Ok(true);
            }
        }
        let (bucket, every) = if over_day {
            (ThrottleKind::Slow, p.slow_every)
        } else if t.failed.is_empty() {
            (ThrottleKind::Single, p.clean_every)
        } else {
            let mut dirty = false;
            for (m, _) in &t.failed {
                dirty = dirty || s.marked(m, now)?;
            }
            if dirty {
                (ThrottleKind::Dirty, p.dirty_every)
            } else {
                (ThrottleKind::Clean, p.clean_every)
            }
        };
        let bucket = key(keys, bucket, subject.own_pool(), Some(subject), &[]);
        if !s.draw(&bucket, now, every)? {
            return Ok(false);
        }
        t.drew = Some((bucket, every));
        Ok(true)
    }

    /// Count the try on the name. True when the name is under pressure
    /// (and the try needs a ration or an allowance); the pressure mark is
    /// then in `t`.
    fn press_name(
        &self,
        keys: &GateKeys,
        subject: Subject<'_>,
        now: UnixTime,
        report: Report<'_>,
        t: &mut Ticket,
    ) -> Result<bool, StoreError> {
        let s = &*self.store;
        let p = &self.policy;
        let own = subject.own_pool();
        let pressure = key(keys, ThrottleKind::Pressure, own, Some(subject), &[]);
        if !s.marked(&pressure, now)? {
            let name = key(keys, ThrottleKind::Name, own, Some(subject), &[]);
            match s.take(&name, now, p.pressure.window, p.pressure.failures)? {
                Take::Place(place) => {
                    t.places.push((name, place));
                    return Ok(false);
                }
                Take::Full { .. } => {
                    s.mark(&pressure, now, now + p.pressure.window)?;
                    report(SignalKind::NameUnderPressure, 80);
                }
            }
        }
        t.pressure = Some(pressure);
        Ok(true)
    }

    /// The check was wrong: the places stay as failures, the address counts
    /// as having failed on this name from its
    /// [`failed_after`](ThrottlePolicy::failed_after)th failure, and the
    /// name's pressure goes on.
    pub(crate) fn failed(&self, t: Ticket, now: UnixTime) {
        let s = &*self.store;
        let p = &self.policy;
        for (k, place) in &t.places {
            let _ = s.settle(k, *place);
        }
        let until = now + p.remember_failure;
        let before = p.failed_after.saturating_sub(1);
        for (mark, misses) in &t.failed {
            if before == 0
                || matches!(
                    s.take(misses, now, p.remember_failure, before),
                    Ok(Take::Full { .. })
                )
            {
                let _ = s.mark(mark, now, until);
            }
        }
        if let Some(pr) = &t.pressure {
            let _ = s.mark(pr, now, now + p.pressure.window);
        }
    }

    /// The check was right: every place and draw goes back, and the pair
    /// and the browser are cleared. The address's count across names is
    /// never cleared, only this sign-in's own place in it.
    pub(crate) fn succeeded(&self, t: Ticket) {
        let s = &*self.store;
        self.give_back_all(&t.places);
        if let Some((b, every)) = &t.drew {
            let _ = s.refund(b, *every);
        }
        let marks = t.failed.iter().flat_map(|(m, c)| [m, c]);
        for k in t.pairs.iter().chain(marks).chain(&t.device) {
            let _ = s.clear(k);
        }
    }

    /// The check was right but the account may not sign in (a ban): give
    /// back, and change nothing else.
    pub(crate) fn release(&self, t: Ticket) {
        self.give_back_all(&t.places);
        if let Some((b, every)) = &t.drew {
            let _ = self.store.refund(b, *every);
        }
    }

    /// Remember `peer` for `user`, tied to the current password: after a
    /// complete sign-in (every factor), or a password change.
    pub(crate) fn remember(
        &self,
        keys: &GateKeys,
        user: UserId,
        password: [u8; 8],
        peer: Option<IpAddr>,
        now: UnixTime,
    ) {
        if let Some(a) = self.address(peer) {
            let h = home(keys, Subject::Account(user), &a.home, password);
            let p = &self.policy;
            let _ = self.store.remember(
                &h.list,
                &h.item,
                now,
                now + p.remember_address,
                p.known_addresses,
            );
        }
    }

    /// Forget every address `user` signed in from.
    pub(crate) fn forget(&self, keys: &GateKeys, user: UserId) -> Result<(), StoreError> {
        let subject = Some(Subject::Account(user));
        self.store.clear(&key(
            keys,
            ThrottleKind::KnownAddress,
            Pool::Homes,
            subject,
            &[],
        ))
    }

    /// Decide whether a code at sign-in may be checked. Authenticator codes
    /// count per account, with one count of their own for all the account's
    /// known browsers; when wrong codes fill a count the code step locks for
    /// it, doubling.
    /// Recovery codes have a count of their own and never lock.
    pub(crate) fn admit_code(
        &self,
        keys: &GateKeys,
        user: UserId,
        device: Option<Known>,
        recovery: bool,
        now: UnixTime,
        report: Report<'_>,
    ) -> Result<CodeAdmission, StoreError> {
        let s = &*self.store;
        let p = &self.policy;
        let subject = Some(Subject::Account(user));
        if recovery {
            let k = key(keys, ThrottleKind::Recovery, Pool::Codes, subject, &[]);
            return Ok(
                match s.take(&k, now, p.recovery.window, p.recovery.failures)? {
                    Take::Place(place) => CodeAdmission::Go(k, place),
                    Take::Full { .. } => {
                        report(SignalKind::CodeStepLocked, 95);
                        CodeAdmission::Locked
                    }
                },
            );
        }
        // The account's known browsers share one count of their own,
        // however many cookies there are.
        let k = match device {
            Some(_) => key(keys, ThrottleKind::Codes, Pool::Codes, subject, b"known"),
            None => key(keys, ThrottleKind::Codes, Pool::Codes, subject, &[]),
        };
        if s.paused_until(&k, now)?.is_some() {
            return Ok(CodeAdmission::Locked);
        }
        match s.take(&k, now, p.codes.window, p.codes.failures)? {
            Take::Place(place) => Ok(CodeAdmission::Go(k, place)),
            Take::Full { settled } => {
                if settled >= p.codes.failures {
                    s.pause(&k, now, &p.codes_pause)?;
                    report(SignalKind::CodeStepLocked, 95);
                }
                Ok(CodeAdmission::Locked)
            }
        }
    }

    /// A place for a passkey proof of `user`, or `None` past `limit` in
    /// `window`. Give it back for a right proof, settle it for a wrong one.
    pub(crate) fn admit_action(
        &self,
        keys: &GateKeys,
        user: UserId,
        window: Duration,
        limit: u32,
        now: UnixTime,
    ) -> Result<Option<(ThrottleKey, Place)>, StoreError> {
        let k = key(
            keys,
            ThrottleKind::ActionProofs,
            Pool::Accounts,
            Some(Subject::Account(user)),
            &[],
        );
        self.take_place(&k, window, limit, now)
    }

    /// A place for a password confirmation in one session of `user`, or
    /// `None` past `limit` wrong ones in `window` (the session's longest
    /// life). Give it back unless the password was wrong.
    pub(crate) fn admit_confirm(
        &self,
        keys: &GateKeys,
        user: UserId,
        session: &[u8],
        window: Duration,
        limit: u32,
        now: UnixTime,
    ) -> Result<Option<(ThrottleKey, Place)>, StoreError> {
        let k = key(
            keys,
            ThrottleKind::SessionConfirms,
            Pool::Codes,
            Some(Subject::Account(user)),
            session,
        );
        self.take_place(&k, window, limit, now)
    }

    /// A place for a code on the code ticket `id`, or `None` past `limit`
    /// in `window`.
    pub(crate) fn admit_ticket(
        &self,
        keys: &GateKeys,
        user: UserId,
        id: &[u8; 16],
        window: Duration,
        limit: u32,
        now: UnixTime,
    ) -> Result<Option<(ThrottleKey, Place)>, StoreError> {
        let k = key(
            keys,
            ThrottleKind::TicketCodes,
            Pool::Tickets,
            Some(Subject::Account(user)),
            id,
        );
        self.take_place(&k, window, limit, now)
    }

    /// A place for a password confirmation of `user` across its sessions,
    /// or `None` past `limit` in `window`. Settle it once the password was
    /// judged, right or wrong; give it back otherwise.
    pub(crate) fn admit_account_confirm(
        &self,
        keys: &GateKeys,
        user: UserId,
        window: Duration,
        limit: u32,
        now: UnixTime,
    ) -> Result<Option<(ThrottleKey, Place)>, StoreError> {
        let k = key(
            keys,
            ThrottleKind::Confirms,
            Pool::Accounts,
            Some(Subject::Account(user)),
            &[],
        );
        self.take_place(&k, window, limit, now)
    }

    fn take_place(
        &self,
        k: &ThrottleKey,
        window: Duration,
        limit: u32,
        now: UnixTime,
    ) -> Result<Option<(ThrottleKey, Place)>, StoreError> {
        Ok(match self.store.take(k, now, window, limit)? {
            Take::Place(place) => Some((*k, place)),
            Take::Full { .. } => None,
        })
    }

    /// A wrong answer: its place stays.
    pub(crate) fn settle(&self, k: &ThrottleKey, place: Place) {
        let _ = self.store.settle(k, place);
    }

    /// A right code gives its place back.
    pub(crate) fn code_right(&self, k: &ThrottleKey, place: Place) {
        let _ = self.store.give_back(k, place);
    }

    /// A wrong code: its place stays as a failure. Returns whether this is
    /// the account's third wrong code in the hour and nobody was told yet:
    /// somebody has the password, or the owner mistypes again and again.
    pub(crate) fn code_wrong(
        &self,
        keys: &GateKeys,
        user: UserId,
        k: &ThrottleKey,
        place: Place,
        now: UnixTime,
    ) -> bool {
        let s = &*self.store;
        let _ = s.settle(k, place);
        let hour = Duration::from_secs(3_600);
        let w = key(
            keys,
            ThrottleKind::WrongCodes,
            Pool::Codes,
            Some(Subject::Account(user)),
            &[],
        );
        let third = matches!(s.take(&w, now, hour, WARN_AFTER - 1), Ok(Take::Full { .. }));
        if !third || s.marked(&w, now).unwrap_or(true) {
            return false;
        }
        let _ = s.mark(&w, now, now + hour);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(n: u8, pool: Pool) -> ThrottleKey {
        ThrottleKey::new(ThrottleKind::Pair, pool, [n; 32])
    }

    #[test]
    fn places_are_counted_and_given_back() {
        let s = MemoryThrottle::new();
        let t = UnixTime::from_secs(1_000);
        let w = Duration::from_secs(60);
        let a = s
            .take(&k(1, Pool::Pairs), t, w, 2)
            .unwrap()
            .place()
            .unwrap();
        let _b = s
            .take(&k(1, Pool::Pairs), t, w, 2)
            .unwrap()
            .place()
            .unwrap();
        assert!(
            s.take(&k(1, Pool::Pairs), t, w, 2)
                .unwrap()
                .place()
                .is_none()
        );
        s.give_back(&k(1, Pool::Pairs), a).unwrap();
        assert!(
            s.take(&k(1, Pool::Pairs), t, w, 2)
                .unwrap()
                .place()
                .is_some()
        );
        assert!(
            s.take(&k(1, Pool::Pairs), t, w, 2)
                .unwrap()
                .place()
                .is_none()
        );
        // The window passes.
        assert!(
            s.take(&k(1, Pool::Pairs), t + w, w, 2)
                .unwrap()
                .place()
                .is_some()
        );
    }

    #[test]
    fn pauses_double_and_are_forgotten() {
        let s = MemoryThrottle::new();
        let b = Backoff {
            first: Duration::from_secs(10),
            most: Duration::from_secs(35),
            forget_after: Duration::from_secs(100),
        };
        let key = k(1, Pool::Addresses);
        let t = UnixTime::from_secs(1_000);
        assert_eq!(s.pause(&key, t, &b).unwrap(), t + Duration::from_secs(10));
        // A pause still running is not stacked.
        assert_eq!(s.pause(&key, t, &b).unwrap(), t + Duration::from_secs(10));
        let t = t + Duration::from_secs(10);
        assert_eq!(s.pause(&key, t, &b).unwrap(), t + Duration::from_secs(20));
        let t = t + Duration::from_secs(20);
        assert_eq!(s.pause(&key, t, &b).unwrap(), t + Duration::from_secs(35));
        // A long quiet gap: the first pause again.
        let t = t + Duration::from_secs(35 + 100);
        assert_eq!(s.pause(&key, t, &b).unwrap(), t + Duration::from_secs(10));
    }

    #[test]
    fn buckets_hold_one_draw() {
        let s = MemoryThrottle::new();
        let key = k(1, Pool::Accounts);
        let t = UnixTime::from_secs(1_000);
        let every = Duration::from_secs(30);
        assert!(s.draw(&key, t, every).unwrap());
        assert!(!s.draw(&key, t + Duration::from_secs(29), every).unwrap());
        s.refund(&key, every).unwrap();
        assert!(s.draw(&key, t + Duration::from_secs(29), every).unwrap());
        assert!(s.draw(&key, t + Duration::from_secs(60), every).unwrap());
    }

    /// A key from a number, for pools larger than 256 keys.
    fn kn(n: u32, pool: Pool) -> ThrottleKey {
        let mut d = [0; 32];
        d[..4].copy_from_slice(&n.to_be_bytes());
        ThrottleKey::new(ThrottleKind::Pair, pool, d)
    }

    impl MemoryThrottle {
        /// Held now, without counting as a look.
        fn has(&self, key: &ThrottleKey) -> bool {
            self.maps[key.pool.index()]
                .lock()
                .is_ok_and(|m| m.keys.contains_key(key))
        }
    }

    const MIN15: Duration = Duration::from_secs(900);

    /// `n` places on `key` at `t`.
    fn grow(s: &MemoryThrottle, key: &ThrottleKey, t: UnixTime, n: u32) {
        for _ in 0..n {
            s.take(key, t, MIN15, 100).unwrap();
        }
    }

    #[test]
    fn small_bounds_are_raised() {
        let s = MemoryThrottle::with_caps(3, 3, 3, 3).cap(Pool::Codes, 1);
        let t = UnixTime::from_secs(1_000);
        for n in 0..100 {
            grow(&s, &kn(n, Pool::Accounts), t, 1);
            grow(&s, &kn(n, Pool::Codes), t, 1);
        }
        assert_eq!(s.len(Pool::Accounts), THROTTLE_LEAST_KEYS);
        assert_eq!(s.len(Pool::Codes), THROTTLE_LEAST_KEYS);
    }

    #[test]
    fn one_time_keys_stay_in_their_share() {
        let s = MemoryThrottle::with_caps(64, 64, 64, 64);
        let t = UnixTime::from_secs(1_000);
        let grown: Vec<_> = (0..48).map(|n| kn(n, Pool::Pairs)).collect();
        for k in &grown {
            grow(&s, k, t, 2);
        }
        for n in 1_000..11_000 {
            grow(&s, &kn(n, Pool::Pairs), t, 1);
        }
        assert!(grown.iter().all(|k| s.has(k)), "every grown count stays");
        assert_eq!(s.len(Pool::Pairs), 64);
    }

    /// One try writes several keys into one pool (a pair's counts). In a
    /// pool full of larger counts they are the smallest, and must not push
    /// each other out.
    #[test]
    fn one_tries_keys_never_push_each_other_out() {
        for filler in [1u32, 2, 3, 9] {
            let s = MemoryThrottle::with_caps(64, 64, 64, 64);
            let t = UnixTime::from_secs(1_000);
            for n in 0..64 {
                grow(&s, &kn(n, Pool::Pairs), t, filler);
            }
            let (a, b, c) = (
                kn(500, Pool::Pairs),
                kn(501, Pool::Pairs),
                kn(502, Pool::Pairs),
            );
            let mut got = (0, 0, 0);
            for _ in 0..100 {
                got.0 += u32::from(s.take(&a, t, MIN15, 10).unwrap().place().is_some());
                got.1 += u32::from(s.take(&b, t, MIN15, 3).unwrap().place().is_some());
                got.2 += u32::from(s.take(&c, t, MIN15, 5).unwrap().place().is_some());
            }
            assert_eq!(got, (10, 3, 5), "fillers of {filler}");
        }
    }

    /// A grown count stays through at least two writes for each key of the
    /// grown part after its last write.
    #[test]
    fn a_grown_count_stays_through_most_of_the_pool() {
        let cap = 64;
        let s = MemoryThrottle::with_caps(cap, cap, cap, cap);
        let t = UnixTime::from_secs(1_000);
        for n in 0..64 {
            grow(&s, &kn(n, Pool::Pairs), t, 2);
        }
        let victim = kn(9_999, Pool::Pairs);
        grow(&s, &victim, t, 4);
        let mut writes = 0;
        let mut n = 10_000;
        while s.has(&victim) {
            grow(&s, &kn(n, Pool::Pairs), t, 2);
            writes += 2;
            n += 1;
        }
        let least = 2 * (cap - fresh_share(cap));
        assert!(writes >= least, "{writes} writes, at least {least}");
    }

    /// A count that is only looked at (a pause, a name's pressure) stays
    /// while tries keep looking at it.
    #[test]
    fn a_look_keeps_a_count() {
        let s = MemoryThrottle::with_caps(64, 64, 64, 64);
        let t = UnixTime::from_secs(1_000);
        let b = Backoff {
            first: MIN15,
            most: MIN15,
            forget_after: MIN15,
        };
        let paused = kn(1, Pool::Accounts);
        s.pause(&paused, t, &b).unwrap();
        for n in 10..10_000 {
            grow(&s, &kn(n, Pool::Accounts), t, 2);
            if n % 20 == 0 {
                assert!(s.paused_until(&paused, t).unwrap().is_some(), "at {n}");
            }
        }
    }

    #[test]
    fn expired_keys_go_first() {
        let s = MemoryThrottle::with_caps(64, 64, 64, 64);
        let t = UnixTime::from_secs(1_000);
        let short = Duration::from_secs(1);
        for n in 0..63 {
            for _ in 0..3 {
                s.take(&kn(n, Pool::Pairs), t, short, 100).unwrap();
            }
        }
        let one = kn(500, Pool::Pairs);
        grow(&s, &one, t, 1);
        let later = t + Duration::from_secs(5);
        grow(&s, &kn(501, Pool::Pairs), later, 1);
        assert!(s.has(&one), "the expired counts went, not the live one");
        assert_eq!(s.len(Pool::Pairs), 2);
    }

    #[test]
    fn a_running_count_that_goes_is_said_once() {
        let s = MemoryThrottle::with_caps(64, 64, 64, 64);
        let t = UnixTime::from_secs(1_000);
        for n in 0..64 {
            grow(&s, &kn(n, Pool::Accounts), t, 2);
        }
        let _ = s.crowded();
        grow(&s, &kn(1_000, Pool::Accounts), t, 1);
        assert!(s.crowded(), "a running count went");
        assert!(!s.crowded(), "said once");
    }

    /// The pool's order against a plain version of the rule that looks at
    /// every key for every decision, over random writes, looks and pauses.
    /// The plain version reads entries from a second store that never
    /// fills, and drops there what it drops.
    #[test]
    fn the_order_agrees_with_a_plain_version() {
        let mut seed = [0u8; 8];
        crate::rand::fill(&mut seed).unwrap();
        let mut x = u64::from_le_bytes(seed) | 1;
        let mut next = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let b = Backoff {
            first: Duration::from_secs(2),
            most: Duration::from_secs(8),
            forget_after: Duration::from_secs(10),
        };
        for round in 0..40 {
            let cap = [32usize, 33, 40, 64, 100][round % 5];
            let real = MemoryThrottle::with_caps(cap, cap, cap, cap);
            let big = MemoryThrottle::with_caps(1 << 20, 1 << 20, 1 << 20, 1 << 20);
            let mut plain: HashMap<ThrottleKey, (u64, bool)> = HashMap::new();
            let (mut seq, mut tidied, mut t) = (0u64, 0u64, 1_000_000u64);
            let entry_now = |key: &ThrottleKey, now: u64| -> (bool, bool) {
                let mut m = big.maps[Pool::Pairs.index()].lock().unwrap();
                let e = m.keys.get_mut(key).unwrap();
                e.rebase(now);
                (e.keep_until > now, e.is_grown(key.kind(), now))
            };
            for _ in 0..4_000 {
                if next(8) == 0 {
                    t += next(4_000);
                }
                let key = kn(u32::try_from(next(3 * cap as u64)).unwrap(), Pool::Pairs);
                let at = UnixTime::from_millis(t);
                let op = next(10);
                let writes = op != 7 && op != 8;
                // The plain version makes room first, the slow way.
                if writes && !plain.contains_key(&key) && plain.len() >= cap {
                    if t.saturating_sub(tidied) >= 1000 || t < tidied {
                        tidied = t;
                        let gone: Vec<ThrottleKey> = plain
                            .keys()
                            .filter(|k| !entry_now(k, t).0)
                            .copied()
                            .collect();
                        for k in gone {
                            plain.remove(&k);
                            big.clear(&k).unwrap();
                        }
                    }
                    let share = fresh_share(cap);
                    while plain.len() >= cap {
                        let fresh = plain.values().filter(|v| !v.1).count();
                        let from_fresh = fresh >= share || fresh == plain.len();
                        let (&k, _) = plain
                            .iter()
                            .filter(|(_, v)| v.1 != from_fresh)
                            .min_by_key(|(_, v)| v.0)
                            .unwrap();
                        let (live, grown) = entry_now(&k, t);
                        if !from_fresh && live && !grown {
                            plain.get_mut(&k).unwrap().1 = false;
                            continue;
                        }
                        plain.remove(&k);
                        big.clear(&k).unwrap();
                    }
                }
                let window = Duration::from_millis(500 + next(5_000));
                for store in [&real, &big] {
                    match op {
                        7 | 8 => {
                            let _ = store.paused_until(&key, at).unwrap();
                        }
                        9 => {
                            let _ = store.pause(&key, at, &b).unwrap();
                        }
                        _ => {
                            let _ = store.take(&key, at, window, 4).unwrap();
                        }
                    }
                }
                if writes || plain.contains_key(&key) {
                    seq += 1;
                    let grown = entry_now(&key, t).1;
                    plain.insert(key, (seq, grown));
                }
                let m = real.maps[Pool::Pairs.index()].lock().unwrap();
                assert_eq!(m.keys.len(), plain.len(), "round {round}: same keys");
                for (k, e) in &m.keys {
                    assert_eq!(plain.get(k), Some(&(e.seq, e.grown)), "round {round}");
                    let filed = if e.grown { &m.grown } else { &m.fresh };
                    assert_eq!(filed.get(&e.seq), Some(k), "filed where it says");
                }
                assert_eq!(m.keys.len(), m.fresh.len() + m.grown.len());
            }
        }
    }

    #[test]
    fn a_clock_step_back_keeps_what_was_left() {
        let s = MemoryThrottle::new();
        let t = UnixTime::from_secs(1_000_000);
        let ahead = t + Duration::from_secs(365 * 86_400);
        let w = Duration::from_secs(900);
        let b = Backoff {
            first: w,
            most: w,
            forget_after: w,
        };
        s.pause(&k(1, Pool::Pairs), ahead, &b).unwrap();
        s.mark(&k(2, Pool::Pairs), ahead, ahead + w).unwrap();
        s.take(&k(3, Pool::Pairs), ahead, w, 1).unwrap();
        // Back to the right time: each keeps what it had left, no more.
        assert_eq!(s.paused_until(&k(1, Pool::Pairs), t).unwrap(), Some(t + w));
        assert!(s.marked(&k(2, Pool::Pairs), t).unwrap());
        assert!(
            s.take(&k(3, Pool::Pairs), t, w, 1)
                .unwrap()
                .place()
                .is_none()
        );
        let later = t + w + Duration::from_secs(1);
        assert!(s.paused_until(&k(1, Pool::Pairs), later).unwrap().is_none());
        assert!(!s.marked(&k(2, Pool::Pairs), later).unwrap());
        assert!(
            s.take(&k(3, Pool::Pairs), later, w, 1)
                .unwrap()
                .place()
                .is_some()
        );
        // Within a minute is the same clock.
        s.mark(&k(4, Pool::Pairs), t + Duration::from_secs(30), t + w)
            .unwrap();
        assert!(s.marked(&k(4, Pool::Pairs), t).unwrap());
    }

    #[test]
    fn settled_places_are_counted_apart() {
        let s = MemoryThrottle::new();
        let t = UnixTime::from_secs(1_000);
        let w = Duration::from_secs(60);
        let key = k(1, Pool::Pairs);
        let a = s.take(&key, t, w, 2).unwrap().place().unwrap();
        let _b = s.take(&key, t, w, 2).unwrap().place().unwrap();
        assert_eq!(s.take(&key, t, w, 2).unwrap(), Take::Full { settled: 0 });
        s.settle(&key, a).unwrap();
        assert_eq!(s.take(&key, t, w, 2).unwrap(), Take::Full { settled: 1 });
        // A settled place can still be given back by its id.
        s.give_back(&key, a).unwrap();
        assert!(s.take(&key, t, w, 2).unwrap().place().is_some());
    }

    #[test]
    fn nat64_and_mapped_addresses_count_as_their_ipv4() {
        let v4 = prefixes("203.0.113.66".parse().unwrap());
        let nat64 = prefixes("64:ff9b::cb00:7142".parse().unwrap());
        let other = prefixes("64:ff9b::c633:6401".parse().unwrap());
        assert_eq!(v4.near, nat64.near);
        assert!(nat64.wide.is_none());
        assert_ne!(nat64.near, other.near);
        assert!(!usable("0.0.0.0".parse().unwrap()));
        assert!(!usable("::".parse().unwrap()));
        assert!(!usable("127.0.0.1".parse().unwrap()));
        assert!(!usable("::1".parse().unwrap()));
        assert!(!usable("::ffff:127.0.0.1".parse().unwrap()));
        assert!(usable("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn ipv6_counts_by_64_and_48() {
        let a = prefixes("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = prefixes("2001:db8:1:2:bbbb::9".parse().unwrap());
        let c = prefixes("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(a.near, b.near, "same /64");
        assert_ne!(a.near, c.near, "another /64");
        assert_eq!(a.wide, c.wide, "same /48");
        let v4 = prefixes("192.0.2.7".parse().unwrap());
        let mapped = prefixes("::ffff:192.0.2.7".parse().unwrap());
        assert_eq!(v4.near, mapped.near);
        assert!(v4.wide.is_none());
        let other = prefixes("192.0.2.8".parse().unwrap());
        assert_ne!(v4.near, other.near);
        assert_eq!(v4.home, other.home, "same /24 for addresses that signed in");
    }

    #[test]
    fn the_watch_warns_once_when_one_address_has_nearly_all() {
        let mut w = Watch::default();
        let one = prefixes("192.0.2.1".parse().unwrap()).near;
        let other = prefixes("192.0.2.2".parse().unwrap()).near;
        let mut warned = 0;
        for i in 0..200u64 {
            let from = if i % 20 == 0 { other } else { one };
            warned += u32::from(w.note(from, 1_000 + i));
        }
        assert_eq!(warned, 1);
        let mut w = Watch::default();
        for i in 0..200u64 {
            let from = if i % 2 == 0 { other } else { one };
            assert!(!w.note(from, 1_000 + i));
        }
    }

    /// The order and the map say the same after many threads, late and
    /// jumping clocks, sweeps and full pools.
    #[test]
    fn the_order_and_the_map_agree_after_many_threads() {
        let s = MemoryThrottle::with_caps(300, 300, 300, 300);
        let tick = core::sync::atomic::AtomicU64::new(100_000_000);
        std::thread::scope(|sc| {
            for th in 0..12u64 {
                let (s, tick) = (&s, &tick);
                sc.spawn(move || {
                    let mut r = th + 1;
                    let mut held = None;
                    for i in 0..40_000u64 {
                        r ^= r << 13;
                        r ^= r >> 7;
                        r ^= r << 17;
                        let t = tick.fetch_add(3, core::sync::atomic::Ordering::Relaxed);
                        let t = UnixTime::from_millis(match (r >> 40) & 63 {
                            0 => t - 90_000_000,
                            1 => t + 120_000,
                            x => t - x,
                        });
                        let key = kn(u32::try_from(r % 900).unwrap(), Pool::Pairs);
                        let d = Duration::from_millis(r % 9_000);
                        match (r >> 20) & 15 {
                            0..=5 => {
                                held = s.take(&key, t, d, 5).unwrap().place().map(|p| (key, p))
                            }
                            6 => drop(s.pause(&key, t, &ThrottlePolicy::default().pause)),
                            7 => drop(s.paused_until(&key, t)),
                            8 => s.mark(&key, t, t + d).unwrap(),
                            9 => drop(s.marked(&key, t)),
                            10 => drop(s.draw(&key, t, d)),
                            11 => s.refund(&key, d).unwrap(),
                            12 => s.clear(&key).unwrap(),
                            13 => {
                                if i % 500 == 0 {
                                    s.purge(t);
                                }
                            }
                            14 => {
                                if let Some((k, p)) = held.take() {
                                    s.give_back(&k, p).unwrap();
                                }
                            }
                            _ => s.remember(&key, &[7; 32], t, t + d, 3).unwrap(),
                        }
                        if i % 1_000 == 0 {
                            let m = s.maps[Pool::Pairs.index()].lock().unwrap();
                            assert_eq!(m.fresh.len() + m.grown.len(), m.keys.len());
                            for (k, e) in &m.keys {
                                let o = if e.grown { &m.grown } else { &m.fresh };
                                assert_eq!(o.get(&e.seq), Some(k));
                            }
                        }
                    }
                });
            }
        });
    }
}

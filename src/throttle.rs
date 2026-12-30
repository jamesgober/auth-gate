//! Sign-in limits: by account name, by address, and by known browser.
//!
//! Guessing stays expensive, and nobody can shut a person out of their own
//! account by typing wrong passwords for it. Every limit counts a place
//! before the password is checked, and a right password gives its places
//! back.
//!
//! - **One address and one name** (strict): a few failures pause that pair.
//!   The pause doubles while it keeps happening, up to a day.
//! - **One address across all names** (strict): many failures pause the
//!   address. A right password from it gives back its own place, never the
//!   others', so signing in to an account of one's own doesn't reset it.
//! - **The name alone** (never a lock): past a number of failures the name
//!   is under pressure, and checks are rationed. Addresses that haven't
//!   failed on this name draw from their own share ahead of those that have,
//!   and addresses that signed in to it before skip the ration.
//! - **A known browser** (one that signed in to the account before, shown by
//!   its cookie) skips all of that and has a small allowance of its own. Past
//!   it, the browser signs in the normal way.
//!
//! The address limits only work when the program says the address is real,
//! with [`PeerTrust::Real`]. Raw addresses and names are never stored: every
//! key is a keyed digest.

use core::{fmt, net::IpAddr, time::Duration};
use std::collections::HashMap;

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
    /// The address is the client's own. Every limit is on.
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
    /// How long an address or a pair is paused when it goes past its limit.
    /// Default 15 minutes, doubling up to a day, forgotten after a day.
    pub pause: Backoff,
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
    /// How long an address counts as having failed on a name. Default a day.
    pub remember_failure: Duration,
    /// How long an address that completed a sign-in to an account (an IPv4
    /// /24 or an IPv6 /48) is remembered for it. Default 90 days. A password
    /// change forgets them all.
    pub remember_address: Duration,
    /// How many addresses each account remembers; the oldest goes first.
    /// Default 5.
    pub known_addresses: u32,
    /// Under pressure, a remembered address skips the ration for this many
    /// failures, then waits with the others (a mobile network or an office
    /// puts strangers behind the same address). Default 5 in 15 minutes.
    pub known_address: Limit,
    /// Failures one known browser may have on its account before it signs
    /// in the normal way. Default 5 in 15 minutes, paused like an address.
    pub device: Limit,
    /// Wrong authenticator codes at sign-in, per account (or per known
    /// browser, which has its own). Default 10 in an hour.
    pub codes: Limit,
    /// How long the code step stays locked past [`codes`](Self::codes).
    /// Default an hour, doubling up to a day. Recovery codes and passkeys
    /// still work meanwhile.
    pub codes_pause: Backoff,
    /// Recovery codes tried per account. Default 10 in an hour.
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
            pause,
            pressure: Limit::new(20, 15 * MINUTE),
            clean_every: Duration::from_secs(30),
            dirty_every: 2 * MINUTE,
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
            recovery: Limit::new(10, HOUR),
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
    /// One remembered address's allowance under pressure (places).
    KnownBudget,
    /// One known browser's failures (places, pause).
    Device,
    /// Wrong codes at sign-in (places, pause).
    Codes,
    /// Recovery codes tried (places).
    Recovery,
}

/// Which bounded map a key lives in, so keys that anybody can make up never
/// push out the ones that protect real accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pool {
    /// A real account's own keys (its name, rations, browsers, codes, and
    /// the addresses that signed in to it).
    Accounts,
    /// Pairs of a real account and an address.
    Pairs,
    /// Everything about names that have no account.
    Unknown,
    /// Addresses across every name.
    Addresses,
}

impl Pool {
    const ALL: [Self; 4] = [Self::Accounts, Self::Pairs, Self::Unknown, Self::Addresses];

    const fn index(self) -> usize {
        match self {
            Self::Accounts => 0,
            Self::Pairs => 1,
            Self::Unknown => 2,
            Self::Addresses => 3,
        }
    }
}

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

/// A place taken in a key's count, to give back when the check was right.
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

// ----------------------------------------------------------------- store

/// Where sign-in limits are counted. Every method is atomic for its key.
/// Multi-node programs pass one shared store, or each node counts on its
/// own and every limit is multiplied by the number of nodes.
///
/// A store keeps four kinds of state per key: places (counted within a
/// window, each given back by id), a bucket (one draw per interval), a
/// pause (doubling), and a mark (true until a time). Each key uses one or
/// two of them; [`ThrottleKind`] says which.
pub trait ThrottleStore: Send + Sync {
    /// Take a place in `key`'s count: `None` when `limit` places taken
    /// within `window` before `at` are still held.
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
    ) -> Result<Option<Place>, StoreError>;

    /// Give a place back: its check was right. Nothing happens for a place
    /// that has gone.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn give_back(&self, key: &ThrottleKey, place: Place) -> Result<(), StoreError>;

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
}

#[derive(Default)]
struct Entry {
    /// (taken at, Unix ms; place id)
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
}

impl Entry {
    fn keep(&mut self, until: u64) {
        self.keep_until = self.keep_until.max(until);
    }
}

#[derive(Default)]
struct Map {
    keys: HashMap<ThrottleKey, Entry>,
    tidied: u64,
    next_id: u64,
}

/// Bytes one tracked key takes, about (the entry, the map slot, and room
/// for a few places). The address and pair counts hold at most their limit
/// in places, 16 bytes each, and an account's known addresses at most
/// [`ThrottlePolicy::known_addresses`] items, 40 bytes each.
pub const THROTTLE_ENTRY_BYTES: usize = 184;

/// The in-memory [`ThrottleStore`]: one bounded map per [`Pool`]. When a map
/// is full, what has expired goes first, then whatever expires soonest, so
/// long marks (an address that signed in before) outlive short counts.
pub struct MemoryThrottle {
    maps: [Mutex<Map>; 4],
    caps: [usize; 4],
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
    /// names without an account, and 200,000 addresses: about 110 MB at most
    /// (see [`THROTTLE_ENTRY_BYTES`]).
    #[must_use]
    pub fn new() -> Self {
        Self::with_caps(100_000, 200_000, 100_000, 200_000)
    }

    /// Custom bounds per pool.
    #[must_use]
    pub fn with_caps(accounts: usize, pairs: usize, unknown: usize, addresses: usize) -> Self {
        Self {
            maps: Default::default(),
            caps: [accounts, pairs, unknown, addresses],
        }
    }

    /// Keys held now in `pool`.
    #[must_use]
    pub fn len(&self, pool: Pool) -> usize {
        self.maps[pool.index()].lock().map_or(0, |m| m.keys.len())
    }

    fn with<T>(&self, key: &ThrottleKey, f: impl FnOnce(&mut Map) -> T) -> Result<T, StoreError> {
        let mut map = self.maps[key.pool.index()].lock().map_err(poisoned)?;
        Ok(f(&mut map))
    }

    /// The entry for `key`, made room for when the map is full.
    fn entry<'a>(map: &'a mut Map, cap: usize, key: &ThrottleKey, now: u64) -> &'a mut Entry {
        if map.keys.len() >= cap && !map.keys.contains_key(key) {
            if now.saturating_sub(map.tidied) >= 1000 || now < map.tidied {
                map.tidied = now;
                map.keys.retain(|_, e| e.keep_until > now);
            }
            if map.keys.len() >= cap {
                let soonest = map
                    .keys
                    .iter()
                    .min_by_key(|(_, e)| e.keep_until)
                    .map(|(k, _)| *k);
                if let Some(k) = soonest {
                    map.keys.remove(&k);
                }
            }
        }
        map.keys.entry(*key).or_default()
    }
}

impl ThrottleStore for MemoryThrottle {
    fn take(
        &self,
        key: &ThrottleKey,
        at: UnixTime,
        window: Duration,
        limit: u32,
    ) -> Result<Option<Place>, StoreError> {
        let cap = self.caps[key.pool.index()];
        let (now, span) = (at.as_millis(), ms(window));
        self.with(key, |map| {
            map.next_id = map.next_id.wrapping_add(1);
            let id = map.next_id;
            let e = Self::entry(map, cap, key, now);
            e.places.retain(|&(t, _)| now.saturating_sub(t) < span);
            if e.places.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
                return None;
            }
            e.places.push((now, id));
            e.keep(now.saturating_add(span));
            Some(Place(id))
        })
    }

    fn give_back(&self, key: &ThrottleKey, place: Place) -> Result<(), StoreError> {
        self.with(key, |map| {
            if let Some(e) = map.keys.get_mut(key) {
                e.places.retain(|&(_, id)| id != place.0);
            }
        })
    }

    fn draw(&self, key: &ThrottleKey, at: UnixTime, every: Duration) -> Result<bool, StoreError> {
        let cap = self.caps[key.pool.index()];
        let now = at.as_millis();
        self.with(key, |map| {
            let e = Self::entry(map, cap, key, now);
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
        self.with(key, |map| {
            if let Some(e) = map.keys.get_mut(key) {
                e.next_draw = e.next_draw.saturating_sub(ms(every));
            }
        })
    }

    fn pause(
        &self,
        key: &ThrottleKey,
        at: UnixTime,
        backoff: &Backoff,
    ) -> Result<UnixTime, StoreError> {
        let cap = self.caps[key.pool.index()];
        let now = at.as_millis();
        self.with(key, |map| {
            let e = Self::entry(map, cap, key, now);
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
        self.with(key, |map| {
            map.keys
                .get(key)
                .filter(|e| e.paused_until > now)
                .map(|e| UnixTime::from_millis(e.paused_until))
        })
    }

    fn mark(&self, key: &ThrottleKey, at: UnixTime, until: UnixTime) -> Result<(), StoreError> {
        let cap = self.caps[key.pool.index()];
        let (now, until) = (at.as_millis(), until.as_millis());
        self.with(key, |map| {
            let e = Self::entry(map, cap, key, now);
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
        let cap = self.caps[key.pool.index()];
        let (now, until) = (at.as_millis(), until.as_millis());
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        self.with(key, |map| {
            let e = Self::entry(map, cap, key, now);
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
        self.with(key, |map| {
            map.keys
                .get(key)
                .is_some_and(|e| e.items.iter().any(|(i, u)| i == item && *u > now))
        })
    }

    fn marked(&self, key: &ThrottleKey, at: UnixTime) -> Result<bool, StoreError> {
        let now = at.as_millis();
        self.with(key, |map| {
            map.keys.get(key).is_some_and(|e| e.marked_until > now)
        })
    }

    fn clear(&self, key: &ThrottleKey) -> Result<(), StoreError> {
        self.with(key, |map| {
            map.keys.remove(key);
        })
    }

    fn purge(&self, at: UnixTime) -> usize {
        let now = at.as_millis();
        Pool::ALL
            .iter()
            .map(|p| {
                self.maps[p.index()].lock().map_or(0, |mut m| {
                    let before = m.keys.len();
                    m.keys.retain(|_, e| e.keep_until > now);
                    before - m.keys.len()
                })
            })
            .sum()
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

pub(crate) fn prefixes(ip: IpAddr) -> Prefixes {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    match ip {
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
    /// The marks a failure sets: this address failed on this name.
    failed: Vec<ThrottleKey>,
    /// This address in the account's list, and its own allowance.
    known: Option<Home>,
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
            known: None,
            pressure: None,
            device: None,
        }
    }
}

/// A remembered address: the account's list, the address's item in it, and
/// its allowance under pressure.
#[derive(Clone, Copy)]
struct Home {
    list: ThrottleKey,
    item: [u8; 32],
    budget: ThrottleKey,
}

fn home(keys: &GateKeys, user: UserId, prefix: &Prefix, password: [u8; 8]) -> Home {
    let subject = Some(Subject::Account(user));
    let mut h = mac::Blake3Mac::new(&keys.throttle);
    h.update(b"home");
    h.update(prefix);
    h.update(&password);
    Home {
        list: key(
            keys,
            ThrottleKind::KnownAddress,
            Pool::Accounts,
            subject,
            &[],
        ),
        item: h.finalize(),
        budget: key(
            keys,
            ThrottleKind::KnownBudget,
            Pool::Accounts,
            subject,
            prefix,
        ),
    }
}

/// Whether a code at sign-in may be checked.
pub(crate) enum CodeAdmission {
    Go(ThrottleKey, Place),
    /// The code step is locked for this account (or browser).
    Locked,
    /// Too many recovery codes tried.
    Refused,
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
const WATCH_MIN: u32 = 100;
const WATCH_KEYS: usize = 1024;

impl Watch {
    /// Count one request from `near`; true the first time in a window that
    /// it holds nine in ten of at least a hundred.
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
}

/// Signals the limits raise, for the gate to report.
pub(crate) type Report<'a> = &'a dyn Fn(SignalKind, u8);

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
        }
    }

    fn address(&self, peer: Option<IpAddr>) -> Option<Prefixes> {
        match self.trust {
            PeerTrust::Real => peer.map(prefixes),
            PeerTrust::Unknown => None,
        }
    }

    fn give_back_all(&self, places: &[(ThrottleKey, Place)]) {
        for (k, p) in places {
            let _ = self.store.give_back(k, *p);
        }
    }

    /// Decide whether a sign-in for `subject` may be checked, taking its
    /// places: `None` when it is refused unchecked. Store errors refuse it as unavailable (`Err`), with every
    /// place taken so far given back.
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
        if let Some(a) = addr {
            let warn = self
                .watch
                .lock()
                .is_ok_and(|mut w| w.note(a.near, now.as_millis()));
            if warn {
                report(SignalKind::AddressShared, 90);
            }
        }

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
                if let Some(place) = s.take(&k, now, p.device.window, p.device.failures)? {
                    let mut t = Ticket::empty();
                    t.places.push((k, place));
                    t.device = Some(k);
                    return Ok(Some(t));
                }
                s.pause(&k, now, &p.pause)?;
                report(SignalKind::DevicePaused, 70);
            }
            // Paused: the browser signs in the normal way.
        }

        let mut t = Ticket::empty();
        if let Some(a) = addr {
            let pair_pool = subject.pair_pool();
            let mut counted: Vec<(ThrottleKey, Limit)> = vec![
                (
                    key(keys, ThrottleKind::Address, Pool::Addresses, None, &a.near),
                    p.address,
                ),
                (
                    key(keys, ThrottleKind::Pair, pair_pool, Some(subject), &a.near),
                    p.pair,
                ),
            ];
            t.failed.push(key(
                keys,
                ThrottleKind::Failed,
                pair_pool,
                Some(subject),
                &a.near,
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
                t.failed.push(key(
                    keys,
                    ThrottleKind::FailedWide,
                    pair_pool,
                    Some(subject),
                    &w,
                ));
            }
            for (k, _) in &counted {
                if s.paused_until(k, now)?.is_some() {
                    report(SignalKind::SignInThrottled, 50);
                    return Ok(None);
                }
            }
            for (k, limit) in &counted {
                let taken = match s.take(k, now, limit.window, limit.failures) {
                    Ok(t) => t,
                    Err(e) => {
                        self.give_back_all(&t.places);
                        return Err(e);
                    }
                };
                let Some(place) = taken else {
                    self.give_back_all(&t.places);
                    s.pause(k, now, &p.pause)?;
                    report(SignalKind::SourcePaused, 80);
                    return Ok(None);
                };
                t.places.push((*k, place));
                if matches!(k.kind(), ThrottleKind::Pair | ThrottleKind::PairWide) {
                    t.pairs.push(*k);
                }
            }
            if let (Subject::Account(user), Some(tag)) = (subject, password) {
                t.known = Some(home(keys, user, &a.home, tag));
            }
        }

        // The name: never a lock, a ration under pressure.
        let own = subject.own_pool();
        let pressure = key(keys, ThrottleKind::Pressure, own, Some(subject), &[]);
        let result = (|| -> Result<bool, StoreError> {
            let pressed = s.marked(&pressure, now)?;
            if !pressed {
                let name = key(keys, ThrottleKind::Name, own, Some(subject), &[]);
                if let Some(place) = s.take(&name, now, p.pressure.window, p.pressure.failures)? {
                    t.places.push((name, place));
                    return Ok(true);
                }
                s.mark(&pressure, now, now + p.pressure.window)?;
                report(SignalKind::NameUnderPressure, 80);
            }
            t.pressure = Some(pressure);
            if let Some(h) = t.known {
                if s.remembers(&h.list, &h.item, now)? {
                    let l = p.known_address;
                    if let Some(place) = s.take(&h.budget, now, l.window, l.failures)? {
                        t.places.push((h.budget, place));
                        return Ok(true);
                    }
                }
            }
            let (bucket, every) = match t.failed.as_slice() {
                [] => (ThrottleKind::Single, p.clean_every),
                marks => {
                    let mut dirty = false;
                    for m in marks {
                        dirty = dirty || s.marked(m, now)?;
                    }
                    if dirty {
                        (ThrottleKind::Dirty, p.dirty_every)
                    } else {
                        (ThrottleKind::Clean, p.clean_every)
                    }
                }
            };
            let bucket = key(keys, bucket, own, Some(subject), &[]);
            if !s.draw(&bucket, now, every)? {
                return Ok(false);
            }
            t.drew = Some((bucket, every));
            Ok(true)
        })();
        match result {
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

    /// The check was wrong: the places stay taken, the address is marked as
    /// having failed on this name, and the name's pressure goes on.
    pub(crate) fn failed(&self, t: Ticket, now: UnixTime) {
        let s = &*self.store;
        let until = now + self.policy.remember_failure;
        for m in &t.failed {
            let _ = s.mark(m, now, until);
        }
        if let Some(pr) = &t.pressure {
            let _ = s.mark(pr, now, now + self.policy.pressure.window);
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
        for k in t.pairs.iter().chain(&t.failed).chain(&t.device) {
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

    /// Remember `peer` for `user` after a complete sign-in (every factor),
    /// tied to the current password.
    pub(crate) fn remember(
        &self,
        keys: &GateKeys,
        user: UserId,
        password: [u8; 8],
        peer: Option<IpAddr>,
        now: UnixTime,
    ) {
        if let Some(a) = self.address(peer) {
            let h = home(keys, user, &a.home, password);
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
            Pool::Accounts,
            subject,
            &[],
        ))
    }

    /// Decide whether a code at sign-in may be checked. Authenticator codes
    /// count per account, or per known browser, which has its own count;
    /// past the limit the code step locks, doubling. Recovery codes have a
    /// count of their own and never lock.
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
            let k = key(keys, ThrottleKind::Recovery, Pool::Accounts, subject, &[]);
            return Ok(
                match s.take(&k, now, p.recovery.window, p.recovery.failures)? {
                    Some(place) => CodeAdmission::Go(k, place),
                    None => CodeAdmission::Refused,
                },
            );
        }
        let k = match device {
            Some(d) => key(keys, ThrottleKind::Codes, Pool::Accounts, subject, &d.id),
            None => key(keys, ThrottleKind::Codes, Pool::Accounts, subject, &[]),
        };
        if s.paused_until(&k, now)?.is_some() {
            return Ok(CodeAdmission::Locked);
        }
        if let Some(place) = s.take(&k, now, p.codes.window, p.codes.failures)? {
            return Ok(CodeAdmission::Go(k, place));
        }
        s.pause(&k, now, &p.codes_pause)?;
        report(SignalKind::CodeStepLocked, 95);
        Ok(CodeAdmission::Locked)
    }

    /// A right code gives its place back.
    pub(crate) fn code_right(&self, k: &ThrottleKey, place: Place) {
        let _ = self.store.give_back(k, place);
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
        let a = s.take(&k(1, Pool::Pairs), t, w, 2).unwrap().unwrap();
        let _b = s.take(&k(1, Pool::Pairs), t, w, 2).unwrap().unwrap();
        assert!(s.take(&k(1, Pool::Pairs), t, w, 2).unwrap().is_none());
        s.give_back(&k(1, Pool::Pairs), a).unwrap();
        assert!(s.take(&k(1, Pool::Pairs), t, w, 2).unwrap().is_some());
        assert!(s.take(&k(1, Pool::Pairs), t, w, 2).unwrap().is_none());
        // The window passes.
        assert!(s.take(&k(1, Pool::Pairs), t + w, w, 2).unwrap().is_some());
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

    #[test]
    fn a_full_pool_drops_the_soonest_to_expire_and_spares_other_pools() {
        let s = MemoryThrottle::with_caps(2, 2, 2, 2);
        let t = UnixTime::from_secs(1_000);
        s.mark(&k(1, Pool::Accounts), t, t + Duration::from_secs(9_000))
            .unwrap();
        s.mark(&k(2, Pool::Accounts), t, t + Duration::from_secs(100))
            .unwrap();
        // Made-up names fill their own pool, never the accounts'.
        for n in 10..50 {
            s.mark(&k(n, Pool::Unknown), t, t + Duration::from_secs(50_000))
                .unwrap();
        }
        assert!(s.marked(&k(1, Pool::Accounts), t).unwrap());
        assert!(s.marked(&k(2, Pool::Accounts), t).unwrap());
        assert_eq!(s.len(Pool::Unknown), 2);
        // A third account key pushes out the one that ends soonest.
        s.mark(&k(3, Pool::Accounts), t, t + Duration::from_secs(5_000))
            .unwrap();
        assert!(s.marked(&k(1, Pool::Accounts), t).unwrap());
        assert!(!s.marked(&k(2, Pool::Accounts), t).unwrap());
        assert!(s.marked(&k(3, Pool::Accounts), t).unwrap());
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
}

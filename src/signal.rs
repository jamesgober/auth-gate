//! Security signals: what the gate saw, reported to the security bridge.
//!
//! The gate never isolates what it sees. Every suspicious event becomes a
//! [`Signal`] delivered to a [`SignalSink`]: the bridge that carries it to
//! the scoring module, the connection gate (which can slow or ban a
//! source), audit, and any other security object listening. The gate only
//! detects and reports; thresholds and enforcement belong to the policy on
//! the other side of the bridge.

use core::net::IpAddr;
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

use crate::{
    id::{SessionId, UserId},
    time::UnixTime,
};

/// The generator id the gate reports under (platform range, below 1000).
pub const GENERATOR: u16 = 20;

/// Signal categories (a subset of the shared catalog).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Category {
    /// Authentication: tokens, sign-ins, factors.
    Auth,
    /// Abuse: guessing at volume.
    Abuse,
    /// Policy: standings, administrative acts.
    Policy,
}

/// What was seen. Each kind has a stable numeric id, a readable path, a
/// category, a base severity (0 to 10), and the score points it adds to the
/// subject in the scoring module.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SignalKind {
    /// Wrong length, alphabet, version, or an unknown key id.
    MalformedToken,
    /// A current key id with a bad signature: a forgery attempt.
    ForgedToken,
    /// Correctly signed by a retired key: an old rotation.
    RetiredKeyToken,
    /// Well formed and signed, but no such session (an old tab, or a
    /// restart of a memory-only store).
    UnknownSession,
    /// The session's idle or absolute limit passed.
    ExpiredSession,
    /// A token of a signed-out session from the same client: a stale tab.
    StaleToken,
    /// A token of a signed-out session from a different network or
    /// browser: a stolen cookie replayed.
    ReplayedToken,
    /// The client's network or browser changed mid-session.
    ClientChanged,
    /// A wrong password.
    SignInFailed,
    /// A sign-in for an account that does not exist.
    SignInUnknown,
    /// A sign-in for a locked or banned account.
    SignInBlocked,
    /// An account was locked after repeated failures (before 0.6; kept for
    /// stores and tools that still report it).
    AccountLocked,
    /// A sign-in was refused unchecked by the sign-in limits: its address
    /// or pair is paused, or the name's ration was empty.
    SignInThrottled,
    /// An address, or an address and a name together, went past its limit
    /// and is paused.
    SourcePaused,
    /// A name went past its failures and its checks are rationed. Nobody
    /// is locked out; somebody is guessing at it.
    NameUnderPressure,
    /// A known browser went past its own allowance and signs in the normal
    /// way for a while (a copied cookie, or a forgotten password).
    DevicePaused,
    /// Nine in ten of at least fifty sign-in requests in 15 minutes came
    /// from one address: the address is likely a proxy's, and
    /// [`PeerTrust::Real`](crate::PeerTrust::Real) is set wrongly. Check the
    /// proxy settings.
    AddressShared,
    /// The gate was built without [`PeerTrust::Real`](crate::PeerTrust::Real):
    /// the limits by address are off. Reported once, when the gate is built.
    /// Also reported once with `PeerTrust::Real` when a sign-in comes
    /// without a client address, or with an unspecified or loopback one (a
    /// proxy in front that doesn't pass the address on): such sign-ins
    /// share one ration.
    AddressesNotTrusted,
    /// The sign-in limits' store was full and had to drop a count that was
    /// still running. Reported at most once an hour. Give it more room, or
    /// look for somebody filling it on purpose (many sign-ups, many names).
    ThrottleFull,
    /// A wrong second-factor code.
    FactorFailed,
    /// A second-factor code or challenge used twice.
    FactorReplayed,
    /// The code step at sign-in locked for an account (or for its known
    /// browsers together)
    /// after too many wrong codes. Whoever got there knew the password:
    /// tell the owner "somebody has your password, change it".
    CodeStepLocked,
    /// The third wrong code at sign-in for an account within an hour,
    /// once an hour, across prompts. Whoever it was knew the password, or
    /// the owner mistyped again and again: tell the owner "if this wasn't
    /// you, change your password".
    WrongCodes,
    /// A passkey ceremony refused.
    PasskeyFailed,
    /// A passkey's signature counter went backwards (a cloned key).
    PasskeyCloned,
    /// A request presented the session of a banned account.
    BannedSession,
    /// Authorization refused a request (many across object ids look like
    /// enumeration).
    AccessDenied,
    /// A state-changing request failed its CSRF check for a reason that is
    /// neither a forgery nor a stale tab (no token, a malformed one, an
    /// unknown key).
    CsrfRejected,
    /// A CSRF check failed the way a forgery does: a bad signature, a
    /// cross-site request, a token replayed or for another action.
    CsrfForged,
    /// A CSRF token from an old tab: expired, from the session before a
    /// sign-in, or older than the one-time store's memory. Benign.
    CsrfStale,
}

impl SignalKind {
    /// The stable id within [`GENERATOR`].
    #[must_use]
    pub const fn id(self) -> u32 {
        match self {
            Self::MalformedToken => 1001,
            Self::ForgedToken => 1002,
            Self::RetiredKeyToken => 1003,
            Self::UnknownSession => 1004,
            Self::ExpiredSession => 1005,
            Self::StaleToken => 1006,
            Self::ReplayedToken => 1007,
            Self::ClientChanged => 1008,
            Self::SignInFailed => 1101,
            Self::SignInUnknown => 1102,
            Self::SignInBlocked => 1103,
            Self::AccountLocked => 1104,
            Self::SignInThrottled => 1105,
            Self::SourcePaused => 1106,
            Self::NameUnderPressure => 1107,
            Self::DevicePaused => 1108,
            Self::AddressShared => 1109,
            Self::AddressesNotTrusted => 1110,
            Self::ThrottleFull => 1111,
            Self::FactorFailed => 1201,
            Self::FactorReplayed => 1202,
            Self::PasskeyFailed => 1203,
            Self::CodeStepLocked => 1205,
            Self::WrongCodes => 1206,
            Self::PasskeyCloned => 1204,
            Self::BannedSession => 1301,
            Self::AccessDenied => 1401,
            Self::CsrfRejected => 1402,
            Self::CsrfForged => 1403,
            Self::CsrfStale => 1404,
        }
    }

    /// The readable path.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::MalformedToken => "auth.token.malformed",
            Self::ForgedToken => "auth.token.forged",
            Self::RetiredKeyToken => "auth.token.retired_key",
            Self::UnknownSession => "auth.session.unknown",
            Self::ExpiredSession => "auth.session.expired",
            Self::StaleToken => "auth.session.stale",
            Self::ReplayedToken => "auth.session.replay",
            Self::ClientChanged => "auth.session.client_changed",
            Self::SignInFailed => "auth.signin.failed",
            Self::SignInUnknown => "auth.signin.unknown_account",
            Self::SignInBlocked => "auth.signin.blocked",
            Self::AccountLocked => "auth.account.locked",
            Self::SignInThrottled => "auth.signin.throttled",
            Self::SourcePaused => "auth.signin.source_paused",
            Self::NameUnderPressure => "auth.signin.name_pressure",
            Self::DevicePaused => "auth.signin.device_paused",
            Self::AddressShared => "auth.signin.address_shared",
            Self::AddressesNotTrusted => "auth.config.addresses_not_trusted",
            Self::ThrottleFull => "auth.config.throttle_full",
            Self::FactorFailed => "auth.factor.failed",
            Self::FactorReplayed => "auth.factor.replay",
            Self::PasskeyFailed => "auth.passkey.failed",
            Self::CodeStepLocked => "auth.factor.locked",
            Self::WrongCodes => "auth.factor.wrong_codes",
            Self::PasskeyCloned => "auth.passkey.cloned",
            Self::BannedSession => "auth.session.banned",
            Self::AccessDenied => "access.denied",
            Self::CsrfRejected => "access.csrf.rejected",
            Self::CsrfForged => "access.csrf.forged",
            Self::CsrfStale => "access.csrf.stale",
        }
    }

    /// The category.
    #[must_use]
    pub const fn category(self) -> Category {
        match self {
            Self::SignInFailed
            | Self::SignInUnknown
            | Self::FactorFailed
            | Self::SignInThrottled
            | Self::SourcePaused
            | Self::NameUnderPressure => Category::Abuse,
            Self::AccountLocked
            | Self::AddressShared
            | Self::AddressesNotTrusted
            | Self::ThrottleFull
            | Self::BannedSession
            | Self::SignInBlocked
            | Self::AccessDenied => Category::Policy,
            _ => Category::Auth,
        }
    }

    /// Score points added to the subject (source, session, account) in the
    /// scoring module. Proposed thresholds there: 20 watch, 50 slow, 100 ban.
    #[must_use]
    pub const fn score(self) -> u16 {
        match self {
            Self::AddressShared | Self::AddressesNotTrusted | Self::ThrottleFull => 0,
            Self::UnknownSession
            | Self::ExpiredSession
            | Self::RetiredKeyToken
            | Self::CsrfStale => 1,
            Self::AccessDenied => 2,
            Self::StaleToken | Self::SignInFailed | Self::SignInUnknown | Self::SignInThrottled => {
                3
            }
            Self::FactorFailed | Self::SignInBlocked | Self::PasskeyFailed => 5,
            Self::MalformedToken
            | Self::AccountLocked
            | Self::CsrfRejected
            | Self::SourcePaused
            | Self::NameUnderPressure => 10,
            Self::ClientChanged | Self::FactorReplayed | Self::DevicePaused => 15,
            Self::ReplayedToken | Self::BannedSession | Self::CodeStepLocked | Self::WrongCodes => {
                30
            }
            Self::ForgedToken | Self::PasskeyCloned | Self::CsrfForged => 40,
        }
    }

    /// Base severity, 0 to 10 in tenths (35 = 3.5): how bad it is if true.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::UnknownSession
            | Self::ExpiredSession
            | Self::RetiredKeyToken
            | Self::CsrfStale
            | Self::AddressesNotTrusted => 10,
            Self::AccessDenied => 15,
            Self::StaleToken | Self::SignInFailed | Self::SignInUnknown | Self::SignInThrottled => {
                20
            }
            Self::FactorFailed | Self::SignInBlocked | Self::PasskeyFailed => 35,
            Self::MalformedToken
            | Self::AccountLocked
            | Self::CsrfRejected
            | Self::SourcePaused
            | Self::NameUnderPressure
            | Self::AddressShared
            | Self::ThrottleFull => 40,
            Self::ClientChanged | Self::FactorReplayed | Self::DevicePaused => 55,
            Self::ReplayedToken | Self::BannedSession | Self::CodeStepLocked | Self::WrongCodes => {
                75
            }
            Self::ForgedToken | Self::PasskeyCloned | Self::CsrfForged => 85,
        }
    }
}

/// One detection: what, about whom, when. Fixed size; carries no secret
/// (never a token, a password, or a code).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signal {
    /// What was seen.
    pub kind: SignalKind,
    /// How sure the gate is, 0 to 100 (STIX scale).
    pub confidence: u8,
    /// The client address, when known.
    pub source: Option<IpAddr>,
    /// The account, when known.
    pub user: Option<UserId>,
    /// The session, when known.
    pub session: Option<SessionId>,
    /// When.
    pub at: UnixTime,
}

/// Where the gate reports signals: the security bridge. Called on the
/// request path, so implementations hand the signal on (a ring, a channel)
/// and return; scoring runs elsewhere.
pub trait SignalSink: Send + Sync {
    /// Take one signal.
    fn signal(&self, signal: &Signal);
}

/// Drops every signal. Only for tools and tests that do not care; a
/// deployed gate always reports to a bridge.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSignals;

impl SignalSink for NoSignals {
    fn signal(&self, _: &Signal) {}
}

/// Keeps the last signals in memory (bounded), for tests and local
/// development. Sharded per thread, so a flood of invalid tokens on many
/// workers does not queue on one lock.
#[derive(Debug)]
pub struct MemorySignals {
    cap: usize,
    seq: AtomicU64,
    shards: Vec<Mutex<std::collections::VecDeque<(u64, Signal)>>>,
}

const SIGNAL_SHARDS: usize = 8;

fn shard_of_thread() -> usize {
    use std::{cell::Cell, sync::atomic::AtomicUsize};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
    }
    SHARD.with(|s| {
        if s.get() == usize::MAX {
            s.set(NEXT.fetch_add(1, Ordering::Relaxed) % SIGNAL_SHARDS);
        }
        s.get()
    })
}

impl Default for MemorySignals {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl MemorySignals {
    /// Keep about the last `cap` signals; the oldest go first.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            seq: AtomicU64::new(0),
            shards: (0..SIGNAL_SHARDS)
                .map(|_| Mutex::new(std::collections::VecDeque::new()))
                .collect(),
        }
    }

    /// A copy of the last `cap` signals, oldest first.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Signal> {
        let mut all: Vec<(u64, Signal)> = self
            .shards
            .iter()
            .filter_map(|s| s.lock().ok().map(|l| l.iter().copied().collect::<Vec<_>>()))
            .flatten()
            .collect();
        all.sort_by_key(|(n, _)| *n);
        let skip = all.len().saturating_sub(self.cap);
        all.into_iter().skip(skip).map(|(_, s)| s).collect()
    }

    /// The kinds kept, oldest first.
    #[must_use]
    pub fn kinds(&self) -> Vec<SignalKind> {
        self.snapshot().into_iter().map(|s| s.kind).collect()
    }

    /// Forget everything.
    pub fn clear(&self) {
        for s in &self.shards {
            if let Ok(mut l) = s.lock() {
                l.clear();
            }
        }
    }
}

impl SignalSink for MemorySignals {
    fn signal(&self, signal: &Signal) {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut l) = self.shards[shard_of_thread()].lock() {
            if l.len() == self.cap {
                l.pop_front();
            }
            l.push_back((n, *signal));
        }
    }
}

/// Sends every signal to each of several sinks (scoring, the connection
/// gate, audit) in order.
#[derive(Default)]
pub struct Fanout(Vec<std::sync::Arc<dyn SignalSink>>);

impl Fanout {
    /// No sinks yet.
    #[must_use]
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// Also send to `sink`.
    #[must_use]
    pub fn to(mut self, sink: std::sync::Arc<dyn SignalSink>) -> Self {
        self.0.push(sink);
        self
    }
}

impl SignalSink for Fanout {
    fn signal(&self, signal: &Signal) {
        for s in &self.0 {
            s.signal(signal);
        }
    }
}

impl core::fmt::Debug for Fanout {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Fanout({} sinks)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_kinds_are_distinct_and_ranked() {
        let kinds = [
            SignalKind::CsrfRejected,
            SignalKind::CsrfForged,
            SignalKind::CsrfStale,
        ];
        for (i, a) in kinds.iter().enumerate() {
            for b in &kinds[i + 1..] {
                assert_ne!(a.id(), b.id());
                assert_ne!(a.path(), b.path());
            }
        }
        assert!(SignalKind::CsrfForged.score() > SignalKind::CsrfRejected.score());
        assert!(SignalKind::CsrfStale.score() < SignalKind::CsrfRejected.score());
        let forged = SignalKind::ForgedToken.severity();
        assert_eq!(SignalKind::CsrfForged.severity(), forged);
    }
}

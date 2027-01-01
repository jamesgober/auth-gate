//! The sign-in limits on their own, for a program that checks passwords
//! itself. [`AuthGate`](crate::AuthGate) runs on the same code.

use core::fmt;
use core::time::Duration;
use std::net::IpAddr;
use std::sync::Arc;

use crate::{
    cap::{BUSY_MESSAGE, Cap, Claim, HashCap, HashSlot},
    device::{self, DeviceToken, Known},
    error::AuthError,
    gate::{
        CHALLENGE_TTL, CODE_ATTEMPTS, FailureReason, Presented, STEP_UP_CHECKS, STEP_UP_PERIOD,
    },
    id::{Identifier, SessionId, UserId},
    keys::GateKeys,
    signal::{MemorySignals, Signal, SignalKind, SignalSink},
    throttle::{
        CodeAdmission, Limits, MemoryThrottle, PeerTrust, Place, Subject, ThrottleKey,
        ThrottlePolicy, ThrottleStore, Ticket,
    },
    time::{Clock, SystemClock, UnixTime},
};

/// Wrong passwords one session gets in its life for a confirmation.
pub(crate) const SESSION_CONFIRMS: u8 = 10;

/// The sign-in limits for a program whose own store checks the password,
/// so it never hands out a hash. Whoever can use [`AuthGate`](crate::AuthGate)
/// should: it does all of this already, on this same code.
///
/// Ask before each password check, say whether a code follows, and settle
/// the answer once:
///
/// ```
/// use auth_gate::{Credential, GateKeys, Passed, Presented, SignInLimits, Steps, UserId};
///
/// let limits = SignInLimits::builder(GateKeys::derive(&[7u8; 32])?).build()?;
/// let user = UserId::from_u128(1);
/// // A value the program changes with every new password, kept with it.
/// let version = 3u64.to_be_bytes();
/// let cred = Credential::from_version(&version);
/// let here = Presented::new();
///
/// match limits.check("alice@example.com", Some(user), Some(&cred), Steps::Password, &here) {
///     Ok(attempt) => {
///         let right = true; // the program's own password check
///         if right {
///             if let Passed::In(cookie) = attempt.right()? {
///                 // Signed in: give the browser the known-browser cookie.
///                 # let _ = cookie;
///             }
///         } else {
///             attempt.wrong();
///         }
///     }
///     Err(refused) => {
///         // Hash a dummy value all the same, so a refusal looks and
///         // takes like a wrong password, and show FAILURE_MESSAGE.
///         # let _ = refused;
///     }
/// }
/// # Ok::<(), auth_gate::AuthError>(())
/// ```
///
/// With a code after the password, the code comes in a later request. The
/// right password gives a [`CodeTicket`], never a cookie; keep it with the
/// sign-in and hand it in with the code:
///
/// ```
/// use auth_gate::{Credential, GateKeys, Passed, Presented, SignInLimits, Steps, UserId};
///
/// let limits = SignInLimits::builder(GateKeys::derive(&[7u8; 32])?).build()?;
/// let user = UserId::from_u128(1);
/// let version = 3u64.to_be_bytes();
/// let cred = Credential::from_version(&version);
/// let here = Presented::new();
///
/// // First request: the password.
/// let attempt = limits
///     .check("alice@example.com", Some(user), Some(&cred), Steps::PasswordThenCode, &here)
///     .unwrap();
/// let Passed::Code(ticket) = attempt.right()? else { unreachable!() };
/// let kept = ticket.as_str().to_owned(); // in the code form, or the sign-in's own state
///
/// // Second request: the code, with the ticket and the account's credential now.
/// match limits.check_code(user, &kept, &cred, &here) {
///     Ok(code) => {
///         let right = true; // the program's own code check
///         if right {
///             let cookie = code.right()?; // signed in, with the cookie
///             # let _ = cookie;
///         } else {
///             code.wrong();
///         }
///     }
///     Err(refused) => {
///         // Show FAILURE_MESSAGE. A bad or old ticket means: sign in again.
///         # let _ = refused;
///     }
/// }
/// # Ok::<(), auth_gate::AuthError>(())
/// ```
///
/// Rules for the program:
/// - Every refusal, and every name without an account, still costs one full
///   password hash against a dummy value, never the real hash, so a
///   refusal can't be told from a wrong password.
/// - Pass `user` only for an account that exists, and the same
///   [`Credential`] the password was saved with.
/// - Settle each [`Try`] once: right, wrong, or given back (a banned
///   account, a store error). One dropped without an answer counts as
///   wrong.
/// - Say [`Steps::PasswordThenCode`] for every account with a code step.
///   A cookie before the code would give a stranger who has the password
///   a known browser, with codes of its own.
/// - The limits report their own signals (`SignInThrottled`,
///   `CodeStepLocked`, `WrongCodes` and the rest). `SignInFailed`,
///   `FactorFailed` and `SignInBlocked` for an account that may not sign
///   in are the program's to send, as it sees them.
pub struct SignInLimits {
    pub(crate) keys: GateKeys,
    pub(crate) limits: Limits,
    signals: Arc<dyn SignalSink>,
    pub(crate) clock: Arc<dyn Clock>,
    session_life: Duration,
    pub(crate) cap: Cap,
}

impl fmt::Debug for SignInLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInLimits")
            .field("policy", &self.limits.policy)
            .field("peer_trust", &self.limits.trust)
            .finish_non_exhaustive()
    }
}

/// Builds [`SignInLimits`].
#[must_use]
pub struct SignInLimitsBuilder {
    keys: GateKeys,
    policy: ThrottlePolicy,
    store: Option<Arc<dyn ThrottleStore>>,
    trust: PeerTrust,
    signals: Option<Arc<dyn SignalSink>>,
    clock: Option<Arc<dyn Clock>>,
    session_life: Duration,
    cap: HashCap,
}

impl fmt::Debug for SignInLimitsBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInLimitsBuilder")
            .field("policy", &self.policy)
            .field("peer_trust", &self.trust)
            .finish_non_exhaustive()
    }
}

impl SignInLimitsBuilder {
    /// The limits. Default [`ThrottlePolicy::default`].
    pub fn throttle_policy(mut self, policy: ThrottlePolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Where the counts live. Default one [`MemoryThrottle`] for this
    /// process; pass one shared store when several processes answer
    /// sign-ins, or each counts on its own and a restart forgets.
    pub fn throttle_store(mut self, store: Arc<dyn ThrottleStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Whether `Presented::peer` is the client's own address. Default
    /// [`PeerTrust::Unknown`], as on the gate.
    pub const fn peer_trust(mut self, trust: PeerTrust) -> Self {
        self.trust = trust;
        self
    }

    /// Where signals go. Default a [`MemorySignals`].
    pub fn signals(mut self, sink: Arc<dyn SignalSink>) -> Self {
        self.signals = Some(sink);
        self
    }

    /// The clock. Default [`SystemClock`].
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// The longest life of one of the program's sessions, for
    /// [`SignInLimits::check_confirm`]. Default 12 hours, as the gate's.
    pub const fn session_life(mut self, life: Duration) -> Self {
        self.session_life = life;
        self
    }

    /// How many password hashes run at once, for
    /// [`SignInLimits::hash_slot`]. Default [`HashCap::default`], for
    /// sign-ins handled on a thread pool; [`HashCap::blocking`] for a
    /// handler on an event loop.
    pub const fn hash_cap(mut self, cap: HashCap) -> Self {
        self.cap = cap;
        self
    }

    /// Build.
    ///
    /// # Errors
    ///
    /// None today; the `Result` leaves room.
    pub fn build(self) -> Result<SignInLimits, AuthError> {
        let limits = SignInLimits {
            keys: self.keys,
            limits: Limits::new(
                self.store
                    .unwrap_or_else(|| Arc::new(MemoryThrottle::new())),
                self.policy,
                self.trust,
            ),
            signals: self
                .signals
                .unwrap_or_else(|| Arc::new(MemorySignals::default())),
            clock: self.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            session_life: self.session_life,
            cap: Cap::new(self.cap),
        };
        if limits.limits.trust == PeerTrust::Unknown {
            let now = limits.clock.now();
            limits.report(
                SignalKind::AddressesNotTrusted,
                100,
                &Presented::new(),
                None,
                None,
                now,
            );
        }
        Ok(limits)
    }
}

/// What the known-browser cookie hangs on in place of a password hash: a
/// value the program changes with every new password and keeps with it (a
/// counter is fine). It is keyed with the [`GateKeys`] and tied to the
/// account in the cookie, so it needn't be secret or random. A new value
/// voids every older cookie of the account.
#[derive(Clone, Copy)]
pub struct Credential<'a>(Source<'a>);

#[derive(Clone, Copy)]
enum Source<'a> {
    Version(&'a [u8]),
    Tag([u8; 8]),
}

impl fmt::Debug for Credential<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(..)")
    }
}

impl<'a> Credential<'a> {
    /// The program's own value for the account's current password.
    #[must_use]
    pub const fn from_version(version: &'a [u8]) -> Self {
        Self(Source::Version(version))
    }

    /// The gate's: a tag made from the stored hash.
    pub(crate) const fn tag(tag: [u8; 8]) -> Self {
        Self(Source::Tag(tag))
    }

    const fn is_empty(&self) -> bool {
        matches!(self.0, Source::Version(v) if v.is_empty())
    }

    fn tag_with(&self, keys: &GateKeys) -> [u8; 8] {
        match self.0 {
            Source::Version(v) => device::version_tag(keys, v),
            Source::Tag(t) => t,
        }
    }
}

/// A try refused before the password was looked at. Show
/// [`FAILURE_MESSAGE`](crate::FAILURE_MESSAGE), and hash a dummy value all
/// the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    reason: FailureReason,
}

impl Refused {
    /// Why: [`Throttled`](FailureReason::Throttled),
    /// [`Locked`](FailureReason::Locked) (a used-up count),
    /// [`CodeStepLocked`](FailureReason::CodeStepLocked),
    /// [`InvalidInput`](FailureReason::InvalidInput) (a name
    /// [`Identifier`] doesn't take; not counted) or
    /// [`Unavailable`](FailureReason::Unavailable).
    #[must_use]
    pub const fn reason(&self) -> FailureReason {
        self.reason
    }

    /// For [`Busy`](FailureReason::Busy): a short, slightly random pause
    /// (2 to 3 seconds) after which a page may try again by itself.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        (self.reason == FailureReason::Busy).then(crate::cap::retry_pause)
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.reason == FailureReason::Busy {
            BUSY_MESSAGE
        } else {
            crate::gate::FAILURE_MESSAGE
        })
    }
}

impl std::error::Error for Refused {}

const fn refused(reason: FailureReason) -> Refused {
    Refused { reason }
}

/// What follows a right password, said at [`SignInLimits::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Steps {
    /// The password is all: a right one signs the person in.
    Password,
    /// A code follows (from an authenticator, or a recovery code): a right
    /// password gives a [`CodeTicket`], and the cookie comes with the code.
    PasswordThenCode,
}

/// A right password, from [`Try::right`].
#[must_use = "give the browser its cookie, or ask for the code"]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Passed {
    /// Signed in ([`Steps::Password`]): give the browser this known-browser
    /// cookie.
    In(DeviceToken),
    /// Ask for the code next ([`Steps::PasswordThenCode`]), and hand this
    /// ticket in with it.
    Code(CodeTicket),
}

/// A right password whose sign-in waits for a code: signed, it names the
/// account and the password it was for, and lasts
/// [`CHALLENGE_TTL`](crate::CHALLENGE_TTL). Keep it with the sign-in (a
/// hidden field in the code form, or the sign-in's own state) and hand it
/// to [`SignInLimits::check_code`] with the code. It opens nothing by itself:
/// it only lets a code be checked, at most [`CODE_ATTEMPTS`](crate::CODE_ATTEMPTS)
/// wrong ones, and a new password voids it. Forget it once a code was right:
/// it lasts its 5 minutes either way, and while it does it lets more codes
/// be checked.
#[derive(Clone, PartialEq, Eq)]
pub struct CodeTicket(String);

impl CodeTicket {
    /// The ticket's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CodeTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeTicket(..)")
    }
}

impl SignInLimits {
    /// Start configuring.
    pub fn builder(keys: GateKeys) -> SignInLimitsBuilder {
        SignInLimitsBuilder {
            keys,
            policy: ThrottlePolicy::default(),
            store: None,
            trust: PeerTrust::Unknown,
            signals: None,
            clock: None,
            session_life: Duration::from_secs(12 * 3600),
            cap: HashCap::default(),
        }
    }

    /// The limits in force.
    #[must_use]
    pub const fn throttle_policy(&self) -> &ThrottlePolicy {
        &self.limits.policy
    }

    /// The hash cap in force.
    #[must_use]
    pub const fn hash_cap(&self) -> &HashCap {
        self.cap.config()
    }

    /// A place to hash in, for the client in `p`: take it before
    /// [`check`](Self::check) and before any password hash, the dummy one
    /// too, and hold it until the hashing is done. One slot may cover
    /// several hashes of one request. A known browser (by its cookie's
    /// signature and age) may use a kept place.
    ///
    /// # Errors
    ///
    /// A [`Refused`] with [`FailureReason::Busy`] when no place came free
    /// in time: show [`BUSY_MESSAGE`], and hash nothing.
    pub fn hash_slot(&self, p: &Presented<'_>) -> Result<HashSlot<'_>, Refused> {
        self.cap
            .acquire(self.claim(p))
            .ok_or(refused(FailureReason::Busy))
    }

    /// Before a sign-in's body is read: `Some(pause)` when this try would
    /// be told `Busy` even from a new address, so a web layer can answer
    /// `503` with the pause as `Retry-After` without reading or parsing the
    /// request. A try with a known-browser cookie (by its signature and
    /// age) always gets `None` and goes on to [`hash_slot`](Self::hash_slot),
    /// as does every try while somebody new could still get a place or a
    /// seat in line. A `Some` counts as the address having asked, like a
    /// `Busy` from [`hash_slot`](Self::hash_slot). For signing in only: not
    /// for new accounts or password changes.
    #[must_use]
    pub fn refuse_early(&self, p: &Presented<'_>) -> Option<Duration> {
        if self.cookie_account(p).is_some() {
            return None;
        }
        self.cap
            .refuse_early(self.claim_of(None, p))
            .then(crate::cap::retry_pause)
    }

    /// A place to hash a new account's password. New accounts together
    /// hold at most half the places and wait in at most half the line, and
    /// always find that half, so sign-ups and sign-ins can't crowd each
    /// other out.
    ///
    /// # Errors
    ///
    /// As [`hash_slot`](Self::hash_slot).
    pub fn hash_slot_sign_up(&self) -> Result<HashSlot<'_>, Refused> {
        self.cap
            .acquire(self.cap.sign_up())
            .ok_or(refused(FailureReason::Busy))
    }

    /// A place to hash a new password for `user`, who proved who they are
    /// (signed in, or came with a reset link). It counts like a try from
    /// the account's known browser and uses one of `user`'s first places,
    /// the same two its known browsers share, one back a minute; no cookie
    /// plays a part. So calling it again and again gives no better place
    /// than the account's own browsers have: past two a minute it waits
    /// like a stranger.
    ///
    /// Pass the user whose password changes. With the wrong one, the worst
    /// is that this try waits as that user's known browser and uses one of
    /// their first places, so their own browsers may wait like strangers
    /// for up to two minutes; nothing is checked or counted against them.
    ///
    /// # Errors
    ///
    /// As [`hash_slot`](Self::hash_slot).
    pub fn hash_slot_for(&self, user: UserId, p: &Presented<'_>) -> Result<HashSlot<'_>, Refused> {
        self.cap
            .acquire(self.claim_of(Some(user), p))
            .ok_or(refused(FailureReason::Busy))
    }

    /// Whatever name is tried, a cookie's try is charged to the account the
    /// cookie belongs to, before any lookup.
    fn claim(&self, p: &Presented<'_>) -> Claim {
        self.claim_of(self.cookie_account(p), p)
    }

    fn claim_of(&self, account: Option<UserId>, p: &Presented<'_>) -> Claim {
        let (near, wide) = self.limits.near(p.peer);
        Claim {
            account,
            near,
            wide,
            each: 0,
        }
    }

    fn cookie_account(&self, p: &Presented<'_>) -> Option<UserId> {
        p.device
            .and_then(|d| device::peek(&self.keys, d, self.clock.now()))
    }

    /// The account a known-browser cookie names, checked by its signature
    /// and age alone, with no store read. For a web layer that keeps places
    /// for known browsers (one at a time per account). It says nothing
    /// about whether the cookie still works: a password change voids it
    /// for signing in, not for this.
    #[must_use]
    pub fn known_browser(&self, cookie: &[u8]) -> Option<UserId> {
        device::peek(&self.keys, cookie, self.clock.now())
    }

    pub(crate) fn report(
        &self,
        kind: SignalKind,
        confidence: u8,
        p: &Presented<'_>,
        user: Option<UserId>,
        session: Option<SessionId>,
        at: UnixTime,
    ) {
        self.signals.signal(&Signal {
            kind,
            confidence,
            source: p.peer,
            user,
            session,
            at,
        });
    }

    /// The known browser `p` names for `user`, if its cookie checks out
    /// against `cred`.
    pub(crate) fn known(
        &self,
        user: UserId,
        cred: &Credential<'_>,
        p: &Presented<'_>,
        now: UnixTime,
    ) -> Option<Known> {
        let text = p.device?;
        device::open(&self.keys, text, user, cred.tag_with(&self.keys), now)
    }

    /// May the password for `name` be checked now, from the address and with
    /// the known-browser cookie in `p`? `user` is the account's id, `None`
    /// for a name without an account: both are counted the same way.
    /// `cred` is the account's current [`Credential`]; without it no cookie
    /// counts. `steps` says whether a code follows a right password: for a
    /// name without an account, say what a real account would most often
    /// have, so both answer alike.
    ///
    /// # Errors
    ///
    /// A [`Refused`]; check nothing then, but hash a dummy value.
    pub fn check(
        &self,
        name: &str,
        user: Option<UserId>,
        cred: Option<&Credential<'_>>,
        steps: Steps,
        p: &Presented<'_>,
    ) -> Result<Try<'_>, Refused> {
        let Ok(id) = Identifier::new(name) else {
            return Err(refused(FailureReason::InvalidInput));
        };
        let now = self.clock.now();
        let tag = user.and(cred).map(|c| c.tag_with(&self.keys));
        let device = match (user, cred) {
            (Some(u), Some(c)) => self.known(u, c, p, now),
            _ => None,
        };
        let mut attempt = self.admit(&id, user, tag, device, p, now)?;
        attempt.steps = steps;
        Ok(attempt)
    }

    /// The gate's way in: the identifier parsed and the cookie checked.
    pub(crate) fn admit(
        &self,
        id: &Identifier,
        user: Option<UserId>,
        tag: Option<[u8; 8]>,
        device: Option<Known>,
        p: &Presented<'_>,
        now: UnixTime,
    ) -> Result<Try<'_>, Refused> {
        let subject = user.map_or(Subject::Unknown(id), Subject::Account);
        let report = |kind, confidence| self.report(kind, confidence, p, user, None, now);
        match self
            .limits
            .admit(&self.keys, subject, tag, device, p.peer, now, &report)
        {
            Ok(Some(ticket)) => Ok(Try {
                limits: self,
                ticket: Some(ticket),
                user,
                tag,
                peer: p.peer,
                steps: Steps::Password,
            }),
            Ok(None) => Err(refused(FailureReason::Throttled)),
            Err(_) => Err(refused(FailureReason::Unavailable)),
        }
    }

    /// May an authenticator code be checked now for `user`, in the sign-in
    /// that `ticket` (from [`Try::right`]) belongs to? `cred` is the
    /// account's current [`Credential`]: a password changed since the
    /// ticket voids it.
    ///
    /// The account's codes are counted together, 10 wrong ones an hour,
    /// with one count of their own for the account's known browsers, so a
    /// stranger who has the password can't lock the owner's browser out of
    /// this step. One ticket takes at most [`CODE_ATTEMPTS`](crate::CODE_ATTEMPTS)
    /// wrong codes; then the person signs in again. Refusing a code that
    /// was used before (the same authenticator code twice) is the
    /// program's part.
    ///
    /// # Errors
    ///
    /// A [`Refused`]: [`InvalidInput`](FailureReason::InvalidInput) for a
    /// ticket that isn't good for this account and password, or is older
    /// than [`CHALLENGE_TTL`](crate::CHALLENGE_TTL) (sign in again);
    /// [`Locked`](FailureReason::Locked) when the ticket's codes are used
    /// up; [`CodeStepLocked`](FailureReason::CodeStepLocked) when the code
    /// step is locked for now; or `Unavailable`.
    pub fn check_code(
        &self,
        user: UserId,
        ticket: &str,
        cred: &Credential<'_>,
        p: &Presented<'_>,
    ) -> Result<CodeTry<'_>, Refused> {
        self.ticket_code(user, ticket, cred, false, p)
    }

    /// The same for a recovery code: call this one when the code has the
    /// shape of a recovery code, never because a form says so. Recovery
    /// codes have a count of their own of
    /// [`ThrottlePolicy::recovery`](crate::ThrottlePolicy) (1,000 an hour),
    /// since each works once and they are long.
    ///
    /// # Errors
    ///
    /// As [`check_code`](Self::check_code).
    pub fn check_recovery_code(
        &self,
        user: UserId,
        ticket: &str,
        cred: &Credential<'_>,
        p: &Presented<'_>,
    ) -> Result<CodeTry<'_>, Refused> {
        self.ticket_code(user, ticket, cred, true, p)
    }

    fn ticket_code(
        &self,
        user: UserId,
        ticket: &str,
        cred: &Credential<'_>,
        recovery: bool,
        p: &Presented<'_>,
    ) -> Result<CodeTry<'_>, Refused> {
        let now = self.clock.now();
        let tag = cred.tag_with(&self.keys);
        let Some(id) =
            device::open_ticket(&self.keys, ticket.as_bytes(), user, tag, CHALLENGE_TTL, now)
        else {
            return Err(refused(FailureReason::InvalidInput));
        };
        // The account's count first, so every try renews it, also one the
        // ticket then refuses; a locked code step costs the ticket nothing.
        let device = self.known(user, cred, p, now);
        let mut attempt = self.admit_code(user, device, recovery, p, now)?;
        match self.limits.admit_ticket(
            &self.keys,
            user,
            &id,
            CHALLENGE_TTL,
            u32::from(CODE_ATTEMPTS),
            now,
        ) {
            Ok(Some(own)) => {
                attempt.ticket = Some(own);
                attempt.tag = Some(tag);
                Ok(attempt)
            }
            Ok(None) => {
                attempt.give_places_back();
                Err(refused(FailureReason::Locked))
            }
            Err(_) => {
                attempt.give_places_back();
                Err(refused(FailureReason::Unavailable))
            }
        }
    }

    pub(crate) fn admit_code(
        &self,
        user: UserId,
        device: Option<Known>,
        recovery: bool,
        p: &Presented<'_>,
        now: UnixTime,
    ) -> Result<CodeTry<'_>, Refused> {
        let report = |kind, confidence| self.report(kind, confidence, p, Some(user), None, now);
        match self
            .limits
            .admit_code(&self.keys, user, device, recovery, now, &report)
        {
            Ok(CodeAdmission::Go(key, place)) => Ok(CodeTry {
                limits: self,
                held: Some((key, place)),
                ticket: None,
                tag: None,
                user,
                peer: p.peer,
            }),
            Ok(CodeAdmission::Locked) => Err(refused(FailureReason::CodeStepLocked)),
            Err(_) => Err(refused(FailureReason::Unavailable)),
        }
    }

    /// May the password be asked again of somebody signed in to `user` in
    /// `session` (before a new password, or deleting the account)? Each
    /// session gets 10 wrong tries in its life; a right password gives its
    /// place back, so an owner who stays signed in can confirm as often as
    /// the account's count allows: [`STEP_UP_CHECKS`] per
    /// [`STEP_UP_PERIOD`], right or wrong. A session that used up its tries
    /// is refused until the person signs in again. Pass a session id the
    /// program checked is real and signed in to `user`. With the in-memory
    /// store a restart forgets these counts.
    ///
    /// # Errors
    ///
    /// A [`Refused`]: [`Locked`](FailureReason::Locked) when a count is used
    /// up, or `Unavailable`.
    pub fn check_confirm(
        &self,
        user: UserId,
        session: SessionId,
        p: &Presented<'_>,
    ) -> Result<ConfirmTry<'_>, Refused> {
        let now = self.clock.now();
        let blocked = |this: &Self, confidence: u8| {
            this.report(
                SignalKind::SignInBlocked,
                confidence,
                p,
                Some(user),
                Some(session),
                now,
            );
            Err(refused(FailureReason::Locked))
        };
        // The session's count first, so a used-up session can't eat the
        // account's; a try the account's count refuses costs the session
        // nothing.
        let own = match self.limits.admit_confirm(
            &self.keys,
            user,
            session.as_bytes(),
            self.session_life,
            u32::from(SESSION_CONFIRMS),
            now,
        ) {
            Ok(Some(held)) => held,
            Ok(None) => return blocked(self, 90),
            Err(_) => return Err(refused(FailureReason::Unavailable)),
        };
        let account = match self.limits.admit_account_confirm(
            &self.keys,
            user,
            STEP_UP_PERIOD,
            u32::from(STEP_UP_CHECKS),
            now,
        ) {
            Ok(Some(held)) => held,
            Ok(None) => {
                self.limits.code_right(&own.0, own.1);
                return blocked(self, 80);
            }
            Err(_) => {
                self.limits.code_right(&own.0, own.1);
                return Err(refused(FailureReason::Unavailable));
            }
        };
        Ok(ConfirmTry {
            limits: self,
            held: Some((own, account)),
            user,
            tag: None,
            peer: p.peer,
            now,
        })
    }

    /// A first password (a new account, `old` is `None`) or a new one, with
    /// its new [`Credential`]: every other known browser and remembered
    /// address of the account is void from now on, and the browser and
    /// address in `p` are known at once. Returns the cookie for that
    /// browser. Only a new version voids anything, so the version must
    /// change with the password. Pass `None` only for an account's first
    /// password: with `None` there is no old version to compare, so a
    /// changed password with an unchanged version can't be noticed.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidInput`] for an empty version, or one the same as
    /// `old`'s; [`AuthError::Random`] for the cookie.
    pub fn password_set(
        &self,
        user: UserId,
        old: Option<&Credential<'_>>,
        new: &Credential<'_>,
        p: &Presented<'_>,
    ) -> Result<DeviceToken, AuthError> {
        if new.is_empty() {
            return Err(AuthError::InvalidInput("an empty password version"));
        }
        let tag = new.tag_with(&self.keys);
        if old.is_some_and(|o| o.tag_with(&self.keys) == tag) {
            return Err(AuthError::InvalidInput(
                "the password version did not change with the password",
            ));
        }
        let now = self.clock.now();
        self.limits.remember(&self.keys, user, tag, p.peer, now);
        device::issue(&self.keys, user, tag, now)
    }

    /// Forget the addresses `user` signed in from: for a deleted account.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn forget(&self, user: UserId) -> Result<(), AuthError> {
        Ok(self.limits.forget(&self.keys, user)?)
    }

    /// Drop expired counts. Call from a timer.
    pub fn purge(&self) -> usize {
        self.limits.store.purge(self.clock.now())
    }
}

/// One password check, allowed: settle it once with [`right`](Self::right),
/// [`wrong`](Self::wrong) or [`give_back`](Self::give_back). Dropped
/// without an answer, it counts as wrong.
#[must_use = "settle it: right, wrong or give_back"]
pub struct Try<'a> {
    limits: &'a SignInLimits,
    ticket: Option<Ticket>,
    user: Option<UserId>,
    tag: Option<[u8; 8]>,
    peer: Option<IpAddr>,
    steps: Steps,
}

impl fmt::Debug for Try<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Try")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl Try<'_> {
    /// The password was right. With [`Steps::Password`] the person is in:
    /// the address is remembered and the browser gets a known-browser
    /// cookie ([`Passed::In`]). With [`Steps::PasswordThenCode`] nothing is
    /// remembered yet and there is no cookie, only a [`CodeTicket`] for the
    /// code step ([`Passed::Code`]).
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidInput`] for a name without an account or without
    /// a [`Credential`]; [`AuthError::Random`] for the cookie or ticket.
    pub fn right(mut self) -> Result<Passed, AuthError> {
        self.passed();
        let (Some(user), Some(tag)) = (self.user, self.tag) else {
            return Err(AuthError::InvalidInput("an account and its credential"));
        };
        let l = self.limits;
        let now = l.clock.now();
        match self.steps {
            Steps::Password => {
                l.limits.remember(&l.keys, user, tag, self.peer, now);
                device::issue(&l.keys, user, tag, now).map(Passed::In)
            }
            Steps::PasswordThenCode => {
                device::ticket(&l.keys, user, tag, now).map(|t| Passed::Code(CodeTicket(t)))
            }
        }
    }

    /// The counts of a right password, settled: the gate's own way, which
    /// remembers and issues at the end of its sign-in itself.
    pub(crate) fn passed(&mut self) {
        if let Some(t) = self.ticket.take() {
            self.limits.limits.succeeded(t);
        }
    }

    /// The password was wrong.
    pub fn wrong(mut self) {
        self.settle_wrong();
    }

    /// Nothing was judged (a store error), or a right password for an
    /// account that may not sign in: the places go back.
    pub fn give_back(mut self) {
        if let Some(t) = self.ticket.take() {
            self.limits.limits.release(t);
        }
    }

    fn settle_wrong(&mut self) {
        if let Some(t) = self.ticket.take() {
            // The time of the answer, so a slow check doesn't look like a
            // clock that stepped back.
            self.limits.limits.failed(t, self.limits.clock.now());
        }
    }
}

impl Drop for Try<'_> {
    fn drop(&mut self) {
        self.settle_wrong();
    }
}

/// One code at sign-in, allowed: settle it once. Dropped without an answer,
/// it counts as wrong.
#[must_use = "settle it: right, wrong or give_back"]
pub struct CodeTry<'a> {
    limits: &'a SignInLimits,
    held: Option<(ThrottleKey, Place)>,
    /// The code ticket's own count (not for the gate's codes).
    ticket: Option<(ThrottleKey, Place)>,
    /// The password the ticket was for.
    tag: Option<[u8; 8]>,
    user: UserId,
    peer: Option<IpAddr>,
}

impl fmt::Debug for CodeTry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeTry")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl CodeTry<'_> {
    /// The code was right and the person is in: the address is remembered
    /// and the browser gets a known-browser cookie.
    ///
    /// # Errors
    ///
    /// [`AuthError::Random`] for the cookie.
    pub fn right(mut self) -> Result<DeviceToken, AuthError> {
        self.passed();
        let Some(tag) = self.tag else {
            return Err(AuthError::InvalidInput("a code ticket"));
        };
        let l = self.limits;
        let now = l.clock.now();
        l.limits.remember(&l.keys, self.user, tag, self.peer, now);
        device::issue(&l.keys, self.user, tag, now)
    }

    /// The places of a right code go back: the gate's own way.
    pub(crate) fn passed(&mut self) {
        self.give_places_back();
    }

    /// The code was wrong. The account's third wrong code within an hour
    /// raises [`SignalKind::WrongCodes`].
    pub fn wrong(mut self) {
        self.settle_wrong();
    }

    /// Nothing was judged (a store error): the places go back.
    pub fn give_back(mut self) {
        self.give_places_back();
    }

    fn give_places_back(&mut self) {
        for (k, place) in [self.held.take(), self.ticket.take()].into_iter().flatten() {
            self.limits.limits.code_right(&k, place);
        }
    }

    fn settle_wrong(&mut self) {
        if let Some((k, place)) = self.ticket.take() {
            self.limits.limits.settle(&k, place);
        }
        if let Some((k, place)) = self.held.take() {
            let l = self.limits;
            let now = l.clock.now();
            if l.limits.code_wrong(&l.keys, self.user, &k, place, now) {
                let p = Presented::new();
                let p = match self.peer {
                    Some(ip) => p.peer(ip),
                    None => p,
                };
                l.report(SignalKind::WrongCodes, 80, &p, Some(self.user), None, now);
            }
        }
    }
}

impl Drop for CodeTry<'_> {
    fn drop(&mut self) {
        self.settle_wrong();
    }
}

/// One password confirmation in a session, allowed: settle it once.
/// Dropped without an answer, it counts as wrong.
#[must_use = "settle it: right, wrong or give_back"]
pub struct ConfirmTry<'a> {
    limits: &'a SignInLimits,
    #[allow(clippy::type_complexity)]
    held: Option<((ThrottleKey, Place), (ThrottleKey, Place))>,
    user: UserId,
    tag: Option<[u8; 8]>,
    peer: Option<IpAddr>,
    now: UnixTime,
}

impl fmt::Debug for ConfirmTry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmTry")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl ConfirmTry<'_> {
    /// The password was right: the session's place goes back (the
    /// account's stays counted), the address is remembered and the browser
    /// gets a known-browser cookie for `cred`.
    ///
    /// # Errors
    ///
    /// [`AuthError::Random`] for the cookie.
    pub fn right(mut self, cred: &Credential<'_>) -> Result<DeviceToken, AuthError> {
        self.tag = Some(cred.tag_with(&self.limits.keys));
        self.settle(true);
        let l = self.limits;
        let tag = self.tag.unwrap_or_default();
        l.limits
            .remember(&l.keys, self.user, tag, self.peer, self.now);
        device::issue(&l.keys, self.user, tag, self.now)
    }

    /// The password was wrong: both counts keep it.
    pub fn wrong(mut self) {
        self.settle(false);
    }

    /// Nothing was judged: both places go back.
    pub fn give_back(mut self) {
        if let Some((own, account)) = self.held.take() {
            self.limits.limits.code_right(&own.0, own.1);
            self.limits.limits.code_right(&account.0, account.1);
        }
    }

    fn settle(&mut self, right: bool) {
        if let Some((own, account)) = self.held.take() {
            if right {
                self.limits.limits.code_right(&own.0, own.1);
            } else {
                self.limits.limits.settle(&own.0, own.1);
            }
            self.limits.limits.settle(&account.0, account.1);
        }
    }
}

impl Drop for ConfirmTry<'_> {
    fn drop(&mut self) {
        self.settle(false);
    }
}

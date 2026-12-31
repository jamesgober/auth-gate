//! The sign-in limits on their own, for a program that checks passwords
//! itself. [`AuthGate`](crate::AuthGate) runs on the same code.

use core::fmt;
use core::time::Duration;
use std::net::IpAddr;
use std::sync::Arc;

use crate::{
    device::{self, DeviceToken, Known},
    error::AuthError,
    gate::{FailureReason, Presented, STEP_UP_CHECKS, STEP_UP_PERIOD},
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
/// Ask before each password check, settle the answer once:
///
/// ```
/// use auth_gate::{Credential, GateKeys, Presented, SignInLimits, UserId};
///
/// let limits = SignInLimits::builder(GateKeys::derive(&[7u8; 32])?).build()?;
/// let user = UserId::from_u128(1);
/// // A value the program changes with every new password, kept with it.
/// let version = 3u64.to_be_bytes();
/// let cred = Credential::from_version(&version);
/// let here = Presented::new();
///
/// match limits.check("alice@example.com", Some(user), Some(&cred), &here) {
///     Ok(attempt) => {
///         let right = true; // the program's own password check
///         if right {
///             let cookie = attempt.right()?; // the known-browser cookie
///             # let _ = cookie;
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
/// Rules for the program:
/// - Every refusal, and every name without an account, still costs one full
///   password hash against a dummy value, never the real hash, so a
///   refusal can't be told from a wrong password.
/// - Pass `user` only for an account that exists, and the same
///   [`Credential`] the password was saved with.
/// - Settle each [`Try`] once: right, wrong, or given back (a banned
///   account, a store error). One dropped without an answer counts as
///   wrong.
pub struct SignInLimits {
    pub(crate) keys: GateKeys,
    pub(crate) limits: Limits,
    signals: Arc<dyn SignalSink>,
    pub(crate) clock: Arc<dyn Clock>,
    session_life: Duration,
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
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(crate::gate::FAILURE_MESSAGE)
    }
}

impl std::error::Error for Refused {}

const fn refused(reason: FailureReason) -> Refused {
    Refused { reason }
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
        }
    }

    /// The limits in force.
    #[must_use]
    pub const fn throttle_policy(&self) -> &ThrottlePolicy {
        &self.limits.policy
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
    /// counts.
    ///
    /// # Errors
    ///
    /// A [`Refused`]; check nothing then, but hash a dummy value.
    pub fn check(
        &self,
        name: &str,
        user: Option<UserId>,
        cred: Option<&Credential<'_>>,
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
        self.admit(&id, user, tag, device, p, now)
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
                now,
            }),
            Ok(None) => Err(refused(FailureReason::Throttled)),
            Err(_) => Err(refused(FailureReason::Unavailable)),
        }
    }

    /// May a code at sign-in (an authenticator code, or a recovery code
    /// when `recovery`) be checked now for `user`? A known browser, shown
    /// by the cookie in `p` against `cred`, has a count of its own.
    ///
    /// # Errors
    ///
    /// A [`Refused`]: [`CodeStepLocked`](FailureReason::CodeStepLocked)
    /// when the code step is locked for now, or `Unavailable`.
    pub fn check_code(
        &self,
        user: UserId,
        recovery: bool,
        cred: Option<&Credential<'_>>,
        p: &Presented<'_>,
    ) -> Result<CodeTry<'_>, Refused> {
        let now = self.clock.now();
        let device = cred.and_then(|c| self.known(user, c, p, now));
        self.admit_code(user, device, recovery, p, now)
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
                user,
                peer: p.peer,
                now,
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

    /// A first password (a new account) or a new one: every other known
    /// browser and remembered address of the account is void from now on,
    /// and the browser and address in `p` are known at once. Returns the
    /// cookie for that browser.
    ///
    /// # Errors
    ///
    /// [`AuthError::Random`] for the cookie.
    pub fn password_set(
        &self,
        user: UserId,
        cred: &Credential<'_>,
        p: &Presented<'_>,
    ) -> Result<DeviceToken, AuthError> {
        let now = self.clock.now();
        let tag = cred.tag_with(&self.keys);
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
    now: UnixTime,
}

impl fmt::Debug for Try<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Try")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl<'a> Try<'a> {
    /// The password was right and the person is in: the address is
    /// remembered and the browser gets a known-browser cookie.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidInput`] for a name without an account or without
    /// a [`Credential`]; [`AuthError::Random`] for the cookie.
    pub fn right(self) -> Result<DeviceToken, AuthError> {
        self.password_right().done()
    }

    /// The password was right, and a second step (a code) follows: the
    /// counts are settled now, the address and the cookie come with
    /// [`SecondStep::done`].
    pub fn password_right(mut self) -> SecondStep<'a> {
        if let Some(t) = self.ticket.take() {
            self.limits.limits.succeeded(t);
        }
        SecondStep {
            limits: self.limits,
            user: self.user,
            tag: self.tag,
            peer: self.peer,
        }
    }

    /// The password was wrong.
    pub fn wrong(mut self) {
        if let Some(t) = self.ticket.take() {
            self.limits.limits.failed(t, self.now);
        }
    }

    /// Nothing was judged (a store error), or a right password for an
    /// account that may not sign in: the places go back.
    pub fn give_back(mut self) {
        if let Some(t) = self.ticket.take() {
            self.limits.limits.release(t);
        }
    }
}

impl Drop for Try<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.ticket.take() {
            self.limits.limits.failed(t, self.now);
        }
    }
}

/// A right password whose sign-in ends with a second step.
#[must_use = "call done once the second step passed"]
pub struct SecondStep<'a> {
    limits: &'a SignInLimits,
    user: Option<UserId>,
    tag: Option<[u8; 8]>,
    peer: Option<IpAddr>,
}

impl fmt::Debug for SecondStep<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecondStep")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl SecondStep<'_> {
    /// Every step passed: the address is remembered and the browser gets a
    /// known-browser cookie.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidInput`] for a name without an account or without
    /// a [`Credential`]; [`AuthError::Random`] for the cookie.
    pub fn done(self) -> Result<DeviceToken, AuthError> {
        let (Some(user), Some(tag)) = (self.user, self.tag) else {
            return Err(AuthError::InvalidInput("an account and its credential"));
        };
        let now = self.limits.clock.now();
        self.limits
            .limits
            .remember(&self.limits.keys, user, tag, self.peer, now);
        device::issue(&self.limits.keys, user, tag, now)
    }
}

/// One code at sign-in, allowed: settle it once. Dropped without an answer,
/// it counts as wrong.
#[must_use = "settle it: right, wrong or give_back"]
pub struct CodeTry<'a> {
    limits: &'a SignInLimits,
    held: Option<(ThrottleKey, Place)>,
    user: UserId,
    peer: Option<IpAddr>,
    now: UnixTime,
}

impl fmt::Debug for CodeTry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeTry")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl CodeTry<'_> {
    /// The code was right.
    pub fn right(mut self) {
        if let Some((k, place)) = self.held.take() {
            self.limits.limits.code_right(&k, place);
        }
    }

    /// The code was wrong. The account's third wrong code within an hour
    /// raises [`SignalKind::WrongCodes`].
    pub fn wrong(mut self) {
        self.settle_wrong();
    }

    /// Nothing was judged (a store error): the place goes back.
    pub fn give_back(mut self) {
        if let Some((k, place)) = self.held.take() {
            self.limits.limits.code_right(&k, place);
        }
    }

    fn settle_wrong(&mut self) {
        if let Some((k, place)) = self.held.take() {
            let l = self.limits;
            if l.limits.code_wrong(&l.keys, self.user, &k, place, self.now) {
                let p = Presented::new();
                let p = match self.peer {
                    Some(ip) => p.peer(ip),
                    None => p,
                };
                l.report(
                    SignalKind::WrongCodes,
                    80,
                    &p,
                    Some(self.user),
                    None,
                    self.now,
                );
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

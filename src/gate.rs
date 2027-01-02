//! The gate: authenticate every request, sign in, sign out.

use core::{fmt, net::IpAddr, time::Duration};
use std::sync::Arc;

use crypt_io::Zeroizing;

use crate::{
    cap::HashCap,
    challenge::{self, Challenge, Purpose},
    device::{self, DeviceToken, Known},
    error::{AuthError, StoreError},
    id::{Identifier, SessionId, UserId},
    keys::GateKeys,
    limits::{CodeTry, Credential, SignInLimits},
    memory::{MemoryIdentities, MemorySessions},
    otp::{self, TotpSecret},
    passkey::{self, Assertion, PasskeyError, RelyingParty},
    password::{Hasher, PasswordHash, PasswordPolicy},
    record::{Bindings, EndReason, Payload, SessionInfo, SessionRecord},
    signal::{SignalKind, SignalSink},
    standing::{Standing, StandingClass, StandingSnapshot},
    store::{Account, Found, IdentityStore, NewAccount, SessionStore, TotpState},
    throttle::{PeerTrust, ThrottlePolicy, ThrottleStore},
    time::{Clock, UnixTime},
    token::{self, SessionToken, TokenCheck, TokenDigest},
    webauthn::Ceremony,
};

/// Session lifetimes and checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPolicy {
    /// Ends after this long without a request. Default 30 minutes.
    pub idle: Duration,
    /// Ends this long after sign-in, however busy. Default 12 hours.
    pub absolute: Duration,
    /// Re-read the account's standing at least this often. Default 5 minutes.
    pub recheck: Duration,
    /// Record activity at most this often (one store write per interval,
    /// not per request). Default 60 seconds.
    pub touch: Duration,
    /// What a change of client network or browser does.
    pub client_change: ClientChange,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30 * 60),
            absolute: Duration::from_secs(12 * 3600),
            recheck: Duration::from_secs(5 * 60),
            touch: Duration::from_secs(60),
            client_change: ClientChange::EndWhenBoth,
        }
    }
}

/// What a session does when its client's network prefix or browser changes.
/// Every change is reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ClientChange {
    /// Carry on (mobile networks change prefix often).
    Signal,
    /// End the session when both the network and the browser changed (a
    /// copied cookie on another machine); carry on when only one did. The
    /// default.
    #[default]
    EndWhenBoth,
    /// End the session on any change.
    EndSession,
}

/// Wrong codes one second-factor prompt accepts before it stops working
/// (the user signs in with the password again; every wrong code also counts
/// toward [`ThrottlePolicy::codes`]).
pub const CODE_ATTEMPTS: u8 = 3;

/// Codes [`AuthGate::check_totp`] checks for one account per
/// [`STEP_UP_PERIOD`], right or wrong. Past that it refuses unchecked until
/// the next period; it never locks the account.
pub const STEP_UP_CHECKS: u8 = 10;

/// The period [`STEP_UP_CHECKS`] counts in.
pub const STEP_UP_PERIOD: Duration = Duration::from_secs(15 * 60);

/// How long a challenge from [`AuthGate::action_challenge`] works.
pub const ACTION_PROOF_TTL: Duration = Duration::from_secs(60);

/// Wrong passkey proofs [`AuthGate::check_passkey`] takes for one account
/// in [`STEP_UP_PERIOD`]; a right proof gives its place back. Past that it
/// refuses unchecked; it never locks the account. A count of its own, apart
/// from [`STEP_UP_CHECKS`] and from sign-in.
pub const ACTION_PROOF_CHECKS: u8 = 10;

/// What the client presented, and where from.
#[derive(Clone, Copy, Debug, Default)]
pub struct Presented<'a> {
    token: Option<&'a [u8]>,
    pub(crate) peer: Option<IpAddr>,
    user_agent: Option<&'a [u8]>,
    pub(crate) device: Option<&'a [u8]>,
}

impl<'a> Presented<'a> {
    /// Nothing presented yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            token: None,
            peer: None,
            user_agent: None,
            device: None,
        }
    }

    /// The session token, as read from the credential's location.
    #[must_use]
    pub const fn token(mut self, token: Option<&'a [u8]>) -> Self {
        self.token = token;
        self
    }

    /// The client address. The sign-in limits count by it only when the
    /// gate was told it is real ([`PeerTrust::Real`]).
    #[must_use]
    pub const fn peer(mut self, peer: IpAddr) -> Self {
        self.peer = Some(peer);
        self
    }

    /// The `User-Agent` header value.
    #[must_use]
    pub const fn user_agent(mut self, agent: Option<&'a [u8]>) -> Self {
        self.user_agent = agent;
        self
    }

    /// The known-browser cookie, if the browser sent one
    /// ([`AuthGate::device_token`]). A cookie that doesn't check out is
    /// ignored quietly.
    #[must_use]
    pub const fn device(mut self, cookie: Option<&'a [u8]>) -> Self {
        self.device = cookie;
        self
    }

    /// The token presented, if any.
    #[must_use]
    pub const fn presented_token(&self) -> Option<&'a [u8]> {
        self.token
    }

    /// The client address, if known.
    #[must_use]
    pub const fn peer_addr(&self) -> Option<IpAddr> {
        self.peer
    }
}

/// The outcome of authenticating one request.
// Kept inline: boxing the record would allocate on every request.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authentication {
    /// A guest: no credential, or one that is no good. Never a refusal by
    /// itself; authorization decides what a guest may do.
    Guest(Guest),
    /// A signed-in session.
    Member(Member),
    /// Refused at the gate: the account is banned. Its sessions are ended.
    Refused(Refusal),
}

/// Why a request is a guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guest {
    /// Nothing was presented.
    NoCredential,
    /// A credential was presented and is no good; the signal was reported.
    /// The client is never told why.
    Invalid(SignalKind),
    /// The stores could not answer; failing closed.
    Unavailable,
}

impl Guest {
    /// Whether the client should be told to drop its cookie (the token can
    /// never work again).
    #[must_use]
    pub const fn clear_cookie(&self) -> bool {
        matches!(self, Self::Invalid(_))
    }
}

/// A request refused at the gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The account is banned, until a time or with no end.
    Banned {
        /// When it lifts (`None`: permanent).
        until: Option<UnixTime>,
    },
}

/// A signed-in session, as the request sees it: a snapshot of the server's
/// record. No database was read for it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Member {
    record: SessionRecord,
    digest: TokenDigest,
}

impl Member {
    /// The account.
    #[must_use]
    pub const fn user(&self) -> UserId {
        self.record.user
    }

    /// The session's public id (bind CSRF tokens to it).
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.record.id
    }

    /// The payload stored at sign-in.
    #[must_use]
    pub const fn payload(&self) -> &Payload {
        &self.record.payload
    }

    /// The account's standing when last read.
    #[must_use]
    pub const fn standing(&self) -> StandingSnapshot {
        self.record.standing
    }

    /// When a second factor was last proven in this session.
    #[must_use]
    pub const fn factor_at(&self) -> Option<UnixTime> {
        self.record.factor_at
    }

    /// The whole record.
    #[must_use]
    pub const fn record(&self) -> &SessionRecord {
        &self.record
    }

    /// The token digest, for ending exactly this session.
    #[must_use]
    pub const fn digest(&self) -> &TokenDigest {
        &self.digest
    }
}

impl fmt::Debug for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Member")
            .field("user", &self.record.user)
            .field("session", &self.record.id)
            .finish_non_exhaustive()
    }
}

/// The result of a sign-in step.
#[derive(Debug)]
pub enum SignIn {
    /// Proven: hand it to [`AuthGate::issue`] to start the session.
    Verified(Verified),
    /// The password was right and the account has a second factor: carry
    /// the challenge through the code form ([`AuthGate::second_factor`]).
    /// Not signed in yet.
    NeedsSecondFactor(Challenge),
    /// Refused. Show [`Failure::message`]: the same for every reason.
    Failed(Failure),
}

/// Proof that an account passed sign-in. Only the gate makes one, and
/// [`AuthGate::issue`] consumes it, so a session cannot be issued without
/// a sign-in.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    user: UserId,
    factor_at: Option<UnixTime>,
    /// Ties a known-browser cookie to the account's current password.
    password: [u8; 8],
}

impl Verified {
    /// The account.
    #[must_use]
    pub const fn user(&self) -> UserId {
        self.user
    }

    /// When a second factor was proven, if one was.
    #[must_use]
    pub const fn factor_at(&self) -> Option<UnixTime> {
        self.factor_at
    }
}

/// Why a sign-in step failed: for logs and audit only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureReason {
    /// No such account.
    UnknownAccount,
    /// Wrong password.
    WrongPassword,
    /// Refused unchecked by the sign-in limits (a paused address or pair,
    /// or the name's ration was empty). The password may have been right.
    Throttled,
    /// The account is locked: a [`Standing::Locked`], a lock set before
    /// 0.6, or the step-up check's count for the period is spent.
    Locked,
    /// The code step at sign-in is locked after too many wrong codes;
    /// recovery codes and passkeys still work.
    CodeStepLocked,
    /// The account is banned.
    Banned,
    /// The account has no password (passkey only).
    NoPassword,
    /// The identifier or password broke a limit.
    InvalidInput,
    /// A wrong second-factor code.
    WrongCode,
    /// A replayed code.
    Replayed,
    /// The challenge was not ours, expired, or used.
    Challenge,
    /// A passkey was refused.
    Passkey(PasskeyError),
    /// A store could not answer.
    Unavailable,
    /// Too many password hashes at once: no place came free in time (see
    /// [`HashCap`](crate::HashCap)). Nothing was checked or counted. Its
    /// message is [`BUSY_MESSAGE`](crate::BUSY_MESSAGE).
    Busy,
}

/// A refused sign-in step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    reason: FailureReason,
}

/// The one message shown for every failed sign-in, so a response never says
/// whether an account exists, or whether a refused password was right.
pub const FAILURE_MESSAGE: &str = "That didn't work. If you're sure, wait a minute or use a browser you've signed in with before.";

impl Failure {
    /// Why, for audit.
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

    /// What to show the user: the same text for every reason but
    /// [`Busy`](FailureReason::Busy), which depends only on how busy the
    /// program is and says so ([`BUSY_MESSAGE`](crate::BUSY_MESSAGE)).
    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self.reason {
            FailureReason::Busy => crate::cap::BUSY_MESSAGE,
            _ => FAILURE_MESSAGE,
        }
    }
}

fn failed(reason: FailureReason) -> SignIn {
    SignIn::Failed(Failure { reason })
}

/// A new session: give the token to the client once.
#[derive(Debug)]
pub struct Issued {
    /// The token (the cookie value).
    pub token: SessionToken,
    /// The server's record.
    pub record: SessionRecord,
}

/// Configures an [`AuthGate`]. Start with [`AuthGate::builder`].
#[must_use = "a builder does nothing until `build` is called"]
pub struct AuthGateBuilder {
    keys: GateKeys,
    identities: Option<Arc<dyn IdentityStore>>,
    sessions: Option<Arc<dyn SessionStore>>,
    signals: Option<Arc<dyn SignalSink>>,
    clock: Option<Arc<dyn Clock>>,
    password: PasswordPolicy,
    session: SessionPolicy,
    throttle: Option<Arc<dyn ThrottleStore>>,
    limits: ThrottlePolicy,
    trust: PeerTrust,
    cap: HashCap,
}

impl AuthGateBuilder {
    /// How many password hashes run at once, and how long a sign-in waits
    /// for one (see [`HashCap`]). The default waits in the caller's thread,
    /// up to a second, or four for a known browser: right when sign-ins run on a thread pool (with
    /// web-net 0.17 or later, routes marked `.work(WorkClass::Io)`). A
    /// sign-in handler that runs on an event loop takes
    /// [`HashCap::blocking`]: no waiting, `Busy` at once.
    pub const fn hash_cap(mut self, cap: HashCap) -> Self {
        self.cap = cap;
        self
    }

    /// Where accounts live. Default: a new [`MemoryIdentities`].
    pub fn identities(mut self, store: Arc<dyn IdentityStore>) -> Self {
        self.identities = Some(store);
        self
    }

    /// Where sessions live. Default: a new [`MemorySessions`].
    pub fn sessions(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.sessions = Some(store);
        self
    }

    /// Where signals go: the security bridge. Default: a
    /// [`MemorySignals`](crate::MemorySignals) ring, so nothing is dropped silently; a deployed
    /// gate is always wired to the bridge.
    pub fn signals(mut self, sink: Arc<dyn SignalSink>) -> Self {
        self.signals = Some(sink);
        self
    }

    /// The clock. Default: the system clock.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Password rules and hashing cost.
    pub fn password_policy(mut self, policy: PasswordPolicy) -> Self {
        self.password = policy;
        self
    }

    /// Session lifetimes and checks.
    pub fn session_policy(mut self, policy: SessionPolicy) -> Self {
        self.session = policy;
        self
    }

    /// The sign-in limits. Default: [`ThrottlePolicy::default`].
    pub fn throttle_policy(mut self, policy: ThrottlePolicy) -> Self {
        self.limits = policy;
        self
    }

    /// Where the sign-in limits are counted. Default: a new
    /// [`MemoryThrottle`](crate::MemoryThrottle). A program on more than one node passes one
    /// shared store, or each node counts on its own.
    pub fn throttle_store(mut self, store: Arc<dyn ThrottleStore>) -> Self {
        self.throttle = Some(store);
        self
    }

    /// Whether [`Presented::peer`] is the real client address. Default
    /// [`PeerTrust::Unknown`]: the limits by address are off, and only the
    /// name and known browsers count. With `PeerTrust::Unknown` there's only
    /// one bucket, so one stranger takes every place from an owner on a new
    /// browser. Say [`PeerTrust::Real`] when the address is the client's
    /// own: the direct peer with no proxy in front, or the address from a
    /// header that a proxy you run sets.
    pub fn peer_trust(mut self, trust: PeerTrust) -> Self {
        self.trust = trust;
        self
    }

    /// Build the gate. Without [`PeerTrust::Real`] it reports
    /// [`SignalKind::AddressesNotTrusted`] once, so the program sees at
    /// start that it runs without the limits by address.
    ///
    /// # Errors
    ///
    /// [`AuthError::Crypto`] or [`AuthError::Random`] while preparing the
    /// password hasher.
    pub fn build(self) -> Result<AuthGate, AuthError> {
        let hasher = Hasher::new(self.password, *self.keys.pepper)?;
        let mut lim = SignInLimits::builder(self.keys)
            .throttle_policy(self.limits)
            .peer_trust(self.trust)
            .session_life(self.session.absolute)
            .hash_cap(self.cap);
        if let Some(store) = self.throttle {
            lim = lim.throttle_store(store);
        }
        if let Some(sink) = self.signals {
            lim = lim.signals(sink);
        }
        if let Some(clock) = self.clock {
            lim = lim.clock(clock);
        }
        let gate = AuthGate {
            hasher,
            identities: self
                .identities
                .unwrap_or_else(|| Arc::new(MemoryIdentities::new())),
            sessions: self
                .sessions
                .unwrap_or_else(|| Arc::new(MemorySessions::new())),
            session: self.session,
            lim: lim.build()?,
        };
        Ok(gate)
    }
}

/// How long a pending second factor or a passkey challenge lasts.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);

/// Authentication: turns an unknown visitor into a guest or a signed-in
/// session, and runs sign-in and sign-out. Protocol-free: the caller reads
/// the token from wherever the credential lives and writes cookies itself.
///
/// ```
/// use std::sync::Arc;
/// use auth_gate::{Authentication, AuthGate, GateKeys, PasswordPolicy, Presented, SignIn, Payload, Standing};
///
/// let gate = AuthGate::builder(GateKeys::derive(&[7u8; 32])?)
///     .password_policy(PasswordPolicy::insecure_for_tests())
///     .build()?;
/// gate.create_account("alice@example.com", "correct horse battery", Standing::Active, &["member"])?;
///
/// // Sign in, then issue the session.
/// let SignIn::Verified(proof) = gate.sign_in("alice@example.com", "correct horse battery", &Presented::new()) else {
///     panic!("sign-in failed");
/// };
/// let issued = gate.issue(proof, Payload::EMPTY, &Presented::new())?;
///
/// // Every request: authenticate the token.
/// let visit = Presented::new().token(Some(issued.token.as_str().as_bytes()));
/// assert!(matches!(gate.authenticate(&visit), Authentication::Member(_)));
///
/// // Sign out: the same token is a guest from now on.
/// gate.sign_out(&visit)?;
/// assert!(matches!(gate.authenticate(&visit), Authentication::Guest(_)));
/// # Ok::<(), auth_gate::AuthError>(())
/// ```
pub struct AuthGate {
    hasher: Hasher,
    identities: Arc<dyn IdentityStore>,
    sessions: Arc<dyn SessionStore>,
    session: SessionPolicy,
    /// The keys, clock, signals and sign-in limits: the same code a program
    /// with its own password check runs.
    lim: SignInLimits,
}

impl fmt::Debug for AuthGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthGate")
            .field("session", &self.session)
            .field("limits", &self.lim.limits.policy)
            .field("peer_trust", &self.lim.limits.trust)
            .finish_non_exhaustive()
    }
}

impl AuthGate {
    /// Start configuring a gate with these keys.
    pub fn builder(keys: GateKeys) -> AuthGateBuilder {
        AuthGateBuilder {
            keys,
            identities: None,
            sessions: None,
            signals: None,
            clock: None,
            password: PasswordPolicy::new(),
            session: SessionPolicy::default(),
            throttle: None,
            limits: ThrottlePolicy::default(),
            trust: PeerTrust::default(),
            cap: HashCap::default(),
        }
    }

    /// The clock's now.
    #[must_use]
    pub fn now(&self) -> UnixTime {
        self.lim.clock.now()
    }

    /// The keys (for the CSRF key).
    #[must_use]
    pub fn keys(&self) -> &GateKeys {
        &self.lim.keys
    }

    /// The identity store.
    #[must_use]
    pub fn identities(&self) -> &Arc<dyn IdentityStore> {
        &self.identities
    }

    /// The session store.
    #[must_use]
    pub fn sessions(&self) -> &Arc<dyn SessionStore> {
        &self.sessions
    }

    /// The session policy.
    #[must_use]
    pub fn session_policy(&self) -> &SessionPolicy {
        &self.session
    }

    /// The sign-in limits.
    #[must_use]
    pub fn throttle_policy(&self) -> &ThrottlePolicy {
        &self.lim.limits.policy
    }

    /// The hash cap in force.
    #[must_use]
    pub const fn hash_cap(&self) -> &HashCap {
        self.lim.hash_cap()
    }

    /// Before a sign-in's body is read: `Some(pause)` when the try would be
    /// told `Busy` even from a new address (see
    /// [`SignInLimits::refuse_early`]).
    #[must_use]
    pub fn refuse_early(&self, p: &Presented<'_>) -> Option<Duration> {
        self.lim.refuse_early(p)
    }

    /// The account a known-browser cookie names, by its signature and age
    /// alone (see [`SignInLimits::known_browser`]).
    #[must_use]
    pub fn known_browser(&self, cookie: &[u8]) -> Option<UserId> {
        self.lim.known_browser(cookie)
    }

    /// Whether the gate counts by client address: [`PeerTrust::Real`], or
    /// [`PeerTrust::Unknown`] with the limits by address off.
    #[must_use]
    pub fn peer_trust(&self) -> PeerTrust {
        self.lim.limits.trust
    }

    /// The known-browser cookie for a sign-in that just passed: give it to
    /// the browser with the session cookie (see [`DeviceToken`]). Its next
    /// sign-ins to this account get their own allowance, until the password
    /// changes or [`DEVICE_TTL`](crate::DEVICE_TTL) passes.
    ///
    /// # Errors
    ///
    /// [`AuthError::Random`].
    pub fn device_token(&self, verified: &Verified) -> Result<DeviceToken, AuthError> {
        device::issue(
            &self.lim.keys,
            verified.user,
            verified.password,
            self.lim.clock.now(),
        )
    }

    /// The presented known-browser cookie, when it checks out for `account`.
    fn known(&self, account: &Account, p: &Presented<'_>, now: UnixTime) -> Option<Known> {
        let tag = device::password_tag(&self.lim.keys, account.password.as_ref());
        self.lim.known(account.user, &Credential::tag(tag), p, now)
    }

    /// A complete sign-in, every factor passed: the address is remembered
    /// for the account (with [`PeerTrust::Real`]), and the proof made.
    fn complete(
        &self,
        account: &Account,
        factor_at: Option<UnixTime>,
        p: &Presented<'_>,
        now: UnixTime,
    ) -> Verified {
        let password = device::password_tag(&self.lim.keys, account.password.as_ref());
        self.lim
            .limits
            .remember(&self.lim.keys, account.user, password, p.peer, now);
        Verified {
            user: account.user,
            factor_at,
            password,
        }
    }

    /// Forget the addresses `user` signed in from. They are personal data
    /// (kept as keyed digests of an IPv4 /24 or IPv6 /48, at most
    /// [`ThrottlePolicy::known_addresses`], for
    /// [`ThrottlePolicy::remember_address`]): call this when the account is
    /// deleted. A password change forgets them by itself.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn forget_known_addresses(&self, user: UserId) -> Result<(), AuthError> {
        Ok(self.lim.limits.forget(&self.lim.keys, user)?)
    }

    fn report(
        &self,
        kind: SignalKind,
        confidence: u8,
        p: &Presented<'_>,
        user: Option<UserId>,
        session: Option<SessionId>,
        at: UnixTime,
    ) {
        self.lim.report(kind, confidence, p, user, session, at);
    }

    fn bindings(&self, user: UserId, p: &Presented<'_>) -> Bindings {
        Bindings::compute(&self.lim.keys.binding, user, p.peer, p.user_agent)
    }

    // ------------------------------------------------------------ request

    /// Authenticate one request. Reads memory only, except for a standing
    /// re-check at most once per [`SessionPolicy::recheck`] per session.
    #[must_use]
    pub fn authenticate(&self, p: &Presented<'_>) -> Authentication {
        let Some(raw) = p.token else {
            return Authentication::Guest(Guest::NoCredential);
        };
        let now = self.lim.clock.now();
        let invalid = |kind: SignalKind, confidence: u8, user, session| {
            self.report(kind, confidence, p, user, session, now);
            Authentication::Guest(Guest::Invalid(kind))
        };
        let digest = match token::check(&self.lim.keys, raw) {
            TokenCheck::Valid(d) => d,
            TokenCheck::Malformed | TokenCheck::UnknownKey => {
                return invalid(SignalKind::MalformedToken, 50, None, None);
            }
            TokenCheck::RetiredKey => return invalid(SignalKind::RetiredKeyToken, 90, None, None),
            TokenCheck::BadSignature => return invalid(SignalKind::ForgedToken, 90, None, None),
        };
        let found = match self.sessions.find(&digest) {
            Ok(f) => f,
            Err(_) => return Authentication::Guest(Guest::Unavailable),
        };
        let mut rec = match found {
            Found::Unknown => return invalid(SignalKind::UnknownSession, 60, None, None),
            Found::Ended(t) => {
                let here = self.bindings(t.user, p);
                return match t.reason {
                    EndReason::Expired => {
                        invalid(SignalKind::ExpiredSession, 80, Some(t.user), None)
                    }
                    _ if here.same_client(&t.bindings) => {
                        invalid(SignalKind::StaleToken, 70, Some(t.user), None)
                    }
                    _ => invalid(SignalKind::ReplayedToken, 60, Some(t.user), None),
                };
            }
            Found::Live(r) => r,
        };
        if rec.expired(now) {
            let _ = self.sessions.end(&digest, EndReason::Expired, now);
            return invalid(SignalKind::ExpiredSession, 90, Some(rec.user), Some(rec.id));
        }
        let mut changed = false;

        // Standing: from the snapshot, re-read when due.
        if now >= rec.recheck_at {
            match self.identities.standing(rec.user) {
                Ok(Some(standing)) => {
                    if standing.ends_sessions(now) {
                        let _ = self.sessions.end_all(rec.user, EndReason::RevokedAll, now);
                        self.report(
                            SignalKind::BannedSession,
                            90,
                            p,
                            Some(rec.user),
                            Some(rec.id),
                            now,
                        );
                        return Authentication::Refused(Refusal::Banned {
                            until: standing.at(now).expires(),
                        });
                    }
                    rec.standing = standing.snapshot(now);
                    let next = now + self.session.recheck;
                    rec.recheck_at = standing.expires().map_or(next, |e| e.min(next));
                    changed = true;
                }
                Ok(None) => {
                    // The account is gone.
                    let _ = self.sessions.end(&digest, EndReason::Revoked, now);
                    return Authentication::Guest(Guest::Invalid(SignalKind::UnknownSession));
                }
                Err(_) => return Authentication::Guest(Guest::Unavailable),
            }
        } else if rec.standing.class == StandingClass::Banned {
            return Authentication::Refused(Refusal::Banned {
                until: rec.standing.until,
            });
        }

        // The client: the network prefix on every request; the keyed
        // browser hash when the prefix moved or at the touch interval.
        // Report a change once, then follow it.
        let touch_due = now.since(rec.last_seen) >= duration_ms(self.session.touch);
        let network_moved = !rec.bindings.network_is(p.peer);
        if network_moved || touch_due {
            let here = self.bindings(rec.user, p);
            let agent_moved = !here.same_agent(&rec.bindings);
            if network_moved || agent_moved {
                self.report(
                    SignalKind::ClientChanged,
                    50,
                    p,
                    Some(rec.user),
                    Some(rec.id),
                    now,
                );
                let end = match self.session.client_change {
                    ClientChange::Signal => false,
                    ClientChange::EndWhenBoth => network_moved && agent_moved,
                    ClientChange::EndSession => true,
                };
                if end {
                    let _ = self.sessions.end(&digest, EndReason::Revoked, now);
                    return Authentication::Guest(Guest::Invalid(SignalKind::ClientChanged));
                }
                rec.bindings = here;
                changed = true;
            }
        }

        // Activity, at most once per touch interval.
        if touch_due {
            rec.last_seen = now;
            rec.idle_until = (now + self.session.idle).min(rec.absolute_until);
            changed = true;
        }
        if changed {
            match self.sessions.update(&digest, &rec) {
                Ok(true) => {}
                // Ended meanwhile (signed out on another node).
                Ok(false) => return Authentication::Guest(Guest::Invalid(SignalKind::StaleToken)),
                Err(_) => return Authentication::Guest(Guest::Unavailable),
            }
        }
        Authentication::Member(Member {
            record: rec,
            digest,
        })
    }

    // ------------------------------------------------------------ sign-in

    /// Check an identifier and password. Unknown accounts, wrong passwords,
    /// blocked accounts and sign-ins the limits refuse all fail the same way
    /// and cost the same Argon2id work; the real reason goes to the signal
    /// and to [`Failure::reason`]. The limits are in [`ThrottlePolicy`].
    ///
    /// Argon2id takes tens of milliseconds by design: call it off any
    /// connection-serving thread.
    #[must_use]
    pub fn sign_in(&self, identifier: &str, password: &str, p: &Presented<'_>) -> SignIn {
        // A place to hash first, before the name is looked up, so `Busy`
        // never depends on the name.
        let Ok(_slot) = self.lim.hash_slot(p) else {
            return failed(FailureReason::Busy);
        };
        let now = self.lim.clock.now();
        let Ok(id) = Identifier::new(identifier) else {
            let _ = self.hasher.dummy_check();
            return failed(FailureReason::InvalidInput);
        };
        // One read, whether or not the account exists.
        let account = match self.identities.account_by_identifier(&id) {
            Ok(a) => a,
            Err(_) => {
                let _ = self.hasher.dummy_check();
                return failed(FailureReason::Unavailable);
            }
        };
        let user = account.as_ref().map(|a| a.user);
        let device = account.as_ref().and_then(|a| self.known(a, p, now));
        let password_tag = account
            .as_ref()
            .map(|a| device::password_tag(&self.lim.keys, a.password.as_ref()));
        // Places are taken before the check, the same way for names with
        // and without an account.
        let attempt = match self.lim.admit(&id, user, password_tag, device, p, now) {
            Ok(a) => a,
            Err(r) => {
                let _ = self.hasher.dummy_check();
                return failed(r.reason());
            }
        };
        let Some(account) = account else {
            let _ = self.hasher.dummy_check();
            self.report(SignalKind::SignInUnknown, 50, p, None, None, now);
            attempt.wrong();
            return failed(FailureReason::UnknownAccount);
        };
        let Some(hash) = account.password.clone() else {
            let _ = self.hasher.dummy_check();
            attempt.wrong();
            return failed(FailureReason::NoPassword);
        };
        // The hash is checked even for blocked accounts, so timing does not
        // tell a blocked account from a wrong password.
        let ok = self.hasher.check(&hash, password.as_bytes());
        if blocked(&account, now) {
            if ok {
                attempt.give_back();
            } else {
                attempt.wrong();
            }
            self.report(SignalKind::SignInBlocked, 90, p, user, None, now);
            let reason = if account.standing.ends_sessions(now) {
                FailureReason::Banned
            } else {
                FailureReason::Locked
            };
            return failed(reason);
        }
        if !ok {
            self.report(SignalKind::SignInFailed, 70, p, user, None, now);
            attempt.wrong();
            return failed(FailureReason::WrongPassword);
        }
        // The address and the cookie come with `complete`, once every step
        // passed.
        let mut attempt = attempt;
        attempt.passed();
        let mut account = account;
        if self.hasher.needs_rehash(&hash) {
            // The new hash is the one the cookie and the remembered address
            // are tied to from now on. It voids the account's other known
            // browsers once (see `PasswordPolicy`).
            if let Ok(new) = self.hasher.hash(password) {
                if self
                    .identities
                    .set_password(account.user, new.clone())
                    .is_ok()
                {
                    account.password = Some(new);
                }
            }
        }
        self.after_first_factor(&account, p, now)
    }

    fn after_first_factor(&self, account: &Account, p: &Presented<'_>, now: UnixTime) -> SignIn {
        let wants_second = account.totp.as_ref().is_some_and(|t| t.confirmed);
        if !wants_second {
            return SignIn::Verified(self.complete(account, None, p, now));
        }
        match challenge::issue(
            &self.lim.keys,
            Purpose::SecondFactor,
            Some(account.user),
            now + CHALLENGE_TTL,
        ) {
            Ok(c) => SignIn::NeedsSecondFactor(c),
            Err(_) => failed(FailureReason::Unavailable),
        }
    }

    /// The second step: `code` is a TOTP code or a recovery code, for the
    /// challenge [`sign_in`](Self::sign_in) returned (its text form). Each
    /// challenge and each code works once.
    #[must_use]
    pub fn second_factor(&self, challenge_text: &str, code: &str, p: &Presented<'_>) -> SignIn {
        let now = self.lim.clock.now();
        let opened = challenge::from_text(challenge_text)
            .and_then(|raw| challenge::open(&self.lim.keys, &raw, Purpose::SecondFactor, now));
        let Some(opened) = opened else {
            self.report(SignalKind::FactorFailed, 60, p, None, None, now);
            return failed(FailureReason::Challenge);
        };
        let Some(user) = opened.user else {
            return failed(FailureReason::Challenge);
        };
        let account = match self.identities.account(user) {
            Ok(Some(a)) => a,
            Ok(None) => return failed(FailureReason::UnknownAccount),
            Err(_) => return failed(FailureReason::Unavailable),
        };
        if blocked(&account, now) {
            return failed(FailureReason::Banned);
        }
        // A prompt accepts at most CODE_ATTEMPTS codes, across every node
        // that shares the session store.
        let mut attempt = None;
        for i in 0..CODE_ATTEMPTS {
            match self.sessions.use_once(
                challenge::attempt_key(&self.lim.keys, &opened.once_key, i),
                opened.expires,
                now,
            ) {
                Ok(true) => {
                    attempt = Some(i);
                    break;
                }
                Ok(false) => {}
                Err(_) => return failed(FailureReason::Unavailable),
            }
        }
        if attempt.is_none() {
            self.report(SignalKind::FactorFailed, 80, p, Some(user), None, now);
            return failed(FailureReason::Challenge);
        }
        // The account's third wrong code in an hour, across prompts: somebody
        // has the password, or the owner mistypes again and again.
        let wrong = |this: &Self, attempt: CodeTry<'_>| {
            this.report(SignalKind::FactorFailed, 70, p, Some(user), None, now);
            attempt.wrong();
            failed(FailureReason::WrongCode)
        };
        // Counted before it is checked: per account, with one count of
        // their own for all its known browsers, so a stranger who has only
        // the password can't lock the owner's browsers out of this step.
        let recovery = otp::is_recovery_shape(code);
        let device = self.known(&account, p, now);
        let attempt = match self.lim.admit_code(user, device, recovery, p, now) {
            Ok(a) => a,
            Err(r) => return failed(r.reason()),
        };
        // A store error after this gives the place back: no code was judged.
        let unavailable = |attempt: CodeTry<'_>| {
            attempt.give_back();
            failed(FailureReason::Unavailable)
        };
        let step = if recovery {
            None
        } else {
            let step = account
                .totp
                .as_ref()
                .filter(|t| t.confirmed)
                .and_then(|t| otp::totp_check(&t.secret, code, now));
            if step.is_none() {
                return wrong(self, attempt);
            }
            step
        };
        // A recovery code the store says is wrong leaves the prompt open for
        // the right one. Every other code consumes the challenge before the
        // code is used, so a replayed challenge never uses up a code.
        let digest = if recovery {
            otp::recovery_digest(&self.lim.keys, code)
        } else {
            None
        };
        if recovery {
            let known = match &digest {
                Some(d) => self.identities.has_recovery_code(user, d),
                None => Ok(Some(false)),
            };
            match known {
                Ok(Some(false)) => return wrong(self, attempt),
                Ok(_) => {}
                Err(_) => return unavailable(attempt),
            }
        }
        match self.sessions.use_once(opened.once_key, opened.expires, now) {
            Ok(true) => {}
            Ok(false) => {
                attempt.wrong();
                self.report(SignalKind::FactorReplayed, 90, p, Some(user), None, now);
                return failed(FailureReason::Replayed);
            }
            Err(_) => return unavailable(attempt),
        }
        let accepted = match step {
            Some(step) => match self.identities.advance_totp(user, step) {
                Ok(true) => true,
                Ok(false) => {
                    self.report(SignalKind::FactorReplayed, 80, p, Some(user), None, now);
                    false
                }
                Err(_) => return unavailable(attempt),
            },
            None => match digest.map(|d| self.identities.use_recovery_code(user, &d)) {
                Some(Ok(true)) => true,
                Some(Err(_)) => return unavailable(attempt),
                _ => false,
            },
        };
        if !accepted {
            return wrong(self, attempt);
        }
        let mut attempt = attempt;
        attempt.passed();
        SignIn::Verified(self.complete(&account, Some(now), p, now))
    }

    /// Start a session for a verified sign-in. Any session the client
    /// presented is ended first (session fixation defence): every sign-in
    /// gets a new token.
    ///
    /// # Errors
    ///
    /// [`AuthError`] if the stores fail or the account is gone; no session
    /// exists then.
    pub fn issue(
        &self,
        verified: Verified,
        payload: Payload,
        p: &Presented<'_>,
    ) -> Result<Issued, AuthError> {
        let now = self.lim.clock.now();
        if let Some(raw) = p.token {
            if let TokenCheck::Valid(old) = token::check(&self.lim.keys, raw) {
                self.sessions.end(&old, EndReason::Replaced, now)?;
            }
        }
        let standing = self
            .identities
            .standing(verified.user)?
            .ok_or(AuthError::Store(StoreError::NotFound))?;
        if standing.blocks_sign_in(now) {
            return Err(AuthError::InvalidInput("account may not sign in"));
        }
        let (tok, digest) = token::issue(&self.lim.keys)?;
        let absolute = now + self.session.absolute;
        let next = now + self.session.recheck;
        let record = SessionRecord {
            id: SessionId::generate()?,
            user: verified.user,
            created: now,
            last_seen: now,
            idle_until: (now + self.session.idle).min(absolute),
            absolute_until: absolute,
            recheck_at: standing.expires().map_or(next, |e| e.min(next)),
            standing: standing.snapshot(now),
            bindings: self.bindings(verified.user, p),
            factor_at: verified.factor_at,
            payload,
        };
        self.sessions.insert(digest, record)?;
        Ok(Issued { token: tok, record })
    }

    /// End the session whose token the client presented. Returns whether
    /// there was one.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn sign_out(&self, p: &Presented<'_>) -> Result<bool, AuthError> {
        let Some(raw) = p.token else { return Ok(false) };
        let TokenCheck::Valid(d) = token::check(&self.lim.keys, raw) else {
            return Ok(false);
        };
        Ok(self
            .sessions
            .end(&d, EndReason::SignedOut, self.lim.clock.now())?
            .is_some())
    }

    /// End exactly the session of `member`.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn end_session(&self, member: &Member) -> Result<bool, AuthError> {
        Ok(self
            .sessions
            .end(member.digest(), EndReason::SignedOut, self.lim.clock.now())?
            .is_some())
    }

    /// End every session of `user` (sign out everywhere).
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn sign_out_everywhere(&self, user: UserId) -> Result<u32, AuthError> {
        Ok(self
            .sessions
            .end_all(user, EndReason::RevokedAll, self.lim.clock.now())?)
    }

    /// The live sessions of `user`.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn sessions_of(&self, user: UserId) -> Result<Vec<SessionInfo>, AuthError> {
        Ok(self.sessions.sessions_of(user)?)
    }

    // ------------------------------------------------------------ accounts

    /// Hash a password under the policy (for a store adapter's sign-up). It
    /// counts as a new account's in the hash cap (see [`HashCap`]).
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidInput`] for a length outside the policy;
    /// [`AuthError::Busy`] when no place came free in time.
    pub fn hash_password(&self, password: &str) -> Result<PasswordHash, AuthError> {
        let _slot = self.lim.hash_slot_sign_up().map_err(|_| AuthError::Busy)?;
        self.hasher.hash(password)
    }

    /// Create an account with a password.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidInput`] for a bad identifier or password;
    /// [`StoreError::AlreadyExists`] if the identifier is taken;
    /// [`AuthError::Busy`] when no place came free in time.
    pub fn create_account(
        &self,
        identifier: &str,
        password: &str,
        standing: Standing,
        roles: &[&str],
    ) -> Result<UserId, AuthError> {
        let identifier = Identifier::new(identifier)?;
        let password = Some(self.hash_password(password)?);
        Ok(self.identities.create(NewAccount {
            identifier,
            password,
            standing,
            roles: roles.iter().map(|r| Box::from(*r)).collect(),
            tenant: None,
            created: self.lim.clock.now(),
        })?)
    }

    /// Change a password: every session of the account ends, and every
    /// known-browser cookie and remembered address with it, except the
    /// browser and the address this change comes from. Give the returned
    /// [`DeviceToken`] to that browser, so the owner who changes the
    /// password during an attack isn't a stranger to their own account
    /// afterwards.
    ///
    /// Call it only after the person proved who they are: the old password,
    /// a passkey, or a reset link sent by email. A reset by email uses this
    /// call too. Never call it on a session alone.
    ///
    /// # Errors
    ///
    /// [`AuthError::InvalidInput`] for a length outside the policy;
    /// [`AuthError::Busy`] when no place came free in time (it counts like
    /// a try from the account's known browser); [`AuthError::Store`]
    /// when the password could not be stored, or [`AuthError::Random`] for
    /// the token. [`AuthError::SessionsLeft`] when the password is changed
    /// but the sessions could not be ended, after one more try: end them
    /// with [`sign_out_everywhere`](Self::sign_out_everywhere).
    pub fn change_password(
        &self,
        user: UserId,
        new_password: &str,
        p: &Presented<'_>,
    ) -> Result<DeviceToken, AuthError> {
        let slot = self
            .lim
            .hash_slot_for(user, p)
            .map_err(|_| AuthError::Busy)?;
        let hash = self.hasher.hash(new_password)?;
        drop(slot);
        let tag = device::password_tag(&self.lim.keys, Some(&hash));
        self.identities.set_password(user, hash)?;
        let now = self.lim.clock.now();
        if self
            .sessions
            .end_all(user, EndReason::RevokedAll, now)
            .is_err()
        {
            self.sessions
                .end_all(user, EndReason::RevokedAll, now)
                .map_err(AuthError::SessionsLeft)?;
        }
        // The same work as a program's own `password_set`.
        self.lim.password_set(user, None, &Credential::tag(tag), p)
    }

    /// The known-browser cookie for somebody already signed in (the
    /// [`Member`]'s user and session), after they type their password again: for people who were signed in when the
    /// program moved to this version and so have no cookie yet, or who
    /// cleared it. The address is remembered too. The password is the
    /// proof; a session alone never gets a cookie.
    ///
    /// `user` and `session` must come from [`authenticate`](Self::authenticate)
    /// for this request: the gate doesn't look the session up again. Ask
    /// only in a session you'd otherwise trust.
    ///
    /// Counted like [`check_totp`](Self::check_totp): [`STEP_UP_CHECKS`]
    /// per [`STEP_UP_PERIOD`] per account, a count of its own, right or
    /// wrong, that never locks the account or touches its sign-in limits.
    /// Each session also gets 10 wrong tries in its life, so a stolen
    /// session is no way to guess the password: past that it refuses that
    /// session with `Locked`, and the person signs in again. A right
    /// password gives its place back, so an owner who stays signed in can
    /// confirm as often as the account's count allows. With the in-memory
    /// throttle store a restart forgets these counts; a shared
    /// [`ThrottleStore`] keeps them.
    ///
    /// # Errors
    ///
    /// A [`Failure`]: `WrongPassword`, `Locked` when the count is used up or
    /// the account may not sign in, `Banned`, `NoPassword`, `UnknownAccount`
    /// or `Unavailable`.
    pub fn confirm_password(
        &self,
        user: UserId,
        session: SessionId,
        password: &str,
        p: &Presented<'_>,
    ) -> Result<DeviceToken, Failure> {
        let refuse = |reason| Err(Failure { reason });
        let Ok(_slot) = self.lim.hash_slot(p) else {
            return refuse(FailureReason::Busy);
        };
        let now = self.lim.clock.now();
        let id = session;
        let session = Some(session);
        let account = match self.identities.account(user) {
            Ok(Some(a)) => a,
            Ok(None) => return refuse(FailureReason::UnknownAccount),
            Err(_) => return refuse(FailureReason::Unavailable),
        };
        if account.standing.blocks_sign_in(now) {
            self.report(SignalKind::SignInBlocked, 90, p, Some(user), session, now);
            return refuse(if account.standing.ends_sessions(now) {
                FailureReason::Banned
            } else {
                FailureReason::Locked
            });
        }
        // A session gets a few wrong passwords in its life, so a stolen
        // session is no way to guess the password; the account's count
        // takes right and wrong ones alike.
        let attempt = match self.lim.check_confirm(user, id, p) {
            Ok(a) => a,
            Err(r) => return refuse(r.reason()),
        };
        let Some(hash) = account.password.as_ref() else {
            let _ = self.hasher.dummy_check();
            attempt.give_back();
            return refuse(FailureReason::NoPassword);
        };
        if !self.hasher.check(hash, password.as_bytes()) {
            attempt.wrong();
            self.report(SignalKind::SignInFailed, 70, p, Some(user), session, now);
            return refuse(FailureReason::WrongPassword);
        }
        let tag = device::password_tag(&self.lim.keys, Some(hash));
        attempt.right(&Credential::tag(tag)).map_err(|_| Failure {
            reason: FailureReason::Unavailable,
        })
    }

    /// Set an account's standing. A ban ends every session at once; other
    /// standings reach live sessions at their next standing re-check.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn set_standing(&self, user: UserId, standing: Standing) -> Result<(), AuthError> {
        let now = self.lim.clock.now();
        let ends = standing.ends_sessions(now);
        self.identities.set_standing(user, standing)?;
        if ends {
            self.sessions.end_all(user, EndReason::RevokedAll, now)?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ factors

    /// Start TOTP enrolment: a new secret. Show [`TotpSecret::uri`] as a QR
    /// code, then [`confirm_totp`](Self::confirm_totp) with the first code.
    /// Sign-in asks for codes only once a secret is confirmed. Enrolling
    /// again (a new phone) keeps the confirmed secret working until the new
    /// one is confirmed, so an abandoned enrolment never turns the second
    /// factor off.
    ///
    /// # Errors
    ///
    /// [`AuthError`].
    pub fn enroll_totp(&self, user: UserId) -> Result<TotpSecret, AuthError> {
        let secret = TotpSecret::generate()?;
        let current = self
            .identities
            .account(user)?
            .ok_or(AuthError::Store(StoreError::NotFound))?
            .totp;
        let state = match current {
            Some(t) if t.confirmed => TotpState {
                pending: Some(secret.clone()),
                ..t
            },
            _ => TotpState {
                secret: secret.clone(),
                last_step: 0,
                confirmed: false,
                pending: None,
            },
        };
        self.identities.set_totp(user, Some(state))?;
        Ok(secret)
    }

    /// Confirm TOTP enrolment with a first code.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn confirm_totp(&self, user: UserId, code: &str) -> Result<bool, AuthError> {
        let now = self.lim.clock.now();
        let Some(account) = self.identities.account(user)? else {
            return Ok(false);
        };
        let Some(totp) = account.totp else {
            return Ok(false);
        };
        if let Some(pending) = totp.pending {
            // Replacing a confirmed secret: swap only on a code from the new one.
            let Some(step) = otp::totp_check(&pending, code, now) else {
                return Ok(false);
            };
            self.identities.set_totp(
                user,
                Some(TotpState {
                    secret: pending,
                    last_step: step,
                    confirmed: true,
                    pending: None,
                }),
            )?;
            return Ok(true);
        }
        let Some(step) = otp::totp_check(&totp.secret, code, now) else {
            return Ok(false);
        };
        Ok(self.identities.advance_totp(user, step)?)
    }

    /// Ask a signed-in account for a fresh authenticator code, for example
    /// before a dangerous action. Each account gets [`STEP_UP_CHECKS`] checks
    /// per [`STEP_UP_PERIOD`], right or wrong, counted before the code is
    /// checked, so requests sent together can't get past it; then it refuses
    /// until the next period. This count is its own: failed sign-ins don't
    /// use it up, and the sign-in limits don't refuse it (only the standing
    /// does). A code
    /// works once (a second request with the same code is refused, even when
    /// both arrive together), and recovery codes are not accepted here.
    /// Every refusal shows the same [`message`](Failure::message);
    /// [`Failure::reason`] is for audit.
    ///
    /// The answer is good for this request only: run the one action it
    /// guards in the same request, and ask again for the next one.
    ///
    /// This is for an account with a confirmed authenticator. Enrolment
    /// uses [`confirm_totp`](Self::confirm_totp).
    ///
    /// ```
    /// # use auth_gate::*;
    /// # use std::sync::Arc;
    /// # let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    /// # let gate = AuthGate::builder(GateKeys::derive(&[7; 32]).unwrap())
    /// #     .password_policy(PasswordPolicy::insecure_for_tests())
    /// #     .clock(clock.clone())
    /// #     .build()
    /// #     .unwrap();
    /// # let user = gate.create_account("a@example.com", "correct horse battery staple", Standing::Active, &[]).unwrap();
    /// # let secret = gate.enroll_totp(user).unwrap();
    /// # assert!(gate.confirm_totp(user, &totp_now(&secret, gate.now()).unwrap()).unwrap());
    /// # clock.advance(std::time::Duration::from_secs(30));
    /// # let code = totp_now(&secret, gate.now()).unwrap();
    /// match gate.check_totp(user, &code, &Presented::new()) {
    ///     Ok(()) => { /* go ahead with the action */ }
    ///     Err(refused) => println!("{}", refused.message()),
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// A [`Failure`]: [`FailureReason::WrongCode`], [`Replayed`](FailureReason::Replayed),
    /// [`Locked`](FailureReason::Locked), [`Banned`](FailureReason::Banned),
    /// [`UnknownAccount`](FailureReason::UnknownAccount) or
    /// [`Unavailable`](FailureReason::Unavailable).
    pub fn check_totp(&self, user: UserId, code: &str, p: &Presented<'_>) -> Result<(), Failure> {
        let refuse = |reason| Err(Failure { reason });
        let now = self.lim.clock.now();
        let account = match self.identities.account(user) {
            Ok(Some(a)) => a,
            Ok(None) => return refuse(FailureReason::UnknownAccount),
            Err(_) => return refuse(FailureReason::Unavailable),
        };
        if account.standing.blocks_sign_in(now) {
            self.report(SignalKind::SignInBlocked, 90, p, Some(user), None, now);
            return refuse(if account.standing.ends_sessions(now) {
                FailureReason::Banned
            } else {
                FailureReason::Locked
            });
        }
        // Claimed before it is checked: each claim is single-use in the
        // session store, so codes sent together cannot all be tried past the
        // period's count, on any node that shares the store.
        let period_ms = duration_ms(STEP_UP_PERIOD).max(1);
        let period = now.as_millis() / period_ms;
        let until = UnixTime::from_millis((period + 1).saturating_mul(period_ms));
        let claimed = (0..STEP_UP_CHECKS).try_fold(false, |done, i| {
            if done {
                return Ok(true);
            }
            self.sessions.use_once(
                challenge::step_up_key(&self.lim.keys, user, period, i),
                until,
                now,
            )
        });
        match claimed {
            Ok(true) => {}
            Ok(false) => {
                self.report(SignalKind::SignInBlocked, 80, p, Some(user), None, now);
                return refuse(FailureReason::Locked);
            }
            Err(_) => return refuse(FailureReason::Unavailable),
        }
        let step = account
            .totp
            .as_ref()
            .filter(|t| t.confirmed)
            .and_then(|t| otp::totp_check(&t.secret, code, now));
        let Some(step) = step else {
            self.report(SignalKind::FactorFailed, 70, p, Some(user), None, now);
            return refuse(FailureReason::WrongCode);
        };
        // The store moves the last used step forward only if this one is
        // newer, in one step: of two requests with one code, one wins.
        match self.identities.advance_totp(user, step) {
            Ok(true) => {}
            Ok(false) => {
                self.report(SignalKind::FactorReplayed, 80, p, Some(user), None, now);
                return refuse(FailureReason::Replayed);
            }
            Err(_) => return refuse(FailureReason::Unavailable),
        }
        Ok(())
    }

    /// Remove TOTP.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn remove_totp(&self, user: UserId) -> Result<(), AuthError> {
        Ok(self.identities.set_totp(user, None)?)
    }

    /// Ten new recovery codes, replacing any old ones. Show them once; the
    /// store keeps only keyed digests.
    ///
    /// # Errors
    ///
    /// [`AuthError`].
    pub fn new_recovery_codes(&self, user: UserId) -> Result<Vec<Zeroizing<String>>, AuthError> {
        let mut codes = Vec::with_capacity(otp::RECOVERY_CODES);
        let mut digests = Vec::with_capacity(otp::RECOVERY_CODES);
        for _ in 0..otp::RECOVERY_CODES {
            let code = otp::new_recovery_code()?;
            let d = otp::recovery_digest(&self.lim.keys, &code).ok_or(AuthError::Crypto)?;
            digests.push(d);
            codes.push(code);
        }
        self.identities.set_recovery_codes(user, digests)?;
        Ok(codes)
    }

    /// A challenge for `navigator.credentials.create` (its bytes). Use
    /// `user.to_bytes()` as the WebAuthn `user.id`.
    ///
    /// # Errors
    ///
    /// [`AuthError::Random`].
    pub fn passkey_registration(&self, user: UserId) -> Result<Challenge, AuthError> {
        challenge::issue(
            &self.lim.keys,
            Purpose::PasskeyRegister,
            Some(user),
            self.lim.clock.now() + CHALLENGE_TTL,
        )
    }

    /// Register a passkey from the browser's `clientDataJSON` and
    /// `getAuthenticatorData()` (both base64url-decoded by the caller).
    ///
    /// # Errors
    ///
    /// [`PasskeyError`] saying which check failed.
    pub fn register_passkey(
        &self,
        user: UserId,
        rp: &RelyingParty,
        client_data_json: &[u8],
        authenticator_data: &[u8],
    ) -> Result<(), PasskeyError> {
        let now = self.lim.clock.now();
        let client = passkey::check_client(rp, client_data_json, Ceremony::Create)?;
        let opened = challenge::open(
            &self.lim.keys,
            &client.challenge,
            Purpose::PasskeyRegister,
            now,
        )
        .ok_or(PasskeyError::Challenge)?;
        if opened.user != Some(user) {
            return Err(PasskeyError::Challenge);
        }
        let data = passkey::check_authenticator(rp, authenticator_data)?;
        let key = passkey::registered(&data, now)?;
        match self.sessions.use_once(opened.once_key, opened.expires, now) {
            Ok(true) => {}
            _ => return Err(PasskeyError::Challenge),
        }
        self.identities
            .add_passkey(user, key)
            .map_err(|_| PasskeyError::UnknownCredential)
    }

    /// Remove a passkey from an account.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`].
    pub fn remove_passkey(&self, user: UserId, credential: &[u8]) -> Result<bool, AuthError> {
        Ok(self.identities.remove_passkey(user, credential)?)
    }

    /// A challenge for `navigator.credentials.get` (its bytes).
    ///
    /// # Errors
    ///
    /// [`AuthError::Random`].
    pub fn passkey_challenge(&self) -> Result<Challenge, AuthError> {
        challenge::issue(
            &self.lim.keys,
            Purpose::PasskeySignIn,
            None,
            self.lim.clock.now() + CHALLENGE_TTL,
        )
    }

    /// Sign in with a passkey assertion: `rawId`, `clientDataJSON`,
    /// `authenticatorData`, `signature`, all base64url-decoded by the
    /// caller. A verified passkey counts as both factors.
    #[must_use]
    pub fn sign_in_passkey(
        &self,
        rp: &RelyingParty,
        credential: &[u8],
        client_data_json: &[u8],
        authenticator_data: &[u8],
        signature: &[u8],
        p: &Presented<'_>,
    ) -> SignIn {
        let now = self.lim.clock.now();
        let fail = |e: PasskeyError, user: Option<UserId>| {
            let kind = if e == PasskeyError::CounterRegressed {
                SignalKind::PasskeyCloned
            } else {
                SignalKind::PasskeyFailed
            };
            self.report(kind, 80, p, user, None, now);
            failed(FailureReason::Passkey(e))
        };
        let client = match passkey::check_client(rp, client_data_json, Ceremony::Get) {
            Ok(c) => c,
            Err(e) => return fail(e, None),
        };
        let Some(opened) = challenge::open(
            &self.lim.keys,
            &client.challenge,
            Purpose::PasskeySignIn,
            now,
        ) else {
            return fail(PasskeyError::Challenge, None);
        };
        let data = match passkey::check_authenticator(rp, authenticator_data) {
            Ok(d) => d,
            Err(e) => return fail(e, None),
        };
        let (user, key) = match self.identities.passkey(credential) {
            Ok(Some(found)) => found,
            Ok(None) => return fail(PasskeyError::UnknownCredential, None),
            Err(_) => return failed(FailureReason::Unavailable),
        };
        if let Err(e) =
            passkey::verify_signature(&key, authenticator_data, client_data_json, signature)
        {
            return fail(e, Some(user));
        }
        match self.sessions.use_once(opened.once_key, opened.expires, now) {
            Ok(true) => {}
            Ok(false) => return fail(PasskeyError::Challenge, Some(user)),
            Err(_) => return failed(FailureReason::Unavailable),
        }
        match self
            .identities
            .advance_sign_count(credential, data.sign_count)
        {
            Ok(true) => {}
            Ok(false) => return fail(PasskeyError::CounterRegressed, Some(user)),
            Err(_) => return failed(FailureReason::Unavailable),
        }
        // Without user verification a passkey is one factor (possession):
        // it signs in, but proves no second factor for step-up rules.
        let verified_user = data.flags & crate::webauthn::FLAG_UV != 0;
        match self.identities.account(user) {
            // A passkey can't be guessed: only the standing refuses it, not
            // the lock that failed passwords set.
            Ok(Some(a)) if !a.standing.blocks_sign_in(now) => {
                SignIn::Verified(self.complete(&a, verified_user.then_some(now), p, now))
            }
            Ok(_) => {
                self.report(SignalKind::SignInBlocked, 90, p, Some(user), None, now);
                failed(FailureReason::Banned)
            }
            Err(_) => failed(FailureReason::Unavailable),
        }
    }

    /// A challenge for a passkey proof of one action, for
    /// `navigator.credentials.get` (its bytes; set `userVerification:
    /// "required"`). It works for [`ACTION_PROOF_TTL`], once, and only for
    /// this account, this session and this `action`: a short text or digest
    /// naming what the person is about to do, the same one
    /// [`check_passkey`](Self::check_passkey) is given.
    ///
    /// What the person sees (Windows Hello, Touch ID, a phone) never names
    /// the action. The page that asks must say what it is.
    ///
    /// # Errors
    ///
    /// [`AuthError::Random`].
    pub fn action_challenge(
        &self,
        user: UserId,
        session: SessionId,
        action: &str,
    ) -> Result<Challenge, AuthError> {
        let context =
            challenge::action_context(&self.lim.keys, session.as_bytes(), action.as_bytes());
        challenge::issue_in(
            &self.lim.keys,
            Purpose::ActionProof,
            Some(user),
            self.lim.clock.now() + ACTION_PROOF_TTL,
            &context,
        )
    }

    /// Check a passkey proof for one dangerous action: an assertion over a
    /// challenge from [`action_challenge`](Self::action_challenge) for the
    /// same account, session and `action`. The person must have been
    /// verified (a PIN, a face, a fingerprint), not just touched the key,
    /// whatever the [`RelyingParty`] says; the passkey must be the
    /// account's own; its signature counter must move forward, except that
    /// a passkey that always reports 0 (synced passkeys keep no counter) is
    /// accepted, as [`IdentityStore::advance_sign_count`] says; and the
    /// challenge works once. [`ACTION_PROOF_CHECKS`] wrong proofs per
    /// [`STEP_UP_PERIOD`] for an account; past that it refuses unchecked, and
    /// never locks the account. A right proof gives its place back.
    ///
    /// Call it with the signed-in session's account and id: without a
    /// session there is nothing to prove.
    ///
    /// # Errors
    ///
    /// A [`Failure`]: [`FailureReason::Passkey`] with the check that failed,
    /// [`Locked`](FailureReason::Locked) past the count or for a locked
    /// account, [`Banned`](FailureReason::Banned),
    /// [`UnknownAccount`](FailureReason::UnknownAccount) or
    /// [`Unavailable`](FailureReason::Unavailable).
    pub fn check_passkey(
        &self,
        user: UserId,
        session: SessionId,
        action: &str,
        rp: &RelyingParty,
        proof: Assertion<'_>,
        p: &Presented<'_>,
    ) -> Result<(), Failure> {
        let refuse = |reason| Err(Failure { reason });
        let now = self.lim.clock.now();
        let fail = |e: PasskeyError| {
            let kind = if e == PasskeyError::CounterRegressed {
                SignalKind::PasskeyCloned
            } else {
                SignalKind::PasskeyFailed
            };
            self.report(kind, 80, p, Some(user), None, now);
            Err(Failure {
                reason: FailureReason::Passkey(e),
            })
        };
        let account = match self.identities.account(user) {
            Ok(Some(a)) => a,
            Ok(None) => return refuse(FailureReason::UnknownAccount),
            Err(_) => return refuse(FailureReason::Unavailable),
        };
        if account.standing.blocks_sign_in(now) {
            self.report(SignalKind::SignInBlocked, 90, p, Some(user), None, now);
            return refuse(if account.standing.ends_sessions(now) {
                FailureReason::Banned
            } else {
                FailureReason::Locked
            });
        }
        // Claimed before it is checked. A right proof, or one a store
        // couldn't judge, gives its place back: nobody can guess a
        // signature, so only wrong ones count.
        let checks = u32::from(ACTION_PROOF_CHECKS);
        let (count, place) =
            match self
                .lim
                .limits
                .admit_action(&self.lim.keys, user, STEP_UP_PERIOD, checks, now)
            {
                Ok(Some(c)) => c,
                Ok(None) => {
                    self.report(SignalKind::SignInBlocked, 80, p, Some(user), None, now);
                    return refuse(FailureReason::Locked);
                }
                Err(_) => return refuse(FailureReason::Unavailable),
            };
        let judged = (|| {
            let client = match passkey::check_client(rp, proof.client_data_json, Ceremony::Get) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let context =
                challenge::action_context(&self.lim.keys, session.as_bytes(), action.as_bytes());
            let opened = challenge::open_in(
                &self.lim.keys,
                &client.challenge,
                Purpose::ActionProof,
                now,
                &context,
            );
            let Some(opened) = opened.filter(|o| o.user == Some(user)) else {
                return fail(PasskeyError::Challenge);
            };
            let data = match passkey::check_authenticator(rp, proof.authenticator_data) {
                Ok(d) => d,
                Err(e) => return fail(e),
            };
            if data.flags & crate::webauthn::FLAG_UV == 0 {
                return fail(PasskeyError::UserNotVerified);
            }
            let key = match self.identities.passkey(proof.credential) {
                Ok(Some((owner, key))) if owner == user => key,
                Ok(_) => return fail(PasskeyError::UnknownCredential),
                Err(_) => return refuse(FailureReason::Unavailable),
            };
            if let Err(e) = passkey::verify_signature(
                &key,
                proof.authenticator_data,
                proof.client_data_json,
                proof.signature,
            ) {
                return fail(e);
            }
            match self.sessions.use_once(opened.once_key, opened.expires, now) {
                Ok(true) => {}
                Ok(false) => return fail(PasskeyError::Challenge),
                Err(_) => return refuse(FailureReason::Unavailable),
            }
            match self
                .identities
                .advance_sign_count(proof.credential, data.sign_count)
            {
                Ok(true) => Ok(()),
                Ok(false) => fail(PasskeyError::CounterRegressed),
                Err(_) => refuse(FailureReason::Unavailable),
            }
        })();
        match &judged {
            Ok(()) => self.lim.limits.code_right(&count, place),
            Err(f) if f.reason == FailureReason::Unavailable => {
                self.lim.limits.code_right(&count, place);
            }
            Err(_) => {
                let _ = self.lim.limits.store.settle(&count, place);
            }
        }
        judged
    }

    /// Drop expired sessions, spent challenges and expired sign-in counts.
    /// Call from a timer.
    pub fn purge(&self) -> usize {
        let now = self.lim.clock.now();
        self.sessions.purge(now) + self.lim.limits.store.purge(now)
    }
}

/// Whether `account` may not sign in at `now`: its standing refuses it, or
/// a lock set before 0.6 is still running.
fn blocked(account: &Account, now: UnixTime) -> bool {
    account.standing.blocks_sign_in(now) || account.locked_until.is_some_and(|t| now < t)
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

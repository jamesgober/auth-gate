//! `check_passkey`: a passkey as proof for one dangerous action, bound to
//! the account, the session and the action, verified, counted, and good
//! once for a minute.

use std::sync::Arc;

use auth_gate::*;
use crypt_io::{hash, sign::Ed25519SigningKey};

const PW: &str = "correct horse battery staple";
const ACTION: &str = "delete project 42";

struct World {
    gate: AuthGate,
    clock: Arc<ManualClock>,
    signals: Arc<MemorySignals>,
    rp: RelyingParty,
}

fn world() -> World {
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let signals = Arc::new(MemorySignals::default());
    let gate = AuthGate::builder(GateKeys::derive(&[21; 32]).unwrap())
        .password_policy(PasswordPolicy::insecure_for_tests())
        .clock(clock.clone())
        .signals(signals.clone())
        .build()
        .unwrap();
    World {
        gate,
        clock,
        signals,
        rp: RelyingParty::new("example.com", "https://example.com"),
    }
}

fn cose_ed25519(public: &[u8; 32]) -> Vec<u8> {
    // {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}
    let mut k = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    k.extend_from_slice(public);
    k
}

fn client_json(kind: &str, challenge: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"https://example.com","crossOrigin":false}}"#,
        b64(challenge)
    )
    .into_bytes()
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

/// An account with one registered passkey.
struct Owner {
    user: UserId,
    key: Ed25519SigningKey,
    cred: Vec<u8>,
}

fn owner(w: &World, who: &str, seed: u8) -> Owner {
    let user = w
        .gate
        .create_account(who, PW, Standing::Active, &[])
        .unwrap();
    let key = Ed25519SigningKey::from_seed(&[seed; 32]).unwrap();
    let cred = format!("credential-{seed}").into_bytes();
    let reg = w.gate.passkey_registration(user).unwrap();
    let mut ad = hash::sha256(b"example.com").to_vec();
    ad.push(0x01 | 0x04 | 0x40);
    ad.extend_from_slice(&0u32.to_be_bytes());
    ad.extend_from_slice(&[0; 16]);
    ad.extend_from_slice(&(cred.len() as u16).to_be_bytes());
    ad.extend_from_slice(&cred);
    ad.extend_from_slice(&cose_ed25519(&key.public_key()));
    let cd = client_json("webauthn.create", reg.as_bytes());
    w.gate.register_passkey(user, &w.rp, &cd, &ad).unwrap();
    Owner { user, key, cred }
}

/// A signed assertion over `challenge`: (authenticatorData, clientDataJSON,
/// signature).
fn sign(o: &Owner, challenge: &Challenge, count: u32, flags: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut ad = hash::sha256(b"example.com").to_vec();
    ad.push(flags);
    ad.extend_from_slice(&count.to_be_bytes());
    let cd = client_json("webauthn.get", challenge.as_bytes());
    let mut signed = ad.clone();
    signed.extend_from_slice(&hash::sha256(&cd));
    let sig = o.key.sign(&signed).to_vec();
    (ad, cd, sig)
}

const VERIFIED: u8 = 0x01 | 0x04;

fn session(n: u8) -> SessionId {
    SessionId::from_bytes([n; 16])
}

fn check(
    w: &World,
    o: &Owner,
    s: SessionId,
    action: &str,
    parts: &(Vec<u8>, Vec<u8>, Vec<u8>),
) -> Result<(), FailureReason> {
    w.gate
        .check_passkey(
            o.user,
            s,
            action,
            &w.rp,
            Assertion {
                credential: &o.cred,
                client_data_json: &parts.1,
                authenticator_data: &parts.0,
                signature: &parts.2,
            },
            &Presented::new(),
        )
        .map_err(|f| f.reason())
}

fn passkey(e: PasskeyError) -> Result<(), FailureReason> {
    Err(FailureReason::Passkey(e))
}

#[test]
fn a_proof_works_once_for_its_session_and_action() {
    let w = world();
    let o = owner(&w, "a@x.io", 1);
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    assert!(ch.expires() <= w.gate.now() + ACTION_PROOF_TTL);
    let parts = sign(&o, &ch, 1, VERIFIED);
    assert_eq!(
        check(&w, &o, session(2), ACTION, &parts),
        passkey(PasskeyError::Challenge)
    );
    assert_eq!(
        check(&w, &o, session(1), "delete project 43", &parts),
        passkey(PasskeyError::Challenge),
        "another action"
    );
    assert_eq!(check(&w, &o, session(1), ACTION, &parts), Ok(()));
    assert_eq!(
        check(&w, &o, session(1), ACTION, &parts),
        passkey(PasskeyError::Challenge),
        "once"
    );
}

#[test]
fn a_proof_runs_out_after_a_minute() {
    let w = world();
    let o = owner(&w, "a@x.io", 1);
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    let parts = sign(&o, &ch, 1, VERIFIED);
    w.clock.advance(ACTION_PROOF_TTL);
    assert_eq!(
        check(&w, &o, session(1), ACTION, &parts),
        passkey(PasskeyError::Challenge)
    );
}

#[test]
fn a_touch_is_not_enough_even_when_sign_in_allows_it() {
    let mut w = world();
    w.rp = RelyingParty::new("example.com", "https://example.com").presence_only();
    let o = owner(&w, "a@x.io", 1);
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    let parts = sign(&o, &ch, 1, 0x01);
    assert_eq!(
        check(&w, &o, session(1), ACTION, &parts),
        passkey(PasskeyError::UserNotVerified)
    );
}

#[test]
fn only_the_accounts_own_passkey_and_challenge_count() {
    let w = world();
    let a = owner(&w, "a@x.io", 1);
    let b = owner(&w, "b@x.io", 2);
    // b's passkey over a challenge for a.
    let ch = w.gate.action_challenge(a.user, session(1), ACTION).unwrap();
    let parts = sign(&b, &ch, 1, VERIFIED);
    let mut posing = Owner {
        user: a.user,
        key: Ed25519SigningKey::from_seed(&[2; 32]).unwrap(),
        cred: b.cred.clone(),
    };
    assert_eq!(
        check(&w, &posing, session(1), ACTION, &parts),
        passkey(PasskeyError::UnknownCredential)
    );
    // a challenge made for b, signed by b, offered as a's proof.
    let ch = w.gate.action_challenge(b.user, session(1), ACTION).unwrap();
    posing.cred = a.cred.clone();
    posing.key = Ed25519SigningKey::from_seed(&[1; 32]).unwrap();
    let parts = sign(&posing, &ch, 1, VERIFIED);
    assert_eq!(
        check(&w, &a, session(1), ACTION, &parts),
        passkey(PasskeyError::Challenge)
    );
    // A sign-in challenge is no action proof.
    let ch = w.gate.passkey_challenge().unwrap();
    let parts = sign(&a, &ch, 1, VERIFIED);
    assert_eq!(
        check(&w, &a, session(1), ACTION, &parts),
        passkey(PasskeyError::Challenge)
    );
}

#[test]
fn an_action_challenge_never_signs_in() {
    let w = world();
    let o = owner(&w, "a@x.io", 1);
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    let (ad, cd, sig) = sign(&o, &ch, 1, VERIFIED);
    let out = w
        .gate
        .sign_in_passkey(&w.rp, &o.cred, &cd, &ad, &sig, &Presented::new());
    assert!(matches!(out, SignIn::Failed(_)), "{out:?}");
}

#[test]
fn the_counter_must_move_forward() {
    let w = world();
    let o = owner(&w, "a@x.io", 1);
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    assert_eq!(
        check(&w, &o, session(1), ACTION, &sign(&o, &ch, 5, VERIFIED)),
        Ok(())
    );
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    assert_eq!(
        check(&w, &o, session(1), ACTION, &sign(&o, &ch, 5, VERIFIED)),
        passkey(PasskeyError::CounterRegressed)
    );
    assert!(w.signals.kinds().contains(&SignalKind::PasskeyCloned));
}

#[test]
fn a_passkey_that_keeps_no_counter_is_accepted() {
    // Synced passkeys report 0 every time.
    let w = world();
    let o = owner(&w, "a@x.io", 1);
    for _ in 0..3 {
        let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
        assert_eq!(
            check(&w, &o, session(1), ACTION, &sign(&o, &ch, 0, VERIFIED)),
            Ok(())
        );
    }
    // Once it has counted, 0 is a step back.
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    assert_eq!(
        check(&w, &o, session(1), ACTION, &sign(&o, &ch, 3, VERIFIED)),
        Ok(())
    );
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    assert_eq!(
        check(&w, &o, session(1), ACTION, &sign(&o, &ch, 0, VERIFIED)),
        passkey(PasskeyError::CounterRegressed)
    );
}

#[test]
fn the_count_has_its_own_budget_and_never_locks_the_account() {
    let w = world();
    let o = owner(&w, "a@x.io", 1);
    let bad = |w: &World| {
        let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
        let mut parts = sign(&o, &ch, 1, VERIFIED);
        parts.2[0] ^= 1;
        check(w, &o, session(1), ACTION, &parts)
    };
    for _ in 0..ACTION_PROOF_CHECKS {
        assert_eq!(bad(&w), passkey(PasskeyError::BadSignature));
    }
    assert_eq!(bad(&w), Err(FailureReason::Locked), "past the count");
    // The account itself signs in, and authenticator codes have their own count.
    assert!(matches!(
        w.gate.sign_in("a@x.io", PW, &Presented::new()),
        SignIn::Verified(_)
    ));
    // The next period counts afresh.
    w.clock.advance(STEP_UP_PERIOD);
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    assert_eq!(
        check(&w, &o, session(1), ACTION, &sign(&o, &ch, 2, VERIFIED)),
        Ok(())
    );
}

#[test]
fn right_proofs_give_their_place_back() {
    let w = world();
    let o = owner(&w, "a@x.io", 1);
    let mut counter = 0;
    let mut right = |w: &World| {
        counter += 1;
        let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
        check(w, &o, session(1), ACTION, &sign(&o, &ch, counter, VERIFIED))
    };
    // Many right ones in a row: an owner confirming one action after another.
    for _ in 0..3 * u32::from(ACTION_PROOF_CHECKS) {
        assert_eq!(right(&w), Ok(()));
    }
    // Wrong ones still count, right ones between them or not.
    let bad = |w: &World| {
        let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
        let mut parts = sign(&o, &ch, 1_000, VERIFIED);
        parts.2[0] ^= 1;
        check(w, &o, session(1), ACTION, &parts)
    };
    for _ in 0..ACTION_PROOF_CHECKS {
        assert_eq!(bad(&w), passkey(PasskeyError::BadSignature));
    }
    assert_eq!(right(&w), Err(FailureReason::Locked));
}

#[test]
fn a_banned_account_proves_nothing() {
    let w = world();
    let o = owner(&w, "a@x.io", 1);
    let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
    let parts = sign(&o, &ch, 1, VERIFIED);
    w.gate
        .set_standing(
            o.user,
            Standing::BannedPermanent {
                decision: Decision::new("spam", Actor::System, w.gate.now()),
            },
        )
        .unwrap();
    assert_eq!(
        check(&w, &o, session(1), ACTION, &parts),
        Err(FailureReason::Banned)
    );
}

#[test]
fn the_algorithm_list_matches_what_registration_accepts() {
    assert_eq!(PASSKEY_ALGORITHMS, &[-8, -7, -257]);
}

/// A session store that stops answering `use_once` while `down` is set.
struct Flaky {
    inner: MemorySessions,
    down: std::sync::atomic::AtomicBool,
}

impl SessionStore for Flaky {
    fn find(&self, digest: &TokenDigest) -> Result<Found, StoreError> {
        self.inner.find(digest)
    }
    fn insert(&self, digest: TokenDigest, record: SessionRecord) -> Result<(), StoreError> {
        self.inner.insert(digest, record)
    }
    fn update(&self, digest: &TokenDigest, record: &SessionRecord) -> Result<bool, StoreError> {
        self.inner.update(digest, record)
    }
    fn end(
        &self,
        digest: &TokenDigest,
        reason: EndReason,
        at: UnixTime,
    ) -> Result<Option<SessionRecord>, StoreError> {
        self.inner.end(digest, reason, at)
    }
    fn end_all(&self, user: UserId, reason: EndReason, at: UnixTime) -> Result<u32, StoreError> {
        self.inner.end_all(user, reason, at)
    }
    fn sessions_of(&self, user: UserId) -> Result<Vec<SessionInfo>, StoreError> {
        self.inner.sessions_of(user)
    }
    fn use_once(&self, key: [u8; 32], until: UnixTime, now: UnixTime) -> Result<bool, StoreError> {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(StoreError::Unavailable);
        }
        self.inner.use_once(key, until, now)
    }
}

/// A proof the store couldn't judge gives its place back: a store that is
/// down for a while never uses up the owner's count.
#[test]
fn a_proof_the_store_could_not_judge_costs_nothing() {
    let flaky = Arc::new(Flaky {
        inner: MemorySessions::new(),
        down: std::sync::atomic::AtomicBool::new(false),
    });
    let clock = Arc::new(ManualClock::new(UnixTime::from_secs(1_700_000_000)));
    let signals = Arc::new(MemorySignals::default());
    let w = World {
        gate: AuthGate::builder(GateKeys::derive(&[21; 32]).unwrap())
            .password_policy(PasswordPolicy::insecure_for_tests())
            .sessions(flaky.clone())
            .clock(clock.clone())
            .signals(signals.clone())
            .build()
            .unwrap(),
        clock,
        signals,
        rp: RelyingParty::new("example.com", "https://example.com"),
    };
    let o = owner(&w, "a@x.io", 1);
    let mut counter = 0;
    let mut right = |w: &World| {
        counter += 1;
        let ch = w.gate.action_challenge(o.user, session(1), ACTION).unwrap();
        check(w, &o, session(1), ACTION, &sign(&o, &ch, counter, VERIFIED))
    };
    flaky.down.store(true, std::sync::atomic::Ordering::Relaxed);
    for _ in 0..2 * u32::from(ACTION_PROOF_CHECKS) {
        assert_eq!(right(&w), Err(FailureReason::Unavailable));
    }
    flaky
        .down
        .store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(right(&w), Ok(()), "the count is untouched");
}

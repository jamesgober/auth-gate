//! Signed, stateless challenges: the pending second factor after a correct
//! password, and WebAuthn challenges. Any node holding the keys can check
//! one; single use comes from [`SessionStore::use_once`](crate::SessionStore::use_once).
//!
//! ```text
//! purpose (1) | expires, Unix ms (8) | user (16) | nonce (16) | tag (16)
//! tag = keyed BLAKE3(challenge key, the first 41 bytes | context)[..16]
//! ```
//!
//! The context is empty except for an action proof, where it is a digest of
//! the session and the action: the challenge opens only for those.

use core::fmt;

use crypt_io::mac;

use crate::{
    codec,
    error::AuthError,
    id::{SessionId, UserId},
    keys::GateKeys,
    rand,
    time::UnixTime,
};

pub(crate) const RAW_LEN: usize = 57;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(crate) enum Purpose {
    SecondFactor = 1,
    PasskeyRegister = 2,
    PasskeySignIn = 3,
    ActionProof = 4,
}

/// A challenge to carry through a page: the pending second factor after a
/// correct password, or a WebAuthn challenge. It proves nothing by itself
/// and works once.
#[derive(Clone, PartialEq, Eq)]
pub struct Challenge([u8; RAW_LEN]);

impl Challenge {
    /// The raw bytes (WebAuthn's `challenge`, before base64url).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The base64url text, for a hidden form field.
    #[must_use]
    pub fn to_text(&self) -> String {
        codec::b64_encode(&self.0)
    }

    /// When it stops working.
    #[must_use]
    pub fn expires(&self) -> UnixTime {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[1..9]);
        UnixTime::from_millis(u64::from_be_bytes(b))
    }
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Challenge(..)")
    }
}

fn tag(keys: &GateKeys, head: &[u8], context: &[u8]) -> [u8; 16] {
    let mut h = mac::Blake3Mac::new(&keys.challenge);
    h.update(head);
    h.update(context);
    let full = h.finalize();
    let mut t = [0u8; 16];
    t.copy_from_slice(&full[..16]);
    t
}

pub(crate) fn issue(
    keys: &GateKeys,
    purpose: Purpose,
    user: Option<UserId>,
    expires: UnixTime,
) -> Result<Challenge, AuthError> {
    issue_in(keys, purpose, user, expires, &[])
}

pub(crate) fn issue_in(
    keys: &GateKeys,
    purpose: Purpose,
    user: Option<UserId>,
    expires: UnixTime,
    context: &[u8],
) -> Result<Challenge, AuthError> {
    let mut raw = [0u8; RAW_LEN];
    raw[0] = purpose as u8;
    raw[1..9].copy_from_slice(&expires.as_millis().to_be_bytes());
    raw[9..25].copy_from_slice(&user.map_or([0; 16], UserId::to_bytes));
    rand::fill(&mut raw[25..41])?;
    let t = tag(keys, &raw[..41], context);
    raw[41..].copy_from_slice(&t);
    Ok(Challenge(raw))
}

/// A checked challenge: who it was for, and the key that marks it used.
pub(crate) struct Opened {
    pub(crate) user: Option<UserId>,
    pub(crate) expires: UnixTime,
    pub(crate) once_key: [u8; 32],
}

/// Check signature, purpose, and expiry. Single use is the caller's next
/// step (`use_once` with `once_key`).
pub(crate) fn open(keys: &GateKeys, raw: &[u8], purpose: Purpose, now: UnixTime) -> Option<Opened> {
    open_in(keys, raw, purpose, now, &[])
}

/// As [`open`], for a challenge issued with `context`.
pub(crate) fn open_in(
    keys: &GateKeys,
    raw: &[u8],
    purpose: Purpose,
    now: UnixTime,
    context: &[u8],
) -> Option<Opened> {
    if raw.len() != RAW_LEN || raw[0] != purpose as u8 {
        return None;
    }
    if !crypt_io::Tag::new(tag(keys, &raw[..41], context)).ct_eq(&raw[41..]) {
        return None;
    }
    let mut e = [0u8; 8];
    e.copy_from_slice(&raw[1..9]);
    let expires = UnixTime::from_millis(u64::from_be_bytes(e));
    if now >= expires {
        return None;
    }
    let mut u = [0u8; 16];
    u.copy_from_slice(&raw[9..25]);
    let user = (u != [0; 16]).then(|| UserId::from_u128(u128::from_be_bytes(u)));
    Some(Opened {
        user,
        expires,
        once_key: mac::blake3_keyed(&keys.challenge, &raw[25..41]),
    })
}

// Labels for what is hashed under the challenge key besides a challenge
// itself (whose input starts with its purpose byte, 1 to 4, or is the
// 16-byte nonce). Each label ends with a zero byte, so none is the
// beginning of another: "action" can never be read as the start of
// "action-proof". A new label must end with one too.
const LABEL_ATTEMPT: &[u8] = b"attempt\0";
const LABEL_STEP_UP: &[u8] = b"step-up\0";
const LABEL_ACTION: &[u8] = b"action\0";
const LABEL_CONFIRM: &[u8] = b"confirm\0";
const LABEL_CONFIRM_SESSION: &[u8] = b"confirm-session\0";

/// The single-use key for code attempt `i` on a challenge.
pub(crate) fn attempt_key(keys: &GateKeys, once_key: &[u8; 32], i: u8) -> [u8; 32] {
    let mut h = mac::Blake3Mac::new(&keys.challenge);
    h.update(LABEL_ATTEMPT);
    h.update(once_key);
    h.update(&[i]);
    h.finalize()
}

/// The single-use key for step-up check `i` of `user` in `period`.
pub(crate) fn step_up_key(keys: &GateKeys, user: UserId, period: u64, i: u8) -> [u8; 32] {
    let mut h = mac::Blake3Mac::new(&keys.challenge);
    h.update(LABEL_STEP_UP);
    h.update(&user.as_u128().to_be_bytes());
    h.update(&period.to_be_bytes());
    h.update(&[i]);
    h.finalize()
}

/// The context an action proof is bound to: the session and the action.
pub(crate) fn action_context(keys: &GateKeys, session: &[u8; 16], action: &[u8]) -> [u8; 32] {
    let mut h = mac::Blake3Mac::new(&keys.challenge);
    h.update(LABEL_ACTION);
    h.update(session);
    h.update(&(action.len() as u64).to_be_bytes());
    h.update(action);
    h.finalize()
}

/// The single-use key for password confirmation `i` of `user` in `period`.
pub(crate) fn confirm_key(keys: &GateKeys, user: UserId, period: u64, i: u8) -> [u8; 32] {
    let mut h = mac::Blake3Mac::new(&keys.challenge);
    h.update(LABEL_CONFIRM);
    h.update(&user.as_u128().to_be_bytes());
    h.update(&period.to_be_bytes());
    h.update(&[i]);
    h.finalize()
}

/// The one-use key for the `i`th password confirmation of one session.
pub(crate) fn confirm_session_key(
    keys: &GateKeys,
    user: UserId,
    session: &SessionId,
    i: u8,
) -> [u8; 32] {
    let mut h = mac::Blake3Mac::new(&keys.challenge);
    h.update(LABEL_CONFIRM_SESSION);
    h.update(&user.as_u128().to_be_bytes());
    h.update(session.as_bytes());
    h.update(&[i]);
    h.finalize()
}

/// Decode a challenge's text form.
pub(crate) fn from_text(text: &str) -> Option<[u8; RAW_LEN]> {
    let mut raw = [0u8; RAW_LEN];
    codec::b64_decode_into(text.as_bytes(), &mut raw)?;
    Some(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_label_is_the_beginning_of_another() {
        let all = [
            LABEL_ATTEMPT,
            LABEL_STEP_UP,
            LABEL_ACTION,
            LABEL_CONFIRM,
            LABEL_CONFIRM_SESSION,
        ];
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.last(), Some(&0));
            assert_eq!(a.iter().filter(|&&b| b == 0).count(), 1);
            for (j, b) in all.iter().enumerate() {
                assert!(i == j || !b.starts_with(a), "{a:?} starts {b:?}");
            }
        }
    }
}

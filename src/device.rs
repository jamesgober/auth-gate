//! The known-browser cookie: a signed note a browser keeps after it signs in
//! to an account, so its next sign-ins there get their own allowance.
//!
//! ```text
//! version (1) | user (16) | id (16) | issued, Unix ms (8) | password tag (8) | tag (16)
//! password tag = keyed BLAKE3(device key, "password" | the stored hash)[..8]
//! tag          = keyed BLAKE3(device key, the first 49 bytes)[..16]
//! ```
//!
//! It holds no secret and opens no session: it only says "this browser
//! signed in to this account before, since its password last changed". A
//! copied cookie gives the copier the same small allowance, never access.

use core::{fmt, time::Duration};

use crypt_io::mac;

use crate::{
    codec, error::AuthError, id::UserId, keys::GateKeys, password::PasswordHash, rand,
    time::UnixTime,
};

const VERSION: u8 = 1;
/// A code ticket: the same layout, so it can never pass for a cookie.
const TICKET: u8 = 2;
const HEAD_LEN: usize = 49;
const RAW_LEN: usize = HEAD_LEN + 16;

/// How long a known-browser cookie is honoured after it is issued. Set the
/// cookie's `Max-Age` to this.
pub const DEVICE_TTL: Duration = Duration::from_secs(365 * 24 * 3600);

/// The known-browser cookie's value, from
/// [`AuthGate::device_token`](crate::AuthGate::device_token). Store it in an `HttpOnly`, `Secure`,
/// `SameSite=Lax` cookie (a `__Host-` name is best) for [`DEVICE_TTL`], and
/// pass it back with [`Presented::device`](crate::Presented::device).
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceToken(String);

impl DeviceToken {
    /// The cookie value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DeviceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceToken(..)")
    }
}

/// The tag that ties a cookie to the account's current password: a new
/// password (or none) makes every older cookie void.
pub(crate) fn password_tag(keys: &GateKeys, hash: Option<&PasswordHash>) -> [u8; 8] {
    let mut h = mac::Blake3Mac::new(&keys.device);
    h.update(b"password");
    h.update(hash.map_or(&b""[..], |p| p.as_phc().as_bytes()));
    let full = h.finalize();
    let mut t = [0u8; 8];
    t.copy_from_slice(&full[..8]);
    t
}

/// The same tag for a program's own password version (see
/// [`Credential`](crate::Credential)). A different label keeps it apart from
/// tags made from a hash.
pub(crate) fn version_tag(keys: &GateKeys, version: &[u8]) -> [u8; 8] {
    let mut h = mac::Blake3Mac::new(&keys.device);
    h.update(b"version");
    h.update(version);
    let full = h.finalize();
    let mut t = [0u8; 8];
    t.copy_from_slice(&full[..8]);
    t
}

fn tag(keys: &GateKeys, head: &[u8]) -> [u8; 16] {
    let full = mac::blake3_keyed(&keys.device, head);
    let mut t = [0u8; 16];
    t.copy_from_slice(&full[..16]);
    t
}

pub(crate) fn issue(
    keys: &GateKeys,
    user: UserId,
    password: [u8; 8],
    now: UnixTime,
) -> Result<DeviceToken, AuthError> {
    seal(keys, VERSION, user, password, now).map(DeviceToken)
}

/// A code ticket: a right password whose sign-in waits for a code. It says
/// which account, which password and when, so a password change in between
/// voids it, and its id counts the codes tried on it.
pub(crate) fn ticket(
    keys: &GateKeys,
    user: UserId,
    password: [u8; 8],
    now: UnixTime,
) -> Result<String, AuthError> {
    seal(keys, TICKET, user, password, now)
}

/// The id of a code ticket for `user` and `password`, not older than
/// `life`; `None` for anything else.
pub(crate) fn open_ticket(
    keys: &GateKeys,
    text: &[u8],
    user: UserId,
    password: [u8; 8],
    life: Duration,
    now: UnixTime,
) -> Option<[u8; 16]> {
    unseal(keys, TICKET, text, user, password, life, now)
}

fn seal(
    keys: &GateKeys,
    version: u8,
    user: UserId,
    password: [u8; 8],
    now: UnixTime,
) -> Result<String, AuthError> {
    let mut raw = [0u8; RAW_LEN];
    raw[0] = version;
    raw[1..17].copy_from_slice(&user.to_bytes());
    rand::fill(&mut raw[17..33])?;
    raw[33..41].copy_from_slice(&now.as_millis().to_be_bytes());
    raw[41..49].copy_from_slice(&password);
    let t = tag(keys, &raw[..HEAD_LEN]);
    raw[HEAD_LEN..].copy_from_slice(&t);
    Ok(codec::b64_encode(&raw))
}

/// A cookie that checked out for an account: its id, for the browser's own
/// allowance.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Known {
    pub(crate) id: [u8; 16],
}

/// The account a cookie names, checked by its signature and age alone: for
/// the hash cap's kept places, before any lookup. A cookie from before a
/// password change passes this too.
pub(crate) fn peek(keys: &GateKeys, text: &[u8], now: UnixTime) -> Option<UserId> {
    if text.len() > 2 * RAW_LEN {
        return None;
    }
    let mut raw = [0u8; RAW_LEN];
    codec::b64_decode_into(text, &mut raw)?;
    if raw[0] != VERSION || !crypt_io::Tag::new(tag(keys, &raw[..HEAD_LEN])).ct_eq(&raw[HEAD_LEN..])
    {
        return None;
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&raw[33..41]);
    if now >= UnixTime::from_millis(u64::from_be_bytes(t)) + DEVICE_TTL {
        return None;
    }
    let mut u = [0u8; 16];
    u.copy_from_slice(&raw[1..17]);
    Some(UserId::from_u128(u128::from_be_bytes(u)))
}

/// Check a presented cookie against the account it is used for: signature,
/// account, password and age. `None` for anything else, quietly: a browser
/// without a good cookie simply signs in the normal way.
pub(crate) fn open(
    keys: &GateKeys,
    text: &[u8],
    user: UserId,
    password: [u8; 8],
    now: UnixTime,
) -> Option<Known> {
    unseal(keys, VERSION, text, user, password, DEVICE_TTL, now).map(|id| Known { id })
}

fn unseal(
    keys: &GateKeys,
    version: u8,
    text: &[u8],
    user: UserId,
    password: [u8; 8],
    life: Duration,
    now: UnixTime,
) -> Option<[u8; 16]> {
    if text.len() > 2 * RAW_LEN {
        return None;
    }
    let mut raw = [0u8; RAW_LEN];
    codec::b64_decode_into(text, &mut raw)?;
    if raw[0] != version || !crypt_io::Tag::new(tag(keys, &raw[..HEAD_LEN])).ct_eq(&raw[HEAD_LEN..])
    {
        return None;
    }
    if raw[1..17] != user.to_bytes() || raw[41..49] != password {
        return None;
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&raw[33..41]);
    let issued = UnixTime::from_millis(u64::from_be_bytes(t));
    if now >= issued + life {
        return None;
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&raw[17..33]);
    Some(id)
}

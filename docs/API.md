# auth-gate API

Everything is re-exported at the crate root; `webauthn` holds the WebAuthn parsers.

## The gate

| Item | Purpose |
|---|---|
| `AuthGate::builder(GateKeys) -> AuthGateBuilder` | `identities`, `sessions`, `signals`, `clock`, `password_policy`, `session_policy`, `throttle_policy`, `throttle_store`, `peer_trust`, `build` (reports `AddressesNotTrusted` without `PeerTrust::Real`) |
| `authenticate(&Presented) -> Authentication` | every request: `Guest(Guest)`, `Member(Member)`, `Refused(Refusal)` |
| `sign_in(identifier, password, &Presented) -> SignIn` | `Verified`, `NeedsSecondFactor(Challenge)`, `Failed(Failure)` |
| `second_factor(challenge_text, code, &Presented) -> SignIn` | a TOTP or recovery code |
| `sign_in_passkey(&RelyingParty, credential, client_data_json, authenticator_data, signature, &Presented) -> SignIn` | a passkey assertion |
| `issue(Verified, Payload, &Presented) -> Result<Issued>` | start the session (ends the presented one) |
| `sign_out`, `end_session`, `sign_out_everywhere`, `sessions_of` | ending sessions |
| `create_account`, `hash_password`, `set_standing` | accounts |
| `change_password(user, password, &Presented) -> Result<DeviceToken>` | after a proof of identity only (the old password, a reset email): ends every session and other known browser, remembers the address, and returns the cookie for this browser; `AuthError::SessionsLeft` when the password changed but the sessions could not be ended |
| `confirm_password(user, SessionId, password, &Presented) -> Result<DeviceToken, Failure>` | a signed-in person types the password once and the browser becomes known; counted like `check_totp` |
| `enroll_totp`, `confirm_totp`, `remove_totp`, `new_recovery_codes` | second factors |
| `check_totp(user, code, &Presented) -> Result<(), Failure>` | a fresh code from a signed-in account (before a dangerous action), on its own count (`STEP_UP_CHECKS` per `STEP_UP_PERIOD`) |
| `passkey_registration`, `register_passkey`, `passkey_challenge` | passkeys |
| `action_challenge(user, SessionId, action) -> Result<Challenge>` | a challenge for a passkey proof of one action: once, for `ACTION_PROOF_TTL` (60 s), bound to the account, the session and the action text |
| `check_passkey(user, SessionId, action, &RelyingParty, Assertion, &Presented) -> Result<(), Failure>` | the proof: user verification required, the account's own passkey, the counter moving forward (0 after 0 accepted: synced passkeys keep none); `ACTION_PROOF_CHECKS` per `STEP_UP_PERIOD`, never a lock |
| `device_token(&Verified) -> Result<DeviceToken>` | the known-browser cookie for a sign-in that passed (`Presented::device` brings it back) |
| `peer_trust`, `throttle_policy` | how the sign-in limits run |
| `forget_known_addresses(UserId) -> Result<()>` | forget the addresses an account signed in from (personal data, kept as keyed digests); call it when deleting the account |
| `purge` | drop expired sessions, spent challenges and expired sign-in counts (timer) |

## Sign-in limits

| Item | Purpose |
|---|---|
| `PeerTrust` | `Unknown` (default: no limits by address) or `Real` |
| `ThrottlePolicy` | `address`, `address_wide`, `pair`, `pair_wide`, `pause` (addresses), `pair_pause` (a pair, 15 minutes each time), `pressure`, `pair_day`, `clean_every`, `dirty_every`, `slow_every`, `failed_after`, `remember_failure`, `remember_address`, `known_addresses`, `known_address`, `device`, `codes`, `codes_pause`, `recovery` |
| `Limit`, `Backoff` | failures in a window; a doubling pause |
| `ThrottleStore` | `take`, `give_back`, `settle`, `draw`, `refund`, `pause`, `paused_until`, `remember`, `remembers`, `mark`, `marked`, `clear`, `purge`, `crowded`, each atomic per key; keep pools apart, never push out a running count for something a stranger can create, and give each call a short timeout |
| `ThrottleKey`, `ThrottleKind`, `Pool`, `Place`, `Take` | what a store counts: keyed digests in seven bounded pools |
| `MemoryThrottle` | the in-memory store (`new`, `with_caps`, `cap`, `len`); `THROTTLE_ENTRY_BYTES`, `THROTTLE_LEAST_KEYS` |
| `DeviceToken`, `DEVICE_TTL` | the known-browser cookie |

## Checking passwords yourself

| Item | Purpose |
|---|---|
| `SignInLimits::builder(GateKeys) -> SignInLimitsBuilder` | `throttle_policy`, `throttle_store`, `peer_trust`, `signals`, `clock`, `session_life`, `build` |
| `Credential::from_version(&[u8])` | the program's value for the account's current password; a new one with every new password |
| `check(name, Option<UserId>, Option<&Credential>, Steps, &Presented) -> Result<Try, Refused>` | before a password check; `Steps::Password` or `Steps::PasswordThenCode` |
| `Try` | `right() -> Result<Passed>` (`Passed::In(DeviceToken)` or `Passed::Code(CodeTicket)`), `wrong`, `give_back`; dropped, it counts as wrong |
| `CodeTicket` | a right password waiting for its code: `as_str`, kept with the sign-in for `CHALLENGE_TTL` |
| `check_code(user, ticket, &Credential, &Presented) -> Result<CodeTry, Refused>` | an authenticator code; `check_recovery_code` for a recovery code; `CODE_ATTEMPTS` wrong ones a ticket |
| `CodeTry` | `right() -> Result<DeviceToken>`, `wrong`, `give_back` |
| `check_confirm(user, SessionId, &Presented) -> Result<ConfirmTry, Refused>` | a password asked again in a session; `ConfirmTry::right(&Credential)`, `wrong`, `give_back` |
| `password_set(user, Option<&Credential> old, &Credential new, &Presented) -> Result<DeviceToken>` | a first or new password: voids the other browsers; refuses an empty or unchanged version |
| `forget`, `purge`, `throttle_policy` | as on the gate |
| `Refused` | `reason()`: `Throttled`, `Locked`, `CodeStepLocked`, `InvalidInput`, `Unavailable` |

## Stores

`IdentityStore` (`lookup`, `account_by_identifier` (one read; adapters must not do two), `account`, `standing`, `create`, `set_standing`, `set_password`, `set_roles`, `record_failure`, `record_unknown_failure`, `lock_until`, `clear_failures` (no longer called since 0.6; going in 0.7), `set_totp`, `advance_totp`, `set_recovery_codes`, `use_recovery_code`, `has_recovery_code` (lets a mistyped recovery code be typed again on the same prompt), `add_passkey`, `passkey`, `passkeys`, `advance_sign_count`, `remove_passkey`) and `SessionStore` (`find`, `insert`, `update`, `end`, `end_all`, `sessions_of`, `use_once`, `purge`); `MemoryIdentities` and `MemorySessions` implement them.

## Types

`GateKeys` (`derive`, `with_token_keys`, `csrf_key`, `factor_key`), `TokenKeys`, `KeyRole`, `SessionToken`, `TokenDigest`, `TokenCheck`, `check_token`, `Presented`, `Member`, `Guest`, `Refusal`, `Verified`, `Failure`, `FailureReason`, `Issued`, `Payload` (at most 192 bytes), `SessionRecord`, `Bindings`, `Tombstone`, `EndReason`, `SessionInfo`, `Found`, `Account`, `NewAccount`, `TotpState`, `Standing`, `StandingClass`, `StandingSnapshot`, `Decision`, `Reason`, `Actor`, `UserId`, `SessionId`, `Identifier`, `PasswordHash`, `PasswordPolicy`, `SessionPolicy`, `ClientChange`, `TotpSecret`, `hotp_check`, `totp_now`, `RecoveryDigest`, `Passkey`, `PasskeyError`, `RelyingParty`, `Assertion`, `PASSKEY_ALGORITHMS` (EdDSA, ES256, RS256 for `pubKeyCredParams`), `ACTION_PROOF_TTL`, `ACTION_PROOF_CHECKS`, `Challenge`, `Signal`, `SignalKind`, `SignalSink`, `MemorySignals`, `NoSignals`, `Fanout`, `Category`, `UnixTime`, `Clock`, `SystemClock`, `ManualClock`, `AuthError`, `StoreError`.

## Token format

base64url (no padding) of 50 bytes, 67 characters: `version (1) | key id (1) | random (32) | tag (16)`, with `tag = keyed BLAKE3(key[key id], version | key id | random)[..16]`. Stores index sessions by `keyed BLAKE3(digest key, random)`.

## Signals

| Kind | Id | Score | When |
|---|---|---|---|
| `UnknownSession`, `ExpiredSession`, `RetiredKeyToken` | 1004, 1005, 1003 | 1 | an old tab, a restart, a rotation |
| `StaleToken` | 1006 | 3 | an ended session's token from the same client |
| `MalformedToken` | 1001 | 10 | wrong length, alphabet, version, key id |
| `ClientChanged` | 1008 | 15 | network prefix or browser changed mid-session |
| `ReplayedToken` | 1007 | 30 | an ended session's token from another client |
| `ForgedToken` | 1002 | 40 | a current key id with a bad signature |

Sign-in, factor, passkey, ban, access, and CSRF kinds follow; see `SignalKind`.

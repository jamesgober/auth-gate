<h1 align="center">
    <img width="90px" height="auto" src="https://raw.githubusercontent.com/jamesgober/jamesgober/main/media/icons/hexagon-3.svg" alt="Triple Hexagon">
    <br><b>CHANGELOG</b>
</h1>
<p>
  All notable changes to <code>auth-gate</code> will be documented in this file. The format is based on <a href="https://keepachangelog.com/en/1.1.0/">Keep a Changelog</a>,
  and this project adheres to <a href="https://semver.org/spec/v2.0.0.html/">Semantic Versioning</a>.
</p>

---

## [Unreleased]

---

## [0.6.5] - 2027-01-02

### Added

- `SignInLimits::refuse_early` and `AuthGate::refuse_early`: from a sign-in's
  headers alone, whether it would be told `Busy` even from a new address, with
  the pause for `Retry-After`, so a web layer can answer before reading the
  body. Never for a browser with a known-browser cookie; a refusal counts as
  the address having asked.

### Upgrading

Nothing to change. A web layer may call `refuse_early` before reading a
sign-in's body; without it everything works as in 0.6.4.

---

## [0.6.4] - 2027-01-01

### Added

- `HashCap::known_wait`: how long a known browser waits in its own lane,
  4 seconds by default, never less than `wait`, and nobody waits when
  `wait` is zero. Everybody else still waits up to `wait`, one second. A
  longer wait costs nothing while checks are fast, since a waiter leaves as
  soon as it gets a place, and it keeps known browsers getting in when a
  busy server makes each check take seconds.

### Changed

- A known browser that finds the known lane full now waits in the other
  lane behind everybody new and ahead of every address that asked lately,
  unless its own address did too.
- The README and the `HashCap` docs say how to set `known_wait` (three
  checks or more, timed on your server while it is busy), what a slow
  check still costs, and that kept places are outside every count.

---

## [0.6.3] - 2027-01-01

### Before you update

- If you use gatekeeper-io 0.11, update it to 0.12: 0.11 builds with
  auth-gate 0.6.3 as well, but it shows a busy sign-in as a wrong password.

### Added

- `HashCap`: how many password checks run at once (a quarter of the cores,
  from 2 to 8), with a line of up to a second for the rest. Known browsers
  wait in a lane of their own, with two first places per account that come
  back one a minute. Addresses share fairly, IPv6 by /64 and /48, known
  browsers and strangers apart. A password change counts like the
  account's known browser, and new accounts have half the checks and half
  the line of their own. Without an address to trust, the rules by
  address are off. `AuthGateBuilder::hash_cap` and
  `SignInLimitsBuilder::hash_cap` set it; `HashCap::blocking` is for
  threads that must not wait, `HashCap::none` turns it off.
- `FailureReason::Busy` (for `Failure` and `Refused`) and `AuthError::Busy`
  when there's no room, with `retry_after()`: 2 to 3 seconds, a little
  random. The message is `BUSY_MESSAGE`. Nothing is looked up before it.
- `SignInLimits::hash_slot`, `hash_slot_sign_up` and `hash_slot_for` for a
  program that checks passwords itself.
- `AuthGate::known_browser` and `SignInLimits::known_browser`: the account
  a known-browser cookie is signed for, checking only the signature and its
  age.

## [0.6.2] - 2026-12-31

### Before you update

- `check_passkey` (since 0.6.1) and `confirm_password` now count in the
  throttle store, no longer in the session store. With several nodes and a
  shared session store, pass one shared `throttle_store` too, or each node
  counts these on its own.
- A `ThrottleStore` of your own either never drops a key before its time
  or drops in the order its docs give: what has expired, then the oldest
  one-time keys while they fill a quarter of the pool, then the oldest
  grown keys, where every call with a time renews a key. `MemoryThrottle`
  does this now.

### Added

- `SignInLimits`: the sign-in limits for a program whose own store checks
  the password. `check` before a password says whether a code follows
  (`Steps`). A right password gives the known-browser cookie when it is
  all, or a `CodeTicket` when a code follows; the cookie then comes with
  the code, from `check_code` or `check_recovery_code` in a later request.
  `check_confirm` counts a password asked again in a session. Each try is
  settled once (`right`, `wrong` or `give_back`; dropped, it counts as
  wrong). `password_set` knows the browser that set a password and voids
  the others, and refuses a version that didn't change.
  `Credential::from_version` stands in for the hash in the known-browser
  cookie. `AuthGate` runs on it, so both do the same store work.
- `Pool::Tickets`: a code ticket's wrong codes have a pool of their own,
  50,000 keys by default, so tickets never push out an account's count.
- `THROTTLE_LEAST_KEYS`: a pool bound under 32 keys is raised to it, so
  one sign-in's keys always fit.

### Changed

- A pair (one address on one name) is paused for 15 minutes each time its
  failures fill its limit, no longer doubling up to a day. The pair's day
  limit already bounds it, so the checked guesses a day stay the same. For
  the owner behind the attacker's own address it is better against some
  paces and worse against others; the README says how. A new
  `ThrottlePolicy::pair_pause` holds it; `pause` is for addresses.
- An account's known browsers share one count of codes at sign-in, however
  many cookies there are. It used to be one count per cookie. Ten wrong
  codes from one of them now lock the code step for all of them, for an
  hour and up to a day; a passkey and recovery codes still work.
- `confirm_password` keeps the account's count in the throttle store, like
  the session's, over a rolling 15 minutes.
- `MemoryThrottle` drops in the new order when a pool is full, one key at
  a time, and a new key in a full pool costs a few microseconds. It takes
  more memory: the four large pools take about 210 MB full, where they
  took 150 MB; all seven about 275 MB. `THROTTLE_ENTRY_BYTES` is 288 now.

### Fixed

- When a pool of the throttle store was full, the counts of one sign-in
  could push each other out and start over. They stay now while codes or
  passwords are being tried. Update from 0.6.0 and 0.6.1.

## [0.6.1] - 2026-12-30

### Changed

- `confirm_password` gives each session 10 wrong tries in its life, on top
  of the account's count. Past that it refuses that session with `Locked`
  until the person signs in again. A right password gives its place back.
- A mistyped recovery code at sign-in leaves the prompt open, so the right
  one can follow on the same prompt, when the identity store answers
  `has_recovery_code`.
- `SignalKind::WrongCodes` comes at an account's third wrong code within an
  hour, across prompts, at most once an hour.
- When a throttle pool is full, a name's pressure and its rations stay while
  they run, as a running pause does.
- When the clock steps back, the limits keep the time they had left. The
  `ThrottleStore` rules say so now.
- `change_password` tries once more to end the sessions when the store
  fails.
- `check_passkey` counts only wrong proofs: a right one gives its place back
  in `ACTION_PROOF_CHECKS`, so an owner who confirms many actions in a row
  isn't stopped. The count now lives in the throttle store.

### Added

- `AuthError::SessionsLeft`: the password is changed, but the sessions could
  not be ended. End them with `sign_out_everywhere`.
- `IdentityStore::has_recovery_code`, with a default that says nothing (the
  0.6.0 behaviour). An own store adds it to keep the prompt open.
- How to size `Pool::Homes` and `Pool::Codes`.

See [`docs/release/v0.6.1.md`](./docs/release/v0.6.1.md).

---

## [0.6.0] - 2026-12-30

Update if strangers can reach your login page.

### Before you update

- **The counts leave the identity store.** Up to 0.5 the failure counts
  lived in your `IdentityStore`, so several nodes or processes shared them
  through your database. Now each process counts in memory on its own until
  you pass one shared `throttle_store`, and a restart forgets the counts.
- **With the default `PeerTrust::Unknown`, one account gets about 2,900
  checked guesses a day** from a single address (about 960 before). Say
  `PeerTrust::Real` when the peer address is the client's own.
- **`SignalKind::AccountLocked` is no longer reported.** An alert built on it
  goes quiet; watch `NameUnderPressure`, `SourcePaused` and
  `CodeStepLocked` instead.
- **Everyone signs in once first.** Right after the update no browser and no
  address is known yet, so until a person has signed in once they wait like
  a stranger while somebody guesses at their account.

### Changed

- Sign-in limits in place of the account lock. Every limit counts a place
  before the password is checked, and a right password gives its places
  back. Nobody can lock a person out: a browser that signed in before and
  a passkey always get in. On a new browser you may have to wait while
  somebody is guessing.
  - One address and one name: 5 failures in 15 minutes pause the pair,
    doubling up to a day. After 20 failures in a day the pair gets one
    check every 15 minutes instead of being refused. IPv6 counts by /64,
    and by /48 with 20.
  - One address across every name: 50 failures in 15 minutes (200 for an
    IPv6 /48). A right password gives back only its own place.
  - The name alone never locks: after 20 failures in 15 minutes its checks
    are rationed. Addresses with fewer than three failures on it get one
    every 30 seconds, the rest share one every 2 minutes.
  - An address the account signed in from (IPv4 /24 or IPv6 /48, after
    every factor passed) has its own allowance of 5 failures in 15
    minutes. The last 5 are kept as keyed digests for 90 days.
    `forget_known_addresses` removes them when an account is deleted.
  - A browser that signed in before has its own allowance of 5 failures,
    shown by a signed cookie, and signs in the normal way past it.
  - Codes at sign-in: 10 wrong codes an hour lock the code step for an
    hour, doubling, per account; a known browser has its own count.
    Recovery codes (1,000 an hour) and passkeys still work.
- `change_password` takes the client and returns a known-browser cookie:
  the browser that changed the password stays known, its address is
  remembered, and every other browser and session ends. Call it only after
  a proof of identity (the old password or a reset email), never from a
  bare session.
- After a password rehash the new hash is the one the known-browser
  cookies are tied to, so a cookie made in the same sign-in works.
- The limits by address count only with `PeerTrust::Real`. The default,
  `PeerTrust::Unknown`, leaves them off and reports
  `SignalKind::AddressesNotTrusted` once when the gate is built. With
  `Real`, an address the gate can't use (none, `0.0.0.0`, loopback) reports
  it once too. IPv4-mapped and NAT64 (`64:ff9b::/96`) addresses count as
  their IPv4 address.
- `FAILURE_MESSAGE` reads "That didn't work. If you're sure, wait a minute
  or use a browser you've signed in with before.", for every refusal.
- A right step-up code no longer clears anything on the sign-in side.
- `IdentityStore::record_failure`, `record_unknown_failure`, `lock_until`
  and `clear_failures` are no longer called; they leave the trait in 0.7.
  A lock set by an older version is still honoured until it runs out.
- The labels hashed under the challenge key each end with a zero byte, so
  none is the beginning of another. At the update, a code step that is
  pending and the current `check_totp` count start afresh once.

### Added

- `confirm_password(user, session, password, &client)`: a signed-in person
  types the password once and gets a known-browser cookie, for browsers
  that were signed in before the update. Counted like `check_totp`.
- A passkey as proof for one dangerous action: `action_challenge` and
  `check_passkey`, with `Assertion`. The challenge works once, for
  `ACTION_PROOF_TTL` (a minute), and only for the account, the session and
  the action text it was made for. User verification is required, the
  passkey must be the account's own, and its counter must move forward.
  `ACTION_PROOF_CHECKS` per `STEP_UP_PERIOD`, a count of its own that never
  locks the account.
- `PASSKEY_ALGORITHMS`, the COSE ids to put in `pubKeyCredParams`.
- The `IdentityStore::advance_sign_count` docs say why 0 after 0 must be
  accepted (synced passkeys keep no counter) and that the compare and
  store must be one step.
- `PeerTrust`, `ThrottlePolicy`, `Limit`, `Backoff`, the `ThrottleStore`
  trait with `ThrottleKey`, `ThrottleKind`, `Pool`, `Place` and `Take`, and
  `MemoryThrottle`: one bounded map per pool, so nothing a stranger can
  create pushes out a running count. A full map drops the smallest and
  oldest counts first, a few at a time, never a running pause, and says so
  once through `ThrottleStore::crowded`.
- `AuthGateBuilder::throttle_policy`, `throttle_store` and `peer_trust`;
  `AuthGate::throttle_policy`, `peer_trust` and `device_token`.
- `DeviceToken`, `DEVICE_TTL` and `Presented::device`.
- `FailureReason::Throttled` and `FailureReason::CodeStepLocked`.
- Signals: `SignInThrottled`, `SourcePaused`, `NameUnderPressure`,
  `DevicePaused`, `AddressShared`, `AddressesNotTrusted`, `CodeStepLocked`,
  `WrongCodes` (the last code of a prompt was wrong, after the right
  password) and `ThrottleFull` (at most once an hour).

### Removed

- `LockoutPolicy` and `AuthGateBuilder::lockout_policy`.

See [`docs/release/v0.6.0.md`](./docs/release/v0.6.0.md).

---

## [0.5.4] - 2026-12-30

### Changed

- Passkeys and the step-up check no longer wait out a sign-in lock. A
  passkey sign-in is refused only by the account's standing.
- `AuthGate::check_totp` has its own count: `STEP_UP_CHECKS` (10) codes per
  account per `STEP_UP_PERIOD` (15 minutes), right or wrong, counted before
  the code is checked. Past that it refuses until the next period, and it
  never locks the account. Failed sign-ins don't use it up, and its codes
  don't count toward the sign-in limit. A right code still clears the
  sign-in failure count.

### Added

- `STEP_UP_CHECKS` and `STEP_UP_PERIOD`.

See [`docs/release/v0.5.4.md`](./docs/release/v0.5.4.md).

---

## [0.5.3] - 2026-12-30

### Added

- `AuthGate::check_totp(user, code, &Presented)`: asks a signed-in account
  for a fresh authenticator code, for example before a dangerous action.
  Wrong codes count exactly as they do at sign-in (the same limit, window
  and lock, on the same counter), a code works once even when two requests
  bring it at the same moment, recovery codes are not accepted, and every
  refusal shows the same message. `confirm_totp` stays the enrolment step.

See [`docs/release/v0.5.3.md`](./docs/release/v0.5.3.md).

---

## [0.5.2] - 2026-12-06

### Added

- `SignalKind::CsrfForged` (`access.csrf.forged`, scored like a forged
  session token) and `SignalKind::CsrfStale` (`access.csrf.stale`, benign),
  so detection can tell a forged form from an old tab. `CsrfRejected` stays
  for everything in between (no token, a malformed one, an unknown key).

See [`docs/release/v0.5.2.md`](./docs/release/v0.5.2.md).

---

## [0.5.1] - 2026-11-25

### Fixed

- Builds against crypt-io 1.6 and later. crypt-io 1.6 started refusing
  Argon2id parameters below the OWASP minimums in `argon2_hash_with_params`,
  so `PasswordPolicy::insecure_for_tests()` failed every hash (the gate would
  not build) and custom parameters above crypt-io's new default caps could
  not hash or verify.
- The unknown-account check now uses the same cost ceiling as a real check,
  so it does the same work for strong parameters too.

### Changed

- Building the gate with parameters below the OWASP minimums for Argon2id
  (for example 19 MiB with 2 passes) now fails at build with
  `AuthError::InvalidInput`, instead of failing each hash with
  `AuthError::Crypto`. `insecure_for_tests()` is exempt.
- Requires crypt-io 1.6 or later.

See [`docs/release/v0.5.1.md`](./docs/release/v0.5.1.md).

---

## [0.5.0] - 2026-11-11

### Fixed

- Each sign-in attempt (password or second-factor code) is counted in the
  store before it is checked, and refused unchecked past the threshold.
  Requests in flight together can no longer get more checks than the
  lockout allows; the store's own increment is the gate. A correct
  password with a second factor still owed stays counted until the whole
  sign-in passes.
- A locked or blocked account now makes the same store write as an unknown
  identifier (one read, one write either way).
- `MemorySessions::use_once` forgets expired values when full instead of
  refusing new ones, so second-factor and passkey sign-in keep working
  without a purge timer.

### Changed

- `IdentityStore::account_by_identifier` is required (no default): a
  default of two reads would make known and unknown identifiers cost the
  store differently.
- `SessionStore::use_once` takes `now`.

### Migrating from 0.4

- Store adapters implement `account_by_identifier` in one read (one round
  trip), and add the `now` argument to `use_once`, dropping expired values
  when full.
- Each password step counts toward the lock while a second factor is owed:
  ten attempts in the window, password steps and codes together, lock the
  account.

### Added

- A loom model of `MemorySessions` (`tests/loom.rs`, run with
  `RUSTFLAGS="--cfg loom"`): issuing a session against ending every session
  of the account, racing sign-ins past the per-account cap, and ending one
  session against ending all.

See [`docs/release/v0.5.0.md`](./docs/release/v0.5.0.md).

---

## [0.4.0] - 2026-11-11

Hardening fixes.

### Fixed

- A correct password no longer resets the failure count while a second
  factor is still owed, and a prompt accepts at most `CODE_ATTEMPTS` (3)
  codes: guessing TOTP codes ends in a lock (high).
- The automatic lock is kept beside the standing (`Account::locked_until`,
  `IdentityStore::lock_until`): every standing can be locked, and a ban that
  lands during a sign-in stays a ban.
- `MemorySessions` indexes and writes a session under one lock: a session
  being issued while the account's sessions are ended can no longer survive
  unindexed. Its live count is kept rather than summed (sign-in is O(1)),
  and tombstones are bounded too.
- Re-enrolling TOTP keeps the confirmed secret until the new one is
  confirmed (`TotpState::pending`).
- Sign-in does the same store work for an unknown identifier as for a known
  one (`IdentityStore::account_by_identifier`, `record_unknown_failure`).
- The second-factor challenge is consumed before a code is, so a replayed
  challenge never burns a fresh code.
- Identifiers are printable ASCII only until Unicode normalization ships.
- Tag comparisons use crypt-io's constant-time `Tag::ct_eq`.
- Stored password hashes are checked under a cost ceiling (four times the
  configured cost).
- A passkey without user verification signs in but proves no second factor.

### Changed

- `ClientChange::EndWhenBoth` is the default: a session ends when both its
  network and its browser change.
- The browser binding hash runs when the network prefix moves or at the
  touch interval, not on every request.
- `MemorySignals` is sharded per thread.

### Added

- `GateKeys::audit_key`, `AuthGate::remove_passkey`, `CODE_ATTEMPTS`,
  `Bindings::network_is`, `MemorySessions::entries`.

### Migrating from 0.3

- **Store adapters** implement three new `IdentityStore` methods:
  `record_unknown_failure` (count a failed sign-in for an identifier with
  no account, in one write), `lock_until` (set `Account::locked_until`,
  never the standing), and preferably `account_by_identifier` (the default
  reads twice; answer in one round trip so known and unknown identifiers
  cost the same). Fill the new fields `Account::locked_until` and
  `TotpState::pending` (`None` when there is nothing).
- Code that matched `Standing::Locked` to detect a lock reads
  `Account::locked_until` instead; the gate no longer writes `Locked`.
- Identifiers are printable ASCII only: an account created with any other
  character no longer signs in under 0.4 (it was never normalized).
- The default `ClientChange` is now `EndWhenBoth`; set `Signal` to keep the
  old behaviour.

See [`docs/release/v0.4.0.md`](./docs/release/v0.4.0.md).

---

## [0.3.0] - 2026-11-08

Hardening: property tests for every invariant, fuzz targets for every parser, and benchmarks with measured numbers.

See [`docs/release/v0.3.0.md`](./docs/release/v0.3.0.md).

---

## [0.2.0] - 2026-11-08

Design lock: the public API settled with the neighbouring server and router crates, documented item by item, with examples.

See [`docs/release/v0.2.0.md`](./docs/release/v0.2.0.md).

---

## [0.1.0] - 2026-11-08

First working core: the types, the main path, and the in-memory stores, with unit and integration tests. For gatekeeper-io this includes the end-to-end sign-in scenario: sign in and out, forged and expired tokens refused, CSRF on login and logout.

See [`docs/release/v0.1.0.md`](./docs/release/v0.1.0.md).


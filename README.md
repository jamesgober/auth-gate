<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br>
    <b>auth-gate</b>
    <br>
    <sub><sup>AUTHENTICATION</sup></sub>
</h1>

<div align="center">
    <a href="https://crates.io/crates/auth-gate"><img alt="Crates.io" src="https://img.shields.io/crates/v/auth-gate"></a>
    <a href="https://docs.rs/auth-gate"><img alt="docs.rs" src="https://img.shields.io/docsrs/auth-gate"></a>
    <a href="https://github.com/jamesgober/auth-gate/actions"><img alt="CI" src="https://github.com/jamesgober/auth-gate/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/rust-lang/rfcs/blob/master/text/2495-min-rust-version.md"><img alt="MSRV" src="https://img.shields.io/badge/MSRV-1.85%2B-blue"></a>
</div>

<br>

<div align="left">
    <p>
        <strong>auth-gate</strong> answers <strong>who is this?</strong> for every request: it turns an unknown visitor into a guest or a signed-in session. A missing or bad credential never stops a request by itself; it becomes a guest, and authorization decides what a guest may do. Bans are refused at the gate.
    </p>
    <p>
        Session tokens are 256 random bits, signed with a key id and stored only as a keyed digest, so garbage and forgeries are told apart before any store lookup and a leaked session table holds no usable token. Passwords use Argon2id with a pepper; second factors are TOTP, HOTP, and recovery codes; passkeys are WebAuthn with ES256, EdDSA, and RS256. Every primitive comes from <code>crypt-io</code>. Accounts and sessions live behind the <code>IdentityStore</code> and <code>SessionStore</code> traits; in-memory stores ship with the crate. Every suspicious event is a signal to the security bridge.
    </p>
    <br>
    <hr>
    <p>
        <strong>MSRV is 1.85+</strong> (Rust 2024 edition). <code>#![forbid(unsafe_code)]</code>.
    </p>
    <blockquote>
        <strong>Status: <code>0.5.4</code>, pre-release.</strong> Published on crates.io. The API may still change before 1.0.
    </blockquote>
</div>

<hr>
<br>

## Installation

```toml
[dependencies]
auth-gate = "0.5"
```

On Windows without NASM, set `AWS_LC_SYS_PREBUILT_NASM=1` or enable the `prebuilt-nasm` feature (crypt-io's OTP and signature checks use AWS-LC).

## Usage

```rust
use auth_gate::{Authentication, AuthGate, GateKeys, Payload, Presented, SignIn, Standing};

let gate = AuthGate::builder(GateKeys::derive(&master_secret)?).build()?;
gate.create_account("alice@example.com", "correct horse battery", Standing::Active, &["member"])?;

// POST /login
let client = Presented::new().peer(peer_ip).user_agent(user_agent);
match gate.sign_in("alice@example.com", "correct horse battery", &client) {
    SignIn::Verified(proof) => {
        let issued = gate.issue(proof, Payload::EMPTY, &client)?; // a new token every sign-in
        // set the cookie to issued.token.as_str()
    }
    SignIn::NeedsSecondFactor(challenge) => { /* show the code form with challenge.to_text() */ }
    SignIn::Failed(f) => { /* show f.message(): the same for every reason */ }
}

// Every request
match gate.authenticate(&client.token(cookie_value)) {
    Authentication::Member(m) => { /* m.user(), m.payload() */ }
    Authentication::Guest(g) => { /* if g.clear_cookie(), drop the cookie */ }
    Authentication::Refused(_) => { /* banned: 403 */ }
}
```

## Sign-in limits

Guessing stays expensive, and nobody can shut a person out of their own account by typing wrong passwords for it. There is no automatic account lock.

- **One address and one name:** 5 failures in 15 minutes pause that pair for 15 minutes, doubling up to a day while it goes on. IPv6 counts by /64, and by /48 with 20.
- **One address across every name:** 50 failures in 15 minutes pause the address (200 for an IPv6 /48). A right password from it gives back its own place, never the others'.
- **The name alone:** after 20 failures in 15 minutes its checks are rationed, never locked. Addresses that haven't failed on the name get one check every 30 seconds; those that have share one every 2 minutes. An address the account signed in from before has an allowance of its own of 5 failures, then waits with the others (see Known addresses).
- **A known browser** (one that signed in to the account before) skips all of that, with an allowance of its own of 5 failures. It shows this with a signed cookie from `device_token`. Past the allowance it signs in the normal way.
- **Codes at sign-in:** 10 wrong codes in an hour lock the code step for an hour, doubling up to a day, per account. A known browser has its own count. Recovery codes and passkeys still work. Whoever got there knew the password, so `SignalKind::CodeStepLocked` should tell the owner to change it.
- Every refusal shows the same message, right password or not: "That didn't work. If you're sure, wait a minute or use a browser you've signed in with before."

```rust
use auth_gate::{AuthGate, PeerTrust, Presented, SignIn};

let gate = AuthGate::builder(keys)
    .peer_trust(PeerTrust::Real)          // only if peer_ip is the client's own address
    .throttle_store(shared_store)         // more than one node: one shared store
    .build()?;

let client = Presented::new().peer(peer_ip).device(known_browser_cookie);
if let SignIn::Verified(proof) = gate.sign_in(name, password, &client) {
    let cookie = gate.device_token(&proof)?; // keep it for a year (DEVICE_TTL)
    let issued = gate.issue(proof, Payload::EMPTY, &client)?;
}
```

**Say whether the address is real.** The default is `PeerTrust::Unknown`: the limits by address are off, because behind a proxy everybody has the proxy's address. With `PeerTrust::Unknown` there's only one bucket, so one stranger takes every place from an owner on a new browser. A browser that signed in before and a passkey still get in, and no address is remembered. The gate reports `SignalKind::AddressesNotTrusted` once when it is built, and `peer_trust()` says how it runs. With `PeerTrust::Real` and nearly every request from one address, it reports `SignalKind::AddressShared`: check the proxy settings.

One name under guessing from many addresses at once, with the defaults and the attacker as fast as the limits allow (from `tests/limits_table.rs`, on a simulated clock):

| Fresh addresses | Checked guesses a day | Longest wait for the owner on a new browser, at a new place |
|---|---|---|
| 1 | 35 | no wait |
| 10 | 740 | 3 minutes |
| 100 | 829 | 48 minutes |
| 1,000 | 1,729 | 8.3 hours |
| 10,000 | 3,620 (the most a name gets) | held out while it lasts |

The wait is the worst the test found, whether the attacker spends the addresses at the pace of the ration or sends from all of them in one minute and keeps the fresh ones pressing. Each fresh address holds a new browser at a new place out for about 30 seconds, and `clean_every` sets both that and most of the daily cap. At an address the account signed in from before, on a browser that signed in before, or with a passkey, the owner gets straight in.

### Known addresses

After a complete sign-in, every factor passed, the gate remembers the address for the account: its IPv4 /24 or IPv6 /48, so the same home or office still counts when the last part changes. It keeps the last 5, each for 90 days, and forgets them all at a password change. Under pressure a remembered address skips the ration for 5 failures in 15 minutes, then waits with the others, because a mobile network or an office puts strangers behind the same address. Nothing is remembered with `PeerTrust::Unknown`.

They are personal data. The store keeps only keyed digests, never the address. Call `forget_known_addresses(user)` when you delete an account.

## A passkey before a dangerous action

Instead of typing a code, the signed-in person confirms one action with Windows Hello, Touch ID or a phone:

```rust
use auth_gate::{Assertion, PASSKEY_ALGORITHMS};

// The page that asks names the action: the passkey prompt never does.
let challenge = gate.action_challenge(member.user(), member.session_id(), "delete project 42")?;
// navigator.credentials.get({ publicKey: { challenge, userVerification: "required" } }), then:
gate.check_passkey(member.user(), member.session_id(), "delete project 42", &rp, Assertion {
    credential, client_data_json, authenticator_data, signature,
}, &client)?;
```

- The challenge works once, for a minute, and only for that account, session and action text.
- The person must be verified (a PIN, a face, a fingerprint), not just touch the key, and the passkey must be the account's own. Its signature counter must move forward, except that a passkey that always reports 0 is accepted: synced passkeys keep no counter. An own `IdentityStore` must accept 0 after 0 in `advance_sign_count`.
- Each account gets 10 checks per 15 minutes, a count of their own, apart from sign-in and from `check_totp`. It never locks the account.
- At registration, put `PASSKEY_ALGORITHMS` in `pubKeyCredParams`, so the browser only offers keys the gate accepts.

## What it stops

| Threat | Defence |
|---|---|
| forged or tampered tokens | keyed signature checked before any lookup; a signal with high severity |
| a stolen session table | only keyed digests are stored |
| a replayed stolen cookie | ended sessions leave tombstones: a stale tab and a replay from another client are told apart |
| session fixation | every sign-in issues a new token and ends the one presented |
| account enumeration | one message, the same Argon2id work, and the same store work for every failure, names with and without an account alike |
| password guessing | limits by address and name, by address, and a ration for the name that never locks (see Sign-in limits); signed-in sessions are never touched |
| shutting a person out | no automatic lock: addresses that haven't failed go first, addresses the account signed in from have an allowance of their own, known browsers have their own allowance, and passkeys are never limited |
| code guessing | at most 3 codes per prompt; 10 wrong codes an hour lock the code step, doubling, while recovery codes and passkeys still work |
| replayed codes and challenges | each TOTP step, recovery code, and challenge works once, across nodes sharing a store |
| cloned passkeys | the signature counter must increase |
| a dangerous action from a hijacked session | a passkey proof bound to the session and the action, with the person verified, once and for a minute |
| bans and suspensions | a ban ends every session at once; a standing re-read every few minutes and when a timed standing lifts |

## Documentation

- [`docs/API.md`](./docs/API.md): every public item.
- [`docs/PERFORMANCE.md`](./docs/PERFORMANCE.md): measured costs.
- [`dev/PLAN.md`](./dev/PLAN.md): design and decisions.
- [`CHANGELOG.md`](./CHANGELOG.md).

<hr>
<br>

## Contributing

See <a href="./dev/DIRECTIVES.md"><code>dev/DIRECTIVES.md</code></a> for engineering standards and the definition of done. Before a PR: `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-features`, and `cargo doc --no-deps` with `RUSTDOCFLAGS="-D warnings"` must be clean.

<br>

<div id="license">
    <h2>License</h2>
    <p>Licensed under either of</p>
    <ul>
        <li><b>Apache License, Version 2.0</b>: <a href="./LICENSE-APACHE">LICENSE-APACHE</a></li>
        <li><b>MIT License</b>: <a href="./LICENSE-MIT">LICENSE-MIT</a></li>
    </ul>
    <p>at your option.</p>
</div>

<div align="center">
  <h2></h2>
  <sup>COPYRIGHT <small>&copy;</small> 2026 <strong>James Gober.</strong></sup>
</div>

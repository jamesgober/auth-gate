<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br>
    <b>auth-gate</b>
    <br>
    <sub><sup>AUTHENTICATION</sup></sub>
</h1>

<div align="center">
    <a href="https://crates.io/crates/auth-gate"><img src="https://img.shields.io/crates/v/auth-gate.svg" alt="Crates.io"></a>
    <a href="https://crates.io/crates/auth-gate" alt="Download"><img alt="Crates.io Downloads" src="https://img.shields.io/crates/d/auth-gate?color=%230099ff"></a>
    <a href="https://docs.rs/auth-gate"><img src="https://docs.rs/auth-gate/badge.svg" alt="Documentation"></a>
    <a href="https://github.com/jamesgober/auth-gate/actions"><img alt="GitHub CI" src="https://github.com/jamesgober/auth-gate/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/rust-lang/rfcs/blob/master/text/2495-min-rust-version.md"><img alt="MSRV" src="https://img.shields.io/badge/MSRV-1.85%2B-blue"></a>
    <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg" alt="License"></a>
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
        <strong>Status: <code>0.6.4</code>, pre-release.</strong> Published on crates.io. The API may still change before 1.0.
    </blockquote>
</div>

<hr>
<br>

## Installation

```toml
[dependencies]
auth-gate = "0.6"
```

On Windows without NASM, set `AWS_LC_SYS_PREBUILT_NASM=1` or enable the `prebuilt-nasm` feature (crypt-io's OTP and signature checks use AWS-LC).

## Quick Start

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

Guessing stays expensive, and nobody can lock you out of your own account by typing wrong passwords for it. There is no automatic account lock. A browser that signed in to the account before, and a passkey, always get in. On a new browser you may have to wait while somebody is guessing; the tables below say how long.

- **One address and one name:** 5 failures in 15 minutes pause that pair for 15 minutes, each time. After 20 failures in a day the pair gets one check every 15 minutes instead of being refused. IPv6 counts by /64, and by /48 with 20.
- **One address across every name:** 50 failures in 15 minutes pause the address (200 for an IPv6 /48). A right password from it gives back its own place, never the others'.
- **The name alone:** after 20 failures in 15 minutes its checks are rationed, never locked. Addresses with fewer than three failures on the name get one check every 30 seconds; the rest share one every 2 minutes. An address the account signed in from before has an allowance of its own of 5 failures in 15 minutes (see Known addresses).
- **A known browser** (one that signed in to the account before) skips all of that, with an allowance of its own of 5 failures. It shows this with a signed cookie from `device_token`. Past the allowance it signs in the normal way.
- **Codes at sign-in:** 10 wrong codes in an hour lock the code step for an hour, doubling up to a day, per account. The account's known browsers share one count of their own, so somebody with only the password can't lock them out of this step. Ten wrong codes from any one of them lock it for all of them, for an hour and up to a day when it goes on; a passkey and recovery codes still work. Recovery codes have their own limit of 1,000 an hour, and passkeys still work. A mistyped recovery code can be typed again on the same prompt when the identity store answers `has_recovery_code` (the memory store does); otherwise the person signs in again. Whoever got there knew the password: `SignalKind::WrongCodes` (the third wrong code in an hour) and `SignalKind::CodeStepLocked` should tell the owner to change it.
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

`change_password` and `confirm_password` also return a known-browser cookie, so the browser that changed the password, or that confirmed it once while signed in, stays known. A password change voids every other one. Call `change_password` only after a proof of identity (the old password, or the link from a reset email), never from a bare session. Ask for the password again with `confirm_password` only in a session you'd otherwise trust, and only for a session id you checked is real: it gives that session a cookie. Each session gets 10 wrong tries in its life, on top of the account's 10 per 15 minutes; after that the person signs in again.

**Say whether the address is real.** The default is `PeerTrust::Unknown`: the limits by address are off, because behind a proxy everybody has the proxy's address. With `PeerTrust::Unknown` there's only one bucket, so one stranger takes every place from an owner on a new browser, and a name gets about 2,900 checked guesses a day. A browser that signed in before and a passkey still get in, and no address is remembered. The gate reports `SignalKind::AddressesNotTrusted` once when it is built, and `peer_trust()` says how it runs. With `PeerTrust::Real` and nearly every request from one address, it reports `SignalKind::AddressShared`, and an address it can't use (none, `0.0.0.0`, loopback) reports `AddressesNotTrusted` once: check the proxy settings. Such an address counts as no address, so everybody behind it shares one ration, as with `Unknown`. That is what you get when you try a program on one PC, or when the proxy setting is missing. Say `Real` behind a proxy by mistake and one stranger with 50 wrong passwords pauses the proxy's address, and with it every new browser on the site. If the address comes from a header your proxy sets, the proxy must overwrite that header: a client can send it too, and would then pick its own address.

Checked guesses against one account in a day, with the defaults and an attacker who knows the rules and paces itself (from `tests/limits_day.rs` and `tests/limits_day_more.rs`, on a simulated clock; the worse figure of the two):

| Addresses | Checked guesses a day |
|---|---|
| 1 | 112 |
| 4 | 172 |
| 10 | 291 |
| 100 | about 2,000 |
| 1,000 or more | about 3,700 (the most an account gets) |
| one IPv6 /48, any number of /64s | 1,920 |
| `PeerTrust::Unknown`, any number | 2,900 |

How long the owner waits on a new browser at a new address, trying once a minute while the attack runs. One typo first adds about a minute.

| Attacking addresses | Attack just starting | An hour into the attack |
|---|---|---|
| 1 to 4 | no wait | no wait |
| 10 | 8 minutes | no wait |
| 100 | about 2.5 hours | about 85 minutes |
| 1,000 | all day | all day |

One attacker behind the owner's own address (the same home, office or mobile network) gets about 500 checked guesses a day. On a new browser there, the owner can be held out for as long as the attack goes on, and at an address the account signed in from before as well: the gate can't tell the two apart. The ways in are a browser that signed in before, a passkey, or another connection, such as a phone's mobile data. How long the owner waits there depends on how the attacker paces itself: at an address the account hasn't signed in from it can be most of a day, at an address it has a few minutes.

### Known addresses

After a complete sign-in, every factor passed, the gate remembers the address for the account: its IPv4 /24 or IPv6 /48, so the same home or office still counts when the last part changes. It keeps the last 5, each for 90 days, and a password change keeps only the address it came from. Under pressure a remembered address has 5 failures in 15 minutes of its own, then waits with the others, because a mobile network or an office puts strangers behind the same address. Nothing is remembered with `PeerTrust::Unknown`.

They are personal data, and so is the known-browser cookie: it names the account in readable form and stays for a year, after sign-out too, so a shared computer keeps it. The store keeps only keyed digests, never the address. Call `forget_known_addresses(user)` when you delete an account.

The limits don't make a refused sign-in cheap: each still costs a full Argon2id check, so that a refusal looks like any other failure. How many of those run at once is up to the hash cap below. A shared `ThrottleStore` gets about 10 calls per sign-in, one after another, so give each a short timeout. `CodeStepLocked` can also come from the owner's own typos: the mail it sends should say "if this wasn't you".

### Password checks at once

A password check is slow on purpose, so a crowd of sign-ins could take every core. The gate runs only so many at once, a quarter of the cores (from 2 to 8), and the rest wait in line: a browser that signed in before for up to four seconds, everybody else for up to one. When there's no room, the sign-in is refused with `FailureReason::Busy` before the name is even looked up. The message is "Too many sign-ins at the moment. Try again.", and `retry_after()` gives a pause of 2 to 3 seconds, a little random, so the tries turned away together don't come back together. Send it as `Retry-After`, keep what was typed, and a page can try again by itself.

Who waits, and who goes first, in three rules:

1. Two lanes. Known browsers (a signed cookie whose account has a first place left) wait in one, everybody else in the other. A known browser that finds no room in the known lane waits in the other lane as a stranger of its address: behind everybody new, and ahead of every address that asked lately, unless its own address did too. New accounts hold at most half the checks and wait in at most half the other lane, and always find that half.
2. A freed place goes to the first in line who can take it: new accounts below their share, then known browsers, then the others. After two known places in a row while others signing in waited, the next goes to the first of them who can take it.
3. In each lane an address holds at most one check and waits with at most a quarter of the line (at least 2). IPv6 counts by /64, and by /48 with a quarter of the checks, since one customer often holds a whole /48. First among known browsers is the account that used the fewest first places lately; among the others, the one whose network (the IPv4 address, the IPv6 /48) had asked longest ago when it came; then whoever came first. Where the known lane or a share of it is full, a known browser whose account used fewer first places pushes out the one that used the most. Where the other lane is full, a newcomer whose network asked longer ago pushes out the one whose network asked last, and a new account below its half pushes out the last. The one pushed out gets `Busy`.

Each account has two first places and gets one back a minute, and every try as a known browser uses one, whatever comes of it. So somebody who mistypes once still goes first, ahead of strangers, while cookies in one attacker's hands soon wait like strangers. The cookie counts for its own account whatever name comes with it. A cookie of an account that signed out everywhere, or was deleted, keeps its place until it ages: it is still a signed cookie. A password change, by somebody who proved who they are, counts like the account's known browser. Without an address to trust (a Unix socket, or a proxy that sends none), the rules by address don't apply, and people signing in at once wait their turn. Set `PeerTrust::Real` where the address is real.

In places that go to others while a try is first of its kind in line and could take them, a known browser sees at most 1, anybody else signing in at most 2, and a new account below its share at most 1; places for new accounts come on top of that for the others. A place for the same account's other try starts that count again. These counts hold with no kept places. A kept place is outside every count: it goes only to a known browser, whoever waits. Behind one address, such as an office in the morning, known browsers have one check and two seats in the known lane, and one check and two seats in the other lane past that. With 50 ms a check and nobody else asking, of 30 people signing in within two to three seconds nearly all get in without a `Busy`; within one second a few may be told `Busy`. While a flood fills the other lane, only the known lane is theirs, and about 3 of 30 within two seconds are told `Busy` before their page tries again. The seats in line are what limit them: `line(16)` gives each address four seats in each lane, and an office that signs in all at once on slow hashes wants `line(32)`.

Refusing before the body is read: when a crowd of new visitors fills every place and the whole line, `refuse_early(&client)` says so from the request's headers alone, before the body is read or parsed, and gives the pause for `Retry-After`. It says so only when even somebody new would be refused, never to a browser with a known-browser cookie, and the try counts as asked, like any other `Busy`. It is for signing in only; a web layer calls it with the client it would pass to sign-in, and answers `503` without doing anything else.

How long to wait: a known browser in its own lane waits up to `known_wait`, 4 seconds by default, and everybody else up to `wait`, one second. A known browser may be passed over once, so it can need about two checks, plus the time the machine takes to wake its threads. A check is slowest when the server is busiest: on two cores that are also answering a crowd of requests, one that takes 0.2 seconds alone has taken one to five. Time a check on your server while it is busy and set `known_wait` to three checks or more; leave `wait` short, since a longer one holds threads longer for strangers. Past about four seconds a check, some known browsers are refused too, and the server needs more cores or a cheaper hash. A proxy or a request timeout in front must allow the wait plus one check. Nothing here helps somebody on a new browser while such a crowd lasts: at 1.5 seconds a check, most of their tries are refused, since the promise of at most two places to others counts places, not seconds. And a known browser refused twice within a minute (once, if it signed in just before) waits like everybody else until its account gets a first place back, one a minute.

What it can't promise: a flood from many real networks, each address new, looks like a crowd of new people, and somebody on a new browser waits among them; so does a flood with no address to trust. Somebody on a new browser at a shared address, such as an office or a mobile network, shares that address's place with every stranger there, and while one of them keeps asking, is mostly told `Busy`; so is a known browser when the known lane, or its address's share of it, is full. A known browser gets in against strangers, but somebody with hundreds of accounts of their own, signing in to each with its password, can keep some known browsers waiting for as long as their accounts last; far fewer are enough when checks are slow. Limits at sign-up are what stops that. New accounts share their half without rules by address, so a few requests from one address can keep other sign-ups `Busy`: with open sign-up, limit sign-ups per address in front of it. A passkey needs no password check, so none of this touches it.

`HashCap::new(places)` sets the number, `line`, `wait` and `known_wait` the rest, `threads()` says how many threads it may hold at once (at most 24 with the default), and `HashCap::blocking()` is for threads that must not wait, such as an async runtime's: no line, one place kept for known browsers. A server that runs sign-ins on a pool needs more threads in it than `threads()`. A server of your own needs three things in front of sign-in: a fixed pool of threads that call it, each request read and parsed before the call, and every `Busy` answer sent back before that connection asks again.

```rust
use auth_gate::{AuthGate, FailureReason, HashCap, SignIn};

let gate = AuthGate::builder(keys).hash_cap(HashCap::default()).build()?;
if let SignIn::Failed(f) = gate.sign_in(name, password, &client) {
    if f.reason() == FailureReason::Busy {
        // 503, Retry-After: f.retry_after(), f.message()
    }
}
```

### Checking passwords yourself

Whoever can use the gate should. A program whose own database checks the password, and so never hands out a hash, can still have these limits with `SignInLimits`. The gate runs on it, so both run the same code. Ask before each check, say whether a code follows the password, and settle the answer once:

```rust
use auth_gate::{Credential, Passed, SignInLimits, Steps};

let limits = SignInLimits::builder(keys)
    .peer_trust(PeerTrust::Real)
    .throttle_store(shared_store)
    .build()?;

// A value you change with every new password and keep with it; a counter is fine.
let cred = Credential::from_version(&password_version.to_be_bytes());
let steps = if has_code_step { Steps::PasswordThenCode } else { Steps::Password };
match limits.check(name, user_id, Some(&cred), steps, &client) {
    Ok(attempt) if db_checks_password(name, password) => match attempt.right()? {
        Passed::In(cookie) => { /* signed in: set the known-browser cookie */ }
        Passed::Code(ticket) => { /* ask for the code; keep ticket.as_str() with the sign-in */ }
    },
    Ok(attempt) => attempt.wrong(),
    Err(_) => { /* hash a dummy value all the same, then show FAILURE_MESSAGE */ }
}
```

The code comes in the next request, with the ticket and the account's credential as it is then:

```rust
let tried = if looks_like_a_recovery_code(code) {
    limits.check_recovery_code(user_id, &ticket, &cred, &client)
} else {
    limits.check_code(user_id, &ticket, &cred, &client)
};
match tried {
    Ok(attempt) if db_checks_code(user_id, code) => {
        let cookie = attempt.right()?; // signed in, with the known-browser cookie
    }
    Ok(attempt) => attempt.wrong(),
    Err(_) => { /* FAILURE_MESSAGE; a bad or old ticket means: sign in again */ }
}
```

The known-browser cookie comes only after every step. A cookie straight after the password would give somebody who has the password a known browser, and with it codes of its own, so say `Steps::PasswordThenCode` for every account with a code step. A code is checked only with a ticket from a right password in the last 5 minutes, at most 3 wrong ones a ticket, and a new password voids the ticket. Forget the ticket once a code was right. The account's codes are counted together, with one count of their own for all its known browsers, however many cookies there are. Choose `check_recovery_code` by the shape of the code, never because the form says so: recovery codes have a count of 1,000 an hour, since each works once and they are long. Refusing an authenticator code that was used before is your part.

Take a place in the hash cap first, with `limits.hash_slot(&client)`, and hash while you hold it; `hash_slot_sign_up()` is for a new account's password, and `hash_slot_for(user, &client)` for a new password of somebody who proved who they are. When there's no room it refuses with the reason `FailureReason::Busy` and a `retry_after()`. Pass `None` as the user for a name without an account: it is counted the same way. A try dropped without an answer counts as wrong; `give_back` is for a store error or a right password on an account that may not sign in. Every refusal, and every name without an account, should still cost one full password hash against a dummy value, so a refusal looks and takes like a wrong password. `check_confirm` counts a password asked again in a session. `password_set` gives the browser that set a new password its cookie and voids the others, so the version must change with the password: it refuses an empty one, or the same as the old. Pass `None` as the old one only for an account's first password. The limits send their own signals; `SignInFailed`, `FactorFailed` and `SignInBlocked` for a banned account are yours to send.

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
- Each account gets 10 wrong proofs per 15 minutes, a count of their own, apart from sign-in and from `check_totp`; a right proof gives its place back. It never locks the account.
- At registration, put `PASSKEY_ALGORITHMS` in `pubKeyCredParams`, so the browser only offers keys the gate accepts.

**A passkey doesn't make the password sign-in any stronger.** An account with a passkey but no authenticator app still signs in with the password alone, and no recovery code is asked for: recovery codes only come into it when the account has an app. Signing in with the passkey is the strong way in; the password next to it stays as strong as the password. For an account that must always take two steps, add an authenticator app as well.

## What it stops

| Threat | Defence |
|---|---|
| forged or tampered tokens | keyed signature checked before any lookup; a signal with high severity |
| a stolen session table | only keyed digests are stored |
| a replayed stolen cookie | ended sessions leave tombstones: a stale tab and a replay from another client are told apart |
| session fixation | every sign-in issues a new token and ends the one presented |
| account enumeration | one message, the same Argon2id work, and the same store work for every failure, names with and without an account alike |
| password guessing | limits by address and name, by address, and a ration for the name that never locks (see Sign-in limits); signed-in sessions are never touched |
| locking a person out | no automatic lock: known browsers have their own allowance, passkeys are never limited, addresses the account signed in from have an allowance of their own, and addresses that haven't failed go first |
| code guessing | at most 3 codes per prompt; 10 wrong codes an hour lock the code step, doubling, while recovery codes (1,000 an hour) and passkeys still work |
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

# auth-gate: Roadmap

| Version | Status | Scope |
|---|---|---|
| 0.1.0 | done | core types, the main path, in-memory stores, unit and integration tests |
| 0.2.0 | done | design lock: API settled with the server and router crates, docs, examples |
| 0.3.0 | done | property tests, fuzz targets, benchmarks, the end-to-end sign-in scenario |
| 0.4.0 | done | hardening (second-factor guessing, lock beside the standing, session store race and bounds, equal store work, TOTP re-enrolment) |
| 0.5.0 | done | attempts counted before checking, equal store work for locked accounts, single-use map evicts expired values, loom model |
| 0.5.1 | done | builds against crypt-io 1.6+ (Argon2 parameter checks) |
| 0.5.2 | done | CSRF signals split into forged, stale, and other |
| 0.5.3 | done | `check_totp`: a fresh authenticator code from a signed-in account, counted like a sign-in |
| 0.5.4 | done | passkeys and the step-up check no longer wait out a sign-in lock; `check_totp` gets its own count |
| 0.6.0 | next | sign-in limits by address and name, by address, and a ration for the name that never locks, in place of the account lock; known-browser cookies; a code-step lock with its own count; `ThrottleStore` and `MemoryThrottle` |
| 0.6.1 | next | a passkey as proof for one dangerous action (`action_challenge`, `check_passkey`); `PASSKEY_ALGORITHMS` |
| 0.7.0 | | single-use tokens (email verification, reset, sign-in links) through the stores; API keys (prefixed, keyed digest, scopes); an optional `IdentityStore::verify_password` hook for stores that keep hashes inside the database; ending one session by its public id (devices page); the old lock methods leave `IdentityStore`; rolling tokens with a grace window (theft detection); sudo mode (a short elevated window after a fresh factor); revocation epochs on the security bridge for multi-node stores |
| 0.8.0 | | store adapters in their own crates: the embedded document database first, then the content database's auth engine |
| 0.9.x | | polish and freeze; performance tuning of the request path (measured 0.74 us signed-in, see docs/PERFORMANCE.md): binding hash cached per connection, digest folded into the tag, record by reference |
| 1.0.0 | maintainer's call | after real use end to end and an adversarial review |

## Known limits at 0.3

- Identifiers are printable ASCII only (trimmed, lowercased) until PRECIS / NFKC normalization ships; passwords are not normalized (two keyboards typing the same accented password differently do not match).
- The token check runs two keyed BLAKE3 calls; one 48-byte XOF would save about 100 ns but needs a token version bump (planned with rolling tokens).
- `MemorySessions` loses every session on restart (by design); a durable store is an adapter.
- The CBOR reader accepts what a COSE key and an extension map need, nothing more (no tags, no indefinite lengths).

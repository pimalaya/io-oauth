---
cairn: change
id: pre-merge-review
status: landed
created: 2026-12-06
---

# Pre-merge review fixes

## Why

The coherence review of 2026-12-06, run before `coroutine-v2` is squashed into master, named io-oauth several times. Its errors derived thiserror (GUIDELINES crate-008), and four of them printed the cause they also returned as `source()` (crate-009: `Oauth20ClientRegisterError::SerializeParams`, `Oauth20JwtBearerKeyError`, `Oauth20JwtBearerSignError::{Serialize, Sign}`). The trait docs never said that no exchange, all POSTs, is sent again. The `client` feature pulled getrandom and drew OS randomness in the no_std client, against the migration ruling that randomness is a parameter. The scripted test host lacked the family's `ok`, `fail` and `wire`. The crate did not pin io-proxy, which pimalaya-stream's `net` needs from its branch. Two spec sentences were stale: the naming example named `Oauth20DeviceAuthRequest`, now a function, and the std client's `Debug` read as redacting its client id.

## What

- Every error written by hand, thiserror removed; no `Display` prints the error it wraps, transparent variants forwarding as thiserror's `transparent` did.
- The resend paragraph in the `Oauth20Client` doc (`Oauth20ClientAsync` refers to it).
- `Oauth20State::new`, `Oauth20PkceCodeVerifier::new`, their `Default`, the `Default` of `Oauth20PkceCodeChallenge`, the private random module and getrandom move from `client` to `std`: under `client` alone the state and the verifier come `from_entropy`.
- src/script.rs gains `ok`, `fail`, `wire` and `Run::wire`, used by two new tests. `post` stays: every OAuth exchange posts, and nine test modules build their request with it.
- io-proxy pinned on `coroutine-v2`; the lock re-locked on the family's pushed heads.
- The minimum supported Rust version rises from 1.89 to 1.92, one MSRV for the whole family (owner ruling of 2026-12-06).
- The naming example and the `Debug` sentence of the spec, and AGENTS.md's example, corrected; CHANGELOG items opening with a past-tense summary.

Capabilities: coroutines, client, packaging, authorization-code-grant.

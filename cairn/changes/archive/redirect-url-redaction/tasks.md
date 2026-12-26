---
cairn: tasks
change: redirect-url-redaction
---

# Tasks

- [x] Test first: `a_redirect_shows_no_secret` in each of the nine coroutine modules, a coroutine posting to `https://alice:hunter2@example.test/token?token=s3cr3t` answered `302` to `https://alice:hunter2@other.test/x?token=s3cr3t#frag`: the error's message and `Debug` show `https://[REDACTED]@other.test/x?token=[REDACTED]`, the captured log lines the request URL redacted, and none of `alice`, `hunter2`, `s3cr3t`, `frag` appears in any of the three. Helpers in src/script.rs (`SECRET_URL`, `secret_redirect`, `assert_redirect_redacted`, `logged`, a thread-local log capture); `extern crate std` now also under `test`
- [x] Seen failing on the code before, all nine, and on each facet alone: the old message only (src/script.rs assertion on `Display`), the old `Debug` only (on `Debug`), the old trace line only (on the log)
- [x] `#[error]` of the nine `Redirect` variants through `HttpUrlLog`; hand-written `Debug` for the nine enums over `oauth20_redirect_debug`; the nine `trace!("url: ...")` through `HttpUrlLog`
- [x] CHANGELOG Fixed entry
- [x] Spec folded (coroutines.md), log written, change archived

## Left for the owner

- [ ] `Oauth20ClientStd` holding a secret sends two client authentications on `request_jwt_bearer_client_credentials`: its `post` adds HTTP Basic credentials (src/client.rs, `impl Oauth20Client for Oauth20ClientStd`, `post`) and the request carries the JWT client assertion, which RFC 6749 section 2.3 forbids (one method per request); the trait's doc only says the request `post` gives "should carry no other client authentication". Not fixed here: the owner's call (mark the exchange `bare`, or drop Basic when an assertion rides along).
- [ ] `Oauth20AccessTokenErrorParams::error_uri` and the device flow's `verification_uri` print whole in their `Debug`: they are informative URIs meant to be shown, not redirect targets, and stay as they are.

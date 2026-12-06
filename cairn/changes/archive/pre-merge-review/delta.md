---
cairn: delta
change: pre-merge-review
---

## ADDED Requirements

### Requirement: An error message says its own level once
Every error SHALL be written by hand, with its own `Display` and `Error`, and no derive crate. A `Display` SHALL never print the error it wraps, which `source()` alone returns, so that a chain walked through `source()` says each level once; a variant holding only a cause opaque to the caller (a parser's message) MAY print it. A transparent variant (the send and parse variants of the coroutine errors, every `Oauth20ClientError` variant but `DeviceCodeExpired`, `UrlMissingHost` and `UrlMissingPort`) SHALL show its inner error's message and hand on its inner error's source.

#### Scenario: A registration whose params do not serialize
- GIVEN `Oauth20ClientRegisterError::SerializeParams` holding a JSON error
- WHEN its chain is walked through `source()`
- THEN it reads "Serialize OAuth 2.0 client registration params", then the JSON error, the first not repeating the second

### Requirement: A write is never sent again
Every exchange is a POST, which io-http's layer never sends again: one lost with a reused connection SHALL fail with the network error that lost it, written once, which `Oauth20ClientError::http_send_error` finds. The docs of `Oauth20Client` and `Oauth20ClientAsync` SHALL say so, and that its first attempt may have landed, a code or a rotated refresh token sent again being refused as spent.

#### Scenario: A token request lost on the way
- GIVEN a host failing the token request with a network error
- WHEN the exchange completes
- THEN it fails with `SendHttpRequest` holding that error, the request asked once, and `Oauth20ClientError::http_send_error` finds it

## MODIFIED Requirements

### Requirement: Feature layering
The crate SHALL follow the family's layered feature shape (GUIDELINES cargo-006). `client`, on by default, SHALL gate the coroutines (`rfc6749::access_token_request`, `rfc6749::client_credentials`, `rfc6749::refresh_access_token`, `rfc7009`, `rfc7523::auth_grant`, `rfc7523::client_auth`, `rfc7591::register`, `rfc8628`), and the io-free and io-http (with its `client` feature) crates only they need; its randomness is a parameter, the state and the verifier built `from_entropy` the caller drew. `client` SHALL also gate the client traits, `Oauth20ClientError`, `IO` and `oauth20_post`, which need no std. `std`, on by default and implying `client`, SHALL gate the std-blocking client, the redirect listener and the random state and verifier generators (`Oauth20State::new`, `Oauth20PkceCodeVerifier::new` and their `Default`), and pull io-http's `std`, pimalaya-stream with its `net` feature and getrandom. A `jwt-bearer` feature SHALL gate RS256 signing. No feature SHALL pick a TLS provider: the application enables one on pimalaya-stream, feature unification handing it to the host. The vocabulary (authorization request and response, issued token, state, PKCE, registration source, assertion claims) SHALL compile under no feature. This follows the golden rule that a feature is justified only when it changes the crate set, `client` being the one exception the rule names.

### Requirement: Version-scoped naming
Every public type SHALL carry the version-scoped `Oauth20` prefix, mirroring io-http's `Http11`, and SHALL read from the largest scope down to the narrowest: the error of the device authorization request is `Oauth20DeviceAuthRequestError`, never a bare `DeviceAuthRequestError`.

### Requirement: Random characters
The generators of the CSRF state and the PKCE code verifier, under the `std` feature only, SHALL draw each character independently and uniformly from the 66 unreserved characters out of the OS random source, rejecting the random bytes that would favour some characters, so characters may repeat. A failing OS random source SHALL panic, since generation returns no error.

### Requirement: Caller-supplied randomness
The state and the code verifier SHALL each be buildable under no feature from 32 random bytes the caller drew, base64url-encoded into 43 characters, the recipe of RFC 7636 section 4.1. A caller that cannot afford the generator's panic SHALL be able to draw the bytes itself and handle the failure.

#### Scenario: Verifier longer than its alphabet
- GIVEN a caller asking for a 128-character code verifier
- WHEN the verifier is generated
- THEN it holds 128 unreserved characters, some necessarily repeated
### Requirement: The std client's Debug hides its secrets
`Oauth20ClientStd` SHALL implement `Debug` showing its HTTP client as io-http shows it, its token endpoint through `HttpUrlLog`, its client id in clear and its client secret redacted.

## REMOVED Requirements

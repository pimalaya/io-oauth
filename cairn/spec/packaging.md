---
cairn: spec
capability: packaging
status: current
---

# Packaging

io-oauth is an I/O-free library following the Pimalaya crate conventions: a no_std core with feature-gated coroutines and the commands an application runs on its io-free catalogue, dual-licensed MIT OR Apache-2.0.

### Requirement: no_std core
The crate SHALL be no_std unconditionally, pulling in alloc for its owned buffers. std SHALL be reachable only through the `std` feature.

### Requirement: Feature layering
The crate SHALL follow the family's layered feature shape (GUIDELINES cargo-006). `client`, on by default, SHALL gate the coroutines (`rfc6749::access_token_request`, `rfc6749::client_credentials`, `rfc6749::refresh_access_token`, `rfc7009`, `rfc7523::auth_grant`, `rfc7523::client_auth`, `rfc7591::register`, `rfc8628`), and the io-free, io-net, io-time and io-http (with its `client` feature) crates only they need; its randomness is a parameter, the state and the verifier built `from_entropy` the caller drew. `client` SHALL also gate the runners `Oauth20Run` and `Oauth20RunAsync`, `Oauth20Io`, `Oauth20Session`, `Oauth20ClientError` and `oauth20_post`, which need no std. `std`, on by default, SHALL gate the random state and verifier generators (`Oauth20State::new`, `Oauth20PkceCodeVerifier::new` and their `Default`) and pull getrandom, and, with `client`, the redirect listener; it SHALL NOT imply `client`. A `jwt-bearer` feature SHALL gate RS256 signing, and with `std` the session's assertion-signing convenience. No feature SHALL build a host or pick a TLS provider: both belong to the application's catalogue. The vocabulary (authorization request and response, issued token, state, PKCE, registration source, assertion claims) SHALL compile under no feature. This follows the golden rule that a feature is justified only when it changes the crate set, `client` being the one exception the rule names.

### Requirement: Source layout
The source tree SHALL be organised one module per RFC (rfc6749, rfc7009, rfc7523, rfc7591, rfc7636, rfc8628), mirroring io-http, so the RFC number is the version discriminator and no `2.x` wrapper module exists. Code spanning the RFC modules SHALL live at the crate root, which today means the optional commands, the private random character helper shared by the state and the PKCE verifier, and the private exchange every coroutine shares (posting one body and sorting the response by status).

### Requirement: Version-scoped naming
Every public type SHALL carry the version-scoped `Oauth20` prefix, mirroring io-http's `Http11`, and SHALL read from the largest scope down to the narrowest: the error of the device authorization request is `Oauth20DeviceAuthRequestError`, never a bare `DeviceAuthRequestError`.

### Requirement: Future OAuth versions
A later OAuth version SHALL slot in as its own RFC modules alongside the existing ones, with its own client, rather than reworking these. OAuth 2.1 is largely a consolidation of RFC 6749, 6750 and 7636 with mandatory PKCE and the deprecated grants removed.

### Requirement: Deprecated grants excluded
The implicit grant (RFC 6749 section 4.2) and the resource owner password credentials grant (section 4.3) SHALL NOT be implemented: OAuth 2.1 and the security BCP (RFC 9700) remove them. Extension grants (section 4.5) are a `grant_type=<URI>` mechanism rather than a concrete flow, so there is nothing generic to ship.

### Requirement: Scope boundaries
Sending an issued token to a protected resource is RFC 6750 and belongs to io-http. Fetching a provider's OAuth metadata (RFC 8414, RFC 9728) is discovery and belongs to io-pim-discovery. io-oauth issues tokens; the consumer discovers the endpoints and uses the tokens.

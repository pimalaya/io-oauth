---
cairn: delta
change: device-poll-coroutine
---

## ADDED Requirements

In device-grant:

### Requirement: The wait is a coroutine
`oauth20_device_access_token_await` (`rfc8628::token_await`) SHALL poll the token endpoint to the end of the flow, bound by `Yields<HttpSend>` and io-free's `TimeIo`, with no clock of its own: it reads its host's clock (`TimeNow`) and sleeps through it (`TimeSleep`). It SHALL take the client id and the device authorization response, whose bounded lifetime and polling interval it follows: it sleeps the interval before each poll, raises it as `device_poll_interval` says, keeps polling while the answer is `authorization_pending` or `slow_down`, and returns the token or the error params of any other answer. No sleep SHALL outlast the time left on the lifetime, past which the wait SHALL end with `Oauth20DeviceAccessTokenAwaitError::DeviceCodeExpired`. No number the server chose SHALL reach arithmetic that can panic.

#### Scenario: Pending, then the token
- GIVEN a device code polled every 5 seconds, a first poll answered `authorization_pending` and a second the token
- WHEN the wait runs
- THEN it sleeps 5 seconds twice, polls twice and returns the token

#### Scenario: The code expires
- GIVEN a device code living 12 seconds, polled every 5 seconds and always pending
- WHEN the wait runs
- THEN it sleeps 5, 5 and 2 seconds, and ends with `DeviceCodeExpired` without a third poll

In device-grant:

### Requirement: A lost poll slows the polling down
A poll failing with a network failure, as io-http's `http_send_error` tells one from a refusal (the connection could not be opened, was lost, or the response could not be read), SHALL NOT end the wait: the interval SHALL double, capped at one minute and never lowered, and the polling SHALL go on until the lifetime (RFC 8628 section 3.5). A request refused before it was sent, an error status without an OAuth error body, a redirect and a response that does not parse SHALL end the wait with the poll's error, `Oauth20DeviceAccessTokenAwaitError::Request`.

#### Scenario: One poll lost
- GIVEN a device code polled every 5 seconds, a first poll lost with the connection and a second answered the token
- WHEN the wait runs
- THEN it sleeps 5 then 10 seconds and returns the token

#### Scenario: The network stays down
- GIVEN a device code polled every 5 seconds whose polls all fail with a network failure
- WHEN the wait runs
- THEN it sleeps 5, 10, 20, 40, then 60 seconds at a time, the last sleep cut to the time left, and ends with `DeviceCodeExpired`

In device-grant:

### Requirement: An interruption ends the wait
A sleep the host interrupts (`TimeInterrupted`) SHALL end the wait with `Oauth20DeviceAccessTokenAwaitError::Interrupted`, whose source it is. An exchange the host interrupts (`NetError::Interrupted`) SHALL end it with the poll's error, never read as a network failure worth another poll.

#### Scenario: The application stops the wait
- GIVEN a wait whose first poll was answered `authorization_pending`
- WHEN the host answers the next sleep `TimeInterrupted`
- THEN the wait ends with `Interrupted` and no second poll is asked

In client:

### Requirement: An application host answers the time
The trait pair SHALL stay over io-http's `Http` vocabulary, which holds no time request, and SHALL offer no device wait. An application running the wait on its own host SHALL pump the coroutine over a vocabulary holding `HttpSend`, `TimeNow` and `TimeSleep`, answering the last two with its clock and its timer, a cancellation answered `TimeInterrupted`.

## MODIFIED Requirements

In device-grant:

### Requirement: One poll per coroutine
The token poll coroutine SHALL perform exactly one poll of the token endpoint with the device code. A caller polling by itself waits the interval and builds a fresh coroutine for the next attempt, usually over a fresh connection; the wait coroutine does both (see "The wait is a coroutine").

In coroutines:

### Requirement: One exchange per coroutine
A coroutine SHALL model exactly one HTTP exchange, the device access token wait apart, which loops over the device token poll (see "The wait is a coroutine" in device-grant). Any other flow needing several exchanges (a grant followed by a refresh) SHALL be driven by the caller, which builds a fresh coroutine per exchange.

In coroutines:

### Requirement: Clock-free
The coroutine layer SHALL hold no clock of its own. Time-dependent values (the JWT `iat`, `exp` and `nbf` claims) SHALL be provided by the caller, the std client being the layer allowed to read the system clock. The device access token wait alone needs the time while it runs: it SHALL ask its host's clock and its sleeps through io-free's time requests (`TimeNow`, `TimeSleep`), never the platform's.

In coroutines:

### Requirement: An error message says its own level once
Every error SHALL be written by hand, with its own `Display` and `Error`, and no derive crate. A `Display` SHALL never print the error it wraps, which `source()` alone returns, so that a chain walked through `source()` says each level once; a variant holding only a cause opaque to the caller (a parser's message) MAY print it. A transparent variant (the send and parse variants of the coroutine errors, the `Request` variant of the device wait error, every `Oauth20ClientError` variant but `DeviceCodeExpired`, `DeviceAccessTokenAwaitInterrupted`, `UrlMissingHost` and `UrlMissingPort`) SHALL show its inner error's message and hand on its inner error's source.

#### Scenario: A registration whose params do not serialize
- GIVEN `Oauth20ClientRegisterError::SerializeParams` holding a JSON error
- WHEN its chain is walked through `source()`
- THEN it reads "Serialize OAuth 2.0 client registration params", then the JSON error, the first not repeating the second

In client:

### Requirement: Device polling loop
`Oauth20ClientStd::device_access_token_await` SHALL run the device access token wait coroutine (see "The wait is a coroutine" in device-grant) over a private vocabulary holding `HttpSend`, `TimeNow` and `TimeSleep`: the exchange answered by its `HttpClientStd`, the clock and the sleeps by pimalaya-stream's `TimeHost`, the client's public `time` field. The default host sleeps each interval to its end; a `TimeHost::interruptible` one SHALL end the wait with `Oauth20ClientError::DeviceAccessTokenAwaitInterrupted` once its flag is raised. `Oauth20ClientError` SHALL convert the wait's error: a failed poll is `DeviceAccessTokenRequest`, the expiry `DeviceCodeExpired`, the interruption `DeviceAccessTokenAwaitInterrupted`, whose source is `TimeInterrupted`.

#### Scenario: A flag raised before the wait
- GIVEN a std client whose `time` is interruptible, its flag raised
- WHEN it waits for a device access token
- THEN the wait ends with `DeviceAccessTokenAwaitInterrupted` before any poll

In client:

### Requirement: Fresh connection per poll
Each poll of `device_access_token_await` SHALL go on a fresh connection, the client closing every connection of its `HttpClientStd` before it answers the poll's exchange (`close_connections`), authorization servers rarely keeping the socket alive between polls, while carrying over the client credentials the client already holds. The layer would otherwise reuse the connection of the previous exchange, which a server closing it as the poll arrives turns into a lost POST, never sent again.

#### Scenario: Two polls
- GIVEN a server answering a first poll `authorization_pending` and keeping the connection open
- WHEN the client polls again
- THEN the second poll comes on a new connection and the first is closed

In client:

### Requirement: Clock and sleep confined here
Reading the system clock SHALL happen in this layer only, and the sleeps and the monotonic clock of the device wait SHALL be its `TimeHost`'s, asked by the coroutine: no coroutine holds a clock of its own. The client SHALL offer an assertion-signing convenience filling the unset `aud`, `iat` and `exp` claims from its token endpoint and the current time, over the clock-free assertion module.

In client:

### Requirement: A network failure is told from a refusal
`Oauth20ClientError::http_send_error` SHALL give the io-http `HttpSendError` of the exchange that failed, through io-http's `http_send_error`: the send variant of every exchange error, the `HttpSend` variant, or the source chain of `Transport`. It SHALL give `None` for a request refused before any byte of it was sent (`HttpSendError::is_refused`) and for every failure of OAuth's own (an error status, an OAuth error body, a redirect, a response that does not parse, an expired device code, an interrupted device wait).

#### Scenario: A token endpoint refusing the connection
- GIVEN a std client whose token endpoint refuses the TCP connection
- WHEN it refreshes a token
- THEN `http_send_error` gives `HttpSendError::Connect`

In packaging:

### Requirement: Feature layering
The crate SHALL follow the family's layered feature shape (GUIDELINES cargo-006). `client`, on by default, SHALL gate the coroutines (`rfc6749::access_token_request`, `rfc6749::client_credentials`, `rfc6749::refresh_access_token`, `rfc7009`, `rfc7523::auth_grant`, `rfc7523::client_auth`, `rfc7591::register`, `rfc8628`), and the io-free and io-http (with its `client` feature) crates only they need; its randomness is a parameter, the state and the verifier built `from_entropy` the caller drew. `client` SHALL also gate the client traits, `Oauth20ClientError`, `IO` and `oauth20_post`, which need no std. `std`, on by default and implying `client`, SHALL gate the std-blocking client, the redirect listener and the random state and verifier generators (`Oauth20State::new`, `Oauth20PkceCodeVerifier::new` and their `Default`), and pull io-http's `std`, pimalaya-stream with its `net` and `time` features and getrandom. A `jwt-bearer` feature SHALL gate RS256 signing. No feature SHALL pick a TLS provider: the application enables one on pimalaya-stream, feature unification handing it to the host. The vocabulary (authorization request and response, issued token, state, PKCE, registration source, assertion claims) SHALL compile under no feature. This follows the golden rule that a feature is justified only when it changes the crate set, `client` being the one exception the rule names.

## REMOVED Requirements

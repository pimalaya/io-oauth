---
cairn: spec
capability: client
status: current
---

# Clients

The `client` feature ships the `Oauth20Client` and `Oauth20ClientAsync` trait pair, running the exchanges on a host of the implementor's own with no std, and the `std` feature `Oauth20ClientStd`, a ready-made client for callers who want a working OAuth client rather than a coroutine to drive: it answers the exchanges with io-http's `HttpClientStd` over pimalaya-stream's `NetHost`.

### Requirement: Stream ownership
`Oauth20ClientStd` SHALL answer the exchanges with io-http's `HttpClientStd` over a pimalaya-stream `NetHost` the caller builds (`Oauth20ClientStd::new(host, token_endpoint, client_id)`), reached through `Oauth20ClientStd::http`: a connection opens per origin as an exchange needs it, plain TCP for `http://` and TLS for `https://`, with the TLS and proxy of the host's default profile, offering `http/1.1` through ALPN, and is kept alive while the server allows. A scheme other than `http` and `https` SHALL fail the exchange with `HttpSendError::UrlUnsupportedScheme`. The client SHALL pick no TLS provider: the application enables one on pimalaya-stream.

#### Scenario: Two exchanges to one origin
- GIVEN a token endpoint keeping its connection alive
- WHEN the std client refreshes a token, then revokes one on the same origin
- THEN both go on one connection

### Requirement: One method per exchange
The client SHALL expose one method per OAuth exchange: authorization code exchange, refresh, client credentials, both JWT bearer exchanges, device authorization, device token poll, client registration and token revocation.

### Requirement: Crate-root home
The client SHALL live at the crate root rather than under an RFC module, since it spans them. A future OAuth version would add its own client alongside, unified behind a version-agnostic wrapper only once one exists.

The `client` module SHALL be split by concern, with no re-export: `client` keeps the trait pair, `IO` and `oauth20_post`; `client::error` holds `Oauth20ClientError`; `client::std` (`std` feature) the std client `Oauth20ClientStd`; `client::redirect` (`std` feature) the redirect listener, `oauth20_redirect_await` and `oauth20_redirect_await_on`. A client of another runtime would come as its own submodule beside `client::std`.

### Requirement: Device polling loop
`Oauth20ClientStd::device_access_token_await` SHALL run the device access token wait coroutine (see "The wait is a coroutine" in device-grant) over a private vocabulary holding `HttpSend`, `TimeNow` and `TimeSleep`: the exchange answered by its `HttpClientStd`, the clock and the sleeps by pimalaya-stream's `TimeHost`, the client's public `time` field. The default host sleeps each interval to its end; a `TimeHost::interruptible` one SHALL end the wait with `Oauth20ClientError::DeviceAccessTokenAwaitInterrupted` once its flag is raised. `Oauth20ClientError` SHALL convert the wait's error: a failed poll is `DeviceAccessTokenRequest`, the expiry `DeviceCodeExpired`, the interruption `DeviceAccessTokenAwaitInterrupted`, whose source is `TimeInterrupted`.

#### Scenario: A flag raised before the wait
- GIVEN a std client whose `time` is interruptible, its flag raised
- WHEN it waits for a device access token
- THEN the wait ends with `DeviceAccessTokenAwaitInterrupted` before any poll

### Requirement: An application host answers the time
The trait pair SHALL stay over io-http's `Http` vocabulary, which holds no time request, and SHALL offer no device wait. An application running the wait on its own host SHALL pump the coroutine over a vocabulary holding `HttpSend`, `TimeNow` and `TimeSleep`, answering the last two with its clock and its timer, a cancellation answered `TimeInterrupted`.

### Requirement: Fresh connection per poll
Each poll of `device_access_token_await` SHALL go on a fresh connection, the client closing every connection of its `HttpClientStd` before it answers the poll's exchange (`close_connections`), authorization servers rarely keeping the socket alive between polls, while carrying over the client credentials the client already holds. The layer would otherwise reuse the connection of the previous exchange, which a server closing it as the poll arrives turns into a lost POST, never sent again.

#### Scenario: Two polls
- GIVEN a server answering a first poll `authorization_pending` and keeping the connection open
- WHEN the client polls again
- THEN the second poll comes on a new connection and the first is closed

### Requirement: Redirect listener
The client SHALL offer a single-shot local listener that waits for the authorization redirect, answers a placeholder `200 OK` claiming no outcome and returns the redirected URL carrying the code and state. Only a `GET` in origin form to the path of the redirect URI, carrying a `code` or an `error` parameter, SHALL end the wait. Any other connection SHALL be answered `404 Not Found` and dropped, the wait going on, each connection getting 5 seconds in total to send a request line of at most 8 KiB. Connections SHALL be served one at a time. The client SHALL also accept on a listener the caller bound, so the port can be held from before the authorization URL is handed out. When the caller passes the state it sent, only a request echoing it SHALL end the wait, so a request forged to the redirect path is dropped like any other; when it passes none, such a request ends the wait and fails the caller's state check. Tracking the PKCE verifier and validating the response SHALL stay the caller's business.

#### Scenario: Stray request before the redirect
- GIVEN a caller waiting on the redirect path `/cb`
- WHEN a first connection asks for `/favicon.ico` and a second one sends the redirect
- THEN the first is answered `404 Not Found` and the wait returns the URL of the second

#### Scenario: Forged request before the redirect
- GIVEN a caller waiting on the redirect path `/cb` with the state it sent
- WHEN a first connection sends a code with another state and a second one sends the redirect
- THEN the first is answered `404 Not Found` and the wait returns the URL of the second

### Requirement: Client authentication
When the client holds a secret, it SHALL authenticate the token requests (every grant, refresh and device poll), the revocation request (RFC 7009) and the device authorization request (RFC 8628) with HTTP Basic, the client id and the secret being form-urlencoded before they are joined and base64-encoded (RFC 6749 section 2.3.1). Letters, digits and `*-._~` SHALL stay literal, a space SHALL become `+` and any other byte its percent-encoding. The form encoding would escape `~` as well, but RFC 3986 leaves it unreserved: a server that decodes the credentials reads both spellings alike, while one that compares them raw only knows the literal one, so an id or a secret made of unreserved characters SHALL NOT change on the wire. Section 2.3 allows one authentication method per request: the caller SHALL NOT set the `client_secret` of the request params as well, which the client does not enforce. The registration request (RFC 7591) SHALL carry no client authentication, RFC 7591 section 3 registration taking none (at most a bearer initial access token): the default `client_register` of the trait pair posts `oauth20_post`, so neither the std client nor an implementor whose `post` adds credentials sends them to a registration host, which may sit on another origin.

#### Scenario: A confidential client registers
- GIVEN a std client holding a secret
- WHEN it registers a client against a registration endpoint
- THEN the registration request carries no `Authorization` header

#### Scenario: An implementor authenticating in `post` registers
- GIVEN an implementor of the trait pair whose `post` adds an `Authorization` header
- WHEN it registers a client through the default `client_register`
- THEN the registration request carries no `Authorization` header, while its token requests do

### Requirement: Clock and sleep confined here
Reading the system clock SHALL happen in this layer only, and the sleeps and the monotonic clock of the device wait SHALL be its `TimeHost`'s, asked by the coroutine: no coroutine holds a clock of its own. The client SHALL offer an assertion-signing convenience filling the unset `aud`, `iat` and `exp` claims from its token endpoint and the current time, over the clock-free assertion module.

### Requirement: The trait pair runs the exchanges
`Oauth20Client` and `Oauth20ClientAsync` SHALL build under the `client` feature with no std, beside `Oauth20ClientError` (its `Io` variant, the redirect listener's, under `std`), `IO` and `oauth20_post`. They SHALL each require `run`, running a coroutine over io-http's `Http` vocabulary against the implementor's transport, and `token_endpoint`, and SHALL give every exchange as a default method named Target_Verb after its coroutine (`access_token_request`, `access_token_refresh`, `client_credentials_request`, `jwt_bearer_grant_request`, `jwt_bearer_client_credentials_request`, `device_auth_request`, `device_access_token_request`, `client_register`, `token_revoke`). Each exchange but `client_register` SHALL post the request `post` gives for its endpoint, unauthenticated by default, an implementor adding its client authentication there. The default `client_register` SHALL post `oauth20_post`, never what `post` gives, registration taking no client authentication (see "Client authentication"). The trait docs SHALL tell an implementor that a host answering `HttpSend` returns a 3xx response as it came, never following it (see "Redirects are errors" in coroutines). The trait docs SHALL say that the host stamps the network profile (an exchange asks with the default one, a host serving several backends setting it with `HttpYield::set_profile`), and that the coroutines read with no deadline of their own, `run` bounding each read. The async twin SHALL return `Send` futures. `Oauth20ClientError` SHALL convert io-http's `HttpSendError`, so a bare `http_send` runs on a client too.

#### Scenario: An application host
- GIVEN an application implementing `Oauth20Client::run` by answering `HttpSend` itself
- WHEN it refreshes a token through the trait
- THEN the coroutine posts to the token endpoint the request `post` gave, and the application's answer comes back as the token response

### Requirement: The std client has a read deadline
A read of `Oauth20ClientStd` asking no deadline SHALL wait the `read_timeout` of its `HttpClientStd`, io-http's `HTTP_READ_TIMEOUT` (60 s) by default, `None` waiting for ever. Each exchange SHALL set `read_timeout` as the connect and write timeouts of the client's `NetHost` (io-http's `HttpClientStd` does), so it bounds as well the connect (through a proxy or not), the TLS handshake and each socket write, a timeout passing failing with `TimedOut`: `HttpSendError::Connect` before any byte of the request, `HttpSendError::Net` after. Only the name resolution waits for ever.

#### Scenario: A token endpoint silent once connected
- GIVEN a token endpoint accepting the connection, completing any handshake, then never answering
- WHEN the std client sends an exchange
- THEN the exchange fails with its send error carrying `TimedOut` after the read timeout

#### Scenario: A token endpoint that never answers the ClientHello
- GIVEN an `https` token endpoint accepting the connection and sending nothing, and a read timeout of 100 ms set after the client was built
- WHEN the std client refreshes a token
- THEN the refresh fails with `SendHttpRefresh(Connect(TimedOut))` within 2 s

### Requirement: A host never follows a redirect
A host answering the exchanges SHALL hand a 3xx response back unchanged and SHALL NOT follow it itself: following would send the request, its client credentials and its secrets included, to an origin the coroutine never chose. A coroutine for which a redirect belongs to the protocol asks io-http's `HttpRedirectDecide` before following one, and the host answers it to decide; no io-oauth exchange asks it today. The docs of `Oauth20Client` and `Oauth20ClientAsync` SHALL say both.

### Requirement: A network failure is told from a refusal
`Oauth20ClientError::http_send_error` SHALL give the io-http `HttpSendError` of the exchange that failed, through io-http's `http_send_error`: the send variant of every exchange error, the `HttpSend` variant, or the source chain of `Transport`. It SHALL give `None` for a request refused before any byte of it was sent (`HttpSendError::is_refused`) and for every failure of OAuth's own (an error status, an OAuth error body, a redirect, a response that does not parse, an expired device code, an interrupted device wait).

#### Scenario: A token endpoint refusing the connection
- GIVEN a std client whose token endpoint refuses the TCP connection
- WHEN it refreshes a token
- THEN `http_send_error` gives `HttpSendError::Connect`

### Requirement: The std client's Debug hides its secrets
`Oauth20ClientStd` SHALL implement `Debug` showing its HTTP client as io-http shows it, its token endpoint through `HttpUrlLog`, its client id in clear and its client secret redacted.

### Requirement: A write is never sent again
Every exchange is a POST, which io-http's layer never sends again: one lost with a reused connection SHALL fail with the network error that lost it, written once, which `Oauth20ClientError::http_send_error` finds. The docs of `Oauth20Client` and `Oauth20ClientAsync` SHALL say so, and that its first attempt may have landed, a code or a rotated refresh token sent again being refused as spent.

#### Scenario: A token request lost on the way
- GIVEN a host failing the token request with a network error
- WHEN the exchange completes
- THEN it fails with `SendHttpRequest` holding that error, the request asked once, and `Oauth20ClientError::http_send_error` finds it

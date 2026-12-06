---
cairn: spec
capability: client
status: current
---

# Clients

The `std` feature ships the `Oauth20Client` and `Oauth20ClientAsync` trait pair, running the exchanges on a host of the implementor's own, and `Oauth20ClientStd`, a ready-made client for callers who want a working OAuth client rather than a coroutine to drive: it answers the exchanges with io-http's layer over pimalaya-stream's `NetHost`.

### Requirement: Stream ownership
`Oauth20ClientStd` SHALL answer the exchanges with io-http's `HttpLayer` over a pimalaya-stream `NetHost` the caller builds (`Oauth20ClientStd::new(host, token_endpoint, client_id)`), its read buffers kept between exchanges: a connection opens per origin as an exchange needs it, plain TCP for `http://` and TLS for `https://`, with the TLS and proxy of the host's default profile, and is kept alive while the server allows. A scheme other than `http` and `https` SHALL fail the exchange with `HttpSendError::UrlUnsupportedScheme`. The client SHALL pick no TLS provider: the application enables one on pimalaya-stream.

#### Scenario: Two exchanges to one origin
- GIVEN a token endpoint keeping its connection alive
- WHEN the std client refreshes a token, then revokes one on the same origin
- THEN both go on one connection

### Requirement: One method per exchange
The client SHALL expose one method per OAuth exchange: authorization code exchange, refresh, client credentials, both JWT bearer exchanges, device authorization, device token poll, client registration and token revocation.

### Requirement: Crate-root home
The client SHALL live at the crate root rather than under an RFC module, since it spans them. A future OAuth version would add its own client alongside, unified behind a version-agnostic wrapper only once one exists.

### Requirement: Device polling loop
The client SHALL offer a blocking device-token wait that sleeps the bounded polling interval, raises it by 5 seconds on `slow_down`, keeps polling while the answer is `authorization_pending`, and fails once the bounded device code lifetime has elapsed. No sleep SHALL outlast the time left on that lifetime, and no number the server chose SHALL reach arithmetic that can panic.

### Requirement: Fresh connection per poll
Each poll of `await_device_access_token` SHALL go on a fresh connection, the client closing every connection of its layer before the poll, authorization servers rarely keeping the socket alive between polls, while carrying over the client credentials the client already holds. The layer would otherwise reuse the connection of the previous exchange, which a server closing it as the poll arrives turns into a lost POST, never sent again.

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
When the client holds a secret, it SHALL authenticate the token requests (every grant, refresh and device poll), the revocation request (RFC 7009) and the device authorization request (RFC 8628) with HTTP Basic, the client id and the secret being form-urlencoded before they are joined and base64-encoded (RFC 6749 section 2.3.1). Letters, digits and `*-._~` SHALL stay literal, a space SHALL become `+` and any other byte its percent-encoding. The form encoding would escape `~` as well, but RFC 3986 leaves it unreserved: a server that decodes the credentials reads both spellings alike, while one that compares them raw only knows the literal one, so an id or a secret made of unreserved characters SHALL NOT change on the wire. Section 2.3 allows one authentication method per request: the caller SHALL NOT set the `client_secret` of the request params as well, which the client does not enforce. The registration request (RFC 7591) SHALL carry no client authentication, RFC 7591 section 3 registration taking none (at most a bearer initial access token): the default `register_client` of the trait pair posts `oauth20_post`, so neither the std client nor an implementor whose `post` adds credentials sends them to a registration host, which may sit on another origin.

#### Scenario: A confidential client registers
- GIVEN a std client holding a secret
- WHEN it registers a client against a registration endpoint
- THEN the registration request carries no `Authorization` header

#### Scenario: An implementor authenticating in `post` registers
- GIVEN an implementor of the trait pair whose `post` adds an `Authorization` header
- WHEN it registers a client through the default `register_client`
- THEN the registration request carries no `Authorization` header, while its token requests do

### Requirement: Clock and sleep confined here
Reading a clock and sleeping SHALL happen in this layer only, the coroutines staying clock-free. The client SHALL offer an assertion-signing convenience filling the unset `aud`, `iat` and `exp` claims from its token endpoint and the current time, over the clock-free assertion module.

### Requirement: The trait pair runs the exchanges
`Oauth20Client` and `Oauth20ClientAsync` SHALL each require `run`, running a coroutine over io-http's `Http` vocabulary against the implementor's transport, and `token_endpoint`, and SHALL give every exchange as a default method under the std client's names (`request_access_token`, `refresh_access_token`, `request_client_credentials`, `request_jwt_bearer_grant`, `request_jwt_bearer_client_credentials`, `request_device_auth`, `request_device_access_token`, `register_client`, `revoke_token`). Each exchange but `register_client` SHALL post the request `post` gives for its endpoint, unauthenticated by default, an implementor adding its client authentication there. The default `register_client` SHALL post `oauth20_post`, never what `post` gives, registration taking no client authentication (see "Client authentication"). The trait docs SHALL tell an implementor that a host answering `HttpSend` returns a 3xx response as it came, never following it (see "Redirects are errors" in coroutines). The async twin SHALL return `Send` futures. `Oauth20ClientError` SHALL convert io-http's `HttpSendError`, so a bare `http_send` runs on a client too.

#### Scenario: An application host
- GIVEN an application implementing `Oauth20Client::run` by answering `HttpSend` itself
- WHEN it refreshes a token through the trait
- THEN the coroutine posts to the token endpoint the request `post` gave, and the application's answer comes back as the token response

### Requirement: The std client has a read deadline
A read of `Oauth20ClientStd` asking no deadline SHALL wait `read_timeout`, `OAUTH20_READ_TIMEOUT` (60 s) by default, `None` waiting for ever. Each exchange SHALL set `read_timeout` as the connect and write timeouts of the client's `NetHost`, so it bounds as well the connect (through a proxy or not), the TLS handshake and each socket write, a timeout passing failing with `TimedOut`: `HttpSendError::Connect` before any byte of the request, `HttpSendError::Net` after. Only the name resolution waits for ever.

#### Scenario: A token endpoint silent once connected
- GIVEN a token endpoint accepting the connection, completing any handshake, then never answering
- WHEN the std client sends an exchange
- THEN the exchange fails with its send error carrying `TimedOut` after the read timeout

#### Scenario: A token endpoint that never answers the ClientHello
- GIVEN an `https` token endpoint accepting the connection and sending nothing, and a read timeout of 100 ms set after the client was built
- WHEN the std client refreshes a token
- THEN the refresh fails with `SendHttpRefresh(Connect(TimedOut))` within 2 s

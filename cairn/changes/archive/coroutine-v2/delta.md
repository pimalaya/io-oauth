---
cairn: delta
change: coroutine-v2
---

Capabilities: coroutines, client, device-grant, packaging, token-lifecycle. Each requirement names its capability on its first line.

## ADDED Requirements

### Requirement: The trait pair runs the exchanges
Capability: client.

`Oauth20Client` and `Oauth20ClientAsync` SHALL each require `run`, running a coroutine over io-http's `Http` vocabulary against the implementor's transport, and `token_endpoint`, and SHALL give every exchange as a default method under the std client's names (`request_access_token`, `refresh_access_token`, `request_client_credentials`, `request_jwt_bearer_grant`, `request_jwt_bearer_client_credentials`, `request_device_auth`, `request_device_access_token`, `register_client`, `revoke_token`). Each exchange but `register_client` SHALL post the request `post` gives for its endpoint, unauthenticated by default, an implementor adding its client authentication there. The default `register_client` SHALL post `oauth20_post`, never what `post` gives, registration taking no client authentication (see "Client authentication"). The trait docs SHALL tell an implementor that a host answering `HttpSend` returns a 3xx response as it came, never following it (see "Redirects are errors"). The async twin SHALL return `Send` futures. `Oauth20ClientError` SHALL convert io-http's `HttpSendError`, so a bare `http_send` runs on a client too.

#### Scenario: An application host
- GIVEN an application implementing `Oauth20Client::run` by answering `HttpSend` itself
- WHEN it refreshes a token through the trait
- THEN the coroutine posts to the token endpoint the request `post` gave, and the application's answer comes back as the token response

### Requirement: When to poll next
Capability: device-grant.

`Oauth20AccessTokenErrorParams::device_poll_interval` SHALL give the wait before the next device poll from the answer to a poll and the current interval: the interval on `authorization_pending`, the interval raised by 5 seconds on `slow_down`, saturating, and none on any other code, which ends the flow. It SHALL read no clock.

#### Scenario: Server asks for a slower pace
- GIVEN a caller polling every 5 seconds
- WHEN a poll answers `slow_down`
- THEN the next poll waits 10 seconds

### Requirement: The std client has a read deadline
Capability: client.

A read of `Oauth20ClientStd` asking no deadline SHALL wait `read_timeout`, `OAUTH20_READ_TIMEOUT` (60 s) by default, `None` waiting for ever. Each exchange SHALL set `read_timeout` as the connect and write timeouts of the client's `NetHost`, so it bounds as well the connect (through a proxy or not), the TLS handshake and each socket write, a timeout passing failing with `TimedOut`: `HttpSendError::Connect` before any byte of the request, `HttpSendError::Net` after. Only the name resolution waits for ever.

#### Scenario: A token endpoint silent once connected
- GIVEN a token endpoint accepting the connection, completing any handshake, then never answering
- WHEN the std client sends an exchange
- THEN the exchange fails with its send error carrying `TimedOut` after the read timeout

#### Scenario: A token endpoint that never answers the ClientHello
- GIVEN an `https` token endpoint accepting the connection and sending nothing, and a read timeout of 100 ms set after the client was built
- WHEN the std client refreshes a token
- THEN the refresh fails with `SendHttpRefresh(Connect(TimedOut))` within 2 s

## MODIFIED Requirements

### Requirement: Coroutine shape
Capability: coroutines.

Every coroutine SHALL be a function taking the vocabulary token `Io<V>`, `V` bound by `Yields<HttpSend>` alone, the `HttpSendParams` of the request it posts (method, URL, headers, network profile, body bound) and its typed params, and SHALL return a future asking exactly one `HttpSend`, the body and its content type set by the coroutine. It SHALL NOT perform I/O itself, in place of a `new` constructor and a `resume` method taking the bytes read. Reason: owner ruling P1, the API crates bind io-http's exchange request so a host answers HTTP once for all of them.

#### Scenario: A host answering the exchange
- GIVEN a caller running a token exchange
- WHEN the coroutine asks `HttpSend`
- THEN the host sends the request its own way (io-http's layer, a platform stack) and replies with the response

### Requirement: Per-coroutine result enum
Capability: coroutines.

The future SHALL complete with the coroutine's response or its own `Error`-suffixed enum, each coroutine declaring its own so it names exactly the errors that exchange can produce, its send variant wrapping io-http's `HttpSendError` (`Connect` for a connection that could not open, `Net` for a failure once the exchange started), in place of a `Result`-suffixed enum also carrying read and write requests. Reason: the requests are io-free's, the future's output is the result.

#### Scenario: A refused connection
- GIVEN a host failing the connection to the token endpoint
- WHEN the coroutine reads its reply
- THEN it ends with its send error wrapping `HttpSendError::Connect`

### Requirement: Redirects are errors
Capability: coroutines.

A 301, 302, 303, 307 or 308 whose `Location` resolves against the request URL SHALL surface as a redirect error carrying the resolved target and the status code. A coroutine SHALL NOT follow a redirect itself. Another 3xx SHALL be read as any error status, in place of every 3xx carrying a location. A host answering `HttpSend` (io-http's layer, which returns redirects as values, or an application's own stack) SHALL return a 3xx response as it came, never follow it, and the docs of `Oauth20Client` and `Oauth20ClientAsync` SHALL say so: a platform stack following redirects by default would resend the code, the PKCE verifier, the refresh token, the client secret or the assertion an exchange posts to another origin. Reason: io-http's `HttpRedirect::from_response` decides what redirects (a 300 leaves the choice to the user, a 304 points to a cached response, a 305 is deprecated, RFC 9110 section 15.4), a relative location now resolves against the request, and the coroutine now hands the request to a host it does not control, where master's client wrote the bytes itself.

#### Scenario: A relative location
- GIVEN a token request to `https://example.test/token`
- WHEN the endpoint answers 307 with `Location: /elsewhere`
- THEN the coroutine ends with a redirect to `https://example.test/elsewhere` and 307

### Requirement: Invalid request head
Capability: coroutines.

A request whose method or header name is not a token, whose header value holds a CR, a LF or a NUL, or which sets `Transfer-Encoding`, SHALL be refused by the host answering `HttpSend`: io-http's layer refuses it with `Http11SendError::InvalidRequest` before any connection, which the coroutine returns in its send error (`HttpSendError::Send`), in place of the first `resume` failing before any write request. Reason: the coroutine no longer serialises the request; the host does.

#### Scenario: Header value holds a line break
- GIVEN a request carrying a header whose value holds a CRLF
- WHEN the coroutine runs through io-http's layer
- THEN it ends with an invalid request error naming the header, and no network request was asked

### Requirement: Stream ownership
Capability: client.

`Oauth20ClientStd` SHALL answer the exchanges with io-http's `HttpLayer` over a pimalaya-stream `NetHost` the caller builds (`Oauth20ClientStd::new(host, token_endpoint, client_id)`), its read buffers kept between exchanges: a connection opens per origin as an exchange needs it, plain TCP for `http://` and TLS for `https://`, with the TLS and proxy of the host's default profile, and is kept alive while the server allows, in place of wrapping one pre-connected stream (`new(stream)`, `set_stream`, the public `stream`) or opening it itself under a TLS feature (`connect`). A scheme other than `http` and `https` SHALL fail the exchange with `HttpSendError::UrlUnsupportedScheme`. The client SHALL pick no TLS provider. Reason: owner ruling P1 (the layer), and an exchange to another host (device authorization, registration, revocation) now reaches its own origin instead of the token endpoint's stream.

#### Scenario: Two exchanges to one origin
- GIVEN a token endpoint keeping its connection alive
- WHEN the std client refreshes a token, then revokes one on the same origin
- THEN both go on one connection

### Requirement: Fresh connection per poll
Capability: client.

Each poll of `await_device_access_token` SHALL go on a fresh connection, the client closing every connection of its layer before the poll, authorization servers rarely keeping the socket alive between polls, while carrying over the client credentials the client already holds. Reason: the layer would otherwise reuse the connection of the previous exchange, which a server closing it as the poll arrives turns into a lost POST, never sent again.

#### Scenario: Two polls
- GIVEN a server answering a first poll `authorization_pending` and keeping the connection open
- WHEN the client polls again
- THEN the second poll comes on a new connection and the first is closed

### Requirement: Client authentication
Capability: client.

When the client holds a secret, it SHALL authenticate the token requests (every grant, refresh and device poll), the revocation request (RFC 7009) and the device authorization request (RFC 8628) with HTTP Basic, the client id and the secret being form-urlencoded before they are joined and base64-encoded (RFC 6749 section 2.3.1). Letters, digits and `*-._~` SHALL stay literal, a space SHALL become `+` and any other byte its percent-encoding. The form encoding would escape `~` as well, but RFC 3986 leaves it unreserved: a server that decodes the credentials reads both spellings alike, while one that compares them raw only knows the literal one, so an id or a secret made of unreserved characters SHALL NOT change on the wire. Section 2.3 allows one authentication method per request: the caller SHALL NOT set the `client_secret` of the request params as well, which the client does not enforce. The registration request (RFC 7591) SHALL carry no client authentication, in place of every request carrying it: the default `register_client` of the trait pair posts `oauth20_post`, so neither the std client nor an implementor whose `post` adds credentials sends them there. Reason: RFC 7591 section 3 registration takes no client authentication (at most a bearer initial access token), and the client now connects to each endpoint's own origin, so the Basic credentials would reach a registration host on another origin, where master's single stream kept every request on the token endpoint's origin.

#### Scenario: A confidential client registers
- GIVEN a std client holding a secret
- WHEN it registers a client against a registration endpoint
- THEN the registration request carries no `Authorization` header

#### Scenario: An implementor authenticating in `post` registers
- GIVEN an implementor of the trait pair whose `post` adds an `Authorization` header
- WHEN it registers a client through the default `register_client`
- THEN the registration request carries no `Authorization` header, while its token requests do

### Requirement: Secret handling
Capability: token-lifecycle.

Secret-bearing values (client secret, issued tokens, device code, signed assertion, CSRF state) SHALL be carried in secrecy wrappers, so a debug rendering never prints them and exposure is an explicit call. Request params carrying a secret SHALL NOT implement `Display`: their form body SHALL come from an explicit body builder. The `HttpSendParams` a coroutine asks SHALL render its body as its length only, in place of the coroutine's own debug rendering hiding the request it holds. Reason: a coroutine is a future, with no `Debug`; what it hands the host is io-http's request, whose debug rendering redacts the body.

#### Scenario: A code in the body
- GIVEN an access token request carrying the code `s3cr3t-code`
- WHEN the host prints the exchange it was asked
- THEN the code does not appear

### Requirement: Feature layering
Capability: packaging.

The crate SHALL follow the family's layered feature shape (GUIDELINES cargo-006). `client`, on by default, SHALL gate the coroutines (`rfc6749::access_token_request`, `rfc6749::client_credentials`, `rfc6749::refresh_access_token`, `rfc7009`, `rfc7523::auth_grant`, `rfc7523::client_auth`, `rfc7591::register`, `rfc8628`), the random state and verifier generators, and the io-free, io-http (with its `client` feature) and getrandom crates only they need. `std`, on by default and implying `client`, SHALL gate the client traits and the std-blocking client, and pull pimalaya-stream with its `net` feature. A `jwt-bearer` feature SHALL gate RS256 signing. The vocabulary (authorization request and response, issued token, state, PKCE, registration source, assertion claims) SHALL compile under no feature. In place of one feature per TLS provider implying `std`, a `vendored` feature and the anyhow crate. Reason: the family picks the TLS provider on pimalaya-stream (io-http, io-imap), feature unification handing it to the host.

### Requirement: Source layout
Capability: packaging.

The source tree SHALL be organised one module per RFC (rfc6749, rfc7009, rfc7523, rfc7591, rfc7636, rfc8628), mirroring io-http, so the RFC number is the version discriminator and no `2.x` wrapper module exists. Code spanning the RFC modules SHALL live at the crate root, which today means the optional client, the private random character helper shared by the state and the PKCE verifier, and the private exchange every coroutine shares (posting one body and sorting the response by status). Reason: the sorting was written nine times.

## REMOVED Requirements

### Requirement: TLS-gated connection
Capability: client.

`Oauth20ClientStd::connect` and the TLS features opening the stream are gone, with `Oauth20ClientStdError::Tls` and `UrlUnsupportedScheme` (`UrlMissingHost` and `UrlMissingPort` stay for the redirect listener), and `SerializeClientRegisterParams`, now `Oauth20ClientRegisterError::SerializeParams`: the layer opens the connections, the application enabling a TLS provider on pimalaya-stream. `Oauth20ClientStdError` is renamed `Oauth20ClientError`, shared by the traits and the std client.

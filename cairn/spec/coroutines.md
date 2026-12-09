---
cairn: spec
capability: coroutines
status: current
---

# Coroutines

Every OAuth exchange in io-oauth is an I/O-free coroutine on io-free: a function asking io-http's exchange request `HttpSend` once, so the host answers it its own way (io-http's layer over a socket, a platform HTTP stack, a script in tests).

### Requirement: Coroutine shape
Every coroutine SHALL be a function taking the vocabulary token `Io<V>`, `V` bound by `Yields<HttpSend>` alone, the `HttpSendParams` of the request it posts (method, URL, headers, network profile, body bound) and its typed params, and SHALL return a future asking exactly one `HttpSend`, the body and its content type set by the coroutine. It SHALL NOT perform I/O itself.

#### Scenario: A host answering the exchange
- GIVEN a caller running a token exchange
- WHEN the coroutine asks `HttpSend`
- THEN the host sends the request its own way (io-http's layer, a platform stack) and replies with the response

### Requirement: Per-coroutine result enum
The future SHALL complete with the coroutine's response or its own `Error`-suffixed enum, each coroutine declaring its own so it names exactly the errors that exchange can produce, its send variant wrapping io-http's `HttpSendError` (`Connect` for a connection that could not open, `Net` for a failure once the exchange started).

#### Scenario: A refused connection
- GIVEN a host failing the connection to the token endpoint
- WHEN the coroutine reads its reply
- THEN it ends with its send error wrapping `HttpSendError::Connect`

### Requirement: Redirects are errors
A 301, 302, 303, 307 or 308 whose `Location` resolves against the request URL SHALL surface as a redirect error carrying the resolved target and the status code. A coroutine SHALL NOT follow a redirect itself. Another 3xx SHALL be read as any error status. A host answering `HttpSend` (io-http's layer, which returns redirects as values, or an application's own stack) SHALL return a 3xx response as it came, never follow it, and the docs of `Oauth20Run` SHALL say so: a platform stack following redirects by default would resend the code, the PKCE verifier, the refresh token, the client secret or the assertion an exchange posts to another origin.

#### Scenario: A relative location
- GIVEN a token request to `https://example.test/token`
- WHEN the endpoint answers 307 with `Location: /elsewhere`
- THEN the coroutine ends with a redirect to `https://example.test/elsewhere` and 307

### Requirement: Error status without an OAuth body
A non-success status whose body is not the OAuth error object SHALL surface, in every coroutine, as an error carrying the status code, so a caller tells a 503 or a 429 from a malformed reply. A success status whose body does not parse SHALL stay a parse error.

#### Scenario: Gateway answers in HTML
- GIVEN a caller running a token exchange
- WHEN the endpoint answers 503 with an HTML page
- THEN the coroutine ends with an error carrying 503

### Requirement: Invalid request head
A request whose method or header name is not a token, whose header value holds a CR, a LF or a NUL, or which sets `Transfer-Encoding`, SHALL be refused by the host answering `HttpSend`: io-http's layer refuses it with `Http11SendError::InvalidRequest` before any connection, which the coroutine returns in its send error (`HttpSendError::Send`).

#### Scenario: Header value holds a line break
- GIVEN a request carrying a header whose value holds a CRLF
- WHEN the coroutine runs through io-http's layer
- THEN it ends with an invalid request error naming the header, and no network request was asked

### Requirement: One exchange per coroutine
A coroutine SHALL model exactly one HTTP exchange, the device access token wait apart, which loops over the device token poll (see "The wait is a coroutine" in device-grant). Any other flow needing several exchanges (a grant followed by a refresh) SHALL be driven by the caller, which builds a fresh coroutine per exchange.

### Requirement: Clock-free
The coroutine layer SHALL hold no clock of its own. Time-dependent values (the JWT `iat`, `exp` and `nbf` claims) SHALL be provided by the caller, `Oauth20Session::jwt_bearer_assertion_sign` being the one place allowed to read the system clock. The device access token wait alone needs the time while it runs: it SHALL ask its host's clock and its sleeps through io-free's time requests (`TimeNow`, `TimeSleep`), never the platform's.

### Requirement: URLs are shown redacted
The message and the `Debug` of the redirect error of every coroutine SHALL show its target as io-http's `HttpUrlLog` shows it (userinfo marked `[REDACTED]@`, query values redacted behind their keys, no fragment), the `url` field keeping the target whole. A coroutine logging the URL it posts to SHALL log it the same way.

#### Scenario: A redirect to a URL carrying secrets
- GIVEN a coroutine posting to `https://alice:hunter2@example.test/token?token=s3cr3t`, answered `302` with `Location: https://alice:hunter2@other.test/x?token=s3cr3t#frag`
- WHEN its error is printed with `{}` and `{:?}`, and its log lines are captured
- THEN the error shows `https://[REDACTED]@other.test/x?token=[REDACTED]`, the log the request URL redacted, and neither `hunter2`, `s3cr3t` nor the fragment appears in any of them

### Requirement: An error message says its own level once
Every error SHALL be written by hand, with its own `Display` and `Error`, and no derive crate. A `Display` SHALL never print the error it wraps, which `source()` alone returns, so that a chain walked through `source()` says each level once; a variant holding only a cause opaque to the caller (a parser's message) MAY print it. A transparent variant (the send and parse variants of the coroutine errors, the `Request` variant of the device wait error, every `Oauth20ClientError` variant but `DeviceCodeExpired`, `DeviceAccessTokenAwaitInterrupted`, `UrlMissingHost` and `UrlMissingPort`) SHALL show its inner error's message and hand on its inner error's source.

#### Scenario: A registration whose params do not serialize
- GIVEN `Oauth20ClientRegisterError::SerializeParams` holding a JSON error
- WHEN its chain is walked through `source()`
- THEN it reads "Serialize OAuth 2.0 client registration params", then the JSON error, the first not repeating the second

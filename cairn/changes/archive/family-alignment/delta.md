---
cairn: delta
change: family-alignment
---

## ADDED Requirements

### Requirement: A host never follows a redirect (client)
A host answering the exchanges SHALL hand a 3xx response back unchanged and SHALL NOT follow it itself: following would send the request, its client credentials and its secrets included, to an origin the coroutine never chose. A coroutine for which a redirect belongs to the protocol asks io-http's `HttpRedirectDecide` before following one, and the host answers it to decide; no io-oauth exchange asks it today. The docs of `Oauth20Client` and `Oauth20ClientAsync` SHALL say both.

### Requirement: A network failure is told from a refusal (client)
`Oauth20ClientError::http_send_error` SHALL give the io-http `HttpSendError` of the exchange that failed, through io-http's `http_send_error`: the send variant of every exchange error, the `HttpSend` variant, or the source chain of `Transport`. It SHALL give `None` for a request refused before any byte of it was sent (`HttpSendError::is_refused`) and for every failure of OAuth's own (an error status, an OAuth error body, a redirect, a response that does not parse, an expired device code).

#### Scenario: A token endpoint refusing the connection
- GIVEN a std client whose token endpoint refuses the TCP connection
- WHEN it refreshes a token
- THEN `http_send_error` gives `HttpSendError::Connect`

### Requirement: The std client's Debug hides its secrets (client)
`Oauth20ClientStd` SHALL implement `Debug` showing its HTTP client as io-http shows it, its token endpoint through `HttpUrlLog`, its client id and its client secret redacted.

## MODIFIED Requirements

### Requirement: Stream ownership (client)
`Oauth20ClientStd` SHALL answer the exchanges with io-http's `HttpClientStd` over a pimalaya-stream `NetHost` the caller builds (`Oauth20ClientStd::new(host, token_endpoint, client_id)`), reached through `Oauth20ClientStd::http`: a connection opens per origin as an exchange needs it, plain TCP for `http://` and TLS for `https://`, with the TLS and proxy of the host's default profile, offering `http/1.1` through ALPN, and is kept alive while the server allows. A scheme other than `http` and `https` SHALL fail the exchange with `HttpSendError::UrlUnsupportedScheme`. The client SHALL pick no TLS provider: the application enables one on pimalaya-stream.

### Requirement: Fresh connection per poll (client)
Each poll of `device_access_token_await` SHALL go on a fresh connection, the client closing every connection of its `HttpClientStd` before the poll (`close_connections`), authorization servers rarely keeping the socket alive between polls, while carrying over the client credentials the client already holds.

### Requirement: Client authentication (client)
The default registration method is `client_register` (was `register_client`); the requirement is otherwise unchanged.

### Requirement: The trait pair runs the exchanges (client)
`Oauth20Client` and `Oauth20ClientAsync` SHALL build under the `client` feature with no std, beside `Oauth20ClientError` (its `Io` variant, the redirect listener's, under `std`), `IO` and `oauth20_post`. They SHALL each require `run` and `token_endpoint`, and SHALL give every exchange as a default method named Target_Verb after its coroutine (`access_token_request`, `access_token_refresh`, `client_credentials_request`, `jwt_bearer_grant_request`, `jwt_bearer_client_credentials_request`, `device_auth_request`, `device_access_token_request`, `client_register`, `token_revoke`). Their docs SHALL say that the host stamps the network profile (an exchange asks with the default one, a host serving several backends setting it with `HttpYield::set_profile`), and that the coroutines read with no deadline of their own, `run` bounding each read.

### Requirement: The std client has a read deadline (client)
A read of `Oauth20ClientStd` asking no deadline SHALL wait the `read_timeout` of its `HttpClientStd`, io-http's `HTTP_READ_TIMEOUT` (60 s) by default, `None` waiting for ever, bounding as well the connect, the TLS handshake and each write as `HttpClientStd` does.

### Requirement: Feature layering (packaging)
`std`, on by default and implying `client`, SHALL gate the std-blocking client and the redirect listener, and pull io-http's `std` and pimalaya-stream with its `net` feature; the client traits move to `client`.

## REMOVED Requirements

None.

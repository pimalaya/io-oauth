---
cairn: delta
change: the-app-catalogue
---

The full text of each requirement is in the folded spec; this delta names what moved.

## ADDED Requirements

In client:

- "Commands extend the runners": `Oauth20Run` and `Oauth20RunAsync` from `run_traits!`, bound by `Oauth20Io` (`NetIo + TimeIo`), each command inside io-http's `http_layer` on the session's layer, returning `Oauth20ClientError`, the async twin `Send`; no client building its own host.
- "The session is a value": `Oauth20Session` (token endpoint, client id, secret, profile, `HttpLayer`), `Oauth20Session::new`.
- "A session names its network profile": every exchange posted with the session's profile, the registration included.
- "Deadlines belong to the catalogue": the coroutines read with no deadline, the net module bounds them.

In testing:

- "Commands run on scripted catalogues": tests/scripted/net.rs and tests/scripted/time.rs, a fallback arm on the network requests, the listener alone on local sockets, the examples on io-free-hosts.

## MODIFIED Requirements

In client:

- "One method per exchange" becomes "One command per exchange": the old names prefixed `oauth20_`, the device wait among them.
- "Crate-root home": `client` keeps the runners, `Oauth20Io`, `Oauth20Session` and `oauth20_post`; no `client::std`, no `IO`.
- "Device polling loop": `oauth20_device_access_token_await` over the private `Oauth20Timed` vocabulary, the time forwarded to the catalogue's time module.
- "Fresh connection per poll": `HttpLayer::close` before each poll, an interrupted close answering the poll.
- "Client authentication": `Oauth20Session::post`; the registration posts `oauth20_post`, blocking or as a future.
- "Clock and sleep confined here": the system clock read in `Oauth20Session::jwt_bearer_assertion_sign` alone.
- "A host never follows a redirect", "A write is never sent again": said by the docs of `Oauth20Run`.
- "A network failure is told from a refusal": no `Transport` source chain.
- "The std client's Debug hides its secrets" becomes "The session's Debug hides its secrets".

In packaging: "Feature layering" (`std` gates getrandom and, with `client`, the redirect listener, implies nothing; no pimalaya-stream, no io-http `std`), the summary line and "Source layout" (the optional commands).

In testing: "Public-API tests live in tests/" (tests/redirect.rs added).

In coroutines: "Redirects are errors" (the docs of `Oauth20Run`), "Clock-free" (the session's signing convenience).

In device-grant: the bounds a caller polling by itself shares with the wait coroutine.

## REMOVED Requirements

In client:

- "Stream ownership": the std client over pimalaya-stream's `NetHost`, superseded by "The session is a value".
- "An application host answers the time": the runners ask the time of the catalogue; a host running the wait by hand is covered by "Device polling loop".
- "The trait pair runs the exchanges": `Oauth20Client` and `Oauth20ClientAsync` removed with `Oauth20ClientError::Transport`.
- "The std client has a read deadline": superseded by "Deadlines belong to the catalogue".

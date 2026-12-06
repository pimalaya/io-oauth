---
cairn: change
id: redirect-url-redaction
status: landed
created: 2026-12-06
---

# Redirect targets and logged URLs redacted

## Why

The cross-crate API review of 2026-12-06 (and an earlier reviewer finding with no task) found that io-oauth redacts no URL. Every coroutine's `Redirect { url, code }` error printed its target whole in its message (`Unexpected redirection {code} to {url}`) and in its derived `Debug`, and every coroutine logged the URL it posts to whole at trace level. A redirect target is chosen by the server, which may put a password in its userinfo or a token in its query; an application printing the error, or logging it, writes them out. The other HTTP crates of the family redact their URLs, under three policies; io-http now exports one, `HttpUrlLog` (its change http-url-log of the same day).

## What

- The message of the `Redirect` variant of the nine coroutine errors (`Oauth20AccessTokenRequestError`, `Oauth20AccessTokenRefreshError`, `Oauth20ClientCredentialsRequestError`, `Oauth20JwtBearerGrantRequestError`, `Oauth20JwtBearerClientCredentialsRequestError`, `Oauth20DeviceAuthRequestError`, `Oauth20DeviceAccessTokenRequestError`, `Oauth20ClientRegisterError`, `Oauth20TokenRevokeError`) shows its target through io-http's `rfc3986::redact::HttpUrlLog`: userinfo marked `[REDACTED]@`, query values redacted behind their keys, no fragment. The review listed eight files; `Oauth20AccessTokenRequestError` carries the same variant and moves too.
- The nine enums lose their derived `Debug` for a hand-written one, identical to the derived one but for the `Redirect` variant, whose `url` shows through `HttpUrlLog` (`oauth20_redirect_debug` in src/send.rs, shared).
- The `url: ...` trace line of each coroutine logs through `HttpUrlLog`.
- The `url` field keeps the target whole: a caller deciding to follow a redirect needs it. No public signature changes.

Capabilities: coroutines.

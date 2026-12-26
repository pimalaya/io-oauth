---
cairn: log
change: redirect-url-redaction
landed: 2026-12-06
---

# Redirect targets and logged URLs redacted

The cross-crate API review of 2026-12-06 found that io-oauth printed the target of every `Redirect` error whole, in its message and its derived `Debug`, and logged the URL each coroutine posts to whole at trace level: a server may put a password or a token in a redirect. The nine coroutine errors (`Oauth20AccessTokenRequestError`, `Oauth20AccessTokenRefreshError`, `Oauth20ClientCredentialsRequestError`, `Oauth20JwtBearerGrantRequestError`, `Oauth20JwtBearerClientCredentialsRequestError`, `Oauth20DeviceAuthRequestError`, `Oauth20DeviceAccessTokenRequestError`, `Oauth20ClientRegisterError`, `Oauth20TokenRevokeError`) now show the target through io-http's `HttpUrlLog` (its change http-url-log), in their message and in a hand-written `Debug` sharing `oauth20_redirect_debug`; the nine trace lines log through it too. The `url` field keeps the target whole, and no public signature changed.

Capabilities moved: coroutines gained "URLs are shown redacted".

Verified by `a_redirect_shows_no_secret` in each of the nine coroutine modules (message, `Debug` and captured log lines), failing on the code before, all nine, and on each of the three facets restored alone.

Left for the owner (the change's tasks.md): the std client's Basic credentials beside a JWT client assertion on `request_jwt_bearer_client_credentials` (RFC 6749 section 2.3).

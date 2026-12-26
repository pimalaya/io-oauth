# I/O OAuth [![Documentation](https://img.shields.io/docsrs/io-oauth?style=flat&logo=docs.rs&logoColor=white)](https://docs.rs/io-oauth/latest/io_oauth) [![Matrix](https://img.shields.io/badge/chat-%23pimalaya-blue?style=flat&logo=matrix&logoColor=white)](https://matrix.to/#/#pimalaya:matrix.org) [![Mastodon](https://img.shields.io/badge/news-%40pimalaya-blue?style=flat&logo=mastodon&logoColor=white)](https://fosstodon.org/@pimalaya) [![Sponsor](https://img.shields.io/badge/sponsor-pink?style=flat&logo=github-sponsors&logoColor=white)](https://pimalaya.org/sponsor/)

OAuth client library for Rust

This library is composed of 2 layers, both no_std, behind the `client` feature (enabled by default):

- Low-level **I/O-free** coroutines on [io-free](https://github.com/pimalaya/io-free): `async fn`s containing the whole OAuth logic, each asking one HTTP exchange of its host through [io-http](https://github.com/pimalaya/io-http), run by any host, blocking or async
- High-level **commands**: `Oauth20Run` and `Oauth20RunAsync`, io-free's runners extended with the OAuth exchanges, called on the application's `app!` catalogue; the sockets, TLS, proxy and clock belong to its net and time modules ([io-net-std](https://github.com/pimalaya/io-net-std) and [io-time-std](https://github.com/pimalaya/io-time-std) ship them)

The `std` feature (enabled by default) adds the OS random source for the state and the PKCE verifier, and the local listener waiting for the authorization redirect.

## Table of contents

- [Features](#features)
- [RFC coverage](#rfc-coverage)
- [Usage](#usage)
- [Examples](#examples)
- [AI policy](https://github.com/pimalaya/.github/blob/master/AI_POLICY.md)
- [License](#license)
- [Social](#social)
- [Contributing](./CONTRIBUTING.md)
- [Sponsoring](#sponsoring)

## Features

- **I/O-free coroutines**: no_std `async fn`s, usable from any blocking or async runtime.
- **Authorization code grant with PKCE**: the browser-redirect sign-in flow, safe for public clients.
- **Device authorization grant**: sign in by typing a short code on another device.
- **Client credentials grant**: machine-to-machine tokens, with no end user involved.
- **JWT bearer assertions**: headless sign-in with a signed JWT (requires `jwt-bearer` feature).
- **Token refresh**: trade a refresh token for a fresh access token.
- **Dynamic client registration**: register a public client on the fly, no provider console needed.
- **Commands on any runtime**: blocking or async, the same commands run on the application's catalogue, whatever its net and time modules.

> [!TIP]
> I/O OAuth is written in [Rust](https://www.rust-lang.org/) and uses [cargo features](https://doc.rust-lang.org/cargo/reference/features.html) to gate the client layers. The default feature set is declared in [Cargo.toml](./Cargo.toml) or on [docs.rs](https://docs.rs/crate/io-oauth/latest/features).

## RFC coverage

| RFC    | What is covered                                                                                      |
|--------|------------------------------------------------------------------------------------------------------|
| [6749] | The OAuth 2.0 framework: authorization code grant, client credentials grant, token issuance and refresh, CSRF state |
| [7523] | JWT profile: signed JWTs as authorization grants and as client authentication, RS256 assertion signing |
| [7591] | Dynamic client registration, plus the preference order between the ways a client obtains its registration |
| [7636] | PKCE: the proof key securing the authorization code grant for public clients                          |
| [8628] | Device authorization grant: device and user code request, token endpoint polling                      |

[6749]: https://www.rfc-editor.org/rfc/rfc6749
[7523]: https://www.rfc-editor.org/rfc/rfc7523
[7591]: https://www.rfc-editor.org/rfc/rfc7591
[7636]: https://www.rfc-editor.org/rfc/rfc7636
[8628]: https://www.rfc-editor.org/rfc/rfc8628

## Usage

An application declares its catalogue once with io-free's `app!`, then calls the commands of `Oauth20Run` on it, lending each the `Oauth20Session` of one authorization server, which holds the client's identity and keeps the connections from command to command:

```rust,ignore
use io_free::app;
use io_oauth::{
    client::{Oauth20Run, Oauth20Session},
    rfc6749::refresh_access_token::Oauth20AccessTokenRefreshParams,
};

app! {
    net: io_net_std;
    env: io_env_std;
    time: io_time_std;
}

let mut app = App::new(&config);
let mut session = Oauth20Session::new(token_endpoint, "client-id");

let params = Oauth20AccessTokenRefreshParams::new("client-id", "refresh-token");
let token = app.oauth20_access_token_refresh(&mut session, params)?;
```

An async catalogue (`app_async!`) runs the same commands through `Oauth20RunAsync`, each a `Send` future.

See documentation at [docs.rs](https://docs.rs/io-oauth/latest/io_oauth).

## Examples

See complete examples at [./examples](./examples).

## License

This project is licensed under either of:

- [MIT license](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

## Social

- Chat on [Matrix](https://matrix.to/#/#pimalaya:matrix.org)
- News on [Mastodon](https://fosstodon.org/@pimalaya) or [RSS](https://fosstodon.org/@pimalaya.rss)
- Mail at [pimalaya.org@posteo.net](mailto:pimalaya.org@posteo.net)

## Sponsoring

[![nlnet](https://nlnet.nl/logo/banner-160x60.png)](https://nlnet.nl/)

Special thanks to the [NLnet foundation](https://nlnet.nl/) and the [European Commission](https://www.ngi.eu/) that have been financially supporting the project for years:

- 2022 → 2023: [NGI Assure](https://nlnet.nl/project/Himalaya/)
- 2023 → 2024: [NGI Zero Entrust](https://nlnet.nl/project/Pimalaya/)
- 2024 → 2026: [NGI Zero Core](https://nlnet.nl/project/Pimalaya-PIM/)
- 2026 → 2027: [NGI Zero Commons Fund](https://nlnet.nl/project/Pimalaya-pimdir/)

This program is part of Pimalaya, free software funded entirely by grants and donations. If you find it useful, consider [sponsoring](https://pimalaya.org/sponsor/) its development:

[![GitHub](https://img.shields.io/badge/-GitHub%20Sponsors-fafbfc?logo=GitHub%20Sponsors)](https://github.com/sponsors/soywod)
[![Ko-fi](https://img.shields.io/badge/-Ko--fi-ff5e5a?logo=Ko-fi&logoColor=ffffff)](https://ko-fi.com/pimalaya)
[![Buy Me a Coffee](https://img.shields.io/badge/-Buy%20Me%20a%20Coffee-ffdd00?logo=Buy%20Me%20A%20Coffee&logoColor=000000)](https://www.buymeacoffee.com/pimalaya)
[![Liberapay](https://img.shields.io/badge/-Liberapay-f6c915?logo=Liberapay&logoColor=222222)](https://liberapay.com/pimalaya)
[![thanks.dev](https://img.shields.io/badge/-thanks.dev-000000?logo=data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iMjQuMDk3IiBoZWlnaHQ9IjE3LjU5NyIgY2xhc3M9InctMzYgbWwtMiBsZzpteC0wIHByaW50Om14LTAgcHJpbnQ6aW52ZXJ0IiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjxwYXRoIGQ9Ik05Ljc4MyAxNy41OTdINy4zOThjLTEuMTY4IDAtMi4wOTItLjI5Ny0yLjc3My0uODktLjY4LS41OTMtMS4wMi0xLjQ2Mi0xLjAyLTIuNjA2di0xLjM0NmMwLTEuMDE4LS4yMjctMS43NS0uNjc4LTIuMTk1LS40NTItLjQ0Ni0xLjIzMi0uNjY5LTIuMzQtLjY2OUgwVjcuNzA1aC41ODdjMS4xMDggMCAxLjg4OC0uMjIyIDIuMzQtLjY2OC40NTEtLjQ0Ni42NzctMS4xNzcuNjc3LTIuMTk1VjMuNDk2YzAtMS4xNDQuMzQtMi4wMTMgMS4wMjEtMi42MDZDNS4zMDUuMjk3IDYuMjMgMCA3LjM5OCAwaDIuMzg1djEuOTg3aC0uOTg1Yy0uMzYxIDAtLjY4OC4wMjctLjk4LjA4MmExLjcxOSAxLjcxOSAwIDAgMC0uNzM2LjMwN2MtLjIwNS4xNTYtLjM1OC4zODQtLjQ2LjY4Mi0uMTAzLjI5OC0uMTU0LjY4Mi0uMTU0IDEuMTUxVjUuMjNjMCAuODY3LS4yNDkgMS41ODYtLjc0NSAyLjE1NS0uNDk3LjU2OS0xLjE1OCAxLjAwNC0xLjk4MyAxLjMwNXYuMjE3Yy44MjUuMyAxLjQ4Ni43MzYgMS45ODMgMS4zMDUuNDk2LjU3Ljc0NSAxLjI4Ny43NDUgMi4xNTR2MS4wMjFjMCAuNDcuMDUxLjg1NC4xNTMgMS4xNTIuMTAzLjI5OC4yNTYuNTI1LjQ2MS42ODIuMTkzLjE1Ny40MzcuMjYuNzMyLjMxMi4yOTUuMDUuNjIzLjA3Ni45ODQuMDc2aC45ODVabTE0LjMxNC03LjcwNmgtLjU4OGMtMS4xMDggMC0xLjg4OC4yMjMtMi4zNC42NjktLjQ1LjQ0NS0uNjc3IDEuMTc3LS42NzcgMi4xOTVWMTQuMWMwIDEuMTQ0LS4zNCAyLjAxMy0xLjAyIDIuNjA2LS42OC41OTMtMS42MDUuODktMi43NzQuODloLTIuMzg0di0xLjk4OGguOTg0Yy4zNjIgMCAuNjg4LS4wMjcuOTgtLjA4LjI5Mi0uMDU1LjUzOC0uMTU3LjczNy0uMzA4LjIwNC0uMTU3LjM1OC0uMzg0LjQ2LS42ODIuMTAzLS4yOTguMTU0LS42ODIuMTU0LTEuMTUydi0xLjAyYzAtLjg2OC4yNDgtMS41ODYuNzQ1LTIuMTU1LjQ5Ny0uNTcgMS4xNTgtMS4wMDQgMS45ODMtMS4zMDV2LS4yMTdjLS44MjUtLjMwMS0xLjQ4Ni0uNzM2LTEuOTgzLTEuMzA1LS40OTctLjU3LS43NDUtMS4yODgtLjc0NS0yLjE1NXYtMS4wMmMwLS40Ny0uMDUxLS44NTQtLjE1NC0xLjE1Mi0uMTAyLS4yOTgtLjI1Ni0uNTI2LS40Ni0uNjgyYTEuNzE5IDEuNzE5IDAgMCAwLS43MzctLjMwNyA1LjM5NSA1LjM5NSAwIDAgMC0uOTgtLjA4MmgtLjk4NFYwaDIuMzg0YzEuMTY5IDAgMi4wOTMuMjk3IDIuNzc0Ljg5LjY4LjU5MyAxLjAyIDEuNDYyIDEuMDIgMi42MDZ2MS4zNDZjMCAxLjAxOC4yMjYgMS43NS42NzggMi4xOTUuNDUxLjQ0NiAxLjIzMS42NjggMi4zNC42NjhoLjU4N3oiIGZpbGw9IiNmZmYiLz48L3N2Zz4=)](https://thanks.dev/u/gh/soywod)
[![PayPal](https://img.shields.io/badge/-PayPal-0079c1?logo=PayPal&logoColor=ffffff)](https://www.paypal.com/paypalme/soywod)

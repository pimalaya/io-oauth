# Contributing guide

Thank you for investing your time in contributing to I/O OAuth.

Whether you are a human or an AI agent, read these in order before touching the code:

1. the [Pimalaya README](https://github.com/pimalaya) for what the project is and how its repositories stack;
2. the [Pimalaya CONTRIBUTING](https://github.com/pimalaya/.github/blob/master/CONTRIBUTING.md) guide, which chains to the shared architecture and guidelines;
3. the inline header documentation, starting with src/lib.rs (or src/main.rs): it is the architecture document of this crate;
4. the cairn/ folder for the development history and living plans (the Cairn convention: spec/, changes/, log/).

Everything below documents only what differs from the Pimalaya standards.

## Feature matrix

io-oauth follows the standard three-layer split, plus `jwt-bearer` for signing JWT assertions. It picks no TLS provider: an application enables one on pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and the dev-dependencies enable `rustls-ring` for the tests and examples. Without a provider, an `https` exchange of the std client fails at its connection.

```sh
cargo build --no-default-features                                   # vocabulary only, no std leak
cargo build --no-default-features --features client                 # coroutines, no_std
cargo build                                                         # std client on pimalaya-stream
cargo build --no-default-features --features client,jwt-bearer      # coroutines and assertion signing
cargo build --features jwt-bearer                                   # std client and assertion signing
```

## Examples

The examples run real grants against a provider of your choice, prompting for the client id, scope and endpoints when the matching environment variables are unset:

```sh
cargo run --example auth_code_grant
cargo run --example device_auth_grant
cargo run --example jwt_bearer_client_credentials --features jwt-bearer
```

---
cairn: tasks
change: pre-merge-review
---

# Tasks

- [x] Errors written by hand in src/client.rs, src/rfc6749/{access_token_request,auth_response,client_credentials,refresh_access_token,state}.rs, src/rfc7009/revoke.rs, src/rfc7523/{assertion,auth_grant,client_auth}.rs, src/rfc7591/register.rs, src/rfc7636/pkce.rs and src/rfc8628/{auth,token}.rs; thiserror removed from Cargo.toml
- [x] Test `no_error_message_repeats_its_source` (src/client.rs), seen failing on the code before ("Serialize OAuth 2.0 client registration params: expected value at line 1 column 1" above its JSON error)
- [x] Resend paragraph in the `Oauth20Client` doc
- [x] Random generators and getrandom moved from `client` to `std`; `cargo tree --no-default-features --features client` shows no getrandom
- [x] src/script.rs: `ok`, `fail`, `wire`, `Run::wire`; tests `the_request_goes_on_the_wire_as_a_form_post` and `a_lost_exchange_fails_with_its_network_error` (src/rfc6749/access_token_request.rs)
- [x] io-proxy pinned on `coroutine-v2` (deny.toml allows the pimalaya org already); Cargo.lock re-locked (io-free, io-http, io-proxy, pimalaya-stream on their pushed heads)
- [x] `rust-version` raised to 1.92 in Cargo.toml (no other file names the MSRV)
- [x] cairn/spec/packaging.md naming example and feature gates, client.md `Debug` sentence, authorization-code-grant.md random requirements, AGENTS.md naming example
- [x] CHANGELOG `[Unreleased]`: entries for the errors, the random generators and the MSRV; every item opening with a past-tense summary
- [x] Spec folded, log written, change archived

## Left

- [ ] Re-lock io-http once its pre-merge fixes are pushed (the controller).

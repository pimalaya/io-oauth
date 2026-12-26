---
cairn: change
id: family-rulings-2026-12-07
status: landed
created: 2026-12-07
---

# The family rulings of 2026-12-07

## Why

The owner ruled on io-smtp on 2026-12-07 (io-free cairn/changes/family-migration, section "Owner rulings, 2026-12-07"), io-smtp being the reference each crate follows. Three rulings reach io-oauth: tests through the public API leave src/ with the scripted host (ruling 1), src/client.rs is split by concern (ruling 3), and the layout guard .github/scripts/check-rust-layout.sh passes (ruling 5). io-oauth has no `*ClientStd*Options` (ruling 2) and no hand-rolled byte search (ruling 4).

## What

1. Tests. src/script.rs moves to tests/scripted/mod.rs, its items public to the test binaries. Every `mod tests` of src/ goes through the public API, so all of them move to tests/, one inline module per source module, in six binaries: tests/client.rs, tests/rfc6749.rs (with RFC 7636), tests/rfc7009.rs, tests/rfc7523.rs, tests/rfc7591.rs, tests/rfc8628.rs. Three tests named a private item for an expected value (`UNRESERVED`, `OAUTH20_FORM`, the assertion's `base64url`): they state the value themselves, the API unchanged.
2. Client split. src/client.rs (1846 lines, 1004 without its tests) mixed the trait pair, the error, the std client and the redirect listener. client.rs keeps the trait macro, `IO` and `oauth20_post`; client/error.rs holds `Oauth20ClientError`; client/std.rs `Oauth20ClientStd` and its private device-wait vocabulary; client/redirect.rs the redirect listener. No client/connect.rs: the std client takes a ready `NetHost` and holds no connect options, so there is no runtime-free preparation to share. No re-export. Breaking: `client::Oauth20ClientStd` is `client::std::Oauth20ClientStd`, `client::Oauth20ClientError` is `client::error::Oauth20ClientError`, `client::oauth20_redirect_await` and `client::oauth20_redirect_await_on` are under `client::redirect`.
3. Guard. Every module opens with `//! # Title`, import blocks split per crate-004, the errors first and each type followed by its inherent then trait impls per crate-010.

---
cairn: delta
change: family-rulings-2026-12-07
---

## ADDED Requirements

- testing.md: "Public-API tests live in tests/" and "The scripted host" (tests/scripted/mod.rs).

## MODIFIED Requirements

- client.md, "Crate-root home": the client module is split by concern, `client::error`, `client::std` and `client::redirect` beside the traits, with no re-export.

## REMOVED Requirements

None.

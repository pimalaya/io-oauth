---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Pre-merge review fixes

The coherence review of 2026-12-06 found io-oauth deriving its errors with thiserror and four of them printing the cause they also returned as `source()`. Every error is now written by hand (GUIDELINES crate-008) and says its own level only (crate-009); the send and parse variants, and the variants of `Oauth20ClientError` wrapping an exchange's error, stay transparent, as `Oauth20ClientError::http_send_error` relies on.

The `client` feature no longer pulls getrandom: the random state and verifier generators moved to `std`, so the no_std client takes its randomness as a parameter (`from_entropy`), as the migration ruled. The trait docs say that no exchange, all POSTs, is sent again on a lost connection. The scripted host gained the family's `ok`, `fail` and `wire`. io-proxy is pinned on `coroutine-v2`, the lock re-locked on the family's pushed heads, and the MSRV rose to 1.92, the family's single one. Two stale spec sentences (the naming example, the std client's `Debug`) were corrected.

Capabilities moved: coroutines ("An error message says its own level once" added), client ("A write is never sent again" added; the `Debug` requirement reworded), packaging (feature layering moves the generators to `std`; naming example), authorization-code-grant (random characters under `std`, caller-supplied randomness under no feature).

Verified by tests: `no_error_message_repeats_its_source`, seen failing on the code before; `the_request_goes_on_the_wire_as_a_form_post` and `a_lost_exchange_fails_with_its_network_error`, new; every other test passes unchanged, none renamed or removed. A `client`-only build shows no getrandom in its tree.

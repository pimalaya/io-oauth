---
cairn: delta
change: two-level-tests
---

## ADDED Requirements

### Requirement: Unit tests live in src/ (testing)

Tests of pure functions, parses, serialisations, error messages and the decisions of a host or a session live in the `mod tests` closing their file, with its feature gates; the device wait's retry and backoff, the redirect listener's filter and read budget and the registration's request are pure decisions (`oauth20_device_poll_retries`, `oauth20_device_poll_backoff`, `oauth20_redirect_match`, `oauth20_redirect_read_left`, `Oauth20Session::register_post`).

### Requirement: Log-capturing tests run alone (testing)

The nine redirect-redaction tests live alone in tests/logs.rs, driving by hand.

### Requirement: No module stands in for a host (testing)

No catalogue over a module written for the tests and no hand-written peer, but for the three tests kept until owner questions Q1, Q2 and Q3 are ruled.

## MODIFIED Requirements

### Requirement: Coroutines driven by hand in tests/ (testing)

Replaces "Public-API tests live in tests/" and "The scripted host": the H tests stay in tests/ (family ruling 10) on the one hand driver tests/scripted/mod.rs (`script`, `script_timed` given its clock's start); `layer`, `logged` and `assert_redirect_redacted` leave it.

## REMOVED Requirements

### Requirement: Commands run on scripted catalogues (testing)

Replaced by "No module stands in for a host".

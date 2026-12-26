---
cairn: change
id: two-level-tests
status: active
created: 2026-12-14
---

# Two levels of tests

## Why

GUIDELINES tests-002 (ruled 2026-12-14): a crate tests on two levels. Unit tests live in src/, in the `#[cfg(test)] mod tests` closing a file (or its sibling tests.rs), touch no network and drive a coroutine by hand. Integration tests live in tests/ and run production code through the public interface against real implementations: the test accounts (Google pimalaya.org, Microsoft, Fastmail; never Posteo), a real server in a local container, or the operating system with a real peer. A hand-written peer or a module standing in for a host is a fake. A test installing a capturing `log::set_logger` stays in tests/, alone in its binary, driving by hand. Production code holds no test code, and a failure policy is a pure decision a unit test covers. The owner's rulings 1 to 9 and the correction are in io-free cairn/changes/family-two-level-tests/proposal.md.

This inventory was first written before rulings 2, 5, 6, 8 and 9 and the correction; this revision applies them. Reading the helpers again: tests/scripted/mod.rs `script`, `script_timed` and `layer` resume a `Pump` and answer each yield in process (no socket, no catalogue), so they are hand drivers and their tests are H, not coroutine rewrites. Its `logged` installs a capturing `log::set_logger`, a process-global instrument, so the nine tests using it are G. Only tests/scripted/net.rs (`NetScripted`) and tests/scripted/time.rs (`TimeScripted`), modules of the `app!` and `app_async!` catalogues of tests/client.rs, are fakes; so is the hand-written browser of tests/redirect.rs, a stub writing raw bytes on a loopback socket. No code changes here.

## Integration today

None. The change live-provider-tests (created 2026-11-04, status active, no task done) plans tests/google.rs, tests/microsoft.rs, tests/fastmail.rs and tests/metadata.rs, each split into `anonymous::` (network only, made-up or public client ids, no account touched) and `credentialed::` (org secrets, upstream CI only). The JWT bearer grant (Google) and the client credentials grant (Entra) are exercised live only downstream, by the io-imap, io-smtp, io-webdav, io-msgraph and io-gmail live suites minting their tokens. Under ruling 8 these gaps are to be filled (see gaps).

## Counts

111 tests in 7 binaries today: tests/client.rs 13, tests/redirect.rs 10, tests/rfc6749.rs 42, tests/rfc7009.rs 5, tests/rfc7523.rs 13, tests/rfc7591.rs 6, tests/rfc8628.rs 22. src/ holds no test.

| Category | Count | Where from |
|---|---|---|
| Pure unit in src/, kept | 0 | |
| U, unit rewrite | 66 | 46 already pure (client 5, rfc6749 25, rfc7009 1, rfc7523 9, rfc7591 3, rfc8628 3), 20 through a driver, a fake or a socket today with a pure target (client 4, redirect 8, rfc6749 4 with `debug_hides_the_request_body` handed to io-http, rfc8628 4) |
| H, hand driver in tests/ | 24 | rfc6749 8, rfc7009 3, rfc7523 2, rfc7591 2, rfc8628 9 |
| G, global instrument | 9 | the `a_redirect_shows_no_secret` of each coroutine |
| P, policy | 5 | redirect.rs 1, rfc8628.rs 4 |
| F, fake | 4 | client.rs 3, redirect.rs 1 |
| D, duplicate | 3 | client.rs 1, rfc6749.rs 2 |
| C, O, I, K | 0 | |

Category rule used here: a test running through a fake is F unless its target is a pure function (U) or it is covered elsewhere (D). The first inventory's 36 C rows split into H 24, G 9 and F 3; its K row (`a_caller_bound_listener_returns_the_redirect`) is F, its browser being a stub.

After, if the proposals below are taken: 70 unit tests in src/ (65 U, 5 P; the 66th U handed to io-http), 24 H tests placed per Q6, 9 G tests in one binary tests/logs.rs, the 4 F tests rewritten (2 by hand, 2 as integration), 3 deleted; tests/ then holds tests/logs.rs, the integration tests and live-provider-tests' suites.

## Classification

### tests/client.rs (13)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `params_carrying_a_secret_are_not_display` | U | Pure type probe. | src/client.rs tests |
| `basic_credentials_are_form_encoded` | U | Pure: `Oauth20Session::post` builds the header. | src/client.rs tests |
| `basic_credentials_keep_unreserved_characters` | U | Pure, same. | src/client.rs tests |
| `session_debug_hides_its_secrets` | U | Pure `Debug`. | src/client.rs tests |
| `no_error_message_repeats_its_source` | U | Pure `Display` and `source`. | src/client/error.rs tests |
| `exchanges_to_one_origin_share_a_connection` | D | Runs on the fake `NetScripted`. Connection reuse, the keep-alive probe and the profile per origin are io-http's layer; the credentials on each request are `Oauth20Session::post`, covered by the U tests above. | io-http tests/layer.rs `send_reuses_the_connection_of_its_origin`, `send_keeps_one_connection_per_origin_and_profile`, `reuse_probe_asks_a_zero_timeout` (to recheck after io-http's own change); delete |
| `a_registration_carries_no_client_credentials` | U | Runs on the fake net module; the command posts `oauth20_post(endpoint)` with the session's profile instead of `session.post`, a pure request build. | extract `Oauth20Session::register_post(&self, endpoint: &Url) -> HttpSendParams` (src/client.rs near line 408), assert no `Authorization` header, profile kept |
| `each_post_names_its_host_with_the_default_port` | U | Runs on the fake net module; the `Host` header is built by `oauth20_post` alone. | `oauth20_post` and `Oauth20Session::post` in src/client.rs, http and https endpoints |
| `commands_run_on_an_async_catalogue` | F | `app_async!` over `NetScripted` and `TimeScripted`: the `Oauth20RunAsync` futures are `Send` and run one refresh and one registration. A hand-written `RunAsync` runner would be a host loop of the test's own, a fake again. | Integration: an `app_async!` catalogue over real hosts against a real token and registration endpoint (gap G2), the `Send` bound asserted at compile time in that test; or a compile-time `Send` assertion alone in src/client.rs if no async host exists (Q3) |
| `each_device_poll_opens_a_fresh_connection` | F | The device wait command closes the session's connections before each poll (src/client.rs line 376, inside the command body's own pump loop); shown on the fake net module. | By hand once the command body is a coroutine of its own: `oauth20_device_access_token_await` command body extracted as an io-free coroutine over the `Net` and time vocabularies, driven by hand, pending on handle 0, then `Close(0)` before the second connect (Q1) |
| `an_interrupted_device_wait_ends_before_its_first_poll` | U | Fake time module; the coroutine part duplicates rfc8628 `token_await::an_interrupted_sleep_ends_the_poll`, what is left is the error mapping. | `From<Oauth20DeviceAccessTokenAwaitError> for Oauth20ClientError` gives `DeviceAccessTokenAwaitInterrupted` (src/client/error.rs) |
| `a_device_lifetime_beyond_the_clock_range_does_not_panic` | F | Fake time module reading `Duration::MAX - 1s`, a lifetime of `usize::MAX`: the wait must not overflow. | By hand: `oauth20_device_access_token_await` (src/rfc8628/token_await.rs) with the clock answered `Duration::MAX - 1s` (the `script_timed` driver given a start instant) |
| `http_send_error_tells_the_network_from_a_refusal` | U | Fake net module; sorts error values only, the network ones buildable as io-http's layer builds them (`Connect(Eof)`, `Net(Eof)`, `UrlUnsupportedScheme`). | `Oauth20ClientError::http_send_error` (src/client/error.rs) |

### tests/redirect.rs (10)

All run `oauth20_redirect_await_on` on a loopback listener, the test playing the browser by writing raw request bytes on a `TcpStream`: a hand-written peer, a fake under ruling 2. `a_silent_connection_is_dropped_after_the_read_timeout` waits 5 real seconds.

| Test | Cat | Reason | Target |
|---|---|---|---|
| `a_request_to_another_path_is_skipped` | U | Request-line filter | extract `oauth20_redirect_match(head: &[u8], redirect_uri: &Url, expected_state: Option<&Oauth20State>) -> Option<Url>` from src/client/redirect.rs |
| `a_request_without_code_or_error_is_skipped` | U | Same filter | `oauth20_redirect_match` |
| `a_request_that_is_not_a_get_is_skipped` | U | Same filter | `oauth20_redirect_match` |
| `a_target_outside_origin_form_is_skipped` | U | Same filter | `oauth20_redirect_match` |
| `a_request_line_over_the_cap_is_skipped` | U | 8 KiB with no line feed matches nothing | `oauth20_redirect_match` on `[b'A'; REDIRECT_LINE_MAX]` |
| `a_silent_connection_is_dropped_after_the_read_timeout` | P | Deadline of a stray connection (`REDIRECT_READ_TIMEOUT`, line 21) | extract `oauth20_redirect_read_left(elapsed: Duration) -> Option<Duration>`, `None` once 5 s are spent |
| `a_request_echoing_another_state_is_skipped` | U | State check | `oauth20_redirect_match` |
| `a_request_echoing_no_state_is_skipped` | U | State check | `oauth20_redirect_match` |
| `a_redirect_carrying_an_error_is_not_answered_as_a_success` | U | An `error` redirect matches, and the page answered says nothing of success | `oauth20_redirect_match`, and the answer page lifted into a constant |
| `a_caller_bound_listener_returns_the_redirect` | F | The only run of the std accept, read, answer and shutdown loop, against a stub browser. | Integration on the OS: the same listener, the browser played by a real HTTP client (curl from the devshell, or a real HTTP client crate as dev-dependency) following the redirect URL, the page it receives checked (Q2) |

### tests/rfc6749.rs (42)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `access_token_request::every_resource_is_its_own_body_pair` | U | Pure | src/rfc6749/access_token_request.rs tests |
| `auth_request::every_resource_is_its_own_parameter` | U | Pure | src/rfc6749/auth_request.rs tests |
| `auth_request::a_resource_extra_replaces_the_typed_resources` | U | Pure | same |
| `auth_response::a_response_naming_the_expected_issuer_returns_the_code` | U | Pure | src/rfc6749/auth_response.rs tests |
| `auth_response::a_response_naming_no_issuer_returns_the_code` | U | Pure | same |
| `auth_response::a_response_naming_another_issuer_is_refused` | U | Pure | same |
| `auth_response::an_issuer_is_not_checked_without_an_expected_one` | U | Pure | same |
| `issue_access_token::http_date_returns_epoch_seconds` | U | Pure | src/rfc6749/issue_access_token.rs tests |
| `issue_access_token::http_date_at_the_epoch_returns_zero` | U | Pure | same |
| `issue_access_token::http_date_before_the_epoch_returns_none` | U | Pure | same |
| `issue_access_token::http_date_in_year_zero_returns_none` | U | Pure | same |
| `issue_access_token::http_date_with_day_zero_returns_none` | U | Pure | same |
| `state::a_255_byte_state_holds_255_unreserved_bytes` | U | Pure | src/rfc6749/state.rs tests |
| `state::the_default_state_holds_32_unreserved_bytes` | U | Pure | same |
| `state::an_empty_state_does_not_deserialize` | U | Pure | same |
| `state::a_state_is_one_or_more_vschar_bytes` | U | Pure | same |
| `state::entropy_becomes_43_base64url_bytes` | U | Pure | same |
| `pkce::s256_challenge_matches_the_rfc_example` | U | Pure | src/rfc7636/pkce.rs tests |
| `pkce::a_verifier_shorter_than_43_bytes_is_refused` | U | Pure | same |
| `pkce::a_verifier_longer_than_128_bytes_is_refused` | U | Pure | same |
| `pkce::a_verifier_byte_outside_unreserved_is_refused` | U | Pure | same |
| `pkce::entropy_becomes_the_rfc_example_verifier` | U | Pure | same |
| `pkce::a_128_byte_verifier_holds_128_unreserved_bytes` | U | Pure | same |
| `pkce::verifier_sizes_clamp_to_43_and_128` | U | Pure | same |
| `pkce::the_default_verifier_holds_43_unreserved_bytes` | U | Pure | same |
| `access_token_request::a_number_lifetime_is_kept` | U | Through `script` only to reach the body parse | `Oauth20AccessTokenSuccessParams::try_from(&[u8])` (src/rfc6749/issue_access_token.rs) |
| `access_token_request::a_numeric_string_lifetime_is_accepted` | U | Same, `deserialize_expires_in` | same |
| `access_token_request::a_missing_token_type_defaults_to_bearer` | U | Same, `default_token_type` | same |
| `access_token_request::the_date_header_sets_the_issuance_instant` | H | `script`: a 200 carrying `Date` sets `issued_at` | coroutine `oauth20_access_token_request` (via src/send.rs `oauth20_token_send`) |
| `access_token_request::an_oauth_error_body_returns_its_code` | H | `script`: 400 `invalid_grant` becomes the error params | same |
| `access_token_request::an_error_status_without_oauth_body_returns_its_status` | H | `script`: 503 HTML ends with `Status` | same |
| `access_token_request::a_redirect_returns_its_target` | H | `script`: a 307 with a relative `Location` ends with `Redirect`, resolved | same |
| `access_token_request::a_redirect_shows_no_secret` | G | `logged` installs the capturing logger: `Display`, `Debug` and the trace line redact the URL | tests/logs.rs, by hand |
| `access_token_request::the_body_is_posted_as_a_form` | H | `script`: method, content type and body of the yielded request | same coroutine |
| `access_token_request::the_request_goes_on_the_wire_as_a_form_post` | D | The yielded request is covered by `the_body_is_posted_as_a_form`; its HTTP/1.1 bytes are io-http's serializer | io-http tests/messages.rs `http11_request::*`; delete |
| `access_token_request::a_lost_exchange_fails_with_its_network_error` | H | `script`: `HttpSendError::Net(Eof)` ends with `SendHttpRequest(Net(_))`, asked once | same coroutine |
| `access_token_request::a_header_value_holding_a_line_break_fails_before_any_write` | D | `layer` (io-http's real layer over a pump that refuses any network request); header validation is io-http's, checked before any connect | io-http tests/rfc9112.rs `err_on_header_value_with_line_break_or_nul` (to recheck after io-http's change); delete |
| `access_token_request::debug_hides_the_request_body` | U | `HttpRequest`'s `Debug` printing the body length only is io-http's behaviour, pinned by no io-http test | io-http src/rfc9110/request.rs tests (Q4) |
| `client_credentials::an_error_status_without_oauth_body_returns_its_status` | H | `script`: 503, the coroutine's `Oauth20SendError::status` mapping | `oauth20_client_credentials_request` |
| `client_credentials::a_redirect_shows_no_secret` | G | `logged`; redaction in its own trace line (src/rfc6749/client_credentials.rs line 201) | tests/logs.rs |
| `refresh_access_token::an_error_status_without_oauth_body_returns_its_status` | H | `script`: 503 | `oauth20_access_token_refresh` |
| `refresh_access_token::a_redirect_shows_no_secret` | G | `logged` | tests/logs.rs |

### tests/rfc7009.rs (5)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `revoke::params_send_the_hint_and_client_id` | U | Pure | src/rfc7009/revoke.rs tests |
| `revoke::ok_status_revokes` | H | `script`: a 200 with an empty body is success (RFC 7009 section 2.2) | `oauth20_token_revoke` |
| `revoke::error_body_returns_its_code` | H | `script`: 400 `unsupported_token_type` | same |
| `revoke::unavailable_without_body_returns_its_status` | H | `script`: 503 | same |
| `revoke::a_redirect_shows_no_secret` | G | `logged` | tests/logs.rs |

### tests/rfc7523.rs (13)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `assertion::assertion_signs_header_claims_and_verifiable_signature` | U | Pure | src/rfc7523/assertion.rs tests |
| `assertion::assertion_without_x5t_omits_the_header_param` | U | Pure | same |
| `assertion::tampered_payload_fails_verification` | U | Pure | same |
| `assertion::missing_exp_claim_is_rejected` | U | Pure | same |
| `assertion::x5t_thumbprint_matches_known_digest` | U | Pure | same |
| `auth_grant::an_error_status_without_oauth_body_returns_its_status` | H | `script`: 503 | `oauth20_jwt_bearer_grant_request` |
| `auth_grant::a_redirect_shows_no_secret` | G | `logged` | tests/logs.rs |
| `auth_grant::params_serialize_to_form_body` | U | Pure | src/rfc7523/auth_grant.rs tests |
| `auth_grant::params_serialize_without_empty_scope` | U | Pure | same |
| `client_auth::an_error_status_without_oauth_body_returns_its_status` | H | `script`: 503 | `oauth20_jwt_bearer_client_credentials_request` |
| `client_auth::a_redirect_shows_no_secret` | G | `logged` | tests/logs.rs |
| `client_auth::params_serialize_to_form_body` | U | Pure | src/rfc7523/client_auth.rs tests |
| `client_auth::params_serialize_without_empty_fields` | U | Pure | same |

### tests/rfc7591.rs (6)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `register::an_error_status_without_oauth_body_returns_its_status` | H | `script`: 503 | `oauth20_client_register` |
| `register::a_redirect_shows_no_secret` | G | `logged` | tests/logs.rs |
| `register::params_are_posted_as_json` | H | `script`: JSON body, `Content-Type` and `Accept`, then a 201 parsed | `oauth20_client_register` |
| `register::params_serialize_without_empty_fields` | U | Pure | src/rfc7591/register.rs tests |
| `register::responses_parse_both_outcomes` | U | Pure | same |
| `source::client_sources_order_by_preference` | U | Pure | src/rfc7591/source.rs tests |

### tests/rfc8628.rs (22)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `auth::an_error_status_without_oauth_body_returns_its_status` | H | `script`: 503 | `oauth20_device_auth_request` |
| `auth::a_redirect_shows_no_secret` | G | `logged` | tests/logs.rs |
| `auth::a_lifetime_and_interval_in_range_are_kept` | U | Pure | src/rfc8628/auth.rs tests |
| `auth::a_lifetime_and_interval_out_of_range_are_capped` | U | Pure | same |
| `auth::a_zero_interval_waits_one_second` | U | Pure | same |
| `token::an_error_status_without_oauth_body_returns_its_status` | H | `script` (via `poll`): 503 | `oauth20_device_access_token_request` |
| `token::a_redirect_shows_no_secret` | G | `logged` | tests/logs.rs |
| `token::a_pending_authorization_polls_again_at_the_same_pace` | U | Runs the coroutine only to get the error params | `Oauth20AccessTokenErrorParams::try_from` then `device_poll_interval` (src/rfc8628/token.rs) |
| `token::a_slow_down_raises_the_interval_by_five_seconds` | U | Same | same |
| `token::a_slow_down_at_the_largest_interval_does_not_panic` | U | Same | same |
| `token::a_denied_authorization_stops_the_polling` | U | Same | same |
| `token_await::a_pending_authorization_polls_again_until_the_token_comes` | H | `script_timed`: pending then token, two sleeps of the interval | `oauth20_device_access_token_await` |
| `token_await::a_slow_down_adds_five_seconds_to_the_next_sleep` | H | `script_timed`: the wait applies `device_poll_interval` | same |
| `token_await::an_expired_device_code_ends_the_poll_without_sleeping_past_its_lifetime` | H | `script_timed`: the last sleep cut to the lifetime left, then `DeviceCodeExpired` | same |
| `token_await::a_network_failure_doubles_the_next_sleep_and_polls_again` | P | Retry and backoff of a lost poll | extract `oauth20_device_poll_backoff(interval: Duration) -> Duration` (`BACKOFF_MAX`, line 82) |
| `token_await::repeated_network_failures_stop_doubling_at_one_minute` | P | Backoff cap | `oauth20_device_poll_backoff` |
| `token_await::a_network_failure_never_lowers_an_interval_past_one_minute` | P | Backoff never lowers an interval above the cap | `oauth20_device_poll_backoff` |
| `token_await::network_failures_until_the_lifetime_end_with_an_expired_device_code` | H | `script_timed`: backoff meets the lifetime, the sleep cut, then `DeviceCodeExpired`; the one coroutine test showing a lost poll is polled again | same coroutine |
| `token_await::an_interrupted_sleep_ends_the_poll` | H | `script_timed`: a sleep answered `TimeInterrupted` ends with `Interrupted` | same |
| `token_await::an_interrupted_exchange_ends_the_poll` | P | Which send errors retry and which end the wait (lines 190 to 196) | extract `oauth20_device_poll_retries(err: &HttpSendError) -> bool`: interrupted or refused ends, any other network loss retries |
| `token_await::a_refusal_ends_the_poll` | H | `script_timed`: a refused request and a 503 end the wait after one sleep | same coroutine |
| `token_await::a_denied_authorization_ends_the_poll` | H | `script_timed`: `access_denied` comes back as error params | same coroutine |

### The G tests

The nine `a_redirect_shows_no_secret` tests each pin their own coroutine: each coroutine logs its request URL at its own site through `HttpUrlLog` (src/rfc6749/access_token_request.rs, client_credentials.rs, refresh_access_token.rs, src/rfc7009/revoke.rs, src/rfc7523/auth_grant.rs, client_auth.rs, src/rfc7591/register.rs, src/rfc8628/auth.rs, token.rs) and builds its own `Redirect` error. They already drive by hand (`script` inside `logged`); what is wrong is sharing five binaries with other tests. Target: one binary tests/logs.rs holding the nine, nothing else, with its own copy of `script` and the redaction helpers. Its `Display` and `Debug` halves could become U tests of each error, leaving only the log line to tests/logs.rs (Q5).

## Test-only code

### In production files (src/)

| File | Lines | Count | What | Removing it needs |
|---|---|---|---|---|
| src/lib.rs | 186 to 187 | 2 | `#[cfg(any(test, feature = "std"))] extern crate std;`: the `test` arm links std into a `no_std` build for tests only | `#[cfg(feature = "std")]`; a test module needing std under `--no-default-features` declares `extern crate std;` itself (Q6 of the first inventory, kept as Q7) |

No other seam: no `#[cfg(test)]` item, fake, test-only constructor or `#[doc(hidden)]` item. The extractions above (P and four U targets: `oauth20_redirect_match`, the answer page constant, `register_post`, and for Q1 the device wait command body) lift a decision already inline into a named function without changing behaviour.

### In tests/: hand driver (not a fake)

| File | Lines | Count | What |
|---|---|---|---|
| tests/scripted/mod.rs | 47 to 65, 72 to 108, 125 to 316 | about 250 | `IO`, `TIMED_IO`, the `Timed` vocabulary, `Run`, `TimedRun`, `post`, the reply builders (`send`, `ok`, `fail`, `send_with`, `response`, `wire`, `name`, `kind`), `script` (lines 135 to 183, 49 lines), `script_timed` (lines 246 to 301, 56 lines), `layer` (lines 303 to 316, 14 lines). Used by the 24 H, 9 G, 3 P of token_await and the U tests reaching a parse through a coroutine |
| tests/scripted/mod.rs | 53 to 57, 66 to 70, 110 to 123, 318 to 355 | about 62 | The G helpers: `SECRET_URL`, `SECRETS`, `LINES`, `Capture`, `secret_redirect`, `assert_redirect_redacted`, `logged`. They go with the G tests to tests/logs.rs |

### In tests/: fakes (to remove)

| File | Lines | Count | What | Removing it needs |
|---|---|---|---|---|
| tests/scripted/net.rs | 1 to 156 | 156 | `NetScripted`, a net module of the test catalogues checking each stream request against a `Step` | The 3 F tests of client.rs rewritten, the D and U ones moved |
| tests/scripted/time.rs | 1 to 69 | 69 | `TimeScripted`, a time module whose clock moves by the sleeps asked | Same |
| tests/scripted/mod.rs | 19 to 20 | 2 | `pub mod net; pub mod time;` | Same |
| tests/client.rs | 61 to 73, 106 to 115 | 23 | The `blocking` and `futures` catalogues over the two fakes, `block_on` | Same |
| tests/redirect.rs | 20 to 49, and the stream writes in the last two tests | about 45 | The stub browser: `await_redirect_after` and the raw `TcpStream` writes | U extraction of the filter, the listener test rewritten with a real HTTP client |

## Integration gaps (ruling 8)

- G1, every grant against the real providers: the live-provider-tests suites (Google: code exchange rejection, refresh, JWT bearer, device auth, revoke; Microsoft: device auth then pending, client credentials, JWT client assertion; Fastmail: RFC 7591 registration, code exchange, refresh and revoke rejections). Nothing runs them yet; the `anonymous::` tier needs no secret.
- G2, the commands on real hosts: `Oauth20Run` on an `app!` catalogue of io-net-std and io-time-std, and `Oauth20RunAsync` on an async one, against a real token endpoint (G1's anonymous tier or a container, G4). Nothing runs the commands on a real host today; `commands_run_on_an_async_catalogue` would become this test.
- G3, the redirect listener with a real browser-side client: covered by the F rewrite of `a_caller_bound_listener_returns_the_redirect`.
- G4, a local OAuth server container. The family's list (Stalwart, Radicale, maddy, 3proxy) has one candidate: Stalwart ships an OAuth authorization server (code and device grants, refresh); whether it implements RFC 7591 registration and RFC 7009 revocation is to check. It would cover the device wait's poll cadence and fresh connection against a real server, without an account (Q8).

## Questions for the owner

- Q6 (family, open): the 24 H tests move to src/ (the `script` and `script_timed` drivers copied per test module, or kept once per crate) or stay in tests/. Not decided here.
- Q1: the device wait command. Its body (src/client.rs lines 352 to 390) runs its own pump inside `run_traits!` and closes the session's connections before each send. Testing that by hand needs the body extracted as an io-free coroutine over the `Net` and time vocabularies; the alternative is covering it only against a real server (G4 or G1). io-vdir has the same question for its writing commands.
- Q2: the redirect listener test (F). Rewrite it with curl from the devshell, or with a real HTTP client crate as dev-dependency (io-http over io-net-std would pull io-oauth's own stack twice)? The 5-second read timeout then needs no real wait, being P.
- Q3: `commands_run_on_an_async_catalogue`. Is there a real async net host in the family to run `Oauth20RunAsync` on (G2)? If not, keep only a compile-time `Send` assertion in src/client.rs, written without a fake module.
- Q4: `debug_hides_the_request_body` belongs to io-http (`HttpRequest`'s `Debug`). Hand it to io-http's own inventory, or keep an io-oauth U test that the params' body never reaches a `Debug`?
- Q5: the nine G tests. Keep them whole in tests/logs.rs, or split each: `Display` and `Debug` of the `Redirect` error as U tests in src/, only the log line in tests/logs.rs?
- Q7: the `test` arm of `extern crate std` in src/lib.rs: drop it as proposed, or keep it as the usual no_std idiom?
- Q8: add Stalwart's OAuth server as the family's OAuth container (G4), or rely on the provider accounts alone (G1)?

## Out of scope

- The live suites themselves: change live-provider-tests.
- io-http's own reclassification (its layer and serializer tests named as covering tests above move in io-http's change of the same name).

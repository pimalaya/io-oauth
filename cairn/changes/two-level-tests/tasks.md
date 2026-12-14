---
cairn: tasks
change: two-level-tests
---

# Tasks

- [ ] Owner rulings: family Q6 answered by ruling 10 (H tests stay in tests/ on one shared driver); Q1 (device wait command body), Q2 (real client for the redirect listener), Q3 (async commands), Q4 (io-http `Debug` test), Q5 (G tests split), Q7 (`extern crate std` arm), Q8 (Stalwart OAuth container) of proposal.md still open
- [x] delta.md: spec/testing.md requirements "Public-API tests live in tests/" and "The scripted host" MODIFIED into "Coroutines driven by hand in tests/", "Commands run on scripted catalogues" REMOVED; ADDED "Unit tests live in src/", "Log-capturing tests run alone", "No module stands in for a host"; folded into spec/testing.md
- [x] Record the test count per binary before the work (111 in 7 binaries, 0 in src/), with all features, the defaults and `--no-default-features`
- [x] U, already pure (46 rows): moved into the test module of the file each tests, naming `UNRESERVED` and the assertion's `base64url` again (`OAUTH20_FORM` stays restated in tests/rfc6749.rs, whose form test is H)
- [x] Extract the pure functions, no behaviour change: `oauth20_redirect_match`, the answer page constant `REDIRECT_PAGE`, `oauth20_redirect_read_left` (src/client/redirect.rs), `oauth20_device_poll_backoff` and `oauth20_device_poll_retries` (src/rfc8628/token_await.rs), `Oauth20Session::register_post` (src/client.rs, private)
- [x] U rewrites (19 rows; `debug_hides_the_request_body` left for Q4): token body parsing, `device_poll_interval` on parsed params, `oauth20_post` and `Oauth20Session::post`, `register_post`, `Oauth20ClientError::http_send_error` and the interrupted-wait mapping, the redirect filter and page
- [x] P (5): `oauth20_device_poll_backoff` (doubling, cap at one minute, never lowering), `oauth20_device_poll_retries` (interrupted and refused end, loss retries), `oauth20_redirect_read_left` (5 s budget)
- [x] G (9): one binary tests/logs.rs holding the nine redirect tests whole (renamed after their exchange) and nothing else, with `logged`, `assert_redirect_redacted` and `secret_redirect`, on the shared driver
- [ ] Q5: split each G test into `Display` and `Debug` unit tests and the log line, if ruled
- [x] Per Q6 (ruling 10): the 24 H tests stay in tests/ on tests/scripted/mod.rs, hand-driver part only (`layer`, `Run::wire` and the G helpers gone, `pub mod net; pub mod time;` gone)
- [x] F `a_device_lifetime_beyond_the_clock_range_does_not_panic`: by hand on `oauth20_device_access_token_await`, `script_timed` given a start instant
- [ ] F `each_device_poll_opens_a_fresh_connection` per Q1, `commands_run_on_an_async_catalogue` per Q3, `a_caller_bound_listener_returns_the_redirect` per Q2: kept as they are; tests/scripted/net.rs and tests/scripted/time.rs compiled into tests/client.rs alone, through `#[path]`, until then
- [x] D (3): deleted `exchanges_to_one_origin_share_a_connection`, `the_request_goes_on_the_wire_as_a_form_post`, `a_header_value_holding_a_line_break_fails_before_any_write`, the io-http covers checked in its working tree (see D covers)
- [ ] Hand `debug_hides_the_request_body` to io-http's inventory (or keep it as ruled in Q4)
- [ ] Delete the fakes left (tests/scripted/net.rs, tests/scripted/time.rs, the catalogues and `block_on` of tests/client.rs, the raw-write browser of tests/redirect.rs) once Q1, Q2 and Q3 are carried out
- [ ] src/lib.rs: `extern crate std` on `feature = "std"` only (if ruled in Q7)
- [ ] Integration gaps: G1 through live-provider-tests (no live suite or CI job exists yet, nothing written), G2 the commands on real hosts (needs a real token endpoint: G1 or G4), G3 with Q2, G4 a Stalwart OAuth container if ruled in Q8
- [x] Inline paths: `io_free::app!` and `io_free::run_traits!` imported (src/client.rs, examples, README, CHANGELOG), `env_logger::init` in the examples, `std::thread_local!` in tests/logs.rs
- [x] Gate: `cargo fmt --check`, clippy `--all-targets -D warnings` with all, default, none, `client`, `std`, `jwt-bearer`; tests with the same sets; rustdoc `-D warnings`; `cargo deny check`; counts per binary in the log
- [x] Log cairn/log/2026-12-14-two-level-tests.md
- [ ] Once the owner rows are carried out: set `status: landed`, archive

## D covers

- tests/client.rs `exchanges_to_one_origin_share_a_connection`: io-http src/layer.rs `take_idle_lends_the_connection_of_its_origin_only`, `probe_verdict_finds_alive_only_what_is_silent`, `origin_tells_scheme_host_port_and_profile_apart`; io-http tests/layer.rs `reuse_probe_asks_a_zero_timeout`
- tests/rfc6749.rs `access_token_request::the_request_goes_on_the_wire_as_a_form_post`: io-http src/rfc9112/request.rs `mod tests` (`host_generated_from_url` and the other request-head tests, moved there from tests/messages.rs `http11_request` by io-http's own change, uncommitted on 2026-12-14)
- tests/rfc6749.rs `access_token_request::a_header_value_holding_a_line_break_fails_before_any_write`: io-http tests/rfc9112.rs `err_on_header_value_with_line_break_or_nul`

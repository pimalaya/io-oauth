---
cairn: spec
capability: testing
status: current
---

# Testing

Where the tests of the crate live and what they run on (GUIDELINES tests-002).

### Requirement: Unit tests live in src/
A test of a pure function, a parse, a serialisation, an error's message or a decision of a host or a session SHALL live in the `#[cfg(test)] mod tests` closing the file of the item it tests, with the feature gates of that item, and touch no network. A failure policy SHALL be a pure decision a unit test covers: the device wait's retry and backoff (`oauth20_device_poll_retries`, `oauth20_device_poll_backoff`), the redirect listener's filter and read budget (`oauth20_redirect_match`, `oauth20_redirect_read_left`), the registration's request (`Oauth20Session::register_post`). A test checking an alphabet a private item holds names that item.

#### Scenario: A redirect filter test
- WHEN a test checks that a stray request to the listener is skipped
- THEN it lives in src/client/redirect.rs and calls `oauth20_redirect_match` on the request bytes, with no socket

### Requirement: Coroutines driven by hand in tests/
A test driving a public coroutine of the crate SHALL live in tests/, in the binary of its RFC (tests/rfc6749.rs, tests/rfc7009.rs, tests/rfc7523.rs, tests/rfc7591.rs, tests/rfc8628.rs), on the one hand driver of the crate, tests/scripted/mod.rs: `script` resumes the coroutine over io-http's `Http` vocabulary and answers each request with the next canned reply of its kind, keeping what was asked; `script_timed` does the same over a vocabulary asking the time too, on a clock starting where the test says and moving by the sleeps asked alone. The driver holds no socket, no host and no catalogue.

#### Scenario: A device wait test
- WHEN a test waits for a device access token
- THEN it drives `oauth20_device_access_token_await` with `script_timed`, no second is slept, and the sleeps asked are kept for the test to check

### Requirement: Log-capturing tests run alone
The tests installing a capturing `log::set_logger` (each exchange's redirect showing no secret) SHALL live alone in tests/logs.rs, driving each coroutine by hand with `script`.

### Requirement: No module stands in for a host
No test SHALL run a catalogue whose module is written for the tests, nor a hand-written peer on a socket. Until owner questions Q1 and Q3 of the two-level-tests change are ruled, tests/client.rs keeps `each_device_poll_opens_a_fresh_connection` and `commands_run_on_an_async_catalogue` on the scripted net and time modules of tests/scripted/net.rs and tests/scripted/time.rs; until Q2 is ruled, tests/redirect.rs keeps `a_caller_bound_listener_returns_the_redirect` with the browser played by raw writes on a loopback socket. The examples run on the modules of io-net-std, io-env-std and io-time-std, dev-dependencies.

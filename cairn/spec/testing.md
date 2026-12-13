---
cairn: spec
capability: testing
status: current
---

# Testing

Where the tests of the crate live, and the host that runs its coroutines with no socket.

### Requirement: Public-API tests live in tests/
src/ SHALL hold only unit tests of private items; a test going through the public API SHALL live in tests/, grouped into a few topical files (tests/client.rs, tests/redirect.rs, tests/rfc6749.rs with RFC 7636, tests/rfc7009.rs, tests/rfc7523.rs, tests/rfc7591.rs, tests/rfc8628.rs), one inline module per source module. No API SHALL be widened for a test: a test checking an alphabet or a content type a private item holds states the expected value itself.

#### Scenario: A scripted exchange test
- WHEN a test runs a coroutine of the crate against canned replies
- THEN it lives in tests/ and runs on the scripted host of tests/scripted/

### Requirement: The scripted host
The scripted host SHALL live in tests/scripted/mod.rs, shared by the test binaries that run coroutines: `script` answers each request over io-http's `Http` vocabulary with the next canned reply of its kind and keeps what was asked, `script_timed` does the same over a vocabulary asking the time too, on a clock no test waits on, `layer` runs a coroutine through io-http's layer over a host answering no network request, and `logged` and `assert_redirect_redacted` check that a redirect shows no secret.

### Requirement: Commands run on scripted catalogues
A test of the commands SHALL run them on an `app!` or `app_async!` catalogue of scripted modules, never a real server: tests/scripted/net.rs checks each network request against the next step and answers it as the step says, matching the network requests with a fallback arm so that a request io-net adds fails as unexpected; tests/scripted/time.rs answers a clock moving by the sleeps asked alone and may interrupt one. Only the redirect listener runs on local sockets (tests/redirect.rs). The examples run on the modules of io-net-std, io-env-std and io-time-std, dev-dependencies.

#### Scenario: A device wait in a test
- GIVEN a catalogue of the scripted net and time modules
- WHEN a test waits for a device access token through it
- THEN no second is slept, and the sleeps asked are kept for the test to check

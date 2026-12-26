---
cairn: tasks
change: device-poll-coroutine
---

# Tasks

- [x] src/script.rs: `Timed` vocabulary, `TIMED_IO`, `TimedRun` and `script_timed` (virtual clock, sleeps recorded, one sleep interrupted on demand)
- [x] Tests of src/rfc8628/token_await.rs written first and run against a port of the old std loop (a network failure ending the wait, a sleep never interrupted): the six tests of kept behaviour passed (pending then token, `slow_down`, expiry, a refusal, an interrupted exchange, a denied authorization), the five of added behaviour failed (a network failure then the token, the cap at one minute, an interval never lowered, failures until the lifetime, an interrupted sleep)
- [x] `oauth20_device_access_token_await`, `Oauth20DeviceAccessTokenAwaitParams`, `Oauth20DeviceAccessTokenAwaitError` in src/rfc8628/token_await.rs: the eleven tests pass
- [x] `Oauth20ClientStd::device_access_token_await` on the coroutine, over the private `Oauth20StdAwait` vocabulary; `Oauth20ClientStd::time`; `Oauth20ClientError::DeviceAccessTokenAwaitInterrupted` and the conversion of the wait's error; `pimalaya-stream/time` under `std`
- [x] Test `an_interrupted_device_wait_ends_before_its_first_poll` (src/client.rs); the two interruption errors added to `no_error_message_repeats_its_source`
- [x] Docs: the headers of src/lib.rs, src/client.rs and src/rfc8628/token.rs, the doc of `device_access_token_request`
- [x] Spec folded (device-grant, coroutines, client, packaging), log written, CHANGELOG updated
- [x] Gate: `cargo fmt`, clippy on all targets with warnings denied (all features, default, `client` alone, no feature), tests for the same feature sets, `cargo build --no-default-features`

---
cairn: log
change: read-buffer-none
landed: 2026-12-07
---

# The pumps hold no read buffer

A cleanup from the coroutine-v2 audit of 2026-12-06. No vocabulary this crate pumps has a read request: io-http's `Http`, and the two holding `HttpSend`, `TimeNow` and `TimeSleep` (`Oauth20StdAwait` of the std client, `Timed` of the scripted host). Each pump was still given a `ReadBuffer::new(1, 1)` no byte ever reached. io-free has `buffer::ReadBufferNone` for such a pump since 840cad1, which allocates nothing: `Oauth20ClientStd::device_access_token_await` and the test client of src/client.rs, the example of src/lib.rs and the two scripted hosts of src/script.rs now run over `ReadBufferNone::default()`. `layer` in src/script.rs pumps the network requests and keeps its buffers. Cargo.lock takes io-free 840cad1 for the type.

Capabilities moved: none. No behaviour changed, so no test was added: `cargo test --all-features` passes as it did, and `cargo build --no-default-features` stays clean.

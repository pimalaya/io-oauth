---
cairn: log
change: device-poll-coroutine
landed: 2026-12-06
---

# Device polling as a coroutine

The coroutine-v2 audit of 2026-12-06 found the device polling loop of `Oauth20ClientStd::device_access_token_await` sleeping with `thread::sleep`, on the std client alone, and ending at the first network failure of a poll, against the family ruling of the same day that put it on pimalaya-stream's `TimeHost`. The loop is now a coroutine, `rfc8628::token_await::oauth20_device_access_token_await`, bound by `Yields<HttpSend>` and io-free's `TimeIo`: it asks its host the clock and the sleeps, and holds none.

What it kept: the bounded interval and lifetime of `Oauth20DeviceAuthSuccessParams`, `slow_down` through `device_poll_interval`, no sleep past the lifetime, `DeviceCodeExpired` past it. What it gained: a sleep the host interrupts ends the wait with `Interrupted`, and a poll lost to the network doubles the interval, capped at one minute and never lowered, the polling going on until the lifetime (RFC 8628 section 3.5). An exchange the host interrupted ends the wait with the poll's error: io-http's `http_send_error` reads `NetError::Interrupted` as a network failure, which a wait must not poll again after.

The std client runs it in a pump of its own, over a private vocabulary of `HttpSend`, `TimeNow` and `TimeSleep`. The exchange goes to its `HttpClientStd` through `run`, after `close_connections`, so each poll still opens a fresh connection: the pump sits in the client's method, not in a layer inside `HttpClientStd::run`, which would have held the HTTP client borrowed across the whole wait and left the probe of io-http's layer as the only guard. The time requests go to a `TimeHost`, the new public `time` field, interruptible when the application sets one built with `TimeHost::interruptible`. `std` pulls pimalaya-stream's `time` feature, no new crate.

The trait pair kept its shape. It runs over io-http's `Http` vocabulary, which holds no time request, so the wait is no default method: an application host pumps the coroutine over its own vocabulary, answering `TimeNow` and `TimeSleep` beside `HttpSend`. `Oauth20ClientError` converts the wait's error, the interruption being the new `DeviceAccessTokenAwaitInterrupted`.

The tests came first, on a scripted host whose clock moves by the sleeps asked alone (`script_timed` in src/script.rs), and ran against a port of the old loop: the six tests of kept behaviour passed, the five of added behaviour failed, then passed on the new loop.

Capabilities moved: device-grant gained "The wait is a coroutine", "A lost poll slows the polling down" and "An interruption ends the wait", and reworded "One poll per coroutine". coroutines reworded "One exchange per coroutine", "Clock-free" and "An error message says its own level once". client reworded "Device polling loop", "Fresh connection per poll", "Clock and sleep confined here" and "A network failure is told from a refusal", and gained "An application host answers the time". packaging names the `time` feature of pimalaya-stream in "Feature layering".

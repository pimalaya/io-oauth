---
cairn: change
id: device-poll-coroutine
status: landed
created: 2026-12-06
---

# Device polling as a coroutine

## Why

The coroutine-v2 audit of 2026-12-06 found that `Oauth20ClientStd::device_access_token_await` polled the token endpoint of the device flow (RFC 8628) in a loop of its own, sleeping with `thread::sleep`. The wait could not be interrupted, it existed on the std client alone, so an application host had no twin and wrote the loop again, and one network failure of one attempt ended the whole wait (the `?` on the poll). The family ruling of 2026-12-06 (item 12 of io-free's family-alignment change) put io-oauth's polling on pimalaya-stream's `TimeHost`; the code had not followed.

## What

- A new coroutine, `rfc8628::token_await::oauth20_device_access_token_await`, bound by `Yields<HttpSend>` and io-free's `TimeIo`: the loop over the one poll of `rfc8628::token`, on its host's clock (`TimeNow`) and sleeps (`TimeSleep`), with `Oauth20DeviceAccessTokenAwaitParams` (the client id, the device authorization response) and `Oauth20DeviceAccessTokenAwaitError` (`Request`, `DeviceCodeExpired`, `Interrupted`).
- Kept from the std loop: the interval and the lifetime come bounded from `Oauth20DeviceAuthSuccessParams`, `slow_down` goes through `device_poll_interval`, no sleep outlasts the lifetime, the wait ends with `DeviceCodeExpired` past it.
- Added: a sleep the host interrupts ends the wait with `Interrupted`. A network failure of one poll, told from a refusal by io-http's `http_send_error`, doubles the interval, capped at one minute and never lowered, and the polling goes on until the lifetime (RFC 8628 section 3.5 asks a client to reduce its polling frequency on a connection timeout and recommends an exponential backoff). An exchange the host interrupted (`NetError::Interrupted`) is no network failure: it ends the wait with the poll's error, as io-free asks of an interruption.
- `Oauth20ClientStd::device_access_token_await` runs the coroutine over a private vocabulary (`HttpSend`, `TimeNow`, `TimeSleep`), in a pump of its own: the exchange is answered by its `HttpClientStd`, its connections closed first as before, the time requests by a `TimeHost`, the new public `time` field. `std` pulls pimalaya-stream's `time` feature.
- `Oauth20ClientError` converts the wait's error: `Request` to `DeviceAccessTokenRequest`, `DeviceCodeExpired` to `DeviceCodeExpired`, `Interrupted` to the new `DeviceAccessTokenAwaitInterrupted`.
- src/script.rs gains `script_timed`, a scripted host over `HttpSend` and the time requests whose clock moves by the sleeps asked alone, with one sleep it can interrupt.

## Left alone

The trait pair keeps its shape: `Oauth20Client` and `Oauth20ClientAsync` stay over io-http's `Http` vocabulary, which holds no time request, so the wait is no default method of theirs. An application host pumps the coroutine over its own vocabulary.

The backoff is kept once raised, as a `slow_down` raise is: the RFC says nothing of lowering it, and a network that failed once is polled more gently until the end.

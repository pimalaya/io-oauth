---
cairn: spec
capability: device-grant
status: current
---

# Device authorization grant

The RFC 8628 flow for inputs-constrained clients: the client asks for a device and user code pair, shows the user code and verification URI to the end user, then polls the token endpoint until the user is done.

### Requirement: Device authorization request
The crate SHALL request a device and user code pair from the device authorization endpoint with the client id and the requested scope, form-urlencoded.

### Requirement: Device authorization response
The response SHALL carry the device code, the user code, the verification URI, the codes lifetime and the minimum polling interval, defaulting to 5 seconds when the server sends none. The complete verification URI carrying the user code SHALL be optional, Microsoft Entra sending none.

### Requirement: Bounded lifetime and interval
The device authorization response SHALL expose, next to the two numbers the server sent, the codes lifetime capped at one hour and the polling interval kept between 1 and 60 seconds, both as durations and without reading a clock. A caller that polls by itself SHALL thereby get the same bounds as the wait coroutine.

#### Scenario: Server sends an absurd interval
- GIVEN a device authorization response whose `interval` is 4000000000
- WHEN the caller asks for the polling interval
- THEN it gets 60 seconds

### Requirement: One poll per coroutine
The token poll coroutine SHALL perform exactly one poll of the token endpoint with the device code. A caller polling by itself waits the interval and builds a fresh coroutine for the next attempt, usually over a fresh connection; the wait coroutine does both (see "The wait is a coroutine").

### Requirement: Pending is not a failure
A pending authorization SHALL surface as a successful exchange whose error code is `authorization_pending` or `slow_down`, not as a coroutine error, so the caller reads the code and decides whether to keep polling.

#### Scenario: Server asks for a slower pace
- GIVEN a caller polling at the advertised interval
- WHEN a poll answers `slow_down`
- THEN the caller raises its interval by 5 seconds and keeps polling

### Requirement: When to poll next
`Oauth20AccessTokenErrorParams::device_poll_interval` SHALL give the wait before the next device poll from the answer to a poll and the current interval: the interval on `authorization_pending`, the interval raised by 5 seconds on `slow_down`, saturating, and none on any other code, which ends the flow. It SHALL read no clock.

#### Scenario: Server asks for a slower pace
- GIVEN a caller polling every 5 seconds
- WHEN a poll answers `slow_down`
- THEN the next poll waits 10 seconds

### Requirement: The wait is a coroutine
`oauth20_device_access_token_await` (`rfc8628::token_await`) SHALL poll the token endpoint to the end of the flow, bound by `Yields<HttpSend>` and io-time's `TimeIo`, with no clock of its own: it reads its host's clock (`TimeNow`) and sleeps through it (`TimeSleep`). It SHALL take the client id and the device authorization response, whose bounded lifetime and polling interval it follows: it sleeps the interval before each poll, raises it as `device_poll_interval` says, keeps polling while the answer is `authorization_pending` or `slow_down`, and returns the token or the error params of any other answer. No sleep SHALL outlast the time left on the lifetime, past which the wait SHALL end with `Oauth20DeviceAccessTokenAwaitError::DeviceCodeExpired`. No number the server chose SHALL reach arithmetic that can panic.

#### Scenario: Pending, then the token
- GIVEN a device code polled every 5 seconds, a first poll answered `authorization_pending` and a second the token
- WHEN the wait runs
- THEN it sleeps 5 seconds twice, polls twice and returns the token

#### Scenario: The code expires
- GIVEN a device code living 12 seconds, polled every 5 seconds and always pending
- WHEN the wait runs
- THEN it sleeps 5, 5 and 2 seconds, and ends with `DeviceCodeExpired` without a third poll

### Requirement: A lost poll slows the polling down
A poll failing with a network failure, as io-http's `http_send_error` tells one from a refusal (the connection could not be opened, was lost, or the response could not be read), SHALL NOT end the wait: the interval SHALL double, capped at one minute and never lowered, and the polling SHALL go on until the lifetime (RFC 8628 section 3.5). A request refused before it was sent, an error status without an OAuth error body, a redirect and a response that does not parse SHALL end the wait with the poll's error, `Oauth20DeviceAccessTokenAwaitError::Request`.

#### Scenario: One poll lost
- GIVEN a device code polled every 5 seconds, a first poll lost with the connection and a second answered the token
- WHEN the wait runs
- THEN it sleeps 5 then 10 seconds and returns the token

#### Scenario: The network stays down
- GIVEN a device code polled every 5 seconds whose polls all fail with a network failure
- WHEN the wait runs
- THEN it sleeps 5, 10, 20, 40, then 60 seconds at a time, the last sleep cut to the time left, and ends with `DeviceCodeExpired`

### Requirement: An interruption ends the wait
A sleep the host interrupts (`TimeInterrupted`) SHALL end the wait with `Oauth20DeviceAccessTokenAwaitError::Interrupted`, whose source it is. An exchange the host interrupts (`NetError::Interrupted`) SHALL end it with the poll's error, never read as a network failure worth another poll.

#### Scenario: The application stops the wait
- GIVEN a wait whose first poll was answered `authorization_pending`
- WHEN the host answers the next sleep `TimeInterrupted`
- THEN the wait ends with `Interrupted` and no second poll is asked

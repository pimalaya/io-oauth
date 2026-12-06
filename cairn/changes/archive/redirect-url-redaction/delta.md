---
cairn: delta
change: redirect-url-redaction
---

## ADDED Requirements

### Requirement: URLs are shown redacted
The message and the `Debug` of the redirect error of every coroutine SHALL show its target as io-http's `HttpUrlLog` shows it (userinfo marked `[REDACTED]@`, query values redacted behind their keys, no fragment), the `url` field keeping the target whole. A coroutine logging the URL it posts to SHALL log it the same way.

#### Scenario: A redirect to a URL carrying secrets
- GIVEN a coroutine posting to `https://alice:hunter2@example.test/token?token=s3cr3t`, answered `302` with `Location: https://alice:hunter2@other.test/x?token=s3cr3t#frag`
- WHEN its error is printed with `{}` and `{:?}`, and its log lines are captured
- THEN the error shows `https://[REDACTED]@other.test/x?token=[REDACTED]`, the log the request URL redacted, and neither `hunter2`, `s3cr3t` nor the fragment appears in any of them

## MODIFIED Requirements

## REMOVED Requirements

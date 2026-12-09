---
cairn: change
id: host-header-port
status: landed
created: 2026-12-09
---

# The Host header names its port again

## Why

io-oauth 0.8.0's `build_post_request` sent every POST with `Host: {host}:{port}`, the port the URL's or its scheme's default (`oauth2.googleapis.com:443`). The port onto io-free let io-http write its own `Host`, which leaves the default port out (`host: oauth2.googleapis.com`). The applications' port must change nothing a user or a server sees, so the old header comes back.

## What

`oauth20_post`, which `Oauth20Session::post` and the registration build on, puts `Host: {host}:{port_or_known_default}` first in the request's headers, io-http then writing none of its own. No public signature changes.

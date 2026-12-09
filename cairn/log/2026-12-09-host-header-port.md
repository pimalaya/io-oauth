---
cairn: log
change: host-header-port
landed: 2026-12-09
---

# The Host header names its port again

io-oauth 0.8.0 (`build_post_request`, src/client.rs at v0.8.0) sent `Host: {host}:{port}` with `Url::port_or_known_default`, so `oauth2.googleapis.com:443` for a default HTTPS token endpoint. Since the port onto io-free, `oauth20_post` set no `Host` and io-http's request writer wrote its own, `host: oauth2.googleapis.com`, the port only when the URL names one. `oauth20_post` now puts the old header first in the request's headers, and io-http, which writes its own only when the request holds none, sends it as is; the session's `post` and the registration, both built on it, carry it. On a followed redirect io-http drops a `Host` and writes the target's, but no io-oauth exchange follows one. The CHANGELOG's Unreleased entry recording the io-http `Host` ("Changed the `Host` header of the std client's requests to come from io-http") is gone: against 0.8.0 nothing changes.

Tests: tests/client.rs `each_post_names_its_host_with_the_default_port`, a refresh to `https://example.test/token` heading `Host: example.test:443` and a registration to `http://example.test/register` heading `Host: example.test:80`, failing before the fix on `host: example.test`. All features, io-free, io-http and io-free-hosts by path: 123 passed, 1 ignored.

Capabilities moved: client ("The Host of every POST names its port").

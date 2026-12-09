---
cairn: tasks
change: the-app-catalogue
---

# Tasks

- [x] src/client.rs: `Oauth20Io`, `Oauth20Session`, `Oauth20Run` and `Oauth20RunAsync` through `run_traits!`, the device wait over the private `Oauth20Timed` vocabulary; client/std.rs and client/surface.body deleted; `Oauth20ClientError::Transport` removed
- [x] Cargo.toml: pimalaya-stream and the io-proxy and stream patches removed, `std` down to getrandom, io-free-hosts as a dev-dependency (`std`, `env`, `time`, `rustls-ring`) patched on its master branch
- [x] tests/scripted/net.rs and tests/scripted/time.rs; tests/client.rs on blocking and async catalogues; tests/redirect.rs for the listener
- [x] Examples on `app!` over io-free-hosts' net, env and time modules
- [x] Docs: src/lib.rs header, src/client.rs header, README, CHANGELOG
- [x] Spec folded (client, packaging, testing, coroutines, device-grant), log written
- [x] Gate: fmt, clippy on all targets with warnings denied (all features, none, `client`, `std` with `jwt-bearer`), tests (default, all, none, `client`, `std`), doc with warnings denied, layout guard

---
cairn: log
change: no-dependency-in-the-api
landed: 2026-12-26
---

# No dependency in the API

The audit before the merge listed every type of another crate the public API names: each one makes a breaking release of that crate one of this one.

- The errors of the RSA crates are boxed as `Box<dyn Error + Send + Sync>` in `Oauth20JwtBearerKeyError` and `Oauth20JwtBearerSignError`, and their three `From` implementations are gone: the rsa crate is still before its 1.0.
- `parse_http_date` was public for a test alone.

Capabilities touched: jwt-bearer.

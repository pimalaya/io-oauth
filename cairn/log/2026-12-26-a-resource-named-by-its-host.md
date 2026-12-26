---
cairn: log
change: a-resource-named-by-its-host
landed: 2026-12-26
---

# A resource named by its host

Fastmail answers `invalid_target` to an authorization request naming no resource, and lists the ones it takes: URLs for JMAP, CalDAV and CardDAV, `imap.fastmail.com` and `smtp.fastmail.com` for the others. The request took `Url` values, which a bare hostname is not, so no consumer could sign in over IMAP.

- `resource` is a list of strings in the authorization and access token requests, each sent as written. RFC 8707 wants an absolute URI; the bare hostname comes from draft-ietf-mailmaint-oauth-public section 5.2, whose metadata lists it.
- A `Url` also rewrote what it was given: `https://caldav.fastmail.com` went out as `https://caldav.fastmail.com/`, which is not the entry the server lists.
- Which resource a server is asked with is io-pim-discovery's to say, out of the authorization server's metadata.

Capabilities touched: authorization-code-grant.

---
cairn: log
change: a-dead-token-refused
landed: 2027-01-02
---

# A dead token refused at revocation has its own code

`Oauth20TokenRevokeErrorCode` gains `InvalidToken`. RFC 7009 section 2.2 asks a server to answer a success for a token it does not know, but Google's revocation endpoint answers 400 with `{"error": "invalid_token"}` (checked on 2027-01-02 with made-up tokens, with and without a type hint and a client id). Read as `Unknown`, a caller could not tell a token already dead, which is what it wants, from a revocation that failed.

Evidence: tests/rfc7009.rs `a_dead_token_has_its_own_code`.

Breaking for a caller matching the codes exhaustively: Ortie does (src/error.rs) and gains an arm when it takes this version.

Capabilities moved: token-revocation ("Revocation response").

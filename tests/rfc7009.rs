//! # RFC 7009
//!
//! The token revocation, driven by hand on the scripted host.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod revoke {
    use alloc::vec;

    use io_oauth::rfc7009::revoke::*;

    use crate::scripted::{IO, post, script, send};

    fn revoke(
        status: u16,
        body: &str,
    ) -> Result<Oauth20TokenRevokeResponse, Oauth20TokenRevokeError> {
        let params = Oauth20TokenRevokeParams::new("client", "token");
        let coroutine = oauth20_token_revoke(IO, post("https://example.test/revoke"), params);
        script(coroutine, vec![send(status, body.as_bytes())]).output
    }

    #[test]
    fn ok_status_revokes() {
        assert!(matches!(revoke(200, ""), Ok(Ok(()))));
    }

    #[test]
    fn error_body_returns_its_code() {
        let Ok(Err(err)) = revoke(400, r#"{"error":"unsupported_token_type"}"#) else {
            panic!("expected an error response");
        };

        assert_eq!(err.error, Oauth20TokenRevokeErrorCode::UnsupportedTokenType);
    }

    /// A token already revoked is told from a code the library ignores.
    #[test]
    fn a_dead_token_has_its_own_code() {
        let code = |body: &str| match revoke(400, body) {
            Ok(Err(err)) => err.error,
            _ => panic!("expected error params for {body}"),
        };

        assert_eq!(
            code(r#"{"error":"invalid_token"}"#),
            Oauth20TokenRevokeErrorCode::InvalidToken
        );
        assert_eq!(
            code(r#"{"error":"made_up"}"#),
            Oauth20TokenRevokeErrorCode::Unknown
        );
    }

    #[test]
    fn unavailable_without_body_returns_its_status() {
        assert!(matches!(
            revoke(503, ""),
            Err(Oauth20TokenRevokeError::Status(503))
        ));
    }
}

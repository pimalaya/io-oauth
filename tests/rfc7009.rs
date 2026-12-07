//! # RFC 7009
//!
//! The token revocation, run on the scripted host.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod revoke {
    use alloc::{string::String, vec};

    use io_oauth::rfc7009::revoke::*;

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect,
    };

    fn revoke(
        status: u16,
        body: &str,
    ) -> Result<Oauth20TokenRevokeResponse, Oauth20TokenRevokeError> {
        let send = post("https://example.test/revoke");
        let params = Oauth20TokenRevokeParams::new("client", "token");
        let coroutine = oauth20_token_revoke(IO, send, params);
        script(
            coroutine,
            vec![crate::scripted::send(status, body.as_bytes())],
        )
        .output
    }

    #[test]
    fn params_send_the_hint_and_client_id() {
        let mut params = Oauth20TokenRevokeParams::new("client", "tok en");
        params.token_type_hint = Some(Oauth20TokenTypeHint::RefreshToken);

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "token=tok+en&token_type_hint=refresh_token&client_id=client"
        );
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

    #[test]
    fn unavailable_without_body_returns_its_status() {
        assert!(matches!(
            revoke(503, ""),
            Err(Oauth20TokenRevokeError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = Oauth20TokenRevokeParams::new("client", "token");
            let coroutine = oauth20_token_revoke(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20TokenRevokeError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }
}

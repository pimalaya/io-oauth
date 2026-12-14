//! # RFC 7523
//!
//! The two exchanges a JWT bearer assertion authenticates, driven by hand
//! on the scripted host.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod auth_grant {
    use alloc::vec;

    use io_oauth::rfc7523::auth_grant::*;

    use crate::scripted::{IO, post, script, send};

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let params = Oauth20JwtBearerGrantRequestParams {
            assertion: "aaa.bbb.ccc".into(),
            scope: Default::default(),
        };

        let http = post("https://example.test/token");
        let coroutine = oauth20_jwt_bearer_grant_request(IO, http, params);
        let result = script(coroutine, vec![send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20JwtBearerGrantRequestError::Status(503))
        ));
    }
}

mod client_auth {
    use alloc::vec;

    use io_oauth::rfc7523::client_auth::*;

    use crate::scripted::{IO, post, script, send};

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let params = Oauth20JwtBearerClientCredentialsRequestParams {
            client_id: None,
            scope: Default::default(),
            client_assertion: "aaa.bbb.ccc".into(),
        };

        let http = post("https://example.test/token");
        let coroutine = oauth20_jwt_bearer_client_credentials_request(IO, http, params);
        let result = script(coroutine, vec![send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20JwtBearerClientCredentialsRequestError::Status(503))
        ));
    }
}

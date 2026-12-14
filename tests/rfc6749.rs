//! # RFC 6749
//!
//! The authorization code grant, the token refresh and the client
//! credentials grant, the exchanges driven by hand on the scripted host.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod access_token_request {
    use alloc::{format, vec, vec::Vec};

    use io_http::{
        coroutine::{HttpOutput, HttpSendError},
        rfc9110::request::HttpRequest,
    };
    use io_net::NetError;
    use io_oauth::{
        client::error::Oauth20ClientError,
        rfc6749::{access_token_request::*, issue_access_token::*},
    };

    use crate::scripted::{IO, fail, post, response, script, send};

    /// The form content type every token exchange posts.
    const FORM: &str = "application/x-www-form-urlencoded";

    fn params(code: &'static str) -> Oauth20AccessTokenRequestParams<'static> {
        Oauth20AccessTokenRequestParams {
            code: code.into(),
            redirect_uri: None,
            client_id: "client".into(),
            client_secret: None,
            pkce_code_verifier: None,
            resource: Vec::new(),
        }
    }

    fn exchange(
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (
        Result<Oauth20AccessTokenResponse, Oauth20AccessTokenRequestError>,
        Vec<HttpRequest>,
    ) {
        let send = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, send, params("code"));
        let run = script(
            coroutine,
            vec![HttpOutput::Send(Ok(response(
                status,
                headers,
                body.as_bytes(),
            )))],
        );
        let requests = run.requests().into_iter().cloned().collect();
        (run.output, requests)
    }

    #[test]
    fn the_date_header_sets_the_issuance_instant() {
        let body = r#"{"access_token":"t"}"#;
        let date = [("Date", "Thu, 01 Jan 1970 00:01:40 GMT")];

        let (Ok(Ok(res)), _) = exchange(200, &date, body) else {
            panic!("expected a token");
        };

        assert_eq!(res.issued_at, Some(100));
    }

    #[test]
    fn an_oauth_error_body_returns_its_code() {
        let (result, _) = exchange(400, &[], r#"{"error":"invalid_grant"}"#);

        let Ok(Err(err)) = result else {
            panic!("expected an error response");
        };

        assert_eq!(err.error, Oauth20AccessTokenErrorCode::InvalidGrant);
    }

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let (result, _) = exchange(503, &[], "<html>down</html>");

        assert!(matches!(
            result,
            Err(Oauth20AccessTokenRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_returns_its_target() {
        let location = [("Location", "/elsewhere")];
        let (result, _) = exchange(307, &location, "");

        let Err(Oauth20AccessTokenRequestError::Redirect { url, code }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_eq!(url.as_str(), "https://example.test/elsewhere");
        assert_eq!(code, 307);
    }

    #[test]
    fn the_body_is_posted_as_a_form() {
        let body = r#"{"access_token":"t"}"#;
        let (_, sent) = exchange(200, &[], body);

        let request = &sent[0];
        let content_type = ("Content-Type".into(), FORM.into());
        assert_eq!(request.method, "POST");
        assert!(request.headers.contains(&content_type));
        assert_eq!(
            request.body,
            b"grant_type=authorization_code&code=code&client_id=client"
        );
    }

    /// A token request is a POST, which the layer never sends again: an
    /// exchange lost on the way fails with its network error, which
    /// `Oauth20ClientError::http_send_error` finds.
    #[test]
    fn a_lost_exchange_fails_with_its_network_error() {
        let send = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, send, params("code"));
        let run = script(coroutine, vec![fail(HttpSendError::Net(NetError::Eof))]);

        assert_eq!(run.requests().len(), 1);

        let Err(err) = run.output else {
            panic!("expected an error");
        };

        let Oauth20AccessTokenRequestError::SendHttpRequest(HttpSendError::Net(_)) = &err else {
            panic!("expected the network error, got {err:?}");
        };

        let err = Oauth20ClientError::from(err);
        assert!(err.http_send_error().is_some());
    }

    #[test]
    fn debug_hides_the_request_body() {
        let http = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, http, params("s3cr3t-code"));
        let reply = send(400, br#"{"error":"invalid_grant"}"#);
        let run = script(coroutine, vec![reply]);

        let debug = format!("{:?}", run.requests()[0]);
        assert!(!debug.contains("s3cr3t-code"), "{debug}");
    }
}

mod client_credentials {
    use alloc::vec;

    use io_oauth::rfc6749::client_credentials::*;

    use crate::scripted::{IO, post, script, send};

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let params = Oauth20ClientCredentialsRequestParams::default();
        let coroutine =
            oauth20_client_credentials_request(IO, post("https://example.test/token"), params);
        let result = script(coroutine, vec![send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20ClientCredentialsRequestError::Status(503))
        ));
    }
}

mod refresh_access_token {
    use alloc::vec;

    use io_oauth::rfc6749::refresh_access_token::*;

    use crate::scripted::{IO, post, script, send};

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let params = Oauth20AccessTokenRefreshParams::new("client", "token");
        let coroutine =
            oauth20_access_token_refresh(IO, post("https://example.test/token"), params);
        let result = script(coroutine, vec![send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20AccessTokenRefreshError::Status(503))
        ));
    }
}

//! # RFC 6749 and RFC 7636
//!
//! The authorization code grant, its PKCE extension, the token refresh and
//! the client credentials grant, the exchanges run on the scripted host.

extern crate alloc;

#[cfg(feature = "client")]
mod scripted;

#[cfg(feature = "client")]
mod access_token_request {
    use alloc::{format, string::String, vec, vec::Vec};

    use io_free::net::NetError;
    use io_http::{
        coroutine::{HttpOutput, HttpSendError},
        rfc9110::request::{HttpRequest, HttpRequestError},
        rfc9112::send::Http11SendError,
    };
    use url::Url;

    use io_oauth::rfc6749::{access_token_request::*, issue_access_token::*};

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, fail, layer, logged, ok, post, response, script,
        secret_redirect,
    };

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
    fn a_number_lifetime_is_kept() {
        let body = r#"{"access_token":"t","token_type":"example","expires_in":3600}"#;

        let (Ok(Ok(res)), _) = exchange(200, &[], body) else {
            panic!("expected a token");
        };

        assert_eq!(res.token_type, "example");
        assert_eq!(res.expires_in, Some(3600));
    }

    #[test]
    fn a_numeric_string_lifetime_is_accepted() {
        let body = r#"{"access_token":"t","token_type":"Bearer","expires_in":"3600"}"#;

        let (Ok(Ok(res)), _) = exchange(200, &[], body) else {
            panic!("expected a token");
        };

        assert_eq!(res.expires_in, Some(3600));
    }

    #[test]
    fn a_missing_token_type_defaults_to_bearer() {
        let body = r#"{"access_token":"t","refresh_token":"r"}"#;

        let (Ok(Ok(res)), _) = exchange(200, &[], body) else {
            panic!("expected a token");
        };

        assert_eq!(res.token_type, "Bearer");
        assert_eq!(res.expires_in, None);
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
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = params("code");
            let coroutine = oauth20_access_token_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20AccessTokenRequestError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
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

    #[test]
    fn the_request_goes_on_the_wire_as_a_form_post() {
        let send = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, send, params("code"));
        let run = script(coroutine, vec![ok(br#"{"access_token":"t"}"#)]);
        let wire = run.wire();

        assert!(wire.starts_with("POST /token HTTP/1.1\r\n"), "{wire}");
        assert!(
            wire.contains(&format!("Content-Type: {FORM}\r\n")),
            "{wire}"
        );
        assert!(wire.ends_with("\r\n\r\ngrant_type=authorization_code&code=code&client_id=client"));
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

        let err = io_oauth::client::error::Oauth20ClientError::from(err);
        assert!(err.http_send_error().is_some());
    }

    #[test]
    fn a_header_value_holding_a_line_break_fails_before_any_write() {
        let mut send = post("https://example.test/token");
        send.request = send.request.header("X-Tenant", "a\r\nX-Injected: b");

        let coroutine = oauth20_access_token_request(IO, send, params("code"));

        let Err(err) = layer(coroutine) else {
            panic!("expected an error before any connection");
        };

        let Oauth20AccessTokenRequestError::SendHttpRequest(HttpSendError::Send(err)) = err else {
            panic!("expected a send error, got {err:?}");
        };

        let name = "X-Tenant".into();
        let expected = HttpRequestError::InvalidHeaderValue(name);
        assert!(matches!(err, Http11SendError::InvalidRequest(err) if err == expected));
    }

    #[test]
    fn debug_hides_the_request_body() {
        let send = post("https://example.test/token");
        let coroutine = oauth20_access_token_request(IO, send, params("s3cr3t-code"));
        let reply = crate::scripted::send(400, br#"{"error":"invalid_grant"}"#);
        let run = script(coroutine, vec![reply]);

        let debug = format!("{:?}", run.requests()[0]);
        assert!(!debug.contains("s3cr3t-code"), "{debug}");
    }

    #[test]
    fn every_resource_is_its_own_body_pair() {
        let params = Oauth20AccessTokenRequestParams {
            code: "code".into(),
            redirect_uri: None,
            client_id: "client".into(),
            client_secret: None,
            pkce_code_verifier: None,
            resource: vec![
                Url::parse("https://api.example.test/jmap").unwrap(),
                Url::parse("https://dav.example.test/").unwrap(),
            ],
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=authorization_code&code=code&client_id=client\
             &resource=https%3A%2F%2Fapi.example.test%2Fjmap\
             &resource=https%3A%2F%2Fdav.example.test%2F"
        );
    }
}

mod auth_request {
    use alloc::{
        borrow::Cow,
        collections::{BTreeMap, BTreeSet},
        string::String,
        vec,
        vec::Vec,
    };

    use url::Url;

    use io_oauth::rfc6749::auth_request::*;

    fn params(resource: Vec<Url>) -> Oauth20AuthRequestParams<'static> {
        Oauth20AuthRequestParams {
            client_id: Cow::Borrowed("client"),
            redirect_uri: None,
            scope: BTreeSet::new(),
            state: None,
            pkce_code_challenge: None,
            resource,
            extras: BTreeMap::new(),
        }
    }

    fn resources_of(url: &Url) -> Vec<String> {
        url.query_pairs()
            .filter(|(k, _)| k == "resource")
            .map(|(_, v)| v.into_owned())
            .collect()
    }

    #[test]
    fn every_resource_is_its_own_parameter() {
        let endpoint = Url::parse("https://example.test/authorize").unwrap();
        let params = params(vec![
            Url::parse("https://api.example.test/jmap").unwrap(),
            Url::parse("https://dav.example.test/").unwrap(),
        ]);

        assert_eq!(
            resources_of(&params.build_url(&endpoint)),
            ["https://api.example.test/jmap", "https://dav.example.test/"]
        );
    }

    #[test]
    fn a_resource_extra_replaces_the_typed_resources() {
        let endpoint = Url::parse("https://example.test/authorize").unwrap();
        let mut params = params(vec![Url::parse("https://typed.example.test/").unwrap()]);
        params
            .extras
            .insert("resource".into(), "https://extra.example.test/".into());

        assert_eq!(
            resources_of(&params.build_url(&endpoint)),
            ["https://extra.example.test/"]
        );
    }
}

mod auth_response {
    use url::Url;

    use io_oauth::rfc6749::{auth_response::*, state::Oauth20State};

    const ISSUER: Option<&str> = Some("https://as.test");

    fn redirected(query: &str) -> Url {
        let mut url = Url::parse("http://127.0.0.1/cb").unwrap();
        url.set_query(Some(query));
        url
    }

    #[test]
    fn a_response_naming_the_expected_issuer_returns_the_code() {
        let url = redirected("code=c&state=s&iss=https%3A%2F%2Fas.test");
        let state = Oauth20State::try_from(&b"s"[..]).unwrap();
        let validated = Oauth20AuthParams::from(&url).validate(Some(&state), ISSUER);

        assert_eq!(validated.unwrap(), "c");
    }

    #[test]
    fn a_response_naming_no_issuer_returns_the_code() {
        let url = redirected("code=c&state=s");
        let state = Oauth20State::try_from(&b"s"[..]).unwrap();
        let validated = Oauth20AuthParams::from(&url).validate(Some(&state), ISSUER);

        assert_eq!(validated.unwrap(), "c");
    }

    #[test]
    fn a_response_naming_another_issuer_is_refused() {
        let url = redirected("code=c&state=s&iss=https%3A%2F%2Fevil.test");
        let state = Oauth20State::try_from(&b"s"[..]).unwrap();
        let validated = Oauth20AuthParams::from(&url).validate(Some(&state), ISSUER);

        assert!(matches!(
            validated,
            Err(Oauth20AuthParamsValidationError::IssuerMismatch(iss)) if iss == "https://evil.test"
        ));
    }

    #[test]
    fn an_issuer_is_not_checked_without_an_expected_one() {
        let url = redirected("code=c&iss=https%3A%2F%2Fevil.test");
        let validated = Oauth20AuthParams::from(&url).validate(None, None);

        assert_eq!(validated.unwrap(), "c");
    }
}

#[cfg(feature = "client")]
mod client_credentials {
    use alloc::vec;

    use io_oauth::rfc6749::client_credentials::*;

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect,
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/token");
        let params = Oauth20ClientCredentialsRequestParams::default();
        let coroutine = oauth20_client_credentials_request(IO, send, params);
        let result = script(coroutine, vec![crate::scripted::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20ClientCredentialsRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = Oauth20ClientCredentialsRequestParams::default();
            let coroutine = oauth20_client_credentials_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20ClientCredentialsRequestError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }
}

mod issue_access_token {
    use io_oauth::rfc6749::issue_access_token::*;

    #[test]
    fn http_date_returns_epoch_seconds() {
        let date = parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(date, Some(784111777));
    }

    #[test]
    fn http_date_at_the_epoch_returns_zero() {
        let date = parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(date, Some(0));
    }

    #[test]
    fn http_date_before_the_epoch_returns_none() {
        let date = parse_http_date("Wed, 31 Dec 1969 23:59:59 GMT");
        assert_eq!(date, None);
    }

    #[test]
    fn http_date_in_year_zero_returns_none() {
        let date = parse_http_date("Sat, 01 Jan 0000 00:00:00 GMT");
        assert_eq!(date, None);
    }

    #[test]
    fn http_date_with_day_zero_returns_none() {
        let date = parse_http_date("Sat, 00 Mar 2026 00:00:00 GMT");
        assert_eq!(date, None);
    }
}

#[cfg(feature = "client")]
mod refresh_access_token {
    use alloc::vec;

    use io_oauth::rfc6749::refresh_access_token::*;

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect,
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/token");
        let params = Oauth20AccessTokenRefreshParams::new("client", "token");
        let coroutine = oauth20_access_token_refresh(IO, send, params);
        let result = script(coroutine, vec![crate::scripted::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20AccessTokenRefreshError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = Oauth20AccessTokenRefreshParams::new("client", "token");
            let coroutine = oauth20_access_token_refresh(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20AccessTokenRefreshError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }
}

mod state {
    use serde::{
        Deserialize,
        de::value::{Error, StrDeserializer},
    };

    use io_oauth::rfc6749::state::*;

    /// Whether `byte` is an RFC 3986 unreserved byte.
    #[cfg(feature = "std")]
    fn unreserved(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
    }

    /// Longer than the 66-character alphabet, so characters repeat.
    #[cfg(feature = "std")]
    #[test]
    fn a_255_byte_state_holds_255_unreserved_bytes() {
        let state = Oauth20State::new(255);

        assert_eq!(state.expose().len(), 255);
        assert!(state.expose().iter().all(|b| unreserved(*b)));
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_default_state_holds_32_unreserved_bytes() {
        let state = Oauth20State::default();

        assert_eq!(state.expose().len(), 32);
        assert!(state.expose().iter().all(|b| unreserved(*b)));
    }

    #[test]
    fn an_empty_state_does_not_deserialize() {
        let state = Oauth20State::deserialize(StrDeserializer::<Error>::new(""));
        assert!(state.is_err());
    }

    #[test]
    fn a_state_is_one_or_more_vschar_bytes() {
        assert_eq!(
            Oauth20State::try_from(&b""[..]),
            Err(Oauth20StateError::Empty)
        );
        assert_eq!(
            Oauth20State::try_from(&b"a\nb"[..]),
            Err(Oauth20StateError::InvalidByte(b'\n'))
        );
        assert_eq!(
            Oauth20State::try_from(&b"a b"[..]).unwrap().expose(),
            b"a b"
        );
    }

    #[test]
    fn entropy_becomes_43_base64url_bytes() {
        let state = Oauth20State::from_entropy(&[0xFB; 32]);
        assert_eq!(
            state.expose(),
            "-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s".as_bytes()
        );
    }
}

mod pkce {
    use core::str::FromStr;

    use io_oauth::rfc7636::pkce::*;

    /// Whether `byte` is an RFC 3986 unreserved byte.
    #[cfg(feature = "std")]
    fn unreserved(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
    }

    /// The RFC 7636 Appendix B example, whose challenge holds a `-`.
    #[test]
    fn s256_challenge_matches_the_rfc_example() {
        let challenge = Oauth20PkceCodeChallenge {
            method: Oauth20PkceCodeChallengeMethod::Sha256,
            verifier: Oauth20PkceCodeVerifier::from_str(
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            )
            .unwrap(),
        };

        assert_eq!(
            challenge.encode(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_verifier_shorter_than_43_bytes_is_refused() {
        let verifier = Oauth20PkceCodeVerifier::from_str(&"a".repeat(42));
        let err = Oauth20PkceCodeVerifierError::InvalidLength(42);

        assert_eq!(verifier.err(), Some(err));
    }

    #[test]
    fn a_verifier_longer_than_128_bytes_is_refused() {
        let verifier = Oauth20PkceCodeVerifier::from_str(&"a".repeat(129));
        let err = Oauth20PkceCodeVerifierError::InvalidLength(129);

        assert_eq!(verifier.err(), Some(err));
    }

    #[test]
    fn a_verifier_byte_outside_unreserved_is_refused() {
        let mut bytes = [b'a'; 43];
        bytes[7] = b'+';

        let verifier = Oauth20PkceCodeVerifier::try_from(&bytes[..]);
        let err = Oauth20PkceCodeVerifierError::InvalidByte(b'+');

        assert_eq!(verifier.err(), Some(err));
    }

    /// The RFC 7636 Appendix B octets and the verifier they encode to.
    #[test]
    fn entropy_becomes_the_rfc_example_verifier() {
        let entropy = [
            116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212,
            37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
        ];

        let verifier = Oauth20PkceCodeVerifier::from_entropy(&entropy);

        assert_eq!(
            verifier.expose(),
            b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        );
    }

    /// Longer than the 66-character alphabet, so characters repeat.
    #[cfg(feature = "std")]
    #[test]
    fn a_128_byte_verifier_holds_128_unreserved_bytes() {
        let verifier = Oauth20PkceCodeVerifier::new(128);

        assert_eq!(verifier.expose().len(), 128);
        assert!(verifier.expose().iter().all(|b| unreserved(*b)));
    }

    #[cfg(feature = "std")]
    #[test]
    fn verifier_sizes_clamp_to_43_and_128() {
        assert_eq!(Oauth20PkceCodeVerifier::new(0).expose().len(), 43);
        assert_eq!(Oauth20PkceCodeVerifier::new(255).expose().len(), 128);
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_default_verifier_holds_43_unreserved_bytes() {
        let verifier = Oauth20PkceCodeVerifier::default();

        assert_eq!(verifier.expose().len(), 43);
        assert!(verifier.expose().iter().all(|b| unreserved(*b)));
    }
}

//! # RFC 7591
//!
//! The dynamic client registration, run on the scripted host, and the
//! sources of a client identity.

extern crate alloc;

#[cfg(feature = "client")]
mod scripted;

#[cfg(feature = "client")]
mod register {
    use alloc::{string::String, vec};

    use io_oauth::rfc7591::register::*;

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect,
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/register");
        let params = Oauth20ClientRegisterParams::default();
        let coroutine = oauth20_client_register(IO, send, &params);
        let result = script(coroutine, vec![crate::scripted::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20ClientRegisterError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);
            let params = &Oauth20ClientRegisterParams::default();
            let coroutine = oauth20_client_register(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20ClientRegisterError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    #[test]
    fn params_are_posted_as_json() {
        let send = post("https://example.test/register");
        let params = Oauth20ClientRegisterParams {
            client_name: Some(String::from("Cardamum")),
            ..Default::default()
        };

        let coroutine = oauth20_client_register(IO, send, &params);
        let created = r#"{"client_id":"abc"}"#;
        let run = script(
            coroutine,
            vec![crate::scripted::send(201, created.as_bytes())],
        );
        let result = &run.output;

        let Ok(Ok(client)) = result else {
            panic!("expected the client information, got {result:?}");
        };

        let request = run.requests()[0];
        assert_eq!(client.client_id, "abc");
        let json = String::from("application/json");
        let content_type = (String::from("Content-Type"), json.clone());
        assert!(request.headers.contains(&content_type));
        assert!(request.headers.contains(&(String::from("Accept"), json)));
        assert_eq!(request.body, br#"{"client_name":"Cardamum"}"#);
    }

    #[test]
    fn params_serialize_without_empty_fields() {
        let params = Oauth20ClientRegisterParams {
            redirect_uris: vec![String::from("http://127.0.0.1/redirect")],
            token_endpoint_auth_method: Some(String::from("none")),
            grant_types: vec![
                String::from("authorization_code"),
                String::from("refresh_token"),
            ],
            client_name: Some(String::from("Cardamum")),
            ..Default::default()
        };

        let json = serde_json::to_string(&params).unwrap();
        assert!(json.contains(r#""token_endpoint_auth_method":"none""#));
        assert!(!json.contains("software_id"));
        assert!(!json.contains("response_types"));
    }

    #[test]
    fn responses_parse_both_outcomes() {
        let created = br#"{"client_id": "abc", "client_id_issued_at": 1720000000}"#;
        let client = Oauth20ClientInformation::try_from(created.as_slice()).unwrap();
        assert_eq!(client.client_id, "abc");
        assert!(client.client_secret.is_none());

        let rejected =
            br#"{"error": "invalid_redirect_uri", "error_description": "loopback only"}"#;
        let err = Oauth20ClientRegisterErrorParams::try_from(rejected.as_slice()).unwrap();
        assert_eq!(
            err.error,
            Oauth20ClientRegisterErrorCode::InvalidRedirectUri
        );

        let unknown = br#"{"error": "not_in_the_registry"}"#;
        let err = Oauth20ClientRegisterErrorParams::try_from(unknown.as_slice()).unwrap();
        assert_eq!(err.error, Oauth20ClientRegisterErrorCode::Unknown);
    }
}

mod source {
    use io_oauth::rfc7591::source::Oauth20ClientSource;

    #[test]
    fn client_sources_order_by_preference() {
        let mut sources = [
            Oauth20ClientSource::Manual,
            Oauth20ClientSource::DynamicRegistration,
            Oauth20ClientSource::PublicClient,
        ];
        sources.sort();

        assert_eq!(
            sources,
            [
                Oauth20ClientSource::DynamicRegistration,
                Oauth20ClientSource::PublicClient,
                Oauth20ClientSource::Manual,
            ]
        );
    }
}

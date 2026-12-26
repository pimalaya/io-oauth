//! # RFC 7591
//!
//! The dynamic client registration, driven by hand on the scripted host.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod register {
    use alloc::{string::String, vec};

    use io_oauth::rfc7591::register::*;

    use crate::scripted::{IO, post, script, send};

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let params = Oauth20ClientRegisterParams::default();
        let coroutine = oauth20_client_register(IO, post("https://example.test/register"), &params);
        let result = script(coroutine, vec![send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20ClientRegisterError::Status(503))
        ));
    }

    #[test]
    fn params_are_posted_as_json() {
        let params = Oauth20ClientRegisterParams {
            client_name: Some(String::from("Cardamum")),
            ..Default::default()
        };

        let coroutine = oauth20_client_register(IO, post("https://example.test/register"), &params);
        let created = r#"{"client_id":"abc"}"#;
        let run = script(coroutine, vec![send(201, created.as_bytes())]);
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
}

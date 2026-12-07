//! # RFC 7523
//!
//! The JWT bearer assertion and the two exchanges it authenticates, the
//! exchanges run on the scripted host.

extern crate alloc;

#[cfg(feature = "client")]
mod scripted;

#[cfg(feature = "jwt-bearer")]
mod assertion {
    use alloc::{format, string::String, vec::Vec};

    use base64_codec::codec::{Base64Alphabet, Base64Codec};
    use rsa::{
        PrivateKey,
        pkcs1v15::{Signature, VerifyingKey},
        pkcs8::DecodePrivateKey,
        signature::Verifier,
    };
    use secrecy::ExposeSecret;
    use serde_json::{Value, json};
    use sha2::Sha256;

    use io_oauth::rfc7523::assertion::*;

    /// Deterministic 2048-bit test key, the RustCrypto pkcs8 crate's
    /// rsa2048-priv.pem example.
    const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC2xCxRXxCmqvKC
xj7b4kJDoXDz+iYzvUgzY39Hyk9vNuA6XSnvwxkayA85DYdLOeMPQU/Owfyg7YHl
R+3CzTgsdvYckBiXPbn6U3lyp8cB9rd+CYLfwV/AGSfuXnzZS09Zn/BwE6fIKBvf
Ity8mtfKu3xDEcmC9Y7bchOtRVizMiZtdDrtgZLRiEytuLFHOaja2mbclwgG2ces
RQyxPQ18V1+xmFNPxhvEG8DwV04OATDHu7+9/cn2puLj4q/xy+rIm6V4hFKNVc+w
gyeh6MifTgA88oiOkzJB2daVvLus3JC0Tj4JX6NwWOolsT9eKVy+rG3oOKuMUK9h
4piXW4cvAgMBAAECggEAfsyDYsDtsHQRZCFeIvdKudkboGkAcAz2NpDlEU2O5r3P
uy4/lhRpKmd6CD8Wil5S5ZaOZAe52XxuDkBk+C2gt1ihTxe5t9QfX0jijWVRcE9W
5p56qfpjD8dkKMBtJeRV3PxVt6wrT3ZkP97T/hX/eKuyfmWsxKrQvfbbJ+9gppEM
XEoIXtQydasZwdmXoyxu/8598tGTX25gHu3hYaErXMJ8oh+B0smcPR6gjpDjBTqw
m++nJN7w0MOjwel0DA2fdhJqFJ7Aqn2AeCBUhCVNlR2wfEz5H7ZFTAlliP1ZJNur
6zWcogJSaNAE+dZus9b3rcETm61A8W3eY54RZHN2wQKBgQDcwGEkLU6Sr67nKsUT
ymW593A2+b1+Dm5hRhp+92VCJewVPH5cMaYVem5aE/9uF46HWMHLM9nWu+MXnvGJ
mOQi7Ny+149Oz9vl9PzYrsLJ0NyGRzypvRbZ0jjSH7Xd776xQ8ph0L1qqNkfM6CX
eQ6WQNvJEIXcXyY0O6MTj2stZwKBgQDT8xR1fkDpVINvkr4kI2ry8NoEo0ZTwYCv
Z+lgCG2T/eZcsj79nQk3R2L1mB42GEmvaM3XU5T/ak4G62myCeQijbLfpw5A9/l1
ClKBdmR7eI0OV3eiy4si480mf/cLTzsC06r7DhjFkKVksDGIsKpfxIFWsHYiIUJD
vRIn76fy+QKBgQDOaLesGw0QDWNuVUiHU8XAmEP9s5DicF33aJRXyb2Nl2XjCXhh
fi78gEj0wyQgbbhgh7ZU6Xuz1GTn7j+M2D/hBDb33xjpqWPE5kkR1n7eNAQvLibj
06GtNGra1rm39ncIywlOYt7p/01dZmmvmIryJV0c6O0xfGp9hpHaNU0S2wKBgCX2
5ZRCIChrTfu/QjXA7lhD0hmAkYlRINbKeyALgm0+znOOLgBJj6wKKmypacfww8oa
sLxAKXEyvnU4177fTLDvxrmO99ulT1aqmaq85TTEnCeUfUZ4xRxjx4x84WhyMbTI
61h65u8EgMuvT8AXPP1Yen5nr1FfubnedREYOXIpAoGAMZlUBtQGIHyt6uo1s40E
DF+Kmhrggn6e0GsVPYO2ghk1tLNqgr6dVseRtYwnJxpXk9U6HWV8CJl5YLFDPlFx
mH9FLxRKfHIwbWPh0//Atxt1qwjy5FpILpiEUcvkeOEusijQdFbJJLZvbO0EjYU/
Uz4xpoYU8cPObY7JmDznKvc=
-----END PRIVATE KEY-----
";

    fn verifying_key() -> VerifyingKey<Sha256> {
        let key = PrivateKey::from_pkcs8_pem(KEY_PEM).unwrap();
        VerifyingKey::new(key.to_public_key())
    }

    fn google_claims() -> Oauth20JwtBearerClaims<'static> {
        Oauth20JwtBearerClaims {
            iss: "sa@project.iam.gserviceaccount.com".into(),
            sub: Some("user@example.com".into()),
            aud: "https://oauth2.googleapis.com/token".into(),
            exp: Some(1_720_000_600),
            iat: Some(1_720_000_000),
            jti: Some("id-1".into()),
            scope: ["https://mail.google.com/".into()].into(),
            ..Default::default()
        }
    }

    fn split(jws: &str) -> (String, String, Vec<u8>) {
        let mut parts = jws.split('.');
        let header = parts.next().unwrap();
        let payload = parts.next().unwrap();
        let signature = parts.next().unwrap();
        assert_eq!(parts.next(), None);

        (
            String::from(header),
            String::from(payload),
            base64url_decode(signature),
        )
    }

    fn base64url_decode(text: &str) -> Vec<u8> {
        let codec = Base64Codec {
            alphabet: Base64Alphabet::Url,
            ..Base64Codec::default()
        };

        let mut decoded = Vec::new();
        assert!(codec.decode_vec(text.as_bytes(), &mut decoded), "{text}");
        decoded
    }

    fn base64url_encode(bytes: &[u8]) -> String {
        let codec = Base64Codec {
            alphabet: Base64Alphabet::Url,
            pad: false,
            ..Base64Codec::default()
        };

        let mut encoded = Vec::new();
        codec.encode_vec(bytes, &mut encoded);
        String::from_utf8(encoded).unwrap()
    }

    #[test]
    fn assertion_signs_header_claims_and_verifiable_signature() {
        let key = Oauth20JwtBearerKey::from_pkcs8_pem(KEY_PEM).unwrap();
        let jws = key.sign(&google_claims(), Some("thumb")).unwrap();
        let (header, payload, signature) = split(jws.expose_secret());

        let decoded: Value = serde_json::from_slice(&base64url_decode(&header)).unwrap();
        assert_eq!(
            decoded,
            json!({"alg": "RS256", "typ": "JWT", "x5t": "thumb"})
        );

        let decoded: Value = serde_json::from_slice(&base64url_decode(&payload)).unwrap();
        assert_eq!(
            decoded,
            json!({
                "iss": "sa@project.iam.gserviceaccount.com",
                "sub": "user@example.com",
                "aud": "https://oauth2.googleapis.com/token",
                "exp": 1_720_000_600,
                "iat": 1_720_000_000,
                "jti": "id-1",
                "scope": "https://mail.google.com/",
            })
        );

        let signature = Signature::try_from(signature.as_slice()).unwrap();
        let signing_input = format!("{header}.{payload}");
        verifying_key()
            .verify(signing_input.as_bytes(), &signature)
            .unwrap();
    }

    #[test]
    fn assertion_without_x5t_omits_the_header_param() {
        let key = Oauth20JwtBearerKey::from_pkcs8_pem(KEY_PEM).unwrap();
        let jws = key.sign(&google_claims(), None).unwrap();
        let (header, _, _) = split(jws.expose_secret());

        let decoded: Value = serde_json::from_slice(&base64url_decode(&header)).unwrap();
        assert_eq!(decoded, json!({"alg": "RS256", "typ": "JWT"}));
    }

    #[test]
    fn tampered_payload_fails_verification() {
        let key = Oauth20JwtBearerKey::from_pkcs8_pem(KEY_PEM).unwrap();
        let jws = key.sign(&google_claims(), None).unwrap();
        let (header, _, signature) = split(jws.expose_secret());

        let mut tampered = google_claims();
        tampered.sub = Some("attacker@example.com".into());
        let payload = base64url_encode(serde_json::to_string(&tampered).unwrap().as_bytes());

        let signature = Signature::try_from(signature.as_slice()).unwrap();
        let signing_input = format!("{header}.{payload}");
        assert!(
            verifying_key()
                .verify(signing_input.as_bytes(), &signature)
                .is_err()
        );
    }

    #[test]
    fn missing_exp_claim_is_rejected() {
        let key = Oauth20JwtBearerKey::from_pkcs8_pem(KEY_PEM).unwrap();
        let mut claims = google_claims();
        claims.exp = None;

        assert!(matches!(
            key.sign(&claims, None),
            Err(Oauth20JwtBearerSignError::MissingExpClaim)
        ));
    }

    #[test]
    fn x5t_thumbprint_matches_known_digest() {
        assert_eq!(
            x5t_from_der(b"example-cert-der"),
            "G8982Odi4bIpR3fqlbW9jOaBYa0"
        );
    }
}

#[cfg(feature = "client")]
mod auth_grant {
    use alloc::{string::String, vec};

    use io_oauth::rfc7523::auth_grant::*;

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect,
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/token");

        let params = Oauth20JwtBearerGrantRequestParams {
            assertion: "aaa.bbb.ccc".into(),
            scope: Default::default(),
        };

        let coroutine = oauth20_jwt_bearer_grant_request(IO, send, params);
        let result = script(coroutine, vec![crate::scripted::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20JwtBearerGrantRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);

            let params = Oauth20JwtBearerGrantRequestParams {
                assertion: "aaa.bbb.ccc".into(),
                scope: Default::default(),
            };

            let coroutine = oauth20_jwt_bearer_grant_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20JwtBearerGrantRequestError::Redirect { .. }) = result else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    #[test]
    fn params_serialize_to_form_body() {
        let params = Oauth20JwtBearerGrantRequestParams {
            assertion: "aaa.bbb.ccc".into(),
            scope: ["https://mail.google.com/".into()].into(),
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer\
             &scope=https%3A%2F%2Fmail.google.com%2F\
             &assertion=aaa.bbb.ccc"
        );
    }

    #[test]
    fn params_serialize_without_empty_scope() {
        let params = Oauth20JwtBearerGrantRequestParams {
            assertion: "aaa.bbb.ccc".into(),
            scope: Default::default(),
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer\
             &assertion=aaa.bbb.ccc"
        );
    }
}

#[cfg(feature = "client")]
mod client_auth {
    use alloc::{string::String, vec};

    use io_oauth::rfc7523::client_auth::*;

    use crate::scripted::{
        IO, SECRET_URL, assert_redirect_redacted, logged, post, script, secret_redirect,
    };

    #[test]
    fn an_error_status_without_oauth_body_returns_its_status() {
        let send = post("https://example.test/token");

        let params = Oauth20JwtBearerClientCredentialsRequestParams {
            client_id: None,
            scope: Default::default(),
            client_assertion: "aaa.bbb.ccc".into(),
        };

        let coroutine = oauth20_jwt_bearer_client_credentials_request(IO, send, params);
        let result = script(coroutine, vec![crate::scripted::send(503, b"")]).output;

        assert!(matches!(
            result,
            Err(Oauth20JwtBearerClientCredentialsRequestError::Status(503))
        ));
    }

    #[test]
    fn a_redirect_shows_no_secret() {
        let (result, logs) = logged(|| {
            let send = post(SECRET_URL);

            let params = Oauth20JwtBearerClientCredentialsRequestParams {
                client_id: None,
                scope: Default::default(),
                client_assertion: "aaa.bbb.ccc".into(),
            };

            let coroutine = oauth20_jwt_bearer_client_credentials_request(IO, send, params);
            script(coroutine, secret_redirect()).output
        });

        let Err(err @ Oauth20JwtBearerClientCredentialsRequestError::Redirect { .. }) = result
        else {
            panic!("expected a redirect, got {result:?}");
        };

        assert_redirect_redacted(&err, &logs);
    }

    #[test]
    fn params_serialize_to_form_body() {
        let params = Oauth20JwtBearerClientCredentialsRequestParams {
            client_id: Some("app-id".into()),
            scope: ["https://graph.microsoft.com/.default".into()].into(),
            client_assertion: "aaa.bbb.ccc".into(),
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=client_credentials\
             &client_id=app-id\
             &scope=https%3A%2F%2Fgraph.microsoft.com%2F.default\
             &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
             &client_assertion=aaa.bbb.ccc"
        );
    }

    #[test]
    fn params_serialize_without_empty_fields() {
        let params = Oauth20JwtBearerClientCredentialsRequestParams {
            client_id: None,
            scope: Default::default(),
            client_assertion: "aaa.bbb.ccc".into(),
        };

        assert_eq!(
            String::from_utf8(params.to_body()).unwrap(),
            "grant_type=client_credentials\
             &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
             &client_assertion=aaa.bbb.ccc"
        );
    }
}

//! # Redirects show no secret
//!
//! Each exchange answered by a redirect to a URL holding secrets: its
//! error's `Display` and `Debug`, and the request URL it logs, show none of
//! them. The capturing logger is process-wide, so these tests live alone in
//! this binary, each coroutine driven by hand on the scripted host.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use core::{cell::RefCell, error::Error, mem};

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use std::thread_local;

use io_http::coroutine::HttpOutput;
use io_oauth::{
    rfc6749::{
        access_token_request::{
            Oauth20AccessTokenRequestError, Oauth20AccessTokenRequestParams,
            oauth20_access_token_request,
        },
        client_credentials::{
            Oauth20ClientCredentialsRequestError, Oauth20ClientCredentialsRequestParams,
            oauth20_client_credentials_request,
        },
        refresh_access_token::{
            Oauth20AccessTokenRefreshError, Oauth20AccessTokenRefreshParams,
            oauth20_access_token_refresh,
        },
    },
    rfc7009::revoke::{Oauth20TokenRevokeError, Oauth20TokenRevokeParams, oauth20_token_revoke},
    rfc7523::{
        auth_grant::{
            Oauth20JwtBearerGrantRequestError, Oauth20JwtBearerGrantRequestParams,
            oauth20_jwt_bearer_grant_request,
        },
        client_auth::{
            Oauth20JwtBearerClientCredentialsRequestError,
            Oauth20JwtBearerClientCredentialsRequestParams,
            oauth20_jwt_bearer_client_credentials_request,
        },
    },
    rfc7591::register::{
        Oauth20ClientRegisterError, Oauth20ClientRegisterParams, oauth20_client_register,
    },
    rfc8628::{
        auth::{
            Oauth20DeviceAuthRequestError, Oauth20DeviceAuthRequestParams,
            oauth20_device_auth_request,
        },
        token::{
            Oauth20DeviceAccessTokenRequestError, Oauth20DeviceAccessTokenRequestParams,
            oauth20_device_access_token_request,
        },
    },
};
use log::{LevelFilter, Log, Metadata, Record, set_logger, set_max_level};

use crate::scripted::{IO, post, script, send_with};

/// An endpoint holding a userinfo and a token in its query.
const SECRET_URL: &str = "https://alice:hunter2@example.test/token?token=s3cr3t";

/// The secrets of [`SECRET_URL`] and [`secret_redirect`].
const SECRETS: [&str; 4] = ["alice", "hunter2", "s3cr3t", "frag"];

thread_local! {
    /// The log lines of the running thread, captured by [`logged`].
    static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// The logger [`logged`] installs, keeping each line in [`LINES`].
struct Capture;

impl Log for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &Record<'_>) {
        LINES.with_borrow_mut(|lines| lines.push(record.args().to_string()));
    }

    fn flush(&self) {}
}

/// A redirect to a URL holding a userinfo, a token in its query and a
/// fragment.
fn secret_redirect() -> Vec<HttpOutput<'static>> {
    let location = "https://alice:hunter2@other.test/x?token=s3cr3t#frag";
    vec![send_with(302, &[("Location", location)])]
}

/// Asserts that `err`, the error of a coroutine sent to [`SECRET_URL`] and
/// answered [`secret_redirect`], shows the redirect target in its `Display`
/// and its `Debug` with no secret, and that `logs` holds the request URL
/// with no secret either.
fn assert_redirect_redacted(err: &impl Error, logs: &str) {
    let display = err.to_string();
    let debug = format!("{err:?}");
    let target = "https://[REDACTED]@other.test/x?token=[REDACTED]";

    assert!(display.ends_with(target), "display: {display}");
    assert!(debug.contains(&format!("\"{target}\"")), "debug: {debug}");
    assert!(logs.contains("url: https://[REDACTED]@example.test/token?token=[REDACTED]"));

    for secret in SECRETS {
        assert!(!display.contains(secret), "{secret} in display: {display}");
        assert!(!debug.contains(secret), "{secret} in debug: {debug}");
        assert!(!logs.contains(secret), "{secret} in logs: {logs}");
    }
}

/// Runs `f`, and gives its output and the lines it logged on this thread,
/// at every level.
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let _ = set_logger(&Capture);
    set_max_level(LevelFilter::Trace);
    LINES.with_borrow_mut(Vec::clear);

    let output = f();
    let lines = LINES.with_borrow_mut(mem::take);
    (output, lines.join("\n"))
}

#[test]
fn an_access_token_request_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = Oauth20AccessTokenRequestParams {
            code: "code".into(),
            redirect_uri: None,
            client_id: "client".into(),
            client_secret: None,
            pkce_code_verifier: None,
            resource: Vec::new(),
        };

        let coroutine = oauth20_access_token_request(IO, post(SECRET_URL), params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20AccessTokenRequestError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

#[test]
fn a_client_credentials_request_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = Oauth20ClientCredentialsRequestParams::default();
        let coroutine = oauth20_client_credentials_request(IO, post(SECRET_URL), params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20ClientCredentialsRequestError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

#[test]
fn an_access_token_refresh_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = Oauth20AccessTokenRefreshParams::new("client", "token");
        let coroutine = oauth20_access_token_refresh(IO, post(SECRET_URL), params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20AccessTokenRefreshError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

#[test]
fn a_token_revoke_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = Oauth20TokenRevokeParams::new("client", "token");
        let coroutine = oauth20_token_revoke(IO, post(SECRET_URL), params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20TokenRevokeError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

#[test]
fn a_jwt_bearer_grant_request_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = Oauth20JwtBearerGrantRequestParams {
            assertion: "aaa.bbb.ccc".into(),
            scope: Default::default(),
        };

        let coroutine = oauth20_jwt_bearer_grant_request(IO, post(SECRET_URL), params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20JwtBearerGrantRequestError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

#[test]
fn a_jwt_bearer_client_credentials_request_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = Oauth20JwtBearerClientCredentialsRequestParams {
            client_id: None,
            scope: Default::default(),
            client_assertion: "aaa.bbb.ccc".into(),
        };

        let http = post(SECRET_URL);
        let coroutine = oauth20_jwt_bearer_client_credentials_request(IO, http, params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20JwtBearerClientCredentialsRequestError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

#[test]
fn a_client_register_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = &Oauth20ClientRegisterParams::default();
        let coroutine = oauth20_client_register(IO, post(SECRET_URL), params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20ClientRegisterError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

#[test]
fn a_device_auth_request_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = Oauth20DeviceAuthRequestParams {
            client_id: "client".into(),
            scope: Default::default(),
        };

        let coroutine = oauth20_device_auth_request(IO, post(SECRET_URL), params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20DeviceAuthRequestError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

#[test]
fn a_device_access_token_request_redirect_shows_no_secret() {
    let (result, logs) = logged(|| {
        let params = Oauth20DeviceAccessTokenRequestParams {
            client_id: "client".into(),
            device_code: "device".into(),
        };

        let http = post(SECRET_URL);
        let coroutine = oauth20_device_access_token_request(IO, http, params);
        script(coroutine, secret_redirect()).output
    });

    let Err(err @ Oauth20DeviceAccessTokenRequestError::Redirect { .. }) = result else {
        panic!("expected a redirect, got {result:?}");
    };

    assert_redirect_redacted(&err, &logs);
}

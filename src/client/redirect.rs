//! # OAuth 2.0 redirect listener
//!
//! The local listener waiting for the authorization redirect of the
//! authorization code grant, single-shot and filtering stray connections.

use core::{str, time::Duration};

use alloc::{format, string::ToString};

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpListener},
    time::Instant,
};

use url::Url;

use crate::{client::error::Oauth20ClientError, rfc6749::state::Oauth20State};

const REDIRECT_LINE_MAX: usize = 8 * 1024;
const REDIRECT_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Waits on a local TCP listener for the authorization redirect and returns
/// the redirected URL (carrying `code` and `state`).
///
/// Single-shot: the listener closes once one redirect is handled, answering a
/// `200 OK` placeholder. The PKCE verifier and original state are the caller's
/// to track and to validate. Connections are filtered as in
/// [`oauth20_redirect_await_on`].
pub fn oauth20_redirect_await(
    redirect_uri: &Url,
    expected_state: Option<&Oauth20State>,
) -> Result<Url, Oauth20ClientError> {
    let host = redirect_uri
        .host_str()
        .ok_or_else(|| Oauth20ClientError::UrlMissingHost(redirect_uri.to_string()))?;
    let port = redirect_uri
        .port_or_known_default()
        .ok_or_else(|| Oauth20ClientError::UrlMissingPort(redirect_uri.to_string()))?;

    let listener = TcpListener::bind((host, port))?;
    oauth20_redirect_await_on(&listener, redirect_uri, expected_state)
}

/// Waits on `listener` for the authorization redirect sent to
/// `redirect_uri`, and returns the redirected URL.
///
/// The caller binds the listener, typically before handing out the
/// authorization URL, so no other process can take the port in between.
/// Single-shot, as [`oauth20_redirect_await`].
///
/// Only a `GET` to the path of `redirect_uri` carrying a `code` or an `error`
/// ends the wait, and only when it echoes `expected_state` if one is given.
/// Any other connection is dropped: it has 5 seconds to send a request line
/// of at most 8 KiB, and is answered `404 Not Found`.
pub fn oauth20_redirect_await_on(
    listener: &TcpListener,
    redirect_uri: &Url,
    expected_state: Option<&Oauth20State>,
) -> Result<Url, Oauth20ClientError> {
    let scheme = redirect_uri.scheme();
    let host = redirect_uri
        .host_str()
        .ok_or_else(|| Oauth20ClientError::UrlMissingHost(redirect_uri.to_string()))?;
    let port = redirect_uri
        .port_or_known_default()
        .ok_or_else(|| Oauth20ClientError::UrlMissingPort(redirect_uri.to_string()))?;

    loop {
        let (mut stream, _) = listener.accept()?;
        let start = Instant::now();
        let mut head = [0u8; REDIRECT_LINE_MAX];
        let mut len = 0;

        while len < head.len() && !head[..len].contains(&b'\n') {
            let left = REDIRECT_READ_TIMEOUT.saturating_sub(start.elapsed());

            if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
                break;
            }

            match stream.read(&mut head[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }

        let line = match head[..len].iter().position(|byte| *byte == b'\n') {
            Some(end) => str::from_utf8(&head[..end]).unwrap_or_default(),
            None => "",
        };

        let mut tokens = line.split_ascii_whitespace();
        let method = tokens.next();
        let target = tokens.next().unwrap_or_default();

        let redirected = if method == Some("GET") && target.starts_with('/') {
            format!("{scheme}://{host}:{port}{target}")
                .parse::<Url>()
                .ok()
        } else {
            None
        };

        let redirected = redirected.filter(|url| {
            let mut has_outcome = false;
            let mut state = None;

            for (key, val) in url.query_pairs() {
                if key.eq_ignore_ascii_case("code") || key.eq_ignore_ascii_case("error") {
                    has_outcome = true;
                } else if key.eq_ignore_ascii_case("state") {
                    state = Some(val);
                }
            }

            let has_state = match expected_state {
                Some(expected) => state.is_some_and(|got| got.as_bytes() == expected.expose()),
                None => true,
            };

            url.path() == redirect_uri.path() && has_outcome && has_state
        });

        let Some(redirected) = redirected else {
            let _ = stream.write_all(b"HTTP/1.0 404 Not Found\r\n\r\n");
            continue;
        };

        let page =
            b"HTTP/1.0 200 OK\r\n\r\nAuthorization response received, you can close this page";
        let _ = stream.write_all(page);
        let _ = stream.shutdown(Shutdown::Both);

        return Ok(redirected);
    }
}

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

/// The answer to the redirect the wait ends on, a success or an error
/// alike: it tells the user the response came, not that it succeeded.
const REDIRECT_PAGE: &[u8] =
    b"HTTP/1.0 200 OK\r\n\r\nAuthorization response received, you can close this page";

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
    redirect_uri
        .host_str()
        .ok_or_else(|| Oauth20ClientError::UrlMissingHost(redirect_uri.to_string()))?;
    redirect_uri
        .port_or_known_default()
        .ok_or_else(|| Oauth20ClientError::UrlMissingPort(redirect_uri.to_string()))?;

    loop {
        let (mut stream, _) = listener.accept()?;
        let start = Instant::now();
        let mut head = [0u8; REDIRECT_LINE_MAX];
        let mut len = 0;

        while len < head.len() && !head[..len].contains(&b'\n') {
            let Some(left) = oauth20_redirect_read_left(start.elapsed()) else {
                break;
            };

            if stream.set_read_timeout(Some(left)).is_err() {
                break;
            }

            match stream.read(&mut head[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }

        let redirected = oauth20_redirect_match(&head[..len], redirect_uri, expected_state);

        let Some(redirected) = redirected else {
            let _ = stream.write_all(b"HTTP/1.0 404 Not Found\r\n\r\n");
            continue;
        };

        let _ = stream.write_all(REDIRECT_PAGE);
        let _ = stream.shutdown(Shutdown::Both);

        return Ok(redirected);
    }
}

/// The time a connection has left to send its request line, `elapsed`
/// after it was accepted: none once [`REDIRECT_READ_TIMEOUT`] is spent.
fn oauth20_redirect_read_left(elapsed: Duration) -> Option<Duration> {
    let left = REDIRECT_READ_TIMEOUT.saturating_sub(elapsed);
    (!left.is_zero()).then_some(left)
}

/// The URL a connection whose first bytes are `head` was redirected to,
/// if it is the authorization redirect: a `GET` of an origin-form target
/// on the path of `redirect_uri`, carrying a `code` or an `error`, and
/// echoing `expected_state` if one is given. A request line longer than
/// `head`, with no line feed, matches nothing.
fn oauth20_redirect_match(
    head: &[u8],
    redirect_uri: &Url,
    expected_state: Option<&Oauth20State>,
) -> Option<Url> {
    let scheme = redirect_uri.scheme();
    let host = redirect_uri.host_str()?;
    let port = redirect_uri.port_or_known_default()?;

    let line = match head.iter().position(|byte| *byte == b'\n') {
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

    redirected.filter(|url| {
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
    })
}

#[cfg(test)]
mod tests {
    use core::{str, time::Duration};

    use alloc::string::String;

    use url::{Position, Url};

    use crate::{
        client::redirect::{
            REDIRECT_LINE_MAX, REDIRECT_PAGE, oauth20_redirect_match, oauth20_redirect_read_left,
        },
        rfc6749::state::Oauth20State,
    };

    /// The redirect each stray request is told from.
    const REDIRECT: &[u8] = b"GET /cb?code=c&state=s HTTP/1.1\r\nHost: x\r\n\r\n";

    /// The path and query `head` matches as a redirect to
    /// `http://127.0.0.1:8080/cb`, if any.
    fn matched(head: &[u8], state: Option<&[u8]>) -> Option<String> {
        let redirect_uri: Url = "http://127.0.0.1:8080/cb".parse().unwrap();
        let state = state.map(|state| Oauth20State::try_from(state).unwrap());
        let url = oauth20_redirect_match(head, &redirect_uri, state.as_ref())?;
        Some(String::from(&url[Position::BeforePath..]))
    }

    #[test]
    fn the_redirect_matches_with_its_origin() {
        let redirect_uri: Url = "http://127.0.0.1:8080/cb".parse().unwrap();
        let url = oauth20_redirect_match(REDIRECT, &redirect_uri, None).unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:8080/cb?code=c&state=s");
    }

    #[test]
    fn a_request_to_another_path_is_skipped() {
        assert_eq!(matched(b"GET /favicon.ico HTTP/1.1\r\n\r\n", None), None);
        assert_eq!(matched(REDIRECT, None).unwrap(), "/cb?code=c&state=s");
    }

    #[test]
    fn a_request_without_code_or_error_is_skipped() {
        assert_eq!(matched(b"GET /cb?state=s HTTP/1.1\r\n\r\n", None), None);
    }

    #[test]
    fn a_request_that_is_not_a_get_is_skipped() {
        let stray = b"POST /cb?code=x&state=y HTTP/1.1\r\n\r\n";
        assert_eq!(matched(stray, None), None);
    }

    #[test]
    fn a_target_outside_origin_form_is_skipped() {
        let stray = b"GET @x.test/cb?code=x&state=y HTTP/1.1\r\n\r\n";
        assert_eq!(matched(stray, None), None);
    }

    #[test]
    fn a_request_line_over_the_cap_is_skipped() {
        assert_eq!(matched(&[b'A'; REDIRECT_LINE_MAX], None), None);
    }

    #[test]
    fn a_silent_connection_is_dropped_after_the_read_timeout() {
        let left = |secs| oauth20_redirect_read_left(Duration::from_secs(secs));

        assert_eq!(left(0), Some(Duration::from_secs(5)));
        assert_eq!(left(4), Some(Duration::from_secs(1)));
        assert_eq!(left(5), None);
        assert_eq!(left(6), None);
    }

    #[test]
    fn a_request_echoing_another_state_is_skipped() {
        let stray = b"GET /cb?code=x&state=forged HTTP/1.1\r\n\r\n";
        assert_eq!(matched(stray, Some(b"s")), None);
        assert_eq!(matched(REDIRECT, Some(b"s")).unwrap(), "/cb?code=c&state=s");
    }

    #[test]
    fn a_request_echoing_no_state_is_skipped() {
        let stray = b"GET /cb?error=access_denied HTTP/1.1\r\n\r\n";
        assert_eq!(matched(stray, Some(b"s")), None);
    }

    #[test]
    fn a_redirect_carrying_an_error_is_not_answered_as_a_success() {
        let head = b"GET /cb?error=access_denied&state=s HTTP/1.1\r\nHost: x\r\n\r\n";
        let redirected = matched(head, Some(b"s")).unwrap();
        assert_eq!(redirected, "/cb?error=access_denied&state=s");

        let page = str::from_utf8(REDIRECT_PAGE).unwrap();
        assert!(page.starts_with("HTTP/1.0 200 OK"), "{page}");
        assert!(!page.contains("succeeded"), "{page}");
    }
}

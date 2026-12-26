//! # Exchange send
//!
//! The exchange every coroutine shares.
//!
//! A coroutine posts one body through io-http's [`HttpSend`] and sorts the
//! response by status: a success status is the coroutine's to parse, a
//! redirect and an error status without an OAuth error body end it with an
//! error, and an OAuth error body is the error params the caller reads.

use core::fmt;

use alloc::vec::Vec;

use io_free::{io::Io, vocab::Yields};
use io_http::{
    coroutine::{HttpSend, HttpSendError, HttpSendParams, http_send},
    rfc3986::redact::HttpUrlLog,
    rfc9110::{response::HttpResponse, send::HttpRedirect},
};
use log::{debug, trace};
use url::Url;

use crate::rfc6749::issue_access_token::{
    Oauth20AccessTokenErrorParams, Oauth20AccessTokenResponse, Oauth20AccessTokenSuccessParams,
    parse_http_date,
};

/// The content type of a form-urlencoded body.
pub(crate) const OAUTH20_FORM: &str = "application/x-www-form-urlencoded";

/// The errors every coroutine ends with, beside its own.
pub(crate) trait Oauth20SendError: From<HttpSendError> {
    /// The server answered an error status without an OAuth error body.
    fn status(code: u16) -> Self;

    /// The server answered a redirect to `url`.
    fn redirect(url: Url, code: u16) -> Self;
}

/// Writes the `Debug` of the `Redirect` variant of a coroutine error, its
/// URL shown as [`HttpUrlLog`] shows it: the server chose it, and may have
/// put a password or a token in it.
pub(crate) fn oauth20_redirect_debug(
    f: &mut fmt::Formatter<'_>,
    url: &Url,
    code: u16,
) -> fmt::Result {
    f.debug_struct("Redirect")
        .field("url", &HttpUrlLog(url.as_str()))
        .field("code", &code)
        .finish()
}

/// Sets the body of the request of `send`, and its content type.
pub(crate) fn oauth20_send_body(
    mut send: HttpSendParams,
    content_type: &str,
    body: Vec<u8>,
) -> HttpSendParams {
    send.request = send.request.header("Content-Type", content_type).body(body);

    send
}

/// Sends `send`, and gives the response of a success status, or the error
/// params `P` an error status carries.
///
/// `what` names the exchange in the log lines.
pub(crate) async fn oauth20_send<V, P, E>(
    io: Io<V>,
    send: HttpSendParams,
    what: &'static str,
) -> Result<Result<HttpResponse, P>, E>
where
    V: Yields<HttpSend>,
    P: for<'a> TryFrom<&'a [u8]>,
    E: Oauth20SendError,
{
    let url = send.request.url.clone();
    let response = http_send(io, send).await?;
    let status = *response.status;

    if response.status.is_success() {
        debug!("received {what} response");
        trace!("status: {status}");
        return Ok(Ok(response));
    }

    debug!("received {what} error response");
    trace!("status: {status}");

    if let Some(redirect) = HttpRedirect::from_response(&url, &response) {
        return Err(E::redirect(redirect.url, status));
    }

    match P::try_from(response.body.as_slice()) {
        Ok(params) => Ok(Err(params)),
        Err(_) => Err(E::status(status)),
    }
}

/// Sends `send` to a token endpoint, and gives the issued token or the
/// error params, the issuance instant read from the `Date` header.
pub(crate) async fn oauth20_token_send<V, E>(
    io: Io<V>,
    send: HttpSendParams,
    what: &'static str,
) -> Result<Oauth20AccessTokenResponse, E>
where
    V: Yields<HttpSend>,
    E: Oauth20SendError + From<serde_json::Error>,
{
    let sent = oauth20_send::<_, Oauth20AccessTokenErrorParams, E>(io, send, what);

    let response = match sent.await? {
        Ok(response) => response,
        Err(params) => return Ok(Err(params)),
    };

    let mut token = Oauth20AccessTokenSuccessParams::try_from(response.body.as_slice())?;
    token.issued_at = response.header("date").and_then(parse_http_date);
    Ok(Ok(token))
}

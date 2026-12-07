//! # OAuth 2.0 std client
//!
//! [`Oauth20ClientStd`], the blocking client over io-http's `HttpClientStd`
//! and pimalaya-stream's `NetHost`, and its wait for a device access token,
//! answered by pimalaya-stream's `TimeHost`.

#[cfg(feature = "jwt-bearer")]
use core::time::Duration;
use core::{fmt, future::Future, pin::pin};

#[cfg(feature = "jwt-bearer")]
use alloc::string::ToString;
use alloc::{boxed::Box, string::String};

#[cfg(feature = "jwt-bearer")]
use std::time::{SystemTime, UNIX_EPOCH};

use io_free::{
    buffer::ReadBufferNone,
    io::Io,
    pump::{Pump, PumpState},
};
use io_http::{
    client::{HttpClient, HttpClientError, HttpClientStd},
    coroutine::{HttpSendParams, http_send},
    rfc3986::redact::HttpUrlLog,
    rfc7617::basic::HttpAuthBasic,
};
use pimalaya_stream::{net::NetHost, time::TimeHost};
use secrecy::{ExposeSecret, SecretString};
use url::{Url, form_urlencoded::byte_serialize};

#[cfg(feature = "jwt-bearer")]
use crate::rfc7523::assertion::{Oauth20JwtBearerClaims, Oauth20JwtBearerKey};
use crate::{
    client::{
        IO, Oauth20Client,
        error::Oauth20ClientError,
        oauth20_post,
        std::host::{Oauth20StdAwait, Oauth20StdAwaitOutput, Oauth20StdAwaitYield},
    },
    rfc6749::issue_access_token::Oauth20AccessTokenResponse,
    rfc8628::{
        auth::Oauth20DeviceAuthSuccessParams,
        token_await::{Oauth20DeviceAccessTokenAwaitParams, oauth20_device_access_token_await},
    },
};

/// Std-blocking OAuth 2.0 client of one authorization server: io-http's
/// [`HttpClientStd`], keeping one connection per origin over
/// pimalaya-stream's [`NetHost`], and the client's own identity.
///
/// Connections open as the exchanges need them, plain TCP for `http://`
/// and TLS for `https://`, with the TLS and the proxy of the host's
/// default profile.
pub struct Oauth20ClientStd {
    http: HttpClientStd,
    /// The token endpoint the client issues requests against.
    pub token_endpoint: Url,
    /// The client identifier.
    pub client_id: String,
    /// The client secret, for confidential clients.
    ///
    /// Sent with the client identifier as HTTP Basic credentials, both
    /// form-urlencoded first: letters, digits and `*-._~` stay literal. Leave
    /// the `client_secret` of the request params unset then: a client
    /// authenticates once per request.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1>
    pub client_secret: Option<SecretString>,
    /// The clock and the sleeps of [`Self::device_access_token_await`].
    ///
    /// Sleeps run to their end by default: set a
    /// [`TimeHost::interruptible`] one to end the wait from another
    /// thread.
    pub time: TimeHost,
}

impl Oauth20ClientStd {
    /// Builds a client of the authorization server whose token endpoint is
    /// `token_endpoint`, opening its connections on `host`.
    ///
    /// Its HTTP client is io-http's `HttpClientStd::new(host)`: it offers
    /// `http/1.1` through ALPN and waits `HTTP_READ_TIMEOUT` (60 s) for a
    /// read, both tuned through [`Self::http`].
    pub fn new(host: NetHost, token_endpoint: Url, client_id: impl Into<String>) -> Self {
        Self {
            http: HttpClientStd::new(host),
            token_endpoint,
            client_id: client_id.into(),
            client_secret: None,
            time: TimeHost::new(),
        }
    }

    /// The HTTP client answering the exchanges: its layer (ALPN, head
    /// limit) and its `read_timeout` are the OAuth client's.
    pub fn http(&mut self) -> &mut HttpClientStd {
        &mut self.http
    }

    /// Signs a JWT bearer assertion, defaulting the claims the
    /// coroutine layer leaves to the caller.
    ///
    /// An empty `aud` defaults to the token endpoint, an unset `iat`
    /// to the system clock's now, and an unset `exp` to now plus
    /// `validity`. Claims already set are kept, so the clock-free
    /// explicit path stays available by setting them all (or by
    /// calling [`Oauth20JwtBearerKey::sign`] directly).
    #[cfg(feature = "jwt-bearer")]
    pub fn jwt_bearer_assertion_sign(
        &self,
        key: &Oauth20JwtBearerKey,
        mut claims: Oauth20JwtBearerClaims<'_>,
        x5t: Option<&str>,
        validity: Duration,
    ) -> Result<SecretString, Oauth20ClientError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if claims.aud.is_empty() {
            claims.aud = self.token_endpoint.to_string().into();
        }
        if claims.iat.is_none() {
            claims.iat = Some(now);
        }
        if claims.exp.is_none() {
            claims.exp = Some(now + validity.as_secs());
        }

        Ok(key.sign(&claims, x5t)?)
    }

    /// Polls the token endpoint until the end user completes or denies the
    /// device authorization, then returns the token response.
    ///
    /// Runs [`oauth20_device_access_token_await`], its clock and its sleeps
    /// answered by [`Self::time`]: it blocks through the polling interval
    /// before each attempt (raised by 5 s on `slow_down`, doubled up to one
    /// minute on a network failure), and gives up with
    /// [`Oauth20ClientError::DeviceCodeExpired`] past the code lifetime,
    /// which no sleep outlasts. An interrupted sleep ends it with
    /// [`Oauth20ClientError::DeviceAccessTokenAwaitInterrupted`].
    ///
    /// Each attempt goes on a fresh connection, servers rarely keeping the
    /// socket alive that long (`HttpClientStd::close_connections`).
    pub fn device_access_token_await(
        &mut self,
        device: &Oauth20DeviceAuthSuccessParams,
    ) -> Result<Oauth20AccessTokenResponse, Oauth20ClientError> {
        let send = self.post(&self.token_endpoint);

        let params = Oauth20DeviceAccessTokenAwaitParams {
            client_id: self.client_id.clone().into(),
            device,
        };

        let io = Io::<Oauth20StdAwait>::new();
        let coroutine = pin!(oauth20_device_access_token_await(io, send, params));
        let mut pump = Pump::<Oauth20StdAwait, _, _>::new(coroutine, ReadBufferNone::default());

        loop {
            let (request, answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => return Ok(output?),
            };

            match request {
                Oauth20StdAwaitYield::Send(params) => {
                    self.http.close_connections();

                    let exchange = async { Ok::<_, HttpClientError>(http_send(IO, params).await) };

                    let sent = match self.http.run(exchange) {
                        Ok(sent) => sent,
                        Err(err) => return Err(Oauth20ClientError::Transport(Box::new(err))),
                    };

                    answer.reply(Oauth20StdAwaitOutput::Send(sent));
                }
                Oauth20StdAwaitYield::Now(()) => self.time.answer_now(answer),
                Oauth20StdAwaitYield::Sleep(duration) => self.time.answer_sleep(duration, answer),
            }
        }
    }
}

impl Oauth20Client for Oauth20ClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, Oauth20ClientError>
    where
        F: Future<Output = Result<T, E>>,
        Oauth20ClientError: From<E>,
    {
        let coroutine = async { Ok::<_, HttpClientError>(coroutine.await) };

        match self.http.run(coroutine) {
            Ok(output) => Ok(output?),
            Err(err) => Err(Oauth20ClientError::Transport(Box::new(err))),
        }
    }

    fn token_endpoint(&self) -> &Url {
        &self.token_endpoint
    }

    /// The `POST` to `endpoint`, carrying the client's HTTP Basic
    /// credentials when it holds a secret.
    fn post(&self, endpoint: &Url) -> HttpSendParams {
        let mut send = oauth20_post(endpoint);

        if let Some(secret) = &self.client_secret {
            let id = form_urlencode(self.client_id.as_bytes());
            let secret = form_urlencode(secret.expose_secret().as_bytes());
            let creds = HttpAuthBasic::new(id, secret);
            send.request = send
                .request
                .header("Authorization", creds.to_authorization());
        }

        send
    }
}

impl fmt::Debug for Oauth20ClientStd {
    /// Shows the HTTP client as io-http shows it (its host and buffers
    /// hidden), the token endpoint redacted as [`HttpUrlLog`] does, the
    /// client id, and the client secret redacted.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Oauth20ClientStd")
            .field("http", &self.http)
            .field("token_endpoint", &HttpUrlLog(self.token_endpoint.as_str()))
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .field("time", &self.time)
            .finish()
    }
}

mod host {
    //! The vocabulary of the std client's wait for a device access token:
    //! the exchange every coroutine asks, and the time requests.

    use io_free::{
        time::{TimeNow, TimeSleep},
        vocab,
    };
    use io_http::coroutine::HttpSend;

    vocab! {
        Oauth20StdAwait, Oauth20StdAwaitYield, Oauth20StdAwaitOutput {
            Send(HttpSend),
            Now(TimeNow),
            Sleep(TimeSleep),
        }
    }
}

/// Form-urlencodes `bytes`, the RFC 3986 unreserved characters kept literal:
/// a server comparing the raw credentials only knows a literal `~`.
fn form_urlencode(bytes: &[u8]) -> String {
    byte_serialize(bytes)
        .map(|part| if part == "%7E" { "~" } else { part })
        .collect()
}

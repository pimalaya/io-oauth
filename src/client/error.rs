//! # OAuth 2.0 client error
//!
//! The error of every client exchange, and the walk telling a network
//! failure from a refusal of the authorization server.

use core::{error::Error, fmt};

use alloc::{boxed::Box, string::String};

#[cfg(feature = "std")]
use std::io;

use io_free::time::TimeInterrupted;
use io_http::coroutine::{HttpSendError, http_send_error};

#[cfg(feature = "jwt-bearer")]
use crate::rfc7523::assertion::Oauth20JwtBearerSignError;
use crate::{
    rfc6749::{
        access_token_request::Oauth20AccessTokenRequestError,
        client_credentials::Oauth20ClientCredentialsRequestError,
        refresh_access_token::Oauth20AccessTokenRefreshError,
    },
    rfc7009::revoke::Oauth20TokenRevokeError,
    rfc7523::{
        auth_grant::Oauth20JwtBearerGrantRequestError,
        client_auth::Oauth20JwtBearerClientCredentialsRequestError,
    },
    rfc7591::register::Oauth20ClientRegisterError,
    rfc8628::{
        auth::Oauth20DeviceAuthRequestError, token::Oauth20DeviceAccessTokenRequestError,
        token_await::Oauth20DeviceAccessTokenAwaitError,
    },
};

/// Errors returned by the client surfaces.
///
/// Every variant but [`Self::DeviceCodeExpired`],
/// [`Self::DeviceAccessTokenAwaitInterrupted`], [`Self::UrlMissingHost`]
/// and [`Self::UrlMissingPort`] is transparent: it shows its inner error's
/// message and hands on its inner error's source.
#[derive(Debug)]
pub enum Oauth20ClientError {
    /// The redirect listener failed.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    Io(io::Error),
    /// The authorization code exchange failed.
    AccessTokenRequest(Oauth20AccessTokenRequestError),
    /// The token refresh failed.
    AccessTokenRefresh(Oauth20AccessTokenRefreshError),
    /// The client credentials exchange failed.
    ClientCredentialsRequest(Oauth20ClientCredentialsRequestError),
    /// The device authorization request failed.
    DeviceAuthRequest(Oauth20DeviceAuthRequestError),
    /// A device access token poll failed.
    DeviceAccessTokenRequest(Oauth20DeviceAccessTokenRequestError),
    /// The device code expired before the user completed the flow.
    DeviceCodeExpired,
    /// The host interrupted the wait for a device access token.
    DeviceAccessTokenAwaitInterrupted(TimeInterrupted),
    /// The JWT bearer grant exchange failed.
    JwtBearerGrantRequest(Oauth20JwtBearerGrantRequestError),
    /// The JWT-authenticated client credentials exchange failed.
    JwtBearerClientCredentialsRequest(Oauth20JwtBearerClientCredentialsRequestError),
    /// The JWT bearer assertion could not be signed.
    #[cfg(feature = "jwt-bearer")]
    JwtBearerSign(Oauth20JwtBearerSignError),
    /// The token revocation failed.
    TokenRevoke(Oauth20TokenRevokeError),
    /// The client registration failed.
    ClientRegister(Oauth20ClientRegisterError),
    /// A bare HTTP exchange run on the client failed, such as io-http's
    /// `http_send` probing an endpoint.
    HttpSend(HttpSendError),
    /// The redirect URI has no host.
    UrlMissingHost(String),
    /// The redirect URI has no port and no known default.
    UrlMissingPort(String),
    /// The implementor's own transport failed.
    ///
    /// `Oauth20ClientStd` answers its network failures to the coroutine,
    /// so they come back in the exchange's error; this variant is for
    /// failures outside any coroutine, such as a JNI upcall or a
    /// runtime-specific socket error.
    Transport(Box<dyn Error + Send + Sync>),
}

impl Oauth20ClientError {
    /// The [`HttpSendError`] of the exchange that failed, if any, a
    /// refusal apart (io-http's [`http_send_error`]): the connection could
    /// not be opened, was lost once the exchange started, or the response
    /// could not be read. A caller tells a network failure, worth a retry
    /// later, from a refusal of the authorization server.
    ///
    /// `None` for a failure of OAuth's own: an error status, an OAuth
    /// error body, a redirect, a response that does not parse, an expired
    /// device code, an interrupted wait.
    ///
    /// The send variant of each exchange error is transparent, so its
    /// [`HttpSendError`] is handed to the walk rather than found in the
    /// source chain, which skips it.
    pub fn http_send_error(&self) -> Option<&HttpSendError> {
        use Oauth20AccessTokenRefreshError::SendHttpRefresh;
        use Oauth20AccessTokenRequestError::SendHttpRequest as AccessTokenSend;
        use Oauth20ClientCredentialsRequestError::SendHttpRequest as ClientCredentialsSend;
        use Oauth20ClientRegisterError::SendHttpRegister;
        use Oauth20DeviceAccessTokenRequestError::SendHttpRequest as DeviceTokenSend;
        use Oauth20DeviceAuthRequestError::SendHttpRequest as DeviceAuthSend;
        use Oauth20JwtBearerClientCredentialsRequestError::SendHttpRequest as JwtClientSend;
        use Oauth20JwtBearerGrantRequestError::SendHttpRequest as JwtGrantSend;
        use Oauth20TokenRevokeError::SendHttpRevoke;

        let err = match self {
            Self::AccessTokenRequest(AccessTokenSend(err))
            | Self::AccessTokenRefresh(SendHttpRefresh(err))
            | Self::ClientCredentialsRequest(ClientCredentialsSend(err))
            | Self::DeviceAuthRequest(DeviceAuthSend(err))
            | Self::DeviceAccessTokenRequest(DeviceTokenSend(err))
            | Self::JwtBearerGrantRequest(JwtGrantSend(err))
            | Self::JwtBearerClientCredentialsRequest(JwtClientSend(err))
            | Self::TokenRevoke(SendHttpRevoke(err))
            | Self::ClientRegister(SendHttpRegister(err))
            | Self::HttpSend(err) => err,
            Self::Transport(err) => return http_send_error(err.as_ref()),
            _ => return None,
        };

        http_send_error(err)
    }
}

impl fmt::Display for Oauth20ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "std")]
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::AccessTokenRequest(err) => fmt::Display::fmt(err, f),
            Self::AccessTokenRefresh(err) => fmt::Display::fmt(err, f),
            Self::ClientCredentialsRequest(err) => fmt::Display::fmt(err, f),
            Self::DeviceAuthRequest(err) => fmt::Display::fmt(err, f),
            Self::DeviceAccessTokenRequest(err) => fmt::Display::fmt(err, f),
            Self::DeviceCodeExpired => {
                f.write_str("OAuth 2.0 device code expired before the user completed authorization")
            }
            Self::DeviceAccessTokenAwaitInterrupted(_) => {
                f.write_str("OAuth 2.0 device access token wait interrupted")
            }
            Self::JwtBearerGrantRequest(err) => fmt::Display::fmt(err, f),
            Self::JwtBearerClientCredentialsRequest(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "jwt-bearer")]
            Self::JwtBearerSign(err) => fmt::Display::fmt(err, f),
            Self::TokenRevoke(err) => fmt::Display::fmt(err, f),
            Self::ClientRegister(err) => fmt::Display::fmt(err, f),
            Self::HttpSend(err) => fmt::Display::fmt(err, f),
            Self::UrlMissingHost(url) => write!(f, "OAuth 2.0 URL `{url}` has no host"),
            Self::UrlMissingPort(url) => write!(f, "OAuth 2.0 URL `{url}` has no port"),
            Self::Transport(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for Oauth20ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            #[cfg(feature = "std")]
            Self::Io(err) => err.source(),
            Self::AccessTokenRequest(err) => err.source(),
            Self::AccessTokenRefresh(err) => err.source(),
            Self::ClientCredentialsRequest(err) => err.source(),
            Self::DeviceAuthRequest(err) => err.source(),
            Self::DeviceAccessTokenRequest(err) => err.source(),
            Self::DeviceAccessTokenAwaitInterrupted(err) => Some(err),
            Self::JwtBearerGrantRequest(err) => err.source(),
            Self::JwtBearerClientCredentialsRequest(err) => err.source(),
            #[cfg(feature = "jwt-bearer")]
            Self::JwtBearerSign(err) => err.source(),
            Self::TokenRevoke(err) => err.source(),
            Self::ClientRegister(err) => err.source(),
            Self::HttpSend(err) => err.source(),
            Self::Transport(err) => err.source(),
            Self::DeviceCodeExpired | Self::UrlMissingHost(_) | Self::UrlMissingPort(_) => None,
        }
    }
}

#[cfg(feature = "std")]
impl From<io::Error> for Oauth20ClientError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<Oauth20AccessTokenRequestError> for Oauth20ClientError {
    fn from(err: Oauth20AccessTokenRequestError) -> Self {
        Self::AccessTokenRequest(err)
    }
}

impl From<Oauth20AccessTokenRefreshError> for Oauth20ClientError {
    fn from(err: Oauth20AccessTokenRefreshError) -> Self {
        Self::AccessTokenRefresh(err)
    }
}

impl From<Oauth20ClientCredentialsRequestError> for Oauth20ClientError {
    fn from(err: Oauth20ClientCredentialsRequestError) -> Self {
        Self::ClientCredentialsRequest(err)
    }
}

impl From<Oauth20DeviceAuthRequestError> for Oauth20ClientError {
    fn from(err: Oauth20DeviceAuthRequestError) -> Self {
        Self::DeviceAuthRequest(err)
    }
}

impl From<Oauth20DeviceAccessTokenRequestError> for Oauth20ClientError {
    fn from(err: Oauth20DeviceAccessTokenRequestError) -> Self {
        Self::DeviceAccessTokenRequest(err)
    }
}

impl From<Oauth20DeviceAccessTokenAwaitError> for Oauth20ClientError {
    fn from(err: Oauth20DeviceAccessTokenAwaitError) -> Self {
        match err {
            Oauth20DeviceAccessTokenAwaitError::Request(err) => Self::DeviceAccessTokenRequest(err),
            Oauth20DeviceAccessTokenAwaitError::DeviceCodeExpired => Self::DeviceCodeExpired,
            Oauth20DeviceAccessTokenAwaitError::Interrupted(err) => {
                Self::DeviceAccessTokenAwaitInterrupted(err)
            }
        }
    }
}

impl From<Oauth20JwtBearerGrantRequestError> for Oauth20ClientError {
    fn from(err: Oauth20JwtBearerGrantRequestError) -> Self {
        Self::JwtBearerGrantRequest(err)
    }
}

impl From<Oauth20JwtBearerClientCredentialsRequestError> for Oauth20ClientError {
    fn from(err: Oauth20JwtBearerClientCredentialsRequestError) -> Self {
        Self::JwtBearerClientCredentialsRequest(err)
    }
}

#[cfg(feature = "jwt-bearer")]
impl From<Oauth20JwtBearerSignError> for Oauth20ClientError {
    fn from(err: Oauth20JwtBearerSignError) -> Self {
        Self::JwtBearerSign(err)
    }
}

impl From<Oauth20TokenRevokeError> for Oauth20ClientError {
    fn from(err: Oauth20TokenRevokeError) -> Self {
        Self::TokenRevoke(err)
    }
}

impl From<Oauth20ClientRegisterError> for Oauth20ClientError {
    fn from(err: Oauth20ClientRegisterError) -> Self {
        Self::ClientRegister(err)
    }
}

impl From<HttpSendError> for Oauth20ClientError {
    fn from(err: HttpSendError) -> Self {
        Self::HttpSend(err)
    }
}

//! # JWT bearer assertion
//!
//! JWT bearer assertion format and signing (RFC 7523 section 3).
//!
//! The claim set carried by a JWT bearer assertion, and the RS256
//! signing key producing the compact JWS consumed by the auth grant
//! and client auth sibling modules. Everything here is I/O-free and
//! clock-free: the time claims (`iat`, `exp`, `nbf`) and the `jti`
//! identifier are caller-provided, never read from a clock. The
//! claims are plain serde wire shapes and stay unconditional, while
//! the signing key and the x5t helper sit behind the `jwt-bearer`
//! feature since they pull the rsa and sha1 crates.

#[cfg(feature = "jwt-bearer")]
use core::{error::Error, fmt};

#[cfg(feature = "jwt-bearer")]
use alloc::vec::Vec;
use alloc::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    string::String,
};

#[cfg(feature = "jwt-bearer")]
use base64_codec::codec::{Base64Alphabet, Base64Codec};
#[cfg(feature = "jwt-bearer")]
use log::{debug, trace};
#[cfg(feature = "jwt-bearer")]
use rsa::{
    PrivateKey,
    pkcs1::{self, DecodeRsaPrivateKey},
    pkcs1v15::SigningKey,
    pkcs8::{self, DecodePrivateKey},
    signature::{SignatureEncoding, Signer},
};
#[cfg(feature = "jwt-bearer")]
use secrecy::SecretString;
use serde::{Serialize, Serializer};
use serde_json::Value;
#[cfg(feature = "jwt-bearer")]
use sha1::Sha1;
#[cfg(feature = "jwt-bearer")]
use sha2::{Digest, Sha256};

/// Errors that can occur while parsing a signing key.
#[cfg(feature = "jwt-bearer")]
#[derive(Debug)]
pub enum Oauth20JwtBearerKeyError {
    /// The PKCS#8 private key could not be parsed.
    Pkcs8(pkcs8::Error),
    /// The PKCS#1 private key could not be parsed.
    Pkcs1(pkcs1::Error),
}

#[cfg(feature = "jwt-bearer")]
impl fmt::Display for Oauth20JwtBearerKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pkcs8(_) => f.write_str("Parse PKCS#8 RSA private key"),
            Self::Pkcs1(_) => f.write_str("Parse PKCS#1 RSA private key"),
        }
    }
}

#[cfg(feature = "jwt-bearer")]
impl Error for Oauth20JwtBearerKeyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Pkcs8(err) => Some(err),
            Self::Pkcs1(err) => Some(err),
        }
    }
}

#[cfg(feature = "jwt-bearer")]
impl From<pkcs8::Error> for Oauth20JwtBearerKeyError {
    fn from(err: pkcs8::Error) -> Self {
        Self::Pkcs8(err)
    }
}

#[cfg(feature = "jwt-bearer")]
impl From<pkcs1::Error> for Oauth20JwtBearerKeyError {
    fn from(err: pkcs1::Error) -> Self {
        Self::Pkcs1(err)
    }
}

/// Errors that can occur while signing an assertion.
#[cfg(feature = "jwt-bearer")]
#[derive(Debug)]
pub enum Oauth20JwtBearerSignError {
    /// The claim set leaves the required `exp` claim unset.
    MissingExpClaim,
    /// The header or claims could not be serialized to JSON.
    Serialize(serde_json::Error),
    /// The RS256 signature could not be produced.
    Sign(rsa::signature::Error),
}

#[cfg(feature = "jwt-bearer")]
impl fmt::Display for Oauth20JwtBearerSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingExpClaim => f.write_str("Missing exp claim in JWT bearer assertion"),
            Self::Serialize(_) => f.write_str("Serialize JWT bearer assertion"),
            Self::Sign(_) => f.write_str("Sign JWT bearer assertion"),
        }
    }
}

#[cfg(feature = "jwt-bearer")]
impl Error for Oauth20JwtBearerSignError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MissingExpClaim => None,
            Self::Serialize(err) => Some(err),
            Self::Sign(err) => Some(err),
        }
    }
}

#[cfg(feature = "jwt-bearer")]
impl From<serde_json::Error> for Oauth20JwtBearerSignError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialize(err)
    }
}

#[cfg(feature = "jwt-bearer")]
impl From<rsa::signature::Error> for Oauth20JwtBearerSignError {
    fn from(err: rsa::signature::Error) -> Self {
        Self::Sign(err)
    }
}

/// The claim set of a JWT bearer assertion.
///
/// Serializes to the JWT payload JSON. `iss` and `aud` are always
/// required; `exp` is required by the spec too, but stays optional
/// here so a std layer can default it from a clock, and
/// [`Oauth20JwtBearerKey::sign`] rejects a claim set leaving it
/// unset. The audience is usually the token endpoint URL the
/// assertion is sent to.
///
/// For the Google service account flow, `iss` is the service account
/// email, `sub` the impersonated user for domain-wide delegation, and
/// the requested scopes ride in the `scope` claim rather than in the
/// request body. For Microsoft certificate credentials, `iss` and
/// `sub` are both the application (client) id.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7523#section-3>
#[derive(Clone, Debug, Default, Serialize)]
pub struct Oauth20JwtBearerClaims<'a> {
    /// The issuer of the assertion, identifying the client.
    pub iss: Cow<'a, str>,
    /// The subject the assertion is about.
    ///
    /// The client itself for client authentication, or the user to
    /// impersonate for an authorization grant with delegation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<Cow<'a, str>>,
    /// The audience of the assertion, usually the token endpoint URL.
    pub aud: Cow<'a, str>,
    /// Unix epoch seconds when the assertion expires.
    ///
    /// Required by the spec; caller-provided since the coroutine
    /// layer reads no clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    /// Unix epoch seconds when the assertion was issued.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    /// Unix epoch seconds before which the assertion is not valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    /// The unique identifier of the assertion, for replay protection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<Cow<'a, str>>,
    /// The scope of the access request, as a claim.
    ///
    /// Serialized space-delimited. Google reads the requested scopes
    /// from this claim on the authorization grant.
    #[serde(
        skip_serializing_if = "BTreeSet::is_empty",
        serialize_with = "serialize_scope"
    )]
    pub scope: BTreeSet<Cow<'a, str>>,
    /// Extra provider-specific claims, flattened into the payload.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn serialize_scope<S: Serializer>(scope: &BTreeSet<Cow<'_, str>>, s: S) -> Result<S::Ok, S::Error> {
    let mut joined = String::new();
    let mut glue = "";

    for token in scope {
        joined.push_str(glue);
        joined.push_str(token);
        glue = " ";
    }

    s.serialize_str(&joined)
}

/// The JOSE header of a JWT bearer assertion, kept internal so the
/// advertised algorithm always matches the RS256 signature produced.
#[cfg(feature = "jwt-bearer")]
#[derive(Serialize)]
struct Header<'a> {
    alg: &'static str,
    typ: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5t: Option<&'a str>,
}

/// The RSA private key signing JWT bearer assertions with RS256.
///
/// Parsed from PKCS#8 or PKCS#1, PEM or DER. RS256 (RSASSA-PKCS1-v1_5
/// with SHA-256) is the algorithm every RFC 7523 provider accepts,
/// Microsoft and Google included.
///
/// # Example
///
/// ```rust,no_run
/// use io_oauth::rfc7523::assertion::*;
///
/// let key = Oauth20JwtBearerKey::from_pkcs8_pem("-----BEGIN PRIVATE KEY-----…").unwrap();
///
/// let claims = Oauth20JwtBearerClaims {
///     iss: "service-account@example.iam.gserviceaccount.com".into(),
///     sub: Some("impersonated-user@example.com".into()),
///     aud: "https://oauth2.googleapis.com/token".into(),
///     iat: Some(1_720_000_000),
///     exp: Some(1_720_000_600),
///     scope: ["https://mail.google.com/".into()].into(),
///     ..Default::default()
/// };
///
/// let assertion = key.sign(&claims, None).unwrap();
/// ```
#[cfg(feature = "jwt-bearer")]
pub struct Oauth20JwtBearerKey {
    key: SigningKey<Sha256>,
}

#[cfg(feature = "jwt-bearer")]
impl Oauth20JwtBearerKey {
    /// Parses a signing key from a PKCS#8 PEM document
    /// (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Oauth20JwtBearerKeyError> {
        Ok(Self {
            key: SigningKey::new(PrivateKey::from_pkcs8_pem(pem)?),
        })
    }

    /// Parses a signing key from PKCS#8 DER bytes.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Oauth20JwtBearerKeyError> {
        Ok(Self {
            key: SigningKey::new(PrivateKey::from_pkcs8_der(der)?),
        })
    }

    /// Parses a signing key from a PKCS#1 PEM document
    /// (`-----BEGIN RSA PRIVATE KEY-----`).
    pub fn from_pkcs1_pem(pem: &str) -> Result<Self, Oauth20JwtBearerKeyError> {
        Ok(Self {
            key: SigningKey::new(PrivateKey::from_pkcs1_pem(pem)?),
        })
    }

    /// Parses a signing key from PKCS#1 DER bytes.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, Oauth20JwtBearerKeyError> {
        Ok(Self {
            key: SigningKey::new(PrivateKey::from_pkcs1_der(der)?),
        })
    }

    /// Signs the claims into a compact JWS assertion.
    ///
    /// Assembles `base64url(header).base64url(claims)` with the
    /// header `{"alg":"RS256","typ":"JWT"}`, signs it with
    /// RSASSA-PKCS1-v1_5 SHA-256, and appends the base64url
    /// signature. The optional `x5t` is the base64url SHA-1
    /// thumbprint of the client certificate, required by Microsoft
    /// for certificate credentials (see [`x5t_from_der`]).
    pub fn sign(
        &self,
        claims: &Oauth20JwtBearerClaims<'_>,
        x5t: Option<&str>,
    ) -> Result<SecretString, Oauth20JwtBearerSignError> {
        debug!("begin JWT bearer assertion signing");

        if claims.exp.is_none() {
            return Err(Oauth20JwtBearerSignError::MissingExpClaim);
        }

        let header = serde_json::to_string(&Header {
            alg: "RS256",
            typ: "JWT",
            x5t,
        })?;
        let payload = serde_json::to_string(claims)?;
        trace!("header: {header}, payload: {payload}");

        let mut jws = base64url(header.as_bytes());
        jws.push('.');
        jws.push_str(&base64url(payload.as_bytes()));

        let signature = self.key.try_sign(jws.as_bytes())?;
        jws.push('.');
        jws.push_str(&base64url(&signature.to_bytes()));

        debug!("end of JWT bearer assertion signing");
        Ok(jws.into())
    }
}

#[cfg(feature = "jwt-bearer")]
impl core::fmt::Debug for Oauth20JwtBearerKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Oauth20JwtBearerKey")
            .finish_non_exhaustive()
    }
}

/// Computes the `x5t` header value from DER certificate bytes: the
/// base64url-encoded SHA-1 thumbprint of the certificate.
///
/// Microsoft requires it on assertions signed with certificate
/// credentials. Without this helper, compute it as
/// `base64url(sha1(cert_der))` with no padding.
#[cfg(feature = "jwt-bearer")]
pub fn x5t_from_der(cert_der: &[u8]) -> String {
    base64url(&Sha1::digest(cert_der))
}

/// Encodes `bytes` in unpadded base64url, as JWS compact serialization needs.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7515#section-2>
#[cfg(feature = "jwt-bearer")]
fn base64url(bytes: &[u8]) -> String {
    let codec = Base64Codec {
        alphabet: Base64Alphabet::Url,
        pad: false,
        ..Base64Codec::default()
    };

    let mut encoded = Vec::new();
    codec.encode_vec(bytes, &mut encoded);

    // NOTE: the base64 alphabet is ASCII, so this never falls back.
    String::from_utf8(encoded).unwrap_or_default()
}

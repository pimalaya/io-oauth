//! # PKCE
//!
//! Proof key for code exchange (RFC 7636).
//!
//! The code verifier and derived code challenge hardening the
//! authorization code grant for public clients: the challenge rides
//! on the authorization request, the verifier on the token exchange.

use core::{error::Error, fmt, str::FromStr};

use alloc::{borrow::Cow, string::String, vec::Vec};

use base64_codec::codec::{Base64Alphabet, Base64Codec};
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest, Sha256};

#[cfg(feature = "std")]
use crate::random::random_chars;

/// unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
/// ALPHA = %x41-5A / %x61-7A
/// DIGIT = %x30-39
pub(crate) const UNRESERVED: [u8; 66] = [
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50,
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
    0x77, 0x78, 0x79, 0x7A, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, b'-', b'.',
    b'_', b'~',
];

/// Errors returned when building a PKCE code verifier out of bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Oauth20PkceCodeVerifierError {
    /// The verifier is not 43 to 128 bytes long.
    InvalidLength(usize),
    /// The verifier holds a byte outside the unreserved set.
    InvalidByte(u8),
}

impl fmt::Display for Oauth20PkceCodeVerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(len) => {
                write!(
                    f,
                    "Invalid PKCE code verifier length {len}, expected 43 to 128"
                )
            }
            Self::InvalidByte(byte) => write!(f, "Invalid PKCE code verifier byte 0x{byte:x}"),
        }
    }
}

impl Error for Oauth20PkceCodeVerifierError {}

/// The PKCE code challenge sent on the authorization request.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7636#section-4.2>
#[cfg_attr(feature = "std", derive(Default))]
#[derive(Clone, Debug)]
pub struct Oauth20PkceCodeChallenge {
    /// The transformation applied to the verifier.
    pub method: Oauth20PkceCodeChallengeMethod,
    /// The code verifier the challenge is derived from.
    pub verifier: Oauth20PkceCodeVerifier,
}

impl Oauth20PkceCodeChallenge {
    /// Returns the challenge encoded per its method (base64url for `S256`).
    pub fn encode(&self) -> Cow<'_, str> {
        match self.method {
            Oauth20PkceCodeChallengeMethod::Plain => {
                let verifier = self.verifier.expose();
                String::from_utf8_lossy(verifier)
            }
            Oauth20PkceCodeChallengeMethod::Sha256 => {
                let digest = Sha256::digest(self.verifier.expose());
                base64url(&digest).into()
            }
        }
    }
}

/// The transformation from code verifier to code challenge.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7636#section-4.2>
#[derive(Clone, Debug, Default)]
pub enum Oauth20PkceCodeChallengeMethod {
    /// The challenge is the verifier verbatim.
    Plain,
    /// The challenge is the base64url-encoded SHA-256 of the verifier.
    #[default]
    Sha256,
}

impl Oauth20PkceCodeChallengeMethod {
    const PLAIN: &'static str = "plain";
    const SHA256: &'static str = "S256";

    /// Returns the method's wire value (`plain` or `S256`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Plain => Self::PLAIN,
            Self::Sha256 => Self::SHA256,
        }
    }
}

/// The high-entropy secret the code challenge is derived from.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7636#section-4.1>
#[derive(Clone, Debug)]
pub struct Oauth20PkceCodeVerifier(SecretBox<[u8]>);

impl Oauth20PkceCodeVerifier {
    /// Generates a random verifier of `size` unreserved bytes (clamped 43-128).
    ///
    /// Panics when the OS random source fails.
    #[cfg(feature = "std")]
    pub fn new(size: u8) -> Self {
        // NOTE: code-verifier = 43*128unreserved
        let size = size.clamp(43, 128) as usize;
        let random = random_chars(&UNRESERVED, size);

        Self(SecretBox::from(random))
    }

    /// Builds a verifier out of 32 random bytes the caller drew.
    ///
    /// The bytes are base64url-encoded into 43 characters.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc7636#section-4.1>
    pub fn from_entropy(entropy: &[u8; 32]) -> Self {
        Self(SecretBox::from(base64url(entropy).into_bytes()))
    }

    /// Exposes the code verifier.
    // SAFETY: this function exposes the code verifier
    pub fn expose(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

#[cfg(feature = "std")]
impl Default for Oauth20PkceCodeVerifier {
    /// Generates a random verifier of 43 unreserved bytes.
    ///
    /// Panics when the OS random source fails.
    fn default() -> Self {
        Self::new(43)
    }
}

impl TryFrom<&[u8]> for Oauth20PkceCodeVerifier {
    type Error = Oauth20PkceCodeVerifierError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        // NOTE: code-verifier = 43*128unreserved
        if !(43..=128).contains(&bytes.len()) {
            return Err(Oauth20PkceCodeVerifierError::InvalidLength(bytes.len()));
        }

        for b in bytes {
            if !UNRESERVED.contains(b) {
                return Err(Oauth20PkceCodeVerifierError::InvalidByte(*b));
            }
        }

        Ok(Self(SecretBox::from(bytes.to_vec())))
    }
}

impl FromStr for Oauth20PkceCodeVerifier {
    type Err = Oauth20PkceCodeVerifierError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.as_bytes())
    }
}

/// Encodes `bytes` in unpadded base64url, as the `S256` challenge needs.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc7636#appendix-A>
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

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    #[cfg(feature = "std")]
    use crate::rfc7636::pkce::UNRESERVED;
    use crate::rfc7636::pkce::{
        Oauth20PkceCodeChallenge, Oauth20PkceCodeChallengeMethod, Oauth20PkceCodeVerifier,
        Oauth20PkceCodeVerifierError,
    };

    /// The RFC 7636 Appendix B example, whose challenge holds a `-`.
    #[test]
    fn s256_challenge_matches_the_rfc_example() {
        let challenge = Oauth20PkceCodeChallenge {
            method: Oauth20PkceCodeChallengeMethod::Sha256,
            verifier: Oauth20PkceCodeVerifier::from_str(
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            )
            .unwrap(),
        };

        assert_eq!(
            challenge.encode(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_verifier_shorter_than_43_bytes_is_refused() {
        let verifier = Oauth20PkceCodeVerifier::from_str(&"a".repeat(42));
        let err = Oauth20PkceCodeVerifierError::InvalidLength(42);

        assert_eq!(verifier.err(), Some(err));
    }

    #[test]
    fn a_verifier_longer_than_128_bytes_is_refused() {
        let verifier = Oauth20PkceCodeVerifier::from_str(&"a".repeat(129));
        let err = Oauth20PkceCodeVerifierError::InvalidLength(129);

        assert_eq!(verifier.err(), Some(err));
    }

    #[test]
    fn a_verifier_byte_outside_unreserved_is_refused() {
        let mut bytes = [b'a'; 43];
        bytes[7] = b'+';

        let verifier = Oauth20PkceCodeVerifier::try_from(&bytes[..]);
        let err = Oauth20PkceCodeVerifierError::InvalidByte(b'+');

        assert_eq!(verifier.err(), Some(err));
    }

    /// The RFC 7636 Appendix B octets and the verifier they encode to.
    #[test]
    fn entropy_becomes_the_rfc_example_verifier() {
        let entropy = [
            116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212,
            37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
        ];

        let verifier = Oauth20PkceCodeVerifier::from_entropy(&entropy);

        assert_eq!(
            verifier.expose(),
            b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        );
    }

    /// Longer than the 66-character alphabet, so characters repeat.
    #[cfg(feature = "std")]
    #[test]
    fn a_128_byte_verifier_holds_128_unreserved_bytes() {
        let verifier = Oauth20PkceCodeVerifier::new(128);

        assert_eq!(verifier.expose().len(), 128);
        assert!(verifier.expose().iter().all(|b| UNRESERVED.contains(b)));
    }

    #[cfg(feature = "std")]
    #[test]
    fn verifier_sizes_clamp_to_43_and_128() {
        assert_eq!(Oauth20PkceCodeVerifier::new(0).expose().len(), 43);
        assert_eq!(Oauth20PkceCodeVerifier::new(255).expose().len(), 128);
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_default_verifier_holds_43_unreserved_bytes() {
        let verifier = Oauth20PkceCodeVerifier::default();

        assert_eq!(verifier.expose().len(), 43);
        assert!(verifier.expose().iter().all(|b| UNRESERVED.contains(b)));
    }
}

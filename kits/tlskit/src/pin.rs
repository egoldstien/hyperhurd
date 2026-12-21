//! Behind the `pki` feature. SPKI pinning: an [`Authenticator`] that trusts a peer because its public key is one the caller listed.
//!
//! A pin is the SHA-256 of a `SubjectPublicKeyInfo` encoding (RFC 7469 section 2.4; RFC 7858 section 4.2 uses the same
//! fingerprint for DNS over TLS). [`SpkiPinAuthenticator`] accepts a peer only when **both** hold:
//!
//! 1. the SPKI of the **leaf**, the first certificate sent, hashes to one of the pins, and
//! 2. the handshake signature verifies under that same key, through [`crate::sigverify::verify`] with the `scheme`,
//!    `signed_content`, `signature` and `version` the engine handed over.
//!
//! The second is what makes the first mean anything: certificates are public, and a server that copies one but does not
//! hold its private key cannot sign.
//!
//! # What pinning does not check
//!
//! * **The name.** `server_name` is not compared with anything in the certificate. The pin names the key, and every
//!   server holding it is accepted under every name. A client that has both a name and pins and wants to require both
//!   (RFC 8310 section 6.4 says SHOULD) has to check the name itself.
//! * **Validity dates.** An expired or not yet valid certificate with a pinned key is accepted.
//! * **Revocation.** No CRL or OCSP response is examined (a stapled one is accepted unread, the trait's default).
//! * **The chain.** No issuer signature is verified and no trust anchor is consulted. Certificates after the leaf are
//!   ignored: **a pin of a CA's or an intermediate's key never matches**. This is narrower than RFC 7858 section 4.2,
//!   which also allows a pin of a key higher in a *validated* chain; no chain is validated here, so anyone could append
//!   a pinned CA certificate to a chain of their own.
//! * The rest of the leaf (key usage, extensions, its own signature) is not judged; the certificate only has to be one
//!   `x509kit` reads.
//!
//! # Limits
//!
//! * [`crate::sigverify::verify`] is the strict form. In TLS 1.2 it refuses SHA-1 schemes and an ECDSA hash weaker
//!   than the key's curve: a TLS 1.2 server that signs with SHA-256 under a P-384 or P-521 key is rejected with
//!   `illegal_parameter`. TLS 1.3 ties the hash to the curve and is not affected.
//! * Raw public keys (RFC 7250) and TLS 1.2 RSA key transport are refused (the trait's defaults).
//! * A resumed handshake does not call the Authenticator: the trust is that of the full handshake that made the
//!   session. Do not share a `SessionStore` between connections that pin different keys, and drop it when a pin is
//!   withdrawn.
//!
//! # Alerts
//!
//! | Rejected because | Alert |
//! |---|---|
//! | no certificate, or a leaf that cannot be read | `bad_certificate` |
//! | the leaf's key matches no pin | `certificate_unknown` |
//! | the pinned key is of a kind this crate cannot use | `unsupported_certificate` |
//! | the signature scheme does not fit the key's type, or is not allowed in the version | `illegal_parameter` |
//! | the signature does not verify | `decrypt_error` |
//!
//! # Example
//!
//! ```no_run
//! use tlskit::tls::{Client, ConfigBuilder, Random};
//! use tlskit::pin::{SpkiPin, SpkiPinAuthenticator};
//!
//! # fn connect(rng: Box<dyn Random + Send>) -> Result<(), Box<dyn std::error::Error>> {
//! // The key in use and the next one, so that the server can change keys.
//! let pins: [SpkiPin; 2] = [
//!     "spki-sha256:90bf837817bf5765c2a3b0447e301c76be065e971234a6e6e8efd78807b60adc".parse()?,
//!     "Dl7ZzOPHfh91cFmFi6z7PstmrzwNTeofqy/YUm6spkM=".parse()?,
//! ];
//! let config = ConfigBuilder {
//!     server_name: Some("dns.example".to_owned()),
//!     alpn: vec![b"dot".to_vec()],
//!     ..tlskit::tls::Config::builder()
//! };
//! let auth = SpkiPinAuthenticator::new(pins)?;
//! let client = Client::new(config.build().map_err(tlskit::Error::from)?, rng, auth)?;
//! # let _ = client;
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::Alert;
use crate::auth::{
    Authenticator, ClientAuth, ProtocolVersion, ServerAuth, SignatureScheme, Verdict,
};
use crate::base64;
use crate::sigverify;
use crate::spki::{self, Error, Result};

/// The prefix of the hexadecimal pin text, as `tlskit connect --pin` takes it.
const PREFIX: &str = "spki-sha256:";

/// One pin: the SHA-256 of a `SubjectPublicKeyInfo` encoding.
///
/// Read from text with [`str::parse`], in either of two forms:
///
/// * `spki-sha256:<64 hex digits>`, in either case, `:` separators allowed: the text of `tlskit connect --pin`;
/// * the 44 characters of base64 that [`spki::pin_text`] writes, the form RFC 7858 section 4.2 requires.
///
/// [`fmt::Display`] writes the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpkiPin([u8; 32]);

impl SpkiPin {
    /// The pin with this digest.
    #[must_use]
    pub const fn new(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// The pin of the public key of a DER certificate.
    ///
    /// # Errors
    ///
    /// [`Error::Certificate`] if x509kit refuses the certificate.
    pub fn of_certificate(cert_der: &[u8]) -> Result<Self> {
        spki::spki_fingerprint_of_certificate(cert_der).map(Self)
    }

    /// The digest.
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.0
    }

    /// Whether the public key of this DER certificate is the pinned one. A certificate that cannot be read matches
    /// nothing. This says nothing about who holds the private key.
    #[must_use]
    pub fn matches_certificate(&self, cert_der: &[u8]) -> bool {
        Self::of_certificate(cert_der).is_ok_and(|p| p == *self)
    }
}

impl FromStr for SpkiPin {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let digest = match text.strip_prefix(PREFIX) {
            Some(hex) => unhex(hex),
            None => base64::decode(text.as_bytes()).and_then(|v| v.try_into().ok()),
        };
        digest.map(Self).ok_or(Error::Invalid(
            "a pin is `spki-sha256:<64 hex digits>` or the 44 characters of base64 of a SHA-256 digest",
        ))
    }
}

/// 64 hexadecimal digits, `:` separators ignored.
fn unhex(text: &str) -> Option<[u8; 32]> {
    let digits = text
        .chars()
        .filter(|c| *c != ':')
        .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<Vec<u8>>>()?;
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    for (o, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        *o = pair[0] * 16 + pair[1];
    }
    Some(out)
}

impl fmt::Display for SpkiPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(PREFIX)?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// An [`Authenticator`] that accepts a peer only for a pinned leaf public key and a handshake signature made with it.
/// See the [module documentation](self) for what it does not check and for the alerts.
///
/// A client gives it to [`crate::tls::Client`] (or any client engine) to judge the server. A server that requests
/// client certificates can give it to [`crate::tls::Server::with_client_authenticator`] to admit pinned client keys
/// by the same rules. Use one value for each role: the pins of servers and of clients are different lists.
#[derive(Clone, Debug)]
pub struct SpkiPinAuthenticator {
    pins: Vec<SpkiPin>,
}

impl SpkiPinAuthenticator {
    /// Accepts any of `pins`: list the next key beside the current one so that it can be changed.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `pins` is empty.
    pub fn new(pins: impl IntoIterator<Item = SpkiPin>) -> Result<Self> {
        let pins: Vec<SpkiPin> = pins.into_iter().collect();
        if pins.is_empty() {
            return Err(Error::Invalid("the pin set is empty"));
        }
        Ok(Self { pins })
    }

    /// The pin first, then the signature under the key the pin covers.
    fn judge(
        &self,
        certificates: &[&[u8]],
        scheme: SignatureScheme,
        signed_content: &[u8],
        signature: &[u8],
        version: ProtocolVersion,
    ) -> Verdict {
        let Some(leaf) = certificates.first() else {
            return Verdict::Reject(Alert::BadCertificate);
        };
        let Ok(pin) = SpkiPin::of_certificate(leaf) else {
            return Verdict::Reject(Alert::BadCertificate);
        };
        if !self.pins.contains(&pin) {
            return Verdict::Reject(Alert::CertificateUnknown);
        }
        let public = match spki::public_key_of_certificate(leaf) {
            Ok(public) => public,
            Err(Error::Unsupported(_)) => return Verdict::Reject(Alert::UnsupportedCertificate),
            Err(_) => return Verdict::Reject(Alert::BadCertificate),
        };
        // RFC 9846 section 4.3.3: the key MUST be of the type the scheme needs. `sigverify` sees the bare RSA numbers
        // and cannot tell an `rsaEncryption` key from an `id-RSASSA-PSS` one, so that half is asked here.
        if !public.admits_scheme(scheme) {
            return Verdict::Reject(Alert::IllegalParameter);
        }
        match sigverify::verify(
            scheme,
            &public.material(),
            signed_content,
            signature,
            version,
        ) {
            Ok(()) => Verdict::Accept,
            Err(crate::Error::Alert(alert)) => Verdict::Reject(alert),
            Err(_) => Verdict::Reject(Alert::IllegalParameter),
        }
    }
}

impl Authenticator for SpkiPinAuthenticator {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.judge(
            &a.certificates,
            a.scheme,
            a.signed_content,
            a.signature,
            a.version,
        )
    }

    fn authenticate_client(&mut self, a: &ClientAuth<'_>) -> Verdict {
        self.judge(
            &a.certificates,
            a.scheme,
            a.signed_content,
            a.signature,
            a.version,
        )
    }
}

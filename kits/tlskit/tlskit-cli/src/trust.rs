//! The CLI's trust policy as an `Authenticator`: pins, `--insecure`, or refusal. Real trust-store validation (chain
//! building, names, validity, revocation) is NOT implemented: the first-party certificate-path crate is planned
//! (`D:\code\certpath` is a plan), so the default refuses every server and shows how to pin.
//!
//! Whatever the mode, a server that is accepted must also have signed the handshake with the leaf certificate's key,
//! checked through `tlskit::sigverify` against the key `tlskit-pki` reads from the leaf. Only `--insecure`
//! accepts a leaf whose key cannot be read (an opaque or unsupported certificate), and says so.

use std::cell::RefCell;
use std::rc::Rc;

use tlskit::Alert;
use tlskit::auth::{
    Authenticator, CertificateStatus, ProtocolVersion, ServerAuth, SignatureScheme, Verdict,
};
use tlskit::ct;
use tlskit::rsa::RsaVerifyPolicy;
use tlskit_pki::pin::SpkiPin;
use tlskit_pki::spki;

use crate::certs::{LeafCheck, verify_leaf_with};
use crate::names::unhex;

/// One pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    /// `sha256:<hex>`: SHA-256 of the whole leaf certificate.
    Certificate([u8; 32]),
    /// `spki-sha256:<hex>`: SHA-256 of the leaf's `subjectPublicKeyInfo`.
    Spki([u8; 32]),
}

/// Parses `sha256:<hex>` or `spki-sha256:<hex>` (64 hex digits, `:` separators allowed).
///
/// # Errors
///
/// A message that says what a pin looks like.
pub fn parse_pin(text: &str) -> Result<Pin, String> {
    let bad = || {
        format!(
            "`{text}` is not a pin: use `sha256:<64 hex digits>` (the certificate) or `spki-sha256:<64 hex digits>` (its public key)"
        )
    };
    let (kind, hex) = text.split_once(':').ok_or_else(bad)?;
    if kind == "spki-sha256" {
        // The library's pin text (`tlskit_pki::pin`).
        let pin: SpkiPin = text.parse().map_err(|_| bad())?;
        return Ok(Pin::Spki(pin.digest()));
    }
    let compact: String = hex.chars().filter(|c| *c != ':').collect();
    let bytes = unhex(&compact).ok_or_else(bad)?;
    let digest: [u8; 32] = bytes.try_into().map_err(|_| bad())?;
    match kind {
        "sha256" => Ok(Pin::Certificate(digest)),
        _ => Err(bad()),
    }
}

/// What the CLI does with a server's certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trust {
    /// No trust store exists yet: refuse and show the pins.
    Refuse,
    /// Accept any chain (still checks the handshake signature when the leaf key can be read).
    Insecure,
    /// Accept a leaf that matches one of these pins.
    Pins(Vec<Pin>),
}

/// How the handshake signature was treated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signature {
    /// The Authenticator was not reached, or refused before checking.
    NotChecked,
    /// Verified under the leaf's key.
    Verified,
    /// Not checked because the leaf key could not be read (only under `--insecure`); the reason.
    Unchecked(String),
    /// Did not verify; the alert.
    Failed(Alert),
}

/// What the Authenticator saw, shared with the command that owns the connection.
#[derive(Clone, Debug)]
pub struct AuthRecord {
    /// The negotiated version, as the engine told the Authenticator.
    pub version: Option<ProtocolVersion>,
    /// The signature scheme the server used.
    pub scheme: Option<u16>,
    /// The chain as received, leaf first.
    pub chain: Vec<Vec<u8>>,
    /// The signature check.
    pub signature: Signature,
    /// Why trust was refused, if it was (exit code 3).
    pub trust_failure: Option<String>,
    /// The OCSP responses the server stapled, as (index of the certificate, octets). Counted and never judged: the
    /// tool parses no OCSP response.
    pub ocsp: Vec<(usize, usize)>,
}

impl Default for AuthRecord {
    fn default() -> Self {
        Self {
            version: None,
            scheme: None,
            chain: Vec::new(),
            signature: Signature::NotChecked,
            trust_failure: None,
            ocsp: Vec::new(),
        }
    }
}

/// The shared record.
pub type SharedRecord = Rc<RefCell<AuthRecord>>;

/// The Authenticator of `connect` and `dtls connect`.
pub struct CliAuth {
    trust: Trust,
    record: SharedRecord,
    rsa: RsaVerifyPolicy,
}

impl CliAuth {
    /// A policy and the record it fills in.
    #[must_use]
    pub fn new(trust: Trust) -> (Self, SharedRecord) {
        let record: SharedRecord = Rc::default();
        (
            Self {
                trust,
                record: Rc::clone(&record),
                rsa: RsaVerifyPolicy::Strict,
            },
            record,
        )
    }

    /// Sets how a TLS 1.2 RSASSA-PKCS1-v1_5 `DigestInfo` without NULL parameters is judged
    /// ([`RsaVerifyPolicy::AcceptMissingNullParameters`] is what RFC 5246 section 4.7 asks for; the default refuses).
    #[must_use]
    pub const fn with_rsa_policy(mut self, rsa: RsaVerifyPolicy) -> Self {
        self.rsa = rsa;
        self
    }

    pub(crate) fn pinned(pins: &[Pin], leaf: &[u8]) -> bool {
        let cert = spki::fingerprint_sha256(leaf);
        pins.iter().any(|p| match p {
            Pin::Certificate(d) => ct::eq(d, &cert),
            Pin::Spki(d) => SpkiPin::new(*d).matches_certificate(leaf),
        })
    }
}

impl Authenticator for CliAuth {
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Verdict {
        self.record
            .borrow_mut()
            .ocsp
            .push((status.entry, status.response.len()));
        Verdict::Accept
    }

    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let mut rec = self.record.borrow_mut();
        rec.version = Some(auth.version);
        rec.scheme = Some(auth.scheme.0);
        rec.chain = auth.certificates.iter().map(|c| c.to_vec()).collect();
        let Some(leaf) = auth.certificates.first() else {
            return Verdict::Reject(Alert::BadCertificate);
        };
        match &self.trust {
            Trust::Refuse => {
                rec.trust_failure = Some(
                    "no trust store: validating a certificate chain is not implemented yet (the first-party certpath crate is planned); pin the server with --pin, or use --insecure for a lab".to_owned(),
                );
                return Verdict::Reject(Alert::UnknownCa);
            }
            Trust::Pins(pins) => {
                if !Self::pinned(pins, leaf) {
                    rec.trust_failure =
                        Some("the leaf certificate matches none of the pins".to_owned());
                    return Verdict::Reject(Alert::BadCertificate);
                }
            }
            Trust::Insecure => {}
        }
        let insecure = self.trust == Trust::Insecure;
        match verify_leaf_with(
            leaf,
            SignatureScheme(auth.scheme.0),
            auth.signed_content,
            auth.signature,
            auth.version,
            self.rsa,
        ) {
            LeafCheck::Verified => {
                rec.signature = Signature::Verified;
                Verdict::Accept
            }
            LeafCheck::KeyUnavailable(why) if insecure => {
                rec.signature = Signature::Unchecked(why);
                Verdict::Accept
            }
            LeafCheck::KeyUnavailable(why) => {
                rec.signature = Signature::Unchecked(why);
                Verdict::Reject(Alert::BadCertificate)
            }
            LeafCheck::Failed(a) => {
                rec.signature = Signature::Failed(a);
                Verdict::Reject(a)
            }
        }
    }
}

/// An Authenticator for `probe` and the tests: accepts every server and records what it saw. It checks nothing.
pub struct AcceptAny {
    record: SharedRecord,
}

impl AcceptAny {
    /// The Authenticator and its record.
    #[must_use]
    pub fn new() -> (Self, SharedRecord) {
        let record: SharedRecord = Rc::default();
        (
            Self {
                record: Rc::clone(&record),
            },
            record,
        )
    }
}

impl Authenticator for AcceptAny {
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Verdict {
        self.record
            .borrow_mut()
            .ocsp
            .push((status.entry, status.response.len()));
        Verdict::Accept
    }

    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let mut rec = self.record.borrow_mut();
        rec.version = Some(auth.version);
        rec.scheme = Some(auth.scheme.0);
        rec.chain = auth.certificates.iter().map(|c| c.to_vec()).collect();
        Verdict::Accept
    }
}

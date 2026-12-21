//! Trust, left to the caller.
//!
//! The engines parse no X.509 and know no trust anchor. When a server's authentication arrives, the engine hands the
//! raw octets to an [`Authenticator`] the caller wrote and acts on its [`Verdict`]: the caller parses the
//! certificates, checks the chain, the name and the validity period, takes the public key out of the leaf, and
//! verifies the signature over `signed_content` (the primitives in [`crate::rsa`] and [`crate::ecdsa`] are there to
//! help). Returning [`Verdict::Reject`] ends the handshake with that alert and no application data is accepted.

//!
//! # Example
//!
//! An Authenticator that pins the leaf certificate by its octets and checks the name. It does not verify the
//! signature, which a real one must (see [`crate::sigverify`]); it is called here by hand with a value built the way
//! an engine would build it.
//!
//! ```
//! use tlskit::Alert;
//! use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};
//!
//! struct PinLeaf {
//!     leaf: Vec<u8>,
//! }
//!
//! impl Authenticator for PinLeaf {
//!     fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
//!         if a.server_name != Some("example.test") {
//!             return Verdict::Reject(Alert::BadCertificate);
//!         }
//!         match a.certificates.first() {
//!             Some(leaf) if *leaf == self.leaf.as_slice() => Verdict::Accept,
//!             Some(_) => Verdict::Reject(Alert::UnknownCa),
//!             None => Verdict::Reject(Alert::BadCertificate),
//!         }
//!     }
//! }
//!
//! let mut auth = PinLeaf { leaf: vec![1, 2, 3] };
//! let chain = vec![&[1u8, 2, 3][..], &[9, 9][..]];
//! let mut server_auth = ServerAuth {
//!     version: ProtocolVersion::Tls13,
//!     server_name: Some("example.test"),
//!     certificates: chain,
//!     scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
//!     signed_content: b"the content the signature covers",
//!     signature: b"the signature as sent",
//! };
//! assert_eq!(auth.authenticate_server(&server_auth), Verdict::Accept);
//!
//! server_auth.server_name = Some("elsewhere.test");
//! assert_eq!(auth.authenticate_server(&server_auth), Verdict::Reject(Alert::BadCertificate));
//!
//! // TLS 1.2 RSA key transport is refused unless the Authenticator implements it.
//! assert_eq!(
//!     auth.authenticate_rsa_key_transport(Some("example.test"), &[]).unwrap_err(),
//!     Alert::UnsupportedCertificate
//! );
//! ```

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::error::{Alert, Error};
use crate::rsa::RsaPublicKey;

/// A TLS `SignatureScheme` code point (RFC 9846 section 4.2.3), carried as the wire value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureScheme(pub u16);

impl SignatureScheme {
    /// `rsa_pkcs1_sha256`.
    pub const RSA_PKCS1_SHA256: Self = Self(0x0401);
    /// `rsa_pkcs1_sha384`.
    pub const RSA_PKCS1_SHA384: Self = Self(0x0501);
    /// `rsa_pkcs1_sha512`.
    pub const RSA_PKCS1_SHA512: Self = Self(0x0601);
    /// `ecdsa_secp256r1_sha256`.
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
    /// `ecdsa_secp384r1_sha384`.
    pub const ECDSA_SECP384R1_SHA384: Self = Self(0x0503);
    /// `ecdsa_secp521r1_sha512`.
    pub const ECDSA_SECP521R1_SHA512: Self = Self(0x0603);
    /// `rsa_pss_rsae_sha256`.
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    /// `rsa_pss_rsae_sha384`.
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    /// `rsa_pss_rsae_sha512`.
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);
    /// `mldsa44` (IANA, `draft-ietf-tls-mldsa-06`, work in progress): ML-DSA-44.
    pub const MLDSA44: Self = Self(0x0904);
    /// `mldsa65`: ML-DSA-65.
    pub const MLDSA65: Self = Self(0x0905);
    /// `mldsa87`: ML-DSA-87, the CNSA 2.0 signature algorithm.
    pub const MLDSA87: Self = Self(0x0906);
}

/// A signature scheme that exists for TLS 1.3 and DTLS 1.3 only, never to be negotiated under an earlier version:
/// `mldsa44`, `mldsa65`, `mldsa87` (`draft-ietf-tls-mldsa-06` section 1: authentication in TLS 1.3).
pub(crate) const fn tls13_only_scheme(scheme: u16) -> bool {
    matches!(scheme, 0x0904..=0x0906)
}

/// The protocol whose rules apply to a handshake. Ordered: `Tls10 < Tls11 < Tls12 < Tls13`. DTLS 1.2 is
/// [`ProtocolVersion::Tls12`] (the signature rules are the same). It is defined here so that [`ServerAuth::version`]
/// and [`crate::sigverify::verify`] share one type; it is re-exported as `sigverify::ProtocolVersion` and
/// `tls::ProtocolVersion`.
///
/// `Tls10` and `Tls11` exist only for the opt-in legacy engines (`tls10`, RFC 8996 says both MUST NOT be used): a
/// default [`crate::tls::Config`] never reaches them, and an Authenticator that never expects them can treat both as
/// "refuse" (`sigverify::verify` does not verify a TLS 1.2 or 1.3 scheme under them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolVersion {
    /// TLS 1.0 (RFC 2246, Historic): the `ServerKeyExchange` signature is `MD5 || SHA-1` for RSA and SHA-1 for ECDSA.
    Tls10,
    /// TLS 1.1 (RFC 4346, Historic): the same signatures as TLS 1.0.
    Tls11,
    /// TLS 1.2 or DTLS 1.2 (RFC 5246 wire text, with the deltas of RFC 9846 Appendix D).
    Tls12,
    /// TLS 1.3 (RFC 9846).
    Tls13,
}

/// What the server presented, as opaque octets.
#[derive(Clone, Debug)]
pub struct ServerAuth<'a> {
    /// The protocol version the handshake negotiated: the rules [`crate::sigverify::verify`] applies to `scheme`
    /// and `signed_content` (TLS 1.3 `CertificateVerify` versus TLS 1.2 `ServerKeyExchange`, DTLS 1.2 counting as
    /// TLS 1.2). Pass it on unchanged; do not infer it from the content.
    pub version: ProtocolVersion,
    /// The name the caller asked to connect to, when it gave one.
    pub server_name: Option<&'a str>,
    /// The certificate chain exactly as sent, leaf first, one DER octet string per entry. Never parsed here.
    pub certificates: Vec<&'a [u8]>,
    /// The signature scheme the server used.
    pub scheme: SignatureScheme,
    /// The octets the signature covers: for TLS 1.3 the `CertificateVerify` content (64 spaces, the context string, a
    /// zero octet and the transcript hash); for TLS 1.2 and for TLS 1.0 and 1.1
    /// `client_random || server_random || ServerKeyExchange` parameters (the hash is the scheme's, or `MD5 || SHA-1`
    /// for `sigverify::LEGACY_RSA_MD5_SHA1`).
    pub signed_content: &'a [u8],
    /// The signature as sent.
    pub signature: &'a [u8],
}

/// The caller's decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The chain, the name and the signature are acceptable.
    Accept,
    /// Not acceptable; the engine sends this alert (`bad_certificate`, `unknown_ca`, `certificate_expired`,
    /// `decrypt_error` for a bad signature, and the rest) and ends the handshake.
    Reject(Alert),
    /// No decision yet (a prompt for a self-signed certificate cannot block a sans-I/O core). The engine stops at
    /// the certificate decision, sends no further handshake octets, raises its `AuthenticationNeeded` event and
    /// resumes when the caller answers with `resolve_authentication`, passing [`Verdict::Accept`] or
    /// [`Verdict::Reject`]. The Authenticator saw the whole [`ServerAuth`] in this call, so it keeps whatever
    /// copy it needs (the signature check included); the chain is also available from the client's
    /// `peer_certificates`. Not available for TLS 1.2 RSA key transport, whose method returns a key or an alert
    /// at once.
    Defer,
}

/// A TLS certificate type (RFC 9846 section 4.5.1, RFC 7250 section 3, read): what the `cert_data` of a
/// `CertificateEntry` holds, as negotiated by the `server_certificate_type` and `client_certificate_type` extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CertificateType(pub u8);

impl CertificateType {
    /// `X509(0)`: a DER X.509 certificate; the default when nothing is negotiated.
    pub const X509: Self = Self(0);
    /// `RawPublicKey(2)`: a DER `SubjectPublicKeyInfo` (RFC 7250). The `OpenPGP` type (1) must not be used with TLS 1.3
    /// (RFC 9846 section 4.5.1).
    pub const RAW_PUBLIC_KEY: Self = Self(2);
}

/// A peer that authenticated with a raw public key (RFC 7250): the DER `SubjectPublicKeyInfo` it sent in place of a
/// certificate, and its `CertificateVerify`. Nothing binds the key to an identity in the protocol: the caller does it out
/// of band (pinning, DANE, a provisioned list; RFC 7250 sections 1 and 6), and verifies the signature with the key
/// (see [`crate::sigverify`]; the crate parses no ASN.1, so reading the key out of the `SubjectPublicKeyInfo` is the
/// caller's, usually through `tlskit-pki`).
#[derive(Clone, Debug)]
pub struct RawPublicKeyAuth<'a> {
    /// The protocol version of the handshake (raw public keys are negotiated in TLS 1.3 here).
    pub version: ProtocolVersion,
    /// The name the caller asked to connect to (when this is a server's key), or the name the client asked for (when
    /// it is a client's key).
    pub server_name: Option<&'a str>,
    /// The DER `SubjectPublicKeyInfo` exactly as sent (never empty).
    pub public_key: &'a [u8],
    /// The signature scheme of the `CertificateVerify`.
    pub scheme: SignatureScheme,
    /// The octets the signature covers: the TLS 1.3 `CertificateVerify` content, as for [`ServerAuth::signed_content`].
    pub signed_content: &'a [u8],
    /// The signature as sent.
    pub signature: &'a [u8],
}

/// A certificate status the server stapled to its Certificate (RFC 9846 section 4.5.1.1, RFC 6066 section 8, read): an
/// OCSP response for one certificate of the chain, as the opaque octets that came in the `status_request` extension of
/// the `CertificateEntry`. The crate parses no OCSP response (the certificate path library does); the caller judges it
/// against `certificates` and the time.
#[derive(Clone, Debug)]
pub struct CertificateStatus<'a> {
    /// The protocol version of the handshake (only TLS 1.3 staples through a `CertificateEntry`).
    pub version: ProtocolVersion,
    /// The name the caller asked to connect to, when it gave one.
    pub server_name: Option<&'a str>,
    /// The certificate chain exactly as sent, leaf first. The `CertificateVerify` has not been checked yet.
    pub certificates: Vec<&'a [u8]>,
    /// The index in `certificates` of the entry that carried the status; 0 is the leaf.
    pub entry: usize,
    /// The `CertificateStatusType`: 1, `ocsp`.
    pub status_type: u8,
    /// The complete DER `OCSPResponse`, as sent (never empty).
    pub response: &'a [u8],
}

/// The caller's trust decision for a server. Implemented by the caller; the crate never supplies a default.
pub trait Authenticator {
    /// Judges the server's certificate chain and its signature. Called once per handshake, after the engine has
    /// decoded the messages and before any application data is accepted.
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict;

    /// Judges a certificate status the server stapled (an OCSP response in the `status_request` extension of a
    /// `CertificateEntry`), for a client that asked for one ([`crate::tls13::ClientExtension::StatusRequest`]). It is
    /// called once per stapled response, in the order of the chain, when the Certificate message has been decoded and
    /// before `CertificateVerify` and [`Authenticator::authenticate_server`]. RFC 6066 section 8 says a client that
    /// receives an OCSP response MUST check it and abort with `bad_certificate_status_response` when it is not
    /// satisfactory: return `Verdict::Reject(Alert::BadCertificateStatusResponse)`. [`Verdict::Defer`] is not available
    /// here (the engine treats it as `internal_error`). An accepted response is also reported as an event
    /// (`tls13::Event::CertificateStatus`).
    ///
    /// **The default accepts**, because the crate cannot judge an OCSP response itself and a default that rejected
    /// would make every client that asks for stapling unusable until it overrides the method; an Authenticator of a
    /// client that sends `status_request` therefore has to implement this method (or read the events) or the stapled
    /// response is never examined. A client that never asks is never called.
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Verdict {
        let _ = status;
        Verdict::Accept
    }

    /// Judges a server that authenticated with a raw public key (RFC 7250), which the client offered with
    /// `server_certificate_type` and the server chose. The caller checks that the key belongs to the server it meant
    /// to reach (out of band) and verifies the signature over `signed_content`; [`Verdict::Defer`] is as for
    /// [`Authenticator::authenticate_server`].
    ///
    /// The default rejects with `unsupported_certificate`, so an Authenticator written for certificates can never
    /// take a bare key for a server by accident, and a client that offers raw public keys needs an Authenticator that
    /// implements this.
    fn authenticate_server_raw_public_key(&mut self, auth: &RawPublicKeyAuth<'_>) -> Verdict {
        let _ = auth;
        Verdict::Reject(Alert::UnsupportedCertificate)
    }

    /// Judges a client that authenticated with a raw public key (RFC 7250), which the server asked for by selecting the
    /// type in `client_certificate_type`. As [`Authenticator::authenticate_server_raw_public_key`], for a server
    /// engine; [`Verdict::Defer`] is not available. The default rejects with `unsupported_certificate`.
    fn authenticate_client_raw_public_key(&mut self, auth: &RawPublicKeyAuth<'_>) -> Verdict {
        let _ = auth;
        Verdict::Reject(Alert::UnsupportedCertificate)
    }

    /// Judges the certificate chain and the `CertificateVerify` signature of a client that answered a server's
    /// request for client authentication (RFC 9846 sections 4.4.2 and 4.5.2, RFC 5246 sections 7.4.4 to 7.4.8). Only
    /// the server engines call it, and only for a non-empty client Certificate: an empty one is the server's own
    /// policy ([`ClientAuthMode`]). The caller verifies the signature over `signed_content` as for a server (see
    /// [`crate::sigverify`]) and returns [`Verdict::Reject`] with `decrypt_error` when it does not verify.
    /// [`Verdict::Defer`] is not available here (a server engine treats it as a rejection with `internal_error`).
    ///
    /// The default rejects with `bad_certificate`, so an Authenticator written for clients only can never admit a
    /// client by accident.
    fn authenticate_client(&mut self, auth: &ClientAuth<'_>) -> Verdict {
        let _ = auth;
        Verdict::Reject(Alert::BadCertificate)
    }

    /// TLS 1.2 RSA key transport only (refused by default, RFC 10015 section 4; the caller must opt in). No
    /// signature accompanies the server's certificate in that key exchange, so there is nothing for
    /// [`Authenticator::authenticate_server`] to check: the caller judges the chain and the name here and returns
    /// the leaf's RSA public key, which the engine encrypts the premaster secret to. The server proves possession
    /// of the matching private key by a correct Finished. The default rejects with `unsupported_certificate`, so an
    /// Authenticator that never expects this key exchange needs no code for it.
    ///
    /// # Errors
    ///
    /// The alert to send when the chain is not acceptable or the leaf key is not an RSA key.
    fn authenticate_rsa_key_transport(
        &mut self,
        server_name: Option<&str>,
        certificates: &[&[u8]],
    ) -> Result<RsaPublicKey, Alert> {
        let _ = (server_name, certificates);
        Err(Alert::UnsupportedCertificate)
    }
}

/// What a client presented to a server that asked for client authentication, as opaque octets (the mirror of
/// [`ServerAuth`]).
#[derive(Clone, Debug)]
pub struct ClientAuth<'a> {
    /// The protocol version the handshake negotiated; pass it on to [`crate::sigverify::verify`] unchanged.
    pub version: ProtocolVersion,
    /// The name the client asked for (`server_name`), when it sent one.
    pub server_name: Option<&'a str>,
    /// The certificate chain exactly as sent, leaf first, one DER octet string per entry. Never parsed here.
    pub certificates: Vec<&'a [u8]>,
    /// The signature scheme of the `CertificateVerify`.
    pub scheme: SignatureScheme,
    /// The octets the signature covers: for TLS 1.3 the `CertificateVerify` content (64 spaces, the context string
    /// `TLS 1.3, client CertificateVerify`, a zero octet and the transcript hash); for TLS 1.2 the concatenation of
    /// every handshake message from the `ClientHello` up to, not including, the `CertificateVerify` (RFC 5246
    /// section 7.4.8), which the scheme's hash is applied to by the verifier.
    pub signed_content: &'a [u8],
    /// The signature as sent.
    pub signature: &'a [u8],
}

/// What a server does with a client that sends no certificate (RFC 9846 section 4.5.1.3, RFC 5246 section 7.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthMode {
    /// An empty Certificate ends the handshake: `certificate_required` in TLS 1.3, `handshake_failure` in TLS 1.2.
    Required,
    /// An empty Certificate is accepted and the client is simply not authenticated.
    Optional,
}

/// A server's request for client authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAuthConfig {
    /// What an empty client Certificate means.
    pub mode: ClientAuthMode,
    /// The schemes the server can verify, in descending order of preference: the `signature_algorithms` of the
    /// request (TLS 1.3 drops the ones a `CertificateVerify` may not carry, PKCS#1 v1.5 and SHA-1).
    pub signature_algorithms: Vec<SignatureScheme>,
    /// The distinguished names of the acceptable CAs, each a DER `Name` (RFC 9846 section 4.3.4, RFC 5246 section
    /// 7.4.4). Empty: no `certificate_authorities` guidance.
    pub certificate_authorities: Vec<Vec<u8>>,
    /// TLS 1.3 only: send no `CertificateRequest` in the handshake; the server asks later, at a moment of its
    /// choosing, with `request_client_authentication` (RFC 9846 section 4.7.2). The TLS 1.2 server refuses a
    /// configuration that sets it (TLS 1.2 has no post-handshake authentication).
    pub post_handshake_only: bool,
}

impl ClientAuthConfig {
    /// A request the client must answer with a certificate, over the usual schemes.
    #[must_use]
    pub fn required() -> Self {
        Self::with_mode(ClientAuthMode::Required)
    }

    /// A request the client may decline with an empty Certificate, over the usual schemes.
    #[must_use]
    pub fn optional() -> Self {
        Self::with_mode(ClientAuthMode::Optional)
    }

    fn with_mode(mode: ClientAuthMode) -> Self {
        Self {
            mode,
            signature_algorithms: alloc::vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA384,
                SignatureScheme::RSA_PSS_RSAE_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
            ],
            certificate_authorities: Vec::new(),
            post_handshake_only: false,
        }
    }
}

/// What a client does when the server requests a certificate and the client has none that fits (RFC 9846 section
/// 4.4.2, RFC 5246 section 7.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateRequestPolicy {
    /// Answer with a Certificate message with no certificates and go on (the default; RFC 9846 section 4.5.1: a
    /// Finished is sent whether or not the Certificate is empty).
    SendEmptyCertificate,
    /// Abort the handshake with this alert (for example `handshake_failure` or `access_denied`).
    Abort(Alert),
}

/// The client's signing key, as an engine sees it: the crate has no private-key parsing, so the caller signs. Every
/// [`crate::tls12_server::Signer`] is a `ClientSigner` (and so are the types of [`crate::signer`]); a TLS 1.3 only
/// [`crate::tls13_server::Signer`] goes through [`crate::tls13_server::SingleSchemeSigner`].
pub trait ClientSigner {
    /// The schemes the key can sign with, most preferred first.
    fn schemes(&self) -> &[SignatureScheme];

    /// Signs `content` with `scheme`, one of [`ClientSigner::schemes`], and returns the signature as it goes on the
    /// wire (DER for ECDSA). The signer hashes as the scheme says: `content` is the TLS 1.3 `CertificateVerify`
    /// content or the TLS 1.2 handshake messages, never a digest.
    ///
    /// # Errors
    ///
    /// Any error ends the handshake with `internal_error`.
    fn sign(
        &mut self,
        scheme: SignatureScheme,
        content: &[u8],
    ) -> core::result::Result<Vec<u8>, Error>;
}

/// A client certificate chain with the key that signs for it.
///
/// The chain is opaque: the engines parse no certificate (decision D8), so it cannot tell which CA issued a
/// certificate or what a key is for. Choosing a credential that fits a request is therefore done on what the
/// caller states here: the signer's schemes and, optionally, the distinguished names of the issuers.
pub struct ClientCredential {
    /// The chain as sent, leaf first, one opaque DER string per entry. Never parsed here.
    pub chain: Vec<Vec<u8>>,
    /// The signer for the leaf's key.
    pub signer: Box<dyn ClientSigner + Send>,
    /// The DER distinguished names of the CAs this chain was issued by or chains to. Empty: the credential is
    /// offered whatever `certificate_authorities` the request lists. Non-empty: it is offered only when the request
    /// lists none, or lists one of these names (compared as octets).
    pub issuers: Vec<Vec<u8>>,
    /// A complete DER OCSP response for the leaf, sent in the leaf's `status_request` extension when the server's
    /// TLS 1.3 `CertificateRequest` asks for one (RFC 9846 section 4.5.1.1). Never parsed here.
    pub ocsp_response: Option<Vec<u8>>,
    /// The signature schemes the certificates of `chain` are signed with (the engines parse no certificate, so the
    /// caller says): each of them is a scheme the request must accept for certificates, its `signature_algorithms_cert`
    /// or else its `signature_algorithms`, for the chain to be preferred (RFC 9846 section 4.5.1.2). A chain that
    /// does not fit is the TLS 1.3 fallback, used only when no chain fits and never when it involves SHA-1 the request
    /// does not accept; the TLS 1.2 and DTLS 1.2 client never sends it (RFC 5246 section 7.4.4). Empty: not stated,
    /// the chain always fits.
    pub chain_signature_schemes: Vec<SignatureScheme>,
    /// The DER `SubjectPublicKeyInfo` of the signer's key, sent as the single entry of the Certificate when the server
    /// selected the raw public key type for the client (RFC 7250: [`CertificateType::RAW_PUBLIC_KEY`]). A credential
    /// with one is used only for that type, and one without is never used for it.
    pub raw_public_key: Option<Vec<u8>>,
}

impl ClientCredential {
    /// A credential for the raw public key type alone: its `SubjectPublicKeyInfo` and the signer for it (no chain).
    #[must_use]
    pub fn raw(public_key: Vec<u8>, signer: Box<dyn ClientSigner + Send>) -> Self {
        let mut c = Self::new(Vec::new(), signer);
        c.raw_public_key = Some(public_key);
        c
    }

    /// A credential with no issuer names, no OCSP response and no stated chain signature schemes.
    #[must_use]
    pub fn new(chain: Vec<Vec<u8>>, signer: Box<dyn ClientSigner + Send>) -> Self {
        Self {
            chain,
            signer,
            issuers: Vec::new(),
            ocsp_response: None,
            chain_signature_schemes: Vec::new(),
            raw_public_key: None,
        }
    }

    /// Sets [`ClientCredential::chain_signature_schemes`].
    #[must_use]
    pub fn with_chain_signature_schemes(mut self, schemes: Vec<SignatureScheme>) -> Self {
        self.chain_signature_schemes = schemes;
        self
    }

    /// Sets [`ClientCredential::issuers`].
    #[must_use]
    pub fn with_issuers(mut self, issuers: Vec<Vec<u8>>) -> Self {
        self.issuers = issuers;
        self
    }

    /// Sets [`ClientCredential::ocsp_response`].
    #[must_use]
    pub fn with_ocsp_response(mut self, response: Vec<u8>) -> Self {
        self.ocsp_response = Some(response);
        self
    }

    /// Whether this credential may answer a request that lists `authorities` (an empty list guides nothing).
    pub(crate) fn fits_authorities(&self, authorities: &[&[u8]]) -> bool {
        authorities.is_empty()
            || self.issuers.is_empty()
            || self
                .issuers
                .iter()
                .any(|i| authorities.contains(&i.as_slice()))
    }
}

impl core::fmt::Debug for ClientCredential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ClientCredential({} certificates, key redacted)",
            self.chain.len()
        )
    }
}

/// How a chain whose certificates are signed with `chain` suits a peer that accepts `accepted` for certificate
/// signatures (RFC 9846 section 4.5.1.2 paragraphs 7 and 8, read; the schemes are the ones the caller states for
/// the chain, the engines parse no certificate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainFit {
    /// Every signature is by an accepted scheme, or the caller stated none: the chain is signed only by what the peer
    /// advertised, "if it is able to provide such a chain".
    Fits,
    /// Not every signature is by an accepted scheme, but no SHA-1 is involved (or the peer advertised SHA-1): the
    /// fallback chain the sender MAY send when it has no chain that fits.
    Fallback,
    /// A fallback that uses SHA-1 (`rsa_pkcs1_sha1`, `ecdsa_sha1`) although the peer advertised neither: it MUST NOT be
    /// sent.
    Refused,
}

/// Classifies a chain against the peer's accepted certificate signature schemes; see [`ChainFit`].
pub(crate) fn chain_fit(chain: &[SignatureScheme], accepted: &[SignatureScheme]) -> ChainFit {
    const SHA1: [u16; 2] = [0x0201, 0x0203];
    if chain.iter().all(|s| accepted.contains(s)) {
        return ChainFit::Fits;
    }
    let sha1_in_chain = chain.iter().any(|s| SHA1.contains(&s.0));
    let sha1_accepted = accepted.iter().any(|s| SHA1.contains(&s.0));
    if sha1_in_chain && !sha1_accepted {
        ChainFit::Refused
    } else {
        ChainFit::Fallback
    }
}

/// The first credential that fits a request, with the scheme to sign with: the chain must be non-empty with no empty
/// entry, it must fit the `authorities`, and the signer must have a scheme (in the signer's order) that is in
/// `offered` and that `usable` accepts. With `cert_schemes` (what the request accepts for certificate signatures:
/// its `signature_algorithms_cert`, else its `signature_algorithms`, RFC 9846 section 4.3.3) a credential whose
/// declared chain signatures all fit it comes first, and one that does not is used only when none does and it
/// involves no SHA-1 the request does not accept (section 4.5.1.2 paragraphs 7 to 9: the fallback chain).
pub(crate) fn select_credential(
    credentials: &[ClientCredential],
    offered: &[u16],
    authorities: &[&[u8]],
    cert_schemes: Option<&[SignatureScheme]>,
    raw: bool,
    usable: impl Fn(SignatureScheme) -> bool,
) -> Option<(usize, SignatureScheme)> {
    let pick = |want: ChainFit| {
        credentials.iter().enumerate().find_map(|(i, c)| {
            // The raw public key type needs a credential that has a key to send, an X.509 one needs a chain.
            let has_what_is_sent = if raw {
                c.raw_public_key.as_ref().is_some_and(|k| !k.is_empty())
            } else {
                !c.chain.is_empty() && !c.chain.iter().any(Vec::is_empty)
            };
            if !has_what_is_sent || !c.fits_authorities(authorities) {
                return None;
            }
            let fit =
                cert_schemes.map_or(ChainFit::Fits, |a| chain_fit(&c.chain_signature_schemes, a));
            if fit != want {
                return None;
            }
            c.signer
                .schemes()
                .iter()
                .copied()
                .find(|s| offered.contains(&s.0) && usable(*s))
                .map(|s| (i, s))
        })
    };
    pick(ChainFit::Fits).or_else(|| pick(ChainFit::Fallback))
}

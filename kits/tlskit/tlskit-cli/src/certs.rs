//! The CLI's one interface to certificate and key handling, over `tlskit-pki`: DISPLAY ONLY summaries and
//! fingerprints, the leaf key for the handshake-signature check, and PEM loading for `listen`. Nothing here decides
//! whether a certificate is trustworthy.

use tlskit::auth::{ProtocolVersion, SignatureScheme};
use tlskit::rsa::RsaVerifyPolicy;
use tlskit::sigverify;
use tlskit_pki::{key, pem, spki, summary};

use crate::names::hex;

/// What can be shown of one certificate. Every field is for display; a malformed certificate still has its
/// fingerprint.
#[derive(Clone, Debug)]
pub struct CertDisplay {
    /// SHA-256 of the whole encoding.
    pub sha256: [u8; 32],
    /// SHA-256 of the `subjectPublicKeyInfo`, when it could be found.
    pub spki_sha256: Option<[u8; 32]>,
    /// The summary, or `None` when the certificate did not parse.
    pub summary: Option<summary::Summary>,
    /// Why the summary is missing.
    pub error: Option<String>,
}

/// Describes a DER certificate; never fails.
#[must_use]
pub fn describe(der: &[u8]) -> CertDisplay {
    let sha256 = spki::fingerprint_sha256(der);
    let spki_sha256 = spki::spki_fingerprint_of_certificate(der).ok();
    match summary::summarize(der) {
        Ok(s) => CertDisplay {
            sha256,
            spki_sha256,
            summary: Some(s),
            error: None,
        },
        Err(e) => CertDisplay {
            sha256,
            spki_sha256,
            summary: None,
            error: Some(e.to_string()),
        },
    }
}

impl CertDisplay {
    /// `subject`, or a placeholder.
    #[must_use]
    pub fn subject(&self) -> String {
        self.summary
            .as_ref()
            .map_or_else(|| "(unparsed)".to_owned(), |s| s.subject.clone())
    }

    /// The human lines (indented by two spaces) for a certificate, DISPLAY ONLY.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut v = Vec::new();
        match &self.summary {
            Some(s) => {
                v.push(format!("subject:  {}", s.subject));
                v.push(format!("issuer:   {}", s.issuer));
                v.push(format!(
                    "validity: {} to {} (display only; not checked)",
                    s.not_before, s.not_after
                ));
                v.push(format!("key:      {}", s.public_key));
                v.push(format!("sig alg:  {}", s.signature_algorithm));
                v.push(format!("serial:   {}", s.serial_hex));
                if !s.san.is_empty() {
                    let names: Vec<String> = s
                        .san
                        .iter()
                        .map(|e| match e {
                            summary::SanEntry::Dns(d) => d.clone(),
                            summary::SanEntry::Ip(i) => i.to_string(),
                        })
                        .collect();
                    v.push(format!("names:    {}", names.join(", ")));
                }
                for w in &s.warnings {
                    v.push(format!("note:     {w}"));
                }
            }
            None => v.push(format!(
                "(not parsed: {})",
                self.error.as_deref().unwrap_or("unknown")
            )),
        }
        v.push(format!("sha256:   {}", spki::colon_hex(&self.sha256)));
        if let Some(p) = &self.spki_sha256 {
            v.push(format!("spki:     {}", spki::colon_hex(p)));
        }
        v
    }

    /// The `--pin` text that pins this certificate.
    #[must_use]
    pub fn pin(&self) -> String {
        format!("sha256:{}", hex(&self.sha256))
    }
}

/// The outcome of checking the handshake signature against the leaf certificate's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeafCheck {
    /// The signature verifies under the leaf's key.
    Verified,
    /// The leaf's key could not be read (an opaque or unsupported certificate): nothing was checked.
    KeyUnavailable(String),
    /// The key was read and the signature did not verify (or the scheme is not allowed): the alert to send.
    Failed(tlskit::Alert),
}

/// Verifies `signature` over `content` under the leaf's public key through `tlskit::sigverify`.
#[must_use]
pub fn verify_leaf(
    leaf: &[u8],
    scheme: SignatureScheme,
    content: &[u8],
    signature: &[u8],
    version: ProtocolVersion,
) -> LeafCheck {
    verify_leaf_with(
        leaf,
        scheme,
        content,
        signature,
        version,
        RsaVerifyPolicy::Strict,
    )
}

/// As [`verify_leaf`], with the `DigestInfo` policy of a TLS 1.2 RSASSA-PKCS1-v1_5 signature
/// (`--allow-missing-digest-null`: RFC 5246 section 4.7 says a `DigestInfo` without NULL parameters MUST be accepted;
/// the default refuses it, decision D23).
#[must_use]
pub fn verify_leaf_with(
    leaf: &[u8],
    scheme: SignatureScheme,
    content: &[u8],
    signature: &[u8],
    version: ProtocolVersion,
    rsa: RsaVerifyPolicy,
) -> LeafCheck {
    let public = match spki::public_key_of_certificate(leaf) {
        Ok(p) => p,
        Err(e) => return LeafCheck::KeyUnavailable(e.to_string()),
    };
    // RFC 9846 section 4.3.3: the key in the certificate MUST be of the type the scheme needs. An `rsaEncryption` key
    // with `rsa_pss_pss_*`, an `id-RSASSA-PSS` key with `rsa_pss_rsae_*` or PKCS#1 v1.5 (or with another hash than the
    // one its parameters name), an EC key with an RSA scheme: refused before any arithmetic.
    if !public.admits_scheme(scheme) {
        return LeafCheck::Failed(tlskit::Alert::IllegalParameter);
    }
    // The strict policy refuses a hash weaker than the curve in TLS 1.2 (SHA-256 on a P-384 key), which OpenSSL
    // servers choose with a P-384 certificate. The CLI admits that pairing (the key and the signature still have to
    // verify) but never a SHA-1 scheme, which `Policy::allow_legacy` would also admit.
    let policy = sigverify::Policy {
        allow_legacy: version == ProtocolVersion::Tls12 && !matches!(scheme.0, 0x0201 | 0x0203),
        rsa,
    };
    match sigverify::verify_with_policy(
        scheme,
        &public.material(),
        content,
        signature,
        version,
        policy,
    ) {
        Ok(()) => LeafCheck::Verified,
        Err(tlskit::Error::Alert(a)) => LeafCheck::Failed(a),
        Err(_) => LeafCheck::Failed(tlskit::Alert::IllegalParameter),
    }
}

/// The certificates of a file given to `cert`: PEM text (every `CERTIFICATE` block) or one DER certificate.
///
/// # Errors
///
/// The text is PEM but malformed or holds no certificate.
pub fn certificates_from_bytes(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let looks_pem = data.windows(11).take(4096).any(|w| w == b"-----BEGIN ");
    if !looks_pem {
        return Ok(vec![data.to_vec()]);
    }
    let text = std::str::from_utf8(data).map_err(|_| "the PEM text is not UTF-8".to_owned())?;
    let blocks = pem::parse_all(text).map_err(|e| e.to_string())?;
    let certs: Vec<Vec<u8>> = blocks
        .into_iter()
        .filter(|b| b.label == "CERTIFICATE")
        .map(|b| b.data.clone())
        .collect();
    if certs.is_empty() {
        return Err("no CERTIFICATE block in the PEM text".to_owned());
    }
    Ok(certs)
}

/// A private key and its text origin, loaded for a listener.
///
/// # Errors
///
/// The text holds no usable, unencrypted key.
pub fn load_private_key(pem_text: &str) -> Result<key::PrivateKey, String> {
    key::from_pem(pem_text).map_err(|e| e.to_string())
}

/// Whether the key text holds an ML-DSA key, and whether it is ML-DSA-87.
#[must_use]
pub fn mldsa_set(pem_text: &str) -> Option<tlskit::mldsa::ParameterSet> {
    match key::from_pem(pem_text) {
        Ok(key::PrivateKey::MlDsa(k)) => Some(k.parameter_set()),
        _ => None,
    }
}

/// The certificate chain of a PEM file, leaf first, as DER.
///
/// # Errors
///
/// The text is not PEM or holds no certificate.
pub fn load_chain(pem_text: &str) -> Result<Vec<Vec<u8>>, String> {
    certificates_from_bytes(pem_text.as_bytes())
}

/// The TLS 1.2 (and DTLS 1.2) server signer for a key: PKCS#1 v1.5 for an `rsaEncryption` key, ECDSA for an EC key, and
/// for an `id-RSASSA-PSS` key RSASSA-PSS with the `rsa_pss_pss_*` schemes (only the hash its parameters name, if they
/// name one; RFC 9846 section 4.3.3 says a TLS 1.2 peer that offers RSASSA-PSS accepts it).
///
/// # Errors
///
/// A scheme list the signer refuses (never for a loaded key).
pub fn server_signer12(
    key: key::PrivateKey,
) -> Result<Box<dyn tlskit::tls12_server::Signer + Send>, String> {
    use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer};
    Ok(match key {
        key::PrivateKey::Rsa(k) => Box::new(RsaPkcs1Signer::new(k)),
        key::PrivateKey::RsaPss { key, hash } => Box::new(pss_pss_signer(key, hash)?),
        key::PrivateKey::P256(k) => Box::new(EcdsaSigner::p256(k)),
        key::PrivateKey::P384(k) => Box::new(EcdsaSigner::p384(k)),
        key::PrivateKey::P521(k) => Box::new(EcdsaSigner::p521(k)),
        key::PrivateKey::MlDsa(_) => {
            return Err("an ML-DSA key signs TLS 1.3 only, not TLS 1.2 or DTLS 1.2".to_owned());
        }
    })
}

/// The `rsa_pss_pss_*` signer of an `id-RSASSA-PSS` key, restricted to the hash its parameters name.
///
/// # Errors
///
/// The signer refuses the scheme (never for the hashes of [`key::PssHash`]).
pub fn pss_pss_signer(
    key: tlskit::rsa::RsaPrivateKey,
    hash: Option<key::PssHash>,
) -> Result<tlskit::signer::RsaPssSigner, String> {
    let signer = tlskit::signer::RsaPssSigner::new_pss_pss(key, tlskit_io::random::boxed());
    match hash {
        Some(h) => signer
            .with_schemes(&[h.scheme()])
            .map_err(|e| e.to_string()),
        None => Ok(signer),
    }
}

/// A signer for a client certificate whose key is RSA: `rsa_pss_rsae_*` first (the only RSA signatures TLS 1.3 may
/// carry in a `CertificateVerify`, and what TLS 1.2 servers list first), then PKCS#1 v1.5 for TLS 1.2 peers that list
/// nothing else. The engine picks the first of these the server's request lists.
struct RsaClientSigner {
    pss: tlskit::signer::RsaPssSigner,
    pkcs1: tlskit::signer::RsaPkcs1Signer,
    schemes: [SignatureScheme; 6],
}

impl tlskit::auth::ClientSigner for RsaClientSigner {
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }

    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        if matches!(scheme.0, 0x0401 | 0x0501 | 0x0601) {
            tlskit::auth::ClientSigner::sign(&mut self.pkcs1, scheme, content)
        } else {
            tlskit::auth::ClientSigner::sign(&mut self.pss, scheme, content)
        }
    }
}

/// The credential of `--cert` and `--key`: the chain as DER and a signer for the key (PEM text, unencrypted).
///
/// # Errors
///
/// The key text holds no usable key.
pub fn client_credential(
    chain: Vec<Vec<u8>>,
    key_text: &str,
) -> Result<tlskit::auth::ClientCredential, String> {
    use tlskit::auth::ClientSigner;
    use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer, RsaPssSigner};
    let signer: Box<dyn ClientSigner + Send> = match load_private_key(key_text)? {
        key::PrivateKey::Rsa(k) => Box::new(RsaClientSigner {
            pss: RsaPssSigner::new(k.clone(), tlskit_io::random::boxed()),
            pkcs1: RsaPkcs1Signer::new(k),
            schemes: [
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA384,
                SignatureScheme::RSA_PSS_RSAE_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
            ],
        }),
        key::PrivateKey::RsaPss { key, hash } => Box::new(pss_pss_signer(key, hash)?),
        key::PrivateKey::P256(k) => Box::new(EcdsaSigner::p256(k)),
        key::PrivateKey::P384(k) => Box::new(EcdsaSigner::p384(k)),
        key::PrivateKey::P521(k) => Box::new(EcdsaSigner::p521(k)),
        key::PrivateKey::MlDsa(k) => Box::new(tlskit::signer::MlDsaSigner::new(
            *k,
            tlskit_io::random::boxed(),
        )),
    };
    Ok(tlskit::auth::ClientCredential::new(chain, signer))
}

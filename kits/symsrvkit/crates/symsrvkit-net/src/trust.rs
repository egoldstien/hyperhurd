//! The server authentication of an upstream connection: the [`tlskit`] Authenticator that joins [`certpath`]'s path
//! validation and hostname check with a signature check. It fails closed: nothing is accepted unless a path to a
//! configured anchor validates now, the leaf names the host and the handshake signature verifies under the leaf's key.
//!
//! **Not checked**: revocation. No CRL or OCSP response is read.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use certpath::hostname::{self, Options, Reference};
use certpath::path_build::{self, Limits};
use certpath::{AssumeNotRevoked, CertView, Inputs, Purpose, Reason, Step, TrustAnchor, validate};
use certpath_tlskit::TlskitVerifier;
use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::sigverify::{self, PublicKeyMaterial};
use x509kit::KeyKind;

/// `id-kp-serverAuth`.
const SERVER_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
/// The largest PEM bundle read.
const MAX_BUNDLE: usize = 8 << 20;
/// The most certificates a server may send.
const MAX_CHAIN: usize = 10;

/// The trust anchors, as DER certificates.
#[derive(Debug, Clone)]
pub struct Anchors(Arc<Vec<Vec<u8>>>);

/// Why a bundle gave no anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoAnchors;

impl fmt::Display for NoAnchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no usable certificate in the CA bundle")
    }
}

impl std::error::Error for NoAnchors {}

impl Anchors {
    /// Every `CERTIFICATE` block of a PEM bundle that the certificate reader accepts.
    ///
    /// # Errors
    ///
    /// [`NoAnchors`] when the text is not PEM, is over 8 MiB or yields none.
    pub fn from_pem(text: &str) -> Result<Self, NoAnchors> {
        if text.len() > MAX_BUNDLE {
            return Err(NoAnchors);
        }
        let mut blocks =
            pemkit::pem::parse_all_with(text, pemkit::pem::Mode::Lenient).map_err(|_| NoAnchors)?;
        let policy = Inputs::new(0).read_policy;
        let anchors: Vec<Vec<u8>> = blocks
            .iter_mut()
            .filter(|b| b.label == "CERTIFICATE")
            .map(|b| std::mem::take(&mut b.data))
            .filter(|der| CertView::read(der, &policy).is_ok())
            .collect();
        if anchors.is_empty() {
            return Err(NoAnchors);
        }
        Ok(Self(Arc::new(anchors)))
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Never true: [`Anchors::from_pem`] refuses an empty set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Why a server was not trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distrust {
    /// No path leads to a configured anchor.
    UnknownIssuer,
    /// A certificate of the path is expired or not yet valid.
    Expired,
    /// The leaf does not name the host.
    WrongName,
    /// A certificate signature or the handshake signature does not verify, or uses an unsupported algorithm.
    BadSignature,
    /// An unreadable certificate or another path rule.
    Invalid,
}

/// The host a connection is for.
#[derive(Debug, Clone)]
pub(crate) enum Name {
    Dns(String),
    Ip(IpAddr),
}

/// The Authenticator of one connection.
pub(crate) struct Checker {
    anchors: Anchors,
    name: Name,
    /// The verdict, for the error and as the proof that the check ran.
    pub(crate) verdict: Option<Result<(), Distrust>>,
}

impl Checker {
    pub(crate) fn new(anchors: Anchors, name: Name) -> Self {
        Self {
            anchors,
            name,
            verdict: None,
        }
    }

    fn check(&self, auth: &ServerAuth<'_>, now: i64) -> Result<(), Distrust> {
        if auth.certificates.len() > MAX_CHAIN {
            return Err(Distrust::Invalid);
        }
        let mut inputs = Inputs::new(now);
        inputs.purpose = Purpose {
            key_usage: None,
            extended_key_usage: Some(SERVER_AUTH),
            allow_any_extended_key_usage: false,
        };
        let (first, rest) = auth.certificates.split_first().ok_or(Distrust::Invalid)?;
        let leaf = CertView::read(first, &inputs.read_policy).map_err(|_| Distrust::Invalid)?;
        // An unreadable extra certificate is only unusable for building a path.
        let pool: Vec<_> = rest
            .iter()
            .filter_map(|der| CertView::read(der, &inputs.read_policy).ok())
            .collect();
        let anchor_certs: Vec<_> = self
            .anchors
            .0
            .iter()
            .filter_map(|der| CertView::read(der, &inputs.read_policy).ok())
            .collect();
        let anchors: Vec<_> = anchor_certs
            .iter()
            .map(TrustAnchor::from_certificate)
            .collect();
        let verifier = TlskitVerifier::default();
        path_build::find(
            &leaf,
            &pool,
            &anchors,
            &inputs,
            &Limits::default(),
            |candidate| {
                let path = candidate.path();
                let verdict = judge(anchors.get(candidate.anchor), |anchor| {
                    validate(&path, anchor, &inputs, &verifier, &AssumeNotRevoked).map(drop)
                });
                (verdict, ())
            },
        )
        .map_err(|none| match none.best.map(|f| f.error) {
            None => Distrust::UnknownIssuer,
            Some(e) if matches!(e.reason, Reason::Expired | Reason::NotYetValid) => {
                Distrust::Expired
            }
            Some(e) if e.step == Step::Signature => Distrust::BadSignature,
            Some(_) => Distrust::Invalid,
        })?;

        let octets;
        let reference = match &self.name {
            Name::Dns(name) => Reference::Dns(name),
            Name::Ip(ip) => {
                octets = match ip {
                    IpAddr::V4(v4) => v4.octets().to_vec(),
                    IpAddr::V6(v6) => v6.octets().to_vec(),
                };
                Reference::Ip(&octets)
            }
        };
        hostname::verify(&leaf, &[reference], Options { wildcards: true })
            .map_err(|_| Distrust::WrongName)?;

        let spki = leaf.spki();
        let key = match spki.kind() {
            KeyKind::Rsa => {
                let rsa = spki.rsa_public_key().map_err(|_| Distrust::Invalid)?;
                PublicKeyMaterial::Rsa {
                    modulus: rsa.modulus_magnitude(),
                    exponent: rsa.exponent_magnitude(),
                }
            }
            KeyKind::Ec { .. } => {
                PublicKeyMaterial::Ec(spki.ec_public_key().map_err(|_| Distrust::Invalid)?.point)
            }
            _ => return Err(Distrust::BadSignature),
        };
        sigverify::verify(
            auth.scheme,
            &key,
            auth.signed_content,
            auth.signature,
            auth.version,
        )
        .map_err(|_| Distrust::BadSignature)
    }
}

impl Authenticator for Checker {
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok());
        // Without a clock nothing can be shown to be in date.
        let result = now.map_or(Err(Distrust::Expired), |now| self.check(auth, now));
        self.verdict = Some(result);
        match result {
            Ok(()) => Verdict::Accept,
            Err(why) => Verdict::Reject(match why {
                Distrust::UnknownIssuer => Alert::UnknownCa,
                Distrust::Expired => Alert::CertificateExpired,
                Distrust::WrongName | Distrust::Invalid => Alert::BadCertificate,
                Distrust::BadSignature => Alert::DecryptError,
            }),
        }
    }
}

/// The verdict on a candidate path. One that names no anchor is refused.
fn judge<A>(
    anchor: Option<A>,
    check: impl FnOnce(A) -> Result<(), certpath::Error>,
) -> Result<(), certpath::Error> {
    anchor.map_or(
        Err(certpath::Error {
            step: Step::Inputs,
            index: 0,
            reason: Reason::EmptyPath,
        }),
        check,
    )
}

#[cfg(test)]
mod tests {
    use super::judge;

    #[test]
    fn a_path_without_an_anchor_is_refused() {
        assert!(judge(None::<()>, |()| Ok(())).is_err());
        assert!(judge(Some(()), |()| Ok(())).is_ok());
    }
}

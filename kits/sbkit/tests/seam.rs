//! The `seam` group of rows in ROADMAP.md. The verifier and hasher here are fakes: sbkit has no real SHA and no
//! PKCS #7, so the fake hasher is a trivial deterministic function (NOT a cryptographic hash) and the fake verifier
//! recognises a made-up signature format.

use sbkit::hash::{self, Decision, HashAlg, HashEntry};
use sbkit::seam::{
    Capability, Failure, HashError, Hasher, NeedsVerifier, Outcome, Pkcs7Verifier, SignerResult,
    VerifyError, VerifyRequest, require_verifier, tbs_hash, verify_with,
};

/// Deterministic and not cryptographic: byte sum mixed into `alg.len()` bytes.
struct FakeHasher;

impl Hasher for FakeHasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Result<Vec<u8>, HashError> {
        let sum = parts
            .iter()
            .flat_map(|p| p.iter())
            .fold(0u8, |a, b| a.wrapping_add(*b));
        Ok((0..alg.len())
            .map(|i| sum ^ u8::try_from(i).unwrap())
            .collect())
    }
}

/// Fake signature format: `b"OK"` followed by one chain certificate per line is verified; `b"ODD"` is a container
/// form it does not read; `b"BAD"` fails; anything else is malformed. SHA-1 requests are unsupported.
struct FakeVerifier;

impl Pkcs7Verifier for FakeVerifier {
    fn verify(&self, r: &VerifyRequest<'_>) -> Result<SignerResult, VerifyError> {
        if r.alg == HashAlg::Sha1 {
            return Err(VerifyError::Unsupported(Capability::DigestAlgorithm(
                HashAlg::Sha1,
            )));
        }
        if r.signature == b"ODD" {
            return Err(VerifyError::Unsupported(Capability::ContainerForm));
        }
        if r.signature == b"BAD" {
            return Err(VerifyError::Failed(Failure::BadSignature));
        }
        let Some(rest) = r.signature.strip_prefix(b"OK") else {
            return Err(VerifyError::Failed(Failure::Malformed));
        };
        let chain: Vec<Vec<u8>> = rest
            .split(|b| *b == b'\n')
            .filter(|c| !c.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        let Some(leaf) = chain.first().cloned() else {
            return Err(VerifyError::Failed(Failure::NoChain));
        };
        Ok(SignerResult {
            signer_cert_der: leaf,
            chain,
            verified_timestamp: None,
            signed_alg: Some(r.alg),
        })
    }
}

fn request<'a>(sig: &'a [u8], digest: &'a [u8], alg: HashAlg) -> VerifyRequest<'a> {
    VerifyRequest {
        candidates: &[],
        timestamp_trust: &[],
        signature: sig,
        digest,
        alg,
        trust: &[],
    }
}

#[test]
fn traits_are_object_safe() {
    let h: &dyn Hasher = &FakeHasher;
    let v: &dyn Pkcs7Verifier = &FakeVerifier;
    let boxed: Box<dyn Pkcs7Verifier> = Box::new(FakeVerifier);
    let d = h.digest(HashAlg::Sha256, &[b"a", b"bc"]).unwrap();
    // Splitting the parts differently gives the same digest.
    assert_eq!(d, h.digest(HashAlg::Sha256, &[b"abc"]).unwrap());
    assert_eq!(d.len(), 32);
    assert!(v.verify(&request(b"OKleaf", &d, HashAlg::Sha256)).is_ok());
    assert!(
        boxed
            .verify(&request(b"OKleaf", &d, HashAlg::Sha256))
            .is_ok()
    );
    // The hasher answers every algorithm dbx may carry.
    for alg in [
        HashAlg::Sha1,
        HashAlg::Sha224,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ] {
        assert_eq!(tbs_hash(h, alg, b"x").unwrap().len(), alg.len());
    }
}

#[test]
fn unsupported_is_not_a_failure() {
    let d = [0u8; 32];
    let unsupported = FakeVerifier
        .verify(&request(b"OKleaf", &[0; 20], HashAlg::Sha1))
        .unwrap_err();
    let failed = FakeVerifier
        .verify(&request(b"BAD", &d, HashAlg::Sha256))
        .unwrap_err();
    assert!(matches!(unsupported, VerifyError::Unsupported(_)));
    assert!(matches!(failed, VerifyError::Failed(_)));
    assert_ne!(unsupported, failed);
    // They stay distinct through the outcome type too.
    assert_eq!(
        verify_with(Some(&FakeVerifier), &request(b"ODD", &d, HashAlg::Sha256)),
        Outcome::Unsupported(Capability::ContainerForm)
    );
    assert_eq!(
        verify_with(Some(&FakeVerifier), &request(b"junk", &d, HashAlg::Sha256)),
        Outcome::Failed(Failure::Malformed)
    );
}

#[test]
fn fake_verifier_drives_a_verdict() {
    // A caller-side rule over the seam: the image is allowed when a signature verifies and a certificate of the
    // returned chain is in the caller's db; dbx on the digest always wins.
    fn allowed(
        v: Option<&dyn Pkcs7Verifier>,
        sig: &[u8],
        digest: &[u8],
        db_certs: &[&[u8]],
        dbx: &[HashEntry<'_>],
    ) -> Result<bool, Outcome> {
        if matches!(
            hash::decide(&[], dbx, HashAlg::Sha256, digest),
            Decision::Forbidden(_)
        ) {
            return Ok(false);
        }
        match verify_with(v, &request(sig, digest, HashAlg::Sha256)) {
            Outcome::Verified(r) => Ok(r.chain.iter().any(|c| db_certs.contains(&c.as_slice()))),
            other => Err(other),
        }
    }
    let digest = FakeHasher.digest(HashAlg::Sha256, &[b"image"]).unwrap();
    let ca: &[u8] = b"ca";
    let sig = b"OKleaf\nca";
    let v: Option<&dyn Pkcs7Verifier> = Some(&FakeVerifier);
    assert_eq!(allowed(v, sig, &digest, &[ca], &[]), Ok(true));
    assert_eq!(allowed(v, sig, &digest, &[b"other"], &[]), Ok(false));
    // dbx on the image digest wins over a good chain.
    let dbx = [HashEntry::new([0; 16], HashAlg::Sha256, &digest).unwrap()];
    assert_eq!(allowed(v, sig, &digest, &[ca], &dbx), Ok(false));
    // The verifier's own refusals surface, not a verdict.
    assert_eq!(
        allowed(v, b"ODD", &digest, &[ca], &[]),
        Err(Outcome::Unsupported(Capability::ContainerForm))
    );
}

#[test]
fn no_verifier_never_allows_a_signed_image() {
    assert!(matches!(require_verifier(None), Err(NeedsVerifier)));
    assert!(require_verifier(Some(&FakeVerifier)).is_ok());
    let d = [0u8; 32];
    // A signature a verifier would accept, asked with no verifier.
    let out = verify_with(None, &request(b"OKleaf\nca", &d, HashAlg::Sha256));
    assert_eq!(out, Outcome::NeedsVerifier);
    assert!(!matches!(out, Outcome::Verified(_)));
    // Every signature input gives NeedsVerifier without a verifier, so none can become "allowed".
    for sig in [&b"OKleaf"[..], b"BAD", b"ODD", b"", b"OK"] {
        assert_eq!(
            verify_with(None, &request(sig, &d, HashAlg::Sha256)),
            Outcome::NeedsVerifier
        );
    }
}

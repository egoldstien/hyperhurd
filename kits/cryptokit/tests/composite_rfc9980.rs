//! The `OpenPGP` composite signatures against the sample data of RFC 9980 appendix A.3 (ML-DSA-65 + Ed25519) and A.4
//! (ML-DSA-87 + Ed448): independent evidence from the RFC (`tests/data/rfc9980/`, mechanically extracted).
//!
//! Per sample: the primary key's public key is recomputed from its secret key (the `EdDSA` and ML-DSA seed expansions) and
//! compared with the packet; the detached signature over `"Testing\n"` is parsed, its `dataDigest` is computed as RFC 9580
//! section 5.2.4 says and checked against the signature packet's own left 16 bits of the digest, and the composite signature
//! verifies. Then the failure paths: each half altered, the digest altered, a digest under 256 bits.

#![cfg(feature = "composite")]
#![allow(clippy::pedantic)]

use cryptokit::composite::{OpenPgpSig, OpenPgpSigningKey, OpenPgpVerifyingKey};
use cryptokit::random::{Random, RandomError};

#[path = "common/openpgp_rfc9980.rs"]
mod pgp;

struct Sample {
    scheme: OpenPgpSig,
    secret_key: &'static str,
    signature: &'static str,
}

const SAMPLES: [Sample; 2] = [
    Sample {
        scheme: OpenPgpSig::MlDsa65Ed25519,
        secret_key: "a3_secret_key.b64",
        signature: "a3_detached_signature.b64",
    },
    Sample {
        scheme: OpenPgpSig::MlDsa87Ed448,
        secret_key: "a4_secret_key.b64",
        signature: "a4_detached_signature.b64",
    },
];

struct Counter(u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_mul(167).wrapping_add(13);
            *b = self.0;
        }
        Ok(())
    }
}

struct Loaded {
    public: Vec<u8>,
    secret: Vec<u8>,
    signature: pgp::Signature,
    digest: Vec<u8>,
}

fn load(s: &Sample) -> Loaded {
    let keys = pgp::packets(&pgp::base64(&pgp::data(s.secret_key)));
    let primary = pgp::key_packet(keys.iter().find(|p| p.tag == 5).expect("a secret key"));
    assert_eq!(primary.algorithm, s.scheme.algorithm_id());
    let sigs = pgp::packets(&pgp::base64(&pgp::data(s.signature)));
    let signature = pgp::signature(&sigs[0]);
    assert_eq!(signature.algorithm, s.scheme.algorithm_id());
    // the sample signs the text "Testing\n"; a text signature (type 0x01) hashes it with CR LF line endings
    let text: &[u8] = if signature.sig_type == 0x01 {
        b"Testing\r\n"
    } else {
        assert_eq!(signature.sig_type, 0x00);
        b"Testing\n"
    };
    let digest = pgp::data_digest(&signature, text);
    Loaded {
        public: primary.public,
        secret: primary.secret.expect("secret material"),
        signature,
        digest,
    }
}

#[test]
fn rfc9980_detached_signatures_verify() {
    for s in &SAMPLES {
        let l = load(s);
        // the digest we hashed is the one the signature packet summarises
        assert_eq!(
            &l.digest[..2],
            &l.signature.left16,
            "left 16 bits of the digest"
        );
        assert_eq!(l.signature.material.len(), s.scheme.signature_len());
        let key = OpenPgpVerifyingKey::from_bytes(s.scheme, &l.public).unwrap();
        key.verify(&l.digest, &l.signature.material)
            .unwrap_or_else(|e| panic!("{:?}: {e}", s.scheme));
    }
}

#[test]
fn rfc9980_secret_keys_expand_to_the_published_public_keys() {
    for s in &SAMPLES {
        let l = load(s);
        let secret =
            OpenPgpSigningKey::from_bytes(s.scheme, &l.secret[..s.scheme.secret_key_len()])
                .unwrap();
        assert_eq!(
            secret.public_key().as_bytes(),
            &l.public[..],
            "{:?}",
            s.scheme
        );
        // a signature of this crate verifies, and the RFC's verifies under the derived key
        let mine = secret.sign(&l.digest, &mut Counter(1)).unwrap();
        assert_eq!(mine.len(), s.scheme.signature_len());
        secret.public_key().verify(&l.digest, &mine).unwrap();
        secret
            .public_key()
            .verify(&l.digest, &l.signature.material)
            .unwrap();
        // hedged: two draws of `rnd` give two ML-DSA signatures, and the EdDSA half is deterministic
        let other = secret.sign(&l.digest, &mut Counter(2)).unwrap();
        let (_, _, eddsa) = s.scheme.eddsa_lens();
        assert_eq!(mine[..eddsa], other[..eddsa]);
        assert_ne!(mine[eddsa..], other[eddsa..]);
        // and the RFC's EdDSA half is the one this crate makes (RFC 8032 is deterministic)
        assert_eq!(mine[..eddsa], l.signature.material[..eddsa]);
    }
}

#[test]
fn both_halves_must_verify_and_the_digest_must_be_long_enough() {
    for s in &SAMPLES {
        let l = load(s);
        let key = OpenPgpVerifyingKey::from_bytes(s.scheme, &l.public).unwrap();
        let sig = &l.signature.material;
        let (_, _, eddsa) = s.scheme.eddsa_lens();
        // the first and the last octet of each half, and a digest altered in its first and last octet
        for at in [0, eddsa - 1, eddsa, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(
                key.verify(&l.digest, &bad).is_err(),
                "{:?}: octet {at}",
                s.scheme
            );
        }
        for at in [0, l.digest.len() - 1] {
            let mut bad = l.digest.clone();
            bad[at] ^= 1;
            assert!(
                key.verify(&bad, sig).is_err(),
                "{:?}: digest octet {at}",
                s.scheme
            );
        }
        // a wrong length, a truncated signature
        assert!(key.verify(&l.digest, &sig[..sig.len() - 1]).is_err());
        assert!(key.verify(&l.digest, &[]).is_err());
        // under 256 bits, refused on verify and on sign
        assert!(key.verify(&l.digest[..31], sig).is_err());
        let secret =
            OpenPgpSigningKey::from_bytes(s.scheme, &l.secret[..s.scheme.secret_key_len()])
                .unwrap();
        assert!(secret.sign(&l.digest[..31], &mut Counter(3)).is_err());
        // 32 octets are enough
        let short = secret.sign(&l.digest[..32], &mut Counter(3)).unwrap();
        key.verify(&l.digest[..32], &short).unwrap();
    }
}

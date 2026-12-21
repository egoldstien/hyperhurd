//! The `OpenPGP` composite KEMs against the sample data of RFC 9980 appendix A.3 (ML-KEM-768 + X25519) and A.4 (ML-KEM-1024 +
//! X448): independent evidence, taken from the RFC (`tests/data/rfc9980/`, mechanically extracted; the RFC's own hexadecimal
//! values for `mlkemKeyShare`, `ecdhKeyShare`, `multiKeyCombine` and the session key are in `expected.txt`).
//!
//! For each sample: the secret subkey packet is parsed, its public key is recomputed from the secret key and compared with
//! the public key in the packet (this checks the encodings of both parts, the ML-KEM seed expansion included), the PKESK is
//! decapsulated, and every intermediate value is compared with the RFC's. The wrapped session key is then unwrapped with the
//! KEK by RFC 3394 AES key wrap and compared with the RFC's session key.

#![cfg(feature = "hybrid")]
#![allow(clippy::pedantic)]

use cryptokit::aes::Aes;
use cryptokit::hybrid::{
    OpenPgpKem, OpenPgpKemPublicKey, OpenPgpKemSecretKey, openpgp_multi_key_combine,
};
use cryptokit::keywrap;

#[path = "common/openpgp_rfc9980.rs"]
mod pgp;

struct Sample {
    scheme: OpenPgpKem,
    secret_key: &'static str,
    message: &'static str,
    tag: &'static str,
}

const SAMPLES: [Sample; 2] = [
    Sample {
        scheme: OpenPgpKem::MlKem768X25519,
        secret_key: "a3_secret_key.b64",
        message: "a3_message.b64",
        tag: "a3",
    },
    Sample {
        scheme: OpenPgpKem::MlKem1024X448,
        secret_key: "a4_secret_key.b64",
        message: "a4_message.b64",
        tag: "a4",
    },
];

struct Loaded {
    /// The subkey's public material and secret material.
    public: Vec<u8>,
    secret: Vec<u8>,
    /// `ecdhCipherText || mlkemCipherText`, and the wrapped session key.
    ciphertext: Vec<u8>,
    wrapped: Vec<u8>,
}

fn load(s: &Sample) -> Loaded {
    let keys = pgp::packets(&pgp::base64(&pgp::data(s.secret_key)));
    let subkey = keys.iter().find(|p| p.tag == 7).expect("a secret subkey");
    let key = pgp::key_packet(subkey);
    assert_eq!(key.algorithm, s.scheme.algorithm_id());
    let message = pgp::packets(&pgp::base64(&pgp::data(s.message)));
    let (algorithm, fields) = pgp::pkesk(message.iter().find(|p| p.tag == 1).expect("a PKESK"));
    assert_eq!(algorithm, s.scheme.algorithm_id());
    let ct_len = s.scheme.ciphertext_len();
    // ecdhCipherText || mlkemCipherText || len(C) || C (a v6 PKESK has no symmetric algorithm octet)
    assert_eq!(usize::from(fields[ct_len]), fields.len() - ct_len - 1);
    Loaded {
        public: key.public,
        secret: key.secret.expect("secret material"),
        ciphertext: fields[..ct_len].to_vec(),
        wrapped: fields[ct_len + 1..].to_vec(),
    }
}

#[test]
fn rfc9980_samples_decapsulate_to_the_rfc_intermediate_values() {
    for s in &SAMPLES {
        let l = load(s);
        let secret =
            OpenPgpKemSecretKey::from_bytes(s.scheme, &l.secret[..s.scheme.secret_key_len()])
                .expect("the secret subkey parses");
        // the public key derived from the secret material is the one in the packet
        assert_eq!(
            secret.public_key().as_bytes(),
            &l.public[..],
            "{}: public key from secret key",
            s.tag
        );
        assert_eq!(
            OpenPgpKemPublicKey::from_bytes(s.scheme, &l.public)
                .unwrap()
                .as_bytes(),
            &l.public[..]
        );

        let kek = secret.decapsulate(&l.ciphertext).expect("decapsulation");
        assert_eq!(
            kek.as_bytes(),
            &pgp::expected(&format!("{}.kek", s.tag))[..],
            "{}: multiKeyCombine output",
            s.tag
        );

        // the same combiner from the RFC's own key shares
        let n = s.scheme.ecdh_len();
        let combined = openpgp_multi_key_combine(
            s.scheme,
            &pgp::expected(&format!("{}.mlkem_share", s.tag)),
            &pgp::expected(&format!("{}.ecdh_share", s.tag)),
            &l.ciphertext[..n],
            &l.public[..n],
        )
        .unwrap();
        assert_eq!(
            combined.as_bytes(),
            kek.as_bytes(),
            "{}: combiner on the RFC shares",
            s.tag
        );

        // the KEK unwraps the session key (RFC 3394, AES-256)
        let aes = Aes::new(kek.as_bytes()).expect("AES-256 key");
        let session = keywrap::unwrap(&aes, &l.wrapped).expect("the key unwrap's integrity check");
        assert_eq!(
            session,
            pgp::expected(&format!("{}.session_key", s.tag)),
            "{}: session key",
            s.tag
        );
    }
}

#[test]
fn a_corrupted_rfc9980_ciphertext_gives_a_kek_that_does_not_unwrap() {
    let s = &SAMPLES[0];
    let l = load(s);
    let secret =
        OpenPgpKemSecretKey::from_bytes(s.scheme, &l.secret[..s.scheme.secret_key_len()]).unwrap();
    let good = secret.decapsulate(&l.ciphertext).unwrap();
    // flip a bit in the ML-KEM part: implicit rejection gives an unrelated KEK and the unwrap fails its check
    let mut bad = l.ciphertext.clone();
    bad[40] ^= 1;
    let kek = secret.decapsulate(&bad).unwrap();
    assert_ne!(kek.as_bytes(), good.as_bytes());
    let aes = Aes::new(kek.as_bytes()).unwrap();
    assert!(keywrap::unwrap(&aes, &l.wrapped).is_err());
    // flip a bit in the ECDH ciphertext: a different X25519 point, a different KEK
    let mut bad = l.ciphertext.clone();
    bad[0] ^= 1;
    let kek = secret.decapsulate(&bad).unwrap();
    assert_ne!(kek.as_bytes(), good.as_bytes());
}

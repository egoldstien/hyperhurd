//! Behaviour of the secret-handling paths changed for the `secret-flow` review (docs/notes/secret-flow.md,
//! D1, D2, D4): the RSA private operation now stays on fixed-width limbs from the ladder to the encoding.
//!
//! Wiping itself is not observable from outside the crate (safe Rust, no volatile reads of freed memory), so
//! the guards are tested by unit tests inside `src/` that count dropped guards under `cfg(test)`. What this
//! file can pin from outside is that the restructured paths still give the right answers on the inputs the old
//! `Uint`-based path treated specially: blocks with many leading zero octets and signatures that begin with
//! a zero octet.
#![cfg(all(feature = "rsa", feature = "sha2"))]

#[path = "common/public_key_support.rs"]
mod common;

use common::{Rng, gen_key};
use cryptokit::bignum::Uint;
use cryptokit::rsa::{HashAlg, RsaPrivateKey};
use std::sync::OnceLock;

fn key() -> &'static (RsaPrivateKey, common::TestKey) {
    static K: OnceLock<(RsaPrivateKey, common::TestKey)> = OnceLock::new();
    K.get_or_init(|| {
        let k = gen_key(0x5eed_0b1e, 1024, 65537);
        (RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap(), k)
    })
}

/// `em ^ e mod n` as `k` octets: what a peer sends.
fn encrypt_raw(em: &[u8]) -> Vec<u8> {
    let (_, k) = key();
    Uint::from_be_bytes(em)
        .unwrap()
        .mod_exp(
            &Uint::from_be_bytes(&k.e).unwrap(),
            &Uint::from_be_bytes(&k.n).unwrap(),
        )
        .unwrap()
        .to_be_bytes_padded(k.n.len())
        .unwrap()
}

#[test]
fn a_block_with_leading_zero_limbs_is_rejected_as_padding_and_substitutes_the_fallback() {
    let (private, k) = key();
    let len = k.n.len();
    // Many leading zero octets (more than one whole limb): not `00 02`, so every decrypt rejects it.
    let mut em = vec![0u8; len];
    em[len - 8..].copy_from_slice(b"tiny blk");
    let c = encrypt_raw(&em);
    let fallback = [0xeeu8; 48];
    assert_eq!(private.decrypt_pkcs1_v15_fixed(&c, &fallback), fallback);
    assert!(private.decrypt_pkcs1_v15(&c).is_err());
}

#[test]
fn a_conforming_block_round_trips_through_both_decrypt_forms() {
    let (private, k) = key();
    let len = k.n.len();
    let secret = *b"0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut em = vec![0u8, 2];
    em.extend(std::iter::repeat_n(0x42u8, len - secret.len() - 3));
    em.push(0);
    em.extend_from_slice(&secret);
    let c = encrypt_raw(&em);
    assert_eq!(private.decrypt_pkcs1_v15_fixed(&c, &[0u8; 48]), secret);
    assert_eq!(private.decrypt_pkcs1_v15(&c).unwrap(), secret);
}

#[test]
fn signatures_keep_their_full_width_including_a_leading_zero_octet() {
    let (private, k) = key();
    let public = private.public_key();
    let mut rng = Rng(7);
    let mut leading_zero = 0;
    for _ in 0..600 {
        let digest = rng.bytes(32);
        let sig = private.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
        assert_eq!(sig.len(), k.n.len());
        leading_zero += usize::from(sig[0] == 0);
        public
            .verify_pkcs1_v15(HashAlg::Sha256, &digest, &sig)
            .unwrap();
    }
    // About 600 / 256 expected; the point is that such signatures verified at full width.
    assert!(
        leading_zero > 0,
        "no signature with a leading zero octet in 600 tries"
    );
}

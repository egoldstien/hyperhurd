//! The policy layer (`src/policy.rs`) and the limits that moved into it: what a primitive now accepts that a protocol
//! uses (DNSSEC's 512-bit RSA keys and long exponents, truncated MACs and tags, any GCM IV), and what the `fips` and
//! `cnsa2` profiles refuse. The widened limits are tested against published values where one exists (RFC 5702
//! section 6.1, RFC 4231 test case 5, the Wycheproof GCM files in `tests/wycheproof_cipher.rs`).
#![cfg(all(
    feature = "rsa",
    feature = "sha2",
    feature = "gcm",
    feature = "hmac",
    feature = "hkdf",
    feature = "ecc",
    feature = "x25519",
    feature = "ed25519",
    feature = "ffdh",
    feature = "mlkem",
    feature = "mldsa"
))]
#![allow(clippy::many_single_char_names)]

#[path = "common/cross_rsa.rs"]
mod cross_rsa;

use cryptokit::aead::Aead;
use cryptokit::bignum::Uint;
use cryptokit::error::Error;
use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};
use cryptokit::hmac::Hmac;
use cryptokit::policy::{Alg, Curve, CurveSet, HashId, HashSet, Policy};
use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey, RsaVerifyPolicy};
use cryptokit::sha2::{Sha256, Sha384, sha224, sha256};

fn is_policy<T>(r: Result<T, Error>) {
    assert!(matches!(r, Err(Error::Policy(_))), "{:?}", r.err());
}

// ---- RFC 5702 section 6.1: a 512-bit RSASHA256 key --------------------------------------------------------------

fn b64(s: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("not base64: {c}"),
    };
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|&c| c != b'=') {
        acc = (acc << 6) | u32::from(value(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    out
}

const RFC5702_N: &str = concat!(
    "wVwaxrHF2CK64aYKRUibLiH30KpPuPBjel7E8ZydQW1HYWHfoGm",
    "idzC2RnhwCC293hCzw+TFR2nqn8OVSY5t2Q=="
);
const RFC5702_D: &str = concat!(
    "UR44xX6zB3eaeyvTRzmskHADrPCmPWnr8dxsNwiDGHzrMKLN+i/",
    "HAam+97HxIKVWNDH2ba9Mf1SA8xu9dcHZAQ=="
);
const RFC5702_P: &str = "4c8IvFu1AVXGWeFLLFh5vs7fbdzdC6U82fduE6KkSWk=";
const RFC5702_Q: &str = "2zZpBE8ZXVnL74QjG4zINlDfH+EOEtjJJ3RtaYDugvE=";
const RFC5702_SIG: &str = concat!(
    "kRCOH6u7l0QGy9qpC9",
    "l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEa",
    "cFYK/lPtPiVYP4bwg=="
);

/// The data RFC 4034 section 3.1.8.1 signs for the RRSIG of section 6.1 of RFC 5702: the RRSIG RDATA without the
/// signature, then the one A record, in canonical wire form.
fn rfc5702_signed_data() -> Vec<u8> {
    let name = |labels: &[&str]| {
        let mut v = Vec::new();
        for l in labels {
            v.push(u8::try_from(l.len()).unwrap());
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    };
    let mut d = Vec::new();
    d.extend_from_slice(&1u16.to_be_bytes()); // type covered: A
    d.extend_from_slice(&[8, 3]); // algorithm 8, three labels
    d.extend_from_slice(&3600u32.to_be_bytes());
    d.extend_from_slice(&1_893_456_000u32.to_be_bytes()); // 2030-01-01T00:00:00Z, 20300101000000
    d.extend_from_slice(&946_684_800u32.to_be_bytes()); // 2000-01-01T00:00:00Z, 20000101000000
    d.extend_from_slice(&9033u16.to_be_bytes());
    d.extend_from_slice(&name(&["example", "net"]));
    d.extend_from_slice(&name(&["www", "example", "net"]));
    d.extend_from_slice(&1u16.to_be_bytes()); // A
    d.extend_from_slice(&1u16.to_be_bytes()); // IN
    d.extend_from_slice(&3600u32.to_be_bytes());
    d.extend_from_slice(&4u16.to_be_bytes());
    d.extend_from_slice(&[192, 0, 2, 91]);
    d
}

#[test]
fn a_512_bit_dnssec_key_verifies_and_signs_the_rfc_5702_example() {
    let n = b64(RFC5702_N);
    assert_eq!(n.len(), 64);
    let public = RsaPublicKey::from_be_bytes(&n, &b64("AQAB")).unwrap();
    assert_eq!(public.modulus_bits(), 512);
    let digest = sha256(&rfc5702_signed_data());
    let signature = b64(RFC5702_SIG);
    public
        .verify_pkcs1_v15(HashAlg::Sha256, &digest, &signature)
        .unwrap();
    // a flipped bit or another message is refused, so the verification above is not vacuous
    let mut bad = signature.clone();
    bad[10] ^= 1;
    assert!(
        public
            .verify_pkcs1_v15(HashAlg::Sha256, &digest, &bad)
            .is_err()
    );
    assert!(
        public
            .verify_pkcs1_v15(HashAlg::Sha256, &sha256(b"other"), &signature)
            .is_err()
    );
    // the private key made the same signature: PKCS #1 v1.5 is deterministic
    let private = RsaPrivateKey::from_be_bytes(&n, &b64("AQAB"), &b64(RFC5702_D)).unwrap();
    assert_eq!(
        private.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap(),
        signature
    );
    // RFC 5702 section 2.1 allows 512 to 4096 bits; the permissive policy takes it and the FIPS policy does not
    public.check_under_policy(&Policy::PERMISSIVE).unwrap();
    is_policy(RsaPublicKey::from_be_bytes_under_policy(
        &n,
        &b64("AQAB"),
        &Policy::FIPS,
    ));
    is_policy(public.verify_pkcs1_v15_under_policy(
        HashAlg::Sha256,
        &digest,
        &signature,
        RsaVerifyPolicy::Strict,
        &Policy::FIPS,
    ));
    is_policy(private.sign_pkcs1_v15_under_policy(HashAlg::Sha256, &digest, &Policy::FIPS));
    // under the old floor of this crate
    let mut old = Policy::PERMISSIVE;
    old.rsa_min_verify_bits = cryptokit::rsa::MIN_MODULUS_BITS;
    is_policy(RsaPublicKey::from_be_bytes_under_policy(
        &n,
        &b64("AQAB"),
        &old,
    ));
    // and a policy that wants 512 is happy
    let mut dns = Policy::PERMISSIVE;
    dns.rsa_min_verify_bits = 512;
    dns.rsa_min_sign_bits = 512;
    public
        .verify_pkcs1_v15_under_policy(
            HashAlg::Sha256,
            &digest,
            &signature,
            RsaVerifyPolicy::Strict,
            &dns,
        )
        .unwrap();
}

#[test]
fn an_exponent_of_hundreds_of_bits_works_and_one_of_4096_bits_is_a_key() {
    // RFC 3110 section 2 limits the exponent and the modulus to 4096 bits each. A real pair on the 512-bit key of
    // RFC 5702: an exponent of 401 bits with d = e^-1 mod (p-1)(q-1).
    let n = b64(RFC5702_N);
    let (p, q) = (
        Uint::from_be_bytes(&b64(RFC5702_P)).unwrap(),
        Uint::from_be_bytes(&b64(RFC5702_Q)).unwrap(),
    );
    assert_eq!(p.mul(&q).unwrap().to_be_bytes(), n);
    let phi = p
        .sub(&Uint::one())
        .unwrap()
        .mul(&q.sub(&Uint::one()).unwrap())
        .unwrap();
    let mut e = Uint::one().shl(400).unwrap().add(&Uint::one()).unwrap();
    let d = loop {
        if let Ok(d) = e.mod_inverse(&phi) {
            break d;
        }
        e = e.add(&Uint::from_u64(2)).unwrap();
    };
    assert_eq!(e.bits(), 401);
    let private = RsaPrivateKey::from_be_bytes(&n, &e.to_be_bytes(), &d.to_be_bytes()).unwrap();
    let public = private.public_key();
    assert_eq!(public.exponent_bits(), 401);
    let digest = sha256(b"a long exponent");
    let sig = private.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    public
        .verify_pkcs1_v15(HashAlg::Sha256, &digest, &sig)
        .unwrap();
    assert!(
        public
            .verify_pkcs1_v15(HashAlg::Sha256, &sha256(b"x"), &sig)
            .is_err()
    );
    // the old ceiling, and the FIPS ceiling, are policies
    let mut old = Policy::PERMISSIVE;
    old.rsa_max_exponent_bits = cryptokit::rsa::MAX_EXPONENT_BITS;
    is_policy(public.check_under_policy(&old));
    is_policy(public.check_under_policy(&Policy::FIPS));

    // 4096 bits of modulus and 4095 of exponent (RFC 3110): accepted, and a signature that is not one is refused as a
    // signature, not as a key
    let mut big_n = vec![0xffu8; 512];
    big_n[0] = 0xc1;
    let mut big_e = vec![0u8; 512];
    big_e[0] = 0x40;
    big_e[511] = 1;
    let big = RsaPublicKey::from_be_bytes(&big_n, &big_e).unwrap();
    assert_eq!((big.modulus_bits(), big.exponent_bits()), (4096, 4095));
    let junk = vec![0x42u8; 512];
    assert_eq!(
        big.verify_pkcs1_v15(HashAlg::Sha256, &digest, &junk),
        Err(Error::Invalid("rsa signature invalid"))
    );
    // an exponent that is not below the modulus is still not a key, and neither is an even one
    assert!(RsaPublicKey::from_be_bytes(&big_n, &big_n).is_err());
    assert!(RsaPublicKey::from_be_bytes(&n, &[2]).is_err());
}

#[test]
fn small_moduli_are_keys_but_cannot_hold_a_digest() {
    let key = RsaPublicKey::new(Uint::from_u64(3233), Uint::from_u64(17)).unwrap();
    assert_eq!(key.modulus_bits(), 12);
    // the textbook pair (p, q, e, d) = (61, 53, 17, 2753): 65 -> 2790 -> 65
    let private = RsaPrivateKey::from_be_bytes(&[0x0c, 0xa1], &[17], &[0x0a, 0xc1]).unwrap();
    assert!(
        private
            .sign_pkcs1_v15(HashAlg::Sha256, &sha256(b"x"))
            .is_err()
    );
    assert_eq!(
        key.verify_pkcs1_v15(HashAlg::Sha256, &sha256(b"x"), &[0x0a, 0xc1]),
        Err(Error::Unsupported("rsa modulus too short for the encoding"))
    );
}

#[test]
fn the_digest_info_of_every_named_hash_is_the_der_of_rfc_8017_section_9_2() {
    // OID content octets: MD5 1.2.840.113549.2.5; SHA-224, SHA-512/224 and SHA-512/256 are 2.16.840.1.101.3.4.2.{4,5,6}
    let sha2_arc = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
    let cases: [(HashAlg, Vec<u8>, usize); 8] = [
        (
            HashAlg::Md5,
            vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
            16,
        ),
        (HashAlg::Sha1, vec![0x2b, 0x0e, 0x03, 0x02, 0x1a], 20),
        (HashAlg::Sha224, [&sha2_arc[..], &[4]].concat(), 28),
        (HashAlg::Sha256, [&sha2_arc[..], &[1]].concat(), 32),
        (HashAlg::Sha384, [&sha2_arc[..], &[2]].concat(), 48),
        (HashAlg::Sha512, [&sha2_arc[..], &[3]].concat(), 64),
        (HashAlg::Sha512_224, [&sha2_arc[..], &[5]].concat(), 28),
        (HashAlg::Sha512_256, [&sha2_arc[..], &[6]].concat(), 32),
    ];
    for (alg, oid, len) in cases {
        assert_eq!(alg.digest_len(), len, "{alg:?}");
        for null in [true, false] {
            let mut algid = vec![0x06, u8::try_from(oid.len()).unwrap()];
            algid.extend_from_slice(&oid);
            if null {
                algid.extend_from_slice(&[5, 0]);
            }
            let mut info = vec![0x30, u8::try_from(algid.len()).unwrap()];
            info.extend_from_slice(&algid);
            let mut want = vec![0x30, u8::try_from(info.len() + 2 + len).unwrap()];
            want.extend_from_slice(&info);
            want.extend_from_slice(&[4, u8::try_from(len).unwrap()]);
            let got = if null {
                alg.digest_info_prefix()
            } else {
                alg.digest_info_prefix_without_null()
            };
            assert_eq!(got, want, "{alg:?} null={null}");
        }
    }
    // and each signs and verifies on the 512-bit key (a modulus that fits all but SHA-512)
    let n = b64(RFC5702_N);
    let private = RsaPrivateKey::from_be_bytes(&n, &b64("AQAB"), &b64(RFC5702_D)).unwrap();
    let public = private.public_key();
    let digest = sha224(b"sha-224 with rsa");
    let sig = private.sign_pkcs1_v15(HashAlg::Sha224, &digest).unwrap();
    public
        .verify_pkcs1_v15(HashAlg::Sha224, &digest, &sig)
        .unwrap();
    assert!(
        public
            .verify_pkcs1_v15(HashAlg::Sha256, &sha256(b"x"), &sig)
            .is_err()
    );
    let md5 = [0x11u8; 16];
    let sig = private.sign_pkcs1_v15(HashAlg::Md5, &md5).unwrap();
    public.verify_pkcs1_v15(HashAlg::Md5, &md5, &sig).unwrap();
}

// ---- the profiles refuse what they say -------------------------------------------------------------------------

#[test]
fn cnsa2_refuses_the_classical_public_key_algorithms() {
    let p = Policy::CNSA2;
    let n = b64(RFC5702_N);
    let private = RsaPrivateKey::from_be_bytes(&n, &b64("AQAB"), &b64(RFC5702_D)).unwrap();
    let digest = sha256(b"m");
    is_policy(RsaPublicKey::from_be_bytes_under_policy(
        &n,
        &b64("AQAB"),
        &p,
    ));
    is_policy(private.sign_pkcs1_v15_under_policy(HashAlg::Sha384, &[0; 48], &p));
    is_policy(
        private
            .public_key()
            .encrypt_pkcs1_v15_under_policy(&digest, &[1u8; 29], &p),
    );
    is_policy(private.decrypt_pkcs1_v15_fixed_under_policy(&[0; 64], &[0; 8], &p));

    // ECDSA and ECDH on all three curves
    let mut s256 = [0u8; 32];
    s256[31] = 1;
    let sk = cryptokit::p256::SecretKey::from_bytes(&s256).unwrap();
    let pk = sk.public_key();
    is_policy(cryptokit::ecdsa::p256::verify_under_policy(
        &pk, &digest, &[0; 64], &p,
    ));
    is_policy(cryptokit::ecdsa::p256::verify_der_under_policy(
        &pk,
        &digest,
        &[0x30, 0],
        &p,
    ));
    is_policy(cryptokit::p256::ecdh_under_policy(&sk, &pk, &p));
    let mut s384 = [0u8; 48];
    s384[47] = 1;
    let sk = cryptokit::p384::SecretKey::from_bytes(&s384).unwrap();
    is_policy(cryptokit::p384::ecdh_under_policy(
        &sk,
        &sk.public_key(),
        &p,
    ));
    let mut s521 = [0u8; 66];
    s521[65] = 1;
    let sk = cryptokit::p521::SecretKey::from_bytes(&s521).unwrap();
    is_policy(cryptokit::p521::ecdh_under_policy(
        &sk,
        &sk.public_key(),
        &p,
    ));

    // Curve25519, Ed25519, finite-field groups
    let x = cryptokit::x25519::SecretKey::from_random_octets([9; 32]);
    is_policy(cryptokit::x25519::diffie_hellman_under_policy(
        &x, &[9; 32], &p,
    ));
    let ed = cryptokit::ed25519::SecretKey::from_seed([5; 32]);
    is_policy(ed.sign_under_policy(b"m", &p));
    is_policy(cryptokit::ed25519::verify_under_policy(
        &ed.public_key(),
        b"m",
        &[0; 64],
        &p,
    ));
    is_policy(
        cryptokit::ffdhe::SecretKey::from_random_octets_under_policy(
            cryptokit::ffdhe::Group::Ffdhe8192,
            &[0; 50],
            &p,
        ),
    );
}

#[test]
fn the_same_calls_work_under_the_permissive_policy() {
    let p = Policy::PERMISSIVE;
    let mut s256 = [0u8; 32];
    s256[31] = 1;
    let sk = cryptokit::p256::SecretKey::from_bytes(&s256).unwrap();
    let pk = sk.public_key();
    // the verdict is the primitive's, not the policy's
    assert!(matches!(
        cryptokit::ecdsa::p256::verify_under_policy(&pk, &[1; 32], &[0; 64], &p),
        Err(Error::Invalid(_))
    ));
    assert!(cryptokit::p256::ecdh_under_policy(&sk, &pk, &p).is_ok());
    let x = cryptokit::x25519::SecretKey::from_random_octets([9; 32]);
    assert!(cryptokit::x25519::diffie_hellman_under_policy(&x, &x.public_key(), &p).is_ok());
    let ed = cryptokit::ed25519::SecretKey::from_seed([5; 32]);
    let sig = ed.sign_under_policy(b"m", &p).unwrap();
    cryptokit::ed25519::verify_under_policy(&ed.public_key(), b"m", &sig, &p).unwrap();
    // a curve can be switched off alone
    let mut only_p384 = Policy::PERMISSIVE;
    only_p384.curves = CurveSet::of(&[Curve::P384]);
    is_policy(cryptokit::p256::ecdh_under_policy(&sk, &pk, &only_p384));
    is_policy(cryptokit::ecdsa::p256::verify_under_policy(
        &pk, &[1; 32], &[0; 64], &only_p384,
    ));
    let mut s384 = [0u8; 48];
    s384[47] = 1;
    let key384 = cryptokit::p384::SecretKey::from_bytes(&s384).unwrap();
    assert!(cryptokit::p384::ecdh_under_policy(&key384, &key384.public_key(), &only_p384).is_ok());
}

#[test]
fn ffdh_groups_have_a_floor_only_when_a_policy_says_so() {
    use cryptokit::ffdhe::{Group, PublicKey, SecretKey};
    let mut p = Policy::PERMISSIVE;
    p.ffdh_min_prime_bits = 3072;
    is_policy(SecretKey::from_random_octets_under_policy(
        Group::Ffdhe2048,
        &[0; 28],
        &p,
    ));
    is_policy(PublicKey::from_bytes_under_policy(
        Group::Ffdhe2048,
        &[2; 256],
        &p,
    ));
    let k = SecretKey::from_random_octets_under_policy(
        Group::Ffdhe3072,
        &vec![7; Group::Ffdhe3072.exponent_len()],
        &p,
    )
    .unwrap();
    PublicKey::from_bytes_under_policy(Group::Ffdhe3072, k.public_key().as_bytes(), &p).unwrap();
    // the floor of the FIPS policy admits every RFC 7919 group
    for g in [Group::Ffdhe2048, Group::Ffdhe8192] {
        g.check_under_policy(&Policy::FIPS).unwrap();
    }
}

#[test]
fn aes_gcm_takes_short_tags_and_any_iv_and_a_policy_sets_the_floor() {
    let key = [0x42u8; 16];
    let g = Aes128Gcm::new(&key).unwrap();
    let (iv, aad, plain) = ([1u8; 12], b"header", b"sixteen byte msg");
    let mut full = plain.to_vec();
    let mut tag16 = [0u8; 16];
    g.seal_detached(&iv, aad, &mut full, &mut tag16).unwrap();
    // every allowed length is the leftmost octets of the full tag (SP 800-38D section 5.2.1.2; RFC 4106: 8, 12, 16)
    for len in cryptokit::gcm::TAG_LENS {
        let mut data = plain.to_vec();
        let mut tag = vec![0u8; len];
        g.seal_detached(&iv, aad, &mut data, &mut tag).unwrap();
        assert_eq!(data, full, "ciphertext does not depend on the tag length");
        assert_eq!(tag, tag16[..len], "tag {len}");
        let mut back = data.clone();
        g.open_detached(&iv, aad, &mut back, &tag).unwrap();
        assert_eq!(back, plain);
        let mut forged = tag.clone();
        forged[len - 1] ^= 1;
        let mut back = data.clone();
        assert!(g.open_detached(&iv, aad, &mut back, &forged).is_err());
        assert_eq!(back, data, "nothing is released on a failed open");
    }
    // the floor is a policy
    let mut tag12 = [0u8; 12];
    let mut data = plain.to_vec();
    let mut p = Policy::PERMISSIVE;
    p.aead_min_tag_len = 16;
    is_policy(g.seal_detached_under_policy(&iv, aad, &mut data, &mut tag12, &p));
    assert_eq!(data, plain, "a refused seal leaves the buffer alone");
    is_policy(g.open_detached_under_policy(&iv, aad, &mut data, &tag16[..8], &p));
    g.seal_detached_under_policy(&iv, aad, &mut data, &mut tag16, &p)
        .unwrap();
    // an IV of any length is a GCM IV: the 8-octet one of SP 800-38D test case 5 and a 60-octet one (case 6) round trip
    // and give different ciphertexts; the published vectors of the Wycheproof files are in tests/wycheproof_cipher.rs
    let mut seen = Vec::new();
    for n in [1usize, 8, 11, 13, 16, 60] {
        let mut data = plain.to_vec();
        let mut tag = [0u8; 16];
        g.seal_detached(&vec![3; n], aad, &mut data, &mut tag)
            .unwrap();
        assert!(!seen.contains(&data));
        seen.push(data.clone());
        g.open_detached(&vec![3; n], aad, &mut data, &tag).unwrap();
        assert_eq!(data, plain);
    }
    // CNSA 2.0: AES-256 only
    is_policy(g.seal_detached_under_policy(&iv, aad, &mut data, &mut tag16, &Policy::CNSA2));
    let g256 = Aes256Gcm::new(&[7; 32]).unwrap();
    g256.seal_detached_under_policy(&iv, aad, &mut data, &mut tag16, &Policy::CNSA2)
        .unwrap();
}

#[test]
fn hmac_verifies_a_truncated_tag_and_a_policy_sets_key_and_tag_floors() {
    // RFC 4231 section 4.6, test case 5: HMAC-SHA-256 truncated to 128 bits
    let key = [0x0cu8; 20];
    let data = b"Test With Truncation";
    let want = [
        0xa3, 0xb6, 0x16, 0x74, 0x73, 0x10, 0x0e, 0xe0, 0x6e, 0x0c, 0x79, 0x6c, 0x29, 0x55, 0x55,
        0x2b,
    ];
    let keyed = || {
        let mut h = Hmac::<Sha256>::new(&key);
        h.update(data);
        h
    };
    assert!(keyed().verify_truncated(&want));
    assert!(
        !keyed().verify(&want),
        "the full-length check still wants 32 octets"
    );
    assert!(keyed().verify_truncated(&want[..4]));
    let mut bad = want;
    bad[15] ^= 1;
    assert!(!keyed().verify_truncated(&bad));
    assert!(
        !keyed().verify_truncated(&[]),
        "an empty tag never verifies"
    );
    assert!(
        !keyed().verify_truncated(&[0; 33]),
        "neither does one longer than the MAC"
    );
    let mut p = Policy::PERMISSIVE;
    p.mac_min_tag_len = 12;
    assert!(keyed().verify_truncated_under_policy(&want, &p).unwrap());
    is_policy(keyed().verify_truncated_under_policy(&want[..8], &p));
    is_policy(keyed().verify_truncated_under_policy(&[], &Policy::PERMISSIVE));

    // keys: any length under permissive, 14 octets under FIPS
    assert!(Hmac::<Sha256>::new_under_policy(&[], &Policy::PERMISSIVE).is_ok());
    is_policy(Hmac::<Sha256>::new_under_policy(&[1; 13], &Policy::FIPS));
    assert!(Hmac::<Sha256>::new_under_policy(&[1; 14], &Policy::FIPS).is_ok());
    // hashes: CNSA 2.0 keeps SHA-384 and drops SHA-256, for HMAC and HKDF alike
    is_policy(Hmac::<Sha256>::new_under_policy(&[1; 32], &Policy::CNSA2));
    assert!(Hmac::<Sha384>::new_under_policy(&[1; 48], &Policy::CNSA2).is_ok());
    let mut okm = [0u8; 16];
    is_policy(cryptokit::hkdf::expand_under_policy::<Sha256>(
        &[1; 32],
        b"",
        &mut okm,
        &Policy::CNSA2,
    ));
    cryptokit::hkdf::expand_under_policy::<Sha384>(&[1; 48], b"", &mut okm, &Policy::CNSA2)
        .unwrap();
    is_policy(cryptokit::hkdf::extract_under_policy::<Sha256>(
        b"",
        b"ikm",
        &Policy::CNSA2,
    ));
    assert!(cryptokit::hkdf::extract_under_policy::<Sha384>(b"", b"ikm", &Policy::CNSA2).is_ok());
}

#[test]
fn cnsa2_keeps_ml_kem_1024_and_ml_dsa_87_only() {
    use cryptokit::mldsa::{ParameterSet as Dsa, PreHash};
    use cryptokit::mlkem::ParameterSet as Kem;
    let p = Policy::CNSA2;
    assert!(Kem::MlKem512.check_under_policy(&p).is_err());
    assert!(Kem::MlKem768.check_under_policy(&p).is_err());
    assert!(Kem::MlKem1024.check_under_policy(&p).is_ok());
    assert!(Dsa::MlDsa44.check_under_policy(&p).is_err());
    assert!(Dsa::MlDsa65.check_under_policy(&p).is_err());
    assert!(Dsa::MlDsa87.check_under_policy(&p).is_ok());
    // "HashML-DSA is not permitted"
    assert!(PreHash::Sha512.check_under_policy(&p).is_err());
    // everything is open under the permissive policy, and so is HashML-DSA
    assert!(
        Kem::MlKem512
            .check_under_policy(&Policy::PERMISSIVE)
            .is_ok()
    );
    assert!(Dsa::MlDsa44.check_under_policy(&Policy::PERMISSIVE).is_ok());
    assert!(
        PreHash::Shake128
            .check_under_policy(&Policy::PERMISSIVE)
            .is_ok()
    );
    assert!(PreHash::Shake128.check_under_policy(&Policy::FIPS).is_ok());
    assert_eq!(
        (
            Kem::MlKem512.number(),
            Kem::MlKem1024.number(),
            Dsa::MlDsa44.number(),
            Dsa::MlDsa87.number()
        ),
        (512, 1024, 44, 87)
    );
}

#[test]
fn the_fips_policy_keeps_legacy_verification_and_drops_what_the_mode_drops() {
    let p = Policy::FIPS;
    assert!(p.check_verify_hash(HashId::Sha1).is_ok());
    assert!(p.check_sign_hash(HashId::Sha1).is_err());
    assert!(p.check_sign_hash(HashId::Md5).is_err());
    assert!(p.check_alg(Alg::X25519).is_err());
    assert!(p.check_alg(Alg::ChaCha20Poly1305).is_err());
    assert!(
        p.check_alg(Alg::Ed25519).is_ok(),
        "FIPS 186-5 approves Ed25519"
    );
    assert!(p.check_alg(Alg::AesGcm).is_ok());
    assert_eq!(Policy::default(), Policy::PERMISSIVE);
    // a profile is a value: a custom one is a copy with a field changed
    let mut custom = Policy::PERMISSIVE;
    custom.sign_hashes = HashSet::of(&[HashId::Sha256]);
    assert!(custom.check_sign_hash(HashId::Sha256).is_ok());
    assert!(custom.check_sign_hash(HashId::Sha384).is_err());
    assert_eq!(
        Error::Policy("x").to_string(),
        "refused by policy: x",
        "the display names the refusal and nothing of the input"
    );
}

// ---- the derivations and hashes added with `pbkdf2`, `kbkdf`, `blake2` and `md4` ---------------------------------

/// A hash of this crate that shares lengths with another is named for what it is: a profile that allows SHA-256 for MACs
/// does not allow BLAKE2s-256, and one that allows SHA-512 does not allow BLAKE2b-512 or MD4 for MD5.
#[cfg(all(feature = "blake2", feature = "md4", feature = "md5"))]
#[test]
fn a_hash_with_the_lengths_of_another_is_not_taken_for_it() {
    use cryptokit::blake2::{Blake2b, Blake2b512, Blake2s256};
    use cryptokit::md4::Md4;
    use cryptokit::md5::Md5;
    let mut p = Policy::PERMISSIVE;
    p.mac_hashes = HashSet::of(&[HashId::Sha256, HashId::Sha512, HashId::Md5]);
    assert!(p.check_mac_hash_type::<Sha256>().is_ok());
    assert!(p.check_mac_hash_type::<Md5>().is_ok());
    is_policy(p.check_mac_hash_type::<Blake2s256>());
    is_policy(p.check_mac_hash_type::<Blake2b512>());
    is_policy(p.check_mac_hash_type::<Md4>());
    p.mac_hashes = p.mac_hashes.with(HashId::Blake2s256);
    assert!(p.check_mac_hash_type::<Blake2s256>().is_ok());
    is_policy(p.check_mac_hash_type::<Blake2b512>());
    // an HMAC under that policy
    assert!(Hmac::<Blake2s256>::new_under_policy(b"key", &p).is_ok());
    is_policy(Hmac::<Blake2b512>::new_under_policy(b"key", &p));
    // a size the registry does not list is accepted only by a policy that allows every hash
    assert!(
        Policy::PERMISSIVE
            .check_mac_hash_type::<Blake2b<24>>()
            .is_ok()
    );
    is_policy(p.check_mac_hash_type::<Blake2b<24>>());
    // BLAKE2b-224 has the lengths of SHA-512/224 and is in neither registry
    p.mac_hashes = p.mac_hashes.with(HashId::Sha512_224);
    is_policy(p.check_mac_hash_type::<Blake2b<28>>());
}

/// `Policy::FIPS` carries SP 800-132's limits for a password-based derivation; the others carry none.
#[cfg(feature = "pbkdf2")]
#[test]
fn pbkdf2_under_policy_applies_the_limits() {
    use cryptokit::pbkdf2::pbkdf2_under_policy;
    let mut out = [0u8; 32];
    let salt = [7u8; 16];
    // permissive: one iteration, an empty salt and a 1-octet key
    assert!(
        pbkdf2_under_policy::<Sha256>(b"p", b"", 1, &mut out[..1], &Policy::PERMISSIVE).is_ok()
    );
    let fips = Policy::FIPS;
    assert!(pbkdf2_under_policy::<Sha256>(b"p", &salt, 1000, &mut out, &fips).is_ok());
    is_policy(pbkdf2_under_policy::<Sha256>(
        b"p",
        &salt[..15],
        1000,
        &mut out,
        &fips,
    ));
    is_policy(pbkdf2_under_policy::<Sha256>(
        b"p", &salt, 999, &mut out, &fips,
    ));
    is_policy(pbkdf2_under_policy::<Sha256>(
        b"p",
        &salt,
        1000,
        &mut out[..13],
        &fips,
    ));
    assert!(pbkdf2_under_policy::<Sha256>(b"p", &salt, 1000, &mut out[..14], &fips).is_ok());
    // a hash outside the set, an algorithm switched off
    let mut only_384 = Policy::PERMISSIVE;
    only_384.mac_hashes = HashSet::of(&[HashId::Sha384]);
    is_policy(pbkdf2_under_policy::<Sha256>(
        b"p", &salt, 1, &mut out, &only_384,
    ));
    assert!(Policy::CNSA2.check_alg(Alg::Pbkdf2).is_err());
    is_policy(pbkdf2_under_policy::<Sha384>(
        b"p",
        &salt,
        1,
        &mut out,
        &Policy::CNSA2,
    ));
}

/// The derivations over a PRF, KMAC and the TLS PRF take the policy's switch.
#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "cshake"
))]
#[test]
fn the_other_derivations_take_the_algorithm_switch() {
    use cryptokit::cshake::Kmac128;
    use cryptokit::kbkdf::{Layout, counter_mode_under_policy};
    use cryptokit::prf::HmacPrf;
    use cryptokit::{ikeprf, sshkdf, tlsprf};
    let mut off = Policy::PERMISSIVE;
    off.algs = off.algs.without(Alg::Kbkdf).without(Alg::Kmac);
    let prf = HmacPrf::<Sha256>::new(b"key");
    let mut out = [0u8; 16];
    is_policy(counter_mode_under_policy(
        &prf,
        &Layout::SP800_108,
        b"l",
        b"c",
        &mut out,
        &off,
    ));
    is_policy(ikeprf::prf_plus_under_policy(&prf, b"s", &mut out, &off));
    is_policy(tlsprf::prf_tls12_under_policy::<Sha256>(
        b"k",
        b"l",
        &[b"s"],
        &mut out,
        &off,
    ));
    is_policy(sshkdf::derive_under_policy::<Sha256>(
        b"k", b"h", b'A', b"sid", &mut out, &off,
    ));
    is_policy(Kmac128::new_under_policy(b"key", b"", &off).map(|_| ()));
    let on = Policy::PERMISSIVE;
    assert!(counter_mode_under_policy(&prf, &Layout::SP800_108, b"l", b"c", &mut out, &on).is_ok());
    assert!(Kmac128::new_under_policy(b"key", b"", &on).is_ok());
    // a KMAC key under the policy's minimum is refused
    let mut short = Policy::PERMISSIVE;
    short.mac_min_key_len = 16;
    is_policy(Kmac128::new_under_policy(b"short", b"", &short).map(|_| ()));
}

/// Round 13: the new algorithms are in `Policy::PERMISSIVE`, out of `Policy::FIPS` (but for AES-XTS, which SP 800-38E approves),
/// and their hashes are named, so that a policy that allows SHA-256 does not allow SM3.
#[test]
fn round_13_names_in_the_profiles() {
    use cryptokit::policy::{Alg, HashId};
    for a in [Alg::XChaCha20Poly1305, Alg::Sm4, Alg::Sm2, Alg::AesXts] {
        assert!(Policy::PERMISSIVE.check_alg(a).is_ok(), "{a:?}");
    }
    for a in [Alg::XChaCha20Poly1305, Alg::Sm4, Alg::Sm2] {
        assert!(Policy::FIPS.check_alg(a).is_err(), "{a:?}");
    }
    assert!(Policy::FIPS.check_alg(Alg::AesXts).is_ok());
    assert!(Policy::CNSA2.check_alg(Alg::AesXts).is_err());
    for h in [
        HashId::Sm3,
        HashId::Ripemd160,
        HashId::Ripemd128,
        HashId::Ripemd256,
        HashId::Ripemd320,
        HashId::Whirlpool,
    ] {
        assert!(Policy::PERMISSIVE.check_sign_hash(h).is_ok(), "{h:?}");
        assert!(Policy::FIPS.check_sign_hash(h).is_err(), "{h:?}");
        assert!(Policy::FIPS.check_mac_hash(h).is_err(), "{h:?}");
        assert!(Policy::CNSA2.check_mac_hash(h).is_err(), "{h:?}");
    }
    let (fips, permissive) = (Policy::FIPS, Policy::PERMISSIVE);
    assert!(fips.xts_distinct_key_halves && !permissive.xts_distinct_key_halves);
    assert_eq!(Policy::FIPS.xts_max_data_unit_blocks, 1 << 20);
}

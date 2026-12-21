//! The public-key rows of `ROADMAP.md`: one test per built row, and ignored stubs for the unbuilt ones (fill them in;
//! never delete them).

#[cfg(any(
    feature = "x25519",
    feature = "ed25519",
    feature = "ed448",
    feature = "ecc"
))]
#[path = "common/json.rs"]
mod json;
#[cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#[path = "common/public_key_rfc8448.rs"]
mod rfc8448;
#[cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#[path = "common/public_key_support.rs"]
mod support;

/// `pk.bignum` (RFC 8017): the size bound, and the secret-exponent exponentiation against the public one and Fermat.
/// More in `tests/bignum.rs`.
#[cfg(feature = "bignum")]
#[test]
fn bignum() {
    use cryptokit::Error;
    use cryptokit::bignum::{MAX_BITS, Uint};
    let max = vec![0xff; MAX_BITS / 8];
    assert_eq!(Uint::from_be_bytes(&max).unwrap().bits(), MAX_BITS);
    let over = [&[1u8][..], &max].concat();
    assert!(matches!(Uint::from_be_bytes(&over), Err(Error::TooLong(_))));
    // 2^521 - 1 is prime, so a^(p - 1) = 1 and a^p = a.
    let p = Uint::one().shl(521).unwrap().sub(&Uint::one()).unwrap();
    let p1 = p.sub(&Uint::one()).unwrap();
    for a in [2u64, 3, 0xdead_beef_0bad_cafe] {
        let a = Uint::from_u64(a);
        assert!(a.mod_exp_secret(&p1, &p).unwrap().is_one());
        assert_eq!(a.mod_exp(&p, &p).unwrap(), a);
        let e = Uint::from_u64(0x1234_5678_9abc_def1);
        assert_eq!(
            a.mod_exp_secret(&e, &p).unwrap(),
            a.mod_exp(&e, &p).unwrap()
        );
    }
    // The secret path reduces nothing: an unreduced base is refused.
    assert!(p.mod_exp_secret(&Uint::one(), &p).is_err());
}

/// `pk.rsa` (RFC 8017): the RFC 8448 server's PSS and PKCS#1 v1.5 signatures verify, and a test-only key signs,
/// verifies and decrypts. More in `tests/rsa.rs`, `tests/audit_rsa.rs` and `tests/wycheproof_rsa.rs`.
#[cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#[test]
fn rsa() {
    use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
    use rfc8448::{RFC8448_0_CERT_SIG, RFC8448_0_CERT_TBS_SHA256, RFC8448_0_E, RFC8448_0_N};
    use support::{TestHasher, gen_key, sha256, unhex};

    let server =
        RsaPublicKey::from_be_bytes(&unhex(RFC8448_0_N), &RFC8448_0_E.to_be_bytes()).unwrap();
    let (d, sig) = (unhex(RFC8448_0_CERT_TBS_SHA256), unhex(RFC8448_0_CERT_SIG));
    server.verify_pkcs1_v15(HashAlg::Sha256, &d, &sig).unwrap();
    assert!(
        server
            .verify_pkcs1_v15(HashAlg::Sha256, &sha256(b"x"), &sig)
            .is_err()
    );

    let k = gen_key(0x5eed_0001, 1024, 65537);
    let private = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap();
    let public = private.public_key();
    let d = sha256(b"pk.rsa");
    let other = sha256(b"pk.rsb");
    let h = HashAlg::Sha256;

    let sig = private.sign_pkcs1_v15(h, &d).unwrap();
    public.verify_pkcs1_v15(h, &d, &sig).unwrap();
    assert!(public.verify_pkcs1_v15(h, &other, &sig).is_err());

    let sig = private.sign_pss(&TestHasher, h, h, &d, &[7; 32]).unwrap();
    public.verify_pss(&TestHasher, h, h, 32, &d, &sig).unwrap();
    assert!(
        public
            .verify_pss(&TestHasher, h, h, 32, &other, &sig)
            .is_err()
    );

    let ct = public
        .encrypt_pkcs1_v15(b"secret", &[9; 128 - 6 - 3])
        .unwrap();
    assert_eq!(private.decrypt_pkcs1_v15(&ct).unwrap(), b"secret");
    assert_eq!(private.decrypt_pkcs1_v15_fixed(&ct, b"------"), b"secret");
}

/// `pk.x25519` (RFC 7748 6.1): the Diffie-Hellman example, and an all-zero result refused.
#[cfg(feature = "x25519")]
#[test]
fn x25519() {
    use cryptokit::x25519::{SecretKey, diffie_hellman};
    let a = SecretKey::from_random_octets(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b = SecretKey::from_random_octets(hex32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(
        diffie_hellman(&a, &b.public_key()).unwrap().as_bytes(),
        &shared
    );
    assert_eq!(
        diffie_hellman(&b, &a.public_key()).unwrap().as_bytes(),
        &shared
    );
    // u = 0 and u = 1 have small order.
    let mut one = [0; 32];
    one[0] = 1;
    assert!(diffie_hellman(&a, &[0; 32]).is_err());
    assert!(diffie_hellman(&a, &one).is_err());
}

#[cfg(any(feature = "x25519", feature = "ed25519"))]
fn hex32(s: &str) -> [u8; 32] {
    json::unhex(s).try_into().expect("32 octets")
}

/// `pk.ecdh` (SP 800-186): on each curve the first Wycheproof `ecpoint` case agrees, and a point off the curve, a
/// compressed point and a truncated point are refused. More in `tests/ec_nist.rs`, `tests/ec_p521.rs` and
/// `tests/wycheproof_ecdh.rs`.
#[cfg(feature = "ecc")]
#[test]
fn ecdh() {
    use cryptokit::{p256, p384, p521};
    macro_rules! curve {
        ($c:ident, $file:literal) => {{
            let data = json::parse_file(concat!("tests/data/wycheproof/", $file, ".json"));
            let case = &data.field("testGroups").arr()[0].field("tests").arr()[0];
            assert_eq!(case.field("result").str(), "valid");
            let mut private = case.hex("private");
            while private.len() > $c::SCALAR_LEN {
                assert_eq!(private.remove(0), 0);
            }
            while private.len() < $c::SCALAR_LEN {
                private.insert(0, 0);
            }
            let sk = $c::SecretKey::from_bytes(&private).unwrap();
            let public = case.hex("public");
            let peer = $c::PublicKey::from_sec1_uncompressed(&public).unwrap();
            assert_eq!(
                $c::ecdh(&sk, &peer).unwrap().as_bytes()[..],
                case.hex("shared")[..]
            );
            let mut off = public.clone();
            *off.last_mut().unwrap() ^= 1;
            assert!($c::PublicKey::from_sec1_uncompressed(&off).is_err());
            let mut form = public.clone();
            form[0] = 2;
            assert!($c::PublicKey::from_sec1_uncompressed(&form).is_err());
            assert!($c::PublicKey::from_sec1_uncompressed(&public[1..]).is_err());
        }};
    }
    curve!(p256, "ecdh_secp256r1_ecpoint_test");
    curve!(p384, "ecdh_secp384r1_ecpoint_test");
    curve!(p521, "ecdh_secp521r1_ecpoint_test");
}

/// `pk.ecdsa` (FIPS 186-5, RFC 6979 A.2.5): deterministic signing gives the published P-256 signature, which verifies
/// raw and as DER and not for another digest. More in `tests/ec_ecdsa.rs`, `tests/ec_p521.rs` and
/// `tests/wycheproof_ecdsa.rs`.
#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
#[test]
fn ecdsa() {
    use cryptokit::ecdsa::{Hmac, p256 as e256};
    use cryptokit::hmac::Hmac as HmacOf;
    use cryptokit::p256::SecretKey;
    use cryptokit::sha2::{Sha256, sha256};

    struct Mac;
    impl Hmac for Mac {
        fn output_len(&self) -> usize {
            32
        }
        fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = HmacOf::<Sha256>::new(key);
            for p in parts {
                m.update(p);
            }
            m.finalize().as_bytes().to_vec()
        }
    }

    let key = SecretKey::from_bytes(&json::unhex(
        "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
    ))
    .unwrap();
    let want = json::unhex(concat!(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    ));
    let d = sha256(b"sample");
    let sig = e256::sign_deterministic(&key, &d, &Mac).unwrap();
    assert_eq!(sig[..], want[..]);
    let public = key.public_key();
    e256::verify(&public, &d, &sig).unwrap();
    e256::verify_der(&public, &d, &e256::encode_der(&sig).unwrap()).unwrap();
    let other = sha256(b"sampld");
    assert!(e256::verify(&public, &other, &sig).is_err());
    let mut bad = sig;
    bad[63] ^= 1;
    assert!(e256::verify(&public, &d, &bad).is_err());
}

/// `pk.ffdhe` (RFC 7919): two parties agree in `ffdhe2048`, the public value is `2^x mod p`, and `1` and `p - 1` are
/// refused. All five groups are in `tests/ffdhe.rs`.
#[cfg(feature = "ffdh")]
#[allow(clippy::many_single_char_names)] // number-theory notation
#[test]
fn ffdhe() {
    use cryptokit::bignum::Uint;
    use cryptokit::ffdhe::{Group, PublicKey, SecretKey, agree};
    let g = Group::Ffdhe2048;
    let (xa, xb) = (vec![0x9a; g.exponent_len()], vec![0xc5; g.exponent_len()]);
    let a = SecretKey::from_random_octets(g, &xa).unwrap();
    let b = SecretKey::from_random_octets(g, &xb).unwrap();
    let z = agree(&a, &b.public_key()).unwrap();
    assert_eq!(z.as_bytes(), agree(&b, &a.public_key()).unwrap().as_bytes());
    assert_eq!(z.as_bytes().len(), g.prime_len());
    let p = Uint::from_be_bytes(&g.prime_be()).unwrap();
    let y = Uint::from_u64(2)
        .mod_exp(&Uint::from_be_bytes(&xa).unwrap(), &p)
        .unwrap();
    assert_eq!(
        a.public_key().as_bytes(),
        &y.to_be_bytes_padded(g.prime_len()).unwrap()[..]
    );
    let enc = |u: &Uint| u.to_be_bytes_padded(g.prime_len()).unwrap();
    assert!(PublicKey::from_bytes(g, &enc(&Uint::one())).is_err());
    assert!(PublicKey::from_bytes(g, &enc(&p.sub(&Uint::one()).unwrap())).is_err());
}

/// `pk.modp` (RFC 2409 6, RFC 3526, RFC 5114 2, RFC 8268 4): every named group builds, two parties agree in it, the public
/// value is `g^x mod p`, and the peer value is range-checked (`0`, `1`, `p - 1` refused) and, in the groups with a small
/// subgroup, tested in the subgroup. Constants against their formulas, the RFC 5114 test data and the SSH rules are in
/// `tests/dh.rs`.
#[cfg(feature = "ffdh")]
#[allow(clippy::many_single_char_names)] // number-theory notation
#[test]
fn modp() {
    use cryptokit::bignum::Uint;
    use cryptokit::dh::{PublicKey, SecretKey, agree};
    use cryptokit::modp::NamedGroup;
    for named in NamedGroup::ALL {
        let group = named.group().with_exponent_bits(128).unwrap();
        let mut a = vec![0x2au8; group.exponent_len()];
        a[0] = 0x01;
        let mut b = vec![0x95u8; group.exponent_len()];
        b[0] = 0x01;
        let (a, b) = (
            SecretKey::from_random_octets(&group, &a).unwrap(),
            SecretKey::from_random_octets(&group, &b).unwrap(),
        );
        let z = agree(&a, &b.public_key()).unwrap();
        assert_eq!(
            z.as_bytes(),
            agree(&b, &a.public_key()).unwrap().as_bytes(),
            "{named:?}"
        );
        assert_eq!(z.as_bytes().len(), named.prime_len());
        // the public value is g^x mod p for the exponent the candidate gives (0x2a2a.. + 1)
        let p = Uint::from_be_bytes(&named.prime_be()).unwrap();
        let g = Uint::from_be_bytes(&named.generator_be()).unwrap();
        let mut x = vec![0x2au8; 16];
        x[0] = 0x01;
        x[15] += 1;
        let y = g.mod_exp(&Uint::from_be_bytes(&x).unwrap(), &p).unwrap();
        assert_eq!(
            a.public_key().as_bytes(),
            &y.to_be_bytes_padded(named.prime_len()).unwrap()[..]
        );
        // 0, 1 and p - 1 are refused whatever the group
        let enc = |u: &Uint| u.to_be_bytes_padded(named.prime_len()).unwrap();
        for bad in [
            Uint::zero(),
            Uint::one(),
            p.sub(&Uint::one()).unwrap(),
            p.clone(),
        ] {
            assert!(
                PublicKey::from_bytes(&group, &enc(&bad)).is_err(),
                "{named:?}"
            );
        }
        // and a value outside the subgroup of a group that has a small one
        let outside = PublicKey::from_bytes(&group, &enc(&Uint::from_u64(3)));
        assert_eq!(outside.is_err(), !named.is_safe_prime(), "{named:?}");
    }
}

/// `pk.ed25519` (RFC 8032 section 7.1, RFC 8463 appendix A): every Ed25519 vector signs and verifies exactly, no
/// flipped bit verifies, and the DKIM example's `ed25519-sha256` signature is reproduced. More in
/// `tests/wycheproof_ed25519.rs`.
#[cfg(feature = "ed25519")]
#[test]
fn ed25519() {
    ed25519_rfc8032();
    ed25519_refusals();
    ed25519_rfc8463();
}

/// Seed, public key, message and signature.
#[cfg(feature = "ed25519")]
type Ed25519Vector = ([u8; 32], [u8; 32], Vec<u8>, [u8; 64]);

/// The vectors of RFC 8032 section 7.1.
#[cfg(feature = "ed25519")]
fn ed25519_vectors() -> Vec<Ed25519Vector> {
    include_str!("data/rfc8032_ed25519.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .skip(1)
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            (
                hex32(c[1]),
                hex32(c[2]),
                json::unhex(c[3]),
                json::unhex(c[4]).try_into().expect("64 octets"),
            )
        })
        .collect()
}

#[cfg(feature = "ed25519")]
fn ed25519_rfc8032() {
    use cryptokit::ed25519::{SecretKey, verify};
    let vectors = ed25519_vectors();
    assert_eq!(vectors.len(), 5);
    for (seed, public, message, signature) in vectors {
        let key = SecretKey::from_seed(seed);
        assert_eq!(key.public_key(), public);
        assert_eq!(format!("{key:?}"), "Ed25519 SecretKey(..)");
        assert_eq!(key.sign(&message), signature);
        verify(&public, &message, &signature).unwrap();
    }
}

#[cfg(feature = "ed25519")]
fn ed25519_refusals() {
    use cryptokit::ed25519::verify;
    let (_, public, message, signature) = ed25519_vectors().remove(2);
    for bit in 0..8 * 64 {
        let mut bad = signature;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(verify(&public, &message, &bad).is_err(), "signature {bit}");
    }
    for bit in 0..8 * 32 {
        let mut bad = public;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(verify(&bad, &message, &signature).is_err(), "key {bit}");
    }
    for bit in 0..8 * message.len() {
        let mut bad = message.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(verify(&public, &bad, &signature).is_err(), "message {bit}");
    }
    // S + L names the same multiple of B and is refused as out of range.
    let order = json::unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut high = signature;
    let mut carry = 0u16;
    for (s, l) in high[32..].iter_mut().zip(order) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(
        verify(&public, &message, &high),
        Err(cryptokit::Error::Invalid(
            "Ed25519 signature S is not below the group order"
        ))
    );
    // Under the identity as a key, R = identity and S = 0 would sign every message.
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut forged = [0; 64];
    forged[0] = 1;
    assert_eq!(
        verify(&identity, b"anything", &forged),
        Err(cryptokit::Error::Invalid(
            "Ed25519 public key of small order"
        ))
    );
}

/// `ed25519-sha256` (RFC 8463 section 3): the signed message is the SHA-256 hash of the header fields in the
/// relaxed canonical form of RFC 6376 section 3.4.2, the `DKIM-Signature` field last, its `b=` empty and with no
/// final CRLF (section 3.7). The key, header fields and signature are those of RFC 8463 appendix A, whose secret
/// key is the one of RFC 8032 test 1. The second `from`, `subject` and `date` of `h=` name no field (RFC 6376
/// section 5.4).
#[cfg(feature = "ed25519")]
fn ed25519_rfc8463() {
    use cryptokit::ed25519::{SecretKey, verify};
    use cryptokit::sha2::sha256;

    fn relaxed(field: &str) -> String {
        let (name, value) = field.split_once(':').expect("a header field");
        let words: Vec<&str> = value.split_ascii_whitespace().collect();
        format!("{}:{}", name.trim().to_ascii_lowercase(), words.join(" "))
    }

    let signed = [
        "From: Joe SixPack <joe@football.example.com>",
        "To: Suzie Q <suzie@shopping.example.net>",
        "Subject: Is dinner ready?",
        "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)",
        "Message-ID: <20030712040037.46341.5F8J@football.example.com>",
    ];
    let dkim = concat!(
        "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n",
        " d=football.example.com; i=@football.example.com;\r\n",
        " q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n",
        " subject : date : message-id : from : subject : date;\r\n",
        " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
        " b=",
    );
    let mut input = String::new();
    for field in signed {
        input.push_str(&relaxed(field));
        input.push_str("\r\n");
    }
    input.push_str(&relaxed(dkim));
    let digest = sha256(input.as_bytes());

    // A.1 and A.2, and the `b=` value of A.3, decoded from base64.
    let seed = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let public = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    assert_eq!(
        base64(&seed),
        "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
    );
    assert_eq!(
        base64(&public),
        "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
    );
    let key = SecretKey::from_seed(seed);
    assert_eq!(key.public_key(), public);
    let signature = key.sign(&digest);
    assert_eq!(
        base64(&signature),
        concat!(
            "/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus",
            "Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
        )
    );
    verify(&public, &digest, &signature).unwrap();
}

/// `pk.ed448` (RFC 8032 section 7.4): every Ed448 vector signs and verifies exactly, under its context where it has
/// one, no flipped bit verifies, and the refusals of the module documentation hold. More in
/// `tests/wycheproof_ed448.rs`, `tests/mutants_ed448.rs` and `tests/differential_ed448.rs`.
#[cfg(feature = "ed448")]
#[test]
fn ed448() {
    ed448_rfc8032();
    ed448_refusals();
}

/// Seed, public key, context, message and signature.
#[cfg(feature = "ed448")]
type Ed448Vector = ([u8; 57], [u8; 57], Vec<u8>, Vec<u8>, [u8; 114]);

/// The vectors of RFC 8032 section 7.4.
#[cfg(feature = "ed448")]
fn ed448_vectors() -> Vec<Ed448Vector> {
    include_str!("data/rfc8032_ed448.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .skip(1)
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            (
                json::unhex(c[1]).try_into().expect("57 octets"),
                json::unhex(c[2]).try_into().expect("57 octets"),
                json::unhex(c[3]),
                json::unhex(c[4]),
                json::unhex(c[5]).try_into().expect("114 octets"),
            )
        })
        .collect()
}

#[cfg(feature = "ed448")]
fn ed448_rfc8032() {
    use cryptokit::ed448::{SecretKey, verify, verify_with_context};
    let vectors = ed448_vectors();
    assert_eq!(vectors.len(), 9);
    assert_eq!(
        vectors.iter().filter(|v| !v.2.is_empty()).count(),
        1,
        "one vector has a context"
    );
    for (seed, public, context, message, signature) in vectors {
        let key = SecretKey::from_seed(seed);
        assert_eq!(key.public_key(), public);
        assert_eq!(format!("{key:?}"), "Ed448 SecretKey(..)");
        assert_eq!(
            key.sign_with_context(&context, &message).unwrap(),
            signature
        );
        verify_with_context(&public, &context, &message, &signature).unwrap();
        if context.is_empty() {
            assert_eq!(key.sign(&message), signature);
            verify(&public, &message, &signature).unwrap();
        } else {
            // the context is part of what is signed
            assert!(verify(&public, &message, &signature).is_err());
            assert_ne!(key.sign(&message), signature);
        }
    }
}

#[cfg(feature = "ed448")]
fn ed448_refusals() {
    use cryptokit::ed448::verify;
    let (_, public, _, message, signature) = ed448_vectors().remove(3);
    verify(&public, &message, &signature).unwrap();
    for bit in 0..8 * 114 {
        let mut bad = signature;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(verify(&public, &message, &bad).is_err(), "signature {bit}");
    }
    for bit in 0..8 * 57 {
        let mut bad = public;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(verify(&bad, &message, &signature).is_err(), "key {bit}");
    }
    for bit in 0..8 * message.len() {
        let mut bad = message.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(verify(&public, &bad, &signature).is_err(), "message {bit}");
    }
    // S + L names the same multiple of B and is refused as out of range.
    let order = json::unhex(concat!(
        "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7cffffffff",
        "ffffffffffffffffffffffffffffffffffffffffffffff3f00"
    ));
    let mut high = signature;
    let mut carry = 0u16;
    for (s, l) in high[57..].iter_mut().zip(order) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(
        verify(&public, &message, &high),
        Err(cryptokit::Error::Invalid(
            "Ed448 signature S is not below the group order"
        ))
    );
    // Under the identity as a key, R = identity and S = 0 would sign every message.
    let mut identity = [0; 57];
    identity[0] = 1;
    let mut forged = [0; 114];
    forged[0] = 1;
    assert_eq!(
        verify(&identity, b"anything", &forged),
        Err(cryptokit::Error::Invalid("Ed448 public key of small order"))
    );
}

#[cfg(feature = "ed25519")]
fn base64(octets: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in octets.chunks(3) {
        let mut wide = [0u8; 4];
        wide[1..=chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes(wide);
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    out
}

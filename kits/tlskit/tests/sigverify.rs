//! Signature helper tests. Sources and mutation checks are in docs/notes/sigverify.md.
#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
use common::rfc8448::*;
use common::{TestHasher, digest, gen_key, unhex};
use std::sync::OnceLock;
use tlskit::auth::SignatureScheme as S;
use tlskit::ecdsa::{self, p256 as e256, p384 as e384, p521 as e521};
use tlskit::error::{Alert, Error};
use tlskit::hash::Hash;
use tlskit::rsa::{HashAlg, RsaPrivateKey};
use tlskit::sigverify::*;
use tlskit::{p256 as k256, p384 as k384, p521 as k521};

const DECRYPT: Error = Error::Alert(Alert::DecryptError);
const ILLEGAL: Error = Error::Alert(Alert::IllegalParameter);
const BAD_KEY: Error = Error::Alert(Alert::BadCertificate);
const V12: ProtocolVersion = ProtocolVersion::Tls12;
const V13: ProtocolVersion = ProtocolVersion::Tls13;

/// `ecdsa::Hmac` over the crate's own HMAC for any of the four hashes.
struct GenHmac(HashAlg);

impl ecdsa::Hmac for GenHmac {
    fn output_len(&self) -> usize {
        self.0.digest_len()
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<H: Hash>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = tlskit::hmac::Hmac::<H>::new(key);
            parts.iter().for_each(|p| m.update(p));
            m.finalize().as_bytes().to_vec()
        }
        match self.0 {
            HashAlg::Sha1 => run::<tlskit::sha1::Sha1>(key, parts),
            HashAlg::Sha256 => run::<tlskit::sha2::Sha256>(key, parts),
            HashAlg::Sha384 => run::<tlskit::sha2::Sha384>(key, parts),
            HashAlg::Sha512 => run::<tlskit::sha2::Sha512>(key, parts),
        }
    }
}

struct Keys {
    rsa: [(RsaPrivateKey, Vec<u8>, Vec<u8>); 2],
    ec256: [(k256::SecretKey, Vec<u8>); 2],
    ec384: [(k384::SecretKey, Vec<u8>); 2],
    ec521: [(k521::SecretKey, Vec<u8>); 2],
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let rsa = |seed| {
            let k = gen_key(seed, 2048, 65537);
            (
                RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap(),
                k.n,
                k.e,
            )
        };
        let e256 = |b: u8| {
            let sk = k256::SecretKey::from_bytes(&[b; 32]).unwrap();
            let q = sk.public_key().to_sec1_uncompressed().to_vec();
            (sk, q)
        };
        let e384 = |b: u8| {
            let sk = k384::SecretKey::from_bytes(&[b; 48]).unwrap();
            let q = sk.public_key().to_sec1_uncompressed().to_vec();
            (sk, q)
        };
        let e521 = |b: u8| {
            let mut d = [b; 66];
            d[0] = 0;
            let sk = k521::SecretKey::from_bytes(&d).unwrap();
            let q = sk.public_key().to_sec1_uncompressed().to_vec();
            (sk, q)
        };
        Keys {
            ec521: [e521(0x11), e521(0x22)],
            rsa: [rsa(11), rsa(12)],
            ec256: [e256(0x11), e256(0x22)],
            ec384: [e384(0x11), e384(0x22)],
        }
    })
}

/// (scheme, name, hash, what it is)
#[derive(Clone, Copy, PartialEq)]
enum K {
    Pkcs1,
    Pss,
    Ec256,
    Ec384,
    Ec521,
}

const SCHEMES: [(u16, &str, HashAlg, K); 14] = [
    (0x0401, "rsa_pkcs1_sha256", HashAlg::Sha256, K::Pkcs1),
    (0x0501, "rsa_pkcs1_sha384", HashAlg::Sha384, K::Pkcs1),
    (0x0601, "rsa_pkcs1_sha512", HashAlg::Sha512, K::Pkcs1),
    (0x0403, "ecdsa_secp256r1_sha256", HashAlg::Sha256, K::Ec256),
    (0x0503, "ecdsa_secp384r1_sha384", HashAlg::Sha384, K::Ec384),
    (0x0603, "ecdsa_secp521r1_sha512", HashAlg::Sha512, K::Ec521),
    (0x0804, "rsa_pss_rsae_sha256", HashAlg::Sha256, K::Pss),
    (0x0805, "rsa_pss_rsae_sha384", HashAlg::Sha384, K::Pss),
    (0x0806, "rsa_pss_rsae_sha512", HashAlg::Sha512, K::Pss),
    (0x0809, "rsa_pss_pss_sha256", HashAlg::Sha256, K::Pss),
    (0x080a, "rsa_pss_pss_sha384", HashAlg::Sha384, K::Pss),
    (0x080b, "rsa_pss_pss_sha512", HashAlg::Sha512, K::Pss),
    (0x0201, "rsa_pkcs1_sha1", HashAlg::Sha1, K::Pkcs1),
    (0x0203, "ecdsa_sha1", HashAlg::Sha1, K::Ec256),
];

fn tls13_ok(s: u16) -> bool {
    !matches!(s, 0x0401 | 0x0501 | 0x0601 | 0x0201 | 0x0203)
}

fn sign(kind: K, hash: HashAlg, content: &[u8], which: usize) -> Vec<u8> {
    let d = digest(hash, content);
    let k = keys();
    match kind {
        K::Pkcs1 => k.rsa[which].0.sign_pkcs1_v15(hash, &d).unwrap(),
        K::Pss => {
            let salt: Vec<u8> = (0..hash.digest_len()).map(|i| (i * 5 + 1) as u8).collect();
            k.rsa[which]
                .0
                .sign_pss(&TestHasher, hash, hash, &d, &salt)
                .unwrap()
        }
        K::Ec256 => {
            let raw = e256::sign_deterministic(&k.ec256[which].0, &d, &GenHmac(hash)).unwrap();
            e256::encode_der(&raw).unwrap()
        }
        K::Ec384 => {
            let raw = e384::sign_deterministic(&k.ec384[which].0, &d, &GenHmac(hash)).unwrap();
            e384::encode_der(&raw).unwrap()
        }
        K::Ec521 => {
            let raw = e521::sign_deterministic(&k.ec521[which].0, &d, &GenHmac(hash)).unwrap();
            e521::encode_der(&raw).unwrap()
        }
    }
}

fn pubkey(kind: K, which: usize) -> PublicKeyMaterial<'static> {
    let k = keys();
    match kind {
        K::Pkcs1 | K::Pss => PublicKeyMaterial::Rsa {
            modulus: &k.rsa[which].1,
            exponent: &k.rsa[which].2,
        },
        K::Ec256 => PublicKeyMaterial::Ec(&k.ec256[which].1),
        K::Ec384 => PublicKeyMaterial::Ec(&k.ec384[which].1),
        K::Ec521 => PublicKeyMaterial::Ec(&k.ec521[which].1),
    }
}

const LEGACY: Policy = Policy {
    allow_legacy: true,
    rsa: tlskit::rsa::RsaVerifyPolicy::Strict,
};
const CONTENT: &[u8] = b"signed content: randoms and parameters";

#[test]
fn rfc8448_rsa_pss_certificate_verify_through_the_helper() {
    let cases = [
        (
            RFC8448_0_N,
            RFC8448_0_E,
            RFC8448_0_SIG,
            RFC8448_0_TRANSCRIPT_HASH,
            RFC8448_0_ROLE,
        ),
        (
            RFC8448_3_N,
            RFC8448_3_E,
            RFC8448_3_SIG,
            RFC8448_3_TRANSCRIPT_HASH,
            RFC8448_3_ROLE,
        ),
        (
            RFC8448_4_N,
            RFC8448_4_E,
            RFC8448_4_SIG,
            RFC8448_4_TRANSCRIPT_HASH,
            RFC8448_4_ROLE,
        ),
    ];
    for (n, e, sig, th, role) in cases {
        let mut content = vec![0x20u8; 64];
        content.extend_from_slice(format!("TLS 1.3, {role} CertificateVerify").as_bytes());
        content.push(0);
        content.extend_from_slice(&unhex(th));
        let (n, e, sig) = (unhex(n), e.to_be_bytes(), unhex(sig));
        let key = PublicKeyMaterial::Rsa {
            modulus: &n,
            exponent: &e,
        };
        // the same modular arithmetic serves rsae and pss code points, and TLS 1.2 must accept PSS too
        for scheme in [S::RSA_PSS_RSAE_SHA256, RSA_PSS_PSS_SHA256] {
            for v in [V13, V12] {
                verify(scheme, &key, &content, &sig, v).unwrap();
            }
        }
        // anything else about the trace is refused
        let mut other = content.clone();
        other[70] ^= 1;
        assert_eq!(
            verify(S::RSA_PSS_RSAE_SHA256, &key, &other, &sig, V13),
            Err(DECRYPT)
        );
        assert_eq!(
            verify(S::RSA_PSS_RSAE_SHA384, &key, &content, &sig, V13),
            Err(DECRYPT)
        );
        assert_eq!(
            verify(S::RSA_PKCS1_SHA256, &key, &content, &sig, V13),
            Err(ILLEGAL)
        );
        assert_eq!(
            verify(S::RSA_PKCS1_SHA256, &key, &content, &sig, V12),
            Err(DECRYPT)
        );
    }
}

/// RFC 6979 A.2.5 and A.2.6: (curve bits, hash bits, message, key, r, s).
const RFC6979: [(u32, u32, &str, &str, &str); 8] = [
    (
        256,
        256,
        "sample",
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    ),
    (
        256,
        384,
        "sample",
        "0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719",
        "4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954",
    ),
    (
        256,
        256,
        "test",
        "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
        "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
    ),
    (
        256,
        384,
        "test",
        "83910E8B48BB0C74244EBDF7F07A1C5413D61472BD941EF3920E623FBCCEBEB6",
        "8DDBEC54CF8CD5874883841D712142A56A8D0F218F5003CB0296B6B509619F2C",
    ),
    (
        384,
        256,
        "sample",
        "21B13D1E013C7FA1392D03C5F99AF8B30C570C6F98D4EA8E354B63A21D3DAA33BDE1E888E63355D92FA2B3C36D8FB2CD",
        "F3AA443FB107745BF4BD77CB3891674632068A10CA67E3D45DB2266FA7D1FEEBEFDC63ECCD1AC42EC0CB8668A4FA0AB0",
    ),
    (
        384,
        384,
        "sample",
        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
        "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
    ),
    (
        384,
        256,
        "test",
        "6D6DEFAC9AB64DABAFE36C6BF510352A4CC27001263638E5B16D9BB51D451559F918EEDAF2293BE5B475CC8F0188636B",
        "2D46F3BECBCC523D5F1A1256BF0C9B024D879BA9E838144C8BA6BAEB4B53B47D51AB373F9845C0514EEFB14024787265",
    ),
    (
        384,
        384,
        "test",
        "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
        "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5",
    ),
];
const X256: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const X384: &str = "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5";

#[test]
fn rfc6979_ecdsa_signatures_through_the_helper() {
    for (cbits, hbits, msg, r, s) in RFC6979 {
        let (q, der) = {
            let raw = [unhex(r), unhex(s)].concat();
            if cbits == 256 {
                let sk = k256::SecretKey::from_bytes(&unhex(X256)).unwrap();
                (
                    sk.public_key().to_sec1_uncompressed().to_vec(),
                    e256::encode_der(&raw).unwrap(),
                )
            } else {
                let sk = k384::SecretKey::from_bytes(&unhex(X384)).unwrap();
                (
                    sk.public_key().to_sec1_uncompressed().to_vec(),
                    e384::encode_der(&raw).unwrap(),
                )
            }
        };
        let key = PublicKeyMaterial::Ec(&q);
        let scheme = if hbits == 256 {
            S::ECDSA_SECP256R1_SHA256
        } else {
            S::ECDSA_SECP384R1_SHA384
        };
        let on_curve = (cbits == 256) == (hbits == 256);
        let tag = format!("P-{cbits} SHA-{hbits} {msg}");
        // TLS 1.3 names the curve: only the matching pair is a valid CertificateVerify
        let r13 = verify(scheme, &key, msg.as_bytes(), &der, V13);
        assert_eq!(r13, if on_curve { Ok(()) } else { Err(ILLEGAL) }, "{tag}");
        // TLS 1.2 takes any curve; SHA-256 on a P-384 key is the weak pair that needs the flag
        let r12 = verify(scheme, &key, msg.as_bytes(), &der, V12);
        let weak = cbits == 384 && hbits == 256;
        assert_eq!(r12, if weak { Err(ILLEGAL) } else { Ok(()) }, "{tag}");
        verify_with_policy(scheme, &key, msg.as_bytes(), &der, V12, LEGACY).unwrap();
        // wrong message
        let wrong = if msg == "test" { "sample" } else { "test" };
        assert_eq!(
            verify_with_policy(scheme, &key, wrong.as_bytes(), &der, V12, LEGACY),
            Err(DECRYPT),
            "{tag}"
        );
    }
}

#[test]
fn every_scheme_right_key_wrong_key_content_and_signature_shapes() {
    for (code, name, hash, kind) in SCHEMES {
        let scheme = S(code);
        let sig = sign(kind, hash, CONTENT, 0);
        let key = pubkey(kind, 0);
        let other = pubkey(kind, 1);
        for v in [V13, V12] {
            let policy = if code == 0x0201 || code == 0x0203 {
                LEGACY
            } else {
                Policy::default()
            };
            let permitted = v == V12 || tls13_ok(code);
            let vf = |k: &PublicKeyMaterial, c: &[u8], s: &[u8]| {
                verify_with_policy(scheme, k, c, s, v, policy)
            };
            let tag = format!("{name} {v:?}");
            if !permitted {
                // right key and a valid signature, wrong protocol version
                assert_eq!(vf(&key, CONTENT, &sig), Err(ILLEGAL), "{tag}");
                continue;
            }
            vf(&key, CONTENT, &sig).expect(&tag);
            assert_eq!(vf(&other, CONTENT, &sig), Err(DECRYPT), "{tag} wrong key");
            assert_eq!(
                vf(&key, b"other content", &sig),
                Err(DECRYPT),
                "{tag} wrong content"
            );
            assert_eq!(vf(&key, &[], &sig), Err(DECRYPT), "{tag} empty content");
            assert_eq!(
                vf(&key, CONTENT, &sig[..sig.len() - 1]),
                Err(DECRYPT),
                "{tag} truncated"
            );
            assert_eq!(
                vf(&key, CONTENT, &sig[..sig.len() / 2]),
                Err(DECRYPT),
                "{tag} halved"
            );
            assert_eq!(vf(&key, CONTENT, &[]), Err(DECRYPT), "{tag} empty sig");
            let mut ext = sig.clone();
            ext.push(0);
            assert_eq!(vf(&key, CONTENT, &ext), Err(DECRYPT), "{tag} extended");
            let mut pre = vec![0u8];
            pre.extend_from_slice(&sig);
            assert_eq!(vf(&key, CONTENT, &pre), Err(DECRYPT), "{tag} prefixed");
            for i in [0, sig.len() / 2, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[i] ^= 0x40;
                assert_eq!(vf(&key, CONTENT, &bad), Err(DECRYPT), "{tag} flip {i}");
            }
        }
    }
}

#[test]
fn schemes_are_not_interchangeable() {
    let c = CONTENT;
    let pss256 = sign(K::Pss, HashAlg::Sha256, c, 0);
    let key = pubkey(K::Pss, 0);
    for (code, _, _, kind) in SCHEMES {
        if matches!(kind, K::Pss | K::Pkcs1) && code != 0x0804 && code != 0x0809 && code != 0x0201 {
            assert_eq!(
                verify_with_policy(S(code), &key, c, &pss256, V12, LEGACY),
                Err(DECRYPT),
                "{code:#x}"
            );
        }
    }
    let p1 = sign(K::Pkcs1, HashAlg::Sha256, c, 0);
    assert_eq!(
        verify(S::RSA_PSS_RSAE_SHA256, &key, c, &p1, V13),
        Err(DECRYPT)
    );
    // PSS parameters the TLS rules forbid: a different salt length, a different MGF hash
    let d = digest(HashAlg::Sha256, c);
    let k = &keys().rsa[0].0;
    let salt20 = vec![7u8; 20];
    let s = k
        .sign_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, &d, &salt20)
        .unwrap();
    assert_eq!(
        verify(S::RSA_PSS_RSAE_SHA256, &key, c, &s, V13),
        Err(DECRYPT)
    );
    let s = k
        .sign_pss(
            &TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha384,
            &d,
            &[7u8; 32],
        )
        .unwrap();
    assert_eq!(
        verify(S::RSA_PSS_RSAE_SHA256, &key, c, &s, V13),
        Err(DECRYPT)
    );
    let s = k
        .sign_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, &d, &[])
        .unwrap();
    assert_eq!(
        verify(S::RSA_PSS_RSAE_SHA256, &key, c, &s, V13),
        Err(DECRYPT)
    );
}

#[test]
fn version_legacy_and_unsupported_scheme_rules() {
    // PKCS#1 and SHA-1 schemes never in a TLS 1.3 CertificateVerify, flag or not
    for (code, _, hash, kind) in SCHEMES {
        if !tls13_ok(code) {
            let sig = sign(kind, hash, CONTENT, 0);
            let key = pubkey(kind, 0);
            assert_eq!(
                verify_with_policy(S(code), &key, CONTENT, &sig, V13, LEGACY),
                Err(ILLEGAL),
                "{code:#x}"
            );
        }
    }
    // SHA-1 in TLS 1.2 needs the flag
    for (code, hash, kind) in [
        (0x0201, HashAlg::Sha1, K::Pkcs1),
        (0x0203, HashAlg::Sha1, K::Ec256),
    ] {
        let sig = sign(kind, hash, CONTENT, 0);
        let key = pubkey(kind, 0);
        assert_eq!(verify(S(code), &key, CONTENT, &sig, V12), Err(ILLEGAL));
        verify_with_policy(S(code), &key, CONTENT, &sig, V12, LEGACY).unwrap();
    }
    // recognised but not implemented (EdDSA), and never recognised
    let key = pubkey(K::Ec256, 0);
    for code in [0x0807, 0x0808] {
        assert!(matches!(
            verify(S(code), &key, CONTENT, &[0; 64], V13),
            Err(Error::Unsupported(_))
        ));
    }
    for code in [0x0101, 0x0301, 0x0303, 0x0000, 0x0402, 0xfe00, 0xffff] {
        assert_eq!(
            verify_with_policy(S(code), &key, CONTENT, &[0; 64], V12, LEGACY),
            Err(ILLEGAL),
            "{code:#x}"
        );
    }
}

#[test]
fn key_must_fit_the_scheme() {
    let rsa = pubkey(K::Pss, 0);
    let ec = pubkey(K::Ec256, 0);
    let ec384 = pubkey(K::Ec384, 0);
    let pss = sign(K::Pss, HashAlg::Sha256, CONTENT, 0);
    let ecs = sign(K::Ec256, HashAlg::Sha256, CONTENT, 0);
    for v in [V13, V12] {
        assert_eq!(
            verify(S::RSA_PSS_RSAE_SHA256, &ec, CONTENT, &pss, v),
            Err(ILLEGAL)
        );
        assert_eq!(
            verify(S::ECDSA_SECP256R1_SHA256, &rsa, CONTENT, &ecs, v),
            Err(ILLEGAL)
        );
    }
    // TLS 1.3: the curve of the scheme is the curve of the key; TLS 1.2 does not constrain it
    assert_eq!(
        verify(S::ECDSA_SECP256R1_SHA256, &ec384, CONTENT, &ecs, V13),
        Err(ILLEGAL)
    );
    assert_eq!(
        verify(S::ECDSA_SECP384R1_SHA384, &ec, CONTENT, &ecs, V13),
        Err(ILLEGAL)
    );
    let s384_on_256 = sign(K::Ec256, HashAlg::Sha384, CONTENT, 0);
    verify(S::ECDSA_SECP384R1_SHA384, &ec, CONTENT, &s384_on_256, V12).unwrap();
    // keys that cannot be parsed
    let junk = [4u8; 65];
    assert_eq!(
        verify(
            S::ECDSA_SECP256R1_SHA256,
            &PublicKeyMaterial::Ec(&junk),
            CONTENT,
            &ecs,
            V13
        ),
        Err(BAD_KEY)
    );
    assert_eq!(
        verify(
            S::ECDSA_SECP256R1_SHA256,
            &PublicKeyMaterial::Ec(&junk[..64]),
            CONTENT,
            &ecs,
            V13
        ),
        Err(BAD_KEY)
    );
    let tiny = PublicKeyMaterial::Rsa {
        modulus: &[0xc3; 64],
        exponent: &[1, 0, 1],
    };
    assert_eq!(
        verify(S::RSA_PSS_RSAE_SHA256, &tiny, CONTENT, &pss, V13),
        Err(BAD_KEY)
    );
    let PublicKeyMaterial::Rsa { modulus, .. } = rsa else {
        unreachable!()
    };
    let even_e = PublicKeyMaterial::Rsa {
        modulus,
        exponent: &[],
    };
    assert_eq!(
        verify(S::RSA_PSS_RSAE_SHA256, &even_e, CONTENT, &pss, V13),
        Err(BAD_KEY)
    );
}

#[test]
fn scheme_constants_match_the_rfc_code_points() {
    assert_eq!(RSA_PSS_PSS_SHA256.0, 0x0809);
    assert_eq!(RSA_PSS_PSS_SHA384.0, 0x080a);
    assert_eq!(RSA_PSS_PSS_SHA512.0, 0x080b);
    assert_eq!(ECDSA_SECP521R1_SHA512.0, 0x0603);
    assert_eq!(ED25519.0, 0x0807);
    assert_eq!(ED448.0, 0x0808);
    assert_eq!(RSA_PKCS1_SHA1.0, 0x0201);
    assert_eq!(ECDSA_SHA1.0, 0x0203);
}

/// P-521 keys (133-octet points): the hash must be at least as strong as the curve in TLS 1.2 unless the caller allows
/// legacy pairs, and in TLS 1.3 the scheme names the curve.
#[test]
fn p521_key_policy_curve_binding_and_weak_hash() {
    let k = keys();
    let q521 = pubkey(K::Ec521, 0);
    // TLS 1.2, ecdsa_secp256r1_sha256 over a P-521 key: refused unless allow_legacy (hash weaker than the curve).
    let d256 = digest(HashAlg::Sha256, CONTENT);
    let raw = e521::sign_deterministic(&k.ec521[0].0, &d256, &GenHmac(HashAlg::Sha256)).unwrap();
    let sig = e521::encode_der(&raw).unwrap();
    assert_eq!(verify(S(0x0403), &q521, CONTENT, &sig, V12), Err(ILLEGAL));
    verify_with_policy(S(0x0403), &q521, CONTENT, &sig, V12, LEGACY).unwrap();
    // SHA-384 is weaker than the P-521 strength too.
    let d384 = digest(HashAlg::Sha384, CONTENT);
    let raw = e521::sign_deterministic(&k.ec521[0].0, &d384, &GenHmac(HashAlg::Sha384)).unwrap();
    let sig384 = e521::encode_der(&raw).unwrap();
    assert_eq!(
        verify(S(0x0503), &q521, CONTENT, &sig384, V12),
        Err(ILLEGAL)
    );
    verify_with_policy(S(0x0503), &q521, CONTENT, &sig384, V12, LEGACY).unwrap();
    // TLS 1.3: the scheme and the key's curve must agree, both ways.
    assert_eq!(verify(S(0x0403), &q521, CONTENT, &sig, V13), Err(ILLEGAL));
    assert_eq!(
        verify(S(0x0503), &q521, CONTENT, &sig384, V13),
        Err(ILLEGAL)
    );
    let sig512 = sign(K::Ec521, HashAlg::Sha512, CONTENT, 0);
    verify(S(0x0603), &q521, CONTENT, &sig512, V13).unwrap();
    verify(S(0x0603), &q521, CONTENT, &sig512, V12).unwrap();
    assert_eq!(
        verify(S(0x0603), &pubkey(K::Ec384, 0), CONTENT, &sig512, V13),
        Err(ILLEGAL)
    );
    assert_eq!(
        verify(S(0x0603), &pubkey(K::Ec256, 0), CONTENT, &sig512, V13),
        Err(ILLEGAL)
    );
    // A point of the wrong length and a point that is not on the curve are bad keys.
    let mut off = k.ec521[0].1.clone();
    off[132] ^= 1;
    assert_eq!(
        verify(
            S(0x0603),
            &PublicKeyMaterial::Ec(&off),
            CONTENT,
            &sig512,
            V13
        ),
        Err(BAD_KEY)
    );
    assert_eq!(
        verify(
            S(0x0603),
            &PublicKeyMaterial::Ec(&k.ec521[0].1[..132]),
            CONTENT,
            &sig512,
            V13
        ),
        Err(BAD_KEY)
    );
    // The other P-521 key does not verify; a flipped signature octet does not verify; the DER long form is parsed.
    assert_eq!(
        verify(S(0x0603), &pubkey(K::Ec521, 1), CONTENT, &sig512, V13),
        Err(DECRYPT)
    );
    let mut bad = sig512.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert_eq!(verify(S(0x0603), &q521, CONTENT, &bad, V13), Err(DECRYPT));
    assert!(
        sig512.len() > 128,
        "a P-521 signature takes the long length form"
    );
}

/// RFC 5246 section 4.7 through the helper: a TLS 1.2 `rsa_pkcs1_*` signature whose DigestInfo has no NULL parameters
/// is refused by the default policy (decision D23) and accepted with `Policy::rsa` set to the opt-in; the NULL form
/// verifies either way, and TLS 1.3 refuses PKCS#1 v1.5 whatever the policy.
#[test]
fn rsa_pkcs1_without_null_parameters_follows_the_policy() {
    use tlskit::rsa::RsaVerifyPolicy::AcceptMissingNullParameters as Accept;
    let k = keys();
    let key = pubkey(K::Pkcs1, 0);
    let accepting = Policy {
        rsa: Accept,
        ..Policy::default()
    };
    for (code, name, hash, kind) in SCHEMES {
        if kind != K::Pkcs1 || code == 0x0201 {
            continue;
        }
        let d = digest(hash, CONTENT);
        // DigestInfo with the AlgorithmIdentifier parameters absent, DER, written here from the ASN.1 shape.
        let oid: Vec<u8> = [
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02][..],
            &[match hash {
                HashAlg::Sha256 => 1,
                HashAlg::Sha384 => 2,
                _ => 3,
            }],
        ]
        .concat();
        let alg_id = [
            &[0x30, oid.len() as u8 + 2, 0x06, oid.len() as u8][..],
            &oid,
        ]
        .concat();
        let body = [&alg_id[..], &[0x04, d.len() as u8], &d[..]].concat();
        let info = [&[0x30, body.len() as u8][..], &body].concat();
        let absent = k.rsa[0].0.sign_pkcs1_v15_raw(&info).unwrap();
        let with_null = sign(K::Pkcs1, hash, CONTENT, 0);
        let s = S(code);
        assert_eq!(
            verify(s, &key, CONTENT, &absent, V12),
            Err(Error::Alert(Alert::DecryptError)),
            "{name}: default policy"
        );
        assert_eq!(
            verify_with_policy(s, &key, CONTENT, &absent, V12, accepting),
            Ok(()),
            "{name}: opt-in"
        );
        for policy in [Policy::default(), accepting] {
            assert_eq!(
                verify_with_policy(s, &key, CONTENT, &with_null, V12, policy),
                Ok(()),
                "{name}: NULL form"
            );
        }
        // A different message is still refused under the opt-in.
        assert_eq!(
            verify_with_policy(s, &key, b"other", &absent, V12, accepting),
            Err(Error::Alert(Alert::DecryptError)),
            "{name}: wrong content"
        );
        assert_eq!(
            verify_with_policy(s, &key, CONTENT, &absent, V13, accepting),
            Err(Error::Alert(Alert::IllegalParameter)),
            "{name}: TLS 1.3"
        );
    }
}

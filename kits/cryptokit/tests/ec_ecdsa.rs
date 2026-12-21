//! ECDSA tests over P-256 and P-384. Vector sources are listed in tlskit 3e0632a docs/notes/ec-curves.md.
#![cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
// Test code: pedantic style lints (literal separators on copied vectors, short names from the specifications,
// narrowing casts on small test values) add noise without catching defects here, so they are allowed for this
// test crate only; the library itself is held to the full lint table.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

#[path = "common/ec.rs"]
mod ec_support;

use cryptokit::ecdsa::{p256 as e256, p384 as e384};
use cryptokit::error::Error;
use cryptokit::{p256 as k256, p384 as k384};
use ec_support::{B, Ec, HmacSha, Rng, b_from_be, b_to_be, hex, p256, p384, sha256, sha384};

const X256: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const X384: &str = "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5";

/// (curve bits, hash bits, message, k, r, s) from RFC 6979 A.2.5 and A.2.6.
const RFC6979: [(u32, u32, &str, &str, &str, &str); 8] = [
    (
        256,
        256,
        "sample",
        "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60",
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    ),
    (
        256,
        384,
        "sample",
        "09F634B188CEFD98E7EC88B1AA9852D734D0BC272F7D2A47DECC6EBEB375AAD4",
        "0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719",
        "4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954",
    ),
    (
        256,
        256,
        "test",
        "D16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0",
        "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
        "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
    ),
    (
        256,
        384,
        "test",
        "16AEFFA357260B04B1DD199693960740066C1A8F3E8EDD79070AA914D361B3B8",
        "83910E8B48BB0C74244EBDF7F07A1C5413D61472BD941EF3920E623FBCCEBEB6",
        "8DDBEC54CF8CD5874883841D712142A56A8D0F218F5003CB0296B6B509619F2C",
    ),
    (
        384,
        256,
        "sample",
        "180AE9F9AEC5438A44BC159A1FCB277C7BE54FA20E7CF404B490650A8ACC414E375572342863C899F9F2EDF9747A9B60",
        "21B13D1E013C7FA1392D03C5F99AF8B30C570C6F98D4EA8E354B63A21D3DAA33BDE1E888E63355D92FA2B3C36D8FB2CD",
        "F3AA443FB107745BF4BD77CB3891674632068A10CA67E3D45DB2266FA7D1FEEBEFDC63ECCD1AC42EC0CB8668A4FA0AB0",
    ),
    (
        384,
        384,
        "sample",
        "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9",
        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
        "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
    ),
    (
        384,
        256,
        "test",
        "0CFAC37587532347DC3389FDC98286BBA8C73807285B184C83E62E26C401C0FAA48DD070BA79921A3457ABFF2D630AD7",
        "6D6DEFAC9AB64DABAFE36C6BF510352A4CC27001263638E5B16D9BB51D451559F918EEDAF2293BE5B475CC8F0188636B",
        "2D46F3BECBCC523D5F1A1256BF0C9B024D879BA9E838144C8BA6BAEB4B53B47D51AB373F9845C0514EEFB14024787265",
    ),
    (
        384,
        384,
        "test",
        "015EE46A5BF88773ED9123A5AB0807962D193719503C527B031B4C2D225092ADA71F4A459BC0DA98ADB95837DB8312EA",
        "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
        "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5",
    ),
];

fn digest(hash_bits: u32, msg: &str) -> Vec<u8> {
    if hash_bits == 256 {
        sha256(msg.as_bytes())
    } else {
        sha384(msg.as_bytes())
    }
}

/// The curve under test behind one shape.
struct Curve {
    bits: u32,
    ec: Ec,
    key: &'static str,
    pubkey: fn(&[u8]) -> Vec<u8>,
    sign_nonce: fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, Error>,
    sign_det: fn(&[u8], &[u8], u32) -> Result<Vec<u8>, Error>,
    verify: fn(&[u8], &[u8], &[u8]) -> Result<(), Error>,
    verify_der: fn(&[u8], &[u8], &[u8]) -> Result<(), Error>,
    parse_der: fn(&[u8]) -> Result<Vec<u8>, Error>,
    encode_der: fn(&[u8]) -> Result<Vec<u8>, Error>,
}

fn curve(bits: u32) -> Curve {
    if bits == 256 {
        Curve {
            bits,
            ec: p256(),
            key: X256,
            pubkey: |d| {
                k256::SecretKey::from_bytes(d)
                    .unwrap()
                    .public_key()
                    .to_sec1_uncompressed()
                    .to_vec()
            },
            sign_nonce: |d, h, k| {
                e256::sign_with_nonce(&k256::SecretKey::from_bytes(d)?, h, k).map(|s| s.to_vec())
            },
            sign_det: |d, h, bits| {
                e256::sign_deterministic(&k256::SecretKey::from_bytes(d)?, h, &HmacSha { bits })
                    .map(|s| s.to_vec())
            },
            verify: |q, h, s| e256::verify(&k256::PublicKey::from_sec1_uncompressed(q)?, h, s),
            verify_der: |q, h, s| {
                e256::verify_der(&k256::PublicKey::from_sec1_uncompressed(q)?, h, s)
            },
            parse_der: |d| e256::parse_der(d).map(|s| s.to_vec()),
            encode_der: e256::encode_der,
        }
    } else {
        Curve {
            bits,
            ec: p384(),
            key: X384,
            pubkey: |d| {
                k384::SecretKey::from_bytes(d)
                    .unwrap()
                    .public_key()
                    .to_sec1_uncompressed()
                    .to_vec()
            },
            sign_nonce: |d, h, k| {
                e384::sign_with_nonce(&k384::SecretKey::from_bytes(d)?, h, k).map(|s| s.to_vec())
            },
            sign_det: |d, h, bits| {
                e384::sign_deterministic(&k384::SecretKey::from_bytes(d)?, h, &HmacSha { bits })
                    .map(|s| s.to_vec())
            },
            verify: |q, h, s| e384::verify(&k384::PublicKey::from_sec1_uncompressed(q)?, h, s),
            verify_der: |q, h, s| {
                e384::verify_der(&k384::PublicKey::from_sec1_uncompressed(q)?, h, s)
            },
            parse_der: |d| e384::parse_der(d).map(|s| s.to_vec()),
            encode_der: e384::encode_der,
        }
    }
}

fn case_sig(r: &str, s: &str) -> Vec<u8> {
    let mut v = hex(r);
    v.extend(hex(s));
    v
}

/// RFC 6979 A.2.5/A.2.6: the signing nonce goes in, the published `r || s` comes out, and it verifies.
#[test]
fn rfc6979_signatures_with_given_nonce_and_verify() {
    for (cbits, hbits, msg, k, r, s) in RFC6979 {
        let c = curve(cbits);
        let h = digest(hbits, msg);
        let want = case_sig(r, s);
        let got = (c.sign_nonce)(&hex(c.key), &h, &hex(k)).unwrap();
        assert_eq!(got, want, "P-{cbits} SHA-{hbits} {msg:?}");
        let q = (c.pubkey)(&hex(c.key));
        (c.verify)(&q, &h, &want).unwrap();
    }
}

/// RFC 6979 3.2: the deterministic nonce derivation reproduces the published signature.
#[test]
fn rfc6979_deterministic_signing() {
    for (cbits, hbits, msg, _k, r, s) in RFC6979 {
        let c = curve(cbits);
        let h = digest(hbits, msg);
        let got = (c.sign_det)(&hex(c.key), &h, hbits).unwrap();
        assert_eq!(got, case_sig(r, s), "P-{cbits} SHA-{hbits} {msg:?}");
    }
}

/// The SHA test digests used above are the right ones: pinned independently of the signing code.
#[test]
fn test_sha2_matches_published_digests() {
    assert_eq!(
        sha256(b"abc"),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha384(b"abc"),
        hex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        )
    );
}

/// DER round trip of the published signatures, including `s` with a high bit (pad octet) and a short `s`.
#[test]
fn der_round_trip_and_verify_der() {
    for (cbits, hbits, msg, _k, r, s) in RFC6979 {
        let c = curve(cbits);
        let raw = case_sig(r, s);
        let der = (c.encode_der)(&raw).unwrap();
        assert_eq!((c.parse_der)(&der).unwrap(), raw);
        let q = (c.pubkey)(&hex(c.key));
        (c.verify_der)(&q, &digest(hbits, msg), &der).unwrap();
    }
}

fn encode(parts: &[(u8, &[u8])]) -> Vec<u8> {
    let mut body = vec![];
    for (tag, content) in parts {
        body.push(*tag);
        body.push(content.len() as u8);
        body.extend_from_slice(content);
    }
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

/// RFC 3279 2.2.3 with the X.690 DER rules: every malleable or malformed encoding is refused.
#[test]
fn malleable_der_is_refused() {
    for bits in [256, 384] {
        let c = curve(bits);
        let len = c.ec.len;
        let r = vec![0x11u8; len];
        let s = vec![0x22u8; len];
        let good = encode(&[(2, &r), (2, &s)]);
        assert!((c.parse_der)(&good).is_ok());

        let refuse = |der: &[u8], what: &str| {
            assert!(
                matches!(
                    (c.parse_der)(der),
                    Err(Error::Invalid(_) | Error::Truncated)
                ),
                "P-{bits}: accepted {what}: {der:02x?}"
            );
        };
        // Non-minimal INTEGER: redundant leading zero.
        let mut padded = vec![0u8];
        padded.extend(&r);
        refuse(
            &encode(&[(2, &padded), (2, &s)]),
            "redundant leading zero in r",
        );
        refuse(
            &encode(&[(2, &r), (2, &padded)]),
            "redundant leading zero in s",
        );
        // Negative INTEGER (high bit set, no pad).
        let neg = vec![0x80u8; len];
        refuse(&encode(&[(2, &neg), (2, &s)]), "negative r");
        refuse(&encode(&[(2, &r), (2, &neg)]), "negative s");
        // A correctly padded high-bit value is fine, with or without extra width.
        let mut ok_pad = vec![0u8];
        ok_pad.extend(&neg);
        assert!((c.parse_der)(&encode(&[(2, &ok_pad), (2, &s)])).is_ok());
        // Too wide even after the pad.
        let mut wide = vec![0u8];
        wide.extend(vec![0x80u8; len + 1]);
        refuse(&encode(&[(2, &wide), (2, &s)]), "r wider than the order");
        // Empty INTEGER.
        refuse(&encode(&[(2, &[]), (2, &s)]), "empty r");
        // Non-minimal (long form) lengths.
        let mut longform = vec![0x30, 0x81, good[1]];
        longform.extend(&good[2..]);
        refuse(&longform, "long-form sequence length");
        let mut long_int = vec![0x30, (good[1] + 1)];
        long_int.extend([0x02, 0x81, len as u8]);
        long_int.extend(&r);
        long_int.extend(&good[2 + 2 + len..]);
        refuse(&long_int, "long-form integer length");
        // Wrong tags, trailing data, truncation, length lies.
        let mut bad_tag = good.clone();
        bad_tag[0] = 0x31;
        refuse(&bad_tag, "SET tag");
        let mut bad_int = good.clone();
        bad_int[2] = 0x04;
        refuse(&bad_int, "OCTET STRING as r");
        let mut trailing = good.clone();
        trailing.push(0);
        refuse(&trailing, "trailing octet");
        let mut inside = good.clone();
        inside.extend([5, 0]);
        inside[1] += 2;
        refuse(&inside, "trailing element inside the sequence");
        refuse(&good[..good.len() - 1], "truncated");
        let mut lie = good.clone();
        lie[1] -= 1;
        refuse(&lie, "short sequence length");
        refuse(&[], "empty");
        refuse(&[0x30], "tag only");
        refuse(&encode(&[(2, &r)]), "only one integer");
        refuse(&encode(&[(2, &r), (2, &s), (2, &s)]), "three integers");
    }
}

/// FIPS 186-5 6.4.2 step 1 and the usual forgeries: every perturbation of a valid signature is rejected.
#[test]
fn verification_rejects_invalid_signatures() {
    for (cbits, hbits, msg, _k, r, s) in RFC6979 {
        let c = curve(cbits);
        let len = c.ec.len;
        let h = digest(hbits, msg);
        let q = (c.pubkey)(&hex(c.key));
        let sig = case_sig(r, s);
        assert!((c.verify)(&q, &h, &sig).is_ok());

        // Wrong message, flipped bits anywhere in r or s.
        let mut h2 = h.clone();
        h2[0] ^= 1;
        assert!((c.verify)(&q, &h2, &sig).is_err());
        for pos in [0, len - 1, len, 2 * len - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x01;
            assert!((c.verify)(&q, &h, &bad).is_err(), "bit flip at {pos}");
        }
        // r = 0, s = 0, r = n, s = n, r > n, s > n, all-ones.
        let n = b_to_be(&c.ec.n, len);
        let mut n_plus_1: B = c.ec.n;
        n_plus_1 = ec_support::add(&n_plus_1, &{
            let mut one = [0u32; 14];
            one[0] = 1;
            one
        });
        let np1 = b_to_be(&n_plus_1, len);
        let zero = vec![0u8; len];
        let ones = vec![0xffu8; len];
        let (rg, sg) = sig.split_at(len);
        for bad in [&zero, &n, &np1, &ones] {
            let mut a = bad.clone();
            a.extend(sg);
            assert!(
                matches!((c.verify)(&q, &h, &a), Err(Error::Invalid(_))),
                "r = {bad:02x?}"
            );
            let mut b = rg.to_vec();
            b.extend(bad);
            assert!(
                matches!((c.verify)(&q, &h, &b), Err(Error::Invalid(_))),
                "s = {bad:02x?}"
            );
        }
        // Swapped r and s; wrong public key; wrong lengths.
        let mut swapped = sg.to_vec();
        swapped.extend(rg);
        assert!((c.verify)(&q, &h, &swapped).is_err());
        let other = (c.pubkey)(&hex(&format!("{:0>w$x}", 7, w = 2 * len)));
        assert!((c.verify)(&other, &h, &sig).is_err());
        assert_eq!((c.verify)(&q, &h, &sig[1..]), Err(Error::Truncated));
        let mut long = sig.clone();
        long.push(0);
        assert!(matches!((c.verify)(&q, &h, &long), Err(Error::TooLong(_))));
        // The low-s twin (n - s) is a different, also valid, signature for ECDSA; it is not a forgery of anything
        // else, and (r, n - s) must verify exactly when (r, s) does.
        let s_big = b_from_be(sg);
        let twin = ec_support::sub(&c.ec.n, &s_big);
        let mut tw = rg.to_vec();
        tw.extend(b_to_be(&twin, len));
        assert!((c.verify)(&q, &h, &tw).is_ok());
    }
}

/// Nonce range and signing errors.
#[test]
fn sign_with_nonce_rejects_bad_nonces() {
    for bits in [256, 384] {
        let c = curve(bits);
        let len = c.ec.len;
        let h = sha256(b"m");
        let n = b_to_be(&c.ec.n, len);
        for k in [vec![0u8; len], n.clone(), vec![0xff; len]] {
            assert!(matches!(
                (c.sign_nonce)(&hex(c.key), &h, &k),
                Err(Error::Invalid(_))
            ));
        }
        assert_eq!(
            (c.sign_nonce)(&hex(c.key), &h, &vec![1u8; len - 1]),
            Err(Error::Truncated)
        );
        assert!(matches!(
            (c.sign_nonce)(&hex(c.key), &h, &vec![1u8; len + 1]),
            Err(Error::TooLong(_))
        ));
    }
}

/// Signatures from the library verify under an independent from-the-definition reference verifier, and the
/// reference's public keys verify the library's signatures; random keys, nonces and digests of three lengths.
#[test]
fn library_signatures_verify_under_the_slow_reference() {
    for bits in [256, 384] {
        let c = curve(bits);
        let len = c.ec.len;
        let mut rng = Rng(0xD5A + u64::from(bits));
        for round in 0..3 {
            let (mut d, mut k) = (rng.bytes(len), rng.bytes(len));
            d[0] &= 0x7f;
            k[0] &= 0x7f;
            let digest = rng.bytes([20, 32, 64][round]);
            let q = ec_support_pub(&c, &d);
            let sig = (c.sign_nonce)(&d, &digest, &k).unwrap();
            let (r, s) = sig.split_at(len);
            assert!(
                c.ec.verify(&q, &digest, &b_from_be(r), &b_from_be(s)),
                "reference rejects P-{bits}"
            );
            (c.verify)(&c.ec.encode(&q), &digest, &sig).unwrap();
            // A tampered digest fails in the reference too.
            let mut bad = digest.clone();
            bad[0] ^= 0x80;
            assert!(!c.ec.verify(&q, &bad, &b_from_be(r), &b_from_be(s)));
            // Deterministic signing verifies as well, with either hash.
            let det = (c.sign_det)(&d, &sha256(&digest), 256).unwrap();
            let (r2, s2) = det.split_at(len);
            assert!(c.ec.verify(&q, &sha256(&digest), &b_from_be(r2), &b_from_be(s2)));
        }
    }
}

fn ec_support_pub(c: &Curve, d: &[u8]) -> ec_support::Pt {
    c.ec.mul_pt(&b_from_be(d), &c.ec.g())
}

/// The library's `Curve` in this file is only used through the function pointers above; `bits` records which.
#[test]
fn curve_table_is_consistent() {
    assert_eq!(curve(256).bits, 256);
    assert_eq!(curve(384).bits, 384);
}

/// FIPS 186-5 6.4.2 step 1: `s` and `r` must be in `[1, n-1]`. Reducing `s` modulo `n` would accept `(r, n + 1)`
/// whenever `(r, 1)` verifies, so build a key for which `(r, 1)` is a genuine signature: pick `k` and a digest,
/// let `r = x(kG) mod n` and solve `s = 1` for the private key, `d = (k - e) / r mod n`.
#[test]
fn s_not_reduced_modulo_n_is_refused() {
    for bits in [256, 384] {
        let c = curve(bits);
        let (len, n) = (c.ec.len, c.ec.n);
        let mut rng = Rng(0x5EED + u64::from(bits));
        let digest = rng.bytes(len);
        let e = {
            let v = b_from_be(&digest);
            if ec_support::cmp(&v, &n) == std::cmp::Ordering::Less {
                v
            } else {
                ec_support::sub(&v, &n)
            }
        };
        let mut kb = rng.bytes(len);
        kb[0] &= 0x7f;
        let k = b_from_be(&kb);
        let (rx, _) = c.ec.mul_pt(&k, &c.ec.g()).unwrap();
        let r = if ec_support::cmp(&rx, &n) == std::cmp::Ordering::Less {
            rx
        } else {
            ec_support::sub(&rx, &n)
        };
        let d = ec_support::mulmod(
            &ec_support::submod(&k, &e, &n),
            &ec_support::invmod(&r, &n),
            &n,
        );
        let q = c.ec.mul_pt(&d, &c.ec.g());
        let mut one = [0u32; 14];
        one[0] = 1;
        let sig = |s: &B| {
            let mut v = b_to_be(&r, len);
            v.extend(b_to_be(s, len));
            v
        };
        let qb = c.ec.encode(&q);
        (c.verify)(&qb, &digest, &sig(&one)).expect("the constructed (r, 1) is a valid signature");
        let s_plus_n = ec_support::add(&one, &n);
        assert!(
            matches!(
                (c.verify)(&qb, &digest, &sig(&s_plus_n)),
                Err(Error::Invalid(_))
            ),
            "P-{bits}: s = n + 1"
        );
    }
}

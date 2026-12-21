//! P-521 (secp521r1): keys, validation, ECDH, ECDSA with SHA-256, SHA-384 and SHA-512, and DER with the long-form
//! length that only this curve needs. Sources: NIST SP 800-186 3.2.1.5 (the curve), RFC 6979 A.2.7 (read through
//! `rfc_read`; key pair and signatures), RFC 9846 4.3.8.2 and RFC 8422 section 5.4 are cited in tlskit 3e0632a docs/notes/ec-curves.md.
#![cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

use cryptokit::ecdsa::p521 as e521;
use cryptokit::error::Error;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::p521;
use cryptokit::sha2::{Sha256, Sha384, Sha512};

/// Hex with whitespace allowed and an odd digit count padded on the left (RFC 6979 prints 521-bit values as 131
/// digits).
fn h(s: &str) -> Vec<u8> {
    let mut digits: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if digits.len() % 2 == 1 {
        digits.insert(0, b'0');
    }
    digits
        .chunks(2)
        .map(|p| {
            let d = |c: u8| (c as char).to_digit(16).expect("hex digit") as u8;
            d(p[0]) << 4 | d(p[1])
        })
        .collect()
}

/// A 66-octet big-endian integer from hex.
fn h66(s: &str) -> [u8; 66] {
    let v = h(s);
    let mut out = [0u8; 66];
    out[66 - v.len()..].copy_from_slice(&v);
    out
}

struct HmacOf(u32);

impl cryptokit::ecdsa::Hmac for HmacOf {
    fn output_len(&self) -> usize {
        (self.0 / 8) as usize
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<H: Hash>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = Hmac::<H>::new(key);
            parts.iter().for_each(|p| m.update(p));
            m.finalize().as_bytes().to_vec()
        }
        match self.0 {
            256 => run::<Sha256>(key, parts),
            384 => run::<Sha384>(key, parts),
            _ => run::<Sha512>(key, parts),
        }
    }
}

fn digest(bits: u32, msg: &str) -> Vec<u8> {
    match bits {
        256 => Sha256::digest(msg.as_bytes()).as_bytes().to_vec(),
        384 => Sha384::digest(msg.as_bytes()).as_bytes().to_vec(),
        _ => Sha512::digest(msg.as_bytes()).as_bytes().to_vec(),
    }
}

const X: &str = "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C
                 AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538";
const UX: &str = "1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD3
                  71123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4";
const UY: &str = "0493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A2
                  8A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5";

/// (hash bits, message, k, r, s) from RFC 6979 A.2.7.
const RFC6979: [(u32, &str, &str, &str, &str); 5] = [
    (
        512,
        "sample",
        "1DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F1019
         8B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBFFD3",
        "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1
         74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
        "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2
         82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A",
    ),
    (
        256,
        "sample",
        "0EDF38AFCAAECAB4383358B34D67C9F2216C8382AAEA44A3DAD5FDC9C3257576
         1793FEF24EB0FC276DFC4F6E3EC476752F043CF01415387470BCBD8678ED2C7E1A0",
        "1511BB4D675114FE266FC4372B87682BAECC01D3CC62CF2303C92B3526012659
         D16876E25C7C1E57648F23B73564D67F61C6F14D527D54972810421E7D87589E1A7",
        "04A171143A83163D6DF460AAF61522695F207A58B95C0644D87E52AA1A347916
         E4F7A72930B1BC06DBE22CE3F58264AFD23704CBB63B29B931F7DE6C9D949A7ECFC",
    ),
    (
        384,
        "test",
        "1F1FC4A349A7DA9A9E116BFDD055DC08E78252FF8E23AC276AC88B1770AE0B5D
         CEB1ED14A4916B769A523CE1E90BA22846AF11DF8B300C38818F713DADD85DE0C88",
        "14BEE21A18B6D8B3C93FAB08D43E739707953244FDBE924FA926D76669E7AC8C
         89DF62ED8975C2D8397A65A49DCC09F6B0AC62272741924D479354D74FF6075578C",
        "133330865C067A0EAF72362A65E2D7BC4E461E8C8995C3B6226A21BD1AA78F0E
         D94FE536A0DCA35534F0CD1510C41525D163FE9D74D134881E35141ED5E8E95B979",
    ),
    (
        512,
        "test",
        "16200813020EC986863BEDFC1B121F605C1215645018AEA1A7B215A564DE9EB1
         B38A67AA1128B80CE391C4FB71187654AAA3431027BFC7F395766CA988C964DC56D",
        "13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10
         CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D",
        "1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78
         A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3",
    ),
    (
        256,
        "test",
        "01DE74955EFAABC4C4F17F8E84D881D1310B5392D7700275F82F145C61E84384
         1AF09035BF7A6210F5A431A6A9E81C9323354A9E69135D44EBD2FCAA7731B909258",
        "00E871C4A14F993C6C7369501900C4BC1E9C7B0B4BA44E04868B30B41D807104
         2EB28C4C250411D0CE08CD197E4188EA4876F279F90B3D8D74A3C76E6F1E4656AA8",
        "0CD52DBAA33B063C3A6CD8058A1FB0A46A4754B034FCC644766CA14DA8CA5CA9
         FDE00E88C1AD60CCBA759025299079D7A427EC3CC5B619BFBC828E7769BCD694E86",
    ),
];

fn key() -> p521::SecretKey {
    p521::SecretKey::from_bytes(&h66(X)).expect("RFC 6979 key is in range")
}

fn point(x: &[u8; 66], y: &[u8; 66]) -> Vec<u8> {
    let mut v = vec![4u8];
    v.extend_from_slice(x);
    v.extend_from_slice(y);
    v
}

#[test]
fn rfc6979_key_pair_public_key_matches() {
    let q = key().public_key().to_sec1_uncompressed();
    assert_eq!(q.to_vec(), point(&h66(UX), &h66(UY)));
    assert_eq!(q.len(), p521::POINT_LEN);
    assert_eq!(p521::SCALAR_LEN, 66);
}

#[test]
fn rfc6979_signatures_with_given_nonce_and_deterministic() {
    let k = key();
    let q = k.public_key();
    for (bits, msg, nonce, r, s) in RFC6979 {
        let d = digest(bits, msg);
        let mut want = h66(r).to_vec();
        want.extend_from_slice(&h66(s));
        let got = e521::sign_with_nonce(&k, &d, &h66(nonce)).expect("signs");
        assert_eq!(got.to_vec(), want, "k given, SHA-{bits} {msg}");
        let got = e521::sign_deterministic(&k, &d, &HmacOf(bits)).expect("signs");
        assert_eq!(got.to_vec(), want, "RFC 6979 nonce, SHA-{bits} {msg}");
        e521::verify(&q, &d, &want).expect("verifies");
        let der = e521::encode_der(&got).unwrap();
        e521::verify_der(&q, &d, &der).expect("DER verifies");
        // A flipped digest bit must not verify.
        let mut bad = d.clone();
        bad[0] ^= 1;
        assert!(e521::verify(&q, &bad, &want).is_err());
    }
}

/// `bits2int` keeps the leftmost 521 bits of an input of 66 octets or more (RFC 6979 2.3.2): digests that differ
/// only in the 7 dropped bits sign identically under a fixed nonce, and a one-bit change above them does not.
#[test]
fn digests_longer_than_the_order_keep_the_leftmost_521_bits() {
    let k = key();
    let nonce = h66(RFC6979[0].2);
    let mut a = [0x5au8; 66];
    a[0] = 0x01;
    let mut b = a;
    b[65] ^= 0x7f; // the seven low bits
    let mut c = a;
    c[65] ^= 0x80; // the lowest kept bit
    let sa = e521::sign_with_nonce(&k, &a, &nonce).unwrap();
    assert_eq!(sa, e521::sign_with_nonce(&k, &b, &nonce).unwrap());
    assert_ne!(sa, e521::sign_with_nonce(&k, &c, &nonce).unwrap());
    // The deterministic nonce is derived from the reduced digest, so it follows the same rule.
    assert_eq!(
        e521::sign_deterministic(&k, &a, &HmacOf(512)).unwrap(),
        e521::sign_deterministic(&k, &b, &HmacOf(512)).unwrap()
    );
    // A 65-octet digest is shorter than the order and is not shifted.
    let short = [0x01u8; 65];
    let mut padded = [0u8; 66];
    padded[1..].copy_from_slice(&short);
    let q = k.public_key();
    let sig = e521::sign_with_nonce(&k, &short, &nonce).unwrap();
    e521::verify(&q, &short, &sig).unwrap();
    let again = e521::sign_with_nonce(&k, &padded, &nonce).unwrap();
    assert_ne!(sig, again, "66 octets are shifted, 65 are not");
}

#[test]
fn key_validation_and_random_octet_masking() {
    assert!(matches!(
        p521::SecretKey::from_bytes(&[0u8; 66]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        p521::SecretKey::from_bytes(&[0u8; 65]),
        Err(Error::Truncated)
    ));
    assert!(matches!(
        p521::SecretKey::from_bytes(&[1u8; 67]),
        Err(Error::TooLong(_))
    ));
    // n itself and n + 1 are refused; n - 1 is accepted.
    let n = h66(
        "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    );
    assert!(p521::SecretKey::from_bytes(&n).is_err());
    let mut nm1 = n;
    nm1[65] -= 1;
    assert!(p521::SecretKey::from_bytes(&nm1).is_ok());
    // 0x02 in the top octet is above the order: from_bytes refuses it, from_random_octets discards the high bits.
    let mut raw = h66(X);
    raw[0] = 0xfe | (raw[0] & 1);
    assert!(p521::SecretKey::from_bytes(&raw).is_err());
    let k = p521::SecretKey::from_random_octets(&raw).expect("high bits are discarded");
    assert_eq!(k.expose_bytes()[0], raw[0] & 1);
    assert_eq!(k.expose_bytes()[1..], raw[1..]);
    assert!(p521::SecretKey::from_random_octets(&raw[..65]).is_err());
}

#[test]
fn ecdh_agrees_and_leading_zeros_are_kept() {
    let a = key();
    let mut other = [0x77u8; 66];
    other[0] = 0x01;
    let b = p521::SecretKey::from_bytes(&other).unwrap();
    let s1 = p521::ecdh(&a, &b.public_key()).unwrap();
    let s2 = p521::ecdh(&b, &a.public_key()).unwrap();
    assert_eq!(s1.as_bytes(), s2.as_bytes());
    assert_eq!(s1.as_bytes().len(), 66);
    // d = 1 gives the x coordinate of the peer key, the first octet of which is 0x00 or 0x01.
    let one = p521::SecretKey::from_bytes(&{
        let mut o = [0u8; 66];
        o[65] = 1;
        o
    })
    .unwrap();
    let z = p521::ecdh(&one, &a.public_key()).unwrap();
    assert_eq!(z.as_bytes()[..], h66(UX)[..]);
    assert_eq!(format!("{:?}", z), "P-521 SharedSecret(..)");
    assert_eq!(format!("{:?}", a), "P-521 SecretKey(..)");
}

#[test]
fn public_key_validation_refuses_what_the_rules_forbid() {
    let good = point(&h66(UX), &h66(UY));
    assert!(p521::PublicKey::from_sec1_uncompressed(&good).is_ok());
    // length
    assert!(matches!(
        p521::PublicKey::from_sec1_uncompressed(&good[..132]),
        Err(Error::Truncated)
    ));
    let mut long = good.clone();
    long.push(0);
    assert!(matches!(
        p521::PublicKey::from_sec1_uncompressed(&long),
        Err(Error::TooLong(_))
    ));
    // form octet: compressed (02, 03), hybrid (06, 07), identity (00) and junk
    for form in [0u8, 2, 3, 5, 6, 7, 0xff] {
        let mut v = good.clone();
        v[0] = form;
        assert!(
            p521::PublicKey::from_sec1_uncompressed(&v).is_err(),
            "form {form}"
        );
    }
    assert!(p521::PublicKey::from_sec1_uncompressed(&[0u8]).is_err());
    // not on the curve: flip one bit of y, and the all-zero point (0, 0): 0 != b
    let mut v = good.clone();
    v[132] ^= 1;
    assert!(matches!(
        p521::PublicKey::from_sec1_uncompressed(&v),
        Err(Error::Invalid("point not on the curve"))
    ));
    let zero = point(&[0; 66], &[0; 66]);
    assert!(p521::PublicKey::from_sec1_uncompressed(&zero).is_err());
    // coordinates not below p: x = p and y = p (the encodings of 0 would otherwise pass the curve test only if
    // reduced), and a value with a bit above bit 520
    let p = h66(
        "1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    let r = p521::PublicKey::from_sec1_uncompressed(&point(&p, &h66(UY)));
    assert!(matches!(r, Err(Error::Invalid("coordinate not below p"))));
    let r = p521::PublicKey::from_sec1_uncompressed(&point(&h66(UX), &p));
    assert!(matches!(r, Err(Error::Invalid("coordinate not below p"))));
    let mut big = h66(UX);
    big[0] |= 0x02;
    let r = p521::PublicKey::from_sec1_uncompressed(&point(&big, &h66(UY)));
    assert!(matches!(r, Err(Error::Invalid("coordinate not below p"))));
    // x + p style aliasing of a valid point is therefore refused too (x = UX + p overflows 521 bits)
}

#[test]
fn p521_der_uses_the_long_form_length_when_needed() {
    let k = key();
    let q = k.public_key();
    // r and s with the top bit of their first octet set need a pad octet: 0x30 0x81 0x8a is the longest header.
    // Sign until both are long: with a 66-octet field most signatures have a 66-octet r or s (the top octet is 0
    // or 1), so find one whose body is 128 octets or more by trying a few nonces.
    let d = digest(512, "long form");
    let mut seen_long = false;
    let mut seen_short = false;
    for i in 1u8..40 {
        let mut nonce = [0x33u8; 66];
        nonce[0] = 0x01;
        nonce[65] = i;
        let sig = e521::sign_with_nonce(&k, &d, &nonce).unwrap();
        let der = e521::encode_der(&sig).unwrap();
        assert!(der.len() <= e521::MAX_DER_LEN);
        assert_eq!(e521::parse_der(&der).unwrap(), sig);
        e521::verify_der(&q, &d, &der).unwrap();
        if der[1] == 0x81 {
            seen_long = true;
            assert!(der[2] >= 0x80 && usize::from(der[2]) == der.len() - 3);
        } else {
            seen_short = true;
            assert!(usize::from(der[1]) == der.len() - 2);
        }
    }
    assert!(
        seen_long,
        "a P-521 signature of 128 or more body octets was produced"
    );
    let _ = seen_short;
    // A hand-built long form: r = s = 1 is short; r = s = 2^520 + 1 (66 octets, top octet 0x01) is 2 * (2 + 66) = 136.
    let mut int = vec![0x02, 66, 0x01];
    int.extend_from_slice(&[0u8; 64]);
    int.push(1);
    let mut body = int.clone();
    body.extend_from_slice(&int);
    let mut der = vec![0x30, 0x81, body.len() as u8];
    der.extend_from_slice(&body);
    let raw = e521::parse_der(&der).unwrap();
    assert_eq!(raw[0], 1);
    assert_eq!(raw[65], 1);
    assert_eq!(raw[66], 1);
    // Refused: the long form for a body below 128, the two-octet long form, an indefinite length, a wrong count and
    // trailing octets.
    let mut small = vec![0x30, 0x81, 6, 2, 1, 1, 2, 1, 1];
    assert!(e521::parse_der(&small).is_err());
    small = vec![0x30, 0x82, 0x00, 0x88];
    small.extend_from_slice(&body);
    assert!(e521::parse_der(&small).is_err());
    let mut v = der.clone();
    v[1] = 0x80;
    assert!(e521::parse_der(&v).is_err());
    let mut v = der.clone();
    v[2] += 1;
    assert!(e521::parse_der(&v).is_err());
    let mut v = der.clone();
    v.push(0);
    assert!(e521::parse_der(&v).is_err());
    assert!(e521::parse_der(&der[..der.len() - 1]).is_err());
    assert!(e521::parse_der(&[0x30, 0x81]).is_err());
}

#[test]
fn verification_rejects_out_of_range_and_wrong_keys() {
    let k = key();
    let q = k.public_key();
    let d = digest(512, "sample");
    let sig = e521::sign_deterministic(&k, &d, &HmacOf(512)).unwrap();
    let mut z = sig;
    z[..66].fill(0);
    assert!(e521::verify(&q, &d, &z).is_err(), "r = 0");
    let mut z = sig;
    z[66..].fill(0);
    assert!(e521::verify(&q, &d, &z).is_err(), "s = 0");
    let n = h66(
        "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    );
    let mut z = sig;
    z[66..].copy_from_slice(&n);
    assert!(e521::verify(&q, &d, &z).is_err(), "s = n");
    let mut z = sig;
    z[..66].copy_from_slice(&n);
    assert!(e521::verify(&q, &d, &z).is_err(), "r = n");
    assert!(matches!(
        e521::verify(&q, &d, &sig[..131]),
        Err(Error::Truncated)
    ));
    let other = p521::SecretKey::from_bytes(&{
        let mut o = [0x11u8; 66];
        o[0] = 1;
        o
    })
    .unwrap()
    .public_key();
    assert!(e521::verify(&other, &d, &sig).is_err());
    // s -> n - s is a different (malleated) signature that still verifies in ECDSA; r, s both nonzero below n.
    // (No low-s rule in ECDSA itself: the check is only that the arithmetic accepts it.)
}

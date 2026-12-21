//! The RFC 7919 finite-field groups: constants, validation (RFC 9846 4.3.8.1), the shared secret with its leading zeros
//! (RFC 9846 7.4.1) and the short exponent (RFC 7919 5.2). Sources are in tlskit 3e0632a docs/notes/ffdhe.md.
#![cfg(feature = "ffdh")]
#![allow(clippy::pedantic)]

use cryptokit::bignum::Uint;
use cryptokit::error::Error;
use cryptokit::ffdhe::{self, Group, PublicKey, SecretKey};

/// `q` of each group as printed in RFC 7919 Appendix A, extracted by a script from the same text as `p`.
const Q_DATA: &str = include_str!("data/rfc7919_q.txt");

fn q_of(g: Group) -> Uint {
    let name = format!("ffdhe{}", g.prime_len() * 8);
    let line = Q_DATA
        .lines()
        .find(|l| l.starts_with(&name))
        .expect("q line");
    let hex = line.split(' ').nth(1).unwrap();
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    Uint::from_be_bytes(&bytes).unwrap()
}

fn p_of(g: Group) -> Uint {
    Uint::from_be_bytes(&g.prime_be()).unwrap()
}

fn octets(g: Group, seed: u32) -> Vec<u8> {
    let mut s = u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..g.exponent_len())
        .map(|_| {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            (s.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

fn key(g: Group, seed: u32) -> SecretKey {
    SecretKey::from_random_octets(g, &octets(g, seed)).unwrap()
}

#[test]
fn constants_have_the_rfc7919_structure_and_q_is_half_of_p_minus_one() {
    for (g, code, bytes) in [
        (Group::Ffdhe2048, 0x0100, 256),
        (Group::Ffdhe3072, 0x0101, 384),
        (Group::Ffdhe4096, 0x0102, 512),
        (Group::Ffdhe6144, 0x0103, 768),
        (Group::Ffdhe8192, 0x0104, 1024),
    ] {
        assert_eq!(g.code_point(), code);
        assert_eq!(Group::from_code_point(code), Some(g));
        assert_eq!(g.prime_len(), bytes);
        let p = g.prime_be();
        assert_eq!(p.len(), bytes);
        // RFC 7919 section 2: the high and low 64 bits are set to 1.
        assert!(p[..8].iter().all(|b| *b == 0xff), "{g:?} high 64 bits");
        assert!(
            p[bytes - 8..].iter().all(|b| *b == 0xff),
            "{g:?} low 64 bits"
        );
        // The next 64 bits are the same for every group (the leading digits of e).
        assert_eq!(p[8..16], [0xAD, 0xF8, 0x54, 0x58, 0xA2, 0xBB, 0x4A, 0x9A]);
        // q = (p - 1) / 2 as the RFC prints it.
        let half = p_of(g).sub(&Uint::one()).unwrap().shr(1);
        assert_eq!(half, q_of(g), "{g:?}");
    }
    for c in [0x00ff, 0x0105, 0x01fc, 0x01ff, 0x0000, 0x0017, 0x001d] {
        assert_eq!(Group::from_code_point(c), None);
    }
}

fn fermat(a: u64, n: &Uint) -> bool {
    let nm1 = n.sub(&Uint::one()).unwrap();
    Uint::from_u64(a).mod_exp(&nm1, n).unwrap().is_one()
}

#[test]
fn primes_are_safe_primes_and_a_corrupted_digit_is_caught() {
    // Fermat tests to bases 2 and 3 on p and on q for the three smaller groups.
    for g in [Group::Ffdhe2048, Group::Ffdhe3072, Group::Ffdhe4096] {
        let (p, q) = (p_of(g), q_of(g));
        for a in [2, 3] {
            assert!(fermat(a, &p), "{g:?} p base {a}");
            assert!(fermat(a, &q), "{g:?} q base {a}");
        }
    }
    // The two largest primes cost minutes under a debug build for four more tests each; `p` itself is tested to base 2
    // (and `q = (p - 1) / 2` is pinned to the RFC's own `q` by the structure test above).
    for g in [Group::Ffdhe6144, Group::Ffdhe8192] {
        assert!(fermat(2, &p_of(g)), "{g:?} p base 2");
    }
    // Control: change one middle octet of p and the test must fail.
    let mut bad = Group::Ffdhe2048.prime_be();
    bad[100] ^= 0x10;
    let bad = Uint::from_be_bytes(&bad).unwrap();
    assert!(!fermat(2, &bad) || !fermat(3, &bad));
}

#[test]
fn both_sides_agree_in_every_group_and_match_the_variable_time_path() {
    for g in Group::ALL {
        let (a, b) = (key(g, 1), key(g, 2));
        let (qa, qb) = (a.public_key(), b.public_key());
        assert_eq!(qa.as_bytes().len(), g.prime_len());
        let z1 = ffdhe::agree(&a, &qb).unwrap();
        let z2 = ffdhe::agree(&b, &qa).unwrap();
        assert_eq!(z1.as_bytes(), z2.as_bytes(), "{g:?}");
        assert_eq!(z1.as_bytes().len(), g.prime_len());
        // The public value against the plain variable-time exponentiation (a different code path).
        let p = p_of(g);
        let x = {
            let mut v = octets(g, 1);
            v[0] |= 0x80;
            Uint::from_be_bytes(&v).unwrap()
        };
        let want = Uint::from_u64(2).mod_exp(&x, &p).unwrap();
        assert_eq!(
            qa.as_bytes(),
            want.to_be_bytes_padded(g.prime_len()).unwrap().as_slice()
        );
        let y = Uint::from_be_bytes(qb.as_bytes()).unwrap();
        let z = y.mod_exp(&x, &p).unwrap();
        assert_eq!(
            z1.as_bytes(),
            z.to_be_bytes_padded(g.prime_len()).unwrap().as_slice()
        );
    }
}

#[test]
fn peer_values_are_validated_as_rfc9846_4_3_8_1_requires() {
    let g = Group::Ffdhe2048;
    let len = g.prime_len();
    let p = p_of(g);
    let enc = |u: &Uint| u.to_be_bytes_padded(len).unwrap();
    let one = Uint::one();
    let two = Uint::from_u64(2);
    let ok = |u: &Uint| PublicKey::from_bytes(g, &enc(u));
    assert!(
        matches!(
            PublicKey::from_bytes(g, &vec![0; len]),
            Err(Error::Invalid(_))
        ),
        "0"
    );
    assert!(matches!(ok(&one), Err(Error::Invalid(_))), "1");
    assert!(ok(&two).is_ok(), "2 is the smallest accepted value");
    let pm1 = p.sub(&one).unwrap();
    let pm2 = pm1.sub(&one).unwrap();
    assert!(ok(&pm2).is_ok(), "p - 2 is the largest accepted value");
    assert!(matches!(ok(&pm1), Err(Error::Invalid(_))), "p - 1");
    assert!(matches!(ok(&p), Err(Error::Invalid(_))), "p");
    assert!(
        matches!(ok(&p.add(&one).unwrap()), Err(Error::Invalid(_))),
        "p + 1"
    );
    assert!(
        matches!(
            PublicKey::from_bytes(g, &vec![0xff; len]),
            Err(Error::Invalid(_))
        ),
        "all ones"
    );
    // Length: the value must be padded to exactly the length of p.
    let two_enc = enc(&two);
    assert!(
        matches!(
            PublicKey::from_bytes(g, &two_enc[1..]),
            Err(Error::Truncated)
        ),
        "unpadded"
    );
    let mut long = vec![0u8];
    long.extend_from_slice(&two_enc);
    assert!(matches!(
        PublicKey::from_bytes(g, &long),
        Err(Error::TooLong(_))
    ));
    assert!(matches!(
        PublicKey::from_bytes(g, &[]),
        Err(Error::Truncated)
    ));
    // A value of another group's length is refused too.
    assert!(PublicKey::from_bytes(Group::Ffdhe3072, &two_enc).is_err());
    // Mixed groups are refused by agree.
    let k = key(Group::Ffdhe3072, 3);
    let y = PublicKey::from_bytes(g, &two_enc).unwrap();
    assert!(ffdhe::agree(&k, &y).is_err());
}

#[test]
fn the_shared_secret_keeps_its_leading_zero_octets() {
    // RFC 9846 7.4.1: Z is left-padded with zeros to the size of the prime. About one exponent in 256 gives a zero
    // first octet; search the exponents until one does and check the length is still the prime length.
    let g = Group::Ffdhe2048;
    let peer = key(g, 100_000).public_key();
    let mut found = 0;
    for seed in 0u32..3000 {
        let z = ffdhe::agree(&key(g, seed), &peer).unwrap();
        assert_eq!(z.as_bytes().len(), g.prime_len());
        if z.as_bytes()[0] == 0 {
            found += 1;
        }
    }
    assert!(
        found >= 1,
        "no exponent of 3000 gave a leading zero octet; widen the search"
    );
}

#[test]
fn exponent_octets_are_checked_and_the_top_bit_is_forced() {
    let g = Group::Ffdhe3072;
    let n = g.exponent_len();
    assert_eq!((g.min_exponent_bits(), n), (275, 35));
    assert_eq!(Group::Ffdhe2048.exponent_len(), 29);
    assert_eq!(Group::Ffdhe4096.exponent_len(), 41);
    assert_eq!(Group::Ffdhe6144.exponent_len(), 47);
    assert_eq!(Group::Ffdhe8192.exponent_len(), 50);
    assert!(matches!(
        SecretKey::from_random_octets(g, &vec![1; n - 1]),
        Err(Error::Truncated)
    ));
    assert!(matches!(
        SecretKey::from_random_octets(g, &vec![1; n + 1]),
        Err(Error::TooLong(_))
    ));
    // The same octets with and without the top bit give the same key.
    let mut a = vec![0x11u8; n];
    let mut b = a.clone();
    a[0] = 0x11;
    b[0] = 0x91;
    let pa = SecretKey::from_random_octets(g, &a).unwrap().public_key();
    let pb = SecretKey::from_random_octets(g, &b).unwrap().public_key();
    assert_eq!(pa, pb);
    // Every bit of the exponent counts: flipping the lowest one changes the public value.
    let mut c = b.clone();
    c[n - 1] ^= 1;
    assert_ne!(
        pb,
        SecretKey::from_random_octets(g, &c).unwrap().public_key()
    );
    assert_eq!(format!("{:?}", key(g, 1)), "FFDHE SecretKey(..)");
    let z = ffdhe::agree(&key(g, 1), &key(g, 2).public_key()).unwrap();
    assert_eq!(format!("{z:?}"), "FFDHE SharedSecret(..)");
}

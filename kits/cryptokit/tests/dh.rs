//! Finite-field Diffie-Hellman over arbitrary groups (`cryptokit::dh`) and the named groups of RFC 2409, RFC 3526 and
//! RFC 5114 (`cryptokit::modp`): the constants against their own defining formulas, the RFC 5114 appendix A key agreement
//! test data, the peer-value rules of RFC 9846, RFC 8268, RFC 4419, RFC 6989 and SP 800-56A, the SSH group exchange
//! size rules, and the agreement with `ffdhe`. Sources are in `docs/sources.md`.
#![cfg(feature = "ffdh")]
#![allow(clippy::pedantic)]

use cryptokit::bignum::Uint;
use cryptokit::dh::{
    self, Group, PeerCheck, PeerRange, PublicKey, SecretKey, agree, agree_confined,
};
use cryptokit::error::Error;
use cryptokit::ffdhe;
use cryptokit::modp::NamedGroup;
use cryptokit::policy::Policy;

const RFC5114: &str = include_str!("data/rfc5114_dh.tsv");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn uint(b: &[u8]) -> Uint {
    Uint::from_be_bytes(b).unwrap()
}

/// `floor(2^bits * atan(1/x))` plus a few units of error, by the Taylor series.
fn atan_inv(x: u64, bits: usize) -> Uint {
    let x2 = Uint::from_u64(x * x);
    let mut term = Uint::one()
        .shl(bits)
        .unwrap()
        .divrem(&Uint::from_u64(x))
        .unwrap()
        .0;
    let (mut pos, mut neg) = (Uint::zero(), Uint::zero());
    let mut n = 1u64;
    let mut add = true;
    while !term.is_zero() {
        let part = term.divrem(&Uint::from_u64(n)).unwrap().0;
        if add {
            pos = pos.add(&part).unwrap();
        } else {
            neg = neg.add(&part).unwrap();
        }
        add = !add;
        term = term.divrem(&x2).unwrap().0;
        n += 2;
    }
    pos.sub(&neg).unwrap()
}

/// `pi * 2^bits` by Machin's formula `16 atan(1/5) - 4 atan(1/239)`, with 64 spare bits and a margin of error of a few
/// thousand units in the last place, far below the 64 spare bits.
fn pi_scaled(bits: usize) -> Uint {
    let scale = bits + 64;
    let a = atan_inv(5, scale).mul(&Uint::from_u64(16)).unwrap();
    let b = atan_inv(239, scale).mul(&Uint::from_u64(4)).unwrap();
    a.sub(&b).unwrap().shr(64)
}

/// The formula of RFC 2409 6 and RFC 3526: `p = 2^n - 2^(n-64) - 1 + 2^64 * ( floor(2^(n-130) * pi) + c )`, with the
/// `c` each RFC prints beside its prime.
#[test]
fn the_named_primes_are_the_rfc_formula() {
    let pi = pi_scaled(8300);
    for (group, n, c) in [
        (NamedGroup::Oakley768, 768usize, 149_686u64),
        (NamedGroup::Oakley1024, 1024, 129_093),
        (NamedGroup::Modp1536, 1536, 741_804),
        (NamedGroup::Modp2048, 2048, 124_476),
        (NamedGroup::Modp3072, 3072, 1_690_314),
        (NamedGroup::Modp4096, 4096, 240_904),
        (NamedGroup::Modp6144, 6144, 929_484),
        (NamedGroup::Modp8192, 8192, 4_743_158),
    ] {
        let k = n - 130;
        let floor_pi = pi.shr(8300 - k);
        let one = Uint::one();
        let want = Uint::one()
            .shl(n)
            .unwrap()
            .sub(&Uint::one().shl(n - 64).unwrap())
            .unwrap()
            .sub(&one)
            .unwrap()
            .add(&floor_pi.add(&Uint::from_u64(c)).unwrap().shl(64).unwrap())
            .unwrap();
        assert_eq!(uint(&group.prime_be()), want, "{group:?}");
        assert_eq!(group.prime_len(), n / 8);
        assert_eq!(group.prime_bits(), n);
    }
}

/// Every named group validates, with the Miller-Rabin rounds in proportion to what the debug-free build affords: the
/// Oakley and MODP primes are safe primes (`p` and `(p - 1) / 2` prime, generator 2 of order `q`), the RFC 5114 groups
/// have a prime `q` that divides `p - 1` and a `g` of order `q`. A control: the same group with one octet of `p`
/// changed is refused.
#[test]
fn the_named_groups_validate() {
    for n in NamedGroup::ALL {
        let group = n.group();
        let rounds = if n.prime_len() >= 768 { 3 } else { 16 };
        group
            .validate_strong(rounds)
            .unwrap_or_else(|e| panic!("{n:?}: {e}"));
        assert_eq!(group.is_safe_prime_shape(), n.is_safe_prime(), "{n:?}");
        assert_eq!(group.has_small_subgroup(), !n.is_safe_prime(), "{n:?}");
        assert_eq!(NamedGroup::of(&group), Some(n));
        assert_eq!(NamedGroup::from_ike_id(n.ike_id()), Some(n));
        assert_eq!(group.prime_len(), n.prime_len());
        // the subgroup order is as wide as the RFC says
        let want = match n {
            NamedGroup::Rfc5114_1024_160 => 160,
            NamedGroup::Rfc5114_2048_224 => 224,
            NamedGroup::Rfc5114_2048_256 => 256,
            other => other.prime_bits() - 1,
        };
        assert_eq!(group.subgroup_bits(), Some(want), "{n:?}");
        // g^q = 1 and p - 1 = q * j
        let (p, q, g) = (
            uint(&group.p_be()),
            uint(&group.q_be().unwrap()),
            uint(&group.g_be()),
        );
        assert!(g.mod_exp(&q, &p).unwrap().is_one());
        assert!(p.sub(&Uint::one()).unwrap().rem(&q).unwrap().is_zero());
    }
    // 2 generates the order-q subgroup of every safe-prime group, not the whole group: p = 7 mod 8, so 2 is a residue
    // (RFC 3526 erratum 7244, rejected: the group is as intended)
    for n in NamedGroup::ALL.into_iter().filter(|n| n.is_safe_prime()) {
        assert_eq!(n.prime_be().last().unwrap() & 7, 7, "{n:?} p mod 8");
    }
    // the ids
    let ids: Vec<u16> = NamedGroup::ALL.iter().map(|n| n.ike_id()).collect();
    for id in [1, 2, 5, 14, 15, 16, 17, 18, 22, 23, 24] {
        assert!(ids.contains(&id), "{id}");
    }
    for id in [0, 3, 4, 6, 13, 19, 20, 21, 25, 256] {
        assert_eq!(NamedGroup::from_ike_id(id), None, "{id}");
    }
    // control: one changed octet in the middle of the 1536-bit prime
    let mut bad = NamedGroup::Modp1536.prime_be();
    bad[100] ^= 0x10;
    let group = Group::safe_prime(&bad, &[2]).unwrap();
    assert!(group.validate_strong(8).is_err());
}

/// What a declaration is worth: a RFC 5114 prime declared a safe prime has a composite `(p - 1) / 2`, and a generator that
/// is not of order `q` fails `validate`.
#[test]
fn declarations_are_tested_by_validation() {
    let g = NamedGroup::Rfc5114_2048_224.group();
    let as_safe = Group::safe_prime(&g.p_be(), &g.g_be()).unwrap();
    assert!(as_safe.validate_strong(8).is_err());
    let not_order_q = Group::new(&g.p_be(), &[2], g.q_be().as_deref()).unwrap();
    assert!(not_order_q.validate().is_err());
    // structural rules: even p, tiny p, generators 0, 1, p - 1, p, q that does not divide p - 1
    let p = NamedGroup::Oakley1024.prime_be();
    let mut even = p.clone();
    *even.last_mut().unwrap() &= 0xfe;
    assert!(Group::new(&even, &[2], None).is_err());
    assert!(Group::new(&[3], &[2], None).is_err());
    for bad_g in [vec![0], vec![1]] {
        assert!(Group::new(&p, &bad_g, None).is_err());
    }
    let mut p_minus_1 = p.clone();
    *p_minus_1.last_mut().unwrap() -= 1;
    assert!(Group::new(&p, &p_minus_1, None).is_err());
    assert!(Group::new(&p, &p, None).is_err());
    assert!(
        Group::new(&p, &[2], Some(&[7])).is_err(),
        "7 does not divide p - 1"
    );
    assert!(Group::new(&p, &[2], Some(&[1])).is_err());
    // an unknown q is allowed, with the exponent as wide as p - 1
    let open = Group::new(&p, &[2], None).unwrap();
    assert_eq!(open.exponent_bits(), 1023);
    assert!(open.validate().is_ok());
    assert!(!open.has_small_subgroup());
    assert_eq!(
        format!("{open:?}"),
        "dh::Group { p_bits: 1024, q_bits: None, exponent_bits: 1023, .. }"
    );
}

/// The RFC 5114 appendix A test data: for each of the three groups, `yA = g^xA`, `yB = g^xB`, and `Z = yB^xA = yA^xB`,
/// including the leading zeros the RFC prints. The RFC prints `x` itself; the library takes the candidate `c = x - 1`.
#[test]
fn rfc5114_appendix_a_key_agreement() {
    for n in [
        NamedGroup::Rfc5114_1024_160,
        NamedGroup::Rfc5114_2048_224,
        NamedGroup::Rfc5114_2048_256,
    ] {
        let name = match n {
            NamedGroup::Rfc5114_1024_160 => "rfc5114_1024_160",
            NamedGroup::Rfc5114_2048_224 => "rfc5114_2048_224",
            _ => "rfc5114_2048_256",
        };
        let field = |f: &str| -> Vec<u8> {
            RFC5114
                .lines()
                .filter(|l| !l.starts_with('#'))
                .find_map(|l| {
                    let c: Vec<&str> = l.split('\t').collect();
                    (c[1] == name && c[2] == f).then(|| unhex(c[3]))
                })
                .unwrap()
        };
        let group = n.group();
        let key = |x: Vec<u8>| {
            assert_eq!(x.len(), group.exponent_len(), "{name}: x is as wide as q");
            let mut c = x.clone();
            let last = c.len() - 1;
            c[last] -= 1; // x ends in a nonzero octet here
            let key = SecretKey::from_random_octets(&group, &c).unwrap();
            // the private value is the RFC's, not another one: its public value is g^x computed apart
            let y = uint(&group.g_be())
                .mod_exp(&uint(&x), &uint(&group.p_be()))
                .unwrap()
                .to_be_bytes_padded(group.prime_len())
                .unwrap();
            assert_eq!(key.public_key().as_bytes(), &y[..]);
            key
        };
        let (a, b) = (key(field("xA")), key(field("xB")));
        assert_eq!(a.public_key().as_bytes(), &field("yA")[..], "{name} yA");
        assert_eq!(b.public_key().as_bytes(), &field("yB")[..], "{name} yB");
        // the peer values pass the subgroup check, which is on for these groups
        let (ya, yb) = (
            PublicKey::from_bytes(&group, &field("yA")).unwrap(),
            PublicKey::from_bytes(&group, &field("yB")).unwrap(),
        );
        let z1 = agree(&a, &yb).unwrap();
        let z2 = agree(&b, &ya).unwrap();
        assert_eq!(z1.as_bytes(), &field("Z")[..], "{name} Z");
        assert_eq!(z2.as_bytes(), z1.as_bytes());
        assert_eq!(z1.as_bytes().len(), group.prime_len());
        let z = agree_confined(&a, &yb).unwrap();
        assert_eq!(z.as_bytes(), z1.as_bytes());
    }
}

/// The peer-value rules. The safe-prime groups: the exact length, `1 < y < p - 1`, no subgroup test (RFC 9846 4.3.8.1,
/// RFC 8268 4, RFC 6989 2.1). The RFC 5114 groups: the same range and `y^q = 1` (RFC 6989 2.2, SP 800-56A 5.6.2.3.1). Each part
/// of [`PeerCheck`] switches one rule.
#[test]
fn peer_values_are_validated() {
    let group = NamedGroup::Modp2048.group();
    let len = group.prime_len();
    let p = uint(&group.p_be());
    let enc = |u: &Uint| u.to_be_bytes_padded(len).unwrap();
    let two = enc(&Uint::from_u64(2));
    PublicKey::from_bytes(&group, &two).unwrap();
    PublicKey::from_bytes(&group, &enc(&p.sub(&Uint::from_u64(2)).unwrap())).unwrap();
    for (bad, why) in [
        (enc(&Uint::zero()), "0"),
        (enc(&Uint::one()), "1"),
        (enc(&p.sub(&Uint::one()).unwrap()), "p - 1"),
        (enc(&p), "p"),
        (vec![0xff; len], "2^n - 1"),
    ] {
        assert!(
            matches!(PublicKey::from_bytes(&group, &bad), Err(Error::Invalid(_))),
            "{why}"
        );
    }
    assert_eq!(
        PublicKey::from_bytes(&group, &two[1..]).unwrap_err(),
        Error::Truncated
    );
    assert!(matches!(
        PublicKey::from_bytes(&group, &[&[0u8][..], &two].concat()).unwrap_err(),
        Error::TooLong(_)
    ));
    assert_eq!(
        PublicKey::from_bytes(&group, &[]).unwrap_err(),
        Error::Truncated
    );

    // any length: the value without its leading zeros, and one with extra zeros
    let any = PeerCheck::new(PeerRange::Open, false, false);
    let short = PublicKey::from_bytes_with(&group, &[2], &any).unwrap();
    assert_eq!(short.as_bytes(), &two[..], "stored at the length of p");
    assert_eq!(short.trimmed(), &[2]);
    let padded = [vec![0u8; 8], two.clone()].concat();
    assert_eq!(
        PublicKey::from_bytes_with(&group, &padded, &any).unwrap(),
        short
    );
    assert!(PublicKey::from_bytes_with(&group, &[], &any).is_err());
    assert!(PublicKey::from_bytes_with(&group, &[1], &any).is_err());

    // the closed interval of RFC 4419 3 accepts 1 and p - 1, never 0 or p
    let closed = PeerCheck::new(PeerRange::Closed, true, false);
    PublicKey::from_bytes_with(&group, &enc(&Uint::one()), &closed).unwrap();
    PublicKey::from_bytes_with(&group, &enc(&p.sub(&Uint::one()).unwrap()), &closed).unwrap();
    assert!(PublicKey::from_bytes_with(&group, &enc(&Uint::zero()), &closed).is_err());
    assert!(PublicKey::from_bytes_with(&group, &enc(&p), &closed).is_err());

    // a group with a small subgroup: g^x passes, 2 and p - 2 fail the subgroup test, and the test can be switched off
    let small = NamedGroup::Rfc5114_2048_224.group();
    assert!(small.default_peer_check().subgroup);
    assert!(!group.default_peer_check().subgroup);
    let x = SecretKey::from_random_octets(&small, &[0x31; 28]).unwrap();
    PublicKey::from_bytes(&small, x.public_key().as_bytes()).unwrap();
    let sp = uint(&small.p_be());
    let enc_s = |u: &Uint| u.to_be_bytes_padded(small.prime_len()).unwrap();
    for outside in [
        Uint::from_u64(2),
        Uint::from_u64(3),
        sp.sub(&Uint::from_u64(2)).unwrap(),
    ] {
        let bytes = enc_s(&outside);
        assert!(matches!(
            PublicKey::from_bytes(&small, &bytes),
            Err(Error::Invalid(_))
        ));
        let off = PeerCheck::new(PeerRange::Open, true, false);
        PublicKey::from_bytes_with(&small, &bytes, &off).unwrap();
    }
    // a subgroup check without a known q does nothing
    let open = Group::new(&group.p_be(), &[2], None).unwrap();
    let on = PeerCheck::new(PeerRange::Open, true, true);
    PublicKey::from_bytes_with(&open, &two, &on).unwrap();
}

/// The same group as `ffdhe` gives the same public values, the same shared secrets and the same verdicts on peer values as
/// `ffdhe::PublicKey::from_bytes`: the exponent is the one of ffdhe with its top bit forced, which this module takes as
/// the candidate `x - 1`.
#[test]
fn the_ffdhe_groups_agree_with_the_ffdhe_module() {
    for f in ffdhe::Group::ALL.into_iter().take(3) {
        let group = Group::from(f);
        assert_eq!(group.prime_len(), f.prime_len());
        assert_eq!(group.exponent_bits(), f.min_exponent_bits());
        assert!(group.is_safe_prime_shape());
        assert!(!group.has_small_subgroup());
        // a width of 8 * exponent_len gives the candidates of ffdhe
        let wide = group
            .clone()
            .with_exponent_bits(8 * f.exponent_len())
            .unwrap();
        let mut octets_a = vec![0x77u8; f.exponent_len()];
        octets_a[0] |= 0x80;
        let mut octets_b = vec![0x5au8; f.exponent_len()];
        octets_b[0] |= 0x80;
        let (fa, fb) = (
            ffdhe::SecretKey::from_random_octets(f, &octets_a).unwrap(),
            ffdhe::SecretKey::from_random_octets(f, &octets_b).unwrap(),
        );
        let candidate = |o: &[u8]| {
            let mut c = o.to_vec();
            let mut i = c.len();
            loop {
                i -= 1;
                let (v, borrow) = c[i].overflowing_sub(1);
                c[i] = v;
                if !borrow {
                    break;
                }
            }
            c
        };
        let (da, db) = (
            SecretKey::from_random_octets(&wide, &candidate(&octets_a)).unwrap(),
            SecretKey::from_random_octets(&wide, &candidate(&octets_b)).unwrap(),
        );
        assert_eq!(da.public_key().as_bytes(), fa.public_key().as_bytes());
        assert_eq!(db.public_key().as_bytes(), fb.public_key().as_bytes());
        let z_ffdhe = ffdhe::agree(&fa, &fb.public_key()).unwrap();
        let z = agree(
            &da,
            &PublicKey::from_bytes(&wide, db.public_key().as_bytes()).unwrap(),
        )
        .unwrap();
        assert_eq!(z.as_bytes(), z_ffdhe.as_bytes());
        // peer values: the verdict is the same
        let p = uint(&group.p_be());
        for v in [
            Uint::zero(),
            Uint::one(),
            Uint::from_u64(2),
            p.sub(&Uint::from_u64(2)).unwrap(),
            p.sub(&Uint::one()).unwrap(),
            p.clone(),
        ] {
            let b = v.to_be_bytes_padded(f.prime_len()).unwrap();
            assert_eq!(
                PublicKey::from_bytes(&group, &b).is_ok(),
                ffdhe::PublicKey::from_bytes(f, &b).is_ok(),
                "{f:?} {v:?}"
            );
        }
    }
}

/// Private keys: the width of the octets, the masking of the excess bits, the refusal of a candidate over the bound and the
/// range of the result (`x = c + 1` in `[1, q - 1]`), for a `q` of 160 bits and of 224 bits and for a short exponent.
#[test]
fn private_keys_follow_sp_800_56a() {
    let group = NamedGroup::Rfc5114_1024_160.group();
    assert_eq!(group.exponent_len(), 20);
    assert_eq!(
        SecretKey::from_random_octets(&group, &[0; 19]).unwrap_err(),
        Error::Truncated
    );
    assert!(matches!(
        SecretKey::from_random_octets(&group, &[0; 21]).unwrap_err(),
        Error::TooLong(_)
    ));
    // c = 0 gives x = 1: the public value is g
    let one = SecretKey::from_random_octets(&group, &[0; 20]).unwrap();
    let g_padded = uint(&group.g_be())
        .to_be_bytes_padded(group.prime_len())
        .unwrap();
    assert_eq!(one.public_key().as_bytes(), &g_padded[..]);
    // c = q - 2 gives x = q - 1, c = q - 1 is refused
    let q = group.q_be().unwrap();
    let mut c = q.clone();
    *c.last_mut().unwrap() -= 2;
    let top = SecretKey::from_random_octets(&group, &c).unwrap();
    assert!(top.public_key().as_bytes().len() == 128);
    *c.last_mut().unwrap() += 1;
    assert!(matches!(
        SecretKey::from_random_octets(&group, &c),
        Err(Error::Invalid(_))
    ));
    assert!(SecretKey::from_random_octets(&group, &q).is_err());
    assert!(SecretKey::from_random_octets(&group, &[0xff; 20]).is_err());
    // a 7-bit exponent: octets of one byte, the top bit masked off, so c = 0xff acts as 0x7f, which is above 2^7 - 2
    let short = NamedGroup::Modp2048.group().with_exponent_bits(7).unwrap();
    assert_eq!(short.exponent_len(), 1);
    assert!(SecretKey::from_random_octets(&short, &[0xff]).is_err());
    assert!(
        SecretKey::from_random_octets(&short, &[0x80]).is_ok(),
        "the excess bit is masked: c = 0"
    );
    let k = SecretKey::from_random_octets(&short, &[0xfe | 0x80]).unwrap();
    // c = 0x7e masked from 0xfe: x = 0x7f; the public value is 2^127 mod p = 2^127
    let want = Uint::one()
        .shl(127)
        .unwrap()
        .to_be_bytes_padded(256)
        .unwrap();
    assert_eq!(k.public_key().as_bytes(), &want[..]);
    // widths outside [1, bits(q)]
    assert!(NamedGroup::Modp2048.group().with_exponent_bits(0).is_err());
    assert!(
        NamedGroup::Modp2048
            .group()
            .with_exponent_bits(2048)
            .is_err()
    );
    assert!(
        NamedGroup::Modp2048
            .group()
            .with_exponent_bits(2047)
            .is_ok()
    );
    // Debug is redacted
    assert_eq!(format!("{one:?}"), "DH SecretKey(..)");
    // different groups do not mix
    let other =
        SecretKey::from_random_octets(&NamedGroup::Rfc5114_2048_224.group(), &[1; 28]).unwrap();
    let peer = PublicKey::from_bytes(&group, one.public_key().as_bytes()).unwrap();
    assert_eq!(
        agree(&other, &peer).unwrap_err(),
        Error::Invalid("dh groups differ")
    );
}

/// The shared secret keeps its leading zeros at the length of `p`, `trimmed` drops them, and `agree_confined` refuses 1 and
/// `p - 1` (RFC 4419 3), which the closed interval lets a peer force.
#[test]
fn shared_secrets_leading_zeros_and_confinement() {
    // p = 2^127 - 1 (prime), g = 3, no q: 16-octet values with room for leading zeros
    let p = Uint::one()
        .shl(127)
        .unwrap()
        .sub(&Uint::one())
        .unwrap()
        .to_be_bytes();
    let group = Group::new(&p, &[3], None).unwrap();
    let a = SecretKey::from_random_octets(&group, &[0x3c; 16]).unwrap();
    let mut seen_zero = false;
    for i in 1..2000u32 {
        let mut oct = [0x11u8; 16];
        oct[12..].copy_from_slice(&i.to_be_bytes());
        let b = SecretKey::from_random_octets(&group, &oct).unwrap();
        let z = agree(&b, &a.public_key()).unwrap();
        assert_eq!(z.as_bytes().len(), 16);
        let z2 = agree(&a, &b.public_key()).unwrap();
        assert_eq!(z.as_bytes(), z2.as_bytes());
        if z.as_bytes()[0] == 0 {
            seen_zero = true;
            assert!(z.trimmed().len() < 16);
            assert_eq!(&z.as_bytes()[16 - z.trimmed().len()..], z.trimmed());
        }
        assert_eq!(format!("{z:?}"), "DH SharedSecret(..)");
    }
    assert!(seen_zero, "a secret with a leading zero octet was found");

    // confinement: peer value p - 1 (closed interval) makes K = 1 or p - 1
    let closed = PeerCheck::new(PeerRange::Closed, true, false);
    let minus_one = PublicKey::from_bytes_with(
        &group,
        &Uint::from_be_bytes(&p)
            .unwrap()
            .sub(&Uint::one())
            .unwrap()
            .to_be_bytes_padded(16)
            .unwrap(),
        &closed,
    )
    .unwrap();
    let z = agree(&a, &minus_one).unwrap();
    let pm1 = uint(&p)
        .sub(&Uint::one())
        .unwrap()
        .to_be_bytes_padded(16)
        .unwrap();
    let one16 = Uint::one().to_be_bytes_padded(16).unwrap();
    assert!(
        z.as_bytes() == &pm1[..] || z.as_bytes() == &one16[..],
        "(-1)^x is 1 or -1"
    );
    assert!(matches!(
        agree_confined(&a, &minus_one),
        Err(Error::Invalid(_))
    ));
    // and a peer value of 1
    let one = PublicKey::from_bytes_with(
        &group,
        &[1],
        &PeerCheck::new(PeerRange::Closed, false, false),
    )
    .unwrap();
    assert!(matches!(agree_confined(&a, &one), Err(Error::Invalid(_))));
    // an ordinary peer passes
    let b = SecretKey::from_random_octets(&group, &[0x42; 16]).unwrap();
    agree_confined(&a, &b.public_key()).unwrap();
}

/// SSH group exchange (RFC 4419 3, RFC 8270 3) at the level of the group: the request sizes, the reply check, the choice of
/// a group from a list, and the validation of a group a server sent.
#[test]
fn group_exchange_rules() {
    use dh::gex;
    gex::check_request(2048, 3072, 8192).unwrap();
    gex::check_request(1024, 1024, 1024).unwrap();
    assert!(gex::check_request(2048, 1024, 8192).is_err());
    assert!(gex::check_request(2048, 9000, 8192).is_err());
    assert_eq!(gex::RECOMMENDED_MIN_BITS, 2048);
    assert_eq!(gex::RECOMMENDED_MAX_BITS, 8192);
    // a reply: the size of p in bits
    let g2048 = Group::safe_prime(&NamedGroup::Modp2048.prime_be(), &[2]).unwrap();
    gex::check_reply(&g2048, 2048, 8192).unwrap();
    gex::check_reply(&g2048, 1024, 2048).unwrap();
    assert!(gex::check_reply(&g2048, 3072, 8192).is_err());
    assert!(gex::check_reply(&g2048, 1024, 2047).is_err());
    // the server's choice: the smallest at least n, else the largest in range
    let sizes = [1024, 2048, 3072, 4096, 8192];
    assert_eq!(gex::select(&sizes, 1024, 2048, 8192), Some(1));
    assert_eq!(gex::select(&sizes, 1024, 2049, 8192), Some(2));
    assert_eq!(gex::select(&sizes, 1024, 1, 8192), Some(0));
    assert_eq!(
        gex::select(&sizes, 1024, 9000, 8192),
        Some(4),
        "none large enough: the largest"
    );
    assert_eq!(
        gex::select(&sizes, 2048, 1024, 4096),
        Some(1),
        "n below min: the least in range"
    );
    assert_eq!(gex::select(&sizes, 5000, 6000, 7000), None);
    assert_eq!(gex::select(&[], 1, 2, 3), None);
    // the client's check of what arrived: a safe prime passes, a RFC 5114 prime declared safe does not, and an even
    // or composite p does not
    g2048.validate_strong(8).unwrap();
    let r5114 = NamedGroup::Rfc5114_2048_256.group();
    assert!(
        Group::safe_prime(&r5114.p_be(), &[2])
            .unwrap()
            .validate_strong(8)
            .is_err()
    );
}

/// The policy hooks: the prime floor of `ffdh_min_prime_bits`, the algorithm switch, and the three constructors.
#[test]
fn policy_wrappers() {
    let small = NamedGroup::Oakley1024.group();
    let big = NamedGroup::Modp2048.group();
    let oct = vec![5; 256];
    assert!(
        SecretKey::from_random_octets_under_policy(
            &small,
            &oct[..small.exponent_len()],
            &Policy::PERMISSIVE
        )
        .is_ok()
    );
    assert!(matches!(
        SecretKey::from_random_octets_under_policy(
            &small,
            &oct[..small.exponent_len()],
            &Policy::FIPS
        )
        .unwrap_err(),
        Error::Policy(_)
    ));
    assert!(
        SecretKey::from_random_octets_under_policy(&big, &oct[..big.exponent_len()], &Policy::FIPS)
            .is_ok()
    );
    assert!(matches!(
        PublicKey::from_bytes_under_policy(&small, &[0; 128], &Policy::FIPS).unwrap_err(),
        Error::Policy(_)
    ));
    assert!(PublicKey::from_bytes_under_policy(&big, &[2; 256], &Policy::FIPS).is_ok());
    assert!(
        NamedGroup::Oakley768
            .check_under_policy(&Policy::FIPS)
            .is_err()
    );
    assert!(
        NamedGroup::Modp2048
            .check_under_policy(&Policy::FIPS)
            .is_ok()
    );
    assert!(matches!(
        NamedGroup::Modp8192.check_under_policy(&Policy::CNSA2),
        Err(Error::Policy(_))
    ));
    // the exponent sizes of RFC 3526 8 are available
    assert_eq!(
        NamedGroup::Modp2048.rfc3526_exponent_sizes(),
        Some((220, 320))
    );
    assert_eq!(NamedGroup::Rfc5114_2048_256.rfc3526_exponent_sizes(), None);
}

/// Two tiny groups against the definition computed with machine integers: `p = 23`, `q = 11`, `g = 4` (a safe prime) and
/// `p = 31`, `q = 5`, `g = 2` (a subgroup of cofactor 6, the shape of RFC 5114). Every candidate octet gives the private key
/// the rule of SP 800-56A 5.6.1.1.4 says (or is refused), every peer value `0..=p + 1` is accepted exactly when the rules say,
/// and every pair of keys agrees on `g^(xy)`.
#[test]
fn tiny_groups_agree_with_the_definition_exhaustively() {
    fn pow(b: u64, e: u64, p: u64) -> u64 {
        (0..e).fold(1, |acc, _| acc * b % p)
    }
    for (p, q, g) in [(23u64, 11u64, 4u64), (31, 5, 2)] {
        let group = Group::new(&[p as u8], &[g as u8], Some(&[q as u8])).unwrap();
        group.validate().unwrap();
        group.validate_strong(8).unwrap();
        let n = group.exponent_bits();
        assert_eq!(n, 64 - q.leading_zeros() as usize);
        assert_eq!(group.exponent_len(), 1);
        let small = group.has_small_subgroup();
        assert_eq!(small, p != 2 * q + 1);
        // the private keys: c is masked to n bits, c <= q - 2 (when q < 2^n) is accepted and x = c + 1
        let mut keys = Vec::new();
        for c in 0u16..=255 {
            let masked = u64::from(c) & ((1 << n) - 1);
            let want_ok = masked <= q - 2;
            match SecretKey::from_random_octets(&group, &[c as u8]) {
                Ok(k) => {
                    assert!(want_ok, "c {c}");
                    let x = masked + 1;
                    assert_eq!(k.public_key().as_bytes(), &[pow(g, x, p) as u8], "c {c}");
                    keys.push((x, k));
                }
                Err(e) => {
                    assert!(!want_ok, "c {c}");
                    assert!(matches!(e, Error::Invalid(_)));
                }
            }
        }
        assert_eq!(keys.len() as u64, 256 / (1 << n) * (q - 1));
        // every peer value: the length is one octet here, the range is open, the subgroup test is on for the small one
        for y in 0u64..=p + 1 {
            let want = 1 < y && y < p - 1 && (!small || pow(y, q, p) == 1);
            let got = PublicKey::from_bytes(&group, &[y as u8]);
            assert_eq!(got.is_ok(), want, "p {p} y {y}");
            // the closed interval of RFC 4419 and no subgroup test
            let closed = PeerCheck::new(PeerRange::Closed, true, false);
            assert_eq!(
                PublicKey::from_bytes_with(&group, &[y as u8], &closed).is_ok(),
                (1..p).contains(&y),
                "closed p {p} y {y}"
            );
        }
        // agreement: Z = g^(xy) for every pair of keys, in the one octet
        for (x, a) in &keys {
            for (y, b) in &keys {
                let pa = PublicKey::from_bytes(&group, a.public_key().as_bytes());
                let pb = PublicKey::from_bytes(&group, b.public_key().as_bytes());
                // a public value of g^x is 1 when x is a multiple of q: never here, x < q
                let (pa, pb) = (pa.unwrap(), pb.unwrap());
                let z = agree(a, &pb).unwrap();
                assert_eq!(z.as_bytes(), &[pow(g, x * y, p) as u8]);
                assert_eq!(z.as_bytes(), agree(b, &pa).unwrap().as_bytes());
            }
        }
    }
}

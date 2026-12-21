//! Tests written for the survivors of a `cargo mutants` run over `src/bignum.rs`, `src/mont.rs`, `src/rsa.rs` and
//! `src/ffdhe.rs`. Expected values come from a bit-at-a-time reference written here (no Montgomery form, no limb
//! tricks, nothing from the code under test), from arithmetic identities, and from the specification constants under
//! `tests/data`.
#![cfg(feature = "bignum")]
#![allow(clippy::many_single_char_names)] // number-theory notation

#[path = "common/public_key_support.rs"]
mod common;

use common::Rng;
use cryptokit::bignum::Uint;

/// A natural number as little-endian bits with no leading zero: the reference representation.
type Bits = Vec<bool>;

fn bits_of(be: &[u8]) -> Bits {
    let mut out: Bits = be
        .iter()
        .rev()
        .flat_map(|&b| (0..8).map(move |i| (b >> i) & 1 == 1))
        .collect();
    trim(&mut out);
    out
}

fn trim(v: &mut Bits) {
    while v.last() == Some(&false) {
        v.pop();
    }
}

fn be_of(v: &[bool]) -> Vec<u8> {
    let mut v = v.to_vec();
    trim(&mut v);
    v.chunks(8)
        .rev()
        .map(|c| {
            c.iter()
                .enumerate()
                .fold(0u8, |a, (i, &b)| a | (u8::from(b) << i))
        })
        .collect()
}

fn uint(v: &[bool]) -> Uint {
    Uint::from_be_bytes(&be_of(v)).unwrap()
}

fn ge(a: &[bool], b: &[bool]) -> bool {
    a.len() > b.len() || (a.len() == b.len() && a.iter().rev().ge(b.iter().rev()))
}

fn add(a: &[bool], b: &[bool]) -> Bits {
    let mut out = Vec::new();
    let mut carry = 0u8;
    for i in 0..=a.len().max(b.len()) {
        let s = u8::from(a.get(i) == Some(&true)) + u8::from(b.get(i) == Some(&true)) + carry;
        out.push(s & 1 == 1);
        carry = s >> 1;
    }
    trim(&mut out);
    out
}

/// `a - b` for `a >= b`.
fn sub(a: &[bool], b: &[bool]) -> Bits {
    let mut out = Vec::new();
    let mut borrow = 0i8;
    for (i, &x) in a.iter().enumerate() {
        let mut s = i8::from(x) - i8::from(b.get(i) == Some(&true)) - borrow;
        borrow = i8::from(s < 0);
        if s < 0 {
            s += 2;
        }
        out.push(s == 1);
    }
    assert_eq!(borrow, 0);
    trim(&mut out);
    out
}

/// `a * b mod m` for `a < m`, by double-and-add.
fn mul_mod(a: &[bool], b: &[bool], m: &[bool]) -> Bits {
    let reduce = |x: Bits| if ge(&x, m) { sub(&x, m) } else { x };
    let mut r = Vec::new();
    for &bit in b.iter().rev() {
        r = reduce(add(&r, &r));
        if bit {
            r = reduce(add(&r, a));
        }
    }
    r
}

/// `a ^ e mod m` for `a < m`, `m > 1`, by square-and-multiply.
fn pow_mod(a: &[bool], e: &[bool], m: &[bool]) -> Bits {
    let mut r = vec![true];
    for &bit in e.iter().rev() {
        r = mul_mod(&r.clone(), &r, m);
        if bit {
            r = mul_mod(&r, a, m);
        }
    }
    r
}

fn random(rng: &mut Rng, bits: usize) -> Bits {
    let mut v: Bits = (0..bits).map(|_| rng.next_u64() & 1 == 1).collect();
    if let Some(top) = v.last_mut() {
        *top = true;
    }
    v
}

fn all_ones(bits: usize) -> Bits {
    vec![true; bits]
}

/// Kills the mutants of `trim`, `Uint::is_zero`, `Uint::is_one`, `ge_wide` and `Uint::shr` that the older tests
/// only reach by hanging.
#[test]
fn predicates_and_shifts_match_the_bit_reference() {
    assert!(Uint::zero().is_zero());
    assert!(!Uint::one().is_zero());
    assert!(Uint::one().is_one());
    assert!(!Uint::zero().is_one());
    assert_eq!(Uint::from_be_bytes(&[1]).unwrap(), Uint::one());
    let mut rng = Rng(0x6d75_7461);
    for width in [1usize, 63, 64, 65, 127, 128, 130, 200, 321] {
        let v = random(&mut rng, width);
        let x = uint(&v);
        assert_eq!(x.to_be_bytes(), be_of(&v));
        for n in [0usize, 1, 7, 63, 64, 65, 127, 128, 129, 192, 320, 321, 400] {
            let right: Bits = v.iter().skip(n).copied().collect();
            assert_eq!(x.shr(n), uint(&right), "{width} >> {n}");
            let mut left = vec![false; n];
            left.extend_from_slice(&v);
            assert_eq!(x.shl(n).unwrap(), uint(&left), "{width} << {n}");
        }
    }
}

/// Kills `Uint::divrem`'s `<` mutants (equal operands must give quotient one, remainder zero) and the long
/// division's shift, comparison and subtraction mutants.
#[test]
fn division_agrees_with_the_bit_reference() {
    let mut rng = Rng(0x6469_7672);
    let check = |x: &Bits, d: &Bits| {
        let (q, r) = uint(x).divrem(&uint(d)).unwrap();
        let q = bits_of(&q.to_be_bytes());
        let r = bits_of(&r.to_be_bytes());
        assert!(!ge(&r, d), "remainder not below the divisor");
        // q * d, by shift-and-add.
        let mut product = Vec::new();
        for (i, &bit) in q.iter().enumerate() {
            if bit {
                let mut shifted = vec![false; i];
                shifted.extend_from_slice(d);
                product = add(&product, &shifted);
            }
        }
        assert_eq!(add(&product, &r), *x);
    };
    for dw in [1usize, 2, 64, 65, 128, 129, 192] {
        let d = random(&mut rng, dw);
        check(&d, &d);
        check(&Vec::new(), &d);
        check(&sub(&d, &[true]), &d);
        check(&add(&d, &[true]), &d);
        check(&add(&d, &d), &d);
        for xw in [dw + 1, dw + 63, dw + 64, dw + 200] {
            check(&random(&mut rng, xw), &d);
            check(&all_ones(xw), &d);
        }
        check(&random(&mut rng, 400), &all_ones(dw));
    }
}

/// Kills `Uint::mod_inverse`'s `m.bits() < 2` changed to `<= 2`: two and three are valid moduli.
#[test]
fn the_smallest_moduli_have_inverses() {
    let two = Uint::from_u64(2);
    let three = Uint::from_u64(3);
    assert_eq!(Uint::one().mod_inverse(&two).unwrap(), Uint::one());
    assert_eq!(two.mod_inverse(&three).unwrap(), two);
    assert_eq!(three.mod_inverse(&two).unwrap(), Uint::one());
    assert!(Uint::one().mod_inverse(&Uint::one()).is_err());
    assert!(Uint::one().mod_inverse(&Uint::zero()).is_err());
}

/// Odd moduli of one to several limbs, including the shapes that force the carry out of the top limb.
fn moduli(rng: &mut Rng) -> Vec<Bits> {
    let mut out = vec![bits_of(&[3]), bits_of(&[5]), bits_of(&[0xff, 0xf1])];
    for width in [33usize, 63, 64, 65, 128, 129, 192, 256, 320, 448, 512] {
        let mut m = random(rng, width);
        m[0] = true;
        out.push(m);
        out.push(all_ones(width));
    }
    // 2^(64k-1) + 1: just above half of R.
    for width in [64usize, 192] {
        let mut m = vec![false; width];
        m[0] = true;
        m[width - 1] = true;
        out.push(m);
    }
    out
}

/// Kills the exponent-window digit mutants of `Uint::mod_exp` and every wrong Montgomery product, square, table
/// entry or conversion in the shared core, for the public and the secret path.
#[test]
fn both_exponentiations_agree_with_the_bit_reference() {
    let mut rng = Rng(0x6d6f_6478);
    for m in moduli(&mut rng) {
        let w = m.len();
        let um = uint(&m);
        let below = sub(&m, &[true]);
        let mut bases = vec![Vec::new(), vec![true], below];
        bases.push(random(&mut rng, w - 1));
        bases.push(all_ones(w - 1));
        // The reference costs the cube of the width: the wide moduli keep the last two bases only.
        if w > 130 {
            bases.drain(..3);
        }
        let mut exps = vec![Vec::new(), vec![true], bits_of(&[2]), bits_of(&[1, 0, 1])];
        for ew in [31usize, 32, 33, 40, 64, 65, 130] {
            if ew <= w {
                exps.push(random(&mut rng, ew));
                exps.push(all_ones(ew));
            }
        }
        for a in &bases {
            if ge(a, &m) {
                continue;
            }
            for e in &exps {
                let want = uint(&pow_mod(a, e, &m));
                let (ua, ue) = (uint(a), uint(e));
                assert_eq!(ua.mod_exp(&ue, &um).unwrap(), want, "public, {w} bits");
                if e.len() <= w {
                    assert_eq!(
                        ua.mod_exp_secret(&ue, &um).unwrap(),
                        want,
                        "secret, {w} bits"
                    );
                }
            }
        }
        // One exponent as wide as the modulus (up to 256 bits), and an unreduced base on the public path.
        let e = random(&mut rng, w.min(256));
        let a = random(&mut rng, w - 1);
        let want = uint(&pow_mod(&a, &e, &m));
        assert_eq!(uint(&a).mod_exp(&uint(&e), &um).unwrap(), want);
        assert_eq!(uint(&a).mod_exp_secret(&uint(&e), &um).unwrap(), want);
        let wide = add(&a, &add(&m, &m));
        assert_eq!(uint(&wide).mod_exp(&uint(&e), &um).unwrap(), want);
    }
}

/// A test key without a prime search (a broken multiplication would search for ever): `n` is the product of the
/// Mersenne primes `2^521 - 1` and `2^607 - 1`, 1128 bits in 141 octets. Big-endian `(n, e, d)`.
#[cfg(feature = "rsa")]
fn mersenne_key() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let p = all_ones(521);
    let q = all_ones(607);
    let phi = uint(&sub(&p, &[true]))
        .mul(&uint(&sub(&q, &[true])))
        .unwrap();
    let e = Uint::from_u64(65537);
    let d = e.mod_inverse(&phi).unwrap();
    let n = uint(&p).mul(&uint(&q)).unwrap();
    (n.to_be_bytes(), e.to_be_bytes(), d.to_be_bytes())
}

/// Kills the mutants of `emsa_pkcs1_v15_raw` and of `RsaPublicKey::verify_pkcs1_v15_raw`. The block is the
/// EMSA-PKCS1-v1_5 layout of RFC 8017 section 9.2 with the data in place of `T`: `00 01 PS 00 data`, `PS` all `ff`
/// and at least eight octets (RFC 2246 section 4.7 signs without a `DigestInfo`). The signature is opened with the
/// bit-at-a-time reference, not with the crate.
#[cfg(feature = "rsa")]
#[test]
fn the_block_without_a_digest_info_is_exact() {
    use cryptokit::error::Error;
    use cryptokit::rsa::RsaPrivateKey;

    let (n_be, e_be, d_be) = mersenne_key();
    let private = RsaPrivateKey::from_be_bytes(&n_be, &e_be, &d_be).unwrap();
    let public = private.public_key();
    let k = public.modulus_len();
    assert_eq!(k, 141);
    let n = bits_of(&n_be);
    let e = bits_of(&e_be);
    let mut rng = Rng(0x0072_6178);
    for len in [0usize, 1, 36, k - 11] {
        let data = rng.bytes(len);
        let sig = private.sign_pkcs1_v15_raw(&data).unwrap();
        assert_eq!(sig.len(), k);
        let opened = be_of(&pow_mod(&bits_of(&sig), &e, &n));
        let mut want = vec![1u8];
        want.resize(k - len - 2, 0xff);
        want.push(0);
        want.extend_from_slice(&data);
        assert_eq!(
            opened, want,
            "data of {len} octets (the leading zero trimmed)"
        );
        public.verify_pkcs1_v15_raw(&data, &sig).unwrap();
        let mut other = data.clone();
        other.push(0);
        if other.len() <= k - 11 {
            assert!(public.verify_pkcs1_v15_raw(&other, &sig).is_err());
        }
        let mut bad = sig.clone();
        bad[k - 1] ^= 1;
        assert!(public.verify_pkcs1_v15_raw(&data, &bad).is_err());
        assert!(public.verify_pkcs1_v15_raw(&data, &sig[1..]).is_err());
    }
    // Block type 2 with the same data: a valid private-key operation, not this encoding.
    let data = rng.bytes(36);
    let mut em = vec![0u8, 2];
    em.resize(k - data.len() - 1, 0xff);
    em.push(0);
    em.extend_from_slice(&data);
    let sig = uint(&bits_of(&em))
        .mod_exp(&uint(&bits_of(&d_be)), &uint(&n))
        .unwrap()
        .to_be_bytes_padded(k)
        .unwrap();
    assert!(public.verify_pkcs1_v15_raw(&data, &sig).is_err());
    // Ten or fewer octets short of the modulus leaves fewer than eight `ff` octets: refused, both ways.
    let long = rng.bytes(k - 10);
    assert!(matches!(
        private.sign_pkcs1_v15_raw(&long),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        public.verify_pkcs1_v15_raw(&long, &sig),
        Err(Error::Unsupported(_))
    ));
}

/// Kills the `|` to `^` mutants of the header and separator checks in `decrypt_pkcs1_v15` and
/// `decrypt_pkcs1_v15_fixed`, and `||` to `&&` in the length check of the latter. RFC 8017 section 7.2.2 wants
/// `00 02 PS 00 M`; each bad block below has two or three wrong octets chosen so that an exclusive or of the
/// differences is zero.
#[cfg(feature = "rsa")]
#[test]
fn decryption_checks_each_header_and_separator_octet() {
    use cryptokit::rsa::RsaPrivateKey;

    let (n_be, e_be, d_be) = mersenne_key();
    let private = RsaPrivateKey::from_be_bytes(&n_be, &e_be, &d_be).unwrap();
    let k = private.public_key().modulus_len();
    let n = bits_of(&n_be);
    let e = bits_of(&e_be);
    let msg = *b"the message";
    let fallback = [0xeeu8; 11];
    let encrypt = |first: u8, second: u8, separator: u8| {
        let mut em = vec![first, second];
        em.resize(k - msg.len() - 1, 0x55);
        em.push(separator);
        em.extend_from_slice(&msg);
        let mut c = be_of(&pow_mod(&bits_of(&em), &e, &n));
        while c.len() < k {
            c.insert(0, 0);
        }
        c
    };
    let good = encrypt(0, 2, 0);
    assert_eq!(private.decrypt_pkcs1_v15(&good).unwrap(), msg);
    assert_eq!(private.decrypt_pkcs1_v15_fixed(&good, &fallback), msg);
    for (first, second, separator) in [(1u8, 3u8, 0u8), (0, 3, 1), (1, 2, 1), (0, 0, 2)] {
        let c = encrypt(first, second, separator);
        assert_eq!(
            private.decrypt_pkcs1_v15_fixed(&c, &fallback),
            fallback,
            "{first:02x} {second:02x} .. {separator:02x}"
        );
        // The scanning form takes the first zero octet as the separator, so only the header can refuse here.
        if separator == 0 {
            assert!(private.decrypt_pkcs1_v15(&c).is_err());
        }
    }
    // A ciphertext of the wrong length is refused even when it is the same integer.
    let mut long = vec![0u8];
    long.extend_from_slice(&good);
    assert_eq!(private.decrypt_pkcs1_v15_fixed(&long, &fallback), fallback);
    // A fallback too long for any message of this modulus is returned unchanged, whatever the block says.
    let too_long = vec![0xeeu8; k - 10];
    let mut em = vec![0u8, 2];
    em.resize(9, 0x55);
    em.push(0);
    em.resize(k, 0x66);
    let c = uint(&bits_of(&em))
        .mod_exp(&uint(&e), &uint(&n))
        .unwrap()
        .to_be_bytes_padded(k)
        .unwrap();
    assert_eq!(private.decrypt_pkcs1_v15_fixed(&c, &too_long), too_long);
}

/// Kills `<` to `<=` in `mgf1`: RFC 8017 appendix B.2.1 hashes exactly `ceil(maskLen / hLen)` counter blocks, and the
/// caller's hasher sees every one. With SHA-1 and the 141-octet modulus the `DB`
/// is 120 octets, six whole blocks.
#[cfg(all(feature = "rsa", feature = "sha1"))]
#[test]
fn mgf1_hashes_no_block_beyond_the_mask() {
    use core::cell::Cell;
    use cryptokit::rsa::{HashAlg, RsaHasher, RsaPrivateKey};

    struct Counting(Cell<usize>);
    impl RsaHasher for Counting {
        fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
            assert_eq!(alg, HashAlg::Sha1);
            self.0.set(self.0.get() + 1);
            common::sha1(&parts.concat())
        }
    }

    let (n, e, d) = mersenne_key();
    let private = RsaPrivateKey::from_be_bytes(&n, &e, &d).unwrap();
    assert_eq!(private.public_key().modulus_bits(), 1128);
    let digest = common::sha1(b"message");
    let hasher = Counting(Cell::new(0));
    let alg = HashAlg::Sha1;
    let sig = private
        .sign_pss(&hasher, alg, alg, &digest, &[7u8; 20])
        .unwrap();
    // H, then six mask blocks.
    assert_eq!(hasher.0.replace(0), 7);
    private
        .public_key()
        .verify_pss(&hasher, alg, alg, 20, &digest, &sig)
        .unwrap();
    // Six mask blocks, then H'.
    assert_eq!(hasher.0.get(), 7);
}

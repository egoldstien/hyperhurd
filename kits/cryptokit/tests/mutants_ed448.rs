//! Boundaries of what `ed448::verify` accepts that the vector suites do not pin one at a time: the range of `S`, the
//! canonical form of both point encodings, and the context (RFC 8032 sections 5.2.3, 5.2.7 and 5.2). Each refusal is
//! named, so a check that is removed or moved by one shows as a different error. The tests that need curve points
//! (small and mixed order, decoding against the curve equation) are unit tests in `src/ed448.rs`.
#![cfg(all(feature = "ed448", feature = "bignum"))]

use cryptokit::Error;
use cryptokit::bignum::Uint;
use cryptokit::ed448::{SecretKey, verify, verify_with_context};

const SEED: [u8; 57] = [11; 57];
const MESSAGE: &[u8] = b"message";

const S_RANGE: Result<(), Error> = Err(Error::Invalid(
    "Ed448 signature S is not below the group order",
));
const EQUATION: Result<(), Error> = Err(Error::Invalid("Ed448 signature does not verify"));
const KEY_ENCODING: Result<(), Error> = Err(Error::Invalid("Ed448 public key encoding"));
const R_ENCODING: Result<(), Error> = Err(Error::Invalid("Ed448 signature R encoding"));
const SMALL_ORDER: Result<(), Error> = Err(Error::Invalid("Ed448 public key of small order"));
const CONTEXT: Result<(), Error> = Err(Error::Invalid("Ed448 context longer than 255 octets"));

/// `L = 2^446 - 0x8335dc16...` (RFC 7748 section 4.2), big-endian, 57 octets.
fn order() -> Uint {
    let tail = Uint::from_be_bytes(&[
        0x83, 0x35, 0xdc, 0x16, 0x3b, 0xb1, 0x24, 0xb6, 0x51, 0x29, 0xc9, 0x6f, 0xde, 0x93, 0x3d,
        0x8d, 0x72, 0x3a, 0x70, 0xaa, 0xdc, 0x87, 0x3d, 0x6d, 0x54, 0xa7, 0xbb, 0x0d,
    ])
    .unwrap();
    Uint::one().shl(446).unwrap().sub(&tail).unwrap()
}

/// The 57 little-endian octets of an integer below `2^456`.
fn le(n: &Uint) -> [u8; 57] {
    let mut out: [u8; 57] = n.to_be_bytes_padded(57).unwrap().try_into().unwrap();
    out.reverse();
    out
}

fn integer(le: &[u8]) -> Uint {
    let mut be = le.to_vec();
    be.reverse();
    Uint::from_be_bytes(&be).unwrap()
}

fn signature(r: [u8; 57], s: [u8; 57]) -> [u8; 114] {
    let mut out = [0; 114];
    out[..57].copy_from_slice(&r);
    out[57..].copy_from_slice(&s);
    out
}

/// `y = p + c` for `p = 2^448 - 2^224 - 1` and a small `c`: a 455-bit `y` that is not below `p`.
fn not_below_p(c: u8, sign: u8) -> [u8; 57] {
    let p = Uint::one()
        .shl(448)
        .unwrap()
        .sub(&Uint::one().shl(224).unwrap())
        .unwrap()
        .sub(&Uint::one())
        .unwrap();
    let mut out = le(&p.add(&Uint::from_u64(u64::from(c))).unwrap());
    out[56] |= sign << 7;
    out
}

#[test]
fn s_is_refused_from_the_group_order_up_and_not_below_it() {
    let key = SecretKey::from_seed(SEED);
    let public = key.public_key();
    let good = key.sign(MESSAGE);
    let r: [u8; 57] = good[..57].try_into().unwrap();
    let check = |s| verify(&public, MESSAGE, &signature(r, s));

    let l = order();
    let one = Uint::one();
    assert_eq!(check(le(&l)), S_RANGE, "S = L");
    assert_eq!(check(le(&l.add(&one).unwrap())), S_RANGE, "S = L + 1");
    assert_eq!(check([0xff; 57]), S_RANGE, "S = 2^456 - 1");
    let mut octet_56 = [0; 57];
    octet_56[56] = 1;
    assert_eq!(check(octet_56), S_RANGE, "S = 2^448");
    let mut bit_446 = [0; 57];
    bit_446[55] = 0x40;
    assert_eq!(check(bit_446), S_RANGE, "S = 2^446");
    // Below L, so the range check passes and only the equation refuses it.
    assert_eq!(check(le(&l.sub(&one).unwrap())), EQUATION, "S = L - 1");
    assert_eq!(check([0; 57]), EQUATION, "S = 0");
    // The same residue as a good S.
    let high = integer(&good[57..]).add(&l).unwrap();
    assert_eq!(check(le(&high)), S_RANGE, "S + L");
}

#[test]
fn a_y_coordinate_not_below_p_is_refused_in_a_key_and_in_r() {
    let key = SecretKey::from_seed(SEED);
    let public = key.public_key();
    let good = key.sign(MESSAGE);
    let s: [u8; 57] = good[57..].try_into().unwrap();
    for c in 0..8 {
        for sign in [0, 1] {
            let bad = not_below_p(c, sign);
            assert_eq!(verify(&bad, MESSAGE, &good), KEY_ENCODING, "p + {c}");
            assert_eq!(
                verify(&public, MESSAGE, &signature(bad, s)),
                R_ENCODING,
                "p + {c}"
            );
        }
    }
}

/// Bits 448 to 454 belong to `y`: any of them set makes `y` at least `2^448`, which is not below `p`.
#[test]
fn the_spare_bits_of_the_last_octet_are_refused() {
    let key = SecretKey::from_seed(SEED);
    let public = key.public_key();
    let good = key.sign(MESSAGE);
    let s: [u8; 57] = good[57..].try_into().unwrap();
    for bit in 0..7 {
        let mut bad_key = public;
        bad_key[56] |= 1 << bit;
        assert_eq!(verify(&bad_key, MESSAGE, &good), KEY_ENCODING, "bit {bit}");
        let mut bad_r: [u8; 57] = good[..57].try_into().unwrap();
        bad_r[56] |= 1 << bit;
        assert_eq!(
            verify(&public, MESSAGE, &signature(bad_r, s)),
            R_ENCODING,
            "bit {bit}"
        );
    }
}

/// `(0, 1)` and `(0, -1)`, the two points with `x = 0`.
fn zero_x() -> [[u8; 57]; 2] {
    let mut one = [0; 57];
    one[0] = 1;
    let mut minus_one = [0xff; 57];
    minus_one[0] = 0xfe;
    minus_one[28] = 0xfe;
    minus_one[56] = 0;
    [one, minus_one]
}

#[test]
fn x_zero_with_the_sign_bit_set_is_refused() {
    let public = SecretKey::from_seed(SEED).public_key();
    for mut encoding in zero_x() {
        // Canonical, it decodes: as a key it is refused for its order.
        assert_eq!(verify(&encoding, MESSAGE, &[0; 114]), SMALL_ORDER);
        encoding[56] |= 0x80;
        assert_eq!(verify(&encoding, MESSAGE, &[0; 114]), KEY_ENCODING);
        assert_eq!(
            verify(&public, MESSAGE, &signature(encoding, [0; 57])),
            R_ENCODING
        );
    }
}

/// With `R` the identity, `S = k a` satisfies the equation, so the canonical encoding verifies; the other encodings
/// of the same point are refused although `k` is computed over the octets sent.
#[test]
fn a_non_canonical_r_is_refused_although_it_would_satisfy_the_equation() {
    let public = SecretKey::from_seed(SEED).public_key();
    let h = cryptokit::sha3::shake256;
    let mut digest = [0u8; 114];
    h(&SEED, &mut digest);
    let mut a = digest[..57].to_vec();
    a[0] &= 0xfc;
    a[56] = 0;
    a[55] |= 0x80;
    let a = integer(&a);

    let signed = |r: [u8; 57]| {
        let mut input = b"SigEd448".to_vec();
        input.extend([0, 0]);
        input.extend(r);
        input.extend(public);
        input.extend(MESSAGE);
        let mut out = [0u8; 114];
        h(&input, &mut out);
        let k = integer(&out).rem(&order()).unwrap();
        signature(r, le(&k.mul(&a).unwrap().rem(&order()).unwrap()))
    };

    let identity = zero_x()[0];
    assert_eq!(verify(&public, MESSAGE, &signed(identity)), Ok(()));
    let mut with_sign = identity;
    with_sign[56] |= 0x80;
    for other in [with_sign, not_below_p(1, 0), not_below_p(1, 1)] {
        assert_eq!(verify(&public, MESSAGE, &signed(other)), R_ENCODING);
    }
}

#[test]
fn the_context_is_part_of_what_is_signed_and_is_bounded() {
    let key = SecretKey::from_seed(SEED);
    let public = key.public_key();
    let long = [7u8; 255];
    let signature = key.sign_with_context(&long, MESSAGE).unwrap();
    assert_eq!(
        verify_with_context(&public, &long, MESSAGE, &signature),
        Ok(())
    );
    assert_eq!(verify(&public, MESSAGE, &signature), EQUATION);
    assert_eq!(
        verify_with_context(&public, &long[..254], MESSAGE, &signature),
        EQUATION
    );
    assert_eq!(
        verify_with_context(&public, &[7u8; 256], MESSAGE, &signature),
        CONTEXT
    );
    assert_eq!(
        key.sign_with_context(&[7u8; 256], MESSAGE),
        Err(Error::Invalid("Ed448 context longer than 255 octets"))
    );
    // an empty context is the default
    assert_eq!(
        key.sign_with_context(&[], MESSAGE).unwrap(),
        key.sign(MESSAGE)
    );
    // the context is not simply prepended to the message
    let other = key.sign_with_context(b"ab", b"c").unwrap();
    assert_ne!(other, key.sign_with_context(b"a", b"bc").unwrap());
    assert_ne!(other, key.sign(b"abc"));
}

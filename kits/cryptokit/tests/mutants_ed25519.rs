//! Boundaries of what `ed25519::verify` accepts that the vector suites do not pin one at a time: the range of `S`
//! and the canonical form of both point encodings (RFC 8032 sections 5.1.3 and 5.1.7). Each refusal is named, so a
//! check that is removed or moved by one shows as a different error. The tests that need curve points (small and
//! mixed order, decoding against the curve equation) are unit tests in `src/ed25519.rs`.
#![cfg(all(feature = "ed25519", feature = "bignum"))]

use cryptokit::Error;
use cryptokit::bignum::Uint;
use cryptokit::ed25519::{SecretKey, verify};
use cryptokit::hash::Hash;
use cryptokit::sha2::Sha512;

const SEED: [u8; 32] = [11; 32];
const MESSAGE: &[u8] = b"message";

const S_RANGE: Result<(), Error> = Err(Error::Invalid(
    "Ed25519 signature S is not below the group order",
));
const EQUATION: Result<(), Error> = Err(Error::Invalid("Ed25519 signature does not verify"));
const KEY_ENCODING: Result<(), Error> = Err(Error::Invalid("Ed25519 public key encoding"));
const R_ENCODING: Result<(), Error> = Err(Error::Invalid("Ed25519 signature R encoding"));
const SMALL_ORDER: Result<(), Error> = Err(Error::Invalid("Ed25519 public key of small order"));

/// `L = 2^252 + 27742317777372353535851937790883648493` (RFC 8032 section 5.1), big-endian.
const L: [u8; 32] = [
    0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c,
    0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed,
];

fn order() -> Uint {
    Uint::from_be_bytes(&L).unwrap()
}

/// The 32 little-endian octets of an integer below `2^256`.
fn le(n: &Uint) -> [u8; 32] {
    let mut out: [u8; 32] = n.to_be_bytes_padded(32).unwrap().try_into().unwrap();
    out.reverse();
    out
}

fn integer(le: &[u8]) -> Uint {
    let mut be = le.to_vec();
    be.reverse();
    Uint::from_be_bytes(&be).unwrap()
}

fn signature(r: [u8; 32], s: [u8; 32]) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s);
    out
}

/// `y = p + c` for `p = 2^255 - 19` and `c < 19`, with the sign bit given: every `y` that fits and is not below `p`.
fn not_below_p(c: u8, sign: u8) -> [u8; 32] {
    let mut out = [0xff; 32];
    out[0] = 0xed + c;
    out[31] = 0x7f | (sign << 7);
    out
}

#[test]
fn s_is_refused_from_the_group_order_up_and_not_below_it() {
    let key = SecretKey::from_seed(SEED);
    let public = key.public_key();
    let good = key.sign(MESSAGE);
    let r: [u8; 32] = good[..32].try_into().unwrap();
    let check = |s| verify(&public, MESSAGE, &signature(r, s));

    let l = order();
    let one = Uint::one();
    assert_eq!(check(le(&l)), S_RANGE, "S = L");
    assert_eq!(check(le(&l.add(&one).unwrap())), S_RANGE, "S = L + 1");
    assert_eq!(check([0xff; 32]), S_RANGE, "S = 2^256 - 1");
    // Below L, so the range check passes and only the equation refuses it.
    assert_eq!(check(le(&l.sub(&one).unwrap())), EQUATION, "S = L - 1");
    assert_eq!(check([0; 32]), EQUATION, "S = 0");
    // The same residue as a good S.
    let high = integer(&good[32..]).add(&l).unwrap();
    assert_eq!(check(le(&high)), S_RANGE, "S + L");
}

#[test]
fn a_y_coordinate_not_below_p_is_refused_in_a_key_and_in_r() {
    let key = SecretKey::from_seed(SEED);
    let public = key.public_key();
    let good = key.sign(MESSAGE);
    let s: [u8; 32] = good[32..].try_into().unwrap();
    for c in 0..19 {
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

/// `(0, 1)` and `(0, -1)`, the two points with `x = 0`.
fn zero_x() -> [[u8; 32]; 2] {
    let mut one = [0; 32];
    one[0] = 1;
    let mut minus_one = not_below_p(0, 0);
    minus_one[0] -= 1;
    [one, minus_one]
}

#[test]
fn x_zero_with_the_sign_bit_set_is_refused() {
    let public = SecretKey::from_seed(SEED).public_key();
    for mut encoding in zero_x() {
        // Canonical, it decodes: as a key it is refused for its order.
        assert_eq!(verify(&encoding, MESSAGE, &[0; 64]), SMALL_ORDER);
        encoding[31] |= 0x80;
        assert_eq!(verify(&encoding, MESSAGE, &[0; 64]), KEY_ENCODING);
        assert_eq!(
            verify(&public, MESSAGE, &signature(encoding, [0; 32])),
            R_ENCODING
        );
    }
}

/// With `R` the identity, `S = k a` satisfies the equation. So the canonical encoding verifies, and each other
/// encoding of the same point would too if the decoder let it through, since `k` is computed over the octets sent.
#[test]
fn a_non_canonical_r_is_refused_although_it_would_satisfy_the_equation() {
    let public = SecretKey::from_seed(SEED).public_key();
    let mut h = Sha512::new();
    h.update(&SEED);
    let mut a = h.finalize().as_bytes()[..32].to_vec();
    a[0] &= 0xf8;
    a[31] &= 0x7f;
    a[31] |= 0x40;
    let a = integer(&a);

    let signed = |r: [u8; 32]| {
        let mut h = Sha512::new();
        h.update(&r);
        h.update(&public);
        h.update(MESSAGE);
        let k = integer(h.finalize().as_bytes()).rem(&order()).unwrap();
        signature(r, le(&k.mul(&a).unwrap().rem(&order()).unwrap()))
    };

    let identity = zero_x()[0];
    assert_eq!(verify(&public, MESSAGE, &signed(identity)), Ok(()));
    let mut with_sign = identity;
    with_sign[31] |= 0x80;
    for other in [with_sign, not_below_p(1, 0), not_below_p(1, 1)] {
        assert_eq!(verify(&public, MESSAGE, &signed(other)), R_ENCODING);
    }
}

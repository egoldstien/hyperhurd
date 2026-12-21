//! cSHAKE, KMAC and TupleHash (SP 800-185). The Wycheproof KMAC files are in `tests/wycheproof_kdf.rs`.
//!
//! No NIST sample value for cSHAKE with a customization string or for TupleHash is served by the reference readers, so
//! those are checked against the definitions of sections 2.3, 3.3, 4.3 and 5.3 composed here from the public SHAKE and
//! `bytepad` written out again: a slip in the module's reading is caught, a misreading shared with this file is not
//! (`docs/vectors.md`).

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::too_many_lines
)]

use crate::util::{hex, pattern};
use cryptokit::cshake::{
    CShake128, CShake256, Kmac128, Kmac256, TupleHash128, TupleHash256, cshake128, cshake256,
    kmac_kdf128, kmac_kdf256, kmac128, kmac256, tuple_hash128, tuple_hash256,
};
use cryptokit::sha3::{shake128, shake256};

fn left_encode(x: usize) -> Vec<u8> {
    let be = x.to_be_bytes();
    let n = be.iter().position(|&b| b != 0).map_or(1, |p| be.len() - p);
    let mut v = vec![u8::try_from(n).unwrap()];
    v.extend_from_slice(&be[be.len() - n..]);
    v
}

fn right_encode(x: usize) -> Vec<u8> {
    let mut v = left_encode(x);
    let n = v.remove(0);
    v.push(n);
    v
}

fn encode_string(s: &[u8]) -> Vec<u8> {
    [left_encode(s.len() * 8), s.to_vec()].concat()
}

fn bytepad(x: &[u8], w: usize) -> Vec<u8> {
    let mut z = [left_encode(w), x.to_vec()].concat();
    while z.len() % w != 0 {
        z.push(0);
    }
    z
}

pub fn all() {
    empty_name_and_customization_is_shake();
    encodings();
    kmac_follows_its_definition();
    tuple_hash_follows_its_definition();
    cshake_properties();
}

fn empty_name_and_customization_is_shake() {
    let data = pattern(500);
    for len in [0usize, 1, 32, 168, 169, 400] {
        let (mut a, mut b) = (vec![0u8; len], vec![0u8; len]);
        cshake128(&data, b"", b"", &mut a);
        shake128(&data, &mut b);
        assert_eq!(a, b, "128 {len}");
        cshake256(&data, b"", b"", &mut a);
        shake256(&data, &mut b);
        assert_eq!(a, b, "256 {len}");
    }
}

fn encodings() {
    // the examples of section 2.3.1 and 2.3.2
    assert_eq!(right_encode(0), [0x00, 0x01]);
    assert_eq!(left_encode(0), [0x01, 0x00]);
    assert_eq!(encode_string(b""), [0x01, 0x00]);
    assert_eq!(bytepad(&encode_string(b""), 4), [0x01, 0x04, 0x01, 0x00]);
}

/// `KMAC (K, X, L, S) = cSHAKE (bytepad (encode_string (K), rate) || X || right_encode (L), L, "KMAC", S)`.
fn kmac_follows_its_definition() {
    let key = pattern(32);
    let data = pattern(200);
    for (custom, len) in [
        (&b""[..], 32usize),
        (b"My Tagged Application", 64),
        (b"", 1),
        (b"c", 200),
    ] {
        let new_x = [
            bytepad(&encode_string(&key), 168),
            data.clone(),
            right_encode(len * 8),
        ]
        .concat();
        let (mut want, mut got) = (vec![0u8; len], vec![0u8; len]);
        cshake128(&new_x, b"KMAC", custom, &mut want);
        kmac128(&key, &data, custom, &mut got);
        assert_eq!(got, want, "KMAC128 {len}");
        let new_x = [
            bytepad(&encode_string(&key), 136),
            data.clone(),
            right_encode(len * 8),
        ]
        .concat();
        cshake256(&new_x, b"KMAC", custom, &mut want);
        kmac256(&key, &data, custom, &mut got);
        assert_eq!(got, want, "KMAC256 {len}");
        // the KDF of SP 800-108 4.4 is KMAC with the label as the customization string
        let mut kdf = vec![0u8; len];
        kmac_kdf256(&key, &data, custom, &mut kdf);
        assert_eq!(kdf, got);
        kmac_kdf128(&key, &data, custom, &mut kdf);
        let mut k128 = vec![0u8; len];
        kmac128(&key, &data, custom, &mut k128);
        assert_eq!(kdf, k128);
    }
    // KMACXOF encodes 0, so the XOF output is a prefix of any longer one and differs from KMAC
    let (mut short, mut long, mut mac) = ([0u8; 16], [0u8; 40], [0u8; 16]);
    let mut m = Kmac128::new(&key, b"");
    m.update(&data);
    m.finalize_xof_into(&mut short);
    let mut m = Kmac128::new(&key, b"");
    m.update(&data);
    m.finalize_xof_into(&mut long);
    assert_eq!(short, long[..16]);
    kmac128(&key, &data, b"", &mut mac);
    assert_ne!(short, mac);
    let new_x = [
        bytepad(&encode_string(&key), 168),
        data.clone(),
        right_encode(0),
    ]
    .concat();
    let mut want = [0u8; 40];
    cshake128(&new_x, b"KMAC", b"", &mut want);
    assert_eq!(want, long);
    // KMAC depends on the requested length: the 16-octet tag is not the prefix of the 32-octet one
    let mut a = [0u8; 16];
    let mut b = [0u8; 32];
    kmac256(&key, &data, b"", &mut a);
    kmac256(&key, &data, b"", &mut b);
    assert_ne!(a, b[..16]);
    // verify: right tag, wrong tag, wrong length, empty
    let mut m = Kmac256::new(&key, b"");
    m.update(&data);
    assert!(m.clone().verify(&b));
    let mut bad = b;
    bad[31] ^= 1;
    assert!(!m.clone().verify(&bad));
    assert!(!m.clone().verify(&b[..31]));
    assert!(!m.verify(&[]));
    // streaming equals one-shot, and a zero-length output is the empty string
    let mut m = Kmac256::new(&key, b"");
    for c in data.chunks(7) {
        m.update(c);
    }
    let mut s = [0u8; 32];
    m.finalize_into(&mut s);
    assert_eq!(s, b);
    Kmac256::new(&key, b"").finalize_into(&mut []);
    // an empty key is a key (SP 800-185 4.2 says any length, including zero)
    let mut z = [0u8; 16];
    kmac128(b"", b"", b"", &mut z);
    assert_ne!(hex(&z), hex(&[0u8; 16]));
}

fn tuple_hash_follows_its_definition() {
    let tuple: [&[u8]; 3] = [b"", &[1, 2, 3], &[0xAB; 200]];
    for custom in [&b""[..], b"My Tuple App"] {
        let z: Vec<u8> = tuple.iter().flat_map(|e| encode_string(e)).collect();
        for len in [32usize, 64, 5] {
            let new_x = [z.clone(), right_encode(len * 8)].concat();
            let (mut want, mut got) = (vec![0u8; len], vec![0u8; len]);
            cshake128(&new_x, b"TupleHash", custom, &mut want);
            tuple_hash128(&tuple, custom, &mut got);
            assert_eq!(got, want, "TupleHash128 {len}");
            cshake256(&new_x, b"TupleHash", custom, &mut want);
            tuple_hash256(&tuple, custom, &mut got);
            assert_eq!(got, want, "TupleHash256 {len}");
        }
        let mut h = TupleHash256::new(custom);
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        for e in tuple {
            h.push(e);
        }
        h.finalize_xof_into(&mut a);
        let new_x = [z.clone(), right_encode(0)].concat();
        cshake256(&new_x, b"TupleHash", custom, &mut b);
        assert_eq!(a, b, "TupleHashXOF256");
    }
    // the tuples ("abc", "d") and ("ab", "cd") differ, as does the empty tuple from one empty string
    let (mut x, mut y, mut e0, mut e1) = ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
    tuple_hash128(&[b"abc", b"d"], b"", &mut x);
    tuple_hash128(&[b"ab", b"cd"], b"", &mut y);
    assert_ne!(x, y);
    tuple_hash128(&[], b"", &mut e0);
    tuple_hash128(&[b""], b"", &mut e1);
    assert_ne!(e0, e1);
    let _ = TupleHash128::new(b"");
}

fn cshake_properties() {
    let data = pattern(300);
    let (mut a, mut b, mut c) = ([0u8; 64], [0u8; 64], [0u8; 64]);
    cshake256(&data, b"N", b"", &mut a);
    cshake256(&data, b"", b"N", &mut b);
    cshake256(&data, b"", b"", &mut c);
    assert!(
        a != b && a != c && b != c,
        "name, customization and none are domain-separated"
    );
    // the XOF output is the one stream, in pieces
    let mut h = CShake128::new(b"", b"Email Signature");
    h.absorb(&data[..100]);
    h.absorb(&data[100..]);
    let mut x = h.clone().finalize_xof();
    let (mut p1, mut p2) = ([0u8; 100], [0u8; 100]);
    x.squeeze(&mut p1);
    x.squeeze(&mut p2);
    let mut whole = [0u8; 200];
    h.finalize_into(&mut whole);
    assert_eq!([p1, p2].concat(), whole);
    let mut one = [0u8; 200];
    cshake128(&data, b"", b"Email Signature", &mut one);
    assert_eq!(one, whole);
    // a long customization string and name span several blocks of the prefix
    let (name, custom) = (pattern(200), pattern(400));
    let mut o = [0u8; 32];
    cshake256(&data, &name, &custom, &mut o);
    let mut o2 = [0u8; 32];
    cshake256(&data, &name, &custom, &mut o2);
    assert_eq!(o, o2);
    let _ = CShake256::new(b"", b"");
}

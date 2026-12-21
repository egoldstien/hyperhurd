//! Tests added by the mutation audit of `hash`, `sha1`, `sha2`, `hmac` and `hkdf`, ported from `tlskit` 3e0632a
//! `tests/audit_hash.rs`. The `ct` audit tests are in `tests/base.rs`; the TLS `HkdfLabel` and PRF tests stay in `tlskit`.
//! `docs/notes/base-hash-mac-kdf.md` lists what was left behind.
//!
//! Each test names the mutants it was written to kill. The expected values are either computed by a reference built only
//! from the public `Hash` trait (HMAC) or from a second route through the same public API that the published vectors
//! already pin (one-shot versus streamed digests).

#![cfg(all(feature = "sha1", feature = "sha2", feature = "hmac", feature = "hkdf"))]

#[path = "common/base_hash_mac_kdf_util.rs"]
mod util;

use cryptokit::ct;
use cryptokit::error::Error;
use cryptokit::hash::{Digest, Hash};
use cryptokit::hkdf::{expand, expand_under_policy, extract};
use cryptokit::hmac::Hmac;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use util::hex;

/// Run `$body` once per hash type, with `$h` bound to the type.
macro_rules! for_each_hash {
    ($h:ident, $body:block) => {{
        {
            type $h = Sha1;
            $body
        }
        {
            type $h = Sha224;
            $body
        }
        {
            type $h = Sha256;
            $body
        }
        {
            type $h = Sha384;
            $body
        }
        {
            type $h = Sha512;
            $body
        }
        {
            type $h = Sha512_224;
            $body
        }
        {
            type $h = Sha512_256;
            $body
        }
        #[cfg(feature = "md5")]
        {
            type $h = cryptokit::md5::Md5;
            $body
        }
    }};
}

/// The low octet of `i`.
fn low(i: usize) -> u8 {
    u8::try_from(i & 0xff).unwrap()
}

// ---------------------------------------------------------------------------------------------
// hash.rs: Block buffering and Digest
// ---------------------------------------------------------------------------------------------

/// Fill the block buffer, compress, then leave a short tail over the stale bytes: the padding must
/// clear everything between the tail and the length field.
///
/// Kills `block.pad.fill1_drop`.
fn stale_buffer<H: Hash>() {
    let b = H::BLOCK_LEN;
    for a in 1..b {
        // Piece 1 + piece 2 fill exactly one block through the buffer, so the buffer holds 0xAA/0xBB.
        for c in 0..=b + 1 {
            let p1 = vec![0xAAu8; a];
            let p2 = vec![0xBBu8; b - a];
            let p3 = vec![0xCCu8; c];
            let mut whole = p1.clone();
            whole.extend_from_slice(&p2);
            whole.extend_from_slice(&p3);
            let mut h = H::new();
            h.update(&p1);
            h.update(&p2);
            h.update(&p3);
            assert_eq!(
                h.finalize(),
                H::digest(&whole),
                "stale buffer: pieces {a}, {}, {c}",
                b - a
            );
        }
    }
}

#[test]
fn padding_clears_stale_block_buffer() {
    for_each_hash!(H, { stale_buffer::<H>() });
}

/// The padding length field counts every octet, in whatever pieces it arrived: a message of
/// `n * BLOCK_LEN` octets fed one block at a time (aligned, through the direct path) equals the same
/// message fed one octet short then one octet (through the buffer).
#[test]
fn aligned_and_buffered_paths_agree() {
    for_each_hash!(H, {
        let b = H::BLOCK_LEN;
        for blocks in 0..4usize {
            let msg: Vec<u8> = (0..blocks * b).map(|i| low(i * 31 + 5)).collect();
            let mut direct = H::new();
            for chunk in msg.chunks(b) {
                direct.update(chunk);
            }
            let mut buffered = H::new();
            if let Some((last, head)) = msg.split_last() {
                buffered.update(head);
                buffered.update(&[*last]);
            }
            assert_eq!(direct.clone().finalize(), buffered.finalize());
            assert_eq!(direct.finalize(), H::digest(&msg));
        }
    });
}

/// An update that is longer than the free space in a partly filled buffer completes the block and
/// then keeps going (several full blocks plus a tail in one call).
#[test]
fn update_spans_buffer_blocks_and_tail() {
    for_each_hash!(H, {
        let b = H::BLOCK_LEN;
        let msg: Vec<u8> = (0..3 * b + 17).map(|i| low(i * 13 + 1)).collect();
        for first in [1, b / 2, b - 1, b, b + 1] {
            let mut h = H::new();
            h.update(&msg[..first]);
            h.update(&msg[first..]);
            assert_eq!(h.finalize(), H::digest(&msg), "split at {first}");
        }
    });
}

#[test]
fn digest_accessors_and_equality() {
    let d = Sha256::digest(b"abc");
    assert!(!d.is_empty());
    assert_eq!(d.len(), 32);
    assert_eq!(d.as_ref(), d.as_bytes());
    assert_eq!(d.as_bytes().len(), 32);
    for_each_hash!(H, {
        let d = H::digest(b"x");
        assert!(!d.is_empty());
        assert_eq!(d.len(), H::OUTPUT_LEN);
        assert_eq!(d.as_bytes().len(), H::OUTPUT_LEN);
    });
    // Equality is by content and length.
    assert_eq!(d, Sha256::digest(b"abc"));
    assert_ne!(d, Sha256::digest(b"abd"));
    assert_ne!(Sha224::digest(b"abc"), Sha256::digest(b"abc"));
    assert_ne!(Sha384::digest(b"abc"), Sha512::digest(b"abc"));
    // A digest that differs only in its last octet is unequal.
    let mut other = d.as_bytes().to_vec();
    *other.last_mut().unwrap() ^= 1;
    assert!(!ct::eq(d.as_bytes(), &other));
}

/// `Debug` shows the length and nothing of the value, whatever the value is.
///
/// Kills `hash.debug.leak`.
#[test]
fn digest_debug_shows_only_the_length() {
    for_each_hash!(H, {
        let d: Digest = H::digest(b"abc");
        let shown = format!("{d:?}");
        assert_eq!(shown, format!("Digest({} bytes, redacted)", H::OUTPUT_LEN));
    });
}

// ---------------------------------------------------------------------------------------------
// hmac.rs
// ---------------------------------------------------------------------------------------------

/// RFC 2104 built from the hash trait alone, with no use of `Hmac`.
fn reference_hmac<H: Hash>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let b = H::BLOCK_LEN;
    let mut k = if key.len() > b {
        H::digest(key).as_bytes().to_vec()
    } else {
        key.to_vec()
    };
    k.resize(b, 0);
    let mut inner = H::new();
    inner.update(&k.iter().map(|x| x ^ 0x36).collect::<Vec<u8>>());
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = H::new();
    outer.update(&k.iter().map(|x| x ^ 0x5c).collect::<Vec<u8>>());
    outer.update(inner.as_bytes());
    outer.finalize().as_bytes().to_vec()
}

/// Every key length from none to two blocks plus one, around the "longer than the block size" cut,
/// for every hash, against the reference above.
///
/// Kills `hmac.key.ge`, `hmac.key.gt_plus1`, `hmac.key.gt_minus1`, `hmac.key.hashed_len`,
/// `hmac.key.hash_nokey`, `hmac.ipad.short`, `hmac.inner.short`, `hmac.opad.short`,
/// `hmac.outer.short`, and every key-length-dependent mutation of the pads.
#[test]
fn hmac_matches_reference_for_every_key_length() {
    for_each_hash!(H, {
        let b = H::BLOCK_LEN;
        for klen in 0..=2 * b + 1 {
            let key: Vec<u8> = (0..klen).map(|i| low(i * 7 + 0x80) | 1).collect();
            for msg in [&b""[..], b"m", &[0x5au8; 200][..]] {
                let want = reference_hmac::<H>(&key, msg);
                let got = Hmac::<H>::mac(&key, msg);
                assert_eq!(
                    got.as_bytes(),
                    &want[..],
                    "key length {klen}, msg {}",
                    msg.len()
                );
                let mut h = Hmac::<H>::new(&key);
                for part in msg.chunks(7) {
                    h.update(part);
                }
                assert_eq!(h.clone().finalize().as_bytes(), &want[..]);
                assert!(h.clone().verify(&want));
                let mut longer = want.clone();
                longer.push(0);
                assert!(
                    !h.clone().verify(&longer),
                    "tag with trailing octet accepted"
                );
                assert!(!h.clone().verify(&want[..want.len() - 1]));
                assert!(!h.verify(&[]));
            }
        }
    });
}

/// A key exactly one block long is used as it is, not hashed.
///
/// Kills `hmac.key.ge` independently of the sweep above.
#[test]
fn hmac_block_sized_key_is_not_hashed() {
    let key = [0x42u8; 64];
    let manual = {
        let mut k = key.to_vec();
        for x in &mut k {
            *x ^= 0x36;
        }
        let mut i = Sha256::new();
        i.update(&k);
        i.update(b"data");
        let inner = i.finalize();
        let mut k = key.to_vec();
        for x in &mut k {
            *x ^= 0x5c;
        }
        let mut o = Sha256::new();
        o.update(&k);
        o.update(inner.as_bytes());
        o.finalize()
    };
    assert_eq!(Hmac::<Sha256>::mac(&key, b"data"), manual);
}

/// Update order and splitting do not matter; empty updates do nothing.
#[test]
fn hmac_update_is_a_stream() {
    let mut h = Hmac::<Sha384>::new(b"key");
    h.update(b"");
    h.update(b"The quick brown fox ");
    h.update(b"");
    h.update(b"jumps over the lazy dog");
    assert_eq!(
        h.finalize(),
        Hmac::<Sha384>::mac(b"key", b"The quick brown fox jumps over the lazy dog")
    );
    assert_ne!(
        Hmac::<Sha384>::mac(b"key", b"ab"),
        Hmac::<Sha384>::mac(b"key", b"ba")
    );
}

// ---------------------------------------------------------------------------------------------
// hkdf.rs
// ---------------------------------------------------------------------------------------------

/// HKDF-Expand written out from RFC 5869 section 2.3 with the reference HMAC.
fn reference_expand<H: Hash>(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut okm = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < len {
        let mut input = t.clone();
        input.extend_from_slice(info);
        input.push(counter);
        t = reference_hmac::<H>(prk, &input);
        okm.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(len);
    okm
}

/// Lengths around every block multiple, up to the 255-block ceiling, for three hash sizes, with a
/// non-empty `info`. Kills the counter-range, chunking, chaining and limit mutants.
#[test]
fn expand_matches_reference_around_block_multiples() {
    fn go<H: Hash>() {
        let prk = vec![0x3cu8; H::OUTPUT_LEN];
        let info = b"audit info";
        let n = H::OUTPUT_LEN;
        let mut lens = vec![
            0,
            1,
            n - 1,
            n,
            n + 1,
            2 * n - 1,
            2 * n,
            2 * n + 1,
            3 * n + 5,
        ];
        lens.extend([254 * n, 254 * n + 1, 255 * n - 1, 255 * n]);
        for len in lens {
            let mut got = vec![0u8; len];
            expand::<H>(&prk, info, &mut got).unwrap();
            assert_eq!(got, reference_expand::<H>(&prk, info, len), "length {len}");
        }
        let mut over = vec![0u8; 255 * n + 1];
        assert!(matches!(
            expand::<H>(&prk, info, &mut over),
            Err(Error::TooLong(_))
        ));
        // 254 blocks is the boundary a `254 *` limit would trip over.
        let mut at = vec![0u8; 254 * n + 1];
        assert!(expand::<H>(&prk, info, &mut at).is_ok());
    }
    go::<Sha1>();
    go::<Sha256>();
    go::<Sha384>();
    go::<Sha512>();
}

/// The primitive accepts a PRK of any length (HMAC takes any key); the RFC 5869 section 2.3 floor of `HashLen` octets is
/// the policy's (`Policy::hkdf_prk_at_least_hash_len`, `Policy::hkdf_min_prk_len`).
/// Kills the restored primitive check (`hkdf.prk.le`, `hkdf.prk.lt_plus`, `hkdf.prk.lt_minus`, `hkdf.prk.none`) and the
/// policy's `<` against `hash_len` and `hkdf_min_prk_len`.
#[test]
fn expand_prk_length_boundary() {
    use cryptokit::policy::Policy;
    fn go<H: Hash>() {
        let n = H::OUTPUT_LEN;
        let mut out = [0u8; 10];
        // the primitive: every length, empty included
        for len in [0, 1, n - 1, n, n + 1] {
            assert!(
                expand::<H>(&vec![1u8; len], b"", &mut out).is_ok(),
                "prk {len}"
            );
        }
        // and the output is the RFC's T(1) = HMAC(PRK, info | 0x01), not a refusal in disguise
        let mut one = vec![0u8; n];
        expand::<H>(&[], b"i", &mut one).unwrap();
        assert_eq!(one, reference_hmac::<H>(&[], b"i\x01"));
        // the output length is still checked, short key or not
        let mut over = vec![0u8; 255 * n + 1];
        assert!(matches!(
            expand::<H>(&vec![1u8; n - 1], b"", &mut over),
            Err(Error::TooLong(_))
        ));

        // the RFC 5869 floor, as a policy
        let mut rfc = Policy::PERMISSIVE;
        rfc.hkdf_prk_at_least_hash_len = true;
        for p in [&rfc, &Policy::FIPS] {
            if p.algs.contains(cryptokit::policy::Alg::Hkdf) {
                assert!(expand_under_policy::<H>(&vec![1u8; n], b"", &mut out, p).is_ok());
                assert!(expand_under_policy::<H>(&vec![1u8; n + 1], b"", &mut out, p).is_ok());
                assert!(matches!(
                    expand_under_policy::<H>(&vec![1u8; n - 1], b"", &mut out, p),
                    Err(Error::Policy(_))
                ));
                assert!(matches!(
                    expand_under_policy::<H>(&[], b"", &mut out, p),
                    Err(Error::Policy(_))
                ));
            }
        }
        // an absolute floor
        let mut floor = Policy::PERMISSIVE;
        floor.hkdf_min_prk_len = 5;
        assert!(expand_under_policy::<H>(&[1; 5], b"", &mut out, &floor).is_ok());
        assert!(matches!(
            expand_under_policy::<H>(&[1; 4], b"", &mut out, &floor),
            Err(Error::Policy(_))
        ));
        // permissive: no floor
        assert!(expand_under_policy::<H>(&[], b"", &mut out, &Policy::PERMISSIVE).is_ok());
    }
    go::<Sha1>();
    go::<Sha256>();
    go::<Sha384>();
}

/// Extract is `HMAC(salt, IKM)`, salt first.
#[test]
fn extract_is_hmac_salt_then_ikm() {
    let got = extract::<Sha256>(b"salt", b"input keying material");
    assert_eq!(
        got.as_bytes(),
        &reference_hmac::<Sha256>(b"salt", b"input keying material")[..]
    );
    assert_ne!(got, extract::<Sha256>(b"input keying material", b"salt"));
    // An absent salt is HashLen zero octets (RFC 5869 section 2.2 as quoted in the A.7 vector).
    assert_eq!(
        extract::<Sha256>(b"", b"ikm"),
        extract::<Sha256>(&[0u8; 32], b"ikm")
    );
    assert_eq!(hex(extract::<Sha256>(b"", b"").as_bytes()).len(), 64);
}

// ---------------------------------------------------------------------------------------------
// Panic review: every length is accepted or rejected with an Error, never a panic.
// ---------------------------------------------------------------------------------------------

#[test]
fn no_panics_on_any_length() {
    for_each_hash!(H, {
        for n in 0..=300usize {
            let data = vec![0xa5u8; n];
            let _ = H::digest(&data);
            let _ = Hmac::<H>::mac(&data, &data);
            let mut out = vec![0u8; n];
            let _ = expand::<H>(&data, &data, &mut out);
            let _ = extract::<H>(&data, &data);
        }
    });
}

//! Tests added by the mutation audit of `hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf` and `ct`.
//!
//! Each test names the mutants it was written to kill; `docs/notes/audit-hash.md` has the full table.
//! The expected values are either computed by a reference built only from the public `Hash` trait
//! (HMAC), from a second route through the same public API that the published vectors already pin
//! (one-shot versus streamed digests), or hand-encoded from the RFC 9846 / RFC 5869 layouts.

mod common;
use common::hex;
use cryptokit::Error;
use tlskit::ct;
use tlskit::hash::{Digest, Hash};
use tlskit::hkdf::{
    DTLS13_PREFIX, TLS13_PREFIX, derive_secret, derive_secret_from_messages, expand, expand_label,
    expand_label_with_prefix, extract,
};
use tlskit::hmac::Hmac;
use tlskit::prf::{prf, prf_parts};
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};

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
// ct.rs
// ---------------------------------------------------------------------------------------------

/// `select_*` over values that use every bit.
///
/// Kills `ct.sel32.mask_*`, `ct.selb.mask_*`, `ct.sel64.*`, `ct.sel32.*`, `ct.selb.swap`.
#[test]
fn ct_select_uses_all_bits() {
    let a = 0xfedc_ba98_7654_3210u64;
    let b = 0x0123_4567_89ab_cdefu64;
    assert_eq!(ct::select_u64(true, a, b), a);
    assert_eq!(ct::select_u64(false, a, b), b);
    assert_eq!(ct::select_u32(true, 0xfedc_ba98, 0x0123_4567), 0xfedc_ba98);
    assert_eq!(ct::select_u32(false, 0xfedc_ba98, 0x0123_4567), 0x0123_4567);
    assert_eq!(ct::select_u32(true, u32::MAX, 0), u32::MAX);
    assert_eq!(ct::select_u32(false, 0, u32::MAX), u32::MAX);
    assert_eq!(ct::mask_u64(true), u64::MAX);
    assert_eq!(ct::mask_u64(false), 0);
    let x = [0xffu8, 0x80, 0x7f, 0xf0, 0x0f, 0x00, 0xa5];
    let y = [0x00u8, 0x7f, 0x80, 0x0f, 0xf0, 0xff, 0x5a];
    let mut out = [0u8; 7];
    ct::select_bytes(true, &x, &y, &mut out);
    assert_eq!(out, x);
    ct::select_bytes(false, &x, &y, &mut out);
    assert_eq!(out, y);
    // Zero-length slices are fine.
    ct::select_bytes(true, &[], &[], &mut []);
}

/// Mismatched lengths are a programming error and panic (documented); each of the three length
/// relations is checked.
///
/// Kills `ct.selb.assert_*`.
#[test]
fn ct_select_bytes_rejects_length_mismatch() {
    use std::panic::catch_unwind;
    assert!(catch_unwind(|| ct::select_bytes(true, &[1, 2], &[3], &mut [0, 0])).is_err());
    assert!(catch_unwind(|| ct::select_bytes(true, &[1], &[3, 4], &mut [0, 0])).is_err());
    assert!(catch_unwind(|| ct::select_bytes(true, &[1, 2], &[3, 4], &mut [0])).is_err());
    assert!(catch_unwind(|| ct::select_bytes(false, &[1, 2], &[3, 4], &mut [0, 0, 0])).is_err());
}

/// `eq` never reports equal for a difference in any single bit of any octet of a long string, for a
/// difference in several octets, and when the XOR of the differences would cancel in a sum.
///
/// Kills `ct.eq.acc.*`.
#[test]
fn ct_eq_accumulates_every_difference() {
    let a: Vec<u8> = (0..40usize).map(low).collect();
    for i in 0..a.len() {
        for bit in 0..8 {
            let mut b = a.clone();
            b[i] ^= 1 << bit;
            assert!(!ct::eq(&a, &b), "octet {i} bit {bit}");
        }
    }
    // Two differences that cancel under addition (+1 and -1) and under a last-wins rule.
    let mut b = a.clone();
    b[3] = b[3].wrapping_add(1);
    b[30] = b[30].wrapping_sub(1);
    assert!(!ct::eq(&a, &b));
    // The same bit flipped in two octets: an XOR accumulator would cancel it, and 0x80 + 0x80
    // wraps to zero in an 8-bit sum.
    for bit in 0..8 {
        let mut b = a.clone();
        b[5] ^= 1 << bit;
        b[17] ^= 1 << bit;
        assert!(!ct::eq(&a, &b), "bit {bit} flipped twice");
    }
    let mut b = a.clone();
    for i in [1, 9, 20, 33] {
        b[i] ^= 0x40;
    }
    assert!(
        !ct::eq(&a, &b),
        "four 0x40 differences (sum wraps to 0x100)"
    );
    // A difference early, all-equal afterwards (last-wins and take-n mutants).
    let mut b = a.clone();
    b[0] ^= 0xff;
    assert!(!ct::eq(&a, &b));
    // Two equal octets everywhere except the last.
    let mut b = a.clone();
    *b.last_mut().unwrap() ^= 0x80;
    assert!(!ct::eq(&a, &b));
    assert!(ct::eq(&a, &a.clone()));
    // Differing octets with a large XOR and a small one: an `x | y` rule would call these equal.
    assert!(ct::eq(&[0xff, 0xff], &[0xff, 0xff]));
    assert!(ct::eq(&[0x01], &[0x01]));
    assert!(!ct::eq(&[0x01], &[0x00]));
}

#[test]
fn ct_is_zero_all_octets_and_zeroize_all_widths() {
    for x in 0..=255u8 {
        assert_eq!(ct::is_zero_u8(x), x == 0, "{x}");
    }
    let mut a = [0xffu8; 17];
    ct::zeroize(&mut a);
    assert_eq!(a, [0u8; 17]);
    let mut b = [u32::MAX; 17];
    ct::zeroize_u32(&mut b);
    assert_eq!(b, [0u32; 17]);
    let mut c = [u64::MAX; 17];
    ct::zeroize_u64(&mut c);
    assert_eq!(c, [0u64; 17]);
    ct::zeroize(&mut []);
    ct::zeroize_u32(&mut []);
    ct::zeroize_u64(&mut []);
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

/// The PRK length rule: exactly `HashLen` octets is accepted, one less is not, longer is accepted.
/// Kills `hkdf.prk.le`, `hkdf.prk.lt_plus`, `hkdf.prk.lt_minus`, `hkdf.prk.none`.
#[test]
fn expand_prk_length_boundary() {
    fn go<H: Hash>() {
        let n = H::OUTPUT_LEN;
        let mut out = [0u8; 10];
        assert!(expand::<H>(&vec![1u8; n], b"", &mut out).is_ok());
        assert!(expand::<H>(&vec![1u8; n + 1], b"", &mut out).is_ok());
        assert!(matches!(
            expand::<H>(&vec![1u8; n - 1], b"", &mut out),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            expand::<H>(&[], b"", &mut out),
            Err(Error::Invalid(_))
        ));
        // Checked before the output length: a short PRK with an over-long output is `Invalid`.
        let mut over = vec![0u8; 255 * n + 1];
        assert!(matches!(
            expand::<H>(&vec![1u8; n - 1], b"", &mut over),
            Err(Error::Invalid(_))
        ));
    }
    go::<Sha1>();
    go::<Sha256>();
    go::<Sha384>();
}

/// The `HkdfLabel` structure of RFC 9846 section 7.1 encoded by hand, for several label, context
/// and length sizes, with both prefixes, compared through `expand`.
///
/// Kills `hkdf.info.*`, `hkdf.label.try_*`, `hkdf.prefix.*`, `hkdf.expand_label.*`.
#[test]
fn expand_label_matches_hand_encoded_hkdf_label() {
    let secret = [0x77u8; 32];
    let cases: [(&[u8], &[u8], usize); 6] = [
        (b"key", b"", 16),
        (b"iv", b"", 12),
        (b"finished", &[0xabu8; 32], 32),
        (b"exporter", &[1u8; 255], 300),
        (b"a", b"x", 1),
        (&[b'L'; 249], &[9u8; 7], 70),
    ];
    for prefix in [TLS13_PREFIX, DTLS13_PREFIX] {
        for (label, ctx, len) in cases {
            let mut info = Vec::new();
            info.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            info.push(u8::try_from(prefix.len() + label.len()).unwrap());
            info.extend_from_slice(prefix);
            info.extend_from_slice(label);
            info.push(u8::try_from(ctx.len()).unwrap());
            info.extend_from_slice(ctx);
            let mut want = vec![0u8; len];
            expand::<Sha256>(&secret, &info, &mut want).unwrap();
            let mut got = vec![0u8; len];
            expand_label_with_prefix::<Sha256>(&secret, prefix, label, ctx, &mut got).unwrap();
            assert_eq!(got, want, "prefix {prefix:?} label {label:?} length {len}");
            if prefix == TLS13_PREFIX {
                let mut got = vec![0u8; len];
                expand_label::<Sha256>(&secret, label, ctx, &mut got).unwrap();
                assert_eq!(got, want);
            }
        }
    }
    assert_eq!(TLS13_PREFIX, b"tls13 ");
    assert_eq!(DTLS13_PREFIX, b"dtls13");
}

/// The longest legal `HkdfLabel` (255-octet prefixed label and 255-octet context) fits the encode
/// buffer. Kills `hkdf.MAX_INFO.*`.
#[test]
fn expand_label_longest_label_and_context() {
    let secret = [0x11u8; 32];
    let label = [b'l'; 249]; // "tls13 " + 249 = 255
    let ctx = [0xc3u8; 255];
    let mut got = [0u8; 40];
    expand_label::<Sha256>(&secret, &label, &ctx, &mut got).unwrap();
    let mut info = vec![0, 40, 255];
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(&label);
    info.push(255);
    info.extend_from_slice(&ctx);
    assert_eq!(info.len(), 2 + 1 + 255 + 1 + 255);
    let mut want = [0u8; 40];
    expand::<Sha256>(&secret, &info, &mut want).unwrap();
    assert_eq!(got, want);
}

/// A prefixed label of 7 octets is the shortest accepted (RFC 9846: label of 7 to 255 octets);
/// 6 is not; 255 is the longest; 256 is not.
///
/// Kills `hkdf.label.lt7.*`.
#[test]
fn expand_label_label_length_bounds() {
    let secret = [3u8; 32];
    let mut out = [0u8; 8];
    // "tls13 " is 6 octets, so a 1-octet label gives 7.
    assert!(expand_label::<Sha256>(&secret, b"x", b"", &mut out).is_ok());
    assert!(matches!(
        expand_label::<Sha256>(&secret, b"", b"", &mut out),
        Err(tlskit::Error::Invalid(_))
    ));
    // The prefix is a parameter: a 6-octet prefix alone is too short, 7 is enough.
    assert!(matches!(
        expand_label_with_prefix::<Sha256>(&secret, b"123456", b"", b"", &mut out),
        Err(tlskit::Error::Invalid(_))
    ));
    assert!(expand_label_with_prefix::<Sha256>(&secret, b"1234567", b"", b"", &mut out).is_ok());
    assert!(expand_label_with_prefix::<Sha256>(&secret, b"", b"1234567", b"", &mut out).is_ok());
    assert!(matches!(
        expand_label_with_prefix::<Sha256>(&secret, b"", b"123456", b"", &mut out),
        Err(tlskit::Error::Invalid(_))
    ));
    assert!(expand_label_with_prefix::<Sha256>(&secret, b"", &[b'a'; 255], b"", &mut out).is_ok());
    assert!(matches!(
        expand_label_with_prefix::<Sha256>(&secret, b"", &[b'a'; 256], b"", &mut out),
        Err(tlskit::Error::TooLong(_))
    ));
    // Label length is checked as a sum of prefix and label.
    assert!(matches!(
        expand_label_with_prefix::<Sha256>(&secret, &[b'p'; 200], &[b'a'; 56], b"", &mut out),
        Err(tlskit::Error::TooLong(_))
    ));
    assert!(
        expand_label_with_prefix::<Sha256>(&secret, &[b'p'; 200], &[b'a'; 55], b"", &mut out)
            .is_ok()
    );
    // Context 255 ok, 256 not (with a 1-octet-over wrap that a modulo would hide).
    assert!(expand_label::<Sha256>(&secret, b"x", &[0; 255], &mut out).is_ok());
    assert!(matches!(
        expand_label::<Sha256>(&secret, b"x", &[0; 256], &mut out),
        Err(tlskit::Error::TooLong(_))
    ));
    assert!(matches!(
        expand_label::<Sha256>(&secret, b"x", &[0; 510], &mut out),
        Err(tlskit::Error::TooLong(_))
    ));
    // Output length: the HKDF 255-block limit is the binding one for every hash here.
    let mut big = vec![0u8; 255 * 32 + 1];
    assert!(matches!(
        expand_label::<Sha256>(&secret, b"x", b"", &mut big),
        Err(tlskit::Error::TooLong(_))
    ));
    let mut ok = vec![0u8; 255 * 32];
    assert!(expand_label::<Sha256>(&secret, b"x", b"", &mut ok).is_ok());
}

/// `Derive-Secret` = `HKDF-Expand-Label(Secret, Label, Transcript-Hash, Hash.length)`, for hashes of
/// three sizes; the "messages" variant hashes first.
///
/// Kills `hkdf.derive.*`, `hkdf.derive_msgs.*`.
#[test]
fn derive_secret_is_expand_label_with_hash_length() {
    fn go<H: Hash>() {
        let secret = vec![0x21u8; H::OUTPUT_LEN];
        let transcript = H::digest(b"messages");
        let d = derive_secret::<H>(&secret, b"c hs traffic", transcript.as_bytes()).unwrap();
        let mut want = vec![0u8; H::OUTPUT_LEN];
        expand_label::<H>(&secret, b"c hs traffic", transcript.as_bytes(), &mut want).unwrap();
        assert_eq!(d.as_bytes(), &want[..]);
        assert_eq!(d.len(), H::OUTPUT_LEN);
        let m = derive_secret_from_messages::<H>(&secret, b"c hs traffic", b"messages").unwrap();
        assert_eq!(m, d);
        // The empty-messages form hashes the empty string, not nothing at all.
        let e = derive_secret_from_messages::<H>(&secret, b"derived", b"").unwrap();
        let e2 = derive_secret::<H>(&secret, b"derived", H::digest(b"").as_bytes()).unwrap();
        assert_eq!(e, e2);
        assert_ne!(e, derive_secret::<H>(&secret, b"derived", b"").unwrap());
        // Errors pass through (label too short; PRK too short).
        assert!(derive_secret::<H>(&secret, b"", b"").is_err());
        assert!(derive_secret::<H>(&secret[..H::OUTPUT_LEN - 1], b"x", b"").is_err());
    }
    go::<Sha1>();
    go::<Sha256>();
    go::<Sha384>();
    go::<Sha512>();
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
// prf.rs
// ---------------------------------------------------------------------------------------------

/// `P_hash` written out from RFC 5246 section 5 with the reference HMAC.
fn reference_prf<H: Hash>(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut ls = label.to_vec();
    ls.extend_from_slice(seed);
    let mut a = reference_hmac::<H>(secret, &ls);
    let mut out = Vec::new();
    while out.len() < len {
        let mut input = a.clone();
        input.extend_from_slice(&ls);
        out.extend_from_slice(&reference_hmac::<H>(secret, &input));
        a = reference_hmac::<H>(secret, &a);
    }
    out.truncate(len);
    out
}

/// Every output length around the first four block multiples, for each hash size, including the
/// last-chunk A(i) update rule, and an empty secret.
///
/// Kills `prf.chunks.*`, `prf.adv.*`, `prf.t.noa`, `prf.a1.*`, `prf.seeded.*`, `prf.keyed.empty`.
#[test]
fn prf_matches_reference_at_block_boundaries() {
    fn go<H: Hash>() {
        let n = H::OUTPUT_LEN;
        let seed: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(11) ^ 0x5a).collect();
        for secret in [&b""[..], b"s", &[0x44u8; 70][..], &[0x99u8; 200][..]] {
            let mut lens = vec![0, 1, n - 1];
            for k in 1..=4 {
                lens.extend([k * n, k * n + 1]);
            }
            lens.push(5 * n - 1);
            for len in lens {
                let mut got = vec![0u8; len];
                prf::<H>(secret, b"master secret", &seed, &mut got);
                assert_eq!(
                    got,
                    reference_prf::<H>(secret, b"master secret", &seed, len),
                    "secret {} length {len}",
                    secret.len()
                );
            }
        }
    }
    go::<Sha1>();
    go::<Sha256>();
    go::<Sha384>();
    go::<Sha512>();
}

/// Seed parts concatenate in order: reordering, dropping or repeating a part changes the output; an
/// empty label and empty seeds are accepted.
///
/// Kills `prf.seeded.reverse`, `prf.seeded.firstseed`, `prf.seeded.noseeds`, `prf.prf.seedparts`.
#[test]
fn prf_parts_concatenate_in_order() {
    let secret = [5u8; 48];
    let (a, b, c) = (&b"server-random"[..], &b"client-random"[..], &b"tail"[..]);
    let mut whole = Vec::new();
    whole.extend_from_slice(a);
    whole.extend_from_slice(b);
    whole.extend_from_slice(c);
    let want = reference_prf::<Sha256>(&secret, b"key expansion", &whole, 104);
    let mut got = vec![0u8; 104];
    prf_parts::<Sha256>(&secret, b"key expansion", &[a, b, c], &mut got);
    assert_eq!(got, want);
    let mut other = vec![0u8; 104];
    prf_parts::<Sha256>(&secret, b"key expansion", &[c, b, a], &mut other);
    assert_ne!(other, want);
    prf_parts::<Sha256>(&secret, b"key expansion", &[a, b], &mut other);
    assert_ne!(other, want);
    prf_parts::<Sha256>(&secret, b"key expansion", &[a, b, c, c], &mut other);
    assert_ne!(other, want);
    // No parts at all and an empty label.
    let mut z = vec![0u8; 33];
    prf_parts::<Sha256>(&secret, b"", &[], &mut z);
    assert_eq!(z, reference_prf::<Sha256>(&secret, b"", b"", 33));
    // An empty output is left alone (no panic, nothing written).
    prf::<Sha256>(&secret, b"x", b"y", &mut []);
    // Label and seed are not interchangeable; the label comes first.
    let mut p1 = [0u8; 16];
    let mut p2 = [0u8; 16];
    prf::<Sha256>(&secret, b"ab", b"cd", &mut p1);
    prf::<Sha256>(&secret, b"cd", b"ab", &mut p2);
    assert_ne!(p1, p2);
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
            let _ = expand_label::<H>(&data, &data[..n.min(255)], &data, &mut out);
            let _ = derive_secret::<H>(&data, &data, &data);
            let _ = derive_secret_from_messages::<H>(&data, &data[..n.min(255)], &data);
            let _ = extract::<H>(&data, &data);
            prf::<H>(&data, &data, &data, &mut out);
        }
    });
}

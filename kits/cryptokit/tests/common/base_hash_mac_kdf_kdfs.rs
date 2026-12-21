//! The PRF-based derivations: SP 800-108 (RFC 8009 vectors for the counter mode; the feedback and double-pipeline modes
//! against the pseudocode written out with `Hmac`), IKEv2 `prf+`, the TLS PRFs and the SSH KDF, the last four against
//! their definitions written out here. No RFC prints a vector for those four, so those cases catch a slip in reading
//! the definition twice but not a misreading shared by this file and the module (`docs/vectors.md`).

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::too_many_lines
)]

use crate::util::{hex, pattern, unhex};
use cryptokit::error::Error;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::kbkdf::{Layout, counter_mode, double_pipeline_mode, feedback_mode};
use cryptokit::md5::Md5;
use cryptokit::prf::HmacPrf;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha256, Sha384};

fn hmac<H: Hash>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = Hmac::<H>::new(key);
    for p in parts {
        m.update(p);
    }
    m.finalize().as_bytes().to_vec()
}

pub fn kbkdf() {
    rfc8009_counter_mode();
    feedback_and_double_pipeline_follow_the_pseudocode();
    limits();
}

/// RFC 8009 section 3 is SP 800-108 counter mode with a 32-bit counter, the 0x00 and a 32-bit `[L]2`, and appendix A
/// gives Kc, Ke and Ki for key usage 2 and the PRF samples (which have a context).
fn rfc8009_counter_mode() {
    let l = Layout::SP800_108;
    let base = unhex("3705D96080C17728A0E800EAB6E0D23C");
    let prf = HmacPrf::<Sha256>::new(&base);
    for (label, want) in [
        ("0000000299", "B31A018A48F54776F403E9A396325DC3"),
        ("00000002AA", "9B197DD1E8C5609D6E67C3E37C62C72E"),
        ("0000000255", "9FDA0E56AB2D85E1569A688696C26A6C"),
    ] {
        let mut out = [0u8; 16];
        counter_mode(&prf, &l, &unhex(label), b"", &mut out).unwrap();
        assert_eq!(hex(&out), want.to_lowercase(), "SHA-256 {label}");
    }
    let base = unhex("6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52");
    let prf = HmacPrf::<Sha384>::new(&base);
    for (label, len, want) in [
        (
            "0000000299",
            24,
            "EF5718BE86CC84963D8BBB5031E9F5C4BA41F28FAF69E73D",
        ),
        (
            "00000002AA",
            32,
            "56AB22BEE63D82D7BC5227F6773F8EA7A5EB1C825160C38312980C442E5C7E49",
        ),
        (
            "0000000255",
            24,
            "69B16514E3CD8E56B82010D5C73012B622C4D00FFC23ED1F",
        ),
    ] {
        let mut out = vec![0u8; len];
        counter_mode(&prf, &l, &unhex(label), b"", &mut out).unwrap();
        assert_eq!(hex(&out), want.to_lowercase(), "SHA-384 {label}");
    }
    // the PRF samples: label "prf", context "test", 256 and 384 bits
    let prf = HmacPrf::<Sha256>::new(&unhex("3705D96080C17728A0E800EAB6E0D23C"));
    let mut out = [0u8; 32];
    counter_mode(&prf, &l, b"prf", b"test", &mut out).unwrap();
    assert_eq!(
        hex(&out),
        "9d188616f63852fe86915bb840b4a886ff3e6bb0f819b49b893393d393854295"
    );
    let prf = HmacPrf::<Sha384>::new(&unhex(
        "6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52",
    ));
    let mut out = [0u8; 48];
    counter_mode(&prf, &l, b"prf", b"test", &mut out).unwrap();
    assert_eq!(
        hex(&out),
        "9801f69a368c2bf675e59521e177d9a07f67efe1cfde8d3c8d6f6a0256e3b17db3c1b62ad1b8553360d17367eb1514d2"
    );
}

/// SP 800-108 sections 4.2 and 4.3 as pseudocode, with HMAC-SHA-256, 16-bit counters and a 16-bit `[L]2`, a feedback IV
/// and a multi-block output with a short last block.
fn feedback_and_double_pipeline_follow_the_pseudocode() {
    let key = pattern(32);
    let (label, context) = (b"label".as_slice(), b"context".as_slice());
    let layout = Layout {
        counter_len: 2,
        length_len: 2,
        separator: true,
    };
    let prf = HmacPrf::<Sha256>::new(&key);
    let len = 100usize;
    let l = u16::try_from(len * 8).unwrap().to_be_bytes();
    let fixed: Vec<u8> = [label, &[0], context, &l].concat();
    let iv = pattern(7);

    // feedback: K(i) = PRF(K, K(i-1) || [i] || fixed), K(0) = IV
    let mut want = Vec::new();
    let mut prev = iv.clone();
    for i in 1u16..=4 {
        prev = hmac::<Sha256>(&key, &[&prev, &i.to_be_bytes(), &fixed]);
        want.extend_from_slice(&prev);
    }
    want.truncate(len);
    let mut out = vec![0u8; len];
    feedback_mode(&prf, &layout, &iv, label, context, &mut out).unwrap();
    assert_eq!(out, want, "feedback with a counter");

    // feedback without a counter and with no IV
    let no_counter = Layout {
        counter_len: 0,
        ..layout
    };
    let mut want = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    for _ in 0..4 {
        prev = hmac::<Sha256>(&key, &[&prev, &fixed]);
        want.extend_from_slice(&prev);
    }
    want.truncate(len);
    feedback_mode(&prf, &no_counter, &[], label, context, &mut out).unwrap();
    assert_eq!(out, want, "feedback without a counter");

    // double pipeline: A(0) = fixed, A(i) = PRF(K, A(i-1)), K(i) = PRF(K, A(i) || [i] || fixed)
    let mut want = Vec::new();
    let mut a = fixed.clone();
    for i in 1u16..=4 {
        a = hmac::<Sha256>(&key, &[&a]);
        want.extend_from_slice(&hmac::<Sha256>(&key, &[&a, &i.to_be_bytes(), &fixed]));
    }
    want.truncate(len);
    double_pipeline_mode(&prf, &layout, label, context, &mut out).unwrap();
    assert_eq!(out, want, "double pipeline");

    // counter mode: K(i) = PRF(K, [i] || fixed)
    let mut want = Vec::new();
    for i in 1u16..=4 {
        want.extend_from_slice(&hmac::<Sha256>(&key, &[&i.to_be_bytes(), &fixed]));
    }
    want.truncate(len);
    counter_mode(&prf, &layout, label, context, &mut out).unwrap();
    assert_eq!(out, want, "counter mode, 16-bit counter");

    // an IV longer than a hash output is hashed whole
    let long_iv = pattern(100);
    let k1 = hmac::<Sha256>(&key, &[&long_iv, &1u16.to_be_bytes(), &fixed]);
    feedback_mode(&prf, &layout, &long_iv, label, context, &mut out).unwrap();
    assert_eq!(&out[..32], &k1[..]);
}

fn limits() {
    let prf = HmacPrf::<Sha256>::new(b"key");
    let l = Layout::SP800_108;
    // a counter mode with no counter is not counter mode
    let none = Layout {
        counter_len: 0,
        ..l
    };
    assert!(counter_mode(&prf, &none, b"", b"", &mut [0u8; 8]).is_err());
    // an 8-bit counter repeats after 255 blocks (step 2 of section 4.1): 256 blocks are refused, 255 are not
    let one = Layout {
        counter_len: 1,
        ..l
    };
    assert_eq!(
        counter_mode(&prf, &one, b"", b"", &mut vec![0u8; 32 * 256]),
        Err(Error::TooLong("KDF counter would repeat"))
    );
    assert!(counter_mode(&prf, &one, b"", b"", &mut vec![0u8; 32 * 255]).is_ok());
    // [L]2 must hold the length in bits
    let narrow = Layout { length_len: 1, ..l };
    assert!(counter_mode(&prf, &narrow, b"", b"", &mut [0u8; 31]).is_ok());
    assert!(counter_mode(&prf, &narrow, b"", b"", &mut [0u8; 32]).is_err());
    assert!(
        counter_mode(
            &prf,
            &Layout { length_len: 5, ..l },
            b"",
            b"",
            &mut [0u8; 1]
        )
        .is_err()
    );
}

pub fn prf_plus() {
    use cryptokit::ikeprf::prf_plus;
    let key = pattern(20);
    let seed = pattern(41);
    let prf = HmacPrf::<Sha1>::new(&key);
    // T1 = prf (K, S | 0x01), T2 = prf (K, T1 | S | 0x02), ...
    let mut want = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    for n in 1u8..=5 {
        t = hmac::<Sha1>(&key, &[&t, &seed, &[n]]);
        want.extend_from_slice(&t);
    }
    // 77 octets: a partial last block, and keys taken without regard to boundaries
    let mut out = vec![0u8; 77];
    prf_plus(&prf, &seed, &mut out).unwrap();
    assert_eq!(out, want[..77]);
    let mut short = vec![0u8; 20];
    prf_plus(&prf, &seed, &mut short).unwrap();
    assert_eq!(short, hmac::<Sha1>(&key, &[&seed, &[1]]), "T1");
    // 255 blocks are defined, 256 are not
    assert!(prf_plus(&prf, &seed, &mut vec![0u8; 255 * 20]).is_ok());
    assert_eq!(
        prf_plus(&prf, &seed, &mut vec![0u8; 255 * 20 + 1]),
        Err(Error::TooLong("prf+ is not defined beyond 255 blocks"))
    );
    // the counter octet is the block number: block 255 is the last
    let mut all = vec![0u8; 255 * 20];
    prf_plus(&prf, &seed, &mut all).unwrap();
    let mut t = all[254 * 20 - 20..254 * 20].to_vec();
    t = hmac::<Sha1>(&key, &[&t, &seed, &[255]]);
    assert_eq!(&all[254 * 20..], &t[..]);
}

pub fn tls_prf() {
    use cryptokit::tlsprf::{p_hash, prf_tls10, prf_tls12};
    let secret = pattern(48);
    let label = b"key expansion";
    let (client_random, server_random) = (pattern(32), pattern(33));
    let seeds: [&[u8]; 2] = [&client_random, &server_random];
    let seed: Vec<u8> = seeds.concat();
    // RFC 5246 section 5: A(0) = label + seed, A(i) = HMAC (secret, A(i-1)), block i = HMAC (secret, A(i) + label + seed)
    let reference = |secret: &[u8], len: usize, h: fn(&[u8], &[&[u8]]) -> Vec<u8>| {
        let ls: Vec<u8> = [label.as_slice(), &seed].concat();
        let mut a = ls.clone();
        let mut out = Vec::new();
        while out.len() < len {
            a = h(secret, &[&a]);
            out.extend_from_slice(&h(secret, &[&a, &ls]));
        }
        out.truncate(len);
        out
    };
    for len in [1usize, 31, 32, 33, 64, 104, 200] {
        let mut out = vec![0u8; len];
        prf_tls12::<Sha256>(&secret, label, &seeds, &mut out).unwrap();
        assert_eq!(
            out,
            reference(&secret, len, hmac::<Sha256>),
            "TLS 1.2 {len}"
        );
        let mut out = vec![0u8; len];
        prf_tls12::<Sha384>(&secret, label, &seeds, &mut out).unwrap();
        assert_eq!(
            out,
            reference(&secret, len, hmac::<Sha384>),
            "TLS 1.2 SHA-384 {len}"
        );
    }
    // the label is hashed as is, without a length octet: the label and the seed can be cut anywhere
    let mut a = [0u8; 40];
    let mut b = [0u8; 40];
    prf_tls12::<Sha256>(&secret, b"abc", &[b"def"], &mut a).unwrap();
    prf_tls12::<Sha256>(&secret, b"abcd", &[b"ef"], &mut b).unwrap();
    assert_eq!(a, b);
    let mut c = [0u8; 40];
    p_hash::<Sha256>(&secret, &[b"abcdef"], &mut c).unwrap();
    assert_eq!(a, c);
    // TLS 1.0 and 1.1: the secret is split in halves that share an octet when it is odd, MD5 xor SHA-1
    for secret_len in [0usize, 1, 2, 47, 48] {
        let secret = pattern(secret_len);
        let half = secret_len.div_ceil(2);
        let (s1, s2) = (&secret[..half], &secret[secret_len - half..]);
        for len in [1usize, 16, 17, 20, 80, 100] {
            let md5 = reference(s1, len, hmac::<Md5>);
            let sha = reference(s2, len, hmac::<Sha1>);
            let want: Vec<u8> = md5.iter().zip(&sha).map(|(a, b)| a ^ b).collect();
            let mut out = vec![0u8; len];
            prf_tls10::<Md5, Sha1>(&secret, label, &seeds, &mut out).unwrap();
            assert_eq!(out, want, "TLS 1.0 secret {secret_len} out {len}");
        }
    }
}

pub fn ssh_kdf() {
    use cryptokit::sshkdf::{ENCRYPTION_KEY_CLIENT_TO_SERVER, IV_CLIENT_TO_SERVER, derive};
    let (k, h, sid) = (pattern(33), pattern(32), pattern(32));
    // K1 = HASH (K || H || X || session_id), K2 = HASH (K || H || K1), K3 = HASH (K || H || K1 || K2)
    let hash = |parts: &[&[u8]]| {
        let mut d = Sha256::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().as_bytes().to_vec()
    };
    for letter in [IV_CLIENT_TO_SERVER, ENCRYPTION_KEY_CLIENT_TO_SERVER] {
        let k1 = hash(&[&k, &h, &[letter], &sid]);
        let k2 = hash(&[&k, &h, &k1]);
        let k3 = hash(&[&k, &h, &k1, &k2]);
        for len in [1usize, 16, 32, 33, 64, 65, 96] {
            let mut out = vec![0u8; len];
            derive::<Sha256>(&k, &h, letter, &sid, &mut out).unwrap();
            let want: Vec<u8> = [k1.clone(), k2.clone(), k3.clone()].concat();
            assert_eq!(out, want[..len], "{} {len}", letter as char);
        }
    }
    // the letters make the six values differ
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    derive::<Sha256>(&k, &h, b'A', &sid, &mut a).unwrap();
    derive::<Sha256>(&k, &h, b'B', &sid, &mut b).unwrap();
    assert_ne!(a, b);
}

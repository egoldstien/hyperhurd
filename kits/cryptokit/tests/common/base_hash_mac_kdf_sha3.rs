//! SHA-3 and SHAKE cases, ported from `tlskit` 3e0632a `tests/sha3.rs`. The expected values are in
//! `tests/data/sha3_oracle.txt` (Python `hashlib`, run once outside the repository); the long sweeps are stored as the
//! SHA-256 of the concatenated outputs and are checked with this crate's own SHA-256.

use cryptokit::hash::Hash;
use cryptokit::sha2::Sha256;
use cryptokit::sha3::*;

/// Every case.
pub fn all() {
    rates_and_lengths_are_the_standards();
    sha3_digests_match_the_oracle_at_the_rate_boundaries();
    sha3_abc_and_empty_message();
    sweep_of_every_length_0_to_300_matches_the_oracle();
    shake_outputs_match_the_oracle_including_10000_octets();
    incremental_squeeze_in_uneven_chunks_equals_the_long_output();
    a_cloned_xof_continues_identically();
    absorbing_in_pieces_equals_absorbing_at_once();
    the_two_domains_differ();
    debug_prints_no_state();
}

/// A deterministic test pattern, byte i = (7i + 3) mod 256 (the same as `tests/common`, which is not used here so that
/// this file names only the modules it tests).
fn pattern(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from((i * 7 + 3) & 0xff).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

const ORACLE: &str = include_str!("../data/sha3_oracle.txt");

fn lines() -> impl Iterator<Item = Vec<&'static str>> {
    ORACLE
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_whitespace().collect())
}

fn sha256_hex(data: &[u8]) -> String {
    hex(Sha256::digest(data).as_bytes())
}

fn hash_of(name: &str, data: &[u8]) -> Vec<u8> {
    match name {
        "sha3-224" => sha3_224(data).to_vec(),
        "sha3-256" => sha3_256(data).to_vec(),
        "sha3-384" => sha3_384(data).to_vec(),
        "sha3-512" => sha3_512(data).to_vec(),
        _ => panic!("hash {name}"),
    }
}

fn shake_of(name: &str, data: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    match name {
        "shake128" => shake128(data, &mut out),
        "shake256" => shake256(data, &mut out),
        _ => panic!("shake {name}"),
    }
    out
}

fn rates_and_lengths_are_the_standards() {
    // Section 6.1 and 6.2: r = 1600 - c with c = 2d for the hashes, c = 256 and 512 for the XOFs.
    assert_eq!(
        (
            Sha3_224::RATE,
            Sha3_256::RATE,
            Sha3_384::RATE,
            Sha3_512::RATE
        ),
        (144, 136, 104, 72)
    );
    assert_eq!(
        (
            Sha3_224::OUTPUT_LEN,
            Sha3_256::OUTPUT_LEN,
            Sha3_384::OUTPUT_LEN,
            Sha3_512::OUTPUT_LEN
        ),
        (28, 32, 48, 64)
    );
    assert_eq!((Shake128::RATE, Shake256::RATE), (168, 136));
}

fn sha3_digests_match_the_oracle_at_the_rate_boundaries() {
    let mut n = 0;
    for l in lines().filter(|l| l[0] == "hash") {
        let len: usize = l[2].parse().unwrap();
        assert_eq!(
            hex(&hash_of(l[1], &pattern(len))),
            l[3],
            "{} of {len} octets",
            l[1]
        );
        n += 1;
    }
    assert!(n >= 4 * 15, "{n} hash lines");
}

fn sha3_abc_and_empty_message() {
    for l in lines().filter(|l| l[0] == "abc") {
        assert_eq!(hex(&hash_of(l[1], b"abc")), l[2], "{} of abc", l[1]);
    }
    // The empty message is the first line of each hash group.
    let empty: Vec<_> = lines().filter(|l| l[0] == "hash" && l[2] == "0").collect();
    assert_eq!(empty.len(), 4);
    for l in empty {
        assert_eq!(hex(&hash_of(l[1], b"")), l[3]);
    }
}

fn sweep_of_every_length_0_to_300_matches_the_oracle() {
    let mut seen = 0;
    for l in lines().filter(|l| l[0] == "sweep") {
        let out_len: usize = l[2].parse().unwrap();
        let mut cat = Vec::new();
        for n in 0..=300usize {
            let data = pattern(n);
            if l[1].starts_with("sha3") {
                cat.extend(hash_of(l[1], &data));
            } else {
                cat.extend(shake_of(l[1], &data, out_len));
            }
        }
        assert_eq!(sha256_hex(&cat), l[3], "sweep {}", l[1]);
        seen += 1;
    }
    assert_eq!(seen, 6);
}

fn shake_outputs_match_the_oracle_including_10000_octets() {
    let mut n = 0;
    for l in lines().filter(|l| l[0] == "xof") {
        let (inlen, outlen): (usize, usize) = (l[2].parse().unwrap(), l[3].parse().unwrap());
        let out = shake_of(l[1], &pattern(inlen), outlen);
        assert_eq!(sha256_hex(&out), l[4], "{} in {inlen} out {outlen}", l[1]);
        n += 1;
    }
    assert!(n >= 2 * 8 * 7, "{n} xof lines");
    for l in lines().filter(|l| l[0] == "xofhead") {
        let msg: &[u8] = if l[2] == "0" { b"" } else { b"abc" };
        let out = shake_of(l[1], msg, l[3].parse().unwrap());
        assert_eq!(hex(&out), l[4], "{} head", l[1]);
    }
}

fn incremental_squeeze_in_uneven_chunks_equals_the_long_output() {
    for (name, rate) in [("shake128", 168usize), ("shake256", 136)] {
        let msg = pattern(1000);
        let whole = shake_of(name, &msg, 10_000);
        // Chunk sizes that stop short of, exactly on and across the rate boundary, and an empty one.
        let sizes = [
            1,
            0,
            7,
            rate - 1,
            rate,
            rate + 1,
            2,
            300,
            64,
            0,
            3 * rate - 5,
        ];
        let mut got = Vec::new();
        let mut xof = if name == "shake128" {
            let mut s = Shake128::new();
            s.absorb(&msg);
            s.finalize_xof()
        } else {
            let mut s = Shake256::new();
            s.absorb(&msg);
            s.finalize_xof()
        };
        let mut i = 0;
        while got.len() < 10_000 {
            let n = sizes[i % sizes.len()].min(10_000 - got.len());
            let mut buf = vec![0u8; n];
            xof.squeeze(&mut buf);
            got.extend(buf);
            i += 1;
        }
        assert_eq!(got, whole, "{name}");
    }
}

fn a_cloned_xof_continues_identically() {
    let mut shake = Shake128::new();
    shake.absorb(b"seed");
    let mut original = shake.finalize_xof();
    let mut first = [0u8; 200];
    original.squeeze(&mut first);
    let mut copy = original.clone();
    let (mut next_a, mut next_b) = ([0u8; 500], [0u8; 500]);
    original.squeeze(&mut next_a);
    copy.squeeze(&mut next_b);
    assert_eq!(next_a, next_b);
    assert_ne!(next_a[..200], first[..]);
}

fn absorbing_in_pieces_equals_absorbing_at_once() {
    for len in [
        0usize, 1, 71, 72, 73, 135, 136, 137, 143, 144, 145, 167, 168, 169, 500,
    ] {
        let data = pattern(len);
        for cut in [0, 1, 3, 8, 9, 71, 72, 100, 168, 169] {
            let cut = cut.min(len);
            let mut h = Sha3_512::new();
            h.update(&data[..cut]);
            h.update(&data[cut..]);
            assert_eq!(
                h.finalize(),
                sha3_512(&data),
                "sha3-512 len {len} cut {cut}"
            );
            let mut s = Shake256::new();
            s.absorb(&data[..cut]);
            s.absorb(&[]);
            s.absorb(&data[cut..]);
            let mut a = [0u8; 150];
            s.finalize_xof().squeeze(&mut a);
            assert_eq!(
                a.to_vec(),
                shake_of("shake256", &data, 150),
                "shake256 len {len} cut {cut}"
            );
        }
    }
}

fn the_two_domains_differ() {
    // SHA3-256 and SHAKE256 share the rate and the permutation; only the suffix (0x06 against 0x1F) separates them.
    let h = sha3_256(b"abc");
    assert_ne!(h.to_vec(), shake_of("shake256", b"abc", 32));
    // And SHAKE128 against SHAKE256 differ by rate.
    assert_ne!(
        shake_of("shake128", b"abc", 32),
        shake_of("shake256", b"abc", 32)
    );
}

fn debug_prints_no_state() {
    let mut h = Sha3_256::new();
    h.update(&[0x5a; 40]);
    assert_eq!(format!("{h:?}"), "Sha3_256 { .. }");
    let mut s = Shake128::new();
    s.absorb(&[0x5a; 40]);
    assert_eq!(format!("{s:?}"), "Shake128 { .. }");
    assert_eq!(format!("{:?}", s.finalize_xof()), "Xof { .. }");
}

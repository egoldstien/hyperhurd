//! Whirlpool (feature `whirlpool`) against OpenSSL 3.5's legacy provider: an **oracle** (`tests/data/whirlpool_oracle.tsv`, 0 to 300
//! octets and a million `a`). No published vector is served.
#![cfg(feature = "whirlpool")]
#![allow(clippy::pedantic)]

use cryptokit::hash::Hash;
use cryptokit::policy::{HashId, HashIdentity};
use cryptokit::whirlpool::{Whirlpool, whirlpool};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_the_oracle_for_every_length() {
    let mut n = 0;
    for l in include_str!("data/whirlpool_oracle.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (m, d) = l.split_once('\t').unwrap();
        let msg = if m == "million_a" {
            vec![b'a'; 1_000_000]
        } else {
            unhex(m)
        };
        assert_eq!(whirlpool(&msg).to_vec(), unhex(d), "{} octets", msg.len());
        let mut h = Whirlpool::new();
        let cut = msg.len() / 2;
        h.update(&msg[..cut]);
        h.update(&msg[cut..]);
        assert_eq!(h.finalize().as_bytes(), &unhex(d)[..]);
        n += 1;
    }
    assert_eq!(n, 139);
}

#[test]
fn the_identity_is_its_own() {
    assert_eq!(Whirlpool::IDENTITY, HashIdentity::Is(HashId::Whirlpool));
    assert_eq!((Whirlpool::BLOCK_LEN, Whirlpool::OUTPUT_LEN), (64, 64));
}

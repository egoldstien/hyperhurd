//! Every hash of `rsa::HashAlg` over this crate's own implementations, as the caller-side `RsaHasher`.
// Shared by two test targets; each uses part of it.
#![allow(dead_code)]

use cryptokit::md2::md2;
use cryptokit::md5::md5;
use cryptokit::rsa::{HashAlg, RsaHasher};
use cryptokit::sha1::sha1;
use cryptokit::sha2::{sha224, sha256, sha384, sha512, sha512_t};
use cryptokit::sha3::{sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256};

/// Every `HashAlg` of this crate.
pub const EVERY_HASH: [HashAlg; 15] = [
    HashAlg::Md2,
    HashAlg::Md5,
    HashAlg::Sha1,
    HashAlg::Sha224,
    HashAlg::Sha256,
    HashAlg::Sha384,
    HashAlg::Sha512,
    HashAlg::Sha512_224,
    HashAlg::Sha512_256,
    HashAlg::Sha3_224,
    HashAlg::Sha3_256,
    HashAlg::Sha3_384,
    HashAlg::Sha3_512,
    HashAlg::Shake128,
    HashAlg::Shake256,
];

pub fn digest(alg: HashAlg, msg: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Md2 => md2(msg).to_vec(),
        HashAlg::Md5 => md5(msg).to_vec(),
        HashAlg::Sha1 => sha1(msg).to_vec(),
        HashAlg::Sha224 => sha224(msg).to_vec(),
        HashAlg::Sha256 => sha256(msg).to_vec(),
        HashAlg::Sha384 => sha384(msg).to_vec(),
        HashAlg::Sha512 => sha512(msg).to_vec(),
        HashAlg::Sha512_224 => sha512_t(224, msg).unwrap().as_bytes().to_vec(),
        HashAlg::Sha512_256 => sha512_t(256, msg).unwrap().as_bytes().to_vec(),
        HashAlg::Sha3_224 => sha3_224(msg).to_vec(),
        HashAlg::Sha3_256 => sha3_256(msg).to_vec(),
        HashAlg::Sha3_384 => sha3_384(msg).to_vec(),
        HashAlg::Sha3_512 => sha3_512(msg).to_vec(),
        HashAlg::Shake128 => xof(alg, msg, 32),
        HashAlg::Shake256 => xof(alg, msg, 64),
        _ => unreachable!("a hash these tests do not know"),
    }
}

pub fn xof(alg: HashAlg, msg: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    match alg {
        HashAlg::Shake128 => shake128(msg, &mut out),
        HashAlg::Shake256 => shake256(msg, &mut out),
        _ => unreachable!("not a SHAKE"),
    }
    out
}

pub struct AllHasher;

impl RsaHasher for AllHasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        digest(alg, &parts.concat())
    }

    fn xof(&self, alg: HashAlg, parts: &[&[u8]], out_len: usize) -> Option<Vec<u8>> {
        alg.is_shake().then(|| xof(alg, &parts.concat(), out_len))
    }
}

/// `SplitMix64` as the crate's `Random`: a deterministic generator for tests. Not a CSPRNG.
pub struct SplitMix(pub u64);

impl cryptokit::random::Random for SplitMix {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), cryptokit::random::RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = (z ^ (z >> 31)).to_le_bytes()[0];
        }
        Ok(())
    }
}

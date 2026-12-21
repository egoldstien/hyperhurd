//! The `tbs` group of rows in ROADMAP.md. The hasher is a fake (see `tests/seam.rs`): sbkit has no real SHA.

use sbkit::hash::HashAlg;
use sbkit::seam::{HashError, Hasher, tbs_hash};

const ALGS: [HashAlg; 5] = [
    HashAlg::Sha1,
    HashAlg::Sha224,
    HashAlg::Sha256,
    HashAlg::Sha384,
    HashAlg::Sha512,
];

/// Deterministic, NOT cryptographic: FNV-1a over the concatenated parts, expanded to `alg.len()` bytes.
struct FakeHasher;

impl Hasher for FakeHasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Result<Vec<u8>, HashError> {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ alg.len() as u64;
        for b in parts.iter().flat_map(|p| p.iter()) {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        Ok((0..alg.len())
            .map(|i| h.to_le_bytes()[i % 8] ^ u8::try_from(i).unwrap())
            .collect())
    }
}

/// Returns a digest of the wrong length.
struct ShortHasher;

impl Hasher for ShortHasher {
    fn digest(&self, _: HashAlg, _: &[&[u8]]) -> Result<Vec<u8>, HashError> {
        Ok(vec![0; 3])
    }
}

/// Refuses every algorithm.
struct NoHasher;

impl Hasher for NoHasher {
    fn digest(&self, alg: HashAlg, _: &[&[u8]]) -> Result<Vec<u8>, HashError> {
        Err(HashError::Unsupported(alg))
    }
}

#[test]
fn hash_is_over_the_supplied_bytes() {
    let tbs = [0x30, 0x03, 0x02, 0x01, 0x05];
    let got = tbs_hash(&FakeHasher, HashAlg::Sha256, &tbs).unwrap();
    // Exactly the bytes supplied, hashed as one part.
    assert_eq!(got, FakeHasher.digest(HashAlg::Sha256, &[&tbs]).unwrap());
    // One byte changed, or one byte dropped, gives another digest: nothing is trimmed or re-encoded.
    let mut other = tbs;
    other[4] = 0x06;
    assert_ne!(got, tbs_hash(&FakeHasher, HashAlg::Sha256, &other).unwrap());
    assert_ne!(
        got,
        tbs_hash(&FakeHasher, HashAlg::Sha256, &tbs[..4]).unwrap()
    );
    // The hasher's refusal is passed through.
    assert_eq!(
        tbs_hash(&NoHasher, HashAlg::Sha1, &tbs),
        Err(HashError::Unsupported(HashAlg::Sha1))
    );
}

#[test]
fn length_follows_the_entry_type() {
    for alg in ALGS {
        let d = tbs_hash(&FakeHasher, alg, b"tbs").unwrap();
        assert_eq!(d.len(), alg.len(), "{alg:?}");
    }
    assert_eq!(
        tbs_hash(&ShortHasher, HashAlg::Sha384, b"tbs"),
        Err(HashError::BadLength {
            alg: HashAlg::Sha384,
            got: 3
        })
    );
}

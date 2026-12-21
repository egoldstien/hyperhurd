//! MD5 against the RFC 1321 appendix A.5 test suite, split invariance and the padding edges.
//!
//! The seven strings and digests are the ones the RFC prints under "MD5 test suite" (read through `primarysource`,
//! `docs/notes/legacy-tls.md`). The boundary-length digests come from an independent implementation outside the
//! repository (`docs/notes/oracles.md`).

mod common;
use common::{hex, pattern};
use tlskit::hash::Hash;
use tlskit::md5::{Md5, md5};

#[test]
fn rfc1321_a5_test_suite() {
    let cases: [(&[u8], &str); 7] = [
        (b"", "d41d8cd98f00b204e9800998ecf8427e"),
        (b"a", "0cc175b9c0f1b6a831c399e269772661"),
        (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
        (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ];
    for (msg, want) in cases {
        assert_eq!(hex(&md5(msg)), want, "MD5 of {msg:?}");
    }
}

#[test]
fn md5_is_split_invariant_and_the_trait_agrees() {
    for n in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1000] {
        let data = pattern(n);
        let whole = md5(&data);
        for cut in [0, 1, n / 2, n.saturating_sub(1), n] {
            let mut h = Md5::new();
            h.update(&data[..cut.min(n)]);
            h.update(&data[cut.min(n)..]);
            assert_eq!(h.finalize().as_bytes(), whole, "n={n} cut={cut}");
        }
        assert_eq!(Md5::digest(&data).as_bytes(), whole);
    }
    assert_eq!(Md5::OUTPUT_LEN, 16);
    assert_eq!(Md5::BLOCK_LEN, 64);
}

#[test]
fn md5_padding_edges_match_the_oracle() {
    // MD5 of `pattern(n)` where the padding spills into a second block (55, 56) and at the block edges. Produced
    // with Python 3 hashlib (docs/notes/oracles.md); RFC 1321 itself prints no such vector.
    let want: [(usize, &str); 6] = [
        (55, "52c0e574e1198de5fe3f8f11440dcb1b"),
        (56, "46c9907fc908ee68b1e7b8e71286a518"),
        (63, "a62f6d59e837867693f042f5b8f5a236"),
        (64, "7160b8fb5e9e4023d549c3971fbaeead"),
        (65, "70bd662e7aefbda85a0f7244167b7897"),
        (128, "10b2da1a82f16d99a81a7203fe9f02cb"),
    ];
    for (n, w) in want {
        assert_eq!(hex(&md5(&pattern(n))), w, "n={n}");
    }
}

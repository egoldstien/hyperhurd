//! MD4 (RFC 1320 appendix A.5, MS-NLMP 4.2.2.1.2) and MD2 (RFC 1319 appendix A.5) cases.

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::too_many_lines
)]

use crate::util::{hex, pattern};
use cryptokit::hash::Hash;

const RFC_INPUTS: [&[u8]; 7] = [
    b"",
    b"a",
    b"abc",
    b"message digest",
    b"abcdefghijklmnopqrstuvwxyz",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
];

/// The seven strings of the two RFCs' test suites, the RFC's own digests.
#[cfg(feature = "md4")]
pub fn all_md4() {
    use cryptokit::md4::{Md4, md4};
    let want = [
        "31d6cfe0d16ae931b73c59d7e0c089c0",
        "bde52cb31de33e46245e05fbdbd6fb24",
        "a448017aaf21d8525fc10ae87aa6729d",
        "d9130a8164549fe818874806e1c7014b",
        "d79e1c308aa5bbcdeea8ed63df412da9",
        "043f8582f241db351ce627e153e7f0e4",
        "e33b4ddc9c38f2199c3e7b164fcc0536",
    ];
    for (input, want) in RFC_INPUTS.iter().zip(want) {
        assert_eq!(
            hex(&md4(input)),
            want,
            "{:?}",
            String::from_utf8_lossy(input)
        );
        assert_eq!(hex(Md4::digest(input).as_bytes()), want);
    }
    // MS-NLMP 4.2.2.1.2: NTOWFv1("Password") is MD4 of the UTF-16LE password
    let utf16: Vec<u8> = "Password"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(hex(&md4(&utf16)), "a4f49c406510bdcab6824ee7c30fd852");
    split_invariance::<Md4>();
    padding_edges::<Md4>(&[55, 56, 57, 63, 64, 65, 119, 120, 121, 128, 129]);
}

#[cfg(feature = "md2")]
pub fn all_md2() {
    use cryptokit::md2::{Md2, md2};
    let want = [
        "8350e5a3e24c153df2275c9f80692773",
        "32ec01ec4a6dac72c0ab96fb34c0b5d1",
        "da853b0d3f88d99b30283a69e6ded6bb",
        "ab4f496bfb2a530b219ff33031fe06b0",
        "4e8ddff3650292ab5a4108c3aa47940b",
        "da33def2a42df13975352846c30338cd",
        "d5976f79d83d3a0dc9806c3c66f3efd8",
    ];
    for (input, want) in RFC_INPUTS.iter().zip(want) {
        assert_eq!(
            hex(&md2(input)),
            want,
            "{:?}",
            String::from_utf8_lossy(input)
        );
        assert_eq!(hex(Md2::digest(input).as_bytes()), want);
    }
    split_invariance::<Md2>();
    padding_edges::<Md2>(&[15, 16, 17, 31, 32, 33, 47, 48, 49]);
}

/// Feeding the message in pieces of every size from 1 to 70 gives the one-shot digest.
fn split_invariance<H: Hash>() {
    let data = pattern(300);
    let want = H::digest(&data);
    for piece in 1..70 {
        let mut h = H::new();
        for c in data.chunks(piece) {
            h.update(c);
        }
        assert_eq!(h.finalize(), want, "pieces of {piece}");
    }
}

/// At the lengths where the padding spills into another block, the in-place and by-value finishers agree and the
/// digest is not that of the neighbouring length (a padding that dropped a byte would collide with it).
fn padding_edges<H: Hash>(lens: &[usize]) {
    let mut seen = Vec::new();
    for &len in lens {
        let data = pattern(len);
        let one = H::digest(&data);
        let mut h = H::new();
        h.update(&data);
        assert_eq!(h.finalize_reset(), one, "{len}");
        assert!(!seen.contains(&one.as_bytes().to_vec()), "{len} collides");
        seen.push(one.as_bytes().to_vec());
    }
}

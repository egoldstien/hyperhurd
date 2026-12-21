//! CRC-32 (RFC 1952 appendix 8; the CRC MS-NLMP means). The vector is MS-NLMP section 4.2.2.4: the CRC-32 of the
//! UTF-16LE octets of "Plaintext" is `7d 84 aa 93` on the wire, which is `0x93aa847d` little-endian. Oracle data
//! (labelled): Python `zlib.crc32` of the same inputs, and the well-known check value of the ASCII digits "123456789"
//! (`0xcbf43926`), which no constant of this crate was taken from.
#![cfg(feature = "crc32")]

use cryptokit::crc32::{crc32, update};

#[test]
fn ms_nlmp_example() {
    let pt: Vec<u8> = "Plaintext"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(crc32(&pt).to_le_bytes(), [0x7d, 0x84, 0xaa, 0x93]);
}

#[test]
fn check_values_and_streaming() {
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b"a"), 0xe8b7_be43);
    assert_eq!(crc32(&[0u8; 32]), 0x190a_55ad);
    let whole = crc32(b"hello world, this is a longer message");
    assert_eq!(whole, 0xfc17_84f7);
    let part = update(update(0, b"hello world, "), b"this is a longer message");
    assert_eq!(part, whole);
}

/// `NTLMSSP` signs and seals with the CRC of the **plaintext** (`ntlm::mac_legacy`, `ntlm::seal_legacy`), so a table
/// indexed by the message octets is a cache-timing channel on the message. The CRC is computed bit by bit with a mask,
/// and the source has no table (`docs/notes/review-round9.md`). Timing cannot be asserted here; the source scan fails
/// if a table indexed by the running value comes back, and the equivalence test below pins the value.
#[test]
fn the_crc_has_no_table_indexed_by_the_message() {
    let src = include_str!("../src/crc32.rs");
    let code = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!code.contains("TABLE"), "a lookup table indexed by data");
    assert!(!code.contains("static "), "a table");
}

/// The bit-by-bit CRC equals a byte-table CRC of the same polynomial (RFC 1952 appendix 8) for every length around
/// the places a loop could go wrong, over a message that is not periodic.
#[test]
fn equals_a_table_driven_reference() {
    let mut table = [0u32; 256];
    for (n, t) in table.iter_mut().enumerate() {
        let mut c = u32::try_from(n).unwrap();
        for _ in 0..8 {
            c = if c & 1 == 1 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *t = c;
    }
    let reference = |crc: u32, data: &[u8]| {
        let mut c = crc ^ 0xffff_ffff;
        for &b in data {
            c = table[usize::from(c.to_le_bytes()[0] ^ b)] ^ (c >> 8);
        }
        c ^ 0xffff_ffff
    };
    let msg: Vec<u8> = (0..300u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes()[0])
        .collect();
    for len in [
        0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 63, 64, 65, 255, 256, 300,
    ] {
        assert_eq!(crc32(&msg[..len]), reference(0, &msg[..len]), "len {len}");
        for seed in [0u32, 1, 0xffff_ffff, 0x1234_5678] {
            assert_eq!(update(seed, &msg[..len]), reference(seed, &msg[..len]));
        }
    }
}

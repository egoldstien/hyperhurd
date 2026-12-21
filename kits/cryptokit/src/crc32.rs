//! CRC-32 as MS-NLMP uses it for the signature of NTLM without extended session security (MS-NLMP section 6 names
//! `CRC32(M)` "a 32-bit CRC calculated over M", without a polynomial).
//!
//! The algorithm is that of RFC 1952 appendix 8 (reflected, polynomial `0xedb88320`, preset and final complement),
//! which that RFC also cites as ISO 3309 and ITU-T V.42. That this is the CRC MS-NLMP means is checked by its own
//! example (section 4.2.2.4: the CRC-32 of the UTF-16LE "Plaintext" is `7d 84 aa 93` in transmission order, that is
//! the little-endian octets of `0x93aa847d`). The message it covers is the plaintext that NTLM then encrypts, so
//! the computation is bit by bit with a mask and has no table indexed by the message (a table would be a cache-timing
//! channel on the plaintext; `docs/notes/review-round9.md`).

/// Updates a running CRC-32 with `data` (RFC 1952 `update_crc`; start from 0, no conditioning is left to the caller).
///
/// Bit by bit, with the polynomial selected by a mask: no table is indexed by the message, so the time and the memory
/// addresses touched do not depend on the octets. NTLM signs and seals with the CRC of the plaintext.
#[must_use]
pub fn update(crc: u32, data: &[u8]) -> u32 {
    let mut c = crc ^ 0xffff_ffff;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(c & 1));
        }
    }
    c ^ 0xffff_ffff
}

/// The CRC-32 of `data`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    update(0, data)
}

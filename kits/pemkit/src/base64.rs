//! Strict base64 (the RFC 4648 §4 alphabet), no dependency.
//!
//! The decoder takes no whitespace (the PEM layer removes line ends), requires the `=` padding, accepts it only
//! at the very end and refuses nonzero trailing bits, so each octet string has exactly one encoding. RFC 4648
//! §3.5¶2 says a decoder MAY reject nonzero pad bits "where the alteration is critical"; RFC 7468 §14¶2 warns
//! about ambiguity for fingerprints; refusing them is this crate's policy (`docs/notes/pem.md`).

use crate::error::PemError;
use alloc::string::String;
use alloc::vec::Vec;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode with padding and no line breaks.
#[must_use]
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

const fn value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode strictly.
///
/// # Errors
///
/// [`PemError::BadBase64`] for a character outside the alphabet or a misplaced `=`,
/// [`PemError::BadPadding`] for a length that is not a multiple of four or padding of the wrong size,
/// [`PemError::NonCanonical`] for nonzero unused bits.
pub fn decode(text: &[u8]) -> Result<Vec<u8>, PemError> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    match decode_into(text, &mut out) {
        Ok(()) => Ok(out),
        Err(e) => {
            // The octets decoded so far may be part of a secret.
            crate::zeroize::zeroize_vec(&mut out);
            Err(e)
        }
    }
}

fn decode_into(text: &[u8], out: &mut Vec<u8>) -> Result<(), PemError> {
    if text.len() % 4 != 0 {
        return Err(PemError::BadPadding);
    }
    let pad = text.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return Err(PemError::BadPadding);
    }
    let body = &text[..text.len() - pad];
    for quad in body.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in quad.iter().enumerate() {
            let v = value(c).ok_or(PemError::BadBase64)?;
            n |= u32::from(v) << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        let produced = match quad.len() {
            4 => 3,
            3 => 2,
            2 => 1,
            _ => return Err(PemError::BadPadding),
        };
        // Unused low bits of the last character must be zero.
        if produced < 3 && bytes[1 + produced..].iter().any(|&b| b != 0) {
            return Err(PemError::NonCanonical);
        }
        out.extend_from_slice(&bytes[1..=produced]);
    }
    Ok(())
}

//! The base64 of a public key pin: the RFC 4648 section 4 alphabet with padding. Private to [`crate::spki`] and
//! [`crate::pin`]; pins are public values, so nothing here is constant-time.
//!
//! The decoder is strict: no white space or line breaks, a length that is a multiple of four, `=` only as the last one
//! or two characters, and zero pad bits (RFC 4648 section 3.5 lets a decoder reject the others), so that each octet
//! string has exactly one text.

use alloc::string::String;
use alloc::vec::Vec;

/// RFC 4648 section 4, table 1.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes with padding and no line breaks.
pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes(group);
        for i in 0..4 {
            // A group of one octet has two characters, of two octets three; `=` fills the rest.
            out.push(if i <= chunk.len() {
                char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    out
}

/// Decodes the canonical text of [`encode`]; `None` for any other.
pub(crate) fn decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 != 0 {
        return None;
    }
    let pad = text.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for quad in text[..text.len() - pad].chunks(4) {
        let mut n = 0u32;
        for (i, c) in quad.iter().enumerate() {
            let value = ALPHABET.iter().position(|a| a == c)?;
            n |= u32::try_from(value).ok()? << (18 - 6 * i);
        }
        let octets = n.to_be_bytes();
        // `quad` has four characters, or two or three before the padding.
        let produced = quad.len() - 1;
        if octets[1 + produced..].iter().any(|&b| b != 0) {
            return None;
        }
        out.extend_from_slice(&octets[1..=produced]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    /// RFC 4648 section 10, the BASE64 vectors.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn the_rfc4648_vectors_encode_and_decode() {
        for (octets, text) in VECTORS {
            assert_eq!(encode(octets.as_bytes()), text);
            assert_eq!(decode(text.as_bytes()).as_deref(), Some(octets.as_bytes()));
        }
    }

    #[test]
    fn every_character_of_the_alphabet_has_its_value() {
        // 48 octets whose sextets are 0 to 63 in order.
        let text = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let octets = decode(text.as_bytes()).unwrap();
        assert_eq!(octets.len(), 48);
        assert_eq!(octets[..3], [0x00, 0x10, 0x83]);
        assert_eq!(octets[45..], [0xf3, 0xdf, 0xbf]);
        assert_eq!(encode(&octets), text);
    }

    #[test]
    fn every_other_text_is_refused() {
        for bad in [
            "Zg",       // no padding
            "Zg=",      // short padding
            "Zg===",    // not a multiple of four
            "Z===",     // three pad characters
            "====",     // only padding
            "Zg==Zg==", // padding in the middle
            "Zm=v",     // padding in the middle of a group
            "Zh==",     // nonzero pad bits
            "Zm9=",     // nonzero pad bits
            "Zm9v\n",   // a line break
            "Zm 9",     // white space
            "Zm9-",     // the URL-safe alphabet (section 5)
            "Zm9_",
        ] {
            assert_eq!(decode(bad.as_bytes()), None, "{bad:?}");
        }
    }
}

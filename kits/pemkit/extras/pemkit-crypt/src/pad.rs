//! Padding removal and the shape check that tell a right password from a wrong one.
//!
//! The padding of AES-CBC-Pad is `16 - (len mod 16)` octets each of that value (RFC 8018 Appendix B.2.5¶2, lines
//! 1808-1838, which names RFC 5652 for the operation). The check runs over the last 16 octets with masks and no
//! data-dependent branch or early exit; it is "constant time" in the same loose sense as tlskit's `ct::eq`: the
//! source has no secret-dependent branch, nothing here has been measured on hardware.

use berkit::Mode;
use berkit::integer;
use berkit::tag::{Class, Tag};
use berkit::tlv::{Limits, Tlv};
use tlskit::ct;

/// Bounds for the plaintext shape check (policy, the same as pemkit's reader: depth 32, 16 MiB).
pub(crate) const LIMITS: Limits = Limits {
    max_depth: 32,
    max_content_length: 1 << 24,
};

/// `(n, ok)` for CBC plaintext `buf` of at least 16 octets: `n` is the length without padding when `ok`, and
/// `buf.len()` otherwise. `ok` needs the last octet `p` in `1..=16` and the last `p` octets all equal to `p`.
pub(crate) fn unpad(buf: &[u8]) -> (usize, bool) {
    let len = buf.len();
    debug_assert!(len >= 16);
    let p = u32::from(buf[len - 1]);
    // Zero exactly when p is in 1..=16 (p - 1 wraps for p == 0).
    let mut bad = p.wrapping_sub(1) >> 4;
    for j in 0..16u32 {
        let b = u32::from(buf[len - 1 - j as usize]);
        // All ones when j < p (j - p is negative), all zeros otherwise.
        let inside = 0u32.wrapping_sub(j.wrapping_sub(p) >> 31);
        bad |= (b ^ p) & inside;
    }
    // `bad` is zero exactly when every check passed. Its low octet is nonzero whenever it is nonzero: the byte
    // terms are at most 255, and the range term is 1 to 15 for p in 17..=255 and 0x0FFF_FFFF for p == 0.
    #[allow(clippy::cast_possible_truncation)]
    let ok = ct::is_zero_u8(bad as u8);
    let stripped = len.wrapping_sub(p as usize);
    // Both are plain values; the choice between them is made without a branch.
    let n = ct::select_u64(ok, stripped as u64, len as u64);
    #[allow(clippy::cast_possible_truncation)]
    (n as usize, ok)
}

const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
const INTEGER: Tag = Tag::new(Class::Universal, false, 2);
const OCTET_STRING: Tag = Tag::new(Class::Universal, false, 4);
const OID: Tag = Tag::new(Class::Universal, false, 6);

/// What the plaintext must look like before it is believed: the key container the caller expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    /// `PrivateKeyInfo`: `SEQUENCE { INTEGER 0 or 1, SEQUENCE { OID, ... }, OCTET STRING, ... }` (RFC 5958 section 2).
    Pkcs8,
    /// `RSAPrivateKey`: `SEQUENCE { INTEGER 0 or 1, INTEGER, ... }` (RFC 8017 A.1.2).
    Rsa,
    /// `ECPrivateKey`: `SEQUENCE { INTEGER 1, OCTET STRING, ... }` (RFC 5915 section 3).
    Ec,
    /// Any other label: a SEQUENCE that starts with an INTEGER.
    Other,
}

impl Shape {
    /// The shape for a legacy PEM label.
    pub(crate) fn of_label(label: &str) -> Self {
        match label {
            "PRIVATE KEY" => Self::Pkcs8,
            "RSA PRIVATE KEY" => Self::Rsa,
            "EC PRIVATE KEY" => Self::Ec,
            _ => Self::Other,
        }
    }
}

/// True when `data` is exactly one well-formed BER element (all of it, to the bottom) of the given [`Shape`]. A wrong
/// password makes random octets, which are almost never that: the framing, the version and the first fields must
/// all come out right as well as the padding. The algorithm and the key are not interpreted here.
pub(crate) fn looks_like(data: &[u8], shape: Shape) -> bool {
    let Ok(top) = Tlv::parse_exact(data, Mode::Ber, &LIMITS) else {
        return false;
    };
    // `parse_exact` has validated the whole tree, depth first.
    if top.tag() != SEQUENCE {
        return false;
    }
    let mut kids = Vec::new();
    for c in top.children() {
        let Ok(c) = c else { return false };
        kids.push(c);
    }
    let version = |t: &Tlv<'_>| -> Option<u64> {
        if t.tag() != INTEGER {
            return None;
        }
        integer::decode(t.content(), Mode::Ber).ok()?.to_u64()
    };
    let Some(first) = kids.first() else {
        return false;
    };
    match shape {
        Shape::Other => first.tag() == INTEGER,
        Shape::Pkcs8 => {
            matches!(version(first), Some(0 | 1))
                && kids.get(1).is_some_and(|a| {
                    a.tag() == SEQUENCE
                        && a.children()
                            .next()
                            .is_some_and(|o| o.is_ok_and(|o| o.tag() == OID))
                })
                && kids.get(2).is_some_and(|k| k.tag() == OCTET_STRING)
        }
        Shape::Rsa => {
            matches!(version(first), Some(0 | 1)) && kids.get(1).is_some_and(|n| n.tag() == INTEGER)
        }
        Shape::Ec => {
            version(first) == Some(1) && kids.get(1).is_some_and(|k| k.tag() == OCTET_STRING)
        }
    }
}

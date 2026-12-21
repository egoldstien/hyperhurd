//! The Internet checksum: verification, and the sum the IPv4 header encoder complements.
//!
//! RFC 1071 1: adjacent octets are paired into 16-bit words and summed in ones' complement; a
//! receiver sums everything including the checksum field and expects all ones. An odd length is
//! padded with a zero octet that is not transmitted.

use super::protocol;

/// The ones' complement sum of the parts, read as one byte string.
///
/// Every part except the last must have an even length.
fn sum_parts(parts: &[&[u8]]) -> u16 {
    let mut total: u64 = 0;
    for part in parts {
        let mut words = part.chunks_exact(2);
        for word in &mut words {
            total += u64::from(u16::from_be_bytes([word[0], word[1]]));
        }
        if let [last] = words.remainder() {
            total += u64::from(*last) << 8;
        }
    }
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    u16::try_from(total).unwrap_or(u16::MAX)
}

/// The ones' complement sum of `bytes` (RFC 1071 1), before complementing.
#[must_use]
pub fn sum(bytes: &[u8]) -> u16 {
    sum_parts(&[bytes])
}

/// Whether `bytes`, checksum field included, sum to all ones.
#[must_use]
pub fn verify(bytes: &[u8]) -> bool {
    sum(bytes) == 0xffff
}

/// The IPv4 pseudo-header: source, destination, zero, protocol, length (RFC 9293 3.1 Figure 2).
#[must_use]
pub fn pseudo_header_v4(src: [u8; 4], dst: [u8; 4], protocol: u8, length: u16) -> [u8; 12] {
    let mut out = [0; 12];
    out[..4].copy_from_slice(&src);
    out[4..8].copy_from_slice(&dst);
    out[9] = protocol;
    out[10..].copy_from_slice(&length.to_be_bytes());
    out
}

/// The IPv6 pseudo-header: source, destination, 32-bit length, zero, next header (RFC 8200 8.1).
///
/// `dst` is the final destination, which differs from the header's destination while a routing
/// header still has segments left.
#[must_use]
pub fn pseudo_header_v6(src: [u8; 16], dst: [u8; 16], next_header: u8, length: u32) -> [u8; 40] {
    let mut out = [0; 40];
    out[..16].copy_from_slice(&src);
    out[16..32].copy_from_slice(&dst);
    out[32..36].copy_from_slice(&length.to_be_bytes());
    out[39] = next_header;
    out
}

/// Whether a TCP segment or UDP datagram carried over IPv4 has a matching checksum.
///
/// `segment` is exactly the transport header and data. A segment longer than the pseudo-header can
/// state does not verify. A zero UDP checksum is not special here: see [`udp_v4`].
#[must_use]
pub fn verify_transport_v4(src: [u8; 4], dst: [u8; 4], protocol: u8, segment: &[u8]) -> bool {
    u16::try_from(segment.len()).is_ok_and(|length| {
        let pseudo = pseudo_header_v4(src, dst, protocol, length);
        sum_parts(&[&pseudo, segment]) == 0xffff
    })
}

/// Whether an upper-layer packet carried over IPv6 has a matching checksum.
#[must_use]
pub fn verify_transport_v6(src: [u8; 16], dst: [u8; 16], next_header: u8, segment: &[u8]) -> bool {
    u32::try_from(segment.len()).is_ok_and(|length| {
        let pseudo = pseudo_header_v6(src, dst, next_header, length);
        sum_parts(&[&pseudo, segment]) == 0xffff
    })
}

/// The outcome of checking a UDP checksum, where zero has a meaning of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The checksum matches.
    Valid,
    /// The checksum does not match, or is zero where zero is not allowed.
    Invalid,
    /// The sender generated none (a zero field over IPv4, RFC 768).
    NotPresent,
}

impl Verdict {
    fn from_match(ok: bool) -> Self {
        if ok { Self::Valid } else { Self::Invalid }
    }
}

/// Checks a UDP datagram over IPv4. `datagram` is exactly the UDP Length octets.
#[must_use]
pub fn udp_v4(src: [u8; 4], dst: [u8; 4], datagram: &[u8]) -> Verdict {
    if datagram.get(6..8) == Some(&[0, 0]) {
        return Verdict::NotPresent;
    }
    Verdict::from_match(verify_transport_v4(src, dst, protocol::UDP, datagram))
}

/// Checks a UDP datagram over IPv6, where a zero checksum is invalid (RFC 8200 8.1).
///
/// The tunnel zero-checksum mode that RFC 8200 8.1 allows as an exception is not implemented.
#[must_use]
pub fn udp_v6(src: [u8; 16], dst: [u8; 16], datagram: &[u8]) -> Verdict {
    let zero = datagram.get(6..8) == Some(&[0, 0]);
    Verdict::from_match(!zero && verify_transport_v6(src, dst, protocol::UDP, datagram))
}

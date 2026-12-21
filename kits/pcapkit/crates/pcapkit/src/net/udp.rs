//! The UDP header (RFC 768) and the surplus area (RFC 9868 7).

use super::{Error, Flags, Layer, be16};

/// Length of the UDP header, and the smallest legal UDP Length.
pub const HEADER_LEN: usize = 8;

/// A decoded UDP datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// Source port; zero means unused.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// The UDP Length field: header plus data.
    pub length: u16,
    /// The checksum as transmitted; zero means none over IPv4.
    pub checksum: u16,
    /// Header and data: the octets the checksum covers, clipped to the input.
    pub raw: &'a [u8],
    /// The data.
    pub payload: &'a [u8],
    /// The surplus area: input after UDP Length (RFC 9868 7). Never parsed.
    pub trailer: &'a [u8],
    /// Anomalies of this layer.
    pub flags: Flags,
}

/// Decodes a UDP datagram. `bytes` is the IP payload.
///
/// A UDP Length beyond `bytes` sets [`Flags::TRUNCATED`] and the payload is clipped. A caller that
/// knows `bytes` is the complete IP payload should treat that as an invalid datagram (RFC 9868 10);
/// [`super::decode`] does, and reports [`Flags::BAD_LENGTH`].
///
/// # Errors
///
/// Fails when fewer than eight octets are given or the UDP Length is below eight.
pub fn parse(bytes: &[u8]) -> Result<Datagram<'_>, Error> {
    if bytes.len() < HEADER_LEN {
        return Err(Error::Truncated {
            layer: Layer::Udp,
            need: HEADER_LEN,
            have: bytes.len(),
        });
    }
    let length = be16(bytes, 4);
    let stated = usize::from(length);
    if stated < HEADER_LEN {
        return Err(Error::BadLength {
            layer: Layer::Udp,
            value: stated,
        });
    }
    let mut flags = Flags::EMPTY;
    if stated > bytes.len() {
        flags.insert(Flags::TRUNCATED);
    }
    let (raw, trailer) = bytes.split_at(stated.min(bytes.len()));
    Ok(Datagram {
        src_port: be16(bytes, 0),
        dst_port: be16(bytes, 2),
        length,
        checksum: be16(bytes, 6),
        raw,
        payload: &raw[HEADER_LEN..],
        trailer,
        flags,
    })
}

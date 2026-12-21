//! The TCP header (RFC 9293 3.1) and its options (RFC 9293 3.2, RFC 7323 2.2 and 3.2).
//!
//! Segments are decoded one by one; nothing is reassembled and no option is acted on.

use super::{Error, Flags, Layer, array, be16, be32, next_option};

/// Length of a header without options: a data offset of five.
pub const MIN_HEADER_LEN: usize = 20;

/// Largest header: a data offset of fifteen.
pub const MAX_HEADER_LEN: usize = 60;

/// Largest window-scale shift count (RFC 7323 2.3).
pub const MAX_WINDOW_SHIFT: u8 = 14;

/// The eight control bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Control(pub u8);

impl Control {
    /// Congestion window reduced.
    pub const CWR: u8 = 0x80;
    /// ECN echo.
    pub const ECE: u8 = 0x40;
    /// The urgent pointer is significant.
    pub const URG: u8 = 0x20;
    /// The acknowledgment number is significant.
    pub const ACK: u8 = 0x10;
    /// Push.
    pub const PSH: u8 = 0x08;
    /// Reset.
    pub const RST: u8 = 0x04;
    /// Synchronise.
    pub const SYN: u8 = 0x02;
    /// No more data from the sender.
    pub const FIN: u8 = 0x01;

    /// Whether every bit of `bits` is set.
    #[must_use]
    pub const fn has(self, bits: u8) -> bool {
        self.0 & bits == bits
    }
}

/// One TCP option other than end and no-operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpOption<'a> {
    /// Kind 2.
    MaximumSegmentSize(u16),
    /// Kind 3: the shift count as sent.
    WindowScale(u8),
    /// Kind 8.
    Timestamps {
        /// `TSval`.
        value: u32,
        /// `TSecr`, meaningful only with ACK set.
        echo_reply: u32,
    },
    /// Any other kind, or a known kind with the wrong length.
    Unknown {
        /// The kind octet.
        kind: u8,
        /// The octets after kind and length.
        data: &'a [u8],
    },
}

impl<'a> TcpOption<'a> {
    /// Whether the option's effect depends on what the connection negotiated, which one segment
    /// does not show.
    #[must_use]
    pub const fn depends_on_connection_state(&self) -> bool {
        matches!(self, Self::WindowScale(_) | Self::Timestamps { .. })
    }

    fn from_parts(kind: u8, data: &'a [u8]) -> Self {
        match (kind, data.len()) {
            (2, 2) => Self::MaximumSegmentSize(be16(data, 0)),
            (3, 1) => Self::WindowScale(data[0]),
            (8, 8) => Self::Timestamps {
                value: be32(data, 0),
                echo_reply: u32::from_be_bytes(array(data, 4)),
            },
            _ => Self::Unknown { kind, data },
        }
    }
}

/// Iterator over the options of a segment.
#[derive(Clone, Debug)]
pub struct Options<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Options<'a> {
    type Item = TcpOption<'a>;

    fn next(&mut self) -> Option<TcpOption<'a>> {
        next_option(&mut self.rest, &mut Flags::default())
            .map(|(kind, data)| TcpOption::from_parts(kind, data))
    }
}

/// A decoded TCP segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub sequence: u32,
    /// Acknowledgment number.
    pub acknowledgment: u32,
    /// The four reserved bits, kept raw.
    pub reserved: u8,
    /// The control bits.
    pub control: Control,
    /// Window, unscaled.
    pub window: u16,
    /// Checksum as transmitted.
    pub checksum: u16,
    /// Urgent pointer.
    pub urgent: u16,
    /// The whole segment as given.
    pub raw: &'a [u8],
    /// The data, from the data offset to the end of the input.
    pub payload: &'a [u8],
    /// Anomalies of this layer.
    pub flags: Flags,
}

impl<'a> Segment<'a> {
    /// The header length the data offset states, in octets.
    #[must_use]
    pub fn header_len(&self) -> usize {
        self.raw.len().saturating_sub(self.payload.len())
    }

    /// The options in order. The walk stops at a malformed one.
    #[must_use]
    pub fn options(&self) -> Options<'a> {
        Options {
            rest: self
                .raw
                .get(MIN_HEADER_LEN..self.header_len())
                .unwrap_or_default(),
        }
    }
}

/// Decodes a TCP segment. `bytes` is the IP payload.
///
/// # Errors
///
/// Fails when the header is cut short or the data offset is below five. RFC 9293 3.1 does not
/// state the second rule; it is this library's own.
pub fn parse(bytes: &[u8]) -> Result<Segment<'_>, Error> {
    let truncated = |need| Error::Truncated {
        layer: Layer::Tcp,
        need,
        have: bytes.len(),
    };
    if bytes.len() < MIN_HEADER_LEN {
        return Err(truncated(MIN_HEADER_LEN));
    }
    let header_len = usize::from(bytes[12] >> 4) * 4;
    if header_len < MIN_HEADER_LEN {
        return Err(Error::BadHeaderLength {
            layer: Layer::Tcp,
            value: header_len,
        });
    }
    if bytes.len() < header_len {
        return Err(truncated(header_len));
    }
    let reserved = bytes[12] & 0x0f;
    let control = Control(bytes[13]);
    let mut flags = Flags::EMPTY;
    if reserved != 0 {
        flags.insert(Flags::RESERVED_BITS);
    }
    let mut rest = &bytes[MIN_HEADER_LEN..header_len];
    while let Some((kind, data)) = next_option(&mut rest, &mut flags) {
        match TcpOption::from_parts(kind, data) {
            TcpOption::WindowScale(shift) => {
                if shift > MAX_WINDOW_SHIFT {
                    flags.insert(Flags::WINDOW_SCALE_TOO_LARGE);
                }
                if !control.has(Control::SYN) {
                    flags.insert(Flags::WINDOW_SCALE_WITHOUT_SYN);
                }
            }
            TcpOption::Unknown {
                kind: 2 | 3 | 8, ..
            } => flags.insert(Flags::OPTION_BAD_SIZE),
            _ => {}
        }
    }
    Ok(Segment {
        src_port: be16(bytes, 0),
        dst_port: be16(bytes, 2),
        sequence: be32(bytes, 4),
        acknowledgment: be32(bytes, 8),
        reserved,
        control,
        window: be16(bytes, 14),
        checksum: be16(bytes, 16),
        urgent: be16(bytes, 18),
        raw: bytes,
        payload: &bytes[header_len..],
        flags,
    })
}

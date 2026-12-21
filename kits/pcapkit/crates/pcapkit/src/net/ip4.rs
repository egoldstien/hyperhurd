//! The IPv4 header (RFC 791 3.1), decoded and encoded, and fragment recognition.

use std::fmt;

use super::{Error, Flags, Fragment, FragmentSpan, Layer, array, be16, next_option, protocol};
use super::{csum, tcp, udp};

/// Length of a header without options: an IHL of five.
pub const MIN_HEADER_LEN: usize = 20;

/// Largest header: an IHL of fifteen.
pub const MAX_HEADER_LEN: usize = 60;

/// Largest datagram a total-length field can describe.
pub const MAX_DATAGRAM_LEN: u32 = 65_535;

const MAX_FRAGMENT_OFFSET: u16 = 0x1fff;

/// Security, loose and strict source route, record route and stream identifier options (RFC 791 3.1).
const OPT_SECURITY: u8 = 130;
const OPT_LSRR: u8 = 131;
const OPT_SSRR: u8 = 137;
const OPT_RR: u8 = 7;
const OPT_STREAM_ID: u8 = 136;

/// The fields of an IPv4 header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    /// The whole header, options included. [`Header::encode`] takes only the options from it.
    pub raw: &'a [u8],
    /// The type-of-service octet.
    pub tos: u8,
    /// Length of the datagram as stated, header included.
    pub total_length: u16,
    /// The identification field; meaningless when [`Header::is_atomic`].
    pub identification: u16,
    /// The reserved flag bit, which should be zero.
    pub reserved_flag: bool,
    /// Don't fragment.
    pub dont_fragment: bool,
    /// More fragments follow.
    pub more_fragments: bool,
    /// Fragment offset in units of eight octets.
    pub fragment_offset: u16,
    /// Time to live.
    pub ttl: u8,
    /// Protocol of the payload.
    pub protocol: u8,
    /// Header checksum as transmitted.
    pub checksum: u16,
    /// Source address.
    pub src: [u8; 4],
    /// Destination address.
    pub dst: [u8; 4],
}

impl<'a> Header<'a> {
    /// The options area: everything after the fixed twenty octets.
    #[must_use]
    pub fn options_area(&self) -> &'a [u8] {
        self.raw.get(MIN_HEADER_LEN..).unwrap_or_default()
    }

    /// Appends the header to `out` and computes its checksum.
    ///
    /// The fields are written as they stand. The options and their padding are the octets of `raw`
    /// after the first twenty, verbatim, and the header length is that of `raw`; a header with
    /// no options may leave `raw` empty. `checksum` is ignored.
    ///
    /// # Errors
    ///
    /// Fails, leaving `out` as it was, when `raw` is neither empty nor a header length (a multiple
    /// of four from twenty to sixty), the total length is below the header length, or the
    /// fragment offset does not fit its thirteen bits.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let len = match self.raw.len() {
            0 => MIN_HEADER_LEN,
            n @ MIN_HEADER_LEN..=MAX_HEADER_LEN if n % 4 == 0 => n,
            value => return Err(EncodeError::HeaderLength { value }),
        };
        if usize::from(self.total_length) < len {
            return Err(EncodeError::TotalLength {
                value: self.total_length,
            });
        }
        if self.fragment_offset > MAX_FRAGMENT_OFFSET {
            return Err(EncodeError::FragmentOffset {
                value: self.fragment_offset,
            });
        }
        let word = u16::from(self.reserved_flag) << 15
            | u16::from(self.dont_fragment) << 14
            | u16::from(self.more_fragments) << 13
            | self.fragment_offset;
        let mut header = [0; MAX_HEADER_LEN];
        // `len` is at most sixty, so the header length in words fits the nibble.
        header[0] = 0x40 | u8::try_from(len / 4).unwrap_or(0x0f);
        header[1] = self.tos;
        header[2..4].copy_from_slice(&self.total_length.to_be_bytes());
        header[4..6].copy_from_slice(&self.identification.to_be_bytes());
        header[6..8].copy_from_slice(&word.to_be_bytes());
        header[8] = self.ttl;
        header[9] = self.protocol;
        header[12..16].copy_from_slice(&self.src);
        header[16..20].copy_from_slice(&self.dst);
        header[MIN_HEADER_LEN..len].copy_from_slice(if self.raw.is_empty() {
            &[]
        } else {
            self.options_area()
        });
        let checksum = !csum::sum(&header[..len]);
        header[10..12].copy_from_slice(&checksum.to_be_bytes());
        out.extend_from_slice(&header[..len]);
        Ok(())
    }

    /// The options in order, without end and no-operation. The walk stops at a malformed one.
    #[must_use]
    pub fn options(&self) -> Options<'a> {
        Options {
            rest: self.options_area(),
        }
    }

    /// Whether a loose or strict source route option has addresses still to visit: its pointer is
    /// not greater than its length (RFC 791 3.1), so `dst` is only the next of them. An option too
    /// short to hold a pointer counts.
    #[must_use]
    pub fn has_unfinished_source_route(&self) -> bool {
        self.options().any(|option| {
            matches!(option.kind, OPT_LSRR | OPT_SSRR)
                && option
                    .data
                    .first()
                    // The option length counts the type and length octets, which `data` lacks.
                    .is_none_or(|&pointer| usize::from(pointer) <= option.data.len() + 2)
        })
    }

    /// Whether the datagram is atomic (RFC 6864 4): not a fragment and never to be fragmented.
    #[must_use]
    pub const fn is_atomic(&self) -> bool {
        self.dont_fragment && !self.more_fragments && self.fragment_offset == 0
    }

    /// Whether the header checksum matches.
    #[must_use]
    pub fn checksum_ok(&self) -> bool {
        csum::verify(self.raw)
    }
}

/// Why a header could not be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// `raw` is not empty and its length is not a header length.
    HeaderLength {
        /// The length of `raw`, in octets.
        value: usize,
    },
    /// The total length is below the header length.
    TotalLength {
        /// The total length given.
        value: u16,
    },
    /// The fragment offset does not fit in thirteen bits.
    FragmentOffset {
        /// The offset given, in units of eight octets.
        value: u16,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::HeaderLength { value } => write!(f, "IPv4 header length {value} is invalid"),
            Self::TotalLength { value } => {
                write!(f, "IPv4 total length {value} is below the header length")
            }
            Self::FragmentOffset { value } => {
                write!(f, "IPv4 fragment offset {value} does not fit in 13 bits")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

/// One IPv4 option other than end and no-operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpOption<'a> {
    /// The option-type octet.
    pub kind: u8,
    /// The octets after type and length.
    pub data: &'a [u8],
}

/// Iterator over the options of a header.
#[derive(Clone, Debug)]
pub struct Options<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Options<'a> {
    type Item = IpOption<'a>;

    fn next(&mut self) -> Option<IpOption<'a>> {
        next_option(&mut self.rest, &mut Flags::default())
            .map(|(kind, data)| IpOption { kind, data })
    }
}

/// A decoded IPv4 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The header.
    pub header: Header<'a>,
    /// The octets after the header, up to the total length or the end of the input.
    pub payload: &'a [u8],
    /// Set when the offset is not zero or more fragments follow.
    pub fragment: Option<Fragment>,
    /// Anomalies of this layer.
    pub flags: Flags,
}

impl Packet<'_> {
    /// What identifies the datagram a fragment belongs to (RFC 791 3.2): source, destination,
    /// protocol and identification.
    #[must_use]
    pub fn fragment_key(&self) -> Option<([u8; 4], [u8; 4], u8, u16)> {
        let h = &self.header;
        self.fragment
            .map(|_| (h.src, h.dst, h.protocol, h.identification))
    }

    /// The octets of the original payload this fragment states it carries.
    #[must_use]
    pub fn fragment_span(&self) -> Option<FragmentSpan> {
        let stated = usize::from(self.header.total_length).saturating_sub(self.header.raw.len());
        self.fragment.map(|f| FragmentSpan {
            start: f.byte_offset(),
            len: u32::try_from(stated).unwrap_or(u32::MAX),
        })
    }
}

/// Decodes the IPv4 packet at the start of `bytes`.
///
/// Octets after the total length (link-layer padding) are not part of the packet. The header
/// checksum is not checked here: see [`Header::checksum_ok`].
///
/// # Errors
///
/// Fails when the header is cut short, the version is not 4, the IHL is below five, or the total
/// length is below the header length.
pub fn parse(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    let truncated = |need| Error::Truncated {
        layer: Layer::Ip4,
        need,
        have: bytes.len(),
    };
    let Some(&first) = bytes.first() else {
        return Err(truncated(MIN_HEADER_LEN));
    };
    if first >> 4 != 4 {
        return Err(Error::BadVersion { found: first >> 4 });
    }
    let header_len = usize::from(first & 0x0f) * 4;
    if header_len < MIN_HEADER_LEN {
        return Err(Error::BadHeaderLength {
            layer: Layer::Ip4,
            value: header_len,
        });
    }
    if bytes.len() < header_len {
        return Err(truncated(header_len));
    }
    let total_length = be16(bytes, 2);
    let total = usize::from(total_length);
    if total < header_len {
        return Err(Error::BadLength {
            layer: Layer::Ip4,
            value: total,
        });
    }
    let word = be16(bytes, 6);
    let header = Header {
        raw: &bytes[..header_len],
        tos: bytes[1],
        total_length,
        identification: be16(bytes, 4),
        reserved_flag: word & 0x8000 != 0,
        dont_fragment: word & 0x4000 != 0,
        more_fragments: word & 0x2000 != 0,
        fragment_offset: word & 0x1fff,
        ttl: bytes[8],
        protocol: bytes[9],
        checksum: be16(bytes, 10),
        src: array(bytes, 12),
        dst: array(bytes, 16),
    };

    let mut flags = Flags::EMPTY;
    if total > bytes.len() {
        flags.insert(Flags::TRUNCATED);
    }
    if header.reserved_flag {
        flags.insert(Flags::RESERVED_BITS);
    }
    let mut options = header.options_area();
    while next_option(&mut options, &mut flags).is_some() {}
    if header.options().any(|option| has_bad_size(&option)) {
        flags.insert(Flags::OPTION_BAD_SIZE);
    }

    let fragment = (header.more_fragments || header.fragment_offset != 0).then(|| Fragment {
        id: u32::from(header.identification),
        offset: header.fragment_offset,
        more: header.more_fragments,
    });
    if let Some(fragment) = fragment {
        flags.insert(fragment_flags(&header, fragment, total - header_len));
    }

    Ok(Packet {
        header,
        payload: &bytes[header_len..total.min(bytes.len())],
        fragment,
        flags,
    })
}

/// Whether an option of a kind whose length RFC 791 3.1 fixes, or gives a pointer octet, is another length: Security
/// is eleven octets, Stream Identifier four (erratum 716), and the route options need room for the pointer.
fn has_bad_size(option: &IpOption<'_>) -> bool {
    match option.kind {
        OPT_SECURITY => option.data.len() != 9,
        OPT_STREAM_ID => option.data.len() != 2,
        OPT_RR | OPT_LSRR | OPT_SSRR => option.data.is_empty(),
        _ => false,
    }
}

/// The fragment anomalies, from the lengths the header states.
fn fragment_flags(header: &Header<'_>, fragment: Fragment, data_len: usize) -> Flags {
    let mut flags = Flags::FRAGMENT;
    if fragment.more && data_len % 8 != 0 {
        flags.insert(Flags::MISALIGNED_FRAGMENT);
    }
    let end = fragment.byte_offset() as usize + data_len + header.raw.len();
    if end > MAX_DATAGRAM_LEN as usize {
        flags.insert(Flags::FRAGMENT_OVERFLOW);
    }
    // RFC 1858 3 and RFC 3128 3.
    let minimum = match header.protocol {
        protocol::TCP => tcp::MIN_HEADER_LEN,
        protocol::UDP => udp::HEADER_LEN,
        _ => 0,
    };
    if fragment.offset == 0 && data_len < minimum {
        flags.insert(Flags::TINY_FRAGMENT);
    }
    if fragment.offset == 1 && header.protocol == protocol::TCP {
        flags.insert(Flags::TCP_FRAGMENT_OFFSET_ONE);
    }
    flags
}

//! The IPv6 header and its extension-header chain (RFC 8200 3 and 4), with fragment recognition,
//! the fixed header's encoder and the final destination a routing header names.

use std::fmt;

use super::{Error, Flags, Fragment, FragmentSpan, Layer, array, be16, be32, protocol, tcp, udp};

/// Length of the fixed header.
pub const HEADER_LEN: usize = 40;

pub use crate::limits::MAX_EXT_HEADERS;

/// Largest payload of a reassembled datagram (RFC 8200 4.5).
pub const MAX_REASSEMBLED_LEN: u32 = 65_535;

const FRAGMENT_HEADER_LEN: usize = 8;

/// The fixed fields of an authentication header (RFC 4302 2).
const AH_MIN_LEN: usize = 12;
/// The `ICMPv6` type, code and checksum, ahead of the message body (RFC 4443 2.1).
const ICMPV6_HEADER_LEN: usize = 4;
/// The ESP security parameters index and sequence number, ahead of the payload data (RFC 4303 2).
const ESP_HEADER_LEN: usize = 8;
/// IPv4 carried as the upper layer (RFC 8200 4.5), and its header without options (RFC 791 3.1).
const PROTOCOL_IPV4: u8 = 4;
const IPV4_MIN_HEADER_LEN: usize = 20;
/// IPv6 carried as the upper layer, which ends the chain of the outer packet (RFC 7112 3).
const PROTOCOL_IPV6: u8 = 41;

const MAX_FLOW_LABEL: u32 = 0x000f_ffff;

/// The Home Address destination option (RFC 6275 6.3).
const OPT_HOME_ADDRESS: u8 = 0xc9;

/// The Jumbo Payload option, which belongs in a hop-by-hop options header (RFC 2675 2).
const OPT_JUMBO_PAYLOAD: u8 = 0xc2;
/// Its Jumbo Payload Length must be greater than this (RFC 2675 2).
const MAX_PAYLOAD_LENGTH: u32 = 65_535;

/// The fields of the fixed header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Traffic class.
    pub traffic_class: u8,
    /// Flow label (20 bits).
    pub flow_label: u32,
    /// Payload length as stated, extension headers included.
    pub payload_length: u16,
    /// Type of the first header after this one.
    pub next_header: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Source address.
    pub src: [u8; 16],
    /// Destination address.
    pub dst: [u8; 16],
}

impl Header {
    /// Appends the forty octets of the fixed header to `out`. Extension headers are not written.
    ///
    /// The fields are written as they stand, the payload length and next header included.
    ///
    /// # Errors
    ///
    /// Fails, leaving `out` as it was, when the flow label does not fit its twenty bits.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.flow_label > MAX_FLOW_LABEL {
            return Err(EncodeError::FlowLabel {
                value: self.flow_label,
            });
        }
        let word = 6 << 28 | u32::from(self.traffic_class) << 20 | self.flow_label;
        out.extend_from_slice(&word.to_be_bytes());
        out.extend_from_slice(&self.payload_length.to_be_bytes());
        out.extend_from_slice(&[self.next_header, self.hop_limit]);
        out.extend_from_slice(&self.src);
        out.extend_from_slice(&self.dst);
        Ok(())
    }
}

/// Why a header could not be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// The flow label does not fit in twenty bits.
    FlowLabel {
        /// The label given.
        value: u32,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::FlowLabel { value } = *self;
        write!(f, "IPv6 flow label {value:#x} does not fit in 20 bits")
    }
}

impl std::error::Error for EncodeError {}

/// The destination address of the upper-layer pseudo-header (RFC 8200 8.1), as far as the packet
/// tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalDestination {
    /// The address the checksum was computed with.
    Address([u8; 16]),
    /// `Segment List[0]` of a segment routing header, the ultimate segment (RFC 8754 4.1). With a
    /// compressed segment list it may be a container and not the address (RFC 9800 6.5), which
    /// the packet does not show: a checksum that matches it holds, one that does not proves
    /// nothing.
    LastSegment([u8; 16]),
    /// A routing type that is not read here, or a routing header whose lengths contradict it.
    Unknown,
}

/// Decodes the fixed header alone and returns it with every octet after it.
///
/// [`parse`] can fail on the extension chain; this still gives the addresses of such a packet.
///
/// # Errors
///
/// Fails when fewer than forty octets are given or the version is not 6.
pub fn parse_header(bytes: &[u8]) -> Result<(Header, &[u8]), Error> {
    if let Some(&first) = bytes.first() {
        if first >> 4 != 6 {
            return Err(Error::BadVersion { found: first >> 4 });
        }
    }
    if bytes.len() < HEADER_LEN {
        return Err(Error::Truncated {
            layer: Layer::Ip6,
            need: HEADER_LEN,
            have: bytes.len(),
        });
    }
    let word = be32(bytes, 0);
    let header = Header {
        traffic_class: bytes[0] << 4 | bytes[1] >> 4,
        flow_label: word & 0x000f_ffff,
        payload_length: be16(bytes, 4),
        next_header: bytes[6],
        hop_limit: bytes[7],
        src: array(bytes, 8),
        dst: array(bytes, 24),
    };
    Ok((header, &bytes[HEADER_LEN..]))
}

/// One extension header of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtHeader<'a> {
    /// Which header this is: the next-header value that announced it.
    pub kind: u8,
    /// The next-header value it carries.
    pub next_header: u8,
    /// The whole header, its first two octets included.
    pub data: &'a [u8],
}

impl<'a> ExtHeader<'a> {
    /// The type-length-value options of a hop-by-hop or destination options header, padding
    /// excluded. Other headers have none.
    #[must_use]
    pub fn options(&self) -> Options<'a> {
        let has_options = matches!(
            self.kind,
            protocol::HOP_BY_HOP | protocol::DESTINATION_OPTIONS
        );
        Options {
            rest: if has_options {
                self.data.get(2..).unwrap_or_default()
            } else {
                &[]
            },
        }
    }
}

/// One option of a hop-by-hop or destination options header (RFC 8200 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ip6Option<'a> {
    /// The option type, whose top two bits say what to do when it is unknown.
    pub kind: u8,
    /// The option data.
    pub data: &'a [u8],
}

/// Iterator over the options of one extension header.
#[derive(Clone, Debug)]
pub struct Options<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Options<'a> {
    type Item = Ip6Option<'a>;

    fn next(&mut self) -> Option<Ip6Option<'a>> {
        next_tlv(&mut self.rest, &mut Flags::default())
    }
}

/// The next option that is not padding. Pad1 is one octet of type zero; every other option has a
/// length that counts only its data.
fn next_tlv<'a>(rest: &mut &'a [u8], flags: &mut Flags) -> Option<Ip6Option<'a>> {
    loop {
        let area: &'a [u8] = rest;
        let (&kind, tail) = area.split_first()?;
        if kind == 0 {
            *rest = tail;
            continue;
        }
        *rest = &[];
        let option = tail
            .split_first()
            .and_then(|(&len, data)| data.split_at_checked(usize::from(len)));
        let Some((data, after)) = option else {
            flags.insert(Flags::OPTION_OVERRUN);
            return None;
        };
        *rest = after;
        if kind != 1 {
            return Some(Ip6Option { kind, data });
        }
    }
}

/// Iterator over the extension headers of a parsed packet.
#[derive(Clone, Debug)]
pub struct ExtHeaders<'a> {
    kind: u8,
    rest: &'a [u8],
}

impl<'a> Iterator for ExtHeaders<'a> {
    type Item = ExtHeader<'a>;

    fn next(&mut self) -> Option<ExtHeader<'a>> {
        let len = header_len(self.kind, self.rest)?;
        let (data, rest) = self.rest.split_at_checked(len)?;
        let header = ExtHeader {
            kind: self.kind,
            next_header: data[0],
            data,
        };
        self.kind = data[0];
        self.rest = rest;
        Some(header)
    }
}

/// Whether the next-header value announces a header this walk steps over.
const fn is_extension(kind: u8) -> bool {
    matches!(
        kind,
        protocol::HOP_BY_HOP
            | protocol::IPV6_ROUTE
            | protocol::IPV6_FRAGMENT
            | protocol::DESTINATION_OPTIONS
    )
}

/// The length of the extension header of type `kind` at the start of `bytes`, or `None` when
/// `kind` is not one or its length octet is missing. The result is never below eight.
fn header_len(kind: u8, bytes: &[u8]) -> Option<usize> {
    if !is_extension(kind) {
        None
    } else if kind == protocol::IPV6_FRAGMENT {
        Some(FRAGMENT_HEADER_LEN)
    } else {
        bytes.get(1).map(|&n| (usize::from(n) + 1) * 8)
    }
}

/// A decoded IPv6 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The fixed header.
    pub header: Header,
    /// The extension headers walked, as one slice.
    pub extensions: &'a [u8],
    /// The protocol after the last walked header. For a fragment with a non-zero offset it is the
    /// fragment header's next-header value, and `payload` is fragment data.
    pub upper_protocol: u8,
    /// The octets after the walked headers, up to the payload length or the end of the input.
    pub payload: &'a [u8],
    /// The fragment header, atomic ones included.
    pub fragment: Option<Fragment>,
    /// "Segments left" of the last routing header where it is not zero; non-zero means
    /// `header.dst` is not the final destination.
    pub segments_left: u8,
    /// Anomalies of this layer.
    pub flags: Flags,
}

impl<'a> Packet<'a> {
    /// The extension headers in order.
    #[must_use]
    pub fn extension_headers(&self) -> ExtHeaders<'a> {
        ExtHeaders {
            kind: self.header.next_header,
            rest: self.extensions,
        }
    }

    /// The destination the upper-layer checksum uses: `header.dst` unless a routing header has
    /// segments left, then what the last such header names. Routing types 0 (RFC 2460 4.4,
    /// deprecated by RFC 5095), 2 (RFC 6275 6.4), 3 (RFC 6554 3) and 4 (RFC 8754 2) are read.
    #[must_use]
    pub fn final_destination(&self) -> FinalDestination {
        self.extension_headers()
            .filter(|ext| ext.kind == protocol::IPV6_ROUTE && ext.data[3] != 0)
            .last()
            .map_or(FinalDestination::Address(self.header.dst), |ext| {
                routed_destination(ext.data, self.header.dst)
            })
    }

    /// The source address the upper-layer checksum uses: `header.src`, or the address of a Home
    /// Address destination option (RFC 6275 11.3.1 and 6.3). `None` when it cannot be read: the
    /// option is not sixteen octets, is there more than once, or a destination options header
    /// holds an option that overruns it and so may hide one.
    #[must_use]
    pub fn upper_layer_source(&self) -> Option<[u8; 16]> {
        let mut home = None;
        let destination_options = self
            .extension_headers()
            .filter(|ext| ext.kind == protocol::DESTINATION_OPTIONS);
        for ext in destination_options {
            let mut rest = &ext.data[2..];
            let mut flags = Flags::default();
            while let Some(option) = next_tlv(&mut rest, &mut flags) {
                if option.kind != OPT_HOME_ADDRESS {
                    continue;
                }
                let address = <[u8; 16]>::try_from(option.data).ok()?;
                if home.replace(address).is_some() {
                    return None;
                }
            }
            if flags.contains(Flags::OPTION_OVERRUN) {
                return None;
            }
        }
        Some(home.unwrap_or(self.header.src))
    }

    /// What identifies the datagram a fragment belongs to (RFC 8200 4.5): source, destination and
    /// identification. `None` for a packet that is not a fragment.
    #[must_use]
    pub fn fragment_key(&self) -> Option<([u8; 16], [u8; 16], u32)> {
        self.fragment
            .filter(|f| !f.is_atomic())
            .map(|f| (self.header.src, self.header.dst, f.id))
    }

    /// The octets of the fragmentable part this fragment states it carries.
    #[must_use]
    pub fn fragment_span(&self) -> Option<FragmentSpan> {
        let fragment = self.fragment.filter(|f| !f.is_atomic())?;
        let before = self.fragment_data_at();
        let len = usize::from(self.header.payload_length).saturating_sub(before);
        Some(FragmentSpan {
            start: fragment.byte_offset(),
            len: u32::try_from(len).unwrap_or(u32::MAX),
        })
    }

    /// Where in `extensions` the data of a fragment starts: after the header `fragment` came from, which is the
    /// last non-atomic one, as atomic fragment headers ahead of it or after it cut nothing up.
    fn fragment_data_at(&self) -> usize {
        let (mut walked, mut at) = (0, 0);
        for ext in self.extension_headers() {
            walked += ext.data.len();
            if ext.kind == protocol::IPV6_FRAGMENT && !fragment_of(ext.data).is_atomic() {
                at = walked;
            }
        }
        at
    }

    /// The captured octets of a fragment's data, in two parts because the walk goes on into a first fragment,
    /// and ahead of them what else of a repeat must match: the next-header octet of a first fragment's
    /// fragment header, the only one reassembly uses (RFC 8200 4.5).
    pub(super) fn fragment_data(&self) -> (&'a [u8], [&'a [u8]; 2]) {
        let at = self.fragment_data_at();
        let next_header = match self.fragment {
            Some(f) if f.offset == 0 && at >= FRAGMENT_HEADER_LEN => {
                &self.extensions[at - FRAGMENT_HEADER_LEN..][..1]
            }
            _ => &[],
        };
        (next_header, [&self.extensions[at..], self.payload])
    }
}

/// Whether a first fragment holds the rest of its header chain through the upper-layer header (RFC 7112 5,
/// RFC 8200 4.5). `kind` is the first header the walk did not step over, `captured` the octets from there on and
/// `stated` their number by the payload length: a short capture is not a short fragment. An authentication
/// header, and any extension header behind it, is stepped over here.
fn holds_upper_layer(mut kind: u8, mut captured: &[u8], mut stated: usize) -> bool {
    loop {
        let need = match kind {
            protocol::NO_NEXT_HEADER => return true,
            protocol::AH => captured
                .get(1)
                .map_or(AH_MIN_LEN, |&n| (usize::from(n) + 2) * 4)
                .max(AH_MIN_LEN),
            _ if is_extension(kind) => header_len(kind, captured).unwrap_or(8),
            _ => return stated >= upper_layer_len(kind, captured),
        };
        if stated < need {
            return false;
        }
        // Stated whole and captured short: what follows cannot be read.
        let Some((header, rest)) = captured.split_at_checked(need) else {
            return true;
        };
        kind = header[0];
        captured = rest;
        stated -= need;
    }
}

/// The fewest octets the upper-layer header of type `kind` at the start of `captured` can take. For a protocol
/// whose header is not known here that is one: no header is empty, and no more is claimed.
fn upper_layer_len(kind: u8, captured: &[u8]) -> usize {
    match kind {
        // The data offset is in the thirteenth octet (RFC 9293 3.1).
        protocol::TCP => captured
            .get(12)
            .map_or(0, |&b| usize::from(b >> 4) * 4)
            .max(tcp::MIN_HEADER_LEN),
        protocol::UDP => udp::HEADER_LEN,
        protocol::ICMPV6 => ICMPV6_HEADER_LEN,
        protocol::ESP => ESP_HEADER_LEN,
        PROTOCOL_IPV4 => captured
            .first()
            .map_or(0, |&b| usize::from(b & 0x0f) * 4)
            .max(IPV4_MIN_HEADER_LEN),
        PROTOCOL_IPV6 => HEADER_LEN,
        _ => 1,
    }
}

/// The final destination of a routing header with segments left. `data` is the whole header, at
/// least eight octets, and `dst` the destination of the IPv6 header.
fn routed_destination(data: &[u8], dst: [u8; 16]) -> FinalDestination {
    let left = usize::from(data[3]);
    let body = &data[8..];
    let address = match data[2] {
        // Address[1..n], Hdr Ext Len being 2n.
        0 if data[1] % 2 == 0 && left <= body.len() / 16 => {
            Some(FinalDestination::Address(array(body, body.len() - 16)))
        }
        // One home address: Hdr Ext Len 2, Segments Left 1.
        2 if data[1] == 2 && left == 1 => Some(FinalDestination::Address(array(body, 0))),
        3 => rpl_destination(data, dst).map(FinalDestination::Address),
        // Segment List[0..=Last Entry]; a reduced list leaves Segments Left one past it.
        4 => {
            let entries = usize::from(data[4]) + 1;
            (entries * 16 <= body.len() && left <= entries)
                .then(|| FinalDestination::LastSegment(array(body, 0)))
        }
        _ => None,
    };
    address.unwrap_or(FinalDestination::Unknown)
}

/// `Address[n]` of an RPL source route (RFC 6554 3), whose first `CmprE` octets are those of
/// `dst`, with n computed as in RFC 6554 4.2.
fn rpl_destination(data: &[u8], mut dst: [u8; 16]) -> Option<[u8; 16]> {
    let inner = 16 - usize::from(data[4] >> 4);
    let elided = usize::from(data[4] & 0x0f);
    let pad = usize::from(data[5] >> 4);
    let body = &data[8..];
    let before_last = body.len().checked_sub(pad + 16 - elided)?;
    let count = before_last / inner + 1;
    if before_last % inner != 0 || usize::from(data[3]) > count {
        return None;
    }
    dst[elided..].copy_from_slice(&body[before_last..before_last + 16 - elided]);
    Some(dst)
}

/// The fields of a fragment header (RFC 8200 4.5). `data` is the whole header.
fn fragment_of(data: &[u8]) -> Fragment {
    let word = be16(data, 2);
    Fragment {
        id: be32(data, 4),
        offset: word >> 3,
        more: word & 1 != 0,
    }
}

/// What the walk has seen so far.
#[derive(Default)]
struct Walk {
    count: usize,
    last_rank: u8,
    routing: u8,
    destination: u8,
    /// Destination options headers behind a routing or fragment header.
    late_destination: u8,
    fragment: Option<Fragment>,
    segments_left: u8,
    flags: Flags,
}

impl Walk {
    /// Flags deviations from the order RFC 8200 4.1 recommends.
    fn order(&mut self, kind: u8) {
        let (rank, repeated) = match kind {
            protocol::DESTINATION_OPTIONS => {
                self.destination = self.destination.saturating_add(1);
                let late = self.routing > 0 || self.fragment.is_some();
                if late {
                    self.late_destination = self.late_destination.saturating_add(1);
                }
                // At most twice, once on each side of a routing header (RFC 8200 4.1).
                let repeated = self.destination > 2 || self.late_destination > 1;
                (if late { 4 } else { 1 }, repeated)
            }
            protocol::IPV6_ROUTE => {
                self.routing = self.routing.saturating_add(1);
                // Two ahead of it are two in the position for one.
                let early = self.destination.saturating_sub(self.late_destination);
                (2, self.routing > 1 || early > 1)
            }
            protocol::IPV6_FRAGMENT => (3, self.fragment.is_some()),
            _ => (0, false),
        };
        if repeated || rank < self.last_rank {
            self.flags.insert(Flags::EXT_ORDER);
        }
        self.last_rank = rank;
    }

    fn options(&mut self, kind: u8, data: &[u8]) {
        let mut rest = &data[2..];
        while let Some(option) = next_tlv(&mut rest, &mut self.flags) {
            // [`Packet::upper_layer_source`] reads the Home Address option, so it is not unrecognised.
            let home = kind == protocol::DESTINATION_OPTIONS
                && option.kind == OPT_HOME_ADDRESS
                && option.data.len() == 16;
            if option.kind >> 6 != 0 && !home {
                self.flags.insert(Flags::UNRECOGNISED_OPTION_ACTION);
            }
            // The Payload Length of a packet that gets here is not zero (RFC 2675 3).
            if kind == protocol::HOP_BY_HOP && option.kind == OPT_JUMBO_PAYLOAD {
                self.flags.insert(Flags::BAD_LENGTH);
            }
        }
    }

    /// Records a fragment header. `before` is the length of the extension headers ahead of it and
    /// `stated` the payload length of the packet.
    fn fragment(&mut self, data: &[u8], before: usize, stated: usize) {
        let word = be16(data, 2);
        let fragment = fragment_of(data);
        if data[1] != 0 || word & 0b110 != 0 {
            self.flags.insert(Flags::RESERVED_BITS);
        }
        if !fragment.is_atomic() {
            self.flags.insert(Flags::FRAGMENT);
            let data_len = stated.saturating_sub(before + FRAGMENT_HEADER_LEN);
            if fragment.more && data_len % 8 != 0 {
                self.flags.insert(Flags::MISALIGNED_FRAGMENT);
            }
            let end = before + fragment.byte_offset() as usize + data_len;
            if end > MAX_REASSEMBLED_LEN as usize {
                self.flags.insert(Flags::FRAGMENT_OVERFLOW);
            }
        }
        // A later atomic header says nothing about a datagram an earlier one has already cut up.
        if !fragment.is_atomic() || self.fragment.is_none_or(Fragment::is_atomic) {
            self.fragment = Some(fragment);
        }
    }
}

/// What a zero Payload Length ahead of a hop-by-hop header, with octets after the fixed header, is. A packet whose
/// header holds a well-formed Jumbo Payload option is a jumbogram, which is not decoded; one whose header is whole and
/// lacks the option, or has it with a length at or below 65,535 or with a data length other than four, is malformed
/// (RFC 2675 2 and 3). A header that is cut short cannot be told apart, so it counts as a jumbogram.
fn zero_length_hop_by_hop(after: &[u8]) -> Error {
    let Some(data) = header_len(protocol::HOP_BY_HOP, after).and_then(|n| after.get(..n)) else {
        return Error::UnsupportedJumbogram;
    };
    let mut flags = Flags::default();
    let mut rest = &data[2..];
    while let Some(option) = next_tlv(&mut rest, &mut flags) {
        if option.kind != OPT_JUMBO_PAYLOAD {
            continue;
        }
        return match <[u8; 4]>::try_from(option.data) {
            Ok(length) if u32::from_be_bytes(length) > MAX_PAYLOAD_LENGTH => {
                Error::UnsupportedJumbogram
            }
            _ => bad_zero_length(),
        };
    }
    if flags.contains(Flags::OPTION_OVERRUN) {
        Error::UnsupportedJumbogram
    } else {
        bad_zero_length()
    }
}

const fn bad_zero_length() -> Error {
    Error::BadLength {
        layer: Layer::Ip6,
        value: 0,
    }
}

/// Decodes the IPv6 packet at the start of `bytes` and walks its extension headers.
///
/// The walk ends at the first next-header value that is not a hop-by-hop, routing, fragment or
/// destination options header, or at the fragment header of a fragment with a non-zero offset.
///
/// # Errors
///
/// Fails on a bad fixed header, a jumbogram, a zero payload length before a hop-by-hop header that does not make
/// one (RFC 2675 3), a hop-by-hop header that is not first, more than
/// [`MAX_EXT_HEADERS`] headers, or an extension header that is cut short. A first fragment whose
/// chain is cut short is not an error: it sets [`Flags::INCOMPLETE_HEADER_CHAIN`].
///
/// The chain ends with the upper-layer header. For TCP its data offset is measured; for UDP, `ICMPv6`, ESP and an
/// encapsulated IPv4 or IPv6 header, their fixed or stated length; an authentication header is stepped over to
/// reach it. The header length of any other protocol is not known here, so only a fragment that holds none of
/// it is flagged.
pub fn parse(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    let (header, after) = parse_header(bytes)?;
    let stated = usize::from(header.payload_length);
    if stated == 0 && header.next_header == protocol::HOP_BY_HOP && !after.is_empty() {
        return Err(zero_length_hop_by_hop(after));
    }
    let mut walk = Walk::default();
    if stated > after.len() {
        walk.flags.insert(Flags::TRUNCATED);
    }
    let area = &after[..stated.min(after.len())];

    let mut kind = header.next_header;
    let mut at = 0;
    let mut cut = false;
    while is_extension(kind) {
        if kind == protocol::HOP_BY_HOP && walk.count != 0 {
            return Err(Error::HopByHopMisplaced);
        }
        if walk.count == MAX_EXT_HEADERS {
            return Err(Error::ChainTooDeep);
        }
        let rest = &area[at..];
        let need = header_len(kind, rest).unwrap_or(2);
        let Some(data) = rest.get(..need) else {
            if walk.fragment.is_some_and(|f| f.more) {
                cut = true;
                break;
            }
            return Err(Error::Truncated {
                layer: Layer::Ip6Extension,
                need,
                have: rest.len(),
            });
        };
        walk.count += 1;
        walk.order(kind);
        match kind {
            protocol::IPV6_FRAGMENT => walk.fragment(data, at, stated),
            protocol::IPV6_ROUTE if data[3] != 0 => walk.segments_left = data[3],
            protocol::IPV6_ROUTE => {}
            _ => walk.options(kind, data),
        }
        kind = data[0];
        at += need;
        if walk.fragment.is_some_and(|f| f.offset != 0) {
            break;
        }
    }

    // A first fragment has to hold the chain through the upper-layer header (RFC 7112 5).
    if walk.fragment.is_some_and(|f| f.offset == 0 && f.more) {
        let fixed = match kind {
            protocol::TCP => tcp::MIN_HEADER_LEN,
            protocol::UDP => udp::HEADER_LEN,
            _ => 0,
        };
        let data_len = stated.saturating_sub(at);
        if data_len < fixed {
            walk.flags.insert(Flags::TINY_FRAGMENT);
        }
        if cut || !holds_upper_layer(kind, &area[at..], data_len) {
            walk.flags.insert(Flags::INCOMPLETE_HEADER_CHAIN);
        }
    }

    Ok(Packet {
        header,
        extensions: &area[..at],
        upper_protocol: kind,
        payload: if cut { &[] } else { &area[at..] },
        fragment: walk.fragment,
        segments_left: walk.segments_left,
        flags: walk.flags,
    })
}

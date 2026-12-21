//! Link-layer decode: Ethernet frames and their VLAN tags.
//!
//! IEEE 802.3 and 802.1Q are not in any corpus this project can read, so the layout here is the one IETF documents
//! restate, and `docs/sources.md` says so:
//!
//! * Destination address, source address, a 16-bit type or length field, then the data: RFC 9542 section 3
//!   (figures 2 and 3) and RFC 7133 appendix A (figure A-1).
//! * A tag is a tag protocol identifier in the place of the type field, then 16 bits of priority (3), drop
//!   eligibility (1) and VLAN identifier (12), then the next type field: RFC 7133 appendix A (figures A-2 to A-4),
//!   with RFC 6325 section 4.1.1 and RFC 7780 section 7 on the bit between the two.
//! * Values of the type field: the IANA "Ethertypes" registry.
//!
//! Only untagged and tagged Ethernet frames of link type Ethernet are decoded. Everything else is reported with its
//! number and bytes as [`Unsupported`], never guessed. Nothing is stripped: the data of a frame keeps the padding
//! and any frame check sequence the capture holds. A frame cannot say whether it ends in a frame check sequence:
//! the capture file does, and [`split_fcs`] (or [`crate::decode::layers`]) sets it apart. The sequence is never
//! verified, because the document that defines it was not read.

use std::fmt;

use crate::LinkType;
use crate::pcap::linktype;

/// Octets of an untagged header: two addresses and the type or length field.
pub const HEADER_LEN: usize = 14;

/// Octets one VLAN tag adds.
pub const TAG_LEN: usize = 4;

pub use crate::limits::MAX_VLAN_DEPTH;

/// The largest value of the type or length field that is a length (IANA "Ethertypes", `0000-05DC`).
pub const MAX_LENGTH_FIELD: u16 = 0x05DC;

/// The smallest value of the type or length field that is a type (RFC 9542 section 3).
pub const MIN_ETHERTYPE: u16 = 0x0600;

/// Values of the type field, from the IANA "Ethertypes" registry.
pub mod ethertype {
    /// Internet Protocol version 4.
    pub const IPV4: u16 = 0x0800;
    /// Address Resolution Protocol. Recognised, not decoded.
    pub const ARP: u16 = 0x0806;
    /// Customer VLAN tag (C-Tag).
    pub const C_TAG: u16 = 0x8100;
    /// Internet Protocol version 6.
    pub const IPV6: u16 = 0x86DD;
    /// LLC encapsulation, used as a length of no stated value (RFC 9542 section 3).
    pub const LLC: u16 = 0x8870;
    /// Service VLAN tag (S-Tag).
    pub const S_TAG: u16 = 0x88A8;
}

/// The LSAP that announces SNAP (RFC 1042).
const SNAP_SAP: u8 = 170;
/// The LLC control value for an unnumbered information frame (RFC 1042).
const UI_CONTROL: u8 = 3;

/// A 48-bit MAC address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (position, octet) in self.0.iter().enumerate() {
            let separator = if position == 0 { "" } else { ":" };
            write!(f, "{separator}{octet:02x}")?;
        }
        Ok(())
    }
}

/// Which tag protocol identifier announced a tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TagKind {
    /// [`ethertype::C_TAG`].
    #[default]
    Customer,
    /// [`ethertype::S_TAG`].
    Service,
}

/// One VLAN tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VlanTag {
    /// The kind of tag.
    pub kind: TagKind,
    /// Priority, 0 to 7.
    pub priority: u8,
    /// Drop eligibility indicator. In older C-Tags this bit was the canonical format indicator.
    pub drop_eligible: bool,
    /// VLAN identifier, 0 to 4095. Zero is a priority-only tag.
    pub vid: u16,
}

/// The tags of a frame, outermost first.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct VlanStack {
    tags: [VlanTag; MAX_VLAN_DEPTH],
    len: usize,
}

impl VlanStack {
    /// The tags, outermost first.
    #[must_use]
    pub fn as_slice(&self) -> &[VlanTag] {
        &self.tags[..self.len]
    }
}

impl fmt::Debug for VlanStack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

/// What the data of a frame is, as far as the header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// An IPv4 packet.
    Ipv4,
    /// An IPv6 packet.
    Ipv6,
    /// Something this crate does not decode.
    Unsupported(Unsupported),
}

/// What was recognised and not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// A link type other than Ethernet.
    LinkType(LinkType),
    /// A type field with no decoder, ARP among them.
    EtherType(u16),
    /// A type or length field that is neither: above [`MAX_LENGTH_FIELD`] and below [`MIN_ETHERTYPE`].
    UndefinedType(u16),
    /// An IEEE 802.2 LLC frame without SNAP.
    Llc,
    /// An LLC frame with a SNAP header (RFC 1042), which is not decoded even when it names IP.
    Snap {
        /// The organisation code; zero means `protocol` is an `EtherType`.
        oui: [u8; 3],
        /// The protocol identifier under that organisation code.
        protocol: u16,
    },
}

/// A decoded Ethernet frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Destination address.
    pub destination: MacAddr,
    /// Source address.
    pub source: MacAddr,
    /// The VLAN tags.
    pub vlans: VlanStack,
    /// The type or length field after the last tag.
    pub type_or_length: u16,
    /// What `data` is.
    pub protocol: Protocol,
    /// Everything after the header, including any padding and frame check sequence.
    pub data: &'a [u8],
}

/// The link layer of one captured packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link<'a> {
    /// An Ethernet frame.
    Ethernet(Frame<'a>),
    /// A link type this crate does not decode.
    Unsupported {
        /// The number from the capture.
        link_type: LinkType,
        /// The whole captured packet.
        data: &'a [u8],
    },
}

/// Why a frame could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes end inside the header or a tag.
    Truncated {
        /// Octets needed from the start of the frame.
        need: usize,
        /// Octets there are.
        have: usize,
    },
    /// More than [`MAX_VLAN_DEPTH`] tags. The frame is not read past the last one allowed.
    TooManyVlanTags,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated { need, have } => {
                write!(
                    f,
                    "Ethernet header truncated: need {need} bytes, have {have}"
                )
            }
            Self::TooManyVlanTags => write!(f, "more than {MAX_VLAN_DEPTH} VLAN tags"),
        }
    }
}

impl std::error::Error for Error {}

/// Splits the captured octets of a frame check sequence off the end of a captured packet, giving `(rest, fcs)`.
///
/// `fcs_len` is the length the capture states, and `missing` is how many octets of the packet were not captured
/// (original length less captured length). Those are lost from the end, so from the frame check sequence first: a
/// packet cut short by its snapshot length holds less of the sequence, or none. When `fcs_len` is more than there is,
/// the whole of `data` is returned as the sequence.
#[must_use]
pub fn split_fcs(data: &[u8], fcs_len: usize, missing: usize) -> (&[u8], &[u8]) {
    let present = fcs_len.saturating_sub(missing).min(data.len());
    data.split_at(data.len() - present)
}

/// Decodes the link layer of a captured packet of the given link type.
///
/// # Errors
///
/// As [`ethernet`], for link type Ethernet. Other link types never fail.
pub fn decode(link_type: LinkType, data: &[u8]) -> Result<Link<'_>, Error> {
    if link_type == linktype::ETHERNET {
        ethernet(data).map(Link::Ethernet)
    } else {
        Ok(Link::Unsupported { link_type, data })
    }
}

/// Decodes an Ethernet frame that starts at its destination address.
///
/// # Errors
///
/// [`Error::Truncated`] when the header or a tag is cut off, [`Error::TooManyVlanTags`] above the cap.
pub fn ethernet(bytes: &[u8]) -> Result<Frame<'_>, Error> {
    let truncated = |need| Error::Truncated {
        need,
        have: bytes.len(),
    };
    let Some((head, mut data)) = bytes.split_first_chunk::<HEADER_LEN>() else {
        return Err(truncated(HEADER_LEN));
    };
    let [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, t0, t1] = *head;
    let mut type_or_length = u16::from_be_bytes([t0, t1]);
    let mut vlans = VlanStack::default();
    loop {
        let kind = match type_or_length {
            ethertype::C_TAG => TagKind::Customer,
            ethertype::S_TAG => TagKind::Service,
            _ => break,
        };
        if vlans.len == MAX_VLAN_DEPTH {
            return Err(Error::TooManyVlanTags);
        }
        let Some((&[c0, c1, n0, n1], rest)) = data.split_first_chunk::<TAG_LEN>() else {
            return Err(truncated(HEADER_LEN + (vlans.len + 1) * TAG_LEN));
        };
        let control = u16::from_be_bytes([c0, c1]);
        vlans.tags[vlans.len] = VlanTag {
            kind,
            priority: c0 >> 5,
            drop_eligible: c0 & 0x10 != 0,
            vid: control & 0x0FFF,
        };
        vlans.len += 1;
        type_or_length = u16::from_be_bytes([n0, n1]);
        data = rest;
    }
    Ok(Frame {
        destination: MacAddr([d0, d1, d2, d3, d4, d5]),
        source: MacAddr([s0, s1, s2, s3, s4, s5]),
        vlans,
        type_or_length,
        protocol: protocol_of(type_or_length, data),
        data,
    })
}

fn protocol_of(type_or_length: u16, data: &[u8]) -> Protocol {
    match type_or_length {
        ethertype::IPV4 => Protocol::Ipv4,
        ethertype::IPV6 => Protocol::Ipv6,
        // A length field bounds the LLC header: what follows that many octets is padding.
        0..=MAX_LENGTH_FIELD => {
            Protocol::Unsupported(llc(data.get(..usize::from(type_or_length)).unwrap_or(data)))
        }
        ethertype::LLC => Protocol::Unsupported(llc(data)),
        MIN_ETHERTYPE.. => Protocol::Unsupported(Unsupported::EtherType(type_or_length)),
        _ => Protocol::Unsupported(Unsupported::UndefinedType(type_or_length)),
    }
}

/// Tells a SNAP frame from other LLC frames (RFC 1042; RFC 9542 section 3).
fn llc(data: &[u8]) -> Unsupported {
    match *data {
        [SNAP_SAP, SNAP_SAP, UI_CONTROL, a, b, c, p0, p1, ..] => Unsupported::Snap {
            oui: [a, b, c],
            protocol: u16::from_be_bytes([p0, p1]),
        },
        _ => Unsupported::Llc,
    }
}

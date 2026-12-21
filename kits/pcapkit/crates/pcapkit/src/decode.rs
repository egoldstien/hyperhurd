//! The layered view of one captured packet: link layer and VLAN tags, network, transport and payload, with every
//! anomaly seen.
//!
//! [`layers`] takes the captured octets and what the capture file says about them. It verifies the IPv4 header
//! checksum and the UDP or TCP checksum, so [`Flags::BAD_CHECKSUM`] is expected on packets captured on their sender,
//! where the adapter fills the checksum in later. It never panics and never fails outright.
//!
//! ```
//! use pcapkit::LinkType;
//! use pcapkit::decode::{Captured, layers};
//!
//! // An Ethernet header naming IPv4, no IP packet, and a four octet frame check sequence.
//! let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
//! frame.extend([0xAA; 4]);
//! let mut captured = Captured::new(LinkType(1), &frame);
//! captured.fcs_len = 4;
//! let view = layers(captured);
//! assert_eq!(view.fcs, Some(&[0xAA; 4][..]));
//! assert_eq!(view.payload, b"");
//! assert!(!view.anomalies.is_empty());
//! ```

use crate::link::{self, Link, VlanTag};
use crate::net::{self, Flags, IpVersion, Layered, Network, Transport};
use crate::{LinkType, pcap, pcapng};

/// One captured packet and what its capture file says about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Captured<'a> {
    /// The link type of the interface it was captured on.
    pub link_type: LinkType,
    /// The captured octets.
    pub data: &'a [u8],
    /// The length of the packet before any truncation, frame check sequence included.
    pub original_len: u32,
    /// Octets of frame check sequence at the end of the original packet; zero when there is none or it is unknown.
    pub fcs_len: usize,
}

impl<'a> Captured<'a> {
    /// A packet captured whole, with no frame check sequence.
    #[must_use]
    pub fn new(link_type: LinkType, data: &'a [u8]) -> Self {
        Self {
            link_type,
            data,
            original_len: u32::try_from(data.len()).unwrap_or(u32::MAX),
            fcs_len: 0,
        }
    }

    /// A record of a pcap file, with the frame check sequence length of the file header, which counts 16-bit words.
    #[must_use]
    pub fn pcap(header: &pcap::Header, record: &pcap::Record<'a>) -> Self {
        Self {
            link_type: header.link_type(),
            data: record.data,
            original_len: record.original_len,
            fcs_len: header
                .fcs_len_words()
                .map_or(0, |words| usize::from(words) * 2),
        }
    }

    /// An Enhanced Packet Block and the description of the interface it names. The length in the packet's
    /// `epb_flags` overrides the interface's `if_fcslen`.
    #[must_use]
    pub fn pcapng(
        interface: &pcapng::InterfaceDescription<'_>,
        packet: &pcapng::EnhancedPacket<'a>,
    ) -> Self {
        Self {
            link_type: packet.link_type,
            data: packet.data,
            original_len: packet.original_len,
            fcs_len: packet.fcs_len().or(interface.fcs_len()).unwrap_or(0),
        }
    }
}

/// Everything odd about one packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Anomalies {
    /// The flags of the network and transport decoders. [`Flags::TRUNCATED`] is also set when fewer octets were
    /// captured than the packet had, and [`Flags::BAD_LENGTH`] when a length field of a whole frame (the link
    /// layer's, the IPv4 Total Length or the IPv6 Payload Length) states more data than it holds. Neither flag
    /// is set for a first fragment merely because its UDP Length is more than the fragment holds.
    pub flags: Flags,
    /// Why the link layer could not be read.
    pub link_error: Option<link::Error>,
    /// What stopped the network or transport decoder.
    pub net_error: Option<net::Error>,
    /// The captured length is above the original length.
    pub exceeds_original: bool,
    /// The stated frame check sequence is longer than what follows the link header.
    pub fcs_overrun: bool,
}

impl Anomalies {
    /// Whether there is nothing to report.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The layers of one captured packet. Every slice borrows from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layers<'a> {
    /// The link layer, unless it could not be read. The data of a frame keeps the frame check sequence.
    pub link: Option<Link<'a>>,
    /// The captured octets of the frame check sequence, when there are any. They are not part of `ip` or `payload`.
    pub fcs: Option<&'a [u8]>,
    /// The network and transport layers of an IP packet, with their own flags.
    pub ip: Option<Layered<'a>>,
    /// The innermost data reached: the UDP or TCP payload, else the IP payload, else the data of the link frame,
    /// else the captured octets; never the frame check sequence.
    pub payload: &'a [u8],
    /// Everything odd about the packet.
    pub anomalies: Anomalies,
}

impl<'a> Layers<'a> {
    /// The VLAN tags, outermost first.
    #[must_use]
    pub fn vlans(&self) -> &[VlanTag] {
        match &self.link {
            Some(Link::Ethernet(frame)) => frame.vlans.as_slice(),
            _ => &[],
        }
    }

    /// The network layer, if its header was read.
    #[must_use]
    pub fn network(&self) -> Option<Network<'a>> {
        self.ip?.network
    }

    /// The UDP or TCP layer, if its header was read.
    #[must_use]
    pub fn transport(&self) -> Option<Transport<'a>> {
        self.ip?.transport
    }
}

/// What follows the link header, with the frame check sequence set apart.
pub(crate) struct Split<'a> {
    pub(crate) body: &'a [u8],
    pub(crate) fcs: &'a [u8],
    /// The stated frame check sequence is longer than what follows the link header.
    pub(crate) overrun: bool,
}

/// Takes the frame check sequence from what follows the link header, or from the whole packet when no header was
/// read. [`crate::flow`] shares this, so both views agree on where a frame's data ends.
pub(crate) fn split<'a>(
    link: Option<Link<'a>>,
    data: &'a [u8],
    original_len: u32,
    fcs_len: usize,
) -> Split<'a> {
    let after_header = match link {
        Some(Link::Ethernet(frame)) => frame.data,
        _ => data,
    };
    let original = usize::try_from(original_len).unwrap_or(usize::MAX);
    let missing = original.saturating_sub(data.len());
    let (body, fcs) = link::split_fcs(after_header, fcs_len, missing);
    Split {
        body,
        fcs,
        overrun: fcs_len.saturating_sub(missing) > after_header.len(),
    }
}

/// Decodes every layer of a captured packet, verifying checksums.
#[must_use]
pub fn layers(captured: Captured<'_>) -> Layers<'_> {
    let Captured {
        link_type,
        data,
        original_len,
        fcs_len,
    } = captured;
    let mut anomalies = Anomalies::default();
    let original = usize::try_from(original_len).unwrap_or(usize::MAX);
    let missing = original.saturating_sub(data.len());
    let short = missing != 0;
    anomalies.exceeds_original = data.len() > original;
    if short {
        anomalies.flags.insert(Flags::TRUNCATED);
    }

    let link = match link::decode(link_type, data) {
        Ok(link) => Some(link),
        Err(error) => {
            anomalies.link_error = Some(error);
            None
        }
    };
    let Split { body, fcs, overrun } = split(link, data, original_len, fcs_len);
    anomalies.fcs_overrun = overrun;

    let mut payload = body;
    let mut ip = None;
    if let Some(Link::Ethernet(frame)) = link {
        let version = match frame.protocol {
            link::Protocol::Ipv4 => Some(IpVersion::V4),
            link::Protocol::Ipv6 => Some(IpVersion::V6),
            link::Protocol::Unsupported(_) => None,
        };
        if frame.type_or_length <= link::MAX_LENGTH_FIELD
            && usize::from(frame.type_or_length) > body.len()
            && !short
        {
            anomalies.flags.insert(Flags::BAD_LENGTH);
        }
        if let Some(version) = version {
            let layered = net::decode_verifying(body, Some(version));
            payload = layered.payload;
            let mut net_flags = layered.flags;
            // A length that claims more than a whole frame holds is wrong; only a frame that was cut can be
            // short of what a right length states.
            if !short && net_flags.contains(Flags::TRUNCATED) {
                net_flags.remove(Flags::TRUNCATED);
                net_flags.insert(Flags::BAD_LENGTH);
            }
            anomalies.flags.insert(net_flags);
            anomalies.net_error = layered.error;
            ip = Some(layered);
        }
    }
    Layers {
        link,
        fcs: (!fcs.is_empty()).then_some(fcs),
        ip,
        payload,
        anomalies,
    }
}

//! The layered view of one IP packet.

use super::{Error, Flags, csum, ip4, ip6, protocol, tcp, udp};

/// The IP version a caller expects, for example from the link-layer protocol field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpVersion {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// The network layer that was decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network<'a> {
    /// An IPv4 packet.
    V4(ip4::Packet<'a>),
    /// An IPv6 packet.
    V6(ip6::Packet<'a>),
    /// An IPv6 packet of which only the fixed header could be decoded.
    V6Header(ip6::Header),
}

/// The transport layer that was decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport<'a> {
    /// A UDP datagram.
    Udp(udp::Datagram<'a>),
    /// A TCP segment.
    Tcp(tcp::Segment<'a>),
}

/// Everything decoded from one packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layered<'a> {
    /// The IP layer, unless its header could not be read.
    pub network: Option<Network<'a>>,
    /// UDP or TCP, when the packet carries one whose header is present.
    pub transport: Option<Transport<'a>>,
    /// The innermost data decoded: the transport payload, else the IP payload, else the input.
    pub payload: &'a [u8],
    /// The anomalies of every layer.
    pub flags: Flags,
    /// What stopped the decoding early.
    pub error: Option<Error>,
}

/// Decodes an IP packet starting at its header. No checksum is verified.
///
/// Without a `hint` the version nibble chooses; with one, a different nibble is an error. This
/// never panics and never fails outright: what could be decoded is returned, and
/// [`Layered::error`] says why the rest was not.
#[must_use]
pub fn decode(bytes: &[u8], hint: Option<IpVersion>) -> Layered<'_> {
    run(bytes, hint, false)
}

/// Like [`decode`], and also verifies the IPv4 header checksum and the UDP or TCP checksum.
///
/// A mismatch sets [`Flags::BAD_CHECKSUM`]. A transport checksum that cannot be checked (a
/// fragment, a short capture, a routing header whose final destination is not known, see
/// [`ip6::FinalDestination`], or a Home Address option that cannot be read, see
/// [`ip6::Packet::upper_layer_source`]) sets [`Flags::CHECKSUM_UNVERIFIABLE`].
///
/// An IPv4 packet with a source route still being followed is checked against the addresses of its
/// header; a mismatch there sets [`Flags::CHECKSUM_UNVERIFIABLE`], because no document read for
/// this crate says which destination its pseudo-header takes.
#[must_use]
pub fn decode_verifying(bytes: &[u8], hint: Option<IpVersion>) -> Layered<'_> {
    run(bytes, hint, true)
}

fn run(bytes: &[u8], hint: Option<IpVersion>, verify: bool) -> Layered<'_> {
    let mut out = Layered {
        network: None,
        transport: None,
        payload: bytes,
        flags: Flags::EMPTY,
        error: None,
    };
    let nibble = bytes.first().map_or(0, |b| b >> 4);
    let version = hint.or(match nibble {
        4 => Some(IpVersion::V4),
        6 => Some(IpVersion::V6),
        _ => None,
    });
    match version {
        Some(IpVersion::V4) => v4(&mut out, bytes, verify),
        Some(IpVersion::V6) => v6(&mut out, bytes, verify),
        None => out.error = Some(Error::BadVersion { found: nibble }),
    }
    out
}

fn v4<'a>(out: &mut Layered<'a>, bytes: &'a [u8], verify: bool) {
    let packet = match ip4::parse(bytes) {
        Ok(packet) => packet,
        Err(error) => {
            out.error = Some(error);
            return;
        }
    };
    out.network = Some(Network::V4(packet));
    out.payload = packet.payload;
    out.flags = packet.flags;
    let header = packet.header;
    if verify && !header.checksum_ok() {
        out.flags.insert(Flags::BAD_CHECKSUM);
    }
    if packet.fragment.is_some_and(|f| f.offset != 0) {
        return;
    }
    let stated = usize::from(header.total_length) - header.raw.len();
    transport(out, header.protocol, packet.payload, stated);
    // A zero UDP checksum says none was generated (RFC 768): there is nothing to verify, cut or whole.
    if verify && !has_zero_udp_checksum(out) {
        let conclusive = !header.has_unfinished_source_route();
        check(out, conclusive, |transport| match transport {
            Transport::Udp(u) => {
                csum::udp_v4(header.src, header.dst, u.raw) != csum::Verdict::Invalid
            }
            Transport::Tcp(t) => {
                csum::verify_transport_v4(header.src, header.dst, protocol::TCP, t.raw)
            }
        });
    }
}

fn v6<'a>(out: &mut Layered<'a>, bytes: &'a [u8], verify: bool) {
    let packet = match ip6::parse(bytes) {
        Ok(packet) => packet,
        Err(error) => {
            out.error = Some(error);
            if let Ok((header, rest)) = ip6::parse_header(bytes) {
                out.network = Some(Network::V6Header(header));
                // A zero length before a hop-by-hop header is a jumbogram's and bounds nothing.
                let stated = usize::from(header.payload_length);
                out.payload = if error == Error::UnsupportedJumbogram {
                    rest
                } else {
                    &rest[..stated.min(rest.len())]
                };
            }
            return;
        }
    };
    out.network = Some(Network::V6(packet));
    out.payload = packet.payload;
    out.flags = packet.flags;
    if packet.fragment.is_some_and(|f| f.offset != 0) {
        return;
    }
    let stated = usize::from(packet.header.payload_length).saturating_sub(packet.extensions.len());
    transport(out, packet.upper_protocol, packet.payload, stated);
    if verify && has_zero_udp_checksum(out) {
        // RFC 8200 8.1: a receiver discards it, so no source, destination, cut or fragment can redeem it. The
        // tunnel zero-checksum mode (RFC 6936) is not implemented.
        out.flags.insert(Flags::BAD_CHECKSUM);
    } else if verify && out.transport.is_some() {
        let Some(src) = packet.upper_layer_source() else {
            out.flags.insert(Flags::CHECKSUM_UNVERIFIABLE);
            return;
        };
        let (dst, conclusive) = match packet.final_destination() {
            ip6::FinalDestination::Address(dst) => (dst, true),
            ip6::FinalDestination::LastSegment(dst) => (dst, false),
            ip6::FinalDestination::Unknown => {
                out.flags.insert(Flags::CHECKSUM_UNVERIFIABLE);
                return;
            }
        };
        check(out, conclusive, |transport| match transport {
            Transport::Udp(u) => csum::udp_v6(src, dst, u.raw) == csum::Verdict::Valid,
            Transport::Tcp(t) => csum::verify_transport_v6(src, dst, protocol::TCP, t.raw),
        });
    }
}

fn has_zero_udp_checksum(out: &Layered<'_>) -> bool {
    matches!(&out.transport, Some(Transport::Udp(u)) if u.checksum == 0)
}

/// Decodes the transport header of a packet that is whole or a first fragment. `stated` is the length of the IP
/// payload according to the IP header, which is more than `segment` holds when the capture is short.
fn transport<'a>(out: &mut Layered<'a>, number: u8, segment: &'a [u8], stated: usize) {
    let first_fragment = out.flags.contains(Flags::FRAGMENT);
    let parsed = match number {
        protocol::UDP => udp::parse(segment).map(|mut u| {
            // A UDP Length beyond the IP payload is wrong, and over a complete one not a short capture. A first
            // fragment holds only the start of the datagram, so there it is neither.
            if usize::from(u.length) > stated {
                if !out.flags.contains(Flags::TRUNCATED) {
                    u.flags.remove(Flags::TRUNCATED);
                }
                if !first_fragment {
                    u.flags.insert(Flags::BAD_LENGTH);
                }
            }
            (u.payload, u.flags, Transport::Udp(u))
        }),
        protocol::TCP => tcp::parse(segment).map(|t| (t.payload, t.flags, Transport::Tcp(t))),
        _ => return,
    };
    match parsed {
        Ok((payload, flags, decoded)) => {
            out.payload = payload;
            out.flags.insert(flags);
            out.transport = Some(decoded);
            if first_fragment {
                out.flags.insert(Flags::INCOMPLETE);
            }
        }
        Err(error) => out.error = Some(error),
    }
}

/// Applies a transport checksum test where the whole segment is there to be tested. `conclusive` says that the
/// pseudo-header is known, so that a mismatch proves the checksum bad.
fn check(out: &mut Layered<'_>, conclusive: bool, matches: impl FnOnce(&Transport<'_>) -> bool) {
    let Some(transport) = &out.transport else {
        return;
    };
    if out.flags.contains(Flags::FRAGMENT)
        || out.flags.contains(Flags::TRUNCATED)
        || out.flags.contains(Flags::BAD_LENGTH)
    {
        out.flags.insert(Flags::CHECKSUM_UNVERIFIABLE);
    } else if !matches(transport) {
        out.flags.insert(if conclusive {
            Flags::BAD_CHECKSUM
        } else {
            Flags::CHECKSUM_UNVERIFIABLE
        });
    }
}

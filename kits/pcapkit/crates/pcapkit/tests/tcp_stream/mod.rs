use pcapkit::flow::{self, Endpoint};
use pcapkit::net::{Flags, tcp::Control};

/// The bytes `from` sent `to`, in order up to the first hole, and whether any captured or cut-off data is missing.
pub fn stream(file: &[u8], from: Endpoint, to: Endpoint) -> Result<(Vec<u8>, bool), flow::Error> {
    const HALF: u32 = 1 << 31; // Sequence numbers wrap: a difference below this counts as "not before".
    let (mut bytes, mut state, mut cut) = (Vec::new(), None, false);
    for packet in flow::packets(file)? {
        let packet = packet?;
        let Some(tcp) = packet.tcp() else { continue };
        if (packet.source, packet.destination) != (Some(from), Some(to)) {
            continue;
        }
        let syn = u32::from(tcp.control.has(Control::SYN));
        let first = tcp.sequence.wrapping_add(syn);
        let (next, reach) = state.get_or_insert((first, first));
        if tcp.payload.is_empty() {
            continue;
        }
        cut |= packet.anomalies.net.contains(Flags::TRUNCATED);
        cut |= packet.anomalies.net.contains(Flags::FRAGMENT);
        let end = first.wrapping_add(u32::try_from(tcp.payload.len()).unwrap_or(HALF));
        if end.wrapping_sub(*reach) < HALF {
            *reach = end;
        }
        let old = next.wrapping_sub(first); // Octets already taken; huge when the segment is ahead.
        if let Some(new) = tcp.payload.get(old as usize..) {
            bytes.extend_from_slice(new);
            *next = end;
        }
    }
    Ok((
        bytes,
        cut || state.is_some_and(|(next, reach)| next != reach),
    ))
}

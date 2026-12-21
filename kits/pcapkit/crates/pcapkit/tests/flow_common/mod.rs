//! Frames and captures built octet by octet, apart from the decoders they test. Frame layout: RFC 7133 appendix A;
//! IPv4: RFC 791 3.1; UDP: RFC 768; TCP: RFC 9293 3.1.

#![allow(dead_code)]

pub const CLIENT: [u8; 6] = [2, 0, 0, 0, 0, 1];
pub const SERVER: [u8; 6] = [2, 0, 0, 0, 0, 2];
pub const BROADCAST: [u8; 6] = [0xFF; 6];

/// An untagged or tagged frame. `tags` are `(tag protocol identifier, tag control)` pairs, outermost first.
pub fn frame(
    destination: [u8; 6],
    source: [u8; 6],
    tags: &[(u16, u16)],
    type_or_length: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut out = [destination, source].concat();
    for &(identifier, control) in tags {
        out.extend(identifier.to_be_bytes());
        out.extend(control.to_be_bytes());
    }
    out.extend(type_or_length.to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn length(len: usize) -> [u8; 2] {
    u16::try_from(len).unwrap().to_be_bytes()
}

pub fn ipv4(protocol: u8, source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x45, 0];
    out.extend(length(20 + payload.len()));
    out.extend([0, 1, 0x40, 0, 64, protocol, 0, 0]);
    out.extend(source);
    out.extend(destination);
    out.extend_from_slice(payload);
    out
}

pub fn ipv6(next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x60, 0, 0, 0];
    out.extend(length(payload.len()));
    out.extend([next_header, 64]);
    out.extend([0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    out.extend([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    out.extend_from_slice(payload);
    out
}

pub fn udp(source: u16, destination: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(source.to_be_bytes());
    out.extend(destination.to_be_bytes());
    out.extend(length(8 + payload.len()));
    out.extend([0, 0]);
    out.extend_from_slice(payload);
    out
}

pub fn tcp(source: u16, destination: u16, sequence: u32, control: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(source.to_be_bytes());
    out.extend(destination.to_be_bytes());
    out.extend(sequence.to_be_bytes());
    out.extend([0, 0, 0, 0, 0x50, control, 0x10, 0, 0, 0, 0, 0]);
    out.extend_from_slice(payload);
    out
}

/// A broadcast UDP datagram from 0.0.0.0, as a client without an address sends it.
pub fn discover() -> Vec<u8> {
    let ip = ipv4(17, [0; 4], [255; 4], &udp(68, 67, b"discover"));
    frame(BROADCAST, CLIENT, &[], 0x0800, &ip)
}

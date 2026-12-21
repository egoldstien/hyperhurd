//! Packet builders for the network tests. Field layouts are those of RFC 791 3.1, RFC 8200 3 and
//! 4, RFC 768 and RFC 9293 3.1. The checksum here is written apart from the library's on purpose.

#![allow(dead_code)]

pub const SRC4: [u8; 4] = [192, 0, 2, 1];
pub const DST4: [u8; 4] = [192, 0, 2, 2];
pub const SRC6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const DST6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

/// The checksum field value for `bytes`, whose own checksum field is zero.
pub fn checksum(bytes: &[u8]) -> u16 {
    let mut total = 0u32;
    for (i, &b) in bytes.iter().enumerate() {
        total += if i % 2 == 0 {
            u32::from(b) << 8
        } else {
            u32::from(b)
        };
        total = (total & 0xffff) + (total >> 16);
    }
    !u16::try_from(total).unwrap()
}

fn len16(len: usize) -> [u8; 2] {
    u16::try_from(len).unwrap().to_be_bytes()
}

/// An IPv4 packet with a correct header checksum. `options` is padded to a multiple of four.
pub fn ip4_with(protocol: u8, frag_word: u16, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut options = options.to_vec();
    options.resize(options.len().div_ceil(4) * 4, 0);
    let header_len = 20 + options.len();
    let mut p = vec![0x40 | u8::try_from(header_len / 4).unwrap(), 0];
    p.extend(len16(header_len + payload.len()));
    p.extend([0x12, 0x34]);
    p.extend(frag_word.to_be_bytes());
    p.extend([64, protocol, 0, 0]);
    p.extend(SRC4);
    p.extend(DST4);
    p.extend(options);
    let sum = checksum(&p);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// An unfragmented IPv4 packet with DF set.
pub fn ip4(protocol: u8, payload: &[u8]) -> Vec<u8> {
    ip4_with(protocol, 0x4000, &[], payload)
}

/// An IPv6 packet whose payload (extension headers included) is `payload`.
pub fn ip6(next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend(len16(payload.len()));
    p.extend([next_header, 64]);
    p.extend(SRC6);
    p.extend(DST6);
    p.extend_from_slice(payload);
    p
}

/// A hop-by-hop, routing or destination options header, padded with `PadN` to eight octets.
pub fn ext(next_header: u8, options: &[u8]) -> Vec<u8> {
    let mut h = vec![next_header, 0];
    h.extend_from_slice(options);
    let pad = (8 - h.len() % 8) % 8;
    match pad {
        0 => {}
        1 => h.push(0),
        n => {
            h.extend([1, u8::try_from(n - 2).unwrap()]);
            h.resize(h.len() + n - 2, 0);
        }
    }
    h[1] = u8::try_from(h.len() / 8 - 1).unwrap();
    h
}

/// A routing header of eight octets.
pub fn routing(next_header: u8, segments_left: u8) -> Vec<u8> {
    vec![next_header, 0, 253, segments_left, 0, 0, 0, 0]
}

/// A fragment header. `offset` is in units of eight octets.
pub fn frag(next_header: u8, offset: u16, more: bool) -> Vec<u8> {
    let mut h = vec![next_header, 0];
    h.extend((offset << 3 | u16::from(more)).to_be_bytes());
    h.extend([0xde, 0xad, 0xbe, 0xef]);
    h
}

/// A UDP datagram with no checksum.
pub fn udp(payload: &[u8]) -> Vec<u8> {
    let mut d = vec![0, 68, 0, 67];
    d.extend(len16(8 + payload.len()));
    d.extend([0, 0]);
    d.extend_from_slice(payload);
    d
}

/// A TCP SYN segment. `options` is padded with zeros to a multiple of four.
pub fn tcp(options: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut options = options.to_vec();
    options.resize(options.len().div_ceil(4) * 4, 0);
    let words = u8::try_from((20 + options.len()) / 4).unwrap();
    let mut s = vec![0x04, 0xd2, 0x00, 0x50];
    s.extend([0, 0, 0, 1, 0, 0, 0, 0]);
    s.extend([words << 4, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
    s.extend(options);
    s.extend_from_slice(payload);
    s
}

/// Fills the checksum of a transport segment carried over IPv4. `at` is the field's offset.
pub fn seal4(protocol: u8, mut segment: Vec<u8>, at: usize) -> Vec<u8> {
    let mut all = Vec::new();
    all.extend(SRC4);
    all.extend(DST4);
    all.extend([0, protocol]);
    all.extend(len16(segment.len()));
    all.extend_from_slice(&segment);
    let sum = checksum(&all);
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    segment
}

/// Fills the checksum of a transport segment carried over IPv6.
pub fn seal6(next_header: u8, mut segment: Vec<u8>, at: usize) -> Vec<u8> {
    let mut all = Vec::new();
    all.extend(SRC6);
    all.extend(DST6);
    all.extend(u32::try_from(segment.len()).unwrap().to_be_bytes());
    all.extend([0, 0, 0, next_header]);
    all.extend_from_slice(&segment);
    let sum = checksum(&all);
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    segment
}

/// Valid packets covering every header the decoders read.
pub fn valid_packets() -> Vec<Vec<u8>> {
    let tcp_options = [
        2, 4, 5, 0xb4, 1, 3, 3, 7, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2,
    ];
    let tcp_segment = tcp(&tcp_options, b"hello");
    let mut chain = ext(43, &[5, 2, 0, 0]);
    chain.extend(routing(44, 0));
    chain.extend(frag(60, 0, false));
    chain.extend(ext(17, &[]));
    chain.extend(seal6(17, udp(b"data"), 6));
    vec![
        ip4(17, &seal4(17, udp(b"payload"), 6)),
        ip4(6, &seal4(6, tcp_segment.clone(), 16)),
        ip4_with(
            17,
            0x4000,
            &[1, 136, 4, 0, 1, 7, 7, 4, 0, 0, 0, 0],
            &udp(b"x"),
        ),
        ip6(6, &seal6(6, tcp_segment, 16)),
        ip6(0, &chain),
    ]
}

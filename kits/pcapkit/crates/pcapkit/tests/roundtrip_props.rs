//! `pcap.roundtrip`, `ng.roundtrip` and `hostile.truncate` as properties over generated captures.
//!
//! A seeded generator (xorshift, fixed seeds, no clock) builds valid captures by hand, independently of the crate's
//! writers: classic pcap in both byte orders and both resolutions with varied snapshot lengths, link types and FCS
//! bits, and pcapng with several sections of either byte order, several interfaces (late ones among them) with
//! decimal and binary `if_tsresol` and `if_tsoffset`, Enhanced Packet Blocks with options, Simple Packet Blocks and
//! unknown blocks. Each capture is its own model, so every property is checked against what was put in, not against
//! what the reader says.
//!
//! 1. The reader returns what the model holds, and the writers produce the same bytes and the same reading.
//! 2. pcap, pcapng, pcap and pcapng, pcap, pcapng keep packet octets, original lengths and timestamps.
//! 3. A conversion reports every loss: the [`flow::Losses`] are a superset of what an independent reading of the
//!    output shows to be gone.
//! 4. A conversion is byte-identical across runs.
//! 5. For every prefix of every capture the readers yield a prefix of the full reading, within the input, and
//!    fail unless the prefix ends on a record or block boundary; the same holds under caps no larger than the
//!    file needs, and one cap less is refused.

#![allow(clippy::too_many_lines)]

mod pcapng_common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pcapkit::flow::{self, Converted, Format, Losses};
use pcapkit::pcap::{self, ByteOrder, Header, Resolution};
use pcapkit::pcapng::{
    self, Block, ErrorKind, Feeder, Limits, OPT_IF_TSOFFSET, OPT_IF_TSRESOL, PacketRecord,
    RawOption,
};
use pcapkit::{LinkType, Timestamp};
use pcapng_common::{BOTH, END, Endian, block, epb_body, idb, opt, pad, shb_versioned, u64b};

const SEED: u64 = 0x5052_4F50_5354_2121;
/// Generated classic pcap captures.
const PCAP_CASES: u64 = 300;
/// Generated pcapng captures.
const NG_CASES: u64 = 400;

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn new(case: u64, salt: u64) -> Self {
        let mut rng = Self((SEED ^ salt ^ case.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1);
        for _ in 0..4 {
            rng.next();
        }
        rng
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }

    fn index(&mut self, bound: usize) -> usize {
        usize::try_from(self.below(bound as u64)).unwrap()
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.index(items.len())]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| u8::try_from(self.below(256)).unwrap())
            .collect()
    }

    fn text(&mut self) -> Vec<u8> {
        let len = self.index(12) + 1;
        (0..len)
            .map(|_| b'a' + u8::try_from(self.below(26)).unwrap())
            .collect()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap()
}

/// What the generated captures cover, to prove the generator reaches each feature.
#[derive(Default, Debug)]
struct Coverage {
    pcap: u64,
    pcap_nanos: u64,
    pcap_big: u64,
    pcap_fcs: u64,
    pcap_empty: u64,
    ng: u64,
    ng_sections_many: u64,
    ng_mixed_endian: u64,
    ng_interfaces_many: u64,
    ng_late_interface: u64,
    ng_binary_resolution: u64,
    ng_offset: u64,
    ng_options: u64,
    ng_spb: u64,
    ng_unknown: u64,
    ng_converted: u64,
    ng_refused: u64,
    ng_unit_loss: u64,
    ng_fcs_carried: u64,
    ng_fcs_lost: u64,
    ng_packetless: u64,
    prefixes: u64,
}

// ---------------------------------------------------------------------------------------------------------------
// Classic pcap

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rec {
    secs: u32,
    frac: u32,
    orig: u32,
    data: Vec<u8>,
}

#[derive(Clone, Debug)]
struct PcapSpec {
    big: bool,
    nanos: bool,
    snaplen: u32,
    link: u16,
    fcs_words: Option<u8>,
    recs: Vec<Rec>,
}

impl PcapSpec {
    fn put(&self, v: u32) -> [u8; 4] {
        if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    }

    /// The file, and the offsets at which a record ends.
    fn bytes(&self) -> (Vec<u8>, Vec<usize>) {
        let mut out = Vec::new();
        let magic = if self.nanos { 0xA1B2_3C4D } else { 0xA1B2_C3D4 };
        out.extend(self.put(magic));
        let (major, minor) = if self.big {
            ([0, 2], [0, 4])
        } else {
            ([2, 0], [4, 0])
        };
        out.extend(major);
        out.extend(minor);
        out.extend([0; 8]);
        out.extend(self.put(self.snaplen));
        let mut info = u32::from(self.link);
        if let Some(words) = self.fcs_words {
            info |= (1 << 26) | (u32::from(words) << 28);
        }
        out.extend(self.put(info));
        let mut ends = vec![out.len()];
        for rec in &self.recs {
            out.extend(self.put(rec.secs));
            out.extend(self.put(rec.frac));
            out.extend(self.put(to_u32(rec.data.len())));
            out.extend(self.put(rec.orig));
            out.extend(&rec.data);
            ends.push(out.len());
        }
        (out, ends)
    }

    fn unit(&self) -> u32 {
        if self.nanos { 1 } else { 1_000 }
    }

    /// The packets as the reader should give them.
    fn packets(&self) -> Vec<Seen> {
        self.recs
            .iter()
            .map(|r| Seen {
                ts: Timestamp {
                    secs: u64::from(r.secs),
                    nanos: r.frac * self.unit(),
                },
                orig: r.orig,
                data: r.data.clone(),
                link: u32::from(self.link),
            })
            .collect()
    }
}

fn gen_pcap(rng: &mut Rng) -> PcapSpec {
    let big = rng.chance(1, 2);
    let nanos = rng.chance(1, 2);
    let units = if nanos { 1_000_000_000 } else { 1_000_000 };
    let link = if rng.chance(1, 4) {
        u16::try_from(rng.below(65_536)).unwrap()
    } else {
        rng.pick(&[1, 0, 101, 113, 127, 228])
    };
    let count = if rng.chance(1, 25) {
        0
    } else {
        1 + rng.index(8)
    };
    let mut recs = Vec::new();
    for _ in 0..count {
        let len = if rng.chance(1, 10) {
            rng.index(150)
        } else {
            rng.index(40)
        };
        let orig = to_u32(len)
            + if rng.chance(1, 3) {
                u32::try_from(rng.below(2_000)).unwrap()
            } else {
                0
            };
        let secs = match rng.index(10) {
            0 => 0,
            1 => u32::MAX,
            _ => u32::try_from(rng.below(u64::from(u32::MAX))).unwrap(),
        };
        recs.push(Rec {
            secs,
            frac: u32::try_from(rng.below(units)).unwrap(),
            orig,
            data: rng.bytes(len),
        });
    }
    let longest = recs
        .iter()
        .map(|r| to_u32(r.data.len()))
        .max()
        .unwrap_or(0)
        .max(1);
    let snaplen = rng.pick(&[longest, 1500.max(longest), 65_535.max(longest), 262_144]);
    let fcs_words = if rng.chance(1, 3) {
        Some(u8::try_from(rng.below(16)).unwrap())
    } else {
        None
    };
    PcapSpec {
        big,
        nanos,
        snaplen,
        link,
        fcs_words,
        recs,
    }
}

/// A pcap file parsed by hand: header fields and records.
struct ParsedPcap {
    big: bool,
    nanos: bool,
    snaplen: u32,
    info: u32,
    recs: Vec<Rec>,
}

impl ParsedPcap {
    fn link(&self) -> u32 {
        self.info & 0xFFFF
    }

    fn fcs_words(&self) -> Option<u8> {
        (self.info & (1 << 26) != 0).then(|| u8::try_from(self.info >> 28).unwrap())
    }
}

fn parse_pcap(bytes: &[u8]) -> ParsedPcap {
    let magic: [u8; 4] = bytes[..4].try_into().unwrap();
    let (big, nanos) = match magic {
        [0xA1, 0xB2, 0xC3, 0xD4] => (true, false),
        [0xD4, 0xC3, 0xB2, 0xA1] => (false, false),
        [0xA1, 0xB2, 0x3C, 0x4D] => (true, true),
        [0x4D, 0x3C, 0xB2, 0xA1] => (false, true),
        other => panic!("bad magic {other:?}"),
    };
    let get = |at: usize| -> u32 {
        let word: [u8; 4] = bytes[at..at + 4].try_into().unwrap();
        if big {
            u32::from_be_bytes(word)
        } else {
            u32::from_le_bytes(word)
        }
    };
    let mut recs = Vec::new();
    let mut at = 24;
    while at < bytes.len() {
        let caplen = usize::try_from(get(at + 8)).unwrap();
        recs.push(Rec {
            secs: get(at),
            frac: get(at + 4),
            orig: get(at + 12),
            data: bytes[at + 16..at + 16 + caplen].to_vec(),
        });
        at += 16 + caplen;
    }
    assert_eq!(
        at,
        bytes.len(),
        "records end exactly at the end of the file"
    );
    ParsedPcap {
        big,
        nanos,
        snaplen: get(16),
        info: get(20),
        recs,
    }
}

/// One packet as the readers of both formats give it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    ts: Timestamp,
    orig: u32,
    data: Vec<u8>,
    link: u32,
}

fn pcap_header(spec: &PcapSpec) -> Header {
    let order = if spec.big {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    };
    let resolution = if spec.nanos {
        Resolution::Nanos
    } else {
        Resolution::Micros
    };
    let header = Header::new(
        order,
        resolution,
        spec.snaplen,
        LinkType(u32::from(spec.link)),
    )
    .unwrap();
    match spec.fcs_words {
        Some(words) => header.with_fcs_len_words(words).unwrap(),
        None => header,
    }
}

/// Property 1 for pcap: the reader and the writer agree with the model.
fn pcap_reads_and_writes(label: &str, spec: &PcapSpec, bytes: &[u8]) {
    let reader = pcap::Reader::new(bytes).unwrap_or_else(|e| panic!("{label}: {e:?}"));
    assert_eq!(*reader.header(), pcap_header(spec), "{label}: header");
    let got: Vec<Seen> = reader
        .map(|r| {
            let r = r.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            Seen {
                ts: r
                    .timestamp
                    .expect("a strict reader gives every record a time"),
                orig: r.original_len,
                data: r.data.to_vec(),
                link: spec.link.into(),
            }
        })
        .collect();
    assert_eq!(got, spec.packets(), "{label}: records read");

    let mut writer = pcap::Writer::new(Vec::new(), pcap_header(spec)).unwrap();
    for (rec, seen) in spec.recs.iter().zip(spec.packets()) {
        writer.write_record(seen.ts, rec.orig, &rec.data).unwrap();
    }
    assert_eq!(
        writer.into_inner(),
        bytes,
        "{label}: the writer's file is the model's file"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// pcapng

type Opts = Vec<(u16, Vec<u8>)>;

/// What a file says of the frame check sequence of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fcs {
    Unstated,
    Octets(usize),
    Unusable,
}

#[derive(Clone, Debug)]
struct Iface {
    link: u16,
    snaplen: u32,
    tsresol: Option<u8>,
    tsoffset: Option<i64>,
    fcslen: Option<u8>,
    name: Option<Vec<u8>>,
    comment: Option<Vec<u8>>,
}

impl Iface {
    fn resolution(&self) -> u8 {
        self.tsresol.unwrap_or(6)
    }

    fn offset(&self) -> i64 {
        self.tsoffset.unwrap_or(0)
    }

    fn options(&self, e: Endian) -> Opts {
        let mut out = Opts::new();
        if let Some(name) = &self.name {
            out.push((2, name.clone()));
        }
        if let Some(r) = self.tsresol {
            out.push((OPT_IF_TSRESOL, vec![r]));
        }
        if let Some(o) = self.tsoffset {
            out.push((
                OPT_IF_TSOFFSET,
                u64b(e, u64::from_ne_bytes(o.to_ne_bytes())).to_vec(),
            ));
        }
        if let Some(f) = self.fcslen {
            out.push((13, vec![f]));
        }
        if let Some(c) = &self.comment {
            out.push((1, c.clone()));
        }
        out
    }

    fn fcs(&self) -> Fcs {
        match self.fcslen {
            None => Fcs::Unstated,
            Some(4) => Fcs::Octets(4),
            Some(bits) if bits % 8 == 0 => Fcs::Octets(usize::from(bits / 8)),
            Some(_) => Fcs::Unusable,
        }
    }
}

#[derive(Clone, Debug)]
struct EpbSpec {
    iface: u32,
    ticks: u64,
    orig: u32,
    data: Vec<u8>,
    comment: Option<Vec<u8>>,
    flags: Option<u32>,
    drops: Option<u64>,
}

impl EpbSpec {
    fn options(&self, e: Endian) -> Opts {
        let mut out = Opts::new();
        if let Some(c) = &self.comment {
            out.push((1, c.clone()));
        }
        if let Some(f) = self.flags {
            out.push((2, e.u32_bytes(f).to_vec()));
        }
        if let Some(d) = self.drops {
            out.push((4, u64b(e, d).to_vec()));
        }
        out
    }
}

#[derive(Clone, Debug)]
enum Item {
    Idb(Iface),
    Epb(EpbSpec),
    Spb { orig: u32, data: Vec<u8> },
    Unknown { kind: u32, body: Vec<u8> },
}

#[derive(Clone, Debug)]
struct Section {
    endian: Endian,
    options: Opts,
    items: Vec<Item>,
}

#[derive(Clone, Debug)]
struct NgSpec {
    sections: Vec<Section>,
}

/// What the reader should show for one block.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    Section {
        endian: Endian,
        options: Opts,
    },
    Interface {
        link: u16,
        snaplen: u32,
        resolution: u8,
        offset: i64,
        options: Opts,
    },
    Packet {
        interface: u32,
        link: u16,
        ticks: u64,
        ts: Timestamp,
        orig: u32,
        data: Vec<u8>,
        options: Opts,
    },
    Simple {
        link: u16,
        orig: u32,
        data: Vec<u8>,
    },
    Unknown {
        kind: u32,
        body: Vec<u8>,
    },
}

fn units(resolution: u8) -> u64 {
    let exponent = u32::from(resolution & 0x7F);
    if resolution & 0x80 == 0 {
        10u64.pow(exponent)
    } else {
        1u64 << exponent
    }
}

/// The time of `ticks`, cut to nanoseconds, and whether the cut lost anything.
fn expected_time(ticks: u64, resolution: u8, offset: i64) -> (Timestamp, bool) {
    let per = units(resolution);
    let secs = u64::try_from(i64::try_from(ticks / per).unwrap() + offset).unwrap();
    let scaled = u128::from(ticks % per) * 1_000_000_000;
    let nanos = u32::try_from(scaled / u128::from(per)).unwrap();
    (Timestamp { secs, nanos }, scaled % u128::from(per) == 0)
}

fn encode_options(e: Endian, options: &Opts) -> Vec<u8> {
    if options.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<u8> = options
        .iter()
        .flat_map(|(code, value)| opt(e, *code, value))
        .collect();
    out.extend(END);
    out
}

/// A packet of the model with what is known about it.
#[derive(Clone, Debug)]
struct NgPacket {
    seen: Seen,
    exact: bool,
    fcs: Fcs,
    key: (usize, u32),
    units: u64,
}

impl NgSpec {
    fn bytes(&self) -> (Vec<u8>, Vec<usize>) {
        let mut out = Vec::new();
        let mut ends = Vec::new();
        for section in &self.sections {
            let e = section.endian;
            out.extend(shb_versioned(
                e,
                1,
                0,
                -1,
                &encode_options(e, &section.options),
            ));
            ends.push(out.len());
            for item in &section.items {
                out.extend(match item {
                    Item::Idb(iface) => idb(
                        e,
                        iface.link,
                        iface.snaplen,
                        &encode_options(e, &iface.options(e)),
                    ),
                    Item::Epb(p) => {
                        let rest =
                            [&pad(p.data.clone())[..], &encode_options(e, &p.options(e))].concat();
                        let len = to_u32(p.data.len());
                        block(e, 6, &epb_body(e, p.iface, p.ticks, len, p.orig, &rest))
                    }
                    Item::Spb { orig, data } => block(
                        e,
                        3,
                        &[&e.u32_bytes(*orig)[..], &pad(data.clone())].concat(),
                    ),
                    Item::Unknown { kind, body } => block(e, *kind, body),
                });
                ends.push(out.len());
            }
        }
        (out, ends)
    }

    /// The blocks the reader should show. `writable` leaves out what the crate's writer cannot write.
    fn events(&self, writable: bool) -> Vec<Ev> {
        let mut out = Vec::new();
        for section in &self.sections {
            let e = section.endian;
            out.push(Ev::Section {
                endian: e,
                options: section.options.clone(),
            });
            let mut ifaces: Vec<&Iface> = Vec::new();
            for item in &section.items {
                match item {
                    Item::Idb(i) => {
                        ifaces.push(i);
                        out.push(Ev::Interface {
                            link: i.link,
                            snaplen: i.snaplen,
                            resolution: i.resolution(),
                            offset: i.offset(),
                            options: i.options(e),
                        });
                    }
                    Item::Epb(p) => {
                        let i = ifaces[usize::try_from(p.iface).unwrap()];
                        out.push(Ev::Packet {
                            interface: p.iface,
                            link: i.link,
                            ticks: p.ticks,
                            ts: expected_time(p.ticks, i.resolution(), i.offset()).0,
                            orig: p.orig,
                            data: p.data.clone(),
                            options: p.options(e),
                        });
                    }
                    Item::Spb { orig, data } if !writable => {
                        out.push(Ev::Simple {
                            link: ifaces[0].link,
                            orig: *orig,
                            data: data.clone(),
                        });
                    }
                    Item::Unknown { kind, body } if !writable => {
                        out.push(Ev::Unknown {
                            kind: *kind,
                            body: body.clone(),
                        });
                    }
                    _ => {}
                }
            }
        }
        out
    }

    fn writable(&self) -> bool {
        self.sections.iter().all(|s| {
            s.items
                .iter()
                .all(|i| matches!(i, Item::Idb(_) | Item::Epb(_)))
        })
    }

    fn has(&self, test: impl Fn(&Item) -> bool) -> bool {
        self.sections.iter().any(|s| s.items.iter().any(&test))
    }

    /// The packets with a time, in file order.
    fn packets(&self) -> Vec<NgPacket> {
        let mut out = Vec::new();
        for (si, section) in self.sections.iter().enumerate() {
            let mut ifaces: Vec<&Iface> = Vec::new();
            for item in &section.items {
                match item {
                    Item::Idb(i) => ifaces.push(i),
                    Item::Epb(p) => {
                        let i = ifaces[usize::try_from(p.iface).unwrap()];
                        let (ts, exact) = expected_time(p.ticks, i.resolution(), i.offset());
                        let stated = p.flags.and_then(|f| {
                            let octets = usize::try_from((f >> 5) & 0xF).unwrap();
                            (octets != 0).then_some(Fcs::Octets(octets))
                        });
                        out.push(NgPacket {
                            seen: Seen {
                                ts,
                                orig: p.orig,
                                data: p.data.clone(),
                                link: u32::from(i.link),
                            },
                            exact,
                            fcs: stated.unwrap_or_else(|| i.fcs()),
                            key: (si, p.iface),
                            units: units(i.resolution()),
                        });
                    }
                    _ => {}
                }
            }
        }
        out
    }

    fn interfaces(&self) -> Vec<&Iface> {
        self.sections
            .iter()
            .flat_map(|s| s.items.iter())
            .filter_map(|i| if let Item::Idb(i) = i { Some(i) } else { None })
            .collect()
    }
}

const RESOLUTIONS: [u8; 12] = [
    6,
    6,
    3,
    9,
    0,
    1,
    12,
    0x80,
    0x80 | 0x0A,
    0x80 | 0x05,
    0x80 | 0x14,
    0x80 | 0x1E,
];

fn gen_epb(rng: &mut Rng, id: u32, i: &Iface) -> EpbSpec {
    let room = if i.snaplen == 0 {
        150
    } else {
        usize::try_from(i.snaplen).unwrap().min(150)
    };
    let len = if rng.chance(1, 10) {
        rng.index(room + 1)
    } else {
        rng.index(room.min(40) + 1)
    };
    let orig = to_u32(len)
        + if rng.chance(1, 4) {
            u32::try_from(rng.below(3_000)).unwrap()
        } else {
            0
        };
    let per = units(i.resolution());
    let offset = i.offset();
    let cap = (2_000_000_000u64).min((1u64 << 62) / per);
    // Seconds on the wire: at least the offset, so that the tick count is not negative, and under 2^32.
    let low = offset.max(0);
    let secs = u64::try_from(low).unwrap() + rng.below(cap);
    let diff = u64::try_from(i64::try_from(secs).unwrap() - offset).unwrap();
    let ticks = diff * per + rng.below(per);
    let flags = if rng.chance(1, 3) {
        let fcs = rng.pick(&[4u32, 4, 2, 0, 1]);
        let direction = if rng.chance(1, 4) {
            1 + u32::try_from(rng.below(3)).unwrap()
        } else {
            0
        };
        Some((fcs << 5) | direction)
    } else {
        None
    };
    EpbSpec {
        iface: id,
        ticks,
        orig,
        data: rng.bytes(len),
        comment: rng.chance(1, 4).then(|| rng.text()),
        flags,
        drops: rng.chance(1, 6).then(|| rng.below(1_000)),
    }
}

fn gen_iface(rng: &mut Rng, link: u16) -> Iface {
    Iface {
        link,
        snaplen: rng.pick(&[0, 96, 65_535, 262_144]),
        tsresol: rng.chance(2, 3).then(|| rng.pick(&RESOLUTIONS)),
        tsoffset: rng
            .chance(1, 3)
            .then(|| i64::try_from(rng.below(1_000_100)).unwrap() - 100),
        fcslen: rng
            .chance(2, 5)
            .then(|| rng.pick(&[32, 32, 32, 16, 48, 0, 64, 8, 24, 4, 7, 240, 255])),
        name: rng.chance(1, 4).then(|| rng.text()),
        comment: rng.chance(1, 6).then(|| rng.text()),
    }
}

fn gen_ng(rng: &mut Rng) -> NgSpec {
    let sections = if rng.chance(1, 3) {
        1
    } else {
        1 + rng.index(3)
    };
    let uniform = rng.chance(2, 3);
    let base_link = rng.pick(&[1, 101, 113, 127, 0, 228]);
    let mut out = Vec::new();
    for _ in 0..sections {
        let endian = rng.pick(&BOTH);
        let mut options = Opts::new();
        if rng.chance(1, 2) {
            options.push((1, rng.text()));
        }
        if rng.chance(1, 3) {
            options.push((4, rng.text()));
        }
        let first = if rng.chance(1, 12) {
            0
        } else {
            1 + rng.index(3)
        };
        let mut items = Vec::new();
        let mut ifaces: Vec<Iface> = Vec::new();
        for _ in 0..first {
            let link = if uniform {
                base_link
            } else {
                rng.pick(&[1, 101, 113, 127])
            };
            let i = gen_iface(rng, link);
            ifaces.push(i.clone());
            items.push(Item::Idb(i));
        }
        let blocks = if rng.chance(1, 8) { 0 } else { rng.index(8) };
        for _ in 0..blocks {
            let roll = rng.index(100);
            if ifaces.is_empty() || roll >= 90 {
                let kind = rng.pick(&[4u32, 5, 0x0BAD, 0x4000_0001, 0x8000_0001]);
                let len = 4 * rng.index(5);
                items.push(Item::Unknown {
                    kind,
                    body: rng.bytes(len),
                });
            } else if roll >= 82 {
                let snaplen = ifaces[0].snaplen;
                let orig = u32::try_from(rng.below(50)).unwrap();
                let held = if snaplen == 0 {
                    orig
                } else {
                    orig.min(snaplen)
                };
                items.push(Item::Spb {
                    orig,
                    data: rng.bytes(usize::try_from(held).unwrap()),
                });
            } else if roll >= 74 && ifaces.len() < 5 {
                let link = if uniform {
                    base_link
                } else {
                    rng.pick(&[1, 101, 113, 127])
                };
                let i = gen_iface(rng, link);
                ifaces.push(i.clone());
                items.push(Item::Idb(i));
            } else {
                let id = rng.index(ifaces.len());
                let spec = gen_epb(rng, to_u32(id), &ifaces[id]);
                items.push(Item::Epb(spec));
            }
        }
        out.push(Section {
            endian,
            options,
            items,
        });
    }
    NgSpec { sections: out }
}

fn observe(block: &Block<'_>, links: &mut Vec<u16>) -> Ev {
    let options = |o: &pcapng::Options<'_>| -> Opts {
        o.iter().map(|o| (o.code, o.value.to_vec())).collect()
    };
    match block {
        Block::SectionHeader(h) => {
            links.clear();
            assert_eq!(
                (h.major, h.minor, h.supported, h.section_length),
                (1, 0, true, None)
            );
            Ev::Section {
                endian: h.endian,
                options: options(&h.options),
            }
        }
        Block::InterfaceDescription(i) => {
            links.push(u16::try_from(i.link_type.0).unwrap());
            assert_eq!(usize::try_from(i.id).unwrap() + 1, links.len());
            Ev::Interface {
                link: u16::try_from(i.link_type.0).unwrap(),
                snaplen: i.snaplen,
                resolution: i.resolution.0,
                offset: i.timestamp_offset,
                options: options(&i.options),
            }
        }
        Block::EnhancedPacket(p) => {
            assert!(!p.exceeds_original && !p.exceeds_snaplen && !p.cut_short);
            Ev::Packet {
                interface: p.interface,
                link: u16::try_from(p.link_type.0).unwrap(),
                ticks: p.ticks,
                ts: p.timestamp,
                orig: p.original_len,
                data: p.data.to_vec(),
                options: options(&p.options),
            }
        }
        Block::SimplePacket(p) => {
            assert!(!p.cut_short);
            Ev::Simple {
                link: u16::try_from(p.link_type.0).unwrap(),
                orig: p.original_len,
                data: p.data.to_vec(),
            }
        }
        Block::Unknown { kind, body, .. } => Ev::Unknown {
            kind: *kind,
            body: body.to_vec(),
        },
        other => panic!("a block the generator does not write: {other:?}"),
    }
}

fn read_events(bytes: &[u8]) -> Result<Vec<Ev>, pcapng::Error> {
    let mut links = Vec::new();
    pcapng::Reader::new(bytes)
        .map(|b| b.map(|b| observe(&b, &mut links)))
        .collect()
}

/// The model written through the crate's writer: Enhanced Packet Blocks only.
fn write_with_crate(spec: &NgSpec) -> Vec<u8> {
    let mut writer: Option<pcapng::Writer<Vec<u8>>> = None;
    for section in &spec.sections {
        let e = section.endian;
        let raw = |opts: &Opts| -> Vec<(u16, Vec<u8>)> { opts.clone() };
        let list = raw(&section.options);
        let options: Vec<RawOption<'_>> = list
            .iter()
            .map(|(code, value)| RawOption { code: *code, value })
            .collect();
        match &mut writer {
            None => writer = Some(pcapng::Writer::new(Vec::new(), e, &options).unwrap()),
            Some(w) => w.section(e, &options).unwrap(),
        }
        let w = writer.as_mut().unwrap();
        let mut ifaces = 0u32;
        for item in &section.items {
            match item {
                Item::Idb(i) => {
                    let list = i.options(e);
                    let options: Vec<RawOption<'_>> = list
                        .iter()
                        .map(|(code, value)| RawOption { code: *code, value })
                        .collect();
                    let id = w
                        .interface(LinkType(u32::from(i.link)), i.snaplen, &options)
                        .unwrap();
                    assert_eq!(id, ifaces);
                    ifaces += 1;
                }
                Item::Epb(p) => {
                    let list = p.options(e);
                    let options: Vec<RawOption<'_>> = list
                        .iter()
                        .map(|(code, value)| RawOption { code: *code, value })
                        .collect();
                    w.packet(&PacketRecord {
                        interface: p.iface,
                        ticks: p.ticks,
                        original_len: p.orig,
                        data: &p.data,
                        options: &options,
                    })
                    .unwrap();
                }
                _ => {}
            }
        }
    }
    writer.unwrap().into_inner()
}

/// Property 1 for pcapng.
fn ng_reads_and_writes(label: &str, spec: &NgSpec, bytes: &[u8]) {
    let got = read_events(bytes).unwrap_or_else(|e| panic!("{label}: {e:?}\n{}", hex(bytes)));
    assert_eq!(
        got,
        spec.events(false),
        "{label}: blocks read\n{}",
        hex(bytes)
    );

    let written = write_with_crate(spec);
    if spec.writable() {
        assert_eq!(
            written, bytes,
            "{label}: the writer's file is the model's file"
        );
    }
    let again = read_events(&written).unwrap_or_else(|e| panic!("{label}: {e:?}"));
    assert_eq!(
        again,
        spec.events(true),
        "{label}: the writer's file reads back to the model"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Conversion

fn seen_from_ng(bytes: &[u8]) -> Vec<Seen> {
    pcapng::Reader::new(bytes)
        .packets()
        .map(|p| {
            let p = p.unwrap();
            Seen {
                ts: p.timestamp.unwrap(),
                orig: p.original_len,
                data: p.data.to_vec(),
                link: p.link_type.0,
            }
        })
        .collect()
}

fn converted(label: &str, bytes: &[u8]) -> Converted {
    let first = flow::convert(bytes).unwrap_or_else(|e| panic!("{label}: {e}\n{}", hex(bytes)));
    // Property 4: a second run gives the same bytes and the same losses.
    let second = flow::convert(bytes).unwrap();
    assert_eq!(
        first, second,
        "{label}: conversion differs between two runs"
    );
    first
}

/// Properties 2 to 4 for a pcap input.
fn check_pcap_conversion(label: &str, spec: &PcapSpec, bytes: &[u8]) {
    let there = converted(label, bytes);
    assert_eq!(there.format, Format::Pcapng, "{label}");
    assert_eq!(
        there.losses,
        Losses::default(),
        "{label}: pcap to pcapng loses nothing"
    );
    assert_eq!(
        usize::try_from(there.packets).unwrap(),
        spec.recs.len(),
        "{label}"
    );
    assert_eq!(
        seen_from_ng(&there.bytes),
        spec.packets(),
        "{label}: packets after pcap to pcapng"
    );
    let back = converted(label, &there.bytes);
    assert_eq!(back.format, Format::Pcap, "{label}");
    assert_eq!(
        back.losses,
        Losses::default(),
        "{label}: pcapng from pcap loses nothing going back"
    );
    assert_eq!(
        back.bytes, bytes,
        "{label}: pcap, pcapng, pcap is the same file"
    );
}

fn used_keys(packets: &[NgPacket]) -> BTreeSet<(usize, u32)> {
    packets.iter().map(|p| p.key).collect()
}

/// Whether `convert` has to refuse the file, as the documentation says.
fn must_refuse(spec: &NgSpec, packets: &[NgPacket]) -> bool {
    let links: BTreeSet<u32> = packets.iter().map(|p| p.seen.link).collect();
    spec.has(|i| matches!(i, Item::Spb { .. })) || links.len() > 1 || spec.interfaces().is_empty()
}

/// The frame check sequence a file says for the whole of it, and so what a pcap header may carry.
fn fcs_expectation(spec: &NgSpec, packets: &[NgPacket]) -> (bool, Option<u8>) {
    let states: BTreeSet<Fcs> = if packets.is_empty() {
        spec.interfaces()
            .first()
            .map(|i| i.fcs())
            .into_iter()
            .collect()
    } else {
        packets.iter().map(|p| p.fcs).collect()
    };
    let mut it = states.iter();
    match (it.next(), it.next()) {
        (Some(Fcs::Octets(n)), None) if n % 2 == 0 && n / 2 <= 15 => {
            (false, Some(u8::try_from(n / 2).unwrap()))
        }
        (Some(Fcs::Unstated) | None, None) => (false, None),
        _ => (true, None),
    }
}

/// The options that no pcap header can carry, which `Losses::options` has to cover.
fn options_that_cannot_cross(spec: &NgSpec) -> u64 {
    let mut count = 0u64;
    for section in &spec.sections {
        count += section.options.len() as u64;
        for item in &section.items {
            match item {
                Item::Idb(i) => {
                    count += u64::from(i.name.is_some()) + u64::from(i.comment.is_some());
                }
                Item::Epb(p) => {
                    count += u64::from(p.comment.is_some()) + u64::from(p.drops.is_some());
                    count += u64::from(p.flags.is_some_and(|f| f & !(0xF << 5) != 0));
                }
                _ => {}
            }
        }
    }
    count
}

/// Properties 2 to 4 for a pcapng input. Returns whether the file was converted.
fn check_ng_conversion(label: &str, spec: &NgSpec, bytes: &[u8], coverage: &mut Coverage) -> bool {
    let packets = spec.packets();
    if must_refuse(spec, &packets) {
        assert!(
            flow::convert(bytes).is_err(),
            "{label}: a file a pcap cannot hold was converted\n{}",
            hex(bytes)
        );
        coverage.ng_refused += 1;
        return false;
    }
    let ctx = || format!("{label}\n{}", hex(bytes));
    let out = converted(label, bytes);
    coverage.ng_converted += 1;
    assert_eq!(out.format, Format::Pcap, "{}", ctx());
    assert_eq!(
        usize::try_from(out.packets).unwrap(),
        packets.len(),
        "{}",
        ctx()
    );

    // Property 2: what the pcap holds, read independently of the crate.
    let pcap = parse_pcap(&out.bytes);
    assert_eq!(pcap.recs.len(), packets.len(), "{}", ctx());
    let mut nanos_needed = false;
    for (rec, want) in pcap.recs.iter().zip(&packets) {
        assert_eq!(rec.data, want.seen.data, "{}: packet octets", ctx());
        assert_eq!(rec.orig, want.seen.orig, "{}: original length", ctx());
        let nanos = if pcap.nanos {
            rec.frac
        } else {
            rec.frac * 1_000
        };
        let got = Timestamp {
            secs: u64::from(rec.secs),
            nanos,
        };
        assert_eq!(got, want.seen.ts, "{}: timestamp", ctx());
        // Property 3: a time the units could say and nanoseconds cannot is a reported loss.
        if !want.exact {
            assert!(
                out.losses.timestamps_rounded,
                "{}: timestamp cut to nanoseconds and not reported",
                ctx()
            );
            coverage.ng_unit_loss += 1;
        }
        nanos_needed |= want.units > 1_000_000 || want.seen.ts.nanos % 1_000 != 0;
        assert_eq!(pcap.link(), want.seen.link, "{}", ctx());
        assert!(
            usize::try_from(pcap.snaplen).unwrap() >= rec.data.len(),
            "{}",
            ctx()
        );
    }
    if packets.is_empty() {
        // With no packet the first interface says the resolution, as it says the link type.
        nanos_needed = units(spec.interfaces()[0].resolution()) > 1_000_000;
    }
    assert_eq!(pcap.nanos, nanos_needed, "{}: resolution", ctx());
    assert_eq!(
        pcap.big,
        spec.sections[0].endian == Endian::Big,
        "{}: byte order",
        ctx()
    );
    if packets.is_empty() {
        coverage.ng_packetless += 1;
        assert_eq!(
            pcap.link(),
            u32::from(spec.interfaces()[0].link),
            "{}",
            ctx()
        );
    }

    // Property 3: the losses cover what the independent reading shows to be gone.
    let l = out.losses;
    let described = spec.interfaces().len() as u64;
    let used = used_keys(&packets).len() as u64;
    if used > 1 {
        assert!(
            l.interfaces_merged,
            "{}: interfaces merged without a report",
            ctx()
        );
    }
    assert!(
        l.interfaces_dropped >= described - used.max(1),
        "{}: interfaces dropped without a report",
        ctx()
    );
    let unknown = spec
        .sections
        .iter()
        .flat_map(|s| &s.items)
        .filter(|i| matches!(i, Item::Unknown { .. }))
        .count();
    assert!(
        l.blocks >= unknown as u64,
        "{}: unknown blocks gone without a report",
        ctx()
    );
    assert!(
        l.options >= options_that_cannot_cross(spec),
        "{}: options gone without a report ({} reported)",
        ctx(),
        l.options
    );
    assert_eq!(l.drop_counts, 0, "{}", ctx());
    let (fcs_lost, words) = fcs_expectation(spec, &packets);
    assert_eq!(
        l.fcs_length,
        fcs_lost,
        "{}: frame check sequence length reporting",
        ctx()
    );
    assert_eq!(
        pcap.fcs_words(),
        words,
        "{}: frame check sequence length carried",
        ctx()
    );
    if words.is_some() {
        coverage.ng_fcs_carried += 1;
    }
    if fcs_lost {
        coverage.ng_fcs_lost += 1;
    }

    // Property 2 again, through the second hop, and the pcap that came out survives pcap, pcapng, pcap.
    let ng = converted(label, &out.bytes);
    assert_eq!(ng.format, Format::Pcapng, "{}", ctx());
    assert_eq!(ng.losses, Losses::default(), "{}", ctx());
    let wanted: Vec<Seen> = packets.iter().map(|p| p.seen.clone()).collect();
    assert_eq!(
        seen_from_ng(&ng.bytes),
        wanted,
        "{}: pcapng, pcap, pcapng",
        ctx()
    );
    let again = converted(label, &ng.bytes);
    assert_eq!(again.bytes, out.bytes, "{}: pcap, pcapng, pcap", ctx());
    true
}

// ---------------------------------------------------------------------------------------------------------------
// Truncated prefixes

fn within(outer: &[u8], inner: &[u8]) -> bool {
    inner.is_empty() || {
        let (o, i) = (outer.as_ptr_range(), inner.as_ptr_range());
        o.start <= i.start && i.end <= o.end
    }
}

fn blocks_within(prefix: &[u8], block: &Block<'_>) -> bool {
    match block {
        Block::EnhancedPacket(p) => within(prefix, p.data),
        Block::SimplePacket(p) => within(prefix, p.data),
        Block::Unknown { body, .. } => within(prefix, body),
        _ => true,
    }
}

/// The smallest caps the file fits in.
fn tight_limits(spec: &NgSpec) -> Limits {
    let mut max_block = 0usize;
    let mut max_options = 0usize;
    let mut max_interfaces = 0usize;
    let mut count = 0u64;
    for section in &spec.sections {
        let e = section.endian;
        max_block = max_block.max(28 + encode_options(e, &section.options).len());
        max_options = max_options.max(section.options.len());
        count += 1;
        let mut ifaces = 0usize;
        for item in &section.items {
            count += 1;
            match item {
                Item::Idb(i) => {
                    ifaces += 1;
                    max_options = max_options.max(i.options(e).len());
                    max_block = max_block.max(20 + encode_options(e, &i.options(e)).len());
                }
                Item::Epb(p) => {
                    max_options = max_options.max(p.options(e).len());
                    max_block = max_block.max(
                        32 + pad(p.data.clone()).len() + encode_options(e, &p.options(e)).len(),
                    );
                }
                Item::Spb { data, .. } => max_block = max_block.max(16 + pad(data.clone()).len()),
                Item::Unknown { body, .. } => max_block = max_block.max(12 + body.len()),
            }
        }
        max_interfaces = max_interfaces.max(ifaces);
    }
    Limits {
        max_block_len: u32::try_from(max_block).unwrap(),
        max_options,
        max_interfaces,
        max_sections: spec.sections.len() as u64,
        max_blocks: count,
    }
}

fn check_ng_prefixes(
    label: &str,
    spec: &NgSpec,
    bytes: &[u8],
    ends: &[usize],
    coverage: &mut Coverage,
) {
    let limits = tight_limits(spec);
    let full: Vec<Block<'_>> = pcapng::Reader::with_limits(bytes, limits)
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| panic!("{label}: the caps the file needs refuse it: {e:?}"));
    assert_eq!(full.len(), ends.len(), "{label}");

    // One cap less is refused, with the error that names it.
    let refused = |limits: Limits| {
        pcapng::Reader::with_limits(bytes, limits)
            .find_map(Result::err)
            .map(|e| e.kind)
    };
    if limits.max_blocks > 1 {
        let kind = refused(Limits {
            max_blocks: limits.max_blocks - 1,
            ..limits
        });
        assert!(
            matches!(kind, Some(ErrorKind::TooManyBlocks { .. })),
            "{label}: {kind:?}"
        );
    }
    if limits.max_sections > 1 {
        let kind = refused(Limits {
            max_sections: limits.max_sections - 1,
            ..limits
        });
        assert!(
            matches!(kind, Some(ErrorKind::TooManySections { .. })),
            "{label}: {kind:?}"
        );
    }
    if limits.max_interfaces > 0 {
        let kind = refused(Limits {
            max_interfaces: limits.max_interfaces - 1,
            ..limits
        });
        assert!(
            matches!(kind, Some(ErrorKind::TooManyInterfaces { .. })),
            "{label}: {kind:?}"
        );
    }
    if limits.max_options > 0 {
        let kind = refused(Limits {
            max_options: limits.max_options - 1,
            ..limits
        });
        assert!(
            matches!(kind, Some(ErrorKind::TooManyOptions { .. })),
            "{label}: {kind:?}"
        );
    }
    let kind = refused(Limits {
        max_block_len: limits.max_block_len - 1,
        ..limits
    });
    assert!(
        matches!(kind, Some(ErrorKind::BlockTooLong { .. })),
        "{label}: {kind:?}"
    );

    for len in 0..=bytes.len() {
        coverage.prefixes += 1;
        let prefix = &bytes[..len];
        let boundary = len > 0 && ends.contains(&len);
        let ctx = || {
            format!(
                "{label}, prefix of {len} of {}\n{}",
                bytes.len(),
                hex(prefix)
            )
        };

        // The whole-input reader.
        let mut reader = pcapng::Reader::with_limits(prefix, limits);
        let mut seen = 0usize;
        let mut failed = None;
        while let Some(next) = reader.next_block() {
            match next {
                Ok(block) => {
                    assert!(failed.is_none(), "{}: a block after an error", ctx());
                    assert!(
                        seen < full.len() && block == full[seen],
                        "{}: block {seen} differs",
                        ctx()
                    );
                    assert!(
                        blocks_within(prefix, &block),
                        "{}: block {seen} reaches outside the input",
                        ctx()
                    );
                    seen += 1;
                }
                Err(error) => {
                    assert!(failed.is_none(), "{}: two errors", ctx());
                    failed = Some(error);
                }
            }
        }
        assert!(
            reader.next_block().is_none(),
            "{}: a reader that ended goes on",
            ctx()
        );
        if boundary {
            assert!(
                failed.is_none(),
                "{}: a whole file refused: {failed:?}",
                ctx()
            );
            assert_eq!(ends[seen - 1], len, "{}", ctx());
        } else {
            assert!(failed.is_some(), "{}: a cut file read as whole", ctx());
        }
        assert_eq!(
            seen,
            ends.iter().filter(|&&end| end <= len).count(),
            "{}: blocks before the cut",
            ctx()
        );

        // The chunked reader, given the same bytes at once.
        let mut feeder = Feeder::with_limits(limits);
        feeder.push(prefix);
        let mut fed = 0usize;
        let mut fed_error = None;
        loop {
            match feeder.next_block() {
                Ok(Some(block)) => {
                    assert!(
                        fed < full.len() && block == full[fed],
                        "{}: fed block {fed} differs",
                        ctx()
                    );
                    fed += 1;
                }
                Ok(None) => break,
                Err(error) => {
                    fed_error = Some(error);
                    break;
                }
            }
        }
        let finished = if fed_error.is_none() {
            feeder.finish().err()
        } else {
            fed_error
        };
        assert_eq!(fed, seen, "{}: the feeder yields other blocks", ctx());
        assert_eq!(
            finished.map(|e| e.kind),
            failed.map(|e| e.kind),
            "{}: the feeder ends differently",
            ctx()
        );
    }
}

fn check_pcap_prefixes(label: &str, bytes: &[u8], ends: &[usize], coverage: &mut Coverage) {
    let longest = parse_pcap(bytes)
        .recs
        .iter()
        .map(|r| to_u32(r.data.len()))
        .max()
        .unwrap_or(0);
    let options = pcap::Options {
        strict: true,
        max_record_len: longest,
    };
    let full: Vec<_> = pcap::Reader::with_options(bytes, options)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| panic!("{label}: the cap the file needs refuses it: {e:?}"));
    if longest > 0 {
        let tight = pcap::Options {
            max_record_len: longest - 1,
            ..options
        };
        let error = pcap::Reader::with_options(bytes, tight)
            .unwrap()
            .find_map(Result::err);
        assert!(
            matches!(error, Some(pcap::Error::RecordTooLong { .. })),
            "{label}: {error:?}"
        );
    }
    for len in 0..=bytes.len() {
        coverage.prefixes += 1;
        let prefix = &bytes[..len];
        let boundary = ends.contains(&len);
        let ctx = || {
            format!(
                "{label}, prefix of {len} of {}\n{}",
                bytes.len(),
                hex(prefix)
            )
        };

        let mut seen = 0usize;
        let mut failed = None;
        match pcap::Reader::with_options(prefix, options) {
            Err(error) => {
                assert!(len < 24, "{}: a whole header refused: {error:?}", ctx());
                failed = Some(error);
            }
            Ok(reader) => {
                for next in reader {
                    match next {
                        Ok(record) => {
                            assert!(failed.is_none(), "{}", ctx());
                            assert!(
                                seen < full.len() && record == full[seen],
                                "{}: record {seen} differs",
                                ctx()
                            );
                            assert!(
                                within(prefix, record.data),
                                "{}: record reaches outside the input",
                                ctx()
                            );
                            seen += 1;
                        }
                        Err(error) => {
                            assert!(failed.is_none(), "{}", ctx());
                            failed = Some(error);
                        }
                    }
                }
            }
        }
        if boundary {
            assert!(
                failed.is_none(),
                "{}: a whole file refused: {failed:?}",
                ctx()
            );
        } else {
            assert!(failed.is_some(), "{}: a cut file read as whole", ctx());
        }
        assert_eq!(
            seen,
            ends.iter()
                .filter(|&&end| end <= len)
                .count()
                .saturating_sub(1),
            "{}",
            ctx()
        );

        let mut stream = pcap::StreamReader::new(options);
        stream.push(prefix);
        stream.finish();
        let mut streamed = 0usize;
        let mut stream_error = None;
        loop {
            match stream.next_record() {
                Ok(Some(record)) => {
                    assert!(
                        streamed < full.len() && record == full[streamed],
                        "{}: streamed record differs",
                        ctx()
                    );
                    streamed += 1;
                }
                Ok(None) => break,
                Err(error) => {
                    stream_error = Some(error);
                    break;
                }
            }
        }
        assert_eq!(
            streamed,
            seen,
            "{}: the stream reader yields other records",
            ctx()
        );
        assert_eq!(
            stream_error,
            failed,
            "{}: the stream reader ends differently",
            ctx()
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The tests

#[test]
fn generated_pcap_files_round_trip_and_convert() {
    let mut cov = Coverage::default();
    for case in 0..PCAP_CASES {
        let spec = gen_pcap(&mut Rng::new(case, 1));
        let (bytes, ends) = spec.bytes();
        let label = format!("pcap case {case}");
        cov.pcap += 1;
        cov.pcap_nanos += u64::from(spec.nanos);
        cov.pcap_big += u64::from(spec.big);
        cov.pcap_fcs += u64::from(spec.fcs_words.is_some());
        cov.pcap_empty += u64::from(spec.recs.is_empty());
        pcap_reads_and_writes(&label, &spec, &bytes);
        check_pcap_conversion(&label, &spec, &bytes);
        check_pcap_prefixes(&label, &bytes, &ends, &mut cov);
    }
    assert!(
        cov.pcap_nanos > 50 && cov.pcap_big > 50 && cov.pcap_fcs > 50 && cov.pcap_empty > 3,
        "{cov:?}"
    );
    println!("{cov:?}");
}

#[test]
fn generated_pcapng_files_round_trip_and_convert() {
    let mut cov = Coverage::default();
    for case in 0..NG_CASES {
        let spec = gen_ng(&mut Rng::new(case, 2));
        let (bytes, ends) = spec.bytes();
        let label = format!("pcapng case {case}");
        cov.ng += 1;
        cov.ng_sections_many += u64::from(spec.sections.len() > 1);
        cov.ng_mixed_endian += u64::from(
            spec.sections
                .iter()
                .any(|s| s.endian != spec.sections[0].endian),
        );
        cov.ng_interfaces_many += u64::from(spec.interfaces().len() > 2);
        cov.ng_late_interface += u64::from(spec.sections.iter().any(|s| {
            s.items
                .iter()
                .skip_while(|i| matches!(i, Item::Idb(_)))
                .any(|i| matches!(i, Item::Idb(_)))
        }));
        cov.ng_binary_resolution +=
            u64::from(spec.interfaces().iter().any(|i| i.resolution() & 0x80 != 0));
        cov.ng_offset += u64::from(spec.interfaces().iter().any(|i| i.tsoffset.is_some()));
        cov.ng_options += u64::from(
            spec.has(|i| matches!(i, Item::Epb(p) if !p.options(Endian::Little).is_empty())),
        );
        cov.ng_spb += u64::from(spec.has(|i| matches!(i, Item::Spb { .. })));
        cov.ng_unknown += u64::from(spec.has(|i| matches!(i, Item::Unknown { .. })));
        ng_reads_and_writes(&label, &spec, &bytes);
        check_ng_conversion(&label, &spec, &bytes, &mut cov);
        check_ng_prefixes(&label, &spec, &bytes, &ends, &mut cov);
    }
    assert!(
        cov.ng_sections_many > 100 && cov.ng_mixed_endian > 30,
        "{cov:?}"
    );
    assert!(
        cov.ng_interfaces_many > 20 && cov.ng_late_interface > 20,
        "{cov:?}"
    );
    assert!(
        cov.ng_binary_resolution > 50 && cov.ng_offset > 50 && cov.ng_options > 100,
        "{cov:?}"
    );
    assert!(cov.ng_spb > 20 && cov.ng_unknown > 40, "{cov:?}");
    assert!(
        cov.ng_converted > 50 && cov.ng_refused > 20 && cov.ng_unit_loss > 5,
        "{cov:?}"
    );
    assert!(
        cov.ng_fcs_carried > 5 && cov.ng_fcs_lost > 5 && cov.ng_packetless > 2,
        "{cov:?}"
    );
    println!("{cov:?}");
}

/// Found by the generator (pcap case 8): a nanosecond pcap with no packet came back from pcapng as a microsecond
/// file, because with no packet nothing but the first interface says the resolution, and only the link type and
/// snapshot length were taken from it.
#[test]
fn an_empty_nanosecond_pcap_comes_back_nanosecond() {
    for big in [false, true] {
        let spec = PcapSpec {
            big,
            nanos: true,
            snaplen: 65_535,
            link: 1,
            fcs_words: None,
            recs: Vec::new(),
        };
        let (bytes, _) = spec.bytes();
        let there = flow::convert(&bytes).unwrap();
        let back = flow::convert(&there.bytes).unwrap();
        assert_eq!(back.bytes, bytes);
        assert_eq!(back.losses, Losses::default());
    }
}

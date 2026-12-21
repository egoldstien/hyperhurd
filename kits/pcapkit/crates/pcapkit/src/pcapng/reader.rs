use super::anomalies;
use super::{
    BLOCK_ENHANCED_PACKET, BLOCK_INTERFACE_DESCRIPTION, BLOCK_OBSOLETE_PACKET,
    BLOCK_SECTION_HEADER, BLOCK_SIMPLE_PACKET, BYTE_ORDER_MAGIC, Endian, Error, ErrorKind, Limits,
    OPT_IF_TSOFFSET, OPT_IF_TSRESOL, Options, Resolution, VERSION_MAJOR, VERSION_MINOR, array,
    padded,
};
use crate::{LinkType, Timestamp};

/// One block of a file, borrowing from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Block<'a> {
    /// A Section Header Block (4.1): a new section starts and the interface table is empty again.
    SectionHeader(SectionHeader<'a>),
    /// An Interface Description Block (4.2).
    InterfaceDescription(InterfaceDescription<'a>),
    /// An Enhanced Packet Block (4.3).
    EnhancedPacket(EnhancedPacket<'a>),
    /// A Simple Packet Block (4.4).
    SimplePacket(SimplePacket<'a>),
    /// An obsolete Packet Block (Appendix A), found in old files.
    ObsoletePacket(ObsoletePacket<'a>),
    /// Any other block, and every block of a section whose version is not supported (3.4).
    Unknown {
        /// The Block Type.
        kind: u32,
        /// The Block Body: everything between the two lengths.
        body: &'a [u8],
        /// The byte order of the section, needed to read numbers in the body.
        endian: Endian,
    },
}

/// The fields of a Section Header Block (4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionHeader<'a> {
    /// The byte order of this section.
    pub endian: Endian,
    /// Major Version.
    pub major: u16,
    /// Minor Version.
    pub minor: u16,
    /// Whether the version is one this reader interprets: major 1 with minor 0 or 2. When false,
    /// `section_length` and `options` are not read and the section's blocks are all
    /// [`Block::Unknown`].
    pub supported: bool,
    /// Section Length, `None` when unspecified (-1).
    pub section_length: Option<u64>,
    /// The block's options.
    pub options: Options<'a>,
}

/// The fields of an Interface Description Block (4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceDescription<'a> {
    /// The Interface ID: the position of this block among those of its section, from 0.
    pub id: u32,
    /// `LinkType`.
    pub link_type: LinkType,
    /// `SnapLen`; 0 means no limit.
    pub snaplen: u32,
    /// `if_tsresol`, or the default.
    pub resolution: Resolution,
    /// `if_tsoffset` in seconds, or 0.
    pub timestamp_offset: i64,
    /// The block's options.
    pub options: Options<'a>,
}

/// The fields of an Enhanced Packet Block (4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnhancedPacket<'a> {
    /// Interface ID.
    pub interface: u32,
    /// The link type of that interface.
    pub link_type: LinkType,
    /// The 64-bit timestamp as stored, in the interface's units.
    pub ticks: u64,
    /// `ticks` converted with the interface's resolution and offset.
    pub timestamp: Timestamp,
    /// Original Packet Length, as stored.
    pub original_len: u32,
    /// The captured length is above the original length. Only a lenient reader yields such a packet.
    pub exceeds_original: bool,
    /// The captured length is above the interface's `SnapLen`. Only a lenient reader yields such a packet.
    pub exceeds_snaplen: bool,
    /// The captured length is above what the block holds. Only a lenient reader yields such a
    /// packet: `data` is then everything after the fixed fields, any padding and options included
    /// (they cannot be told apart), and `options` is empty.
    pub cut_short: bool,
    /// Packet Data, Captured Packet Length octets, without padding, unless `cut_short`.
    pub data: &'a [u8],
    /// The block's options.
    pub options: Options<'a>,
}

/// The fields of a Simple Packet Block (4.4). It belongs to interface 0 and has no timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimplePacket<'a> {
    /// The link type of interface 0.
    pub link_type: LinkType,
    /// Original Packet Length.
    pub original_len: u32,
    /// Packet Data: the smaller of `SnapLen` and the original length, without padding, unless
    /// `cut_short`.
    pub data: &'a [u8],
    /// The block holds less than that length. Only a lenient reader yields such a packet: `data`
    /// is then the rest of the block.
    pub cut_short: bool,
}

/// The fields of an obsolete Packet Block (Appendix A): those of an Enhanced Packet Block, with a
/// 16-bit Interface ID and a drop counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObsoletePacket<'a> {
    /// Drops Count: packets lost before this one, `0xFFFF` when not known.
    pub drops_count: u16,
    /// The other fields. The options of this block are `pack_flags` and `pack_hash`, which have
    /// the codes of `epb_flags` and `epb_hash`.
    pub packet: EnhancedPacket<'a>,
}

/// A packet from any of the packet blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketRef<'a> {
    /// Interface ID within the current section.
    pub interface: u32,
    /// The interface's link type.
    pub link_type: LinkType,
    /// `None` for a Simple Packet Block.
    pub timestamp: Option<Timestamp>,
    /// Original Packet Length.
    pub original_len: u32,
    /// The captured octets.
    pub data: &'a [u8],
}

impl<'a> Block<'a> {
    /// The packet in this block, if it is a packet block with a timestamp: an Enhanced Packet
    /// Block or an obsolete Packet Block.
    #[must_use]
    pub fn timestamped(&self) -> Option<EnhancedPacket<'a>> {
        match *self {
            Self::EnhancedPacket(packet) | Self::ObsoletePacket(ObsoletePacket { packet, .. }) => {
                Some(packet)
            }
            _ => None,
        }
    }

    /// The packet in this block, if it is a packet block.
    #[must_use]
    pub fn packet(&self) -> Option<PacketRef<'a>> {
        match *self {
            Self::EnhancedPacket(p) | Self::ObsoletePacket(ObsoletePacket { packet: p, .. }) => {
                Some(PacketRef {
                    interface: p.interface,
                    link_type: p.link_type,
                    timestamp: Some(p.timestamp),
                    original_len: p.original_len,
                    data: p.data,
                })
            }
            Self::SimplePacket(p) => Some(PacketRef {
                interface: 0,
                link_type: p.link_type,
                timestamp: None,
                original_len: p.original_len,
                data: p.data,
            }),
            _ => None,
        }
    }
}

/// What the reader remembers of an interface.
#[derive(Clone, Copy, Debug)]
struct Interface {
    link_type: LinkType,
    snaplen: u32,
    resolution: Resolution,
    offset: i64,
}

#[derive(Clone, Copy, Debug)]
struct Section {
    endian: Endian,
    supported: bool,
    declared: Option<u64>,
    /// Octets of the blocks after the section header.
    consumed: u64,
}

/// How far the input at hand gets the next block.
enum Step<'a> {
    /// This many octets are needed, counted from the start of the block.
    Need(u64),
    /// A whole block of this many octets.
    Block(usize, Block<'a>),
}

/// Everything carried from block to block, shared by [`Reader`] and [`Feeder`].
#[derive(Clone, Debug)]
struct State {
    limits: Limits,
    /// Whether a captured length above the original length or the `SnapLen` is an error.
    strict: bool,
    offset: u64,
    blocks: u64,
    sections: u64,
    section: Option<Section>,
    interfaces: Vec<Interface>,
    failed: Option<Error>,
}

impl State {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            strict: true,
            offset: 0,
            blocks: 0,
            sections: 0,
            section: None,
            interfaces: Vec::new(),
            failed: None,
        }
    }

    fn fail(&mut self, kind: ErrorKind) -> Error {
        let error = Error {
            offset: self.offset,
            kind,
        };
        self.failed = Some(error);
        error
    }

    /// Reads the block at the front of `input`. An error is remembered.
    fn step<'a>(&mut self, input: &'a [u8]) -> Result<Step<'a>, Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        match self.try_step(input) {
            Ok(step) => Ok(step),
            Err(kind) => Err(self.fail(kind)),
        }
    }

    /// Checks everything the first octets of a block can show before asking for the rest, so no
    /// length is waited for, let alone sliced, until it has passed the caps.
    fn try_step<'a>(&mut self, input: &'a [u8]) -> Result<Step<'a>, ErrorKind> {
        let section_magic = BLOCK_SECTION_HEADER.to_be_bytes();
        let kind_bytes: Option<[u8; 4]> = array(input, 0);
        let is_header = kind_bytes == Some(section_magic);
        if let (None, Some(found), false) = (self.section, kind_bytes, is_header) {
            return Err(ErrorKind::NotSectionHeader {
                found: u32::from_be_bytes(found),
            });
        }
        let Some(length_bytes) = array::<4>(input, 4) else {
            return Ok(Step::Need(if self.section.is_none() { 12 } else { 8 }));
        };
        let endian = match self.section {
            Some(section) if !is_header => section.endian,
            _ => {
                let Some(magic) = array::<4>(input, 8) else {
                    return Ok(Step::Need(12));
                };
                if Endian::Little.u32(magic) == BYTE_ORDER_MAGIC {
                    Endian::Little
                } else if Endian::Big.u32(magic) == BYTE_ORDER_MAGIC {
                    Endian::Big
                } else {
                    return Err(ErrorKind::BadByteOrderMagic {
                        found: u32::from_be_bytes(magic),
                    });
                }
            }
        };

        let length = endian.u32(length_bytes);
        // Type and both lengths (3.1); a section header also has the magic and the versions.
        if length < if is_header { 20 } else { 12 } {
            return Err(ErrorKind::BadBlockLength { length });
        }
        if length % 4 != 0 {
            return Err(ErrorKind::Misaligned { length });
        }
        let cap = self.limits.max_block_len;
        let size = usize::try_from(length)
            .ok()
            .filter(|_| length <= cap)
            .ok_or(ErrorKind::BlockTooLong { length, cap })?;
        if self.blocks >= self.limits.max_blocks {
            return Err(ErrorKind::TooManyBlocks {
                cap: self.limits.max_blocks,
            });
        }
        if is_header && self.sections >= self.limits.max_sections {
            return Err(ErrorKind::TooManySections {
                cap: self.limits.max_sections,
            });
        }
        if let Some(Section {
            declared: Some(declared),
            consumed,
            ..
        }) = self.section
        {
            let (actual, wrong) = if is_header {
                (consumed, consumed != declared)
            } else {
                let after = consumed.saturating_add(u64::from(length));
                (after, after > declared)
            };
            if wrong {
                return Err(ErrorKind::SectionLengthMismatch { declared, actual });
            }
        }

        let Some(block) = input.get(..size) else {
            return Ok(Step::Need(u64::from(length)));
        };
        let trailing =
            endian.u32(array(block, size - 4).ok_or(ErrorKind::BadBlockLength { length })?);
        if trailing != length {
            return Err(ErrorKind::LengthMismatch {
                leading: length,
                trailing,
            });
        }
        let body = &block[8..size - 4];

        let parsed = if is_header {
            self.section_header(body, endian, length)?
        } else {
            let kind = endian.u32(kind_bytes.ok_or(ErrorKind::BadBlockLength { length })?);
            let supported = self.section.is_some_and(|s| s.supported);
            match kind {
                BLOCK_INTERFACE_DESCRIPTION if supported => self.interface(body, endian, length)?,
                BLOCK_ENHANCED_PACKET if supported => self.enhanced_packet(body, endian, length)?,
                BLOCK_SIMPLE_PACKET if supported => self.simple_packet(body, endian, length)?,
                BLOCK_OBSOLETE_PACKET if supported => self.obsolete_packet(body, endian, length)?,
                _ => Block::Unknown { kind, body, endian },
            }
        };
        if let Some(section) = self.section.as_mut().filter(|_| !is_header) {
            section.consumed = section.consumed.saturating_add(u64::from(length));
        }
        self.blocks += 1;
        self.offset += u64::from(length);
        Ok(Step::Block(size, parsed))
    }

    fn section_header<'a>(
        &mut self,
        body: &'a [u8],
        endian: Endian,
        length: u32,
    ) -> Result<Block<'a>, ErrorKind> {
        let short = ErrorKind::BadBlockLength { length };
        let major = endian.u16(array(body, 4).ok_or(short)?);
        let minor = endian.u16(array(body, 6).ok_or(short)?);
        let supported = major == VERSION_MAJOR && (minor == VERSION_MINOR || minor == 2);
        let mut header = SectionHeader {
            endian,
            major,
            minor,
            supported,
            section_length: None,
            options: Options::empty(endian),
        };
        if supported {
            let declared = signed(endian.u64(array(body, 8).ok_or(short)?));
            if declared != -1 {
                let bad = ErrorKind::BadSectionLength { declared };
                let value = u64::try_from(declared).map_err(|_| bad)?;
                if value % 4 != 0 {
                    return Err(bad);
                }
                header.section_length = Some(value);
            }
            header.options = Options::parse(&body[16..], endian, self.limits.max_options)?;
            self.report(&header.options, &anomalies::SECTION)?;
        }
        self.sections += 1;
        self.interfaces.clear();
        self.section = Some(Section {
            endian,
            supported,
            declared: header.section_length,
            consumed: 0,
        });
        Ok(Block::SectionHeader(header))
    }

    fn interface<'a>(
        &mut self,
        body: &'a [u8],
        endian: Endian,
        length: u32,
    ) -> Result<Block<'a>, ErrorKind> {
        let short = ErrorKind::BadBlockLength { length };
        let link_type = LinkType(u32::from(endian.u16(array(body, 0).ok_or(short)?)));
        let snaplen = endian.u32(array(body, 4).ok_or(short)?);
        let cap = self.limits.max_interfaces;
        let id = u32::try_from(self.interfaces.len())
            .ok()
            .filter(|_| self.interfaces.len() < cap)
            .ok_or(ErrorKind::TooManyInterfaces { cap })?;
        let options = Options::parse(&body[8..], endian, self.limits.max_options)?;
        let (resolution, offset) = time_options(&options)?;
        self.report(&options, &anomalies::INTERFACE)?;
        self.interfaces.push(Interface {
            link_type,
            snaplen,
            resolution,
            offset,
        });
        Ok(Block::InterfaceDescription(InterfaceDescription {
            id,
            link_type,
            snaplen,
            resolution,
            timestamp_offset: offset,
            options,
        }))
    }

    /// A strict reader's verdict on the options of a block: the first anomaly in file order (3.5). A lenient
    /// reader leaves them to `option_anomalies`.
    fn report(&self, options: &Options<'_>, table: &[anomalies::Rule]) -> Result<(), ErrorKind> {
        match anomalies::scan(options, table).1 {
            Some(kind) if self.strict => Err(kind),
            _ => Ok(()),
        }
    }

    fn lookup(&self, id: u32) -> Result<Interface, ErrorKind> {
        usize::try_from(id)
            .ok()
            .and_then(|i| self.interfaces.get(i))
            .copied()
            .ok_or(ErrorKind::UnknownInterface { id })
    }

    fn enhanced_packet<'a>(
        &self,
        body: &'a [u8],
        endian: Endian,
        length: u32,
    ) -> Result<Block<'a>, ErrorKind> {
        let id = array(body, 0).ok_or(ErrorKind::BadBlockLength { length })?;
        let packet = self.packet_fields(endian.u32(id), body, endian, length)?;
        self.report(&packet.options, &anomalies::ENHANCED)?;
        Ok(Block::EnhancedPacket(packet))
    }

    fn obsolete_packet<'a>(
        &self,
        body: &'a [u8],
        endian: Endian,
        length: u32,
    ) -> Result<Block<'a>, ErrorKind> {
        let short = ErrorKind::BadBlockLength { length };
        let id = endian.u16(array(body, 0).ok_or(short)?);
        let drops_count = endian.u16(array(body, 2).ok_or(short)?);
        let packet = self.packet_fields(u32::from(id), body, endian, length)?;
        self.report(&packet.options, &anomalies::OBSOLETE)?;
        Ok(Block::ObsoletePacket(ObsoletePacket {
            drops_count,
            packet,
        }))
    }

    /// The fields after the first four octets, which the two packet blocks with timestamps share.
    fn packet_fields<'a>(
        &self,
        id: u32,
        body: &'a [u8],
        endian: Endian,
        length: u32,
    ) -> Result<EnhancedPacket<'a>, ErrorKind> {
        let word = |at| {
            array(body, at)
                .map(|b| endian.u32(b))
                .ok_or(ErrorKind::BadBlockLength { length })
        };
        let ticks = (u64::from(word(4)?) << 32) | u64::from(word(8)?);
        let captured = word(12)?;
        let original_len = word(16)?;
        let interface = self.lookup(id)?;

        let rest = &body[20..];
        let bad = ErrorKind::BadCapturedLength {
            captured,
            room: u32::try_from(rest.len()).unwrap_or(u32::MAX),
        };
        let len = usize::try_from(captured).map_err(|_| bad)?;
        let (data, options, cut_short) = match rest.get(..len) {
            Some(data) => {
                let after = padded(len).and_then(|n| rest.get(n..)).ok_or(bad)?;
                let options = Options::parse(after, endian, self.limits.max_options)?;
                (data, options, false)
            }
            None if !self.strict => (rest, Options::empty(endian), true),
            None => return Err(bad),
        };

        let exceeds_original = captured > original_len;
        let exceeds_snaplen = interface.snaplen != 0 && captured > interface.snaplen;
        if self.strict && exceeds_snaplen {
            return Err(ErrorKind::CapturedExceedsSnapLen {
                captured,
                snaplen: interface.snaplen,
            });
        }
        if self.strict && exceeds_original {
            return Err(ErrorKind::CapturedExceedsOriginal {
                captured,
                original: original_len,
            });
        }

        let timestamp = interface
            .resolution
            .timestamp(ticks, interface.offset)
            .ok_or(if interface.resolution.units_per_second().is_none() {
                ErrorKind::TimestampResolution {
                    interface: id,
                    resolution: interface.resolution.0,
                }
            } else {
                ErrorKind::TimestampRange { interface: id }
            })?;
        Ok(EnhancedPacket {
            interface: id,
            link_type: interface.link_type,
            ticks,
            timestamp,
            original_len,
            exceeds_original,
            exceeds_snaplen,
            cut_short,
            data,
            options,
        })
    }

    fn simple_packet<'a>(
        &self,
        body: &'a [u8],
        endian: Endian,
        length: u32,
    ) -> Result<Block<'a>, ErrorKind> {
        let original_len = endian.u32(array(body, 0).ok_or(ErrorKind::BadBlockLength { length })?);
        let interface = self.lookup(0)?;
        let captured = match interface.snaplen {
            0 => original_len,
            snaplen => original_len.min(snaplen),
        };
        let rest = &body[4..];
        let bad = ErrorKind::BadCapturedLength {
            captured,
            room: u32::try_from(rest.len()).unwrap_or(u32::MAX),
        };
        // The block has no options, so the padded data is exactly the rest of the body.
        let len = usize::try_from(captured).map_err(|_| bad)?;
        let cut_short = !self.strict && len > rest.len();
        if !cut_short && padded(len) != Some(rest.len()) {
            return Err(bad);
        }
        Ok(Block::SimplePacket(SimplePacket {
            link_type: interface.link_type,
            original_len,
            data: rest.get(..len).unwrap_or(rest),
            cut_short,
        }))
    }

    /// The checks due when the input ends with `rest` unread.
    fn end(&mut self, rest: &[u8]) -> Result<(), Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if !rest.is_empty() || self.section.is_none() {
            let needed = match self.step(rest)? {
                Step::Need(needed) => needed,
                Step::Block(size, _) => size as u64,
            };
            return Err(self.fail(ErrorKind::Truncated {
                needed,
                available: rest.len() as u64,
            }));
        }
        match self.section {
            Some(Section {
                declared: Some(declared),
                consumed,
                ..
            }) if declared != consumed => Err(self.fail(ErrorKind::SectionLengthMismatch {
                declared,
                actual: consumed,
            })),
            _ => Ok(()),
        }
    }
}

/// The same 64 bits read as a two's-complement number.
fn signed(value: u64) -> i64 {
    i64::from_ne_bytes(value.to_ne_bytes())
}

/// `if_tsresol` and `if_tsoffset` (4.2): each at most once, with its fixed length.
fn time_options(options: &Options<'_>) -> Result<(Resolution, i64), ErrorKind> {
    let mut resolution = None;
    let mut offset = None;
    for option in options {
        let bad = ErrorKind::BadOption {
            code: option.code,
            length: u16::try_from(option.value.len()).unwrap_or(u16::MAX),
        };
        match option.code {
            OPT_IF_TSRESOL => {
                let [octet] = <[u8; 1]>::try_from(option.value).map_err(|_| bad)?;
                if resolution.replace(Resolution(octet)).is_some() {
                    return Err(bad);
                }
            }
            OPT_IF_TSOFFSET => {
                let octets = <[u8; 8]>::try_from(option.value).map_err(|_| bad)?;
                let seconds = signed(options.endian().u64(octets));
                if offset.replace(seconds).is_some() {
                    return Err(bad);
                }
            }
            _ => {}
        }
    }
    Ok((resolution.unwrap_or_default(), offset.unwrap_or(0)))
}

/// Reads the blocks of a whole file held in memory.
///
/// As an iterator it yields each block, then at most one error, then nothing. It keeps no copy of
/// the input, only the current section's interface table.
///
/// Reading is strict: a packet block whose captured length is above what the block holds, above its
/// original length or above its interface's `SnapLen` is an error. A [`lenient`](Self::lenient)
/// reader yields the packet and says so in [`EnhancedPacket::cut_short`] (or
/// [`SimplePacket::cut_short`]), [`EnhancedPacket::exceeds_original`] and
/// [`EnhancedPacket::exceeds_snaplen`]. Every other fault is an error in both.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
    state: State,
    done: bool,
}

impl<'a> Reader<'a> {
    /// A reader of `input` with the default caps.
    #[must_use]
    pub fn new(input: &'a [u8]) -> Self {
        Self::with_limits(input, Limits::default())
    }

    /// A reader of `input` with the caller's caps.
    #[must_use]
    pub fn with_limits(input: &'a [u8], limits: Limits) -> Self {
        Self {
            rest: input,
            state: State::new(limits),
            done: false,
        }
    }

    /// A lenient reader of `input` with the default caps.
    #[must_use]
    pub fn lenient(input: &'a [u8]) -> Self {
        Self::new(input).strictness(false)
    }

    /// Sets whether lying packet lengths are errors (`true`, the default) or flags.
    #[must_use]
    pub fn strictness(mut self, strict: bool) -> Self {
        self.state.strict = strict;
        self
    }

    /// The next block, `None` at the end of the input or after an error has been returned.
    pub fn next_block(&mut self) -> Option<Result<Block<'a>, Error>> {
        if self.done {
            return None;
        }
        if !self.rest.is_empty() {
            match self.state.step(self.rest) {
                Ok(Step::Block(size, block)) => {
                    self.rest = &self.rest[size..];
                    return Some(Ok(block));
                }
                Ok(Step::Need(_)) => {}
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        }
        self.done = true;
        self.state.end(self.rest).err().map(Err)
    }

    /// Only the packets, in file order. Errors come through.
    pub fn packets(&mut self) -> Packets<'_, 'a> {
        Packets { reader: self }
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = Result<Block<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_block()
    }
}

/// The packet blocks of a [`Reader`].
#[derive(Debug)]
pub struct Packets<'r, 'a> {
    reader: &'r mut Reader<'a>,
}

impl<'a> Iterator for Packets<'_, 'a> {
    type Item = Result<PacketRef<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.reader.next_block()? {
                Ok(block) => {
                    if let Some(packet) = block.packet() {
                        return Some(Ok(packet));
                    }
                }
                Err(error) => return Some(Err(error)),
            }
        }
    }
}

/// Reads a file that arrives in chunks of any size, with the same blocks and errors as [`Reader`].
///
/// [`push`](Self::push) a chunk, call [`next_block`](Self::next_block) until it returns `None`,
/// repeat, then [`finish`](Self::finish). Drained that way it holds at most one partial block,
/// bounded by [`Limits::max_block_len`], plus the last chunk. It reserves nothing from a length
/// field.
#[derive(Clone, Debug)]
pub struct Feeder {
    buffer: Vec<u8>,
    start: usize,
    state: State,
}

impl Default for Feeder {
    fn default() -> Self {
        Self::new()
    }
}

impl Feeder {
    /// A feeder with the default caps.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(Limits::default())
    }

    /// A feeder with the caller's caps.
    #[must_use]
    pub fn with_limits(limits: Limits) -> Self {
        Self {
            buffer: Vec::new(),
            start: 0,
            state: State::new(limits),
        }
    }

    /// Sets whether lying packet lengths are errors (`true`, the default) or flags, as
    /// [`Reader::strictness`] does.
    #[must_use]
    pub fn strictness(mut self, strict: bool) -> Self {
        self.state.strict = strict;
        self
    }

    /// Appends the next chunk of the file. After an error the chunk is dropped.
    pub fn push(&mut self, chunk: &[u8]) {
        if self.state.failed.is_none() {
            self.buffer.drain(..self.start);
            self.start = 0;
            self.buffer.extend_from_slice(chunk);
        }
    }

    /// The next whole block, or `None` until more is pushed. The block borrows the feeder.
    ///
    /// # Errors
    ///
    /// The first fault in the file, and the same again on every later call.
    pub fn next_block(&mut self) -> Result<Option<Block<'_>>, Error> {
        let input = &self.buffer[self.start..];
        if input.is_empty() {
            return self.state.failed.map_or(Ok(None), Err);
        }
        match self.state.step(input)? {
            Step::Block(size, block) => {
                self.start += size;
                Ok(Some(block))
            }
            Step::Need(_) => Ok(None),
        }
    }

    /// Says the input has ended. Blocks not yet taken are checked and discarded.
    ///
    /// # Errors
    ///
    /// Any fault in the blocks left, an input that ends inside a block or holds none, or a last
    /// section shorter than its Section Length.
    pub fn finish(mut self) -> Result<(), Error> {
        while self.next_block()?.is_some() {}
        self.state.end(&self.buffer[self.start..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hundred million blocks are too many to build, so the count starts one short of the default cap.
    #[test]
    fn the_default_block_cap_takes_its_last_block_and_not_one_more() {
        let header = [
            0x0A, 0x0D, 0x0D, 0x0A, 0, 0, 0, 28, 0x1A, 0x2B, 0x3C, 0x4D, 0, 1, 0, 0, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 28,
        ];
        let block = [0, 0, 0, 0x99, 0, 0, 0, 12, 0, 0, 0, 12];
        let mut state = State::new(Limits::default());
        assert!(matches!(state.step(&header), Ok(Step::Block(28, _))));
        state.blocks = crate::limits::MAX_BLOCKS - 1;
        assert!(matches!(state.step(&block), Ok(Step::Block(12, _))));
        assert_eq!(
            state.step(&block).err().map(|error| error.kind),
            Some(ErrorKind::TooManyBlocks {
                cap: crate::limits::MAX_BLOCKS
            })
        );
    }
}

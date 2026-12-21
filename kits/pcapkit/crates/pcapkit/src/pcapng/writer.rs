use std::fmt;
use std::io;

use super::{
    BLOCK_ENHANCED_PACKET, BLOCK_INTERFACE_DESCRIPTION, BLOCK_SECTION_HEADER, BYTE_ORDER_MAGIC,
    Endian, ErrorKind, Limits, OPT_COMMENT, OPT_END_OF_OPTIONS, OPT_IF_TSOFFSET, OPT_IF_TSRESOL,
    RawOption, Resolution, VERSION_MAJOR, VERSION_MINOR, padded,
};
use crate::{LinkType, Timestamp};

/// A packet for an Enhanced Packet Block (4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketRecord<'a> {
    /// An id returned by [`Writer::interface`] in the current section.
    pub interface: u32,
    /// The timestamp in the interface's units; [`Writer::ticks`] converts a [`Timestamp`].
    pub ticks: u64,
    /// Original Packet Length, at least `data.len()`.
    pub original_len: u32,
    /// The captured octets, no more than the interface's `SnapLen` allows.
    pub data: &'a [u8],
    /// Options, without `opt_endofopt`. Numbers in values are already in the section's order.
    pub options: &'a [RawOption<'a>],
}

/// Why something was not written.
#[derive(Debug)]
#[non_exhaustive]
pub enum WriteError {
    /// The sink failed. The file is incomplete.
    Io(io::Error),
    /// The request would make a file that [`super::Reader`] with the same caps rejects, or that
    /// holds an option with an invalid length (3.5). Nothing was written.
    Invalid(ErrorKind),
    /// A link type that does not fit the 16-bit `LinkType` field (4.2). Nothing was written.
    LinkTypeOutOfRange(LinkType),
    /// An Original Packet Length below the captured length (4.3). Nothing was written.
    OriginalLengthTooSmall {
        /// The stated original length.
        original: u32,
        /// Octets of data.
        captured: usize,
    },
    /// A string option that is not UTF-8 (3.6.3). Nothing was written.
    NotUtf8 {
        /// The option code.
        code: u16,
    },
    /// An earlier write to the sink failed, so the output may end inside a block. Nothing was written.
    Poisoned,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "pcapng write failed: {error}"),
            Self::Invalid(kind) => write!(f, "pcapng block refused: {kind}"),
            Self::LinkTypeOutOfRange(link) => {
                write!(f, "link type {} does not fit 16 bits", link.0)
            }
            Self::OriginalLengthTooSmall { original, captured } => {
                write!(
                    f,
                    "original length {original} is below the {captured} captured octets"
                )
            }
            Self::NotUtf8 { code } => write!(f, "option {code} is not UTF-8"),
            Self::Poisoned => f.write_str("an earlier pcapng write failed"),
        }
    }
}

impl std::error::Error for WriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for WriteError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Which block an option list is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    Section,
    Interface,
    Packet,
}

/// What 3.5 and the option tables of 4.1 to 4.3 say about one code.
struct Rule {
    min: usize,
    max: usize,
    repeats: bool,
    text_from: Option<usize>,
}

fn rule(owner: Owner, code: u16) -> Rule {
    let any = Rule {
        min: 0,
        max: usize::from(u16::MAX),
        repeats: true,
        text_from: None,
    };
    let once = Rule {
        repeats: false,
        ..any
    };
    let text = Rule {
        text_from: Some(0),
        ..once
    };
    let fixed = |len, repeats| Rule {
        min: len,
        max: len,
        repeats,
        text_from: None,
    };
    match (owner, code) {
        (_, OPT_COMMENT) => Rule {
            text_from: Some(0),
            ..any
        },
        // Custom options: a Private Enterprise Number, then a string or octets (3.5.1).
        (_, 2988 | 19372) => Rule {
            min: 4,
            text_from: Some(4),
            ..any
        },
        (_, 2989 | 19373) => Rule { min: 4, ..any },
        (Owner::Section, 2..=4) | (Owner::Interface, 2 | 3 | 12 | 15 | 18) => text,
        (Owner::Interface, 4) | (Owner::Packet, 8) => fixed(8, true),
        (Owner::Interface, 5) => fixed(17, true),
        (Owner::Interface, 6) => fixed(6, false),
        (Owner::Interface, 7 | 8 | OPT_IF_TSOFFSET | 16 | 17) | (Owner::Packet, 4 | 5) => {
            fixed(8, false)
        }
        (Owner::Interface, OPT_IF_TSRESOL | 13) => fixed(1, false),
        (Owner::Interface, 10) | (Owner::Packet, 2 | 6) => fixed(4, false),
        (Owner::Interface, 11) => Rule { min: 1, ..once },
        (Owner::Packet, 3 | 7) => Rule { min: 1, ..any },
        _ => any,
    }
}

/// What the value of an option must satisfy beyond the length range of its [`Rule`]: the length that depends on the
/// first octet of `epb_hash` and `epb_verdict` (4.3), and the reserved bits of the `epb_flags` word (4.3.1).
fn value_fits(owner: Owner, code: u16, value: &[u8], endian: Endian) -> bool {
    match (owner, code, value) {
        // The first octet names the algorithm; the hash follows it.
        (Owner::Packet, 3, &[algorithm, ..]) => {
            let hash = match algorithm {
                2 | 5 => 4,
                3 => 16,
                4 => 20,
                _ => 0,
            };
            value.len() > hash
        }
        // The first octet names the verdict type; the two Linux types hold a 64-bit value.
        (Owner::Packet, 7, &[kind, ..]) => value.len() > if matches!(kind, 1 | 2) { 8 } else { 0 },
        // Bits 12 to 15 MUST be zero.
        (Owner::Packet, 2, &[a, b, c, d]) => endian.u32([a, b, c, d]) & 0xF000 == 0,
        _ => true,
    }
}

fn encode_options(
    out: &mut Vec<u8>,
    owner: Owner,
    options: &[RawOption<'_>],
    endian: Endian,
    limits: &Limits,
) -> Result<(), WriteError> {
    if options.len() > limits.max_options {
        return Err(WriteError::Invalid(ErrorKind::TooManyOptions {
            cap: limits.max_options,
        }));
    }
    for (index, option) in options.iter().enumerate() {
        let code = option.code;
        let len = option.value.len();
        let bad = WriteError::Invalid(ErrorKind::BadOption {
            code,
            length: u16::try_from(len).unwrap_or(u16::MAX),
        });
        let rule = rule(owner, code);
        let repeated = !rule.repeats && options[..index].iter().any(|o| o.code == code);
        if code == OPT_END_OF_OPTIONS
            || len < rule.min
            || len > rule.max
            || repeated
            || !value_fits(owner, code, option.value, endian)
        {
            return Err(bad);
        }
        let Ok(length) = u16::try_from(len) else {
            return Err(bad);
        };
        if rule
            .text_from
            .is_some_and(|from| std::str::from_utf8(&option.value[from..]).is_err())
        {
            return Err(WriteError::NotUtf8 { code });
        }
        out.extend_from_slice(&endian.u16_bytes(code));
        out.extend_from_slice(&endian.u16_bytes(length));
        out.extend_from_slice(option.value);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    if !options.is_empty() {
        out.extend_from_slice(&[0; 4]);
    }
    Ok(())
}

/// What the writer remembers of an interface.
#[derive(Clone, Copy, Debug)]
struct Interface {
    snaplen: u32,
    resolution: Resolution,
    offset: i64,
}

/// Writes a pcapng file into a caller's sink: section headers, interface descriptions and enhanced
/// packet blocks. Each block is handed to the sink in one `write_all`; if that fails, every later
/// block is refused. It writes version 1.0 and leaves Section Length unspecified.
#[derive(Debug)]
pub struct Writer<W> {
    sink: W,
    limits: Limits,
    endian: Endian,
    interfaces: Vec<Interface>,
    sections: u64,
    blocks: u64,
    poisoned: bool,
}

impl<W: io::Write> Writer<W> {
    /// Starts a file: writes the first Section Header Block.
    ///
    /// # Errors
    ///
    /// Invalid options, or the sink's failure.
    pub fn new(sink: W, endian: Endian, options: &[RawOption<'_>]) -> Result<Self, WriteError> {
        Self::with_limits(sink, endian, options, Limits::default())
    }

    /// [`new`](Self::new) with the caller's caps.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn with_limits(
        sink: W,
        endian: Endian,
        options: &[RawOption<'_>],
        limits: Limits,
    ) -> Result<Self, WriteError> {
        let mut writer = Self {
            sink,
            limits,
            endian,
            interfaces: Vec::new(),
            sections: 0,
            blocks: 0,
            poisoned: false,
        };
        writer.section(endian, options)?;
        Ok(writer)
    }

    /// Starts another section, which may use the other byte order. Interface ids start again.
    ///
    /// # Errors
    ///
    /// Invalid options, too many sections or blocks, or the sink's failure.
    pub fn section(&mut self, endian: Endian, options: &[RawOption<'_>]) -> Result<(), WriteError> {
        if self.sections >= self.limits.max_sections {
            return Err(WriteError::Invalid(ErrorKind::TooManySections {
                cap: self.limits.max_sections,
            }));
        }
        let mut body = Vec::new();
        body.extend_from_slice(&endian.u32_bytes(BYTE_ORDER_MAGIC));
        body.extend_from_slice(&endian.u16_bytes(VERSION_MAJOR));
        body.extend_from_slice(&endian.u16_bytes(VERSION_MINOR));
        body.extend_from_slice(&endian.u64_bytes(u64::MAX)); // Section Length -1
        encode_options(&mut body, Owner::Section, options, endian, &self.limits)?;
        self.block(endian, BLOCK_SECTION_HEADER, &body)?;
        self.endian = endian;
        self.interfaces.clear();
        self.sections += 1;
        Ok(())
    }

    /// Writes an Interface Description Block and returns its id. `if_tsresol` and `if_tsoffset`
    /// among the options set how this interface's timestamps are counted.
    ///
    /// # Errors
    ///
    /// A link type above 16 bits, invalid options, too many interfaces or blocks, or the sink's
    /// failure.
    pub fn interface(
        &mut self,
        link_type: LinkType,
        snaplen: u32,
        options: &[RawOption<'_>],
    ) -> Result<u32, WriteError> {
        let cap = self.limits.max_interfaces;
        let id = u32::try_from(self.interfaces.len())
            .ok()
            .filter(|_| self.interfaces.len() < cap)
            .ok_or(WriteError::Invalid(ErrorKind::TooManyInterfaces { cap }))?;
        let link =
            u16::try_from(link_type.0).map_err(|_| WriteError::LinkTypeOutOfRange(link_type))?;
        let endian = self.endian;
        let mut body = Vec::new();
        body.extend_from_slice(&endian.u16_bytes(link));
        body.extend_from_slice(&[0; 2]); // Reserved
        body.extend_from_slice(&endian.u32_bytes(snaplen));
        encode_options(&mut body, Owner::Interface, options, endian, &self.limits)?;

        let mut interface = Interface {
            snaplen,
            resolution: Resolution::default(),
            offset: 0,
        };
        for option in options {
            // Lengths were checked by `encode_options`.
            if let (OPT_IF_TSRESOL, &[octet]) = (option.code, option.value) {
                interface.resolution = Resolution(octet);
            }
            if let (OPT_IF_TSOFFSET, Ok(octets)) = (option.code, option.value.try_into()) {
                interface.offset = i64::from_ne_bytes(endian.u64(octets).to_ne_bytes());
            }
        }
        self.block(endian, BLOCK_INTERFACE_DESCRIPTION, &body)?;
        self.interfaces.push(interface);
        Ok(id)
    }

    fn lookup(&self, id: u32) -> Result<Interface, WriteError> {
        usize::try_from(id)
            .ok()
            .and_then(|i| self.interfaces.get(i))
            .copied()
            .ok_or(WriteError::Invalid(ErrorKind::UnknownInterface { id }))
    }

    /// The timestamp field for `time` on `interface`, truncated to its resolution.
    ///
    /// # Errors
    ///
    /// An undeclared interface, or a time its resolution and offset cannot express.
    pub fn ticks(&self, interface: u32, time: Timestamp) -> Result<u64, WriteError> {
        let found = self.lookup(interface)?;
        found
            .resolution
            .ticks(time, found.offset)
            .ok_or(WriteError::Invalid(ErrorKind::TimestampRange { interface }))
    }

    /// Writes an Enhanced Packet Block.
    ///
    /// # Errors
    ///
    /// An undeclared interface, lengths or a timestamp a reader would reject, invalid options, or
    /// the sink's failure.
    pub fn packet(&mut self, record: &PacketRecord<'_>) -> Result<(), WriteError> {
        let id = record.interface;
        let interface = self.lookup(id)?;
        if interface
            .resolution
            .timestamp(record.ticks, interface.offset)
            .is_none()
        {
            return Err(WriteError::Invalid(
                if interface.resolution.units_per_second().is_none() {
                    ErrorKind::TimestampResolution {
                        interface: id,
                        resolution: interface.resolution.0,
                    }
                } else {
                    ErrorKind::TimestampRange { interface: id }
                },
            ));
        }
        let len = record.data.len();
        let captured = u32::try_from(len).unwrap_or(u32::MAX);
        if captured > self.limits.max_block_len || padded(len).is_none() {
            return Err(WriteError::Invalid(ErrorKind::BlockTooLong {
                length: captured,
                cap: self.limits.max_block_len,
            }));
        }
        if interface.snaplen != 0 && captured > interface.snaplen {
            return Err(WriteError::Invalid(ErrorKind::BadCapturedLength {
                captured,
                room: interface.snaplen,
            }));
        }
        if record.original_len < captured {
            return Err(WriteError::OriginalLengthTooSmall {
                original: record.original_len,
                captured: len,
            });
        }
        let endian = self.endian;
        let high = u32::try_from(record.ticks >> 32).unwrap_or(u32::MAX);
        let low = u32::try_from(record.ticks & u64::from(u32::MAX)).unwrap_or(u32::MAX);
        let mut body = Vec::new();
        for field in [id, high, low, captured, record.original_len] {
            body.extend_from_slice(&endian.u32_bytes(field));
        }
        body.extend_from_slice(record.data);
        body.resize(body.len().next_multiple_of(4), 0);
        encode_options(
            &mut body,
            Owner::Packet,
            record.options,
            endian,
            &self.limits,
        )?;
        self.block(endian, BLOCK_ENHANCED_PACKET, &body)
    }

    /// Frames `body`, already padded to four octets, with its type and repeated length (3.1).
    fn block(&mut self, endian: Endian, kind: u32, body: &[u8]) -> Result<(), WriteError> {
        if self.poisoned {
            return Err(WriteError::Poisoned);
        }
        if self.blocks >= self.limits.max_blocks {
            return Err(WriteError::Invalid(ErrorKind::TooManyBlocks {
                cap: self.limits.max_blocks,
            }));
        }
        let cap = self.limits.max_block_len;
        let total = u32::try_from(body.len().saturating_add(12)).unwrap_or(u32::MAX);
        if total > cap {
            return Err(WriteError::Invalid(ErrorKind::BlockTooLong {
                length: total,
                cap,
            }));
        }
        let mut block = Vec::with_capacity(body.len() + 12);
        block.extend_from_slice(&endian.u32_bytes(kind));
        block.extend_from_slice(&endian.u32_bytes(total));
        block.extend_from_slice(body);
        block.extend_from_slice(&endian.u32_bytes(total));
        let written = self.sink.write_all(&block);
        self.poisoned = written.is_err();
        written?;
        self.blocks += 1;
        Ok(())
    }

    /// Gives the sink back. Every block accepted so far has been written to it.
    pub fn into_inner(self) -> W {
        self.sink
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hundred million blocks are too many to write, so the count starts one short of the default cap.
    #[test]
    fn the_default_block_cap_takes_its_last_block_and_not_one_more() {
        let mut writer = Writer::new(io::sink(), Endian::Little, &[]).unwrap();
        writer.blocks = crate::limits::MAX_BLOCKS - 1;
        writer.interface(LinkType(1), 0, &[]).unwrap();
        assert!(matches!(
            writer.interface(LinkType(1), 0, &[]),
            Err(WriteError::Invalid(ErrorKind::TooManyBlocks {
                cap: crate::limits::MAX_BLOCKS
            }))
        ));
    }
}

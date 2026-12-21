//! pcapng reading and writing, after `draft-ietf-opsawg-pcapng-06` (section numbers below are
//! that draft's).
//!
//! The Section Header (4.1), Interface Description (4.2), Enhanced Packet (4.3) and Simple Packet
//! (4.4) blocks are decoded, and so is the obsolete Packet Block (Appendix A), which is read and
//! never written. Every other block is skipped by its stated length and surfaced raw as
//! [`Block::Unknown`].
//!
//! Decoding is sans-I/O: [`Reader`] walks a byte slice, [`Feeder`] takes the same bytes in chunks.
//! Both stop at the first error and never resynchronise. [`Writer`] produces files into a sink the
//! caller provides.
//!
//! ```
//! use pcapkit::LinkType;
//! use pcapkit::pcapng::{Endian, PacketRecord, Reader, Writer};
//!
//! let mut writer = Writer::new(Vec::new(), Endian::Little, &[])?;
//! let interface = writer.interface(LinkType(1), 0, &[])?;
//! writer.packet(&PacketRecord {
//!     interface,
//!     ticks: 1_000_001,
//!     original_len: 3,
//!     data: &[1, 2, 3],
//!     options: &[],
//! })?;
//! let file = writer.into_inner();
//!
//! let mut reader = Reader::new(&file);
//! let packet = reader.packets().next().unwrap()?;
//! assert_eq!(packet.data, [1, 2, 3]);
//! assert_eq!(packet.timestamp.unwrap().nanos, 1_000);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod anomalies;
mod error;
mod fcs;
mod options;
mod reader;
mod time;
mod writer;

pub use anomalies::OptionAnomalies;
pub use error::{Error, ErrorKind};
pub use fcs::{OPT_EPB_FLAGS, OPT_IF_FCSLEN};
pub use options::{OptionIter, Options, RawOption};
pub use reader::{
    Block, EnhancedPacket, Feeder, InterfaceDescription, ObsoletePacket, PacketRef, Packets,
    Reader, SectionHeader, SimplePacket,
};
pub use time::Resolution;
pub use writer::{PacketRecord, WriteError, Writer};

/// Block type of the Section Header Block (4.1). It reads the same in both byte orders.
pub const BLOCK_SECTION_HEADER: u32 = 0x0A0D_0D0A;
/// Block type of the Interface Description Block (4.2).
pub const BLOCK_INTERFACE_DESCRIPTION: u32 = 0x0000_0001;
/// Block type of the obsolete Packet Block (Appendix A).
pub const BLOCK_OBSOLETE_PACKET: u32 = 0x0000_0002;
/// Block type of the Simple Packet Block (4.4).
pub const BLOCK_SIMPLE_PACKET: u32 = 0x0000_0003;
/// Block type of the Enhanced Packet Block (4.3).
pub const BLOCK_ENHANCED_PACKET: u32 = 0x0000_0006;
/// The Byte-Order Magic of a Section Header Block (4.1), as a number.
pub const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
/// The Major Version this module reads and writes (4.1).
pub const VERSION_MAJOR: u16 = 1;
/// The Minor Version this module writes (4.1). Readers also accept 2 as equivalent.
pub const VERSION_MINOR: u16 = 0;

/// `opt_endofopt` (3.5).
pub const OPT_END_OF_OPTIONS: u16 = 0;
/// `opt_comment` (3.5).
pub const OPT_COMMENT: u16 = 1;
/// `if_tsresol`, an Interface Description option (4.2).
pub const OPT_IF_TSRESOL: u16 = 9;
/// `if_tsoffset`, an Interface Description option (4.2).
pub const OPT_IF_TSOFFSET: u16 = 14;

pub use crate::limits::{MAX_BLOCK_LEN, MAX_BLOCKS, MAX_INTERFACES, MAX_OPTIONS, MAX_SECTIONS};

/// The caps a reader or writer enforces. [`Limits::default`] is the `MAX_*` constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest block total length accepted.
    pub max_block_len: u32,
    /// Most options in one block.
    pub max_options: usize,
    /// Most interfaces in one section.
    pub max_interfaces: usize,
    /// Most sections in one file.
    pub max_sections: u64,
    /// Most blocks in one file.
    pub max_blocks: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_block_len: MAX_BLOCK_LEN,
            max_options: MAX_OPTIONS,
            max_interfaces: MAX_INTERFACES,
            max_sections: MAX_SECTIONS,
            max_blocks: MAX_BLOCKS,
        }
    }
}

/// The byte order of a section, chosen by whoever wrote it (3.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endian {
    /// Least significant octet first.
    Little,
    /// Most significant octet first.
    Big,
}

impl Endian {
    /// Encodes a 16-bit field.
    #[must_use]
    pub fn u16_bytes(self, value: u16) -> [u8; 2] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    /// Encodes a 32-bit field.
    #[must_use]
    pub fn u32_bytes(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    /// Encodes a 64-bit field, such as the value of `if_tsoffset`.
    #[must_use]
    pub fn u64_bytes(self, value: u64) -> [u8; 8] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    /// Reads a 16-bit field.
    #[must_use]
    pub fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    /// Reads a 32-bit field.
    #[must_use]
    pub fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    /// Reads a 64-bit field.
    #[must_use]
    pub fn u64(self, bytes: [u8; 8]) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(bytes),
            Self::Big => u64::from_be_bytes(bytes),
        }
    }
}

/// The `N` octets at `at`, or `None` when `bytes` ends first.
fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// `len` rounded up to the next multiple of four, the alignment of 3.6.2.
fn padded(len: usize) -> Option<usize> {
    Some(len.checked_add(3)? & !3)
}

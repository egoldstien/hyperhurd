use std::fmt;

/// Why reading stopped, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// Offset, from the start of the file, of the block that failed.
    pub offset: u64,
    /// What was wrong with it.
    pub kind: ErrorKind,
}

/// What was wrong with a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The first block is not a Section Header Block (3.4).
    NotSectionHeader {
        /// The first four octets, read big-endian.
        found: u32,
    },
    /// A Section Header Block whose Byte-Order Magic is neither byte order of the magic (4.1).
    BadByteOrderMagic {
        /// The four octets, read big-endian.
        found: u32,
    },
    /// A Block Total Length too small for the block (3.1).
    BadBlockLength {
        /// The stated length.
        length: u32,
    },
    /// A Block Total Length that is not a multiple of four (3.1).
    Misaligned {
        /// The stated length.
        length: u32,
    },
    /// A Block Total Length above [`super::Limits::max_block_len`].
    BlockTooLong {
        /// The stated length.
        length: u32,
        /// The cap.
        cap: u32,
    },
    /// The leading and trailing Block Total Length disagree (3.1).
    LengthMismatch {
        /// The length after the block type.
        leading: u32,
        /// The length in the last four octets the leading one points at.
        trailing: u32,
    },
    /// The input ends inside a block.
    Truncated {
        /// Octets needed from the start of the block to get further.
        needed: u64,
        /// Octets there were.
        available: u64,
    },
    /// A packet block whose captured length does not fit its body (4.3, 4.4, Appendix A). A lenient
    /// reader yields a packet whose length is beyond the block.
    BadCapturedLength {
        /// The captured length, stated or derived.
        captured: u32,
        /// Octets the block has for packet data.
        room: u32,
    },
    /// A packet block whose captured length is above its original length (4.3); strict reading only.
    CapturedExceedsOriginal {
        /// The captured length.
        captured: u32,
        /// The original length.
        original: u32,
    },
    /// A packet block whose captured length is above its interface's `SnapLen` (4.2); strict reading
    /// only.
    CapturedExceedsSnapLen {
        /// The captured length.
        captured: u32,
        /// The interface's `SnapLen`.
        snaplen: u32,
    },
    /// A packet block naming an interface the current section has not described (4.2).
    UnknownInterface {
        /// The interface id; 0 for a Simple Packet Block.
        id: u32,
    },
    /// An option with a length its code does not allow, or a second copy of a single option (3.5).
    BadOption {
        /// The option code.
        code: u16,
        /// Its Option Length.
        length: u16,
    },
    /// An option whose value runs past the end of its block (3.5).
    OptionOverrun {
        /// The option code.
        code: u16,
        /// Its Option Length.
        length: u16,
    },
    /// More options in one block than [`super::Limits::max_options`].
    TooManyOptions {
        /// The cap.
        cap: usize,
    },
    /// More interfaces in one section than [`super::Limits::max_interfaces`].
    TooManyInterfaces {
        /// The cap.
        cap: usize,
    },
    /// More sections than [`super::Limits::max_sections`].
    TooManySections {
        /// The cap.
        cap: u64,
    },
    /// More blocks than [`super::Limits::max_blocks`].
    TooManyBlocks {
        /// The cap.
        cap: u64,
    },
    /// A Section Length that is negative but not -1, or not a multiple of four (4.1).
    BadSectionLength {
        /// The stated value.
        declared: i64,
    },
    /// A Section Length that contradicts the blocks of the section (4.1).
    SectionLengthMismatch {
        /// The stated length.
        declared: u64,
        /// Octets the section has, or would have with the block at `offset`.
        actual: u64,
    },
    /// An interface's `if_tsresol` has more units in a second than 64 bits can count.
    TimestampResolution {
        /// The interface id.
        interface: u32,
        /// The option's octet.
        resolution: u8,
    },
    /// A timestamp plus `if_tsoffset` falls before the epoch or past [`crate::Timestamp`].
    TimestampRange {
        /// The interface id.
        interface: u32,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pcapng block at offset {}: {}", self.offset, self.kind)
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NotSectionHeader { found } => {
                write!(
                    f,
                    "file starts with {found:#010x}, not a section header block"
                )
            }
            Self::BadByteOrderMagic { found } => write!(f, "bad byte-order magic {found:#010x}"),
            Self::BadBlockLength { length } => {
                write!(f, "block total length {length} is too small")
            }
            Self::Misaligned { length } => {
                write!(f, "block total length {length} is not a multiple of 4")
            }
            Self::BlockTooLong { length, cap } => {
                write!(f, "block total length {length} is above the cap of {cap}")
            }
            Self::LengthMismatch { leading, trailing } => {
                write!(f, "block total length {leading} is repeated as {trailing}")
            }
            Self::Truncated { needed, available } => {
                write!(f, "input ends: {needed} octets needed, {available} present")
            }
            Self::BadCapturedLength { captured, room } => {
                write!(
                    f,
                    "captured length {captured} does not fit the {room} octets of room"
                )
            }
            Self::CapturedExceedsOriginal { captured, original } => write!(
                f,
                "captured length {captured} is above the original length {original}"
            ),
            Self::CapturedExceedsSnapLen { captured, snaplen } => write!(
                f,
                "captured length {captured} is above the snapshot length {snaplen}"
            ),
            Self::UnknownInterface { id } => write!(f, "interface {id} is not described"),
            Self::BadOption { code, length } => {
                write!(f, "option {code} with length {length} is not allowed")
            }
            Self::OptionOverrun { code, length } => {
                write!(f, "option {code} with length {length} runs off its block")
            }
            Self::TooManyOptions { cap } => write!(f, "more than {cap} options in a block"),
            Self::TooManyInterfaces { cap } => write!(f, "more than {cap} interfaces in a section"),
            Self::TooManySections { cap } => write!(f, "more than {cap} sections"),
            Self::TooManyBlocks { cap } => write!(f, "more than {cap} blocks"),
            Self::BadSectionLength { declared } => {
                write!(f, "section length {declared} is invalid")
            }
            Self::SectionLengthMismatch { declared, actual } => {
                write!(
                    f,
                    "section length {declared} does not match {actual} octets of blocks"
                )
            }
            Self::TimestampResolution {
                interface,
                resolution,
            } => write!(
                f,
                "interface {interface}: timestamp resolution {resolution:#04x} overflows"
            ),
            Self::TimestampRange { interface } => {
                write!(f, "interface {interface}: timestamp is out of range")
            }
        }
    }
}

impl std::error::Error for Error {}

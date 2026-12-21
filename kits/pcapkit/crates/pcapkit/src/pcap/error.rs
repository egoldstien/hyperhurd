//! Errors of the pcap readers and writer.

use std::fmt;

use super::Resolution;

/// Why a capture could not be read. Offsets are octets from the start of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended inside the file header or inside the header of a record.
    Truncated {
        /// Where the cut-off header starts.
        offset: u64,
        /// The length of that header.
        needed: usize,
        /// How many of its octets are present.
        available: usize,
    },
    /// The first four octets are none of the magic numbers.
    BadMagic {
        /// The octets found, in file order.
        found: [u8; 4],
    },
    /// The version in the file header is not one this reader accepts.
    UnsupportedVersion {
        /// Major version found.
        major: u16,
        /// Minor version found.
        minor: u16,
    },
    /// The snapshot length of the file header is zero (strict mode).
    ZeroSnapLen,
    /// The R bit or the Reserved3 bits of the link type field are not zero (strict mode).
    ReservedLinkBits {
        /// The whole 32-bit field.
        field: u32,
    },
    /// A captured length is above the cap of the reader.
    RecordTooLong {
        /// Where the record starts.
        offset: u64,
        /// The captured length claimed.
        captured_len: u32,
        /// The cap, [`super::Options::max_record_len`].
        limit: u32,
    },
    /// A captured length is above the octets that are left (strict mode).
    CapturedExceedsInput {
        /// Where the record starts.
        offset: u64,
        /// The captured length claimed.
        captured_len: u32,
        /// The octets of packet data present.
        remaining: usize,
    },
    /// A captured length is above the snapshot length of the file (strict mode).
    CapturedExceedsSnapLen {
        /// Where the record starts.
        offset: u64,
        /// The captured length claimed.
        captured_len: u32,
        /// The snapshot length of the file header.
        snaplen: u32,
    },
    /// A captured length is above the original length (strict mode).
    CapturedExceedsOriginal {
        /// Where the record starts.
        offset: u64,
        /// The captured length.
        captured_len: u32,
        /// The original length.
        original_len: u32,
    },
    /// The sub-second field is a second or more in the unit of the file (strict mode).
    SubsecondOutOfRange {
        /// Where the record starts.
        offset: u64,
        /// The value of the field.
        value: u32,
        /// The unit of the field.
        resolution: Resolution,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated {
                offset,
                needed,
                available,
            } => write!(
                f,
                "input ends inside a header at offset {offset}: {available} of {needed} octets"
            ),
            Self::BadMagic { found } => write!(f, "not a pcap file: magic octets {found:02x?}"),
            Self::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported pcap version {major}.{minor}")
            }
            Self::ZeroSnapLen => f.write_str("snapshot length is zero"),
            Self::ReservedLinkBits { field } => {
                write!(f, "reserved bits set in the link type field {field:#010x}")
            }
            Self::RecordTooLong {
                offset,
                captured_len,
                limit,
            } => write!(
                f,
                "record at offset {offset}: captured length {captured_len} is above the cap {limit}"
            ),
            Self::CapturedExceedsInput {
                offset,
                captured_len,
                remaining,
            } => write!(
                f,
                "record at offset {offset}: captured length {captured_len}, {remaining} octets left"
            ),
            Self::CapturedExceedsSnapLen {
                offset,
                captured_len,
                snaplen,
            } => write!(
                f,
                "record at offset {offset}: captured length {captured_len} is above the snapshot length {snaplen}"
            ),
            Self::CapturedExceedsOriginal {
                offset,
                captured_len,
                original_len,
            } => write!(
                f,
                "record at offset {offset}: captured length {captured_len} is above the original length {original_len}"
            ),
            Self::SubsecondOutOfRange {
                offset,
                value,
                resolution,
            } => write!(
                f,
                "record at offset {offset}: sub-second value {value} is out of range for {resolution:?}"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Why a [`super::Writer`] refused to write, or could not.
///
/// Except for [`WriteError::Io`] and [`WriteError::Poisoned`], nothing has been written when one is returned.
#[derive(Debug)]
#[non_exhaustive]
pub enum WriteError {
    /// The version of the header given is not 2.4.
    UnsupportedVersion {
        /// Major version given.
        major: u16,
        /// Minor version given.
        minor: u16,
    },
    /// The snapshot length is zero.
    ZeroSnapLen,
    /// The R bit or the Reserved3 bits of the link type field are not zero.
    ReservedLinkBits {
        /// The whole 32-bit field.
        field: u32,
    },
    /// The link type does not fit the 16-bit field of the file header.
    LinkTypeTooLarge {
        /// The number given.
        link_type: u32,
    },
    /// A record is longer than the snapshot length the file header declares.
    ExceedsSnapLen {
        /// The length of the data given.
        len: usize,
        /// The snapshot length declared.
        snaplen: u32,
    },
    /// A record is longer than [`super::MAX_RECORD_LEN`].
    RecordTooLong {
        /// The length of the data given.
        len: usize,
    },
    /// The original length given is below the length of the data.
    OriginalShorterThanData {
        /// The length of the data given.
        len: usize,
        /// The original length given.
        original_len: u32,
    },
    /// The seconds of the timestamp do not fit the 32-bit field.
    SecondsOutOfRange {
        /// The seconds given.
        secs: u64,
    },
    /// The nanoseconds of the timestamp cannot be written exactly: they are a second or more, or finer than
    /// the microseconds of the file. Nothing is rounded.
    UnwritableNanos {
        /// The nanoseconds given.
        nanos: u32,
    },
    /// The sink failed. Part of a header or record may have been written.
    Io(std::io::Error),
    /// An earlier write to the sink failed, so the output may end mid-record.
    Poisoned,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion { major, minor } => {
                write!(f, "cannot write pcap version {major}.{minor}")
            }
            Self::ZeroSnapLen => f.write_str("snapshot length must not be zero"),
            Self::ReservedLinkBits { field } => {
                write!(f, "reserved bits set in the link type field {field:#010x}")
            }
            Self::LinkTypeTooLarge { link_type } => {
                write!(f, "link type {link_type} does not fit 16 bits")
            }
            Self::ExceedsSnapLen { len, snaplen } => {
                write!(
                    f,
                    "record of {len} octets is above the snapshot length {snaplen}"
                )
            }
            Self::RecordTooLong { len } => write!(f, "record of {len} octets is above the cap"),
            Self::OriginalShorterThanData { len, original_len } => {
                write!(
                    f,
                    "original length {original_len} is below the data length {len}"
                )
            }
            Self::SecondsOutOfRange { secs } => {
                write!(f, "timestamp seconds {secs} do not fit 32 bits")
            }
            Self::UnwritableNanos { nanos } => {
                write!(f, "{nanos} nanoseconds cannot be written exactly")
            }
            Self::Io(error) => write!(f, "write failed: {error}"),
            Self::Poisoned => f.write_str("an earlier write failed"),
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

impl From<std::io::Error> for WriteError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

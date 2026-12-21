//! Classic pcap capture files: a 24-octet file header followed by packet records.
//!
//! The layout is that of `draft-ietf-opsawg-pcap-09` (sections 4 and 5); link-layer type numbers come from the
//! registry in `draft-ietf-opsawg-pcaplinktype-18`. Both are Internet-Drafts, that is, work in progress.
//!
//! Three ways in and one way out:
//!
//! * [`Reader`] iterates over a whole file held in memory and yields records that borrow from it.
//! * [`StreamReader`] is fed chunks of any size and yields the same records.
//! * [`Header::parse`] reads only the file header.
//! * [`Writer`] writes a file in either byte order and either timestamp resolution.
//!
//! # Strict and lenient reading
//!
//! [`Options::strict`] (the default) turns every violation the reader can detect into an [`Error`].
//! [`Options::lenient`] reads what it can and reports the violation in [`Record::flags`] or
//! [`Header::anomalies`]. Some things are errors in both modes: a file that cannot be recognised, a major
//! version other than 2, a record header cut off by the end of input, and a captured length above
//! [`Options::max_record_len`].
//!
//! A reader that has returned an error reads no further, because the position of the next record is not
//! known to be meaningful.

mod error;
mod header;
pub mod linktype;
mod reader;
mod record;
mod stream;
mod writer;

pub use error::{Error, WriteError};
pub use header::{ByteOrder, Header, HeaderAnomalies, Resolution};
pub use reader::Reader;
pub use record::{Record, RecordFlags};
pub use stream::StreamReader;
pub use writer::Writer;

/// Length in octets of the file header (draft-ietf-opsawg-pcap-09, section 4).
pub const FILE_HEADER_LEN: usize = 24;

/// Length in octets of the header of a packet record (draft-ietf-opsawg-pcap-09, section 5).
pub const RECORD_HEADER_LEN: usize = 16;

/// Magic number of a file with microsecond timestamps (draft-ietf-opsawg-pcap-09, section 4).
pub const MAGIC_MICROS: u32 = 0xA1B2_C3D4;

/// Magic number of a file with nanosecond timestamps (draft-ietf-opsawg-pcap-09, section 4).
pub const MAGIC_NANOS: u32 = 0xA1B2_3C4D;

/// Major version of the format (draft-ietf-opsawg-pcap-09, section 4).
pub const VERSION_MAJOR: u16 = 2;

/// Minor version of the format (draft-ietf-opsawg-pcap-09, section 4).
pub const VERSION_MINOR: u16 = 4;

pub use crate::limits::MAX_RECORD_LEN;

/// How a reader treats a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Whether violations are errors (`true`) or flags (`false`).
    pub strict: bool,
    /// The largest captured length accepted, in both modes.
    pub max_record_len: u32,
}

impl Options {
    /// Violations are errors.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            strict: true,
            max_record_len: MAX_RECORD_LEN,
        }
    }

    /// Violations are flagged where the record can still be read.
    #[must_use]
    pub const fn lenient() -> Self {
        Self {
            strict: false,
            max_record_len: MAX_RECORD_LEN,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Self::strict()
    }
}

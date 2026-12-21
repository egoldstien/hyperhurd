//! Packet records (draft-ietf-opsawg-pcap-09, section 5).

use super::{Error, Header, Options, RECORD_HEADER_LEN};
use crate::Timestamp;

/// What is wrong with a record that was nevertheless read. All `false` in a record read strictly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent flags, not a state"
)]
pub struct RecordFlags {
    /// The captured length is above the snapshot length of the file.
    pub exceeds_snaplen: bool,
    /// The captured length is above the original length.
    pub exceeds_original: bool,
    /// The sub-second field is a second or more; [`Record::timestamp`] is then `None`.
    pub subsecond_out_of_range: bool,
    /// The input ended before the captured length; [`Record::data`] holds what there was.
    pub cut_short: bool,
}

/// One packet record. `data` borrows from the input of the reader and is not copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    /// The capture time, or `None` when the sub-second field is out of range.
    pub timestamp: Option<Timestamp>,
    /// The seconds field as stored: seconds since 1970-01-01 00:00:00 UTC.
    pub ts_secs: u32,
    /// The sub-second field as stored, in microseconds or nanoseconds as [`Header::resolution`] says.
    pub ts_frac: u32,
    /// The captured length as stored.
    pub captured_len: u32,
    /// The length of the packet before any truncation, as stored.
    pub original_len: u32,
    /// The captured octets.
    pub data: &'a [u8],
    /// Where the record starts, in octets from the start of the file.
    pub offset: u64,
    /// Violations found by a lenient reader.
    pub flags: RecordFlags,
}

impl Record<'_> {
    /// Whether the capture kept less than the whole packet. This is normal and not an error.
    #[must_use]
    pub const fn truncated_by_capture(&self) -> bool {
        self.captured_len < self.original_len
    }
}

/// The outcome of looking for a record at the start of a buffer.
pub(super) enum Parsed<'a> {
    /// A record, and the octets it takes.
    Record(Record<'a>, usize),
    /// Nothing is left and no more will come.
    End,
    /// This many more octets are needed before anything can be said.
    NeedMore(usize),
}

/// The one record parser, so that whole-input and chunked reading cannot disagree.
///
/// `input` starts at file offset `offset`. `at_end` says that no octets will follow `input`.
pub(super) fn parse<'a>(
    input: &'a [u8],
    offset: u64,
    header: &Header,
    options: Options,
    at_end: bool,
) -> Result<Parsed<'a>, Error> {
    let Some((head, rest)) = input.split_first_chunk::<RECORD_HEADER_LEN>() else {
        return match (at_end, input.len()) {
            (true, 0) => Ok(Parsed::End),
            (true, available) => Err(Error::Truncated {
                offset,
                needed: RECORD_HEADER_LEN,
                available,
            }),
            (false, available) => Ok(Parsed::NeedMore(RECORD_HEADER_LEN - available)),
        };
    };
    let u32_at = |at: usize| {
        header
            .byte_order
            .u32([head[at], head[at + 1], head[at + 2], head[at + 3]])
    };
    let ts_secs = u32_at(0);
    let ts_frac = u32_at(4);
    let captured_len = u32_at(8);
    let original_len = u32_at(12);

    // The cap comes first: nothing is waited for or sliced on the word of a larger claim.
    let too_long = Error::RecordTooLong {
        offset,
        captured_len,
        limit: options.max_record_len,
    };
    if captured_len > options.max_record_len {
        return Err(too_long);
    }
    let wanted = usize::try_from(captured_len).map_err(|_| too_long)?;

    let mut flags = RecordFlags {
        exceeds_snaplen: header.snaplen != 0 && captured_len > header.snaplen,
        exceeds_original: captured_len > original_len,
        subsecond_out_of_range: ts_frac >= header.resolution.units_per_second(),
        cut_short: false,
    };
    if options.strict {
        if flags.subsecond_out_of_range {
            return Err(Error::SubsecondOutOfRange {
                offset,
                value: ts_frac,
                resolution: header.resolution,
            });
        }
        if flags.exceeds_snaplen {
            return Err(Error::CapturedExceedsSnapLen {
                offset,
                captured_len,
                snaplen: header.snaplen,
            });
        }
        if flags.exceeds_original {
            return Err(Error::CapturedExceedsOriginal {
                offset,
                captured_len,
                original_len,
            });
        }
    }

    let data = match rest.get(..wanted) {
        Some(data) => data,
        None if !at_end => return Ok(Parsed::NeedMore(wanted - rest.len())),
        None if options.strict => {
            return Err(Error::CapturedExceedsInput {
                offset,
                captured_len,
                remaining: rest.len(),
            });
        }
        None => {
            flags.cut_short = true;
            rest
        }
    };

    let timestamp = if flags.subsecond_out_of_range {
        None
    } else {
        ts_frac
            .checked_mul(header.resolution.nanos_per_unit())
            .and_then(|nanos| Timestamp::new(u64::from(ts_secs), nanos))
    };
    let record = Record {
        timestamp,
        ts_secs,
        ts_frac,
        captured_len,
        original_len,
        data,
        offset,
        flags,
    };
    Ok(Parsed::Record(record, RECORD_HEADER_LEN + data.len()))
}

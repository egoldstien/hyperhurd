//! Writing a capture file.

use std::io::Write;

use super::{Header, MAX_RECORD_LEN, RECORD_HEADER_LEN, VERSION_MAJOR, VERSION_MINOR, WriteError};
use crate::Timestamp;

/// Writes a capture file to any [`std::io::Write`], including a `Vec<u8>`.
///
/// The byte order and timestamp resolution are those of the [`Header`] given. Every record written has the
/// captured length of the data that follows it, at most the declared snapshot length. A refused record
/// writes nothing. If the sink itself fails, the writer refuses all later records.
#[derive(Debug)]
pub struct Writer<W> {
    sink: W,
    header: Header,
    poisoned: bool,
}

impl<W: Write> Writer<W> {
    /// Writes the file header.
    ///
    /// # Errors
    ///
    /// [`WriteError::UnsupportedVersion`], [`WriteError::ZeroSnapLen`] or [`WriteError::ReservedLinkBits`] for
    /// a header a conforming writer must not produce, and [`WriteError::Io`] when the sink fails. The reserved
    /// fields are written as given; a writer should leave them zero, as [`Header::new`] does.
    pub fn new(mut sink: W, header: Header) -> Result<Self, WriteError> {
        if (header.version_major, header.version_minor) != (VERSION_MAJOR, VERSION_MINOR) {
            return Err(WriteError::UnsupportedVersion {
                major: header.version_major,
                minor: header.version_minor,
            });
        }
        let anomalies = header.anomalies();
        if anomalies.zero_snaplen {
            return Err(WriteError::ZeroSnapLen);
        }
        if anomalies.reserved_link_bits {
            return Err(WriteError::ReservedLinkBits {
                field: header.link_info,
            });
        }
        sink.write_all(&header.encode())?;
        Ok(Self {
            sink,
            header,
            poisoned: false,
        })
    }

    /// The file header that was written.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Writes one record. `original_len` is the length of the packet on the wire; it equals `data.len()` when
    /// nothing was cut off.
    ///
    /// # Errors
    ///
    /// [`WriteError::ExceedsSnapLen`], [`WriteError::RecordTooLong`],
    /// [`WriteError::OriginalShorterThanData`], [`WriteError::SecondsOutOfRange`] or
    /// [`WriteError::UnwritableNanos`] for a record that cannot be written faithfully; [`WriteError::Io`] when
    /// the sink fails, and [`WriteError::Poisoned`] after that.
    pub fn write_record(
        &mut self,
        timestamp: Timestamp,
        original_len: u32,
        data: &[u8],
    ) -> Result<(), WriteError> {
        if self.poisoned {
            return Err(WriteError::Poisoned);
        }
        let len = data.len();
        let captured_len = u32::try_from(len)
            .ok()
            .filter(|&n| n <= MAX_RECORD_LEN)
            .ok_or(WriteError::RecordTooLong { len })?;
        if captured_len > self.header.snaplen {
            return Err(WriteError::ExceedsSnapLen {
                len,
                snaplen: self.header.snaplen,
            });
        }
        if original_len < captured_len {
            return Err(WriteError::OriginalShorterThanData { len, original_len });
        }
        let secs = u32::try_from(timestamp.secs).map_err(|_| WriteError::SecondsOutOfRange {
            secs: timestamp.secs,
        })?;
        let per_unit = self.header.resolution.nanos_per_unit();
        // `Timestamp` has public fields, so the range is checked here too.
        if timestamp.nanos >= 1_000_000_000 || timestamp.nanos % per_unit != 0 {
            return Err(WriteError::UnwritableNanos {
                nanos: timestamp.nanos,
            });
        }

        let order = self.header.byte_order;
        let mut head = [0; RECORD_HEADER_LEN];
        head[0..4].copy_from_slice(&order.put_u32(secs));
        head[4..8].copy_from_slice(&order.put_u32(timestamp.nanos / per_unit));
        head[8..12].copy_from_slice(&order.put_u32(captured_len));
        head[12..16].copy_from_slice(&order.put_u32(original_len));
        let written = self
            .sink
            .write_all(&head)
            .and_then(|()| self.sink.write_all(data));
        self.poisoned = written.is_err();
        Ok(written?)
    }

    /// Flushes the sink.
    ///
    /// # Errors
    ///
    /// [`WriteError::Io`] when the sink fails.
    pub fn flush(&mut self) -> Result<(), WriteError> {
        Ok(self.sink.flush()?)
    }

    /// Gives the sink back.
    pub fn into_inner(self) -> W {
        self.sink
    }
}

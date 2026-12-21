//! Reading a file that arrives in chunks.

use super::record::{self, Parsed};
use super::{Error, FILE_HEADER_LEN, Header, Options, Record};

/// Accepts a capture in chunks of any size and yields the records [`super::Reader`] would yield.
///
/// It does no I/O. A caller with a source loops: take records until [`StreamReader::next_record`] returns
/// `Ok(None)`, read about [`StreamReader::needed`] octets, [`StreamReader::push`] them, and call
/// [`StreamReader::finish`] when the source ends, then take what is left.
///
/// The buffer holds only octets that were pushed and not yet consumed; nothing is reserved from a length in
/// the file. A caller that takes all records after each push therefore holds at most one partial record,
/// bounded by [`Options::max_record_len`], plus one chunk.
///
/// ```
/// use pcapkit::pcap::{Options, StreamReader};
/// # use pcapkit::pcap::{ByteOrder, Header, Resolution, linktype};
/// # let file = Header::new(ByteOrder::Big, Resolution::Nanos, 100, linktype::ETHERNET)?.encode();
///
/// let mut reader = StreamReader::new(Options::strict());
/// for chunk in file.chunks(7) {
///     reader.push(chunk);
///     while let Some(record) = reader.next_record()? {
///         println!("{} octets", record.data.len());
///     }
/// }
/// reader.finish();
/// while let Some(record) = reader.next_record()? {
///     println!("{} octets", record.data.len());
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct StreamReader {
    options: Options,
    header: Option<Header>,
    buffer: Vec<u8>,
    /// Octets at the front of `buffer` that have been consumed.
    start: usize,
    /// File offset of `buffer[start]`.
    offset: u64,
    at_end: bool,
    /// The first error; it is returned again by every later call.
    failed: Option<Error>,
}

impl StreamReader {
    /// An empty reader.
    #[must_use]
    pub const fn new(options: Options) -> Self {
        Self {
            options,
            header: None,
            buffer: Vec::new(),
            start: 0,
            offset: 0,
            at_end: false,
            failed: None,
        }
    }

    /// Appends the next octets of the file. Ignored after an error or after [`StreamReader::finish`].
    pub fn push(&mut self, chunk: &[u8]) {
        if self.failed.is_some() || self.at_end {
            return;
        }
        self.buffer.drain(..self.start);
        self.start = 0;
        self.buffer.extend_from_slice(chunk);
    }

    /// Says that the input has ended. What is still buffered is then judged as the end of a file.
    pub fn finish(&mut self) {
        self.at_end = true;
    }

    /// The file header, once [`StreamReader::next_record`] has seen all of it.
    #[must_use]
    pub const fn header(&self) -> Option<&Header> {
        self.header.as_ref()
    }

    /// How many more octets must be pushed before the next header or record can be completed. Zero when a
    /// call to [`StreamReader::next_record`] can make progress now, or nothing more will be read.
    #[must_use]
    pub fn needed(&self) -> usize {
        if self.failed.is_some() || self.at_end {
            return 0;
        }
        let mut pending = self.pending();
        let header = match self.header {
            Some(header) => header,
            None => match Header::parse(pending, self.options) {
                Ok(header) => {
                    pending = pending.get(FILE_HEADER_LEN..).unwrap_or_default();
                    header
                }
                Err(Error::Truncated { available, .. }) => return FILE_HEADER_LEN - available,
                Err(_) => return 0,
            },
        };
        match record::parse(pending, self.offset, &header, self.options, false) {
            Ok(Parsed::NeedMore(more)) => more,
            _ => 0,
        }
    }

    /// The next record, or `Ok(None)` when more input is needed (see [`StreamReader::needed`]) or, after
    /// [`StreamReader::finish`], when the file is complete.
    ///
    /// The record borrows the buffer, so it must be dropped before the next call.
    ///
    /// # Errors
    ///
    /// The errors of [`super::Reader`]. An error is final and is returned again by later calls.
    pub fn next_record(&mut self) -> Result<Option<Record<'_>>, Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let header = match self.header {
            Some(header) => header,
            None => match Header::parse(self.pending(), self.options) {
                Ok(header) => {
                    self.header = Some(header);
                    self.start += FILE_HEADER_LEN;
                    self.offset = FILE_HEADER_LEN as u64;
                    header
                }
                Err(Error::Truncated { .. }) if !self.at_end => return Ok(None),
                Err(error) => {
                    self.failed = Some(error);
                    return Err(error);
                }
            },
        };
        let pending = self.buffer.get(self.start..).unwrap_or_default();
        match record::parse(pending, self.offset, &header, self.options, self.at_end) {
            Ok(Parsed::Record(record, used)) => {
                self.start += used;
                self.offset += used as u64;
                Ok(Some(record))
            }
            Ok(Parsed::End | Parsed::NeedMore(_)) => Ok(None),
            Err(error) => {
                self.failed = Some(error);
                Err(error)
            }
        }
    }

    fn pending(&self) -> &[u8] {
        self.buffer.get(self.start..).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::{ByteOrder, MAX_RECORD_LEN, RECORD_HEADER_LEN, Resolution, linktype};

    #[test]
    fn a_large_claim_within_the_cap_reserves_nothing() {
        let header = Header::new(
            ByteOrder::Little,
            Resolution::Micros,
            u32::MAX,
            linktype::ETHERNET,
        )
        .unwrap();
        let mut reader = StreamReader::new(Options::strict());
        reader.push(&header.encode());
        let mut head = [0; RECORD_HEADER_LEN];
        head[8..12].copy_from_slice(&MAX_RECORD_LEN.to_le_bytes());
        head[12..16].copy_from_slice(&MAX_RECORD_LEN.to_le_bytes());
        reader.push(&head);
        assert_eq!(reader.next_record(), Ok(None));
        assert_eq!(reader.needed(), MAX_RECORD_LEN as usize);
        assert!(reader.buffer.capacity() < 1024);
    }
}

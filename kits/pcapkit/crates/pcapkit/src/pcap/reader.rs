//! Reading a whole file held in memory.

use super::record::{self, Parsed};
use super::{Error, FILE_HEADER_LEN, Header, Options, Record};

/// Iterates over the records of a capture held in memory. Allocates nothing.
///
/// End of input at a record boundary ends the iteration. After an error it yields nothing more.
///
/// ```
/// use pcapkit::Timestamp;
/// use pcapkit::pcap::{ByteOrder, Header, Reader, Resolution, Writer, linktype};
///
/// let header = Header::new(ByteOrder::Little, Resolution::Micros, 65_535, linktype::ETHERNET)?;
/// let mut writer = Writer::new(Vec::new(), header)?;
/// writer.write_record(Timestamp { secs: 1, nanos: 2_000 }, 3, b"abc")?;
/// let file = writer.into_inner();
///
/// for record in Reader::new(&file)? {
///     assert_eq!(record?.data, b"abc");
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    header: Header,
    options: Options,
    rest: &'a [u8],
    offset: u64,
    done: bool,
}

impl<'a> Reader<'a> {
    /// A strict reader.
    ///
    /// # Errors
    ///
    /// As [`Header::parse`].
    pub fn new(input: &'a [u8]) -> Result<Self, Error> {
        Self::with_options(input, Options::strict())
    }

    /// A lenient reader.
    ///
    /// # Errors
    ///
    /// As [`Header::parse`].
    pub fn lenient(input: &'a [u8]) -> Result<Self, Error> {
        Self::with_options(input, Options::lenient())
    }

    /// A reader with the given options.
    ///
    /// # Errors
    ///
    /// As [`Header::parse`].
    pub fn with_options(input: &'a [u8], options: Options) -> Result<Self, Error> {
        let header = Header::parse(input, options)?;
        Ok(Self {
            header,
            options,
            rest: input.get(FILE_HEADER_LEN..).unwrap_or_default(),
            offset: FILE_HEADER_LEN as u64,
            done: false,
        })
    }

    /// The file header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = Result<Record<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match record::parse(self.rest, self.offset, &self.header, self.options, true) {
            Ok(Parsed::Record(record, used)) => {
                self.rest = self.rest.get(used..).unwrap_or_default();
                self.offset += used as u64;
                Some(Ok(record))
            }
            // `NeedMore` cannot happen with the whole input in hand.
            Ok(Parsed::End | Parsed::NeedMore(_)) => {
                self.done = true;
                None
            }
            Err(error) => {
                self.done = true;
                Some(Err(error))
            }
        }
    }
}

impl std::iter::FusedIterator for Reader<'_> {}

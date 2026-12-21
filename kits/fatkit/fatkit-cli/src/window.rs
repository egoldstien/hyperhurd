//! A window of a disk as the volume's byte source: the whole image, the `--offset`/`--length` range, or one
//! partition. Reads are bounds-checked against the window by `diskkit`'s slice.

use diskkit::source::{self, ByteSource as DiskSource, Slice};
use fatkit::{ByteSource, Error};

use crate::disk::Disk;

/// A window of `D`.
pub struct Window<D: DiskSource = Disk>(pub Slice<D>);

impl<D: DiskSource> ByteSource for Window<D> {
    fn len(&self) -> u64 {
        DiskSource::len(&self.0)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.0.read_at(offset, buf).map_err(|e| match e {
            source::Error::OutOfRange { .. } => Error::Truncated,
            source::Error::Source => Error::Source,
        })
    }
}

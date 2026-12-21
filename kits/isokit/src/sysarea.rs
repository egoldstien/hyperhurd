//! The system area (ECMA-119 7.2.1): logical sectors 0 to 15, handed over as bytes.

use alloc::vec;
use alloc::vec::Vec;

use crate::{ByteSource, Error, Iso, SECTOR_SIZE};

/// The system area is the logical sectors with numbers 0 to 15 (7.2.1).
pub const SYSTEM_AREA_SECTORS: u32 = 16;
/// The size of the system area in bytes: 16 logical sectors of 2 048.
pub const SYSTEM_AREA_BYTES: usize = SYSTEM_AREA_SECTORS as usize * SECTOR_SIZE as usize;

impl<S: ByteSource> Iso<S> {
    /// The 16 sectors of the system area, 32 768 bytes, exactly as recorded. Their content is not
    /// specified by the standard (7.2.1): a hybrid image keeps a master boot record or a GUID partition
    /// table here, and `diskkit` reads it. This crate does not look inside.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the source ends inside the system area, or what the source returns.
    pub fn system_area(&self) -> Result<Vec<u8>, Error> {
        let mut area = vec![0u8; SYSTEM_AREA_BYTES];
        self.read_sector_at(0, 0, &mut area)?;
        Ok(area)
    }
}

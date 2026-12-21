//! Boot record volume descriptors (ECMA-119 9.2), read generally; the El Torito catalog is `bootkit`'s.

use alloc::vec;
use alloc::vec::Vec;

use crate::{ByteSource, DescriptorKind, Error, Iso, SECTOR_SIZE};

/// A boot record (9.2, Table 2): the descriptor's own fields, nothing inside the boot system use bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootRecord {
    /// The logical sector number the descriptor sits in; `read_sector_at` hands its raw bytes to a
    /// boot system's own parser.
    pub sector: u32,
    /// The volume descriptor version (BP 7); 1 is this standard's structure (9.2.4). Not refused when
    /// it is another number.
    pub version: u8,
    /// The boot system identifier (BP 8 to 39), as recorded: a-characters, space padded in practice.
    pub boot_system_id: [u8; 32],
    /// The boot identifier (BP 40 to 71), as recorded.
    pub boot_id: [u8; 32],
    /// The boot system use bytes (BP 72 to 2 048): 1 977 bytes, not specified by the standard.
    pub system_use: Vec<u8>,
}

impl<S: ByteSource> Iso<S> {
    /// Every boot record (volume descriptor type 0) of the descriptor set, in sector order. Empty when
    /// the volume has none.
    ///
    /// # Errors
    ///
    /// What the source returns when a descriptor cannot be read again.
    pub fn boot_records(&self) -> Result<Vec<BootRecord>, Error> {
        let mut out = Vec::new();
        for d in self.descriptors() {
            if d.kind != DescriptorKind::Boot {
                continue;
            }
            let mut sector = vec![0u8; SECTOR_SIZE as usize];
            self.read_sector_at(d.sector, 0, &mut sector)?;
            let mut boot_system_id = [0u8; 32];
            boot_system_id.copy_from_slice(&sector[7..39]);
            let mut boot_id = [0u8; 32];
            boot_id.copy_from_slice(&sector[39..71]);
            out.push(BootRecord {
                sector: d.sector,
                version: sector[6],
                boot_system_id,
                boot_id,
                system_use: sector[71..].to_vec(),
            });
        }
        Ok(out)
    }
}

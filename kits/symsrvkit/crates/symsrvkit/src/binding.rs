//! The [`BindingKeyReader`] the store uses for PDB files: `pdbkit` reads the binding key, this adapts it to the store's
//! seekable-file trait.

use pdbkit::key::SymbolId;
use pdbkit::pdb::{SeekSource, read_binding_key};

use crate::store::{BindingKeyReader, ReadSeek, Unreadable};

/// The [`BindingKeyReader`] the store uses for PDB files.
#[derive(Debug, Clone, Copy, Default)]
pub struct PdbKeyReader;

impl BindingKeyReader for PdbKeyReader {
    fn binding_id(&self, file: &mut dyn ReadSeek) -> Result<SymbolId, Unreadable> {
        read_binding_key(&SeekSource::new(file))
            .map_err(|_| Unreadable)?
            .id()
            .ok_or(Unreadable)
    }
}

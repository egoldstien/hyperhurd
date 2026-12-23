//! Sans-I/O symbol-store keys, PE `CodeView` identification and PDB binding-key reading.
//!
//! - [`key`]: the validated file names, ids and keys a symbol file is stored under.
//! - [`pe`]: the `CodeView` `RSDS` record and the PE id of an image, built on `pekit`.
//! - [`pdb`]: the Big MSF header, the stream directory, the PDB information stream and the DBI age: the binding key.
//!
//! No module opens a file or a socket; a PDB is read through [`pdb::ReadAt`] so a large file is never loaded whole.

pub mod key;
pub mod pdb;
pub mod pe;

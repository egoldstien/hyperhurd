//! The part of a PDB that binds it to its image: the Big MSF header, the stream directory, the PDB information stream
//! (stream 1) and the DBI header's age (stream 3). No type or symbol stream is read.
//!
//! Layouts: `msdocs:pdb-msf`, `msdocs:pdb-pdbi_stream` and `msdocs:pdb-dbi_stream`, a non-authoritative collection.
//! The file is read through [`ReadAt`], so a large PDB is never loaded whole.
//!
//! **Unconfirmed** (`symsrvkit` `docs/protocol.md` rows 6 and 7): the id text made by [`pdb_id`], that is the Windows field order of
//! the 16 GUID bytes, upper case, and an unpadded hex age.

use core::cell::RefCell;
use core::fmt;
use std::io;
use std::io::{Read, Seek, SeekFrom};

use crate::key::{KeyError, SymbolId};

/// The 32 bytes a Big MSF file starts with.
pub const BIG_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

/// The 44 bytes a Small MSF file starts with. That variant is recognised and refused.
pub const SMALL_MAGIC: &[u8; 44] = b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0";

/// The first PDB information stream version that carries a GUID (`PDBImpvVC70`).
pub const VERSION_VC70: u32 = 20_000_404;

/// The largest stream directory read. This crate's choice; it bounds the one large allocation.
pub const MAX_DIRECTORY_SIZE: u32 = 32 * 1024 * 1024;

/// Length of the fixed part of the Big MSF header, up to the array of stream directory page map pages.
const HEADER_LEN: usize = 52;
const NIL_STREAM_SIZE: u32 = u32::MAX;
const PDBI_STREAM: u32 = 1;
const DBI_STREAM: u32 = 3;

/// Positional reads, so that a reader needs no cursor and no whole file in memory.
pub trait ReadAt {
    /// The length in bytes.
    ///
    /// # Errors
    ///
    /// Any error of the underlying source.
    fn size(&self) -> io::Result<u64>;

    /// Fills `buf` from `offset`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::UnexpectedEof`] when the range leaves the source, or any error of the source.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl ReadAt for &[u8] {
    fn size(&self) -> io::Result<u64> {
        Ok(self.len() as u64)
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let source = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..)?.get(..buf.len()))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(source);
        Ok(())
    }
}

#[cfg(any(unix, windows))]
impl ReadAt for std::fs::File {
    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    #[cfg(unix)]
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, buf, offset)
    }

    // `seek_read` moves the file cursor; nothing here depends on the cursor.
    #[cfg(windows)]
    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            match self.seek_read(buf, offset) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    buf = &mut buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Why a PDB was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdbError {
    /// The source could not be read.
    Io(io::ErrorKind),
    /// The file does not start with an MSF magic.
    NotMsf,
    /// The obsolete Small MSF variant, which is not read.
    SmallMsf,
    /// The bytes break a rule of the format (the string names it).
    Malformed(&'static str),
    /// A size exceeds a cap of this crate.
    Limit(&'static str),
}

impl fmt::Display for PdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "read failed: {kind}"),
            Self::NotMsf => f.write_str("not an MSF file"),
            Self::SmallMsf => f.write_str("Small MSF files are not supported"),
            Self::Malformed(why) => write!(f, "malformed PDB: {why}"),
            Self::Limit(what) => write!(f, "limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for PdbError {}

impl From<io::Error> for PdbError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}

/// What a PDB says about which image it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingKey {
    /// The PDB information stream version.
    pub version: u32,
    /// The PDB information stream signature.
    pub signature: u32,
    /// The PDB information stream age. It can be ahead of the image's (see [`BindingKey::id`]).
    pub age: u32,
    /// The 16 GUID bytes as stored; `None` before version [`VERSION_VC70`].
    pub guid: Option<[u8; 16]>,
    /// The DBI header age, when there is a DBI stream with the expected signature.
    pub dbi_age: Option<u32>,
}

impl BindingKey {
    /// The id this PDB is looked up by, or `None` for a PDB with no GUID.
    ///
    /// The age is the DBI header's, falling back to the information stream's when there is no DBI stream. Public Windows
    /// PDBs measured on 2026-12-21 had an information stream age of 3 or 6 while their symbol-store folder, which follows
    /// the image's debug directory, and their DBI header both said 1 (`symsrvkit` `symsrvkit` `docs/sources.md`). This departs from
    /// `msdocs:pdb-dbi_stream`, which tells tools reading a PDB to prefer the information stream's age.
    #[must_use]
    pub fn id(&self) -> Option<SymbolId> {
        pdb_id(self.guid?, self.dbi_age.unwrap_or(self.age)).ok()
    }
}

/// The id text of a PDB from the 16 GUID bytes as stored and an age. See the module documentation: the form is
/// unconfirmed.
///
/// # Errors
///
/// None in practice: the text is always 33 to 40 hex digits, which [`SymbolId::new`] accepts.
pub fn pdb_id(guid: [u8; 16], age: u32) -> Result<SymbolId, KeyError> {
    use fmt::Write;
    let mut text = format!(
        "{:08X}{:04X}{:04X}",
        u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]),
        u16::from_le_bytes([guid[4], guid[5]]),
        u16::from_le_bytes([guid[6], guid[7]]),
    );
    for byte in &guid[8..] {
        // Writing to a String cannot fail.
        let _ = write!(text, "{byte:02X}");
    }
    let _ = write!(text, "{age:X}");
    SymbolId::new(&text)
}

/// Reads the binding key of a Big MSF PDB.
///
/// # Errors
///
/// [`PdbError::SmallMsf`] for the obsolete variant; the other variants of [`PdbError`] for a file that is not an MSF,
/// cannot be read, or breaks a rule of the format.
pub fn read_binding_key<R: ReadAt + ?Sized>(source: &R) -> Result<BindingKey, PdbError> {
    let msf = Msf::open(source)?;

    let mut head = [0u8; 28];
    let got = msf.read_stream_prefix(PDBI_STREAM, &mut head)?;
    if got < 12 {
        return Err(PdbError::Malformed("PDB information stream too short"));
    }
    let version = word(&head, 0);
    let guid = if version >= VERSION_VC70 {
        if got < 28 {
            return Err(PdbError::Malformed("PDB information stream has no GUID"));
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&head[12..28]);
        Some(guid)
    } else {
        None
    };

    let mut dbi = [0u8; 12];
    let dbi_age = (msf.streams() > DBI_STREAM
        && msf.read_stream_prefix(DBI_STREAM, &mut dbi)? == dbi.len()
        && word(&dbi, 0) == u32::MAX)
        .then(|| word(&dbi, 8));

    Ok(BindingKey {
        version,
        signature: word(&head, 4),
        age: word(&head, 8),
        guid,
        dbi_age,
    })
}

/// The shape of a Big MSF container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsfInfo {
    /// Bytes per page.
    pub page_size: u32,
    /// Streams in the directory.
    pub num_streams: u32,
}

/// Reads the page size and stream count of a Big MSF file.
///
/// # Errors
///
/// As [`read_binding_key`].
pub fn read_msf_info<R: ReadAt + ?Sized>(source: &R) -> Result<MsfInfo, PdbError> {
    let msf = Msf::open(source)?;
    Ok(MsfInfo {
        page_size: msf.page_size,
        num_streams: msf.streams(),
    })
}

/// The little-endian word at `at`; zero outside `bytes`, which the callers rule out by their own length checks.
fn word(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..)
        .and_then(|tail| tail.first_chunk())
        .map_or(0, |b| u32::from_le_bytes(*b))
}

/// An opened container: the header checked and the stream directory loaded.
struct Msf<'a, R: ?Sized> {
    source: &'a R,
    page_size: u32,
    num_pages: u32,
    directory: Vec<u8>,
}

impl<'a, R: ReadAt + ?Sized> Msf<'a, R> {
    fn open(source: &'a R) -> Result<Self, PdbError> {
        let size = source.size()?;
        let mut head = [0u8; HEADER_LEN];
        let have = usize::try_from(size).map_or(head.len(), |n| n.min(head.len()));
        source.read_exact_at(0, &mut head[..have])?;
        if head[..have].starts_with(SMALL_MAGIC) {
            return Err(PdbError::SmallMsf);
        }
        if !head[..have].starts_with(BIG_MAGIC) {
            return Err(PdbError::NotMsf);
        }
        if have < head.len() {
            return Err(PdbError::Malformed("MSF header cut short"));
        }
        let page_size = word(&head, 32);
        if !page_size.is_power_of_two() || !(512..=65_536).contains(&page_size) {
            return Err(PdbError::Malformed("page size"));
        }
        if !matches!(word(&head, 36), 1 | 2) {
            return Err(PdbError::Malformed("active free page map"));
        }
        let num_pages = word(&head, 40);
        if u64::from(num_pages) > size / u64::from(page_size) {
            return Err(PdbError::Malformed("more pages than the file holds"));
        }
        let dir_size = word(&head, 44);
        if dir_size < 4 || dir_size % 4 != 0 {
            return Err(PdbError::Malformed("stream directory size"));
        }
        if dir_size > MAX_DIRECTORY_SIZE {
            return Err(PdbError::Limit("stream directory size"));
        }
        let dir_pages = dir_size.div_ceil(page_size);
        if dir_pages > num_pages {
            return Err(PdbError::Malformed("stream directory larger than the file"));
        }
        // `dir_size` is capped, so this product is small.
        let map_len = dir_pages * 4;
        let map_pages = map_len.div_ceil(page_size);
        if HEADER_LEN as u64 + u64::from(map_pages) * 4 > u64::from(page_size) {
            return Err(PdbError::Malformed("page map list leaves the header page"));
        }

        let mut msf = Self {
            source,
            page_size,
            num_pages,
            directory: Vec::new(),
        };
        let mut map_list = vec![0u8; (map_pages * 4) as usize];
        source.read_exact_at(HEADER_LEN as u64, &mut map_list)?;
        let map = msf.read_paged(&map_list, map_len as usize)?;
        msf.directory = msf.read_paged(&map, dir_size as usize)?;
        msf.check_directory()?;
        Ok(msf)
    }

    /// Reads `len` bytes spread over the pages listed in `pages` (little-endian page numbers).
    fn read_paged(&self, pages: &[u8], len: usize) -> Result<Vec<u8>, PdbError> {
        let mut out = vec![0u8; len];
        self.fill(pages, &mut out)?;
        Ok(out)
    }

    fn fill(&self, pages: &[u8], out: &mut [u8]) -> Result<(), PdbError> {
        let mut numbers = pages.chunks_exact(4);
        for chunk in out.chunks_mut(self.page_size as usize) {
            let page = numbers
                .next()
                .map(|n| word(n, 0))
                .ok_or(PdbError::Malformed("page list too short"))?;
            // Page 0 is the header.
            if page == 0 || page >= self.num_pages {
                return Err(PdbError::Malformed("page number out of range"));
            }
            self.source
                .read_exact_at(u64::from(page) * u64::from(self.page_size), chunk)?;
        }
        Ok(())
    }

    /// The number of streams; checked against the directory length by [`Msf::check_directory`].
    fn streams(&self) -> u32 {
        word(&self.directory, 0)
    }

    fn stream_size(&self, index: u32) -> u32 {
        word(&self.directory, 4 + index as usize * 4)
    }

    fn page_count(&self, index: u32) -> u64 {
        match self.stream_size(index) {
            NIL_STREAM_SIZE => 0,
            size => u64::from(size.div_ceil(self.page_size)),
        }
    }

    /// The directory is exactly the count, the sizes and the page numbers.
    fn check_directory(&self) -> Result<(), PdbError> {
        let words = self.directory.len() as u64 / 4;
        let streams = self.streams();
        if streams == 0 || u64::from(streams) >= words {
            return Err(PdbError::Malformed("stream count"));
        }
        // At most `MAX_DIRECTORY_SIZE / 4` terms, each below 2^24: no overflow.
        let pages: u64 = (0..streams).map(|i| self.page_count(i)).sum();
        if 1 + u64::from(streams) + pages != words {
            return Err(PdbError::Malformed(
                "stream sizes disagree with the directory size",
            ));
        }
        Ok(())
    }

    /// Fills the start of `out` from stream `index` and returns how many bytes the stream had for it. A nil stream has
    /// none.
    fn read_stream_prefix(&self, index: u32, out: &mut [u8]) -> Result<usize, PdbError> {
        if index >= self.streams() {
            return Err(PdbError::Malformed("stream is missing"));
        }
        let size = self.stream_size(index);
        if size == NIL_STREAM_SIZE {
            return Ok(0);
        }
        let len = out.len().min(size as usize);
        let before: u64 = (0..index).map(|i| self.page_count(i)).sum();
        // Inside the directory: `check_directory` matched the page totals to its length.
        let start = (1 + u64::from(self.streams()) + before) * 4;
        let pages = usize::try_from(start)
            .ok()
            .and_then(|s| self.directory.get(s..))
            .ok_or(PdbError::Malformed("page list too short"))?;
        self.fill(pages, &mut out[..len])?;
        Ok(len)
    }
}

/// Positional reads over a seekable stream, so any `Read + Seek` (a file, a `Cursor`, a `dyn` trait object) can be
/// given to [`read_binding_key`]. The stream is borrowed for the life of the value and seeks on every read.
pub struct SeekSource<'a, R: Read + Seek + ?Sized>(RefCell<&'a mut R>);

impl<'a, R: Read + Seek + ?Sized> SeekSource<'a, R> {
    /// Wraps `stream`.
    pub fn new(stream: &'a mut R) -> Self {
        Self(RefCell::new(stream))
    }
}

impl<R: Read + Seek + ?Sized> ReadAt for SeekSource<'_, R> {
    fn size(&self) -> io::Result<u64> {
        self.0
            .try_borrow_mut()
            .map_err(io::Error::other)?
            .seek(SeekFrom::End(0))
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut file = self.0.try_borrow_mut().map_err(io::Error::other)?;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }
}

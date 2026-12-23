//! MSCF structures: CFHEADER, CFFOLDER, CFFILE, CFDATA and the checksum, over a byte slice.
//!
//! Source status: the "Microsoft Cabinet Format" page (`previous-versions/bb417343`) is **not** served by
//! `primarysource` (searched 2026-12-20). Every layout, constant and check below is ported from the behavioural
//! reference `D:\code\cabread` (`src/cabread/cab.py`), which read that page on 2026-11-14. Each such item is tagged
//! `cabread:` in a comment and is `unconfirmed (from memory)` as far as this crate is concerned. The MSZIP size caps
//! come from `openspecs:MS-MCI` section 2 (read 2026-12-20, see `docs/sources.md`); the LZX 6 KB growth cap is from
//! the cabinet page's LZX chapter, via cabread, and is unconfirmed.
//!
//! This module parses and validates structure and reads **stored** folders. Compressed folders are parsed (their
//! `typeCompress` is classified, their block headers walked and bounded) but not decoded: [`Cabinet::member`] has one
//! dispatch point, [`Cabinet::folder_bytes`], where the MSZIP and LZX decoders are to be wired in. Continuation across
//! cabinets (`cab.set`) is refused by name.

#![allow(clippy::doc_markdown)] // spec field names (cbData, cfhdrPREV_CABINET) are not code items

use crate::{Error, Limits};

/// cabread `_SIGNATURE`: CFHEADER.signature.
const SIGNATURE: &[u8; 4] = b"MSCF";
/// cabread `_HEADER.size`: CFHEADER up to and including iCabinet.
const HEADER_LEN: usize = 36;
/// cabread `_FOLDER.size`: CFFOLDER without abReserve.
const FOLDER_LEN: usize = 8;
/// cabread `_FILE.size`: CFFILE without szName.
const FILE_LEN: usize = 16;
/// cabread `_DATA.size`: CFDATA without abReserve and ab.
const DATA_LEN: usize = 8;

/// cabread `_PREV_CABINET`: cfhdrPREV_CABINET.
const FLAG_PREV: u16 = 0x0001;
/// cabread `_NEXT_CABINET`: cfhdrNEXT_CABINET.
const FLAG_NEXT: u16 = 0x0002;
/// cabread `_RESERVE_PRESENT`: cfhdrRESERVE_PRESENT.
const FLAG_RESERVE: u16 = 0x0004;
/// cabread `_MAX_HEADER_RESERVE`: "Values for cbCFHeader range from 0 to 60,000".
const MAX_HEADER_RESERVE: u16 = 60_000;
/// cabread `_NAME_IS_UTF`: `_A_NAME_IS_UTF` in CFFILE.attribs.
const ATTR_NAME_IS_UTF: u16 = 0x80;
/// cabread `_CONTINUED`: ifoldCONTINUED_FROM_PREV, _TO_NEXT, _PREV_AND_NEXT.
const IFOLD_CONTINUED_MIN: u16 = 0xFFFD;

/// Most uncompressed bytes in one CFDATA block (cabinet page via cabread `_LZX_FRAME`/`_MSZIP_BLOCK`; MSZIP: MS-MCI).
const MAX_BLOCK_UNCOMP: u16 = 32 * 1024;
/// openspecs:MS-MCI section 2: an MSZIP block is at most 32 KB + 12 bytes compressed.
const MSZIP_MAX_COMPRESSED: usize = 32 * 1024 + 12;
/// cabread `_LZX_MAX_COMPRESSED`: a CFDATA block grows by at most 6 KB under LZX (unconfirmed).
const LZX_MAX_COMPRESSED: usize = 32 * 1024 + 6144;

/// How a folder's CFDATA payloads are compressed (cabread `_lzx_window`, `_COMPRESSION`).
///
/// typeCompress 0 and 1 are FCIAddFile's `tcompTYPE_NONE` and `tcompTYPE_MSZIP`; LZX is `(window << 8) | 3` with the
/// window 15..=21 (`TCOMPfromLZXWindow`); Quantum is taken to be low nibble 2. None of these values is printed by the
/// cabinet page; all are unconfirmed (from memory) and from cabread, except that the Quantum value is this crate's
/// guess (cabread refuses it as an unknown type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// typeCompress 0x0000.
    Stored,
    /// typeCompress 0x0001.
    Mszip,
    /// typeCompress `(window << 8) | 3`; `window` is the base-2 logarithm of the window size, 15..=21.
    Lzx {
        /// Window size exponent, 15..=21.
        window: u8,
    },
    /// Low nibble 2. Parsed so a caller can see it; refused when a member of it is read.
    Quantum,
}

impl Compression {
    /// Classify a raw typeCompress, or refuse it by name.
    fn from_type(type_compress: u16) -> Result<Self, Error> {
        match type_compress {
            0x0000 => return Ok(Self::Stored),
            0x0001 => return Ok(Self::Mszip),
            _ => {}
        }
        match type_compress & 0x000F {
            0x2 => Ok(Self::Quantum),
            0x3 => {
                // Bits 4..=7 and 13..=15 must be clear: only the window byte is defined (cabread `_lzx_window`).
                if type_compress & 0x00F0 != 0 || type_compress & 0xE000 != 0 {
                    return Err(Error::Unsupported("typeCompress has undefined bits set"));
                }
                let window = (type_compress >> 8) & 0x1F;
                if !(15..=21).contains(&window) {
                    return Err(Error::Unsupported("LZX window outside 15..=21"));
                }
                // `window` is at most 21 here, so the narrowing cannot truncate.
                Ok(Self::Lzx {
                    window: window as u8,
                })
            }
            _ => Err(Error::Unsupported(
                "typeCompress is not stored, MSZIP, LZX or Quantum",
            )),
        }
    }

    /// The largest CFDATA payload this method allows, or `None` when the method fixes it through cbUncomp.
    const fn max_payload(self) -> Option<usize> {
        match self {
            Self::Mszip => Some(MSZIP_MAX_COMPRESSED),
            Self::Lzx { .. } => Some(LZX_MAX_COMPRESSED),
            Self::Stored | Self::Quantum => None,
        }
    }
}

/// One CFFOLDER entry, with the totals found by walking its CFDATA block headers.
#[derive(Debug, Clone, Copy)]
pub struct Folder<'a> {
    /// CFFOLDER.coffCabStart: offset of the first CFDATA block from the start of the cabinet.
    pub data_offset: u32,
    /// CFFOLDER.cCFData: number of CFDATA blocks.
    pub block_count: u16,
    /// CFFOLDER.typeCompress as stored.
    pub type_compress: u16,
    /// `type_compress`, classified.
    pub compression: Compression,
    /// CFFOLDER.abReserve (empty unless the cabinet declares cbCFFolder).
    pub reserve: &'a [u8],
    /// Sum of cbUncomp over the folder's blocks: the folder's uncompressed size.
    pub uncompressed_size: usize,
}

/// One CFFILE entry.
#[derive(Debug, Clone, Copy)]
pub struct File<'a> {
    /// CFFILE.szName, decoded: ASCII, or UTF-8 when `_A_NAME_IS_UTF` is set.
    pub name: &'a str,
    /// CFFILE.szName as stored, without the NUL.
    pub raw_name: &'a [u8],
    /// CFFILE.cbFile: uncompressed size.
    pub size: u32,
    /// CFFILE.uoffFolderStart: offset in the folder's uncompressed stream.
    pub offset: u32,
    /// CFFILE.iFolder: index into [`Cabinet::folders`].
    pub folder: u16,
    /// CFFILE.date, raw (application-defined per the page).
    pub date: u16,
    /// CFFILE.time, raw.
    pub time: u16,
    /// CFFILE.attribs, raw.
    pub attribs: u16,
}

/// One CFDATA block as the iterator yields it.
#[derive(Debug, Clone, Copy)]
pub struct Block<'a> {
    /// CFDATA.cbUncomp: how many bytes this block decompresses to.
    pub cb_uncomp: u16,
    /// CFDATA.ab, `cbData` bytes, still compressed.
    pub payload: &'a [u8],
    /// CFDATA.abReserve (empty unless the cabinet declares cbCFData).
    pub reserve: &'a [u8],
}

/// A parsed, validated cabinet borrowing its input.
#[derive(Debug, Clone)]
pub struct Cabinet<'a> {
    data: &'a [u8],
    version: (u8, u8),
    set_id: u16,
    index: u16,
    header_reserve: &'a [u8],
    data_reserve: u8,
    folders: Vec<Folder<'a>>,
    files: Vec<File<'a>>,
}

fn le16(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn le32(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// cabread `checksum`: the cabinet page's "Checksum Method" (CSUMCompute) over `data`, starting from `seed`.
///
/// Whole 4-byte groups are XORed in little-endian; the 1..=3 bytes left over are packed first byte highest (not
/// little-endian). Unconfirmed (from memory): the page is not in `primarysource`.
#[must_use]
pub fn checksum(data: &[u8], seed: u32) -> u32 {
    let mut chunks = data.chunks_exact(4);
    let mut csum = seed;
    for c in &mut chunks {
        csum ^= u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    let mut tail = 0u32;
    for &b in chunks.remainder() {
        tail = (tail << 8) | u32::from(b);
    }
    csum ^ tail
}

/// cabread `_decode_name`: ASCII, or UTF-8 limited to U+0000..=U+FFFF when `_A_NAME_IS_UTF` is set.
fn decode_name(raw: &[u8], attribs: u16) -> Result<&str, Error> {
    if raw.is_empty() {
        return Err(Error::Malformed("CFFILE.szName is empty"));
    }
    let name = if attribs & ATTR_NAME_IS_UTF != 0 {
        let s = core::str::from_utf8(raw).map_err(|_| {
            Error::Malformed("CFFILE.szName has _A_NAME_IS_UTF set but is not UTF-8")
        })?;
        if s.chars().any(|c| u32::from(c) > 0xFFFF) {
            return Err(Error::Malformed(
                "CFFILE.szName encodes a character above U+FFFF",
            ));
        }
        s
    } else {
        if !raw.is_ascii() {
            return Err(Error::Unsupported(
                "CFFILE.szName has octets above 0x7F without _A_NAME_IS_UTF (locale-dependent)",
            ));
        }
        // ASCII is valid UTF-8, so this cannot fail; map it rather than unwrap.
        core::str::from_utf8(raw).map_err(|_| Error::Malformed("CFFILE.szName is not ASCII"))?
    };
    Ok(name)
}

/// Read a NUL-terminated string at `at`, looking at most `limit + 1` bytes ahead.
fn read_cstring<'a>(
    data: &'a [u8],
    at: usize,
    limit: usize,
    too_long: &'static str,
) -> Result<(&'a [u8], usize), Error> {
    let rest = data
        .get(at..)
        .ok_or(Error::Malformed("string starts past the end"))?;
    let window = &rest[..rest.len().min(limit.saturating_add(1))];
    match window.iter().position(|&b| b == 0) {
        Some(n) => Ok((&rest[..n], at + n + 1)),
        None if rest.len() > limit => Err(Error::LimitExceeded(too_long)),
        None => Err(Error::Malformed(
            "string is not NUL-terminated before the end",
        )),
    }
}

/// Walk one folder's CFDATA block headers. Returns the folder's uncompressed size. No payload is read.
fn walk_blocks(
    data: &[u8],
    start: u32,
    count: u16,
    data_reserve: usize,
    compression: Compression,
    limits: &Limits,
) -> Result<usize, Error> {
    if usize::from(count) > limits.max_blocks_per_folder {
        return Err(Error::LimitExceeded("blocks per folder"));
    }
    let mut at = start as usize;
    let mut total = 0usize;
    for _ in 0..count {
        let (cb_data, cb_uncomp, next) = block_header(data, at, data_reserve)?;
        check_block(compression, cb_data, cb_uncomp)?;
        at = next
            .checked_add(usize::from(cb_data))
            .filter(|&e| e <= data.len())
            .ok_or(Error::Malformed(
                "CFDATA.cbData runs past the end of the cabinet",
            ))?;
        total = total
            .checked_add(usize::from(cb_uncomp))
            .filter(|&t| t <= limits.max_output)
            .ok_or(Error::LimitExceeded("folder output"))?;
    }
    Ok(total)
}

/// `(cbData, cbUncomp, offset of payload)` for the block header at `at`; bounds-checked up to the payload start.
fn block_header(data: &[u8], at: usize, data_reserve: usize) -> Result<(u16, u16, usize), Error> {
    let cb_data = le16(data, at + 4).ok_or(Error::Malformed("truncated in a CFDATA header"))?;
    let cb_uncomp = le16(data, at + 6).ok_or(Error::Malformed("truncated in a CFDATA header"))?;
    let body = at
        .checked_add(DATA_LEN)
        .and_then(|b| b.checked_add(data_reserve))
        .filter(|&b| b <= data.len())
        .ok_or(Error::Malformed("truncated in a CFDATA reserve"))?;
    Ok((cb_data, cb_uncomp, body))
}

/// Per-method bounds on one block (cabread `_read_block`, `_inflate_fragments`, `_mszip_block`).
fn check_block(compression: Compression, cb_data: u16, cb_uncomp: u16) -> Result<(), Error> {
    if cb_uncomp == 0 {
        // The page: a block with cbUncomp 0 continues into the next cabinet's first block (cab.set).
        return Err(Error::Unsupported(
            "CFDATA block continues into the next cabinet",
        ));
    }
    if cb_uncomp > MAX_BLOCK_UNCOMP {
        return Err(Error::Malformed("CFDATA.cbUncomp is above 32768"));
    }
    if compression == Compression::Stored && cb_data != cb_uncomp {
        return Err(Error::Malformed("stored CFDATA has cbData != cbUncomp"));
    }
    if let Some(max) = compression.max_payload() {
        if usize::from(cb_data) > max {
            return Err(Error::Malformed(
                "CFDATA.cbData is above the method's maximum",
            ));
        }
    }
    Ok(())
}

/// The CFFOLDER array at `at`; returns the folders and the offset just past the array.
fn parse_folders<'a>(
    data: &'a [u8],
    at: usize,
    c_folders: u16,
    folder_reserve: usize,
    data_reserve: u8,
    limits: &Limits,
) -> Result<(Vec<Folder<'a>>, usize), Error> {
    // The whole array is bounds-checked before anything is allocated from c_folders.
    let stride = FOLDER_LEN + folder_reserve;
    let folders_end = usize::from(c_folders)
        .checked_mul(stride)
        .and_then(|n| n.checked_add(at))
        .filter(|&e| e <= data.len())
        .ok_or(Error::Malformed("truncated in the CFFOLDER array"))?;
    let mut folders = Vec::with_capacity(usize::from(c_folders));
    for i in 0..usize::from(c_folders) {
        let p = at + i * stride;
        let start = le32(data, p).ok_or(Error::Malformed("truncated in a CFFOLDER"))?;
        let block_count = le16(data, p + 4).ok_or(Error::Malformed("truncated in a CFFOLDER"))?;
        let type_compress = le16(data, p + 6).ok_or(Error::Malformed("truncated in a CFFOLDER"))?;
        let compression = Compression::from_type(type_compress)?;
        if start as usize >= data.len() && block_count != 0 {
            return Err(Error::Malformed("CFFOLDER.coffCabStart is past the end"));
        }
        let uncompressed_size = walk_blocks(
            data,
            start,
            block_count,
            usize::from(data_reserve),
            compression,
            limits,
        )?;
        folders.push(Folder {
            data_offset: start,
            block_count,
            type_compress,
            compression,
            reserve: &data[p + FOLDER_LEN..p + stride],
            uncompressed_size,
        });
    }
    Ok((folders, folders_end))
}

/// The CFFILE array at `coff_files`, each member checked against its folder.
fn parse_files<'a>(
    data: &'a [u8],
    coff_files: usize,
    folders_end: usize,
    c_files: u16,
    folders: &[Folder<'_>],
    limits: &Limits,
) -> Result<Vec<File<'a>>, Error> {
    if coff_files < folders_end || coff_files > data.len() {
        return Err(Error::Malformed(
            "CFHEADER.coffFiles is outside the file table area",
        ));
    }
    let mut files = Vec::with_capacity(usize::from(c_files).min(data.len() / FILE_LEN));
    let mut at = coff_files;
    for _ in 0..c_files {
        let size = le32(data, at).ok_or(Error::Malformed("truncated in a CFFILE"))?;
        let offset = le32(data, at + 4).ok_or(Error::Malformed("truncated in a CFFILE"))?;
        let folder = le16(data, at + 8).ok_or(Error::Malformed("truncated in a CFFILE"))?;
        let dt = le16(data, at + 10).ok_or(Error::Malformed("truncated in a CFFILE"))?;
        let tm = le16(data, at + 12).ok_or(Error::Malformed("truncated in a CFFILE"))?;
        let attribs = le16(data, at + 14).ok_or(Error::Malformed("truncated in a CFFILE"))?;
        let (raw_name, next) =
            read_cstring(data, at + FILE_LEN, limits.max_name, "member name length")?;
        let name = decode_name(raw_name, attribs)?;
        if folder >= IFOLD_CONTINUED_MIN {
            return Err(Error::Unsupported(
                "CFFILE continues across cabinets (cab.set is not built)",
            ));
        }
        let f = folders
            .get(usize::from(folder))
            .ok_or(Error::Malformed("CFFILE.iFolder is not a folder"))?;
        let end = u64::from(offset) + u64::from(size); // two u32 cannot overflow a u64
        if end > f.uncompressed_size as u64 {
            return Err(Error::Malformed(
                "CFFILE lies outside its folder's uncompressed size",
            ));
        }
        files.push(File {
            name,
            raw_name,
            size,
            offset,
            folder,
            date: dt,
            time: tm,
            attribs,
        });
        at = next;
    }
    Ok(files)
}

impl<'a> Cabinet<'a> {
    /// Parse and validate a single cabinet.
    ///
    /// Checks every offset and count against `data` and `limits` before use, walks every folder's CFDATA block
    /// headers (without reading payloads) and checks each member lies inside its folder's uncompressed size.
    /// Cabinets that are one of a set, and members continued across cabinets, are refused as
    /// [`Error::Unsupported`].
    ///
    /// # Errors
    /// [`Error::Malformed`] for a structural fault, [`Error::Unsupported`] for a valid feature not implemented,
    /// [`Error::LimitExceeded`] when `limits` is exceeded.
    pub fn parse(data: &'a [u8], limits: &Limits) -> Result<Self, Error> {
        if data.len() > limits.max_input {
            return Err(Error::LimitExceeded("input size"));
        }
        if data.get(..4) != Some(&SIGNATURE[..]) {
            return Err(Error::Malformed("not a cabinet: signature is not MSCF"));
        }
        if data.len() < HEADER_LEN {
            return Err(Error::Malformed("truncated in CFHEADER"));
        }
        let trunc = Error::Malformed("truncated in CFHEADER");
        let cb_cabinet = le32(data, 8).ok_or(trunc.clone())?;
        let coff_files = le32(data, 16).ok_or(trunc.clone())?;
        let version = (data[25], data[24]); // (major, minor); minor is byte 24, major byte 25
        let c_folders = le16(data, 26).ok_or(trunc.clone())?;
        let c_files = le16(data, 28).ok_or(trunc.clone())?;
        let flags = le16(data, 30).ok_or(trunc.clone())?;
        let set_id = le16(data, 32).ok_or(trunc.clone())?;
        let index = le16(data, 34).ok_or(trunc)?;

        if usize::try_from(cb_cabinet).ok() != Some(data.len()) {
            return Err(Error::Malformed(
                "CFHEADER.cbCabinet is not the input length",
            ));
        }
        if version.0 != 1 {
            return Err(Error::Unsupported("cabinet format version is not 1.x"));
        }
        if flags & !(FLAG_PREV | FLAG_NEXT | FLAG_RESERVE) != 0 {
            return Err(Error::Malformed("CFHEADER.flags sets reserved bits"));
        }
        if flags & (FLAG_PREV | FLAG_NEXT) != 0 {
            return Err(Error::Unsupported(
                "cabinet is one of a set (cab.set is not built)",
            ));
        }
        if usize::from(c_folders) > limits.max_folders {
            return Err(Error::LimitExceeded("folder count"));
        }
        if usize::from(c_files) > limits.max_files {
            return Err(Error::LimitExceeded("file count"));
        }

        let mut at = HEADER_LEN;
        let (mut header_reserve, mut folder_reserve, mut data_reserve) = (&data[0..0], 0usize, 0u8);
        if flags & FLAG_RESERVE != 0 {
            // cabread: cbCFData is present exactly when the flag is set.
            let cb_header =
                le16(data, at).ok_or(Error::Malformed("truncated in the reserve sizes"))?;
            let sizes = data
                .get(at + 2..at + 4)
                .ok_or(Error::Malformed("truncated in the reserve sizes"))?;
            folder_reserve = usize::from(sizes[0]);
            data_reserve = sizes[1];
            if cb_header > MAX_HEADER_RESERVE {
                return Err(Error::Malformed("CFHEADER.cbCFHeader is above 60,000"));
            }
            at += 4;
            let end = at + usize::from(cb_header); // at <= 40, cb_header <= 60_000 after the check above
            header_reserve = data
                .get(at..end)
                .ok_or(Error::Malformed("truncated in CFHEADER.abReserve"))?;
            at = end;
        }

        let (folders, folders_end) =
            parse_folders(data, at, c_folders, folder_reserve, data_reserve, limits)?;
        let files = parse_files(
            data,
            coff_files as usize,
            folders_end,
            c_files,
            &folders,
            limits,
        )?;

        Ok(Self {
            data,
            version,
            set_id,
            index,
            header_reserve,
            data_reserve,
            folders,
            files,
        })
    }

    /// CFHEADER version as `(major, minor)`.
    #[must_use]
    pub const fn version(&self) -> (u8, u8) {
        self.version
    }

    /// CFHEADER.setID.
    #[must_use]
    pub const fn set_id(&self) -> u16 {
        self.set_id
    }

    /// CFHEADER.iCabinet.
    #[must_use]
    pub const fn cabinet_index(&self) -> u16 {
        self.index
    }

    /// CFHEADER.abReserve (empty unless the cabinet declares one).
    #[must_use]
    pub const fn header_reserve(&self) -> &'a [u8] {
        self.header_reserve
    }

    /// The folders, in cabinet order.
    #[must_use]
    pub fn folders(&self) -> &[Folder<'a>] {
        &self.folders
    }

    /// The files, in cabinet order.
    #[must_use]
    pub fn files(&self) -> &[File<'a>] {
        &self.files
    }

    /// A lazy iterator over folder `index`'s CFDATA blocks. Each item is checksum-verified when its csum is non-zero.
    /// Nothing is decompressed and nothing is allocated; a caller bounds memory by what it keeps.
    ///
    /// # Errors
    /// [`Error::Malformed`] when `index` is not a folder.
    pub fn blocks(&self, index: usize) -> Result<Blocks<'a>, Error> {
        let f = self
            .folders
            .get(index)
            .ok_or(Error::Malformed("no such folder"))?;
        Ok(Blocks {
            data: self.data,
            at: f.data_offset as usize,
            remaining: f.block_count,
            data_reserve: usize::from(self.data_reserve),
            failed: false,
        })
    }

    /// Return the bytes of the member called `name`.
    ///
    /// The member's declared size is checked against `limits.max_member` before anything is allocated. Stored
    /// folders are read here; MSZIP and LZX return [`Error::Unsupported`] until [`Cabinet::folder_bytes`] is wired
    /// to the decoders. A name that is absent is reported as [`Error::Malformed`] (`Error` has no not-found
    /// variant); a name carried by two entries is [`Error::Malformed`].
    ///
    /// # Errors
    /// See above, plus [`Error::Checksum`] for a block whose csum does not match.
    pub fn member(&self, name: &str, limits: &Limits) -> Result<Vec<u8>, Error> {
        let mut found = self.files.iter().filter(|f| f.name == name);
        let file = found
            .next()
            .ok_or(Error::Malformed("no member with that name"))?;
        if found.next().is_some() {
            return Err(Error::Malformed("two CFFILE entries have that name"));
        }
        let size = usize::try_from(file.size).map_err(|_| Error::LimitExceeded("member size"))?;
        if size > limits.max_member {
            return Err(Error::LimitExceeded("member size"));
        }
        let start = usize::try_from(file.offset).map_err(|_| Error::Malformed("CFFILE offset"))?;
        let end = start
            .checked_add(size)
            .ok_or(Error::Malformed("CFFILE offset plus size overflows"))?;
        let folder_index = usize::from(file.folder);
        let stream = self.folder_bytes(folder_index, end, limits)?;
        stream
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or(Error::Malformed("folder is shorter than a member needs"))
    }

    /// The single dispatch point from a folder to its decoder: the first `need` uncompressed bytes of folder
    /// `index`. Stored, MSZIP and LZX folders are decoded; Quantum is refused.
    ///
    /// # Errors
    /// [`Error::Unsupported`] for Quantum; decoder, limit and ratio errors; block and checksum errors from the iterator.
    pub fn folder_bytes(
        &self,
        index: usize,
        need: usize,
        limits: &Limits,
    ) -> Result<Vec<u8>, Error> {
        let folder = self
            .folders
            .get(index)
            .ok_or(Error::Malformed("no such folder"))?;
        if need > folder.uncompressed_size || need > limits.max_output {
            return Err(Error::LimitExceeded("folder output"));
        }
        match folder.compression {
            Compression::Stored => {
                // `need` is within the folder's walked, input-backed size, so this capacity is bounded by the input.
                let mut out = Vec::with_capacity(need);
                for block in self.blocks(index)? {
                    if out.len() >= need {
                        break;
                    }
                    out.extend_from_slice(block?.payload);
                }
                Ok(out)
            }
            Compression::Mszip => {
                let mut decoder = crate::mszip::MszipDecoder::new();
                self.decode_folder(index, need, limits, |payload, cb_uncomp, out| {
                    decoder.decode_block(payload, usize::from(cb_uncomp), out)
                })
            }
            Compression::Lzx { window } => {
                let mut decoder =
                    crate::lzx::LzxDecoder::new(window, crate::lzx::max_window(limits))?;
                self.decode_folder(index, need, limits, |payload, cb_uncomp, out| {
                    decoder.decode_block(payload, usize::from(cb_uncomp), out)
                })
            }
            Compression::Quantum => Err(Error::Unsupported("Quantum folders are refused")),
        }
    }

    /// Run a block decoder over a folder until `need` bytes exist, enforcing `Limits::max_ratio` after every block
    /// (output so far over compressed input so far), so a small cabinet cannot first inflate and be refused later.
    fn decode_folder(
        &self,
        index: usize,
        need: usize,
        limits: &Limits,
        mut decode: impl FnMut(&[u8], u16, &mut Vec<u8>) -> Result<(), Error>,
    ) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let mut consumed: usize = 0;
        for block in self.blocks(index)? {
            if out.len() >= need {
                break;
            }
            let block = block?;
            consumed = consumed.saturating_add(block.payload.len().max(1));
            decode(block.payload, block.cb_uncomp, &mut out)?;
            if out.len() > limits.max_output {
                return Err(Error::LimitExceeded("folder output"));
            }
            if out.len() / consumed > limits.max_ratio {
                return Err(Error::LimitExceeded("compression ratio"));
            }
        }
        if out.len() < need {
            return Err(Error::Malformed(
                "folder decodes to fewer bytes than a member needs",
            ));
        }
        Ok(out)
    }
}

/// Iterator over one folder's CFDATA blocks; see [`Cabinet::blocks`].
#[derive(Debug, Clone)]
pub struct Blocks<'a> {
    data: &'a [u8],
    at: usize,
    remaining: u16,
    data_reserve: usize,
    failed: bool,
}

impl<'a> Blocks<'a> {
    fn read(&mut self) -> Result<Block<'a>, Error> {
        let at = self.at;
        let csum = le32(self.data, at).ok_or(Error::Malformed("truncated in a CFDATA header"))?;
        let (cb_data, cb_uncomp, body) = block_header(self.data, at, self.data_reserve)?;
        let end = body
            .checked_add(usize::from(cb_data))
            .filter(|&e| e <= self.data.len())
            .ok_or(Error::Malformed(
                "CFDATA.cbData runs past the end of the cabinet",
            ))?;
        let payload = &self.data[body..end];
        let reserve = &self.data[at + DATA_LEN..body];
        if csum != 0 {
            if self.data_reserve != 0 {
                // cabread: the page gives two readings of the checksummed range when a reserve exists.
                return Err(Error::Unsupported(
                    "CFDATA has a checksum and a per-block reserve",
                ));
            }
            // cabread: csum covers the payload, then the cbData and cbUncomp bytes, seeded by the payload's.
            let sizes = &self.data[at + 4..at + 8];
            if checksum(sizes, checksum(payload, 0)) != csum {
                return Err(Error::Checksum);
            }
        }
        self.at = end;
        Ok(Block {
            cb_uncomp,
            payload,
            reserve,
        })
    }
}

impl<'a> Iterator for Blocks<'a> {
    type Item = Result<Block<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let r = self.read();
        if r.is_err() {
            self.failed = true;
        }
        Some(r)
    }
}

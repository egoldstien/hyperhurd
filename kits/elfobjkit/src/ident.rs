//! The 16-byte `e_ident` (E7, E8).

use crate::error::{Error, Violation};

/// Size of `e_ident`.
pub const EI_NIDENT: usize = 16;
/// The first four bytes of every ELF file.
pub const MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// `EI_CLASS`: the width of addresses and offsets in the container's structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// `ELFCLASS32` (1).
    Elf32,
    /// `ELFCLASS64` (2).
    Elf64,
}

/// `EI_DATA`: the byte order of every multi-byte field in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Data {
    /// `ELFDATA2LSB` (1).
    Lsb,
    /// `ELFDATA2MSB` (2).
    Msb,
}

/// A parsed `e_ident`. `version`, `osabi`, `abi_version` and `pad` are kept raw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ident {
    /// The file class, from byte 4 and from nothing else (never from `e_machine`).
    pub class: Class,
    /// The byte order, from byte 5.
    pub data: Data,
    /// `EI_VERSION`, byte 6.
    pub version: u8,
    /// `EI_OSABI`, byte 7.
    pub osabi: u8,
    /// `EI_ABIVERSION`, byte 8.
    pub abi_version: u8,
    /// Bytes 9 to 15, reserved zero.
    pub pad: [u8; 7],
}

impl Ident {
    /// Reads the identification from the start of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::NotElf`] when the bytes present are not the magic, [`Error::Truncated`] when the magic matches but fewer
    /// than 16 bytes exist, [`Error::BadClass`] and [`Error::BadData`] for values other than 1 and 2.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let n = bytes.len().min(MAGIC.len());
        if bytes[..n] != MAGIC[..n] {
            return Err(Error::NotElf);
        }
        let Some(id) = bytes.first_chunk::<EI_NIDENT>() else {
            return Err(Error::Truncated {
                need: EI_NIDENT as u64,
                have: bytes.len() as u64,
            });
        };
        let class = match id[4] {
            1 => Class::Elf32,
            2 => Class::Elf64,
            other => return Err(Error::BadClass(other)),
        };
        let data = match id[5] {
            1 => Data::Lsb,
            2 => Data::Msb,
            other => return Err(Error::BadData(other)),
        };
        let mut pad = [0u8; 7];
        pad.copy_from_slice(&id[9..16]);
        Ok(Self {
            class,
            data,
            version: id[6],
            osabi: id[7],
            abi_version: id[8],
            pad,
        })
    }

    /// The rules of E7 this identification does not follow.
    #[must_use]
    pub fn violations(&self) -> Vec<Violation> {
        let mut v = Vec::new();
        if self.version != 1 {
            v.push(Violation::IdentVersion(self.version));
        }
        if self.pad.iter().any(|&b| b != 0) {
            v.push(Violation::IdentPadNonZero);
        }
        v
    }
}

/// The name of an `EI_OSABI` value in the gABI table (E7), if it has one. 64 to 255 are architecture-specific and have
/// no name here.
#[must_use]
pub const fn osabi_name(osabi: u8) -> Option<&'static str> {
    Some(match osabi {
        0 => "NONE",
        1 => "HPUX",
        2 => "NETBSD",
        3 => "GNU",
        6 => "SOLARIS",
        7 => "AIX",
        8 => "IRIX",
        9 => "FREEBSD",
        10 => "TRU64",
        11 => "MODESTO",
        12 => "OPENBSD",
        13 => "OPENVMS",
        14 => "NSK",
        15 => "AROS",
        16 => "FENIXOS",
        17 => "CLOUDABI",
        18 => "OPENVOS",
        _ => return None,
    })
}

/// Whether `osabi` is in the architecture-specific range 64 to 255 (E7).
#[must_use]
pub const fn osabi_is_arch_specific(osabi: u8) -> bool {
    osabi >= 64
}

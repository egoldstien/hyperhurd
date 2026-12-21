//! The legacy U-Boot image header (`uImage`): 64 bytes, every number big-endian, followed by
//! `ih_size` bytes of data.
//!
//! Layout and code tables were re-read from U-Boot `include/image.h` at tag v2025.10 (see
//! `docs/sources.md`). The code tables are append-only upstream, so a code this crate does not name
//! is reported as the number, never as an error.

use crate::Error;
use crate::bytes::{Endian, slice, u8_at, u32_e};
use crate::crc32::{Crc32, crc32};
use crate::payload::Compression;

/// `IH_MAGIC`.
pub const UIMAGE_MAGIC: u32 = 0x2705_1956;
/// Size of the header in bytes.
pub const UIMAGE_HEADER_LEN: usize = 64;
/// `IH_NMLEN`: the size of the name field.
pub const UIMAGE_NAME_LEN: usize = 32;

/// `IH_OS_*` codes, in the numeric order of the header's enum.
const OS: &[(u8, &str)] = &[
    (0, "invalid"),
    (1, "openbsd"),
    (2, "netbsd"),
    (3, "freebsd"),
    (4, "4.4bsd"),
    (5, "linux"),
    (6, "svr4"),
    (7, "esix"),
    (8, "solaris"),
    (9, "irix"),
    (10, "sco"),
    (11, "dell"),
    (12, "ncr"),
    (13, "lynxos"),
    (14, "vxworks"),
    (15, "psos"),
    (16, "qnx"),
    (17, "u-boot"),
    (18, "rtems"),
    (19, "artos"),
    (20, "unity"),
    (21, "integrity"),
    (22, "ose"),
    (23, "plan9"),
    (24, "openrtos"),
    (25, "arm-trusted-firmware"),
    (26, "tee"),
    (27, "opensbi"),
    (28, "efi"),
    (29, "elf"),
];

/// `IH_ARCH_*` codes.
const ARCH: &[(u8, &str)] = &[
    (0, "invalid"),
    (1, "alpha"),
    (2, "arm"),
    (3, "i386"),
    (4, "ia64"),
    (5, "mips"),
    (6, "mips64"),
    (7, "ppc"),
    (8, "s390"),
    (9, "sh"),
    (10, "sparc"),
    (11, "sparc64"),
    (12, "m68k"),
    (13, "nios"),
    (14, "microblaze"),
    (15, "nios2"),
    (16, "blackfin"),
    (17, "avr32"),
    (18, "st200"),
    (19, "sandbox"),
    (20, "nds32"),
    (21, "openrisc"),
    (22, "arm64"),
    (23, "arc"),
    (24, "x86_64"),
    (25, "xtensa"),
    (26, "riscv"),
];

/// `IH_TYPE_*` codes.
const TYPE: &[(u8, &str)] = &[
    (0, "invalid"),
    (1, "standalone"),
    (2, "kernel"),
    (3, "ramdisk"),
    (4, "multi"),
    (5, "firmware"),
    (6, "script"),
    (7, "filesystem"),
    (8, "flat_dt"),
    (9, "kwbimage"),
    (10, "imximage"),
    (11, "ublimage"),
    (12, "omapimage"),
    (13, "aisimage"),
    (14, "kernel_noload"),
    (15, "pblimage"),
    (16, "mxsimage"),
    (17, "gpimage"),
    (18, "atmelimage"),
    (19, "socfpgaimage"),
    (20, "x86_setup"),
    (21, "lpc32xximage"),
    (22, "loadable"),
    (23, "rkimage"),
    (24, "rksd"),
    (25, "rkspi"),
    (26, "zynqimage"),
    (27, "zynqmpimage"),
    (28, "zynqmpbif"),
    (29, "fpga"),
    (30, "vybridimage"),
    (31, "tee"),
    (32, "firmware_ivt"),
    (33, "pmmc"),
    (34, "stm32image"),
    (35, "socfpgaimage_v1"),
    (36, "mtkimage"),
    (37, "imx8mimage"),
    (38, "imx8image"),
    (39, "copro"),
    (40, "sunxi_egon"),
    (41, "sunxi_toc0"),
    (42, "fdt_legacy"),
    (43, "renesas_spkg"),
    (44, "starfive_spl"),
    (45, "tfa_bl31"),
    (46, "stm32image_v2"),
    (47, "amlimage"),
];

/// `IH_COMP_*` codes.
const COMP: &[(u8, &str)] = &[
    (0, "none"),
    (1, "gzip"),
    (2, "bzip2"),
    (3, "lzma"),
    (4, "lzo"),
    (5, "lz4"),
    (6, "zstd"),
];

fn lookup(table: &'static [(u8, &'static str)], code: u8) -> Option<&'static str> {
    table.iter().find(|&&(c, _)| c == code).map(|&(_, n)| n)
}

/// The name of an `ih_os` code, or `None` for a code this crate does not know.
#[must_use]
pub fn uimage_os_name(code: u8) -> Option<&'static str> {
    lookup(OS, code)
}

/// The name of an `ih_arch` code, or `None` for a code this crate does not know.
#[must_use]
pub fn uimage_arch_name(code: u8) -> Option<&'static str> {
    lookup(ARCH, code)
}

/// The name of an `ih_type` code, or `None` for a code this crate does not know.
#[must_use]
pub fn uimage_type_name(code: u8) -> Option<&'static str> {
    lookup(TYPE, code)
}

/// The name of an `ih_comp` code, or `None` for a code this crate does not know.
#[must_use]
pub fn uimage_comp_name(code: u8) -> Option<&'static str> {
    lookup(COMP, code)
}

/// The 64-byte legacy U-Boot image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UImageHeader {
    /// `ih_hcrc`: CRC-32 of the header with this field zeroed.
    pub header_crc: u32,
    /// `ih_time`: creation time, seconds since the Unix epoch.
    pub time: u32,
    /// `ih_size`: size in bytes of the data that follows the header.
    pub size: u32,
    /// `ih_load`: load address.
    pub load: u32,
    /// `ih_ep`: entry point address.
    pub entry: u32,
    /// `ih_dcrc`: CRC-32 of the data.
    pub data_crc: u32,
    /// `ih_os` code.
    pub os: u8,
    /// `ih_arch` code.
    pub arch: u8,
    /// `ih_type` code.
    pub image_type: u8,
    /// `ih_comp` code.
    pub comp: u8,
    /// `ih_name`, all 32 bytes as stored.
    pub name_raw: [u8; UIMAGE_NAME_LEN],
}

impl UImageHeader {
    /// Whether `d` starts with the legacy image magic (4 bytes, big-endian 0x27051956).
    #[must_use]
    pub fn is_present(d: &[u8]) -> bool {
        d.starts_with(&UIMAGE_MAGIC.to_be_bytes())
    }

    /// Parses the header at the start of `d`. The CRCs are not checked here; see
    /// [`header_crc_valid`](Self::header_crc_valid).
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] when the magic does not match, [`Error::Truncated`] when fewer than 64
    /// bytes are present.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        if !Self::is_present(d) {
            return Err(if d.len() < 4 {
                Error::Truncated
            } else {
                Error::BadMagic
            });
        }
        let h = slice(d, 0, UIMAGE_HEADER_LEN)?;
        let be = |off| u32_e(h, off, Endian::Big);
        let mut name_raw = [0u8; UIMAGE_NAME_LEN];
        name_raw.copy_from_slice(slice(h, 32, UIMAGE_NAME_LEN)?);
        Ok(Self {
            header_crc: be(4)?,
            time: be(8)?,
            size: be(12)?,
            load: be(16)?,
            entry: be(20)?,
            data_crc: be(24)?,
            os: u8_at(h, 28)?,
            arch: u8_at(h, 29)?,
            image_type: u8_at(h, 30)?,
            comp: u8_at(h, 31)?,
            name_raw,
        })
    }

    /// The image name: `ih_name` up to the first zero byte (or all 32 bytes when there is none).
    #[must_use]
    pub fn name(&self) -> &[u8] {
        let n = self
            .name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(UIMAGE_NAME_LEN);
        &self.name_raw[..n]
    }

    /// The OS name, when the code is one this crate knows.
    #[must_use]
    pub fn os_name(&self) -> Option<&'static str> {
        uimage_os_name(self.os)
    }

    /// The architecture name, when the code is one this crate knows.
    #[must_use]
    pub fn arch_name(&self) -> Option<&'static str> {
        uimage_arch_name(self.arch)
    }

    /// The image type name, when the code is one this crate knows.
    #[must_use]
    pub fn type_name(&self) -> Option<&'static str> {
        uimage_type_name(self.image_type)
    }

    /// The compression name, when the code is one this crate knows.
    #[must_use]
    pub fn comp_name(&self) -> Option<&'static str> {
        uimage_comp_name(self.comp)
    }

    /// The payload compression as this crate's [`Compression`], `None` for "none" and unknown codes.
    #[must_use]
    pub fn compression(&self) -> Option<Compression> {
        match self.comp {
            1 => Some(Compression::Gzip),
            2 => Some(Compression::Bzip2),
            3 => Some(Compression::Lzma),
            4 => Some(Compression::Lzo),
            5 => Some(Compression::Lz4),
            6 => Some(Compression::Zstd),
            _ => None,
        }
    }

    /// The data that follows the header, `ih_size` bytes of `d` (the same slice that was parsed).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `ih_size` runs past the end of `d`.
    pub fn data<'a>(&self, d: &'a [u8]) -> Result<&'a [u8], Error> {
        let len = usize::try_from(self.size).map_err(|_| Error::OutOfRange)?;
        slice(d, UIMAGE_HEADER_LEN, len).map_err(|_| Error::OutOfRange)
    }

    /// Whether `ih_hcrc` equals the CRC-32 of the 64 header bytes with the `ih_hcrc` field zeroed.
    /// `false` when `d` holds fewer than 64 bytes.
    #[must_use]
    pub fn header_crc_valid(&self, d: &[u8]) -> bool {
        let Ok(h) = slice(d, 0, UIMAGE_HEADER_LEN) else {
            return false;
        };
        let mut c = Crc32::new();
        c.update(&h[..4]);
        c.update(&[0; 4]);
        c.update(&h[8..]);
        c.finish() == self.header_crc
    }

    /// Whether `ih_dcrc` equals the CRC-32 of the data. `false` when the data is not all present.
    #[must_use]
    pub fn data_crc_valid(&self, d: &[u8]) -> bool {
        self.data(d).is_ok_and(|x| crc32(x) == self.data_crc)
    }
}

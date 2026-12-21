use crate::Error;
use crate::bytes::{slice, u8_at, u16_le, u32_le, u64_le};
use crate::payload::{Compression, Payload, PayloadFormat, SIZE_TRAILER, sniff_payload};

#[allow(clippy::struct_excessive_bools)] // one bool per documented flag bit
/// The decoded `loadflags` byte (offset 0x211).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadFlags {
    /// The raw byte.
    pub raw: u8,
    /// Bit 0: the protected-mode code loads at 0x100000 rather than 0x10000.
    pub loaded_high: bool,
    /// Bit 1: KASLR status, set by the kernel itself.
    pub kaslr: bool,
    /// Bit 5: early messages are suppressed.
    pub quiet: bool,
    /// Bit 6: obsolete.
    pub keep_segments: bool,
    /// Bit 7: the heap pointer is valid.
    pub can_use_heap: bool,
}

#[allow(clippy::struct_excessive_bools)] // one bool per documented flag bit
/// The decoded `xloadflags` word (offset 0x236, protocol 2.12 and later).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct XLoadFlags {
    /// The raw word.
    pub raw: u16,
    /// Bit 0: the kernel has a 64-bit entry point at 0x200.
    pub kernel_64: bool,
    /// Bit 1: the kernel and its structures can be loaded above 4 GiB.
    pub can_be_loaded_above_4g: bool,
    /// Bit 2: a 32-bit EFI handover entry exists.
    pub efi_handover_32: bool,
    /// Bit 3: a 64-bit EFI handover entry exists.
    pub efi_handover_64: bool,
    /// Bit 4: kexec of EFI is supported.
    pub efi_kexec: bool,
}

/// The x86 real-mode setup header of a `bzImage`/`zImage`, with every field that a given boot protocol
/// version did not yet have left as `None` (`Documentation/arch/x86/boot`, version 2.15 and earlier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct X86Setup<'a> {
    /// Boot protocol version, `(major << 8) + minor` (0x020f is 2.15).
    pub protocol: u16,
    /// `setup_sects` exactly as stored (0 means 4).
    pub setup_sects_raw: u8,
    /// `syssize`, the protected-mode size in 16-byte paragraphs (protocol 2.04 and later).
    pub syssize: Option<u32>,
    /// `type_of_loader` as stored.
    pub type_of_loader: u8,
    /// `ext_loader_ver` as stored (2.02 and later).
    pub ext_loader_ver: Option<u8>,
    /// `ext_loader_type` as stored (2.02 and later); only meaningful when `type_of_loader` is 0xE.
    pub ext_loader_type: Option<u8>,
    /// Decoded `loadflags`.
    pub loadflags: LoadFlags,
    /// `code32_start`.
    pub code32_start: u32,
    /// `kernel_alignment` (2.05 and later).
    pub kernel_alignment: Option<u32>,
    /// `relocatable_kernel` (2.05 and later).
    pub relocatable: Option<bool>,
    /// `min_alignment`, a power of two exponent (2.10 and later).
    pub min_alignment: Option<u8>,
    /// Decoded `xloadflags` (2.12 and later).
    pub xloadflags: Option<XLoadFlags>,
    /// `cmdline_size`, the longest command line (2.06 and later).
    pub cmdline_size: Option<u32>,
    /// `hardware_subarch` (2.07 and later).
    pub hardware_subarch: Option<u32>,
    /// `pref_address` (2.10 and later).
    pub pref_address: Option<u64>,
    /// `init_size` (2.10 and later).
    pub init_size: Option<u32>,
    /// `handover_offset` (2.11 and later).
    pub handover_offset: Option<u32>,
    /// `kernel_info_offset` (2.15 and later).
    pub kernel_info_offset: Option<u32>,
    /// `payload_offset` as stored (2.08 and later).
    pub payload_offset: Option<u32>,
    /// `payload_length` as stored (2.08 and later).
    pub payload_length: Option<u32>,
    /// The NUL-terminated version string, without the NUL, when the header points at one the
    /// documentation allows (2.00 and later).
    pub version_string: Option<&'a [u8]>,
}

/// The longest version string looked for, a cap on the scan for its NUL.
const VERSION_CAP: usize = 512;

impl<'a> X86Setup<'a> {
    /// True when `0xAA55` is at 0x1FE and `HdrS` at 0x202: the signature of protocol 2.00 and later.
    #[must_use]
    pub fn is_present(d: &[u8]) -> bool {
        matches!(u16_le(d, 0x1fe), Ok(0xaa55)) && matches!(slice(d, 0x202, 4), Ok(b"HdrS"))
    }

    /// Reads the setup header, gating every field on the protocol version.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] without the signature, [`Error::Truncated`] when the slice ends before a field
    /// the declared protocol version requires.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        if !Self::is_present(d) {
            return Err(Error::BadMagic);
        }
        let protocol = u16_le(d, 0x206)?;
        let at_least = |v: u16| protocol >= v;
        let setup_sects_raw = u8_at(d, 0x1f1)?;
        let lf = u8_at(d, 0x211)?;
        let xlf = if at_least(0x20c) {
            Some(u16_le(d, 0x236)?)
        } else {
            None
        };
        let mut out = Self {
            protocol,
            setup_sects_raw,
            syssize: if at_least(0x204) {
                Some(u32_le(d, 0x1f4)?)
            } else {
                None
            },
            type_of_loader: u8_at(d, 0x210)?,
            ext_loader_ver: None,
            ext_loader_type: None,
            loadflags: LoadFlags {
                raw: lf,
                loaded_high: lf & 1 != 0,
                kaslr: lf & 2 != 0,
                quiet: lf & 0x20 != 0,
                keep_segments: lf & 0x40 != 0,
                can_use_heap: lf & 0x80 != 0,
            },
            code32_start: u32_le(d, 0x214)?,
            kernel_alignment: None,
            relocatable: None,
            min_alignment: None,
            xloadflags: xlf.map(|raw| XLoadFlags {
                raw,
                kernel_64: raw & 1 != 0,
                can_be_loaded_above_4g: raw & 2 != 0,
                efi_handover_32: raw & 4 != 0,
                efi_handover_64: raw & 8 != 0,
                efi_kexec: raw & 0x10 != 0,
            }),
            cmdline_size: None,
            hardware_subarch: None,
            pref_address: None,
            init_size: None,
            handover_offset: None,
            kernel_info_offset: None,
            payload_offset: None,
            payload_length: None,
            version_string: None,
        };
        if at_least(0x202) {
            out.ext_loader_ver = Some(u8_at(d, 0x226)?);
            out.ext_loader_type = Some(u8_at(d, 0x227)?);
        }
        if at_least(0x205) {
            out.kernel_alignment = Some(u32_le(d, 0x230)?);
            out.relocatable = Some(u8_at(d, 0x234)? != 0);
        }
        if at_least(0x20a) {
            out.min_alignment = Some(u8_at(d, 0x235)?);
            out.pref_address = Some(u64_le(d, 0x258)?);
            out.init_size = Some(u32_le(d, 0x260)?);
        }
        if at_least(0x206) {
            out.cmdline_size = Some(u32_le(d, 0x238)?);
        }
        if at_least(0x207) {
            out.hardware_subarch = Some(u32_le(d, 0x23c)?);
        }
        if at_least(0x208) {
            out.payload_offset = Some(u32_le(d, 0x248)?);
            out.payload_length = Some(u32_le(d, 0x24c)?);
        }
        if at_least(0x20b) {
            out.handover_offset = Some(u32_le(d, 0x264)?);
        }
        if at_least(0x20f) {
            out.kernel_info_offset = Some(u32_le(d, 0x268)?);
        }
        out.version_string = out.read_version_string(d);
        Ok(out)
    }

    /// The setup size in 512-byte sectors: `setup_sects`, or 4 when the field is 0.
    #[must_use]
    pub fn setup_sects(&self) -> u32 {
        if self.setup_sects_raw == 0 {
            4
        } else {
            u32::from(self.setup_sects_raw)
        }
    }

    /// File offset of the protected-mode code: `(setup_sects + 1) * 512`.
    #[must_use]
    pub fn protected_mode_offset(&self) -> usize {
        (self.setup_sects() as usize + 1) * 512
    }

    /// The version string under the documented rule: the pointer at 0x20E is non-zero and below
    /// `0x200 * setup_sects`, and the string is at file offset `0x200 + pointer`.
    fn read_version_string(&self, d: &'a [u8]) -> Option<&'a [u8]> {
        let ptr = usize::from(u16_le(d, 0x20e).ok()?);
        if ptr == 0 || ptr >= 0x200 * self.setup_sects() as usize {
            return None;
        }
        let start = 0x200 + ptr;
        let tail = d.get(start..)?;
        let window = tail.get(..tail.len().min(VERSION_CAP))?;
        let end = window.iter().position(|&b| b == 0)?;
        window.get(..end)
    }

    /// Locates the payload (protocol 2.08 and later, non-zero offset) and names its format.
    ///
    /// The payload starts `payload_offset` bytes after the protected-mode code. For every compression but gzip the
    /// kernel build appends the uncompressed size as four bytes, which `payload_length` counts; the returned range
    /// is the stream alone and [`Payload::size_trailer`] reads the size.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when the range does not lie inside `d`.
    pub fn payload(&self, d: &[u8]) -> Result<Option<Payload>, Error> {
        let (Some(off), Some(len)) = (self.payload_offset, self.payload_length) else {
            return Ok(None);
        };
        if off == 0 {
            return Ok(None);
        }
        let off = usize::try_from(off).map_err(|_| Error::OutOfRange)?;
        let length = usize::try_from(len).map_err(|_| Error::OutOfRange)?;
        let offset = self
            .protected_mode_offset()
            .checked_add(off)
            .ok_or(Error::OutOfRange)?;
        let bytes = slice(d, offset, length).map_err(|_| Error::OutOfRange)?;
        let format = sniff_payload(bytes);
        // `bzip2_with_size`, `lzma_with_size`, `xzkern_with_size`, `lzo_with_size`, `lz4_with_size` and
        // `zstd22_with_size` in `arch/x86/boot/compressed/Makefile` (v6.12); gzip ends in its own size.
        let length = match format {
            PayloadFormat::Compressed(c) if c != Compression::Gzip && length > SIZE_TRAILER => {
                length - SIZE_TRAILER
            }
            _ => length,
        };
        Ok(Some(Payload {
            offset,
            length,
            format,
        }))
    }
}

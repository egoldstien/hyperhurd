use crate::Error;
use crate::arm::ArmZImage;
use crate::arm64::Arm64Header;
use crate::bytes::Endian;
use crate::elf::ElfHeader;
use crate::fdt::{Fdt, FdtHeader};
use crate::fit::Fit;
use crate::payload::{Compression, Payload, PayloadFormat, sniff_payload, sniff_wrapper};
use crate::pe::PeHeader;
use crate::pe_image::PeImage;
use crate::riscv::RiscvHeader;
use crate::uimage::UImageHeader;
use crate::uki::Uki;
use crate::x86::X86Setup;
use crate::zboot::ZbootHeader;

/// What kind of kernel image a byte slice is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// An x86 `bzImage` or `zImage` (real-mode setup header), with or without an EFI stub.
    X86Boot,
    /// An arm64 `Image`, with or without an EFI stub.
    Arm64Image,
    /// A RISC-V `Image`, with or without an EFI stub.
    RiscvImage,
    /// A 32-bit ARM `zImage`, with or without an EFI stub.
    ArmZImage,
    /// An EFI zboot image: an EFI application that carries a compressed kernel.
    Zboot,
    /// A flattened devicetree blob that is not a FIT.
    Fdt,
    /// A flattened image tree: a devicetree with `/images` and `/configurations`.
    Fit,
    /// An ELF file, normally the uncompressed `vmlinux`.
    Elf,
    /// A PE/COFF image that is not one of the kernel kinds above (an EFI application, a unified kernel image).
    Pe,
    /// A file that starts with a compression stream (`Image.gz`).
    Compressed(Compression),
    /// A legacy U-Boot `uImage` (magic 0x27051956).
    UImage,
    /// A unified kernel image: a PE image with a `.linux` section.
    Uki,
    /// Nothing known matched.
    Unknown,
}

/// An instruction set architecture, as far as the image says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Arch {
    /// x86, 32 or 64-bit (see `Report::bits`).
    X86,
    /// 32-bit ARM.
    Arm,
    /// 64-bit ARM.
    Arm64,
    /// RISC-V.
    RiscV,
    /// `LoongArch`.
    LoongArch,
    /// A machine value this crate does not name; the number is the ELF `e_machine` or the PE machine.
    Other(u16),
}

/// The answer `file(1)` would give for a kernel image, as data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report<'a> {
    /// What the image is.
    pub kind: Kind,
    /// Architecture, when the image says.
    pub arch: Option<Arch>,
    /// 32 or 64, when the image says.
    pub bits: Option<u8>,
    /// Byte order, when the image says.
    pub endian: Option<Endian>,
    /// The x86 setup header.
    pub x86: Option<X86Setup<'a>>,
    /// The arm64 header.
    pub arm64: Option<Arm64Header>,
    /// The RISC-V header.
    pub riscv: Option<RiscvHeader>,
    /// The 32-bit ARM `zImage` header words.
    pub arm_zimage: Option<ArmZImage>,
    /// The devicetree header (for a plain devicetree and for a FIT).
    pub fdt: Option<FdtHeader>,
    /// The ELF header.
    pub elf: Option<ElfHeader>,
    /// The PE header, when the image carries an EFI stub or is a PE image.
    pub efi_stub: Option<PeHeader>,
    /// The located compressed payload (x86 and zboot).
    pub payload: Option<Payload>,
    /// The legacy U-Boot image header.
    pub uimage: Option<UImageHeader>,
    /// The EFI zboot header.
    pub zboot: Option<ZbootHeader<'a>>,
    /// The first error met while reading a header whose signature matched, if any. The report holds
    /// everything read before it.
    pub issue: Option<Error>,
}

impl Report<'_> {
    const fn empty(kind: Kind) -> Self {
        Self {
            kind,
            arch: None,
            bits: None,
            endian: None,
            x86: None,
            arm64: None,
            riscv: None,
            arm_zimage: None,
            fdt: None,
            elf: None,
            efi_stub: None,
            payload: None,
            uimage: None,
            zboot: None,
            issue: None,
        }
    }
}

fn arch_of_elf(machine: u16) -> Arch {
    match machine {
        3 | 62 => Arch::X86,
        40 => Arch::Arm,
        183 => Arch::Arm64,
        243 => Arch::RiscV,
        258 => Arch::LoongArch,
        other => Arch::Other(other),
    }
}

/// Returns the architecture and bit width a PE machine value names.
fn arch_of_pe(machine: u16) -> (Arch, Option<u8>) {
    match machine {
        0x14c => (Arch::X86, Some(32)),
        0x8664 => (Arch::X86, Some(64)),
        0x1c0 | 0x1c2 | 0x1c4 => (Arch::Arm, Some(32)),
        0xaa64 => (Arch::Arm64, Some(64)),
        0x5064 => (Arch::RiscV, Some(64)),
        0x6264 => (Arch::LoongArch, Some(64)),
        other => (Arch::Other(other), None),
    }
}

/// Identifies a kernel image from its bytes.
///
/// The probes run in a fixed order: the x86 setup signature (so a `bzImage` whose first bytes are an
/// EFI stub's `MZ` is still an x86 kernel), the arm64 magic, the RISC-V magic, an ELF header, the
/// devicetree magic (a FIT is a devicetree with `/images` and `/configurations`), a bare PE image, then a
/// compressed wrapper. The 32-bit ARM `zImage` magic at 0x24 is probed after the signatures at offset 0 and
/// before a bare PE image, so an EFI-stub `zImage` is a `zImage`. Anything else is [`Kind::Unknown`]. A signature that matches but whose header
/// is cut short still gives that kind, with the reason in [`Report::issue`].
#[must_use]
pub fn identify(d: &[u8]) -> Report<'_> {
    let pe = PeHeader::parse(d).ok();
    if X86Setup::is_present(d) {
        return x86_report(d, pe);
    }
    if let Ok(h) = Arm64Header::parse(d) {
        return arm64_report(h, pe);
    }
    if let Ok(h) = RiscvHeader::parse(d) {
        return riscv_report(h, pe);
    }
    if ZbootHeader::is_present(d) {
        return zboot_report(d, pe);
    }
    if d.starts_with(b"\x7fELF") {
        return elf_report(d);
    }
    if d.starts_with(&FdtHeader::MAGIC.to_be_bytes()) {
        return fdt_report(d);
    }
    if UImageHeader::is_present(d) {
        return uimage_report(d);
    }
    if ArmZImage::is_present(d) {
        return arm_zimage_report(d, pe);
    }
    if let Some(p) = pe {
        let mut r = Report::empty(Kind::Pe);
        apply_pe(&mut r, p);
        if PeImage::parse(d).is_ok_and(|i| i.section(b".linux").is_some()) {
            r.kind = Kind::Uki;
            if let Err(e) = Uki::parse(d) {
                r.issue = Some(e);
            }
        }
        return r;
    }
    match sniff_wrapper(d) {
        Some(c) => Report::empty(Kind::Compressed(c)),
        None => Report::empty(Kind::Unknown),
    }
}

fn apply_pe(r: &mut Report<'_>, p: PeHeader) {
    let (arch, bits) = arch_of_pe(p.machine);
    r.efi_stub = Some(p);
    r.arch = Some(arch);
    r.bits = bits;
    r.endian = Some(Endian::Little);
}

fn x86_report(d: &[u8], pe: Option<PeHeader>) -> Report<'_> {
    let mut r = Report::empty(Kind::X86Boot);
    r.arch = Some(Arch::X86);
    r.endian = Some(Endian::Little);
    if let Some(p) = pe {
        apply_pe(&mut r, p);
    }
    match X86Setup::parse(d) {
        Ok(s) => {
            if let Some(x) = s.xloadflags {
                r.bits = Some(if x.kernel_64 { 64 } else { 32 });
            }
            match s.payload(d) {
                Ok(p) => r.payload = p,
                Err(e) => r.issue = Some(e),
            }
            r.x86 = Some(s);
        }
        Err(e) => r.issue = Some(e),
    }
    r
}

fn arm64_report(h: Arm64Header, pe: Option<PeHeader>) -> Report<'static> {
    let mut r = Report::empty(Kind::Arm64Image);
    if let Some(p) = pe {
        apply_pe(&mut r, p);
    }
    r.arch = Some(Arch::Arm64);
    r.bits = Some(64);
    r.endian = Some(if h.big_endian {
        Endian::Big
    } else {
        Endian::Little
    });
    r.arm64 = Some(h);
    r
}

fn zboot_report(d: &[u8], pe: Option<PeHeader>) -> Report<'_> {
    let mut r = Report::empty(Kind::Zboot);
    match pe {
        Some(p) => apply_pe(&mut r, p),
        None => r.issue = PeHeader::parse(d).err(),
    }
    match ZbootHeader::parse(d) {
        Ok(h) => {
            match h.payload(d) {
                Ok(bytes) => {
                    r.payload = Some(Payload {
                        offset: usize::try_from(h.payload_offset).unwrap_or(usize::MAX),
                        length: bytes.len(),
                        format: h
                            .compression()
                            .map_or_else(|| sniff_payload(bytes), PayloadFormat::Compressed),
                    });
                }
                Err(e) => r.issue = Some(e),
            }
            r.zboot = Some(h);
        }
        Err(e) => r.issue = Some(e),
    }
    r
}

fn riscv_report(h: RiscvHeader, pe: Option<PeHeader>) -> Report<'static> {
    let mut r = Report::empty(Kind::RiscvImage);
    if let Some(p) = pe {
        apply_pe(&mut r, p);
    }
    r.arch = Some(Arch::RiscV);
    r.endian = Some(if h.big_endian {
        Endian::Big
    } else {
        Endian::Little
    });
    r.riscv = Some(h);
    r
}

fn arm_zimage_report(d: &[u8], pe: Option<PeHeader>) -> Report<'static> {
    let mut r = Report::empty(Kind::ArmZImage);
    if let Some(p) = pe {
        apply_pe(&mut r, p);
    }
    r.arch = Some(Arch::Arm);
    r.bits = Some(32);
    match ArmZImage::parse(d) {
        Ok(h) => {
            r.endian = Some(h.endian);
            r.arm_zimage = Some(h);
        }
        Err(e) => r.issue = Some(e),
    }
    r
}

fn fdt_report(d: &[u8]) -> Report<'_> {
    let mut r = Report::empty(Kind::Fdt);
    match Fdt::parse(d) {
        Ok(f) => {
            r.fdt = Some(*f.header());
            match Fit::parse(d) {
                Ok(_) => r.kind = Kind::Fit,
                // A devicetree with no `/images` or `/configurations` is a plain one, not a damaged FIT.
                Err(Error::Missing) => {}
                Err(e) => r.issue = Some(e),
            }
        }
        Err(e) => {
            r.fdt = FdtHeader::parse(d).ok();
            r.issue = Some(e);
        }
    }
    r
}

fn elf_report(d: &[u8]) -> Report<'_> {
    let mut r = Report::empty(Kind::Elf);
    match ElfHeader::parse(d) {
        Ok(h) => {
            r.arch = Some(arch_of_elf(h.machine));
            r.bits = Some(h.bits);
            r.endian = Some(h.endian);
            r.elf = Some(h);
        }
        Err(e) => r.issue = Some(e),
    }
    r
}

fn uimage_report(d: &[u8]) -> Report<'_> {
    let mut r = Report::empty(Kind::UImage);
    match UImageHeader::parse(d) {
        Ok(h) => {
            let (arch, bits) = match h.arch {
                2 => (Some(Arch::Arm), Some(32)),
                3 => (Some(Arch::X86), Some(32)),
                22 => (Some(Arch::Arm64), Some(64)),
                24 => (Some(Arch::X86), Some(64)),
                26 => (Some(Arch::RiscV), None),
                _ => (None, None),
            };
            r.arch = arch;
            r.bits = bits;
            r.uimage = Some(h);
        }
        Err(e) => r.issue = Some(e),
    }
    r
}

//! `vmlinux.base`: the virtual address a kernel is linked at, and where that is known, the physical address
//! it is loaded at. The difference is the virtual-to-physical delta of the kernel text mapping.
//!
//! These are link-time addresses: a kernel with KASLR runs somewhere else. Every answer names the route it
//! came by ([`BaseMethod`]), because only an ELF program header states it; the other routes combine a header
//! field with a documented constant, or search. The constants were read at the tags listed in
//! `docs/sources.md`, "Link base constants".

use crate::{Arch, Kallsyms, Mapping, Vmlinux, X86Setup};

/// `__START_KERNEL_map` of x86-64 (`arch/x86/include/asm/page_64_types.h`).
const X86_64_KERNEL_MAP: u64 = 0xffff_ffff_8000_0000;
/// The room of the x86-64 kernel text mapping with KASLR, 1 GiB; a preferred address is below it.
const X86_64_IMAGE_WINDOW: u64 = 0x4000_0000;
/// The default `CONFIG_PAGE_OFFSET` of 32-bit x86, where `__START_KERNEL_map` is `__PAGE_OFFSET`.
const I386_PAGE_OFFSET: u64 = 0xc000_0000;
/// The alignment a `_text` address found by the search must have. Every documented text base has it (arm's
/// `TEXT_OFFSET` of `0x8000` is the smallest).
const TEXT_ALIGN: u64 = 0x1000;

/// How a [`KernelBase`] was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BaseMethod {
    /// Read from the `PT_LOAD` program headers of an ELF `vmlinux`.
    ProgramHeaders,
    /// The x86 setup header's `pref_address` (`LOAD_PHYSICAL_ADDR`) added to the mapping constant.
    SetupHeader,
    /// The `_text` (or `_stext`) symbol of a `kallsyms` table found by search.
    SymbolText,
}

/// Where a kernel is linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KernelBase {
    /// The link-time virtual address of the kernel text.
    pub vaddr: u64,
    /// The physical address it is loaded at, when the image says. arm64 and arm vmlinux files state none.
    pub paddr: Option<u64>,
    /// 32 or 64.
    pub bits: u8,
    /// The route the answer came by.
    pub method: BaseMethod,
    /// True when the answer rests on a configuration option's default that the image does not state
    /// (`CONFIG_PAGE_OFFSET` of 32-bit x86).
    pub assumes_default: bool,
}

impl KernelBase {
    /// The virtual-to-physical delta of the text mapping, when both addresses are known.
    #[must_use]
    pub fn delta(&self) -> Option<u64> {
        self.paddr.map(|p| self.vaddr.wrapping_sub(p))
    }

    /// The link base the program headers state ([`Vmlinux::link_base`]). A `p_paddr` equal to `p_vaddr` says
    /// nothing about where the kernel is loaded and is left out, as on arm64 and arm.
    #[must_use]
    pub fn from_vmlinux(v: &Vmlinux<'_>) -> Option<Self> {
        let b = v.link_base()?;
        Some(Self {
            vaddr: b.vaddr,
            paddr: (b.paddr != b.vaddr).then_some(b.paddr),
            bits: v.header().bits,
            method: BaseMethod::ProgramHeaders,
            assumes_default: false,
        })
    }

    /// The link base of an x86 `bzImage` from `pref_address` (protocol 2.10) and `xloadflags` (2.12, which
    /// says whether the kernel is 64-bit). `None` when either is absent or the address does not fit the
    /// kernel mapping. A 32-bit kernel is taken to have the default `CONFIG_PAGE_OFFSET`, `0xC0000000`.
    #[must_use]
    pub fn from_x86_setup(s: &X86Setup<'_>) -> Option<Self> {
        let pref = s.pref_address.filter(|&p| p != 0)?;
        let is_64 = s.xloadflags?.kernel_64;
        let vaddr = if is_64 {
            (pref < X86_64_IMAGE_WINDOW).then(|| X86_64_KERNEL_MAP + pref)?
        } else {
            I386_PAGE_OFFSET
                .checked_add(pref)
                .filter(|&v| u32::try_from(v).is_ok())?
        };
        Some(Self {
            vaddr,
            paddr: Some(pref),
            bits: if is_64 { 64 } else { 32 },
            method: BaseMethod::SetupHeader,
            assumes_default: !is_64,
        })
    }

    /// The address of `_text` in a recovered table. `None` when the table's addresses are offsets into a raw
    /// image ([`Mapping::ImageRelative`]) or echo a base the caller gave ([`Mapping::CallerBase`]), or when
    /// the address is zero or not page-aligned.
    #[must_use]
    pub fn from_symbols(k: &Kallsyms<'_>) -> Option<Self> {
        let e = k.evidence();
        if !matches!(e.mapping, Mapping::Stored | Mapping::ElfSegments) {
            return None;
        }
        let vaddr = k
            .text_address()
            .filter(|&a| a != 0 && a % TEXT_ALIGN == 0)?;
        Some(Self {
            vaddr,
            paddr: None,
            // Not the table's pointer width, which a raw image does not always settle: a 64-bit kernel's text is
            // never below 4 GiB.
            bits: if u32::try_from(vaddr).is_ok() { 32 } else { 64 },
            method: BaseMethod::SymbolText,
            assumes_default: false,
        })
    }

    /// The link base of `image`: from the program headers of an ELF file, else from an x86 setup header, else
    /// by searching for a `kallsyms` table and its `_text`. `None` when none of the three says; see
    /// [`DEFAULT_BASES`] for what a default configuration would use.
    #[must_use]
    pub fn find(image: &[u8]) -> Option<Self> {
        if image.starts_with(b"\x7fELF") {
            return Vmlinux::parse(image)
                .ok()
                .and_then(|v| Self::from_vmlinux(&v));
        }
        if X86Setup::is_present(image) {
            return Self::from_x86_setup(&X86Setup::parse(image).ok()?);
        }
        Self::from_symbols(&Kallsyms::find(image).ok()?)
    }
}

/// The text base a default configuration of the kernel links at. A table of documented values to compare with,
/// not an answer about any one image: the image does not say its configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DefaultBase {
    /// The architecture.
    pub arch: Arch,
    /// 32 or 64.
    pub bits: u8,
    /// The link-time virtual address of `_text`.
    pub vaddr: u64,
    /// The first release with this value, `None` when no earlier bound was read.
    pub since: Option<(u8, u8)>,
    /// The last release with this value, `None` when it still holds at the newest tag read (v6.18).
    pub until: Option<(u8, u8)>,
}

const fn default_base(
    arch: Arch,
    bits: u8,
    vaddr: u64,
    since: Option<(u8, u8)>,
    until: Option<(u8, u8)>,
) -> DefaultBase {
    DefaultBase {
        arch,
        bits,
        vaddr,
        since,
        until,
    }
}

/// x86: `CONFIG_PHYSICAL_START` 0x1000000 (and `CONFIG_PAGE_OFFSET` 0xC0000000 for 32-bit), read at v6.12 and
/// v6.18. arm64: `KIMAGE_VADDR` with 48-bit virtual addresses and no KASAN, read at v5.4 to v6.18; it moved at
/// v5.17 and v6.5. arm: `PAGE_OFFSET` 0xC0000000 plus `TEXT_OFFSET` 0x8000, read at v6.12 and v6.18.
pub const DEFAULT_BASES: [DefaultBase; 6] = [
    default_base(Arch::X86, 64, 0xffff_ffff_8100_0000, None, None),
    default_base(Arch::X86, 32, 0xc100_0000, None, None),
    default_base(
        Arch::Arm64,
        64,
        0xffff_8000_1000_0000,
        Some((5, 4)),
        Some((5, 16)),
    ),
    default_base(
        Arch::Arm64,
        64,
        0xffff_8000_0800_0000,
        Some((5, 17)),
        Some((6, 4)),
    ),
    default_base(Arch::Arm64, 64, 0xffff_8000_8000_0000, Some((6, 5)), None),
    default_base(Arch::Arm, 32, 0xc000_8000, None, None),
];

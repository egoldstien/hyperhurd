#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

mod agree;
mod arm;
mod arm64;
mod base;
mod bytes;
mod crc32;
mod decompress;
mod elf;
mod error;
mod fdt;
mod fit;
mod gzip;
mod ident;
mod ikconfig;
mod kallsyms;
mod kernel_info;
mod ksymtab;
mod loader;
mod loongarch;
mod lz4;
mod lzma;
mod meta;
mod payload;
mod pe;
mod pe_image;
#[cfg(feature = "alloc")]
mod rebuild;
mod riscv;
mod scan;
mod sections;
mod uimage;
mod uki;
mod uts;
mod validate;
mod vmlinux;
mod x86;
mod x86_efi;
mod xz;
mod zboot;
mod zstd;

pub use agree::{Agreement, VersionAgreement, version_agreement};
pub use arm::{AppendedDtb, ArmEra, ArmZImage, arm_inflated_size};
pub use arm64::{Arm64Header, PageSize};
pub use base::{BaseMethod, DEFAULT_BASES, DefaultBase, KernelBase};
pub use bytes::Endian;
pub use crc32::{Crc32, crc32};
pub use decompress::{DecompressError, Decompressor, Output, PayloadError, decompress_into};
pub use elf::{ElfHeader, ElfType};
pub use error::Error;
pub use fdt::{
    Children, Event, Fdt, FdtHeader, MAX_DEPTH, MAX_PROPERTY_NAME, Node, Properties, Property,
    Reservation, Reservations, Walk,
};
pub use fit::{
    Configuration, Configurations, DigestAlgorithm, DigestProvider, Fit, FitImage, Hash, HashCheck,
    Hashes, ImageData, Images, NoDigests,
};
pub use gzip::{GzipHeader, GzipMember, GzipTrailer};
pub use ident::{Arch, Kind, Report, identify};
pub use ikconfig::{
    ConfigHeading, IkConfig, IkConfigError, MAX_IKCONFIG, MAX_XZ_STREAM, XzRange, XzRanges,
    config_heading, find_ikconfig, find_xz_streams,
};
pub use kallsyms::{
    AddressEncoding, Evidence, Kallsyms, KallsymsError, Layout, MAX_SYMBOLS, MIN_SYMBOLS, Mapping,
    Name, SeqsCheck, Symbol, TableOffsets,
};
pub use kernel_info::KernelInfo;
pub use ksymtab::{
    CrcState, EntryLayout, Export, KsymImage, Ksymtab, MAX_EXPORTS, MIN_RUN, Method, StringRun,
    StringRuns, Table, find_ksym_strings,
};
pub use loader::BootLoader;
pub use loongarch::LoongArchHeader;
pub use lz4::{Lz4FrameHeader, Lz4LegacyBlock, Lz4LegacyBlocks};
pub use lzma::LzmaHeader;
pub use meta::{Banner, Banners, MAX_BANNER, Preempt, find_banner, find_banners};
pub use payload::{Compression, Payload, PayloadFormat, sniff_payload, sniff_wrapper};
pub use pe::PeHeader;
pub use pe_image::{CompatEntries, CompatEntry, PeImage, PeSection};
#[cfg(feature = "alloc")]
pub use rebuild::{
    ElfModel, LoadSegment, MAX_LOAD_SEGMENTS, MAX_REBUILT, ModelSection, ModelSymbol, RebuildError,
    RebuildOptions, SectionUse, nm_symbol, rebuild_elf,
};
pub use riscv::RiscvHeader;
pub use scan::{Candidate, MAX_CANDIDATES, PayloadScan};
pub use sections::{
    ElfSymbol, MAX_NAME, MAX_SECTIONS, SHN_ABS, SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_NOBITS,
    SHT_NULL, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX, Section, Sections, SymbolTable,
};
pub use uimage::{
    UIMAGE_HEADER_LEN, UIMAGE_MAGIC, UIMAGE_NAME_LEN, UImageHeader, uimage_arch_name,
    uimage_comp_name, uimage_os_name, uimage_type_name,
};
pub use uki::{
    Addon, Bls, OsRelease, OsValue, Profile, ProfileMeta, Sbat, SectionKind, Text, Uki, UkiSection,
    UnameCheck, is_addon_file_name, is_uki, profile_selector,
};
pub use uts::{UTS_FIELD, UTS_NAME_LEN, UtsName, UtsNames, find_uts_name, find_uts_names};
pub use validate::{ImageClass, ValidateError, Validated, validate_payload};
pub use vmlinux::{
    KnownNote, LinkBase, MAX_NOTE_NAME, MAX_NOTE_SEGMENTS, MAX_NOTES, Note, Notes, PT_LOAD,
    PT_NOTE, Segment, Vmlinux,
};
pub use x86::{LoadFlags, X86Setup, XLoadFlags};
pub use x86_efi::EfiHandover;
pub use xz::{XzCheck, XzStream, XzStreamFooter, XzStreamHeader};
pub use zboot::ZbootHeader;
pub use zstd::{ZSTD_MAGIC, ZstdFrameHeader};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "vmlinuxkit");
    }
}

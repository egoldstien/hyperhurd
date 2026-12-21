//! EFI system partition well-known paths over a file system the caller supplies (UEFI 2.11 3.5.1.1, 13.3.1.3).
//!
//! The per-architecture names are a **summary-only** fact (`docs/sources.md`): re-read Table 3.2 verbatim, including
//! the case of `x64`, before trusting them. The partition itself is recognised by diskkit's GPT type GUID, not here.

/// Processor architectures with a removable-media boot file name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Architecture {
    /// IA32.
    Ia32,
    /// X64.
    X64,
    /// Itanium.
    Ia64,
    /// `AArch32`.
    Arm,
    /// `AArch64`.
    Aa64,
    /// RISC-V 32.
    RiscV32,
    /// RISC-V 64.
    RiscV64,
    /// RISC-V 128.
    RiscV128,
    /// `LoongArch` 32.
    LoongArch32,
    /// `LoongArch` 64.
    LoongArch64,
}

/// The directory of the default removable-media boot files.
pub const REMOVABLE_DIR: &str = "\\EFI\\BOOT";

impl Architecture {
    /// The file name under [`REMOVABLE_DIR`] (summary-only table).
    #[must_use]
    pub const fn removable_file_name(self) -> &'static str {
        match self {
            Self::Ia32 => "BOOTIA32.EFI",
            Self::X64 => "BOOTx64.EFI",
            Self::Ia64 => "BOOTIA64.EFI",
            Self::Arm => "BOOTARM.EFI",
            Self::Aa64 => "BOOTAA64.EFI",
            Self::RiscV32 => "BOOTRISCV32.EFI",
            Self::RiscV64 => "BOOTRISCV64.EFI",
            Self::RiscV128 => "BOOTRISCV128.EFI",
            Self::LoongArch32 => "BOOTLOONGARCH32.EFI",
            Self::LoongArch64 => "BOOTLOONGARCH64.EFI",
        }
    }
}

/// A read-only view of a FAT volume, supplied by the caller (fatkit sits behind it). **Path matching must be
/// case-insensitive**: 8.3 names are stored upper case and FAT names are unique regardless of case (13.3.1.2), and real
/// media store `BOOTX64.EFI` or `bootx64.efi` where the specification writes `BOOTx64.EFI`.
pub trait FileSystem {
    /// Whether `path` (backslash separated, from the root) names a file.
    fn is_file(&self, path: &str) -> bool;
    /// Call `each` with the name of every entry of the directory `path`; a missing directory yields none.
    fn entries(&self, path: &str, each: &mut dyn FnMut(&str));
}

/// Whether the default removable-media boot file for `arch` exists.
pub fn has_removable_boot<F: FileSystem + ?Sized>(fs: &F, arch: Architecture) -> bool {
    let mut path = heapless_path::<64>(REMOVABLE_DIR, arch.removable_file_name());
    path.as_str().is_some_and(|p| fs.is_file(p))
}

/// Call `each` with every vendor directory name under `\EFI` (13.3.1.3).
pub fn vendor_directories<F: FileSystem + ?Sized>(fs: &F, each: &mut dyn FnMut(&str)) {
    fs.entries("\\EFI", each);
}

struct PathBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
    ok: bool,
}

impl<const N: usize> PathBuf<N> {
    fn as_str(&mut self) -> Option<&str> {
        if self.ok {
            core::str::from_utf8(&self.buf[..self.len]).ok()
        } else {
            None
        }
    }
}

fn heapless_path<const N: usize>(dir: &str, name: &str) -> PathBuf<N> {
    let mut p = PathBuf {
        buf: [0; N],
        len: 0,
        ok: true,
    };
    for part in [dir, "\\", name] {
        let b = part.as_bytes();
        if p.len + b.len() > N {
            p.ok = false;
            return p;
        }
        p.buf[p.len..p.len + b.len()].copy_from_slice(b);
        p.len += b.len();
    }
    p
}

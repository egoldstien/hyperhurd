//! Where the Windows boot files are, as names to compare with.
//!
//! Sources, read raw 2026-12-12 (`docs/sources.md`):
//!
//! - Microsoft Learn, "BCD System Store Settings for UEFI": the paths of `bootmgfw.efi`, `winload.efi`
//!   and the UEFI `memtest.efi`;
//! - Microsoft Learn, "Troubleshoot Windows VM OS with missing boot manager": the BCD store at
//!   `EFI\Microsoft\boot\bcd` on the EFI System Partition.
//!
//! **Not all four are on the EFI System Partition**: the first page puts `winload.efi` under
//! `\Windows\System32`, on the partition the loader object's `device` names.
//!
//! These are the documented or default locations; a BCD store can name others, and reading what it
//! names is not done here. A match says what a path is called, never what the bytes at it are.
//!
//! Policy of this crate: paths are written with `\` and a leading `\`, as the first page writes them;
//! comparison ignores ASCII case (the pages spell the same path in several cases) and nothing else,
//! so `/`, a drive letter or a trailing NUL does not match.

/// The volume a documented path is relative to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Volume {
    /// The EFI System Partition.
    SystemPartition,
    /// The partition holding the Windows installation the loader object points at.
    WindowsPartition,
}

/// One of the Windows boot files this crate knows by path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Artifact {
    /// Windows Boot Manager, `bootmgfw.efi`.
    BootManager,
    /// The BCD system store.
    BcdStore,
    /// The Windows memory tester for UEFI, `memtest.efi`.
    MemoryTester,
    /// The Windows boot loader for UEFI, `winload.efi`.
    OsLoader,
}

/// Every [`Artifact`].
pub const ARTIFACTS: [Artifact; 4] = [
    Artifact::BootManager,
    Artifact::BcdStore,
    Artifact::MemoryTester,
    Artifact::OsLoader,
];

/// Path of Windows Boot Manager on the EFI System Partition.
pub const BOOTMGFW_PATH: &str = r"\EFI\Microsoft\Boot\bootmgfw.efi";
/// Path of the BCD system store on the EFI System Partition.
pub const BCD_PATH: &str = r"\EFI\Microsoft\Boot\BCD";
/// Path of the UEFI memory tester on the EFI System Partition.
pub const MEMTEST_PATH: &str = r"\EFI\Microsoft\Boot\memtest.efi";
/// Path of the UEFI Windows boot loader on the Windows partition.
pub const WINLOAD_PATH: &str = r"\Windows\System32\winload.efi";

impl Artifact {
    /// The documented path, from the root of [`Artifact::volume`].
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::BootManager => BOOTMGFW_PATH,
            Self::BcdStore => BCD_PATH,
            Self::MemoryTester => MEMTEST_PATH,
            Self::OsLoader => WINLOAD_PATH,
        }
    }

    /// The volume [`Artifact::path`] is relative to.
    #[must_use]
    pub const fn volume(self) -> Volume {
        match self {
            Self::BootManager | Self::BcdStore | Self::MemoryTester => Volume::SystemPartition,
            Self::OsLoader => Volume::WindowsPartition,
        }
    }
}

/// The artifact whose documented path on `volume` is `path`, ignoring ASCII case.
#[must_use]
pub fn lookup(volume: Volume, path: &str) -> Option<Artifact> {
    ARTIFACTS
        .into_iter()
        .find(|a| a.volume() == volume && a.path().eq_ignore_ascii_case(path))
}

/// What kind of image the PE Subsystem field says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Subsystem 16, `IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION` (`bootmgr.efi`, `winload.efi`,
    /// `memtest.efi` carry it on a real Windows image).
    WindowsBootApplication,
    /// Subsystem 10 to 13, the EFI values (`bootmgfw.efi` on a real image is 10).
    Efi,
    /// Any other Subsystem value.
    Other,
}

/// The facts of a PE image's headers that tell a Windows boot file from another image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Described {
    /// The raw COFF Machine field.
    pub machine: u16,
    /// Its name, for the values `pekit` names.
    pub machine_name: Option<&'static str>,
    /// The raw Subsystem field.
    pub subsystem: u16,
    /// Its name, for the values `pekit` names.
    pub subsystem_name: Option<&'static str>,
    /// The class of the Subsystem value.
    pub class: Class,
}

/// Describe a PE image by its Machine and Subsystem fields.
///
/// This says what the headers declare, never that the file is Microsoft's: `bootmgfw.efi` and
/// `BOOTX64.EFI` are told apart by hashing the bytes (the caller holds them and brings the hash;
/// this crate has none), and whether the signature is trusted is `sbkit`'s. Only `pekit`'s header
/// parse is run, so a bad certificate table does not hide the fields.
///
/// # Errors
///
/// `pekit`'s refusal of the headers.
pub fn identify(image: &[u8]) -> Result<Described, pekit::Error> {
    let h = pekit::header::Headers::parse(image, &pekit::Limits::default())?;
    let class = if h.subsystem() == 16 {
        Class::WindowsBootApplication
    } else if h.is_efi() {
        Class::Efi
    } else {
        Class::Other
    };
    Ok(Described {
        machine: h.machine(),
        machine_name: h.machine_name(),
        subsystem: h.subsystem(),
        subsystem_name: h.subsystem_name(),
        class,
    })
}

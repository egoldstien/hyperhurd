//! The boot loader that last wrote the x86 setup header (`type_of_loader`, `ext_loader_ver`,
//! `ext_loader_type`), decoded under `Documentation/arch/x86/boot.rst` (v6.12 and v6.18, identical table).

use crate::x86::X86Setup;

/// The boot loader identity an x86 setup header names.
///
/// `type_of_loader` is `0xTV`, a type `T` and a version nibble `V`. Types above `0xD` are written as `T = 0xE`
/// with the real id minus `0x10` in `ext_loader_type`, and `ext_loader_ver` supplies the version bits above
/// the nibble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BootLoader {
    /// `type_of_loader` as stored.
    pub raw: u8,
    /// The loader id: `T`, or `0x10 + ext_loader_type` for an extended id. `None` when the byte is `0xE?` but the
    /// header is older than 2.02 and so has no `ext_loader_type`, or when the byte is `0xFF` (undefined).
    pub id: Option<u16>,
    /// The assigned name for [`BootLoader::id`], or `None` for an unassigned or reserved id. The id is then
    /// the report.
    pub name: Option<&'static str>,
    /// `(type_of_loader & 0x0F) + (ext_loader_ver << 4)`; `ext_loader_ver` counts as 0 before protocol 2.02.
    /// `None` for `0xFF`, which carries no version.
    pub version: Option<u16>,
    /// True for `0xFF`: the loader has no assigned id.
    pub undefined: bool,
}

impl BootLoader {
    /// True when no boot loader wrote the field: `type_of_loader` and the version are both zero, which is how
    /// the build leaves a `bzImage` (`arch/x86/boot/header.S`). There is then no id, name or version.
    #[must_use]
    pub const fn is_unset(&self) -> bool {
        self.raw == 0 && self.id.is_none()
    }
}

/// The assigned name of a loader id, from the table in `boot.rst`. Id 6 has no entry, `0x10` is "Reserved".
const fn loader_name(id: u16) -> Option<&'static str> {
    Some(match id {
        0x00 => "LILO",
        0x01 => "Loadlin",
        0x02 => "bootsect-loader",
        0x03 => "Syslinux",
        0x04 => "Etherboot/gPXE/iPXE",
        0x05 => "ELILO",
        0x07 => "GRUB",
        0x08 => "U-Boot",
        0x09 => "Xen",
        0x0a => "Gujin",
        0x0b => "Qemu",
        0x0c => "Arcturus Networks uCbootloader",
        0x0d => "kexec-tools",
        0x11 => "Minimal Linux Bootloader",
        0x12 => "OVMF UEFI virtualization stack",
        0x13 => "barebox",
        _ => return None,
    })
}

impl X86Setup<'_> {
    /// Decodes `type_of_loader` (and, from protocol 2.02, `ext_loader_ver` and `ext_loader_type`).
    ///
    /// The field is written by the boot loader in the copy of the header it loads; a file at rest holds 0, which
    /// is reported as unset (see [`BootLoader::is_unset`]) and not as loader type 0, LILO. `boot.rst` reserves
    /// `0x00` for loaders older than protocol 2.00, which do not write the header at all.
    pub fn boot_loader(&self) -> BootLoader {
        let raw = self.type_of_loader;
        if raw == 0xff {
            return BootLoader {
                raw,
                id: None,
                name: None,
                version: None,
                undefined: true,
            };
        }
        let ext_ver = u16::from(self.ext_loader_ver.unwrap_or(0));
        if raw == 0 && ext_ver == 0 {
            return BootLoader {
                raw,
                id: None,
                name: None,
                version: None,
                undefined: false,
            };
        }
        let t = u16::from(raw >> 4);
        let id = if t == 0xe {
            self.ext_loader_type.map(|e| 0x10 + u16::from(e))
        } else {
            Some(t)
        };
        BootLoader {
            raw,
            id,
            name: id.and_then(loader_name),
            version: Some(u16::from(raw & 0x0f) + (ext_ver << 4)),
            undefined: false,
        }
    }
}

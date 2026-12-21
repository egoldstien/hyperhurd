//! The EFI handover entry points of an x86 setup header (`Documentation/arch/x86/boot.rst`, v6.12: the
//! `xloadflags` bits 2 and 3 and "EFI Handover Protocol (deprecated)").

use crate::x86::X86Setup;

/// Where the deprecated EFI handover protocol enters the kernel, as offsets from the start of the
/// protected-mode image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EfiHandover {
    /// `handover_offset`, when `XLF_EFI_HANDOVER_32` is set.
    pub entry_32: Option<u64>,
    /// `handover_offset + 0x200`, when `XLF_EFI_HANDOVER_64` is set.
    pub entry_64: Option<u64>,
}

impl X86Setup<'_> {
    /// The handover entry points, or `None` when the header has no `handover_offset` (before 2.11) or it is 0
    /// (`header.S` writes 0 when the kernel is built without the handover protocol), or neither flag is set.
    #[must_use]
    pub fn efi_handover(&self) -> Option<EfiHandover> {
        let off = u64::from(self.handover_offset.filter(|&o| o != 0)?);
        let flags = self.xloadflags?;
        let h = EfiHandover {
            entry_32: flags.efi_handover_32.then_some(off),
            entry_64: flags.efi_handover_64.then_some(off + 0x200),
        };
        (h.entry_32.is_some() || h.entry_64.is_some()).then_some(h)
    }
}

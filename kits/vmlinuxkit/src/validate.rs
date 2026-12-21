//! What a decompressed payload must be to count as a kernel: an ELF `vmlinux`, or a flat arm64 or RISC-V
//! `Image`. The classification is [`identify`], so the same headers decide here as for a whole file.

use crate::Error;
use crate::ident::{Kind, Report, identify};
use core::fmt;

/// The kind of kernel a decompressed payload turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImageClass {
    /// An ELF file: the `vmlinux` an x86 or ELF-payload kernel inflates to.
    ElfVmlinux,
    /// A flat arm64 `Image` (the 64-byte header with the `ARM\x64` magic).
    FlatArm64,
    /// A flat RISC-V `Image`.
    FlatRiscV,
}

/// A decompressed payload that is a kernel, with what [`identify`] read from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Validated<'a> {
    /// The class.
    pub class: ImageClass,
    /// The full report for the decompressed bytes.
    pub report: Report<'a>,
}

/// A decompressed payload that is not a kernel: what it looked like instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidateError {
    /// What [`identify`] made of the bytes. [`Kind::Unknown`] means no signature matched.
    pub seen: Kind,
    /// The header error, when a signature matched but its header was damaged.
    pub issue: Option<Error>,
}

impl fmt::Display for ValidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "decompressed payload is not a kernel image: saw {:?}",
            self.seen
        )?;
        if let Some(e) = self.issue {
            write!(f, " ({e})")?;
        }
        Ok(())
    }
}

impl core::error::Error for ValidateError {}

/// Checks the bytes a caller's decompressor produced: ELF, flat arm64 or flat RISC-V, and with a
/// header that read cleanly. Anything else (another wrapper, a bzImage, a devicetree, noise) is an
/// error that names [`Kind`] it was taken for.
///
/// # Errors
///
/// [`ValidateError`], see above.
pub fn validate_payload(d: &[u8]) -> Result<Validated<'_>, ValidateError> {
    let report = identify(d);
    let class = match report.kind {
        Kind::Elf => ImageClass::ElfVmlinux,
        Kind::Arm64Image => ImageClass::FlatArm64,
        Kind::RiscvImage => ImageClass::FlatRiscV,
        seen => {
            return Err(ValidateError {
                seen,
                issue: report.issue,
            });
        }
    };
    if report.issue.is_some() {
        return Err(ValidateError {
            seen: report.kind,
            issue: report.issue,
        });
    }
    Ok(Validated { class, report })
}

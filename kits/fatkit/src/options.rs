//! Opt-in behaviour for opening a volume (`fat.open.strict`, `fat.open.backup`).
//!
//! [`Volume::open`](crate::volume::Volume::open) and [`bpb::parse`](crate::bpb::parse) keep their
//! lenient behaviour, which is what 0.1.0 shipped. A caller who wants more asks for it through
//! [`OpenOptions`] and [`Volume::open_with`](crate::volume::Volume::open_with).

/// What to ask of [`Volume::open_with`](crate::volume::Volume::open_with). The default is the
/// behaviour of [`Volume::open`](crate::volume::Volume::open): nothing extra.
///
/// ```
/// use fatkit::OpenOptions;
/// let options = OpenOptions::new().strict(true).recover_from_backup(true);
/// assert!(options.is_strict() && options.is_recover_from_backup());
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenOptions {
    strict: bool,
    recover_from_backup: bool,
}

impl OpenOptions {
    /// The default options: lenient, no backup boot sector.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            strict: false,
            recover_from_backup: false,
        }
    }

    /// Also refuse what `fatgen103` states as a requirement or as never to be used: a cluster above
    /// 32 KiB, a `BS_jmpBoot` that is neither allowed form, and a `BPB_Media` byte that differs from
    /// the low byte of `FAT[0]`. Fields the text calls only recommended or reserved are never
    /// refused. See `ROADMAP.md`, row `fat.open.strict`.
    #[must_use]
    pub const fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// When sector 0 fails validation, try the FAT32 backup boot sector at sector 6, the place the
    /// text says systems are hard-wired to look, under the same validation. See
    /// [`Volume::boot_source`](crate::volume::Volume::boot_source) and `ROADMAP.md`, row
    /// `fat.open.backup`.
    #[must_use]
    pub const fn recover_from_backup(mut self, recover: bool) -> Self {
        self.recover_from_backup = recover;
        self
    }

    /// Whether strict validation is on.
    #[must_use]
    pub const fn is_strict(&self) -> bool {
        self.strict
    }

    /// Whether the backup boot sector may be used when sector 0 fails.
    #[must_use]
    pub const fn is_recover_from_backup(&self) -> bool {
        self.recover_from_backup
    }
}

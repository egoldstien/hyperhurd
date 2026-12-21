//! Unified kernel images (UKI) and PE addons, read through the in-crate [`PeImage`].
//!
//! Sources, all re-read as primary text (see `docs/sources.md`, "Re-verification for the M8 slice"): the UAPI Group
//! specification UAPI.5 (section names, canonical order, the "only `.linux` is required" rule, PE addons, multi-profile
//! UKIs), the `systemd-stub(7)` man page and the stub's own `src/boot/pe.c` and `stub.c` at systemd `v258` (how a section
//! is located, how `@N` is parsed, how a profile overrides the base), and `os-release(5)` (the key=value syntax of
//! `.osrel` and `.profile`). Nothing is allocated: every result borrows the image, every loop is bounded by the 96
//! sections [`PeImage`] admits or by the length of a section already checked against the file.

use crate::Error;
use crate::bytes::slice;
use crate::ident::{Report, identify};
use crate::pe_image::{PeImage, PeSection};

/// A PE section name a UKI or an addon gives a meaning to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SectionKind {
    /// `.linux`, the kernel image; the only section a UKI must have.
    Linux,
    /// `.osrel`, the `os-release` text of the OS the kernel belongs to.
    Osrel,
    /// `.cmdline`, the kernel command line.
    Cmdline,
    /// `.initrd`.
    Initrd,
    /// `.ucode`, a microcode initrd.
    Ucode,
    /// `.splash`, a boot splash image.
    Splash,
    /// `.dtb`, a compiled devicetree.
    Dtb,
    /// `.dtbauto`, a devicetree chosen by matching the hardware.
    Dtbauto,
    /// `.efifw`, an opaque firmware image chosen by matching the hardware.
    Efifw,
    /// `.hwids`, a hardware identification table.
    Hwids,
    /// `.uname`, the `uname -r` string of the kernel in `.linux`.
    Uname,
    /// `.sbat`, SBAT revocation metadata (CSV).
    Sbat,
    /// `.pcrsig`, a JSON object of expected PCR 11 values and their signatures.
    Pcrsig,
    /// `.pcrpkey`, the PEM public key for `.pcrsig`.
    Pcrpkey,
    /// `.profile`, the separator and metadata of one profile of a multi-profile UKI.
    Profile,
    /// Any other name (the stub's own `.text`, `.reloc` and so on, and names later versions define).
    Unknown,
}

impl SectionKind {
    /// Names a section by its exact PE name (without NUL padding).
    #[must_use]
    pub fn from_name(name: &[u8]) -> Self {
        match name {
            b".linux" => Self::Linux,
            b".osrel" => Self::Osrel,
            b".cmdline" => Self::Cmdline,
            b".initrd" => Self::Initrd,
            b".ucode" => Self::Ucode,
            b".splash" => Self::Splash,
            b".dtb" => Self::Dtb,
            b".dtbauto" => Self::Dtbauto,
            b".efifw" => Self::Efifw,
            b".hwids" => Self::Hwids,
            b".uname" => Self::Uname,
            b".sbat" => Self::Sbat,
            b".pcrsig" => Self::Pcrsig,
            b".pcrpkey" => Self::Pcrpkey,
            b".profile" => Self::Profile,
            _ => Self::Unknown,
        }
    }

    /// The PE name, or `None` for [`SectionKind::Unknown`].
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::Linux => ".linux",
            Self::Osrel => ".osrel",
            Self::Cmdline => ".cmdline",
            Self::Initrd => ".initrd",
            Self::Ucode => ".ucode",
            Self::Splash => ".splash",
            Self::Dtb => ".dtb",
            Self::Dtbauto => ".dtbauto",
            Self::Efifw => ".efifw",
            Self::Hwids => ".hwids",
            Self::Uname => ".uname",
            Self::Sbat => ".sbat",
            Self::Pcrsig => ".pcrsig",
            Self::Pcrpkey => ".pcrpkey",
            Self::Profile => ".profile",
            Self::Unknown => return None,
        })
    }

    /// Whether either source allows this section more than once in one profile. UAPI.5 names `.dtbauto` and `.efifw`;
    /// `systemd-stub(7)` names `.dtbauto` and `.hwids`. The two documents disagree about `.hwids` and `.efifw`, so
    /// all three are reported as repeatable and a reader should count occurrences rather than assume one.
    #[must_use]
    pub const fn repeatable(self) -> bool {
        matches!(self, Self::Dtbauto | Self::Efifw | Self::Hwids)
    }

    /// Whether UAPI.5 lets a PE addon carry this section as the content that makes it an addon.
    const fn addon_content(self) -> bool {
        matches!(
            self,
            Self::Cmdline | Self::Dtb | Self::Dtbauto | Self::Ucode | Self::Initrd
        )
    }
}

/// One section of a UKI or addon with the bytes it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UkiSection<'a> {
    /// Position in the section table.
    pub index: u16,
    /// The meaning of the name.
    pub kind: SectionKind,
    /// The PE section header.
    pub header: PeSection,
    /// File offset of the first byte of [`UkiSection::data`].
    pub file_offset: usize,
    /// The section's bytes: the smaller of `SizeOfRawData` and `VirtualSize`, which is what the stub reads from disk
    /// (`pe.c`, "The actual data that's read from disk is the minimum of these two fields"). Empty for an unknown
    /// section whose bytes are not inside the file.
    pub data: &'a [u8],
}

impl UkiSection<'_> {
    /// The PE name without padding.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.header.name()
    }
}

fn load_section<'a>(pe: &PeImage<'_>, d: &'a [u8], index: u16) -> Result<UkiSection<'a>, Error> {
    let header = pe.section_at(index).ok_or(Error::OutOfRange)?;
    let kind = SectionKind::from_name(header.name());
    let len = header.size_of_raw_data.min(header.virtual_size);
    let at = usize::try_from(header.pointer_to_raw_data).map_err(|_| Error::OutOfRange)?;
    let len = usize::try_from(len).map_err(|_| Error::OutOfRange)?;
    let data = match slice(d, at, len) {
        Ok(s) => s,
        Err(_) if kind == SectionKind::Unknown => &[],
        Err(_) => return Err(Error::OutOfRange),
    };
    Ok(UkiSection {
        index,
        kind,
        header,
        file_offset: at,
        data,
    })
}

/// A unified kernel image: a PE image with a `.linux` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uki<'a> {
    data: &'a [u8],
    pe: PeImage<'a>,
}

/// Whether `d` is a unified kernel image (see [`Uki::parse`]).
#[must_use]
pub fn is_uki(d: &[u8]) -> bool {
    Uki::parse(d).is_ok()
}

impl<'a> Uki<'a> {
    /// Reads a UKI: a PE image with a section named `.linux`. Every section the specifications name must have its
    /// bytes inside `d`; an unknown section that does not is kept with empty data.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] or [`Error::OutOfRange`] from the PE headers, [`Error::Missing`] when there is no `.linux`
    /// section (a PE addon, or any other EFI application), [`Error::OutOfRange`] when a named section lies outside `d`.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        let pe = PeImage::parse(d)?;
        if pe.section(b".linux").is_none() {
            return Err(Error::Missing);
        }
        for i in 0..pe.section_count {
            load_section(&pe, d, i)?;
        }
        Ok(Self { data: d, pe })
    }

    /// The PE headers.
    #[must_use]
    pub const fn pe(&self) -> &PeImage<'a> {
        &self.pe
    }

    fn at(&self, index: u16) -> Option<UkiSection<'a>> {
        load_section(&self.pe, self.data, index).ok()
    }

    /// Every section in table order, known and unknown.
    pub fn sections(&self) -> impl Iterator<Item = UkiSection<'a>> + '_ {
        (0..self.pe.section_count).filter_map(|i| self.at(i))
    }

    /// The first section of this kind in table order, over the whole file (profiles are not applied).
    #[must_use]
    pub fn section(&self, kind: SectionKind) -> Option<UkiSection<'a>> {
        self.sections().find(|s| s.kind == kind)
    }

    /// How many sections of this kind the file has, over the whole file.
    #[must_use]
    pub fn count(&self, kind: SectionKind) -> usize {
        self.sections().filter(|s| s.kind == kind).count()
    }

    /// The number of profiles: the number of `.profile` sections, and 1 when there are none (UAPI.5 and
    /// `systemd-stub(7)`: a UKI with no `.profile` is equivalent to one with a single profile `@0`).
    #[must_use]
    pub fn profile_count(&self) -> usize {
        self.count(SectionKind::Profile).max(1)
    }

    /// The sections that apply when profile `n` (`@n`) is selected: the base sections, with each name the profile
    /// also defines replaced by the profile's own.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `n` is not below [`Uki::profile_count`].
    pub fn profile(&self, n: usize) -> Result<Profile<'a>, Error> {
        let total = self.count(SectionKind::Profile);
        let count = self.pe.section_count;
        if total == 0 {
            return if n == 0 {
                Ok(Profile {
                    uki: *self,
                    number: 0,
                    base_end: count,
                    start: count,
                    end: count,
                })
            } else {
                Err(Error::OutOfRange)
            };
        }
        if n >= total {
            return Err(Error::OutOfRange);
        }
        let mut seen = 0usize;
        let (mut base_end, mut start, mut end) = (count, count, count);
        for s in self.sections() {
            if s.kind != SectionKind::Profile {
                continue;
            }
            if seen == 0 {
                base_end = s.index;
            }
            if seen == n {
                start = s.index;
            } else if seen == n + 1 {
                end = s.index;
                break;
            }
            seen += 1;
        }
        Ok(Profile {
            uki: *self,
            number: n,
            base_end,
            start,
            end,
        })
    }
}

/// The view of a UKI under one selected profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Profile<'a> {
    uki: Uki<'a>,
    /// The profile number (`@N`).
    pub number: usize,
    base_end: u16,
    start: u16,
    end: u16,
}

impl<'a> Profile<'a> {
    fn in_range(&self, lo: u16, hi: u16) -> impl Iterator<Item = UkiSection<'a>> + '_ {
        (lo..hi).filter_map(|i| self.uki.at(i))
    }

    /// The effective sections in table order: the base sections the profile does not redefine, then (in their place
    /// in the table) the profile's own, `.profile` included. A name the profile defines replaces every base section of
    /// that name, which is how `pe.c` reads the base first and the profile second into the same slots.
    pub fn sections(&self) -> impl Iterator<Item = UkiSection<'a>> + '_ {
        (0..self.uki.pe.section_count)
            .filter_map(|i| self.uki.at(i))
            .filter(|s| {
                (s.index >= self.start && s.index < self.end)
                    || (s.index < self.base_end && !self.redefines(s.name()))
            })
    }

    fn redefines(&self, name: &[u8]) -> bool {
        self.in_range(self.start, self.end)
            .any(|p| p.name() == name)
    }

    /// The effective section of this kind: the first one in the profile, else the first one in the base.
    #[must_use]
    pub fn get(&self, kind: SectionKind) -> Option<UkiSection<'a>> {
        self.in_range(self.start, self.end)
            .find(|s| s.kind == kind)
            .or_else(|| self.in_range(0, self.base_end).find(|s| s.kind == kind))
    }

    /// How many effective sections have this kind.
    #[must_use]
    pub fn count(&self, kind: SectionKind) -> usize {
        self.sections().filter(|s| s.kind == kind).count()
    }

    /// The effective bytes of a section kind, trailing NULs kept.
    #[must_use]
    pub fn bytes(&self, kind: SectionKind) -> Option<&'a [u8]> {
        self.get(kind).map(|s| s.data)
    }

    /// `.cmdline` as text.
    #[must_use]
    pub fn cmdline(&self) -> Option<Text<'a>> {
        self.bytes(SectionKind::Cmdline).map(Text)
    }

    /// `.uname` as text.
    #[must_use]
    pub fn uname(&self) -> Option<Text<'a>> {
        self.bytes(SectionKind::Uname).map(Text)
    }

    /// `.sbat` as CSV text.
    #[must_use]
    pub fn sbat(&self) -> Option<Sbat<'a>> {
        self.bytes(SectionKind::Sbat).map(|b| Sbat(Text(b)))
    }

    /// `.osrel` as `os-release` assignments.
    #[must_use]
    pub fn os_release(&self) -> Option<OsRelease<'a>> {
        self.bytes(SectionKind::Osrel).map(OsRelease::new)
    }

    /// The `.profile` section of the selected profile as `ID=` and `TITLE=` assignments. The base profile and a UKI
    /// with no `.profile` have none.
    #[must_use]
    pub fn profile_meta(&self) -> Option<ProfileMeta<'a>> {
        let s = self
            .in_range(self.start, self.end)
            .find(|s| s.kind == SectionKind::Profile)?;
        Some(ProfileMeta(OsRelease::new(s.data)))
    }

    /// The `.linux` section.
    #[must_use]
    pub fn kernel(&self) -> Option<UkiSection<'a>> {
        self.get(SectionKind::Linux)
    }

    /// The `.linux` section identified like any other kernel image (a bzImage, an arm64 `Image`, ...).
    #[must_use]
    pub fn inner(&self) -> Option<Report<'a>> {
        self.kernel().map(|s| identify(s.data))
    }

    /// Compares `.uname` with the version string of the inner kernel, when both exist. Only an x86 image carries such
    /// a string (`kernel_version` of the setup header); its content is described only as "human-readable", so the
    /// check asks whether the string begins with the `.uname` text followed by a space or the end, and reports the
    /// evidence rather than a verdict about the kernel.
    #[must_use]
    pub fn uname_check(&self) -> UnameCheck {
        let Some(uname) = self.uname() else {
            return UnameCheck::NoUname;
        };
        let Some(version) = self
            .inner()
            .and_then(|r| r.x86)
            .and_then(|x| x.version_string)
        else {
            return UnameCheck::NoKernelVersion;
        };
        let want = uname.trimmed();
        match version.strip_prefix(want) {
            Some(rest) if !want.is_empty() && rest.first().is_none_or(u8::is_ascii_whitespace) => {
                UnameCheck::Match
            }
            _ => UnameCheck::Mismatch,
        }
    }

    /// The fields a Boot Loader Specification type #2 entry takes from this UKI.
    #[must_use]
    pub fn bls(&self) -> Bls<'a> {
        let osrel = self.os_release();
        Bls {
            title: osrel.and_then(|o| o.get(b"PRETTY_NAME")),
            version: osrel.and_then(|o| o.get(b"VERSION_ID")),
            options: self.cmdline().map(Text::trimmed),
        }
    }
}

/// The result of [`Profile::uname_check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnameCheck {
    /// The kernel's version string begins with the `.uname` text.
    Match,
    /// It does not.
    Mismatch,
    /// There is no `.uname` section.
    NoUname,
    /// The inner image carries no version string this crate can read.
    NoKernelVersion,
}

/// The type #2 boot entry fields derived from a UKI (Boot Loader Specification, "Type #2 EFI Unified Kernel Images":
/// `PRETTY_NAME=` and `VERSION_ID=` of `.osrel` as `title` and `version`, `.cmdline` instead of `options`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Bls<'a> {
    /// `PRETTY_NAME` of `.osrel`.
    pub title: Option<OsValue<'a>>,
    /// `VERSION_ID` of `.osrel`.
    pub version: Option<OsValue<'a>>,
    /// `.cmdline` without trailing NULs.
    pub options: Option<&'a [u8]>,
}

/// Text from a section: the raw bytes and a view without trailing NULs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Text<'a>(pub &'a [u8]);

impl<'a> Text<'a> {
    /// The bytes as stored.
    #[must_use]
    pub const fn raw(self) -> &'a [u8] {
        self.0
    }

    /// The bytes without trailing NULs (a producer may store the terminator).
    #[must_use]
    pub fn trimmed(self) -> &'a [u8] {
        let mut b = self.0;
        while let [rest @ .., 0] = b {
            b = rest;
        }
        b
    }

    /// The trimmed bytes as UTF-8, when they are.
    #[must_use]
    pub fn as_str(self) -> Option<&'a str> {
        core::str::from_utf8(self.trimmed()).ok()
    }
}

/// `.sbat` text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sbat<'a>(Text<'a>);

impl<'a> Sbat<'a> {
    /// The text.
    #[must_use]
    pub const fn text(self) -> Text<'a> {
        self.0
    }

    /// The non-empty lines, each without its line terminator.
    pub fn lines(self) -> impl Iterator<Item = &'a [u8]> {
        self.0
            .trimmed()
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .filter(|l| !l.is_empty())
    }

    /// The comma-separated fields of one line.
    pub fn fields(line: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        line.split(|&b| b == b',')
    }
}

/// How a value is quoted in an `os-release` assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

/// One value of an `os-release` style assignment, as written inside its quotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsValue<'a> {
    raw: &'a [u8],
    quote: Quote,
}

impl<'a> OsValue<'a> {
    /// The text between the quotes, escapes not applied.
    #[must_use]
    pub const fn raw(self) -> &'a [u8] {
        self.raw
    }

    /// The value with the shell-style escapes of `os-release(5)` applied: a backslash escapes the next byte outside
    /// quotes; inside double quotes it escapes only `$`, a backtick, `"` and a backslash; inside single quotes it is
    /// literal.
    pub fn bytes(self) -> impl Iterator<Item = u8> + 'a {
        let OsValue { raw, quote } = self;
        let mut i = 0usize;
        core::iter::from_fn(move || {
            let b = *raw.get(i)?;
            i += 1;
            if b == b'\\' && quote != Quote::Single {
                if let Some(&n) = raw.get(i) {
                    let escapes = match quote {
                        Quote::Double => matches!(n, b'$' | b'`' | b'"' | b'\\'),
                        _ => true,
                    };
                    if escapes {
                        i += 1;
                        return Some(n);
                    }
                }
            }
            Some(b)
        })
    }

    /// Whether the decoded value equals `s`.
    #[must_use]
    pub fn eq_bytes(self, s: &[u8]) -> bool {
        self.bytes().eq(s.iter().copied())
    }
}

/// The text of an `os-release`, `.osrel` or `.profile` section: newline-separated `KEY=value` assignments, `#` comment
/// lines and blank lines ignored, and (`os-release(5)`) the later assignment winning when a key repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsRelease<'a>(&'a [u8]);

impl<'a> OsRelease<'a> {
    /// Wraps the bytes of a section.
    #[must_use]
    pub const fn new(d: &'a [u8]) -> Self {
        Self(d)
    }

    /// Every assignment in order, repeats included.
    pub fn entries(self) -> impl Iterator<Item = (&'a [u8], OsValue<'a>)> {
        self.0.split(|&b| b == b'\n').filter_map(parse_assignment)
    }

    /// The value of `key`; the last assignment when it repeats.
    #[must_use]
    pub fn get(self, key: &[u8]) -> Option<OsValue<'a>> {
        self.entries()
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .last()
    }
}

fn parse_assignment(line: &[u8]) -> Option<(&[u8], OsValue<'_>)> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let start = line.iter().position(|b| !matches!(b, b' ' | b'\t'))?;
    let line = line.get(start..)?;
    if line.first() == Some(&b'#') {
        return None;
    }
    let eq = line.iter().position(|&b| b == b'=')?;
    let key = line.get(..eq)?;
    if key.is_empty() || !key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
        return None;
    }
    let rest = line.get(eq + 1..)?;
    let value = if let Some(&q @ (b'"' | b'\'')) = rest.first() {
        let inner = rest.get(1..)?;
        let mut end = inner.len();
        let mut i = 0;
        while let Some(&b) = inner.get(i) {
            if b == b'\\' && q == b'"' {
                i += 2;
                continue;
            }
            if b == q {
                end = i;
                break;
            }
            i += 1;
        }
        OsValue {
            raw: inner.get(..end.min(inner.len()))?,
            quote: if q == b'"' {
                Quote::Double
            } else {
                Quote::Single
            },
        }
    } else {
        let mut end = rest.len();
        while end > 0 && matches!(rest.get(end - 1), Some(b' ' | b'\t')) {
            end -= 1;
        }
        OsValue {
            raw: rest.get(..end)?,
            quote: Quote::None,
        }
    };
    Some((key, value))
}

/// The `ID=` and `TITLE=` of a `.profile` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileMeta<'a>(OsRelease<'a>);

impl<'a> ProfileMeta<'a> {
    /// `ID=`, a short identifier.
    #[must_use]
    pub fn id(self) -> Option<OsValue<'a>> {
        self.0.get(b"ID")
    }

    /// `TITLE=`, a human-readable title.
    #[must_use]
    pub fn title(self) -> Option<OsValue<'a>> {
        self.0.get(b"TITLE")
    }
}

/// Reads a profile selector from the start of a UKI's command line: `@`, decimal digits that fit a `u32`, then one
/// space or the end. Returns the profile number and the command line without the selector and that one space
/// (`stub.c`, `parse_profile_from_cmdline`). Anything else is not a selector.
#[must_use]
pub fn profile_selector(cmdline: &[u8]) -> Option<(u32, &[u8])> {
    let digits = cmdline.strip_prefix(b"@")?;
    let n = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 {
        return None;
    }
    let mut value: u64 = 0;
    for &b in digits.get(..n)? {
        value = value.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    let value = u32::try_from(value).ok()?;
    let tail = digits.get(n..)?;
    match tail.split_first() {
        None => Some((value, tail)),
        Some((b' ', rest)) => Some((value, rest)),
        Some(_) => None,
    }
}

/// Whether a file name is one a stub loads as a PE addon: it ends in `.addon.efi`, compared without regard to case
/// (`stub.c` uses `endswith_no_case`; UAPI.5 states the extension).
#[must_use]
pub fn is_addon_file_name(name: &[u8]) -> bool {
    const EXT: &[u8] = b".addon.efi";
    name.len() >= EXT.len()
        && name
            .get(name.len() - EXT.len()..)
            .is_some_and(|t| t.eq_ignore_ascii_case(EXT))
}

/// A PE addon: a PE image without `.linux` that carries at least one of `.cmdline`, `.dtb`, `.dtbauto`, `.ucode` or
/// `.initrd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addon<'a> {
    data: &'a [u8],
    pe: PeImage<'a>,
}

impl<'a> Addon<'a> {
    /// Reads a PE addon.
    ///
    /// # Errors
    ///
    /// The PE errors of [`PeImage::parse`]; [`Error::Malformed`] when the image has a `.linux` section (it is a UKI);
    /// [`Error::Missing`] when it has none of the five content sections; [`Error::OutOfRange`] when a named section
    /// lies outside `d`.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        let pe = PeImage::parse(d)?;
        if pe.section(b".linux").is_some() {
            return Err(Error::Malformed);
        }
        let mut content = false;
        for i in 0..pe.section_count {
            let s = load_section(&pe, d, i)?;
            content |= s.kind.addon_content();
        }
        if !content {
            return Err(Error::Missing);
        }
        Ok(Self { data: d, pe })
    }

    /// The PE `Machine` field; UAPI.5 says a candidate with a non-native value should be skipped.
    #[must_use]
    pub const fn machine(&self) -> u16 {
        self.pe.machine
    }

    /// Every section in table order.
    pub fn sections(&self) -> impl Iterator<Item = UkiSection<'a>> + '_ {
        (0..self.pe.section_count).filter_map(|i| load_section(&self.pe, self.data, i).ok())
    }

    /// The first section of this kind.
    #[must_use]
    pub fn get(&self, kind: SectionKind) -> Option<UkiSection<'a>> {
        self.sections().find(|s| s.kind == kind)
    }

    /// Whether the addon would be accepted by the `.uname` rule: when both the addon and the UKI have `.uname`, the
    /// bytes must match exactly (UAPI.5, `stub.c`); otherwise there is nothing to compare.
    #[must_use]
    pub fn uname_compatible(&self, uki: &Profile<'_>) -> bool {
        match (self.get(SectionKind::Uname), uki.get(SectionKind::Uname)) {
            (Some(a), Some(b)) => a.data == b.data,
            _ => true,
        }
    }
}

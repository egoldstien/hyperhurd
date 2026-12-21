//! SBAT: the `.sbat` section of an image against an `SbatLevel` revocation payload.
//!
//! SBAT is shim's mechanism, not part of UEFI Secure Boot policy. The rules here are read from `rhboot/shim` at commit
//! 70f6c63f (`sbat.c`, `csv.c`, `include/sbat.h`; web-read, see `docs/sources.md`): the text is split into lines on CR
//! or LF with empty lines skipped, a leading UTF-8 byte order mark is skipped, a NUL ends the text only where
//! shim's loop ends it (see `rows`: a NUL after a blank line is skipped, not an end), fields are split on commas, no quoting is recognised, and an empty field refuses the
//! whole text. Where this reading is unverified against shim's `strntoken` (empty tokens, quoting) the tests say so.

use alloc::vec::Vec;

/// The largest generation an image may carry: `UINT16_MAX - 1` (`SBAT_GENERATION_MAX` in shim's `sbat.h`). A policy
/// may use `UINT16_MAX` to disallow a component entirely.
pub const GENERATION_MAX: u16 = u16::MAX - 1;

/// Columns of a `.sbat` row (shim's `SBAT_SECTION_COLUMNS`).
const IMAGE_COLUMNS: usize = 6;
/// Columns of a level row (`SBAT_VAR_COLUMNS`); only two are required (`SBAT_VAR_REQUIRED_COLUMNS`).
const LEVEL_COLUMNS: usize = 3;
const LEVEL_REQUIRED: usize = 2;

/// The most non-empty rows [`parse_image`] and [`parse_level`] accept. Shim sets no such limit (it is bounded by the
/// size of the section or variable), so this is sbkit's own cap: a real `.sbat` section or `SbatLevel` payload holds a
/// few dozen rows, and without a cap an input of N bytes could allocate one row vector per two bytes.
pub const MAX_ROWS: usize = 4096;

/// Why SBAT text was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A row has fewer columns than required (`row` is 0-based among non-empty rows).
    TooFewColumns {
        /// The row.
        row: usize,
    },
    /// A column is empty (shim refuses empty fields).
    EmptyField {
        /// The row.
        row: usize,
    },
    /// The text is not valid UTF-8.
    NotUtf8,
    /// The text has more than [`MAX_ROWS`] non-empty rows.
    TooManyRows,
}

/// One row of an image's `.sbat` section: the component and generation, which are all the comparison reads, and the
/// remaining columns kept for display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageEntry<'a> {
    /// `component_name`.
    pub component: &'a str,
    /// `component_generation`, as text (shim parses it only when comparing).
    pub generation: &'a str,
    /// `vendor_name`, `vendor_package_name`, `vendor_version`, `vendor_url`, in order.
    pub vendor: [&'a str; 4],
}

/// One row of an `SbatLevel` payload. The header row (`sbat,1,<datestamp>`) is an ordinary row with a datestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelEntry<'a> {
    /// Component name.
    pub component: &'a str,
    /// Generation, as text.
    pub generation: &'a str,
    /// The third column, present only on the header row.
    pub datestamp: Option<&'a str>,
}

/// Split SBAT text into rows of at most `max` columns, following the loop of shim's `csv.c` `parse_csv_data`.
///
/// A NUL does not always end the text there. Parsing stops at a NUL that starts an iteration, that ends a non-empty
/// line, or that directly follows a line's terminator. But a NUL reached after skipping **blank** delimiters (a blank
/// line, the LF of a CRLF, a leading newline) is consumed and parsing goes on with what follows it. Stopping at the
/// first NUL would hide rows that shim reads and enforces.
fn rows(data: &[u8], max: usize) -> Result<Vec<Vec<&str>>, Error> {
    let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let delimiter = |b: &u8| matches!(b, b'\r' | b'\n');
    let mut out = Vec::new();
    let mut pos = 0;
    while data.get(pos).is_some_and(|&b| b != 0) {
        while data.get(pos).is_some_and(delimiter) {
            pos += 1;
        }
        match data.get(pos) {
            None => break,
            Some(0) => {
                pos += 1;
                continue;
            }
            Some(_) => {}
        }
        let rest = &data[pos..];
        let len = rest
            .iter()
            .position(|b| *b == 0 || delimiter(b))
            .unwrap_or(rest.len());
        let line = core::str::from_utf8(&rest[..len]).map_err(|_| Error::NotUtf8)?;
        if out.len() == MAX_ROWS {
            return Err(Error::TooManyRows);
        }
        out.push(line.split(',').take(max).collect());
        pos += len;
        if data.get(pos).is_none_or(|&b| b == 0) {
            break;
        }
        // The terminator that ended this line is consumed with it.
        pos += 1;
    }
    Ok(out)
}

/// Parse the bytes of an image's `.sbat` section.
///
/// # Errors
///
/// [`Error`] when a row has fewer than six columns, a column is empty, the text is not UTF-8, or it has more than [`MAX_ROWS`] rows.
pub fn parse_image(section: &[u8]) -> Result<Vec<ImageEntry<'_>>, Error> {
    let mut out = Vec::new();
    for (row, cols) in rows(section, IMAGE_COLUMNS)?.into_iter().enumerate() {
        if cols.len() < IMAGE_COLUMNS {
            return Err(Error::TooFewColumns { row });
        }
        if cols.iter().any(|c| c.is_empty()) {
            return Err(Error::EmptyField { row });
        }
        out.push(ImageEntry {
            component: cols[0],
            generation: cols[1],
            vendor: [cols[2], cols[3], cols[4], cols[5]],
        });
    }
    Ok(out)
}

/// Parse an `SbatLevel` payload (the variable's data).
///
/// An empty payload gives an empty level, which revokes nothing. That is not the same as an absent, unreadable or
/// zero-length variable on a real system: with Secure Boot on, shim treats a failure to read it as fatal. A caller
/// that could not read the variable must say so itself rather than pass an empty level.
///
/// # Errors
///
/// [`Error`] when a row has fewer than two columns, a column is empty, the text is not UTF-8, or it has more than [`MAX_ROWS`] rows.
pub fn parse_level(payload: &[u8]) -> Result<Vec<LevelEntry<'_>>, Error> {
    let mut out = Vec::new();
    for (row, cols) in rows(payload, LEVEL_COLUMNS)?.into_iter().enumerate() {
        if cols.len() < LEVEL_REQUIRED {
            return Err(Error::TooFewColumns { row });
        }
        if cols.iter().any(|c| c.is_empty()) {
            return Err(Error::EmptyField { row });
        }
        out.push(LevelEntry {
            component: cols[0],
            generation: cols[1],
            datestamp: cols.get(2).copied(),
        });
    }
    Ok(out)
}

/// A generation as shim reads it: a decimal number of at most 16 bits; anything else (a sign, trailing text, an
/// empty string, a value above 65535) is `None`, which the comparison treats as 0.
fn parse_generation(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>().ok()
}

/// The SBAT result for one image against one level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// No row of the image is revoked (including an empty level).
    Pass,
    /// The image's generation is below the level's for this component.
    Revoked {
        /// The component.
        component: &'a str,
        /// The image's generation (0 when unparseable).
        image: u16,
        /// The level's generation (0 when unparseable).
        level: u16,
    },
    /// The image's generation is above [`GENERATION_MAX`], which shim refuses.
    AboveMaximum {
        /// The component.
        component: &'a str,
        /// The image's generation.
        image: u16,
    },
}

/// Compare an image's rows with a level, in shim's order: for each image row, the first level row with the same
/// component name (exact bytes) decides; a component with no level row passes; an empty level passes.
#[must_use]
pub fn evaluate<'a>(image: &[ImageEntry<'a>], level: &[LevelEntry<'_>]) -> Verdict<'a> {
    for entry in image {
        let Some(rule) = level.iter().find(|l| l.component == entry.component) else {
            continue;
        };
        let image_gen = parse_generation(entry.generation).unwrap_or(0);
        let level_gen = parse_generation(rule.generation).unwrap_or(0);
        if image_gen > GENERATION_MAX {
            return Verdict::AboveMaximum {
                component: entry.component,
                image: image_gen,
            };
        }
        if image_gen < level_gen {
            return Verdict::Revoked {
                component: entry.component,
                image: image_gen,
                level: level_gen,
            };
        }
    }
    Verdict::Pass
}

/// Which loader is verifying an image that has no `.sbat` section.
///
/// shim's `verify_sbat_section` (`pe.c`, 70f6c63f) decides by the global `in_protocol`, which is 1 while shim verifies a
/// buffer for someone else: `shim_verify` (the shim-lock protocol's `Verify`, `verify.c`) and the loader protocol's
/// image load (`loader-proto.c`). It is 0 when shim itself loads the next stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoaderKind {
    /// shim loading the next-stage image itself (`in_protocol == 0`): SBAT is mandatory.
    Shim,
    /// An image outside shim verified through the shim-lock protocol (`in_protocol == 1`): SBAT is optional.
    ShimLockProtocol,
}

/// The result of [`evaluate_missing_section`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingSection {
    /// shim returns `EFI_SUCCESS`: the image is not SBAT-revoked.
    Accepted,
    /// shim returns `EFI_SECURITY_VIOLATION`.
    Refused,
}

/// The rule of `verify_sbat_section` (`pe.c`) for an image with no usable `.sbat` section (no section, or one of size
/// zero: shim tests `SBATBase == NULL || SBATSize == 0`).
///
/// An empty `level` (shim's `list_empty(&sbat_var)`) accepts the image whatever the loader. Note that the header row
/// `sbat,1,<datestamp>` is an ordinary entry, so a level holding only the header is **not** empty and refuses under
/// [`LoaderKind::Shim`]. With a non-empty level the loader decides: [`LoaderKind::Shim`] refuses,
/// [`LoaderKind::ShimLockProtocol`] accepts (the source comment says SBAT is mandatory for binaries loaded by shim but
/// optional for those verified through the protocol). Not modelled: with Secure Boot off `shim_verify` returns before
/// any SBAT check.
#[must_use]
pub fn evaluate_missing_section(level: &[LevelEntry<'_>], loader: LoaderKind) -> MissingSection {
    if level.is_empty() {
        return MissingSection::Accepted;
    }
    match loader {
        LoaderKind::Shim => MissingSection::Refused,
        LoaderKind::ShimLockProtocol => MissingSection::Accepted,
    }
}

/// The `SbatPolicy` values shim reads from its `SbatPolicy` variable (`POLICY_*` in `include/sbat.h`; read by
/// `set_sbat_uefi_variable` in `sbat.c`). sbkit does not execute the policy: the caller says which one applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbatPolicy {
    /// `POLICY_LATEST` (1): apply the shim build's latest revocation payload.
    Latest,
    /// `POLICY_AUTOMATIC` (2): apply the automatic payload (also the default when the variable is unreadable).
    Automatic,
    /// `POLICY_RESET` (3): reset to the original payload; shim refuses this while Secure Boot is on and uses the
    /// automatic payload instead.
    Reset,
}

impl SbatPolicy {
    /// The byte shim stores for this policy.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            SbatPolicy::Latest => 1,
            SbatPolicy::Automatic => 2,
            SbatPolicy::Reset => 3,
        }
    }

    /// The policy for a stored byte, or `None` for any other value, including shim's internal `POLICY_NOTREAD` (255).
    /// shim treats an unrecognised value as invalid: automatic under Secure Boot, a reset otherwise.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<SbatPolicy> {
        match byte {
            1 => Some(SbatPolicy::Latest),
            2 => Some(SbatPolicy::Automatic),
            3 => Some(SbatPolicy::Reset),
            _ => None,
        }
    }
}

/// The datestamp of `SBAT_VAR_ORIGINAL` (`include/sbat_var_defs.h`): the payload `sbat,1,2021030218` with no
/// revocations.
pub const ORIGINAL_DATESTAMP: &str = "2021030218";

/// The header datestamp (`YYYYMMDDCC`) of an `SbatLevel` payload: the third column of its first row, when that row's
/// component is `sbat` (shim's `preserve_sbat_uefi_variable` requires the variable to start with `sbat,` and reads its
/// third field).
///
/// This is only exposed, not validated: shim does not check that it is ten digits. It compares only the first ten
/// bytes of two datestamps with `strncmp` (the length of `SBAT_VAR_ORIGINAL_DATE`) and never replaces a payload with
/// one that is not newer, except on a reset (which skips that check).
#[must_use]
pub fn datestamp<'a>(level: &[LevelEntry<'a>]) -> Option<&'a str> {
    let first = level.first()?;
    if first.component != "sbat" {
        return None;
    }
    first.datestamp
}

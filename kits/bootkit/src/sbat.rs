//! SBAT metadata text: the `.sbat` section of an image and the `SbatLevel` payload.
//!
//! Source: shim `SBAT.md` (read raw 2026-12-05). The text is ASCII comma separated values.
//! Each line is `component_name,component_generation` optionally followed by `vendor_name`,
//! `vendor_package_name`, `vendor_version` and `vendor_url`; the `SbatLevel` examples use only the
//! first two fields. This module **describes**; comparing generations against a level is
//! `sbkit`'s.
//!
//! [`parse_level`] reads an `SbatLevel` payload as the section "UEFI SBAT Variable content" shows it:
//! lines of a name and its minimum generation number. The names of the examples are a component
//! (`grub`) or a component, a dot and a product (`grub.fedora`, a product-specific number). The
//! section also mentions version-specific numbers but shows no form for them, and it describes no
//! "previous", "latest" or "automatic" policy, so none of these is interpreted.
//!
//! Policies this module adds (the document does not state them): the generation is read as a
//! decimal `u32`; blank lines are skipped; trailing NUL bytes (section padding) are ignored;
//! everything after the fifth comma stays in the URL field.
//!
//! [`section`] finds the `.sbat` section of a PE image through `pekit`'s headers and section table and
//! returns its raw bytes for [`parse`]; [`parse_image`] does both. The name comparison is local, because
//! `pekit` has no section-by-name lookup. Nothing is sized from a number in the image: the section
//! table is bounded by `pekit`'s cap and the returned slice is a borrowed range inside the buffer.

use alloc::vec::Vec;
use pekit::header::Headers;
use pekit::section::SectionTable;
use pekit::{Limits, bytes};

/// Why SBAT text was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbatError {
    /// A byte outside ASCII.
    NotAscii,
    /// A line with no generation field (1-based line number).
    MissingGeneration(usize),
    /// A generation that is not a decimal `u32` (1-based line number).
    BadGeneration(usize),
    /// A line with an empty component name (1-based line number).
    EmptyComponent(usize),
}

/// One SBAT line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    /// `component_name`.
    pub component: &'a str,
    /// `component_generation`.
    pub generation: u32,
    /// `vendor_name`, when present.
    pub vendor_name: Option<&'a str>,
    /// `vendor_package_name`, when present.
    pub package_name: Option<&'a str>,
    /// `vendor_version`, when present.
    pub version: Option<&'a str>,
    /// `vendor_url`, when present.
    pub url: Option<&'a str>,
}

/// Parse SBAT text into its entries, in file order.
///
/// # Errors
///
/// See [`SbatError`].
pub fn parse(data: &[u8]) -> Result<Vec<Entry<'_>>, SbatError> {
    let mut out = Vec::new();
    for (n, line) in lines(data)? {
        let (component, generation, rest) = head(n, line)?;
        let mut f = rest.into_iter().flat_map(|r| r.splitn(4, ','));
        out.push(Entry {
            component,
            generation,
            vendor_name: f.next(),
            package_name: f.next(),
            version: f.next(),
            url: f.next(),
        });
    }
    Ok(out)
}

/// The non-blank lines with their 1-based numbers, after the ASCII check and without NUL padding.
fn lines(data: &[u8]) -> Result<impl Iterator<Item = (usize, &str)>, SbatError> {
    let end = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let text = core::str::from_utf8(&data[..end]).map_err(|_| SbatError::NotAscii)?;
    if !text.is_ascii() {
        return Err(SbatError::NotAscii);
    }
    Ok(text
        .split('\n')
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(i, line)| (i + 1, line)))
}

/// The name, the generation and whatever follows the second comma.
fn head(n: usize, line: &str) -> Result<(&str, u32, Option<&str>), SbatError> {
    let mut f = line.splitn(3, ',');
    let component = f.next().unwrap_or("");
    if component.is_empty() {
        return Err(SbatError::EmptyComponent(n));
    }
    let gen_text = f.next().ok_or(SbatError::MissingGeneration(n))?;
    let generation = gen_text.parse().map_err(|_| SbatError::BadGeneration(n))?;
    Ok((component, generation, f.next()))
}

/// One line of an `SbatLevel` payload: a name and the minimum generation number set for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Minimum<'a> {
    /// The name as written.
    pub name: &'a str,
    /// The minimum generation number.
    pub generation: u32,
    /// Whatever follows the second comma, as written. The examples have nothing there, and it is
    /// not interpreted.
    pub rest: Option<&'a str>,
}

impl<'a> Minimum<'a> {
    /// `(component, product)` when the name has the product-specific form of the examples,
    /// `component.product`, split at the first dot; `None` for a name without a dot (a global
    /// number) or with nothing on one side of it.
    #[must_use]
    pub fn product_specific(&self) -> Option<(&'a str, &'a str)> {
        self.name
            .split_once('.')
            .filter(|(c, p)| !c.is_empty() && !p.is_empty())
    }
}

/// A parsed `SbatLevel` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Level<'a> {
    /// Every line, in file order, repeated names included.
    pub minimums: Vec<Minimum<'a>>,
}

impl Level<'_> {
    /// The generation on the first line named `sbat`, which "defines the version of the format of
    /// the revocation metadata itself"; `None` when there is no such line.
    #[must_use]
    pub fn format_generation(&self) -> Option<u32> {
        self.minimums
            .iter()
            .find(|m| m.name == "sbat")
            .map(|m| m.generation)
    }
}

/// Parse an `SbatLevel` payload (the variable's data) into its minimum generation
/// numbers. Nothing is compared and nothing is judged.
///
/// # Errors
///
/// See [`SbatError`].
pub fn parse_level(data: &[u8]) -> Result<Level<'_>, SbatError> {
    let mut minimums = Vec::new();
    for (n, line) in lines(data)? {
        let (name, generation, rest) = head(n, line)?;
        minimums.push(Minimum {
            name,
            generation,
            rest,
        });
    }
    Ok(Level { minimums })
}

/// The name of the section that carries SBAT metadata, as shim `SBAT.md` writes it.
pub const SECTION_NAME: &[u8] = b".sbat";

/// Why the `.sbat` section of an image could not be handed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionError {
    /// `pekit` refused the headers, the section table or the section's raw range.
    Pe(pekit::Error),
    /// No section is named `.sbat`.
    Missing,
    /// More than one section is named `.sbat`; which one a loader reads is not stated, so none is
    /// chosen.
    Duplicate,
}

/// Why [`parse_image`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageError {
    /// The section could not be found or read.
    Section(SectionError),
    /// The section's text was rejected by [`parse`].
    Text(SbatError),
}

/// The raw bytes of the `.sbat` section of a PE image: the file range `PointerToRawData ..
/// PointerToRawData + SizeOfRawData` (padding included; [`parse`] ignores trailing NULs).
///
/// The name must be exactly `.sbat` (the eight-byte field is NUL padded, so `.sbatx` does not match).
/// The comparison is `pekit`'s `name_bytes()`, which stops at the first NUL, so a field of `.sbat`, a NUL
/// and then other bytes also matches.
/// A section with `SizeOfRawData` zero gives an empty slice. Only the headers and the section table
/// are read, not the certificate table, so an image whose signature block is odd still gives its
/// section. Nothing is judged: whether the metadata is acceptable is `sbkit`'s.
///
/// # Errors
///
/// See [`SectionError`].
pub fn section(image: &[u8]) -> Result<&[u8], SectionError> {
    let limits = Limits::default();
    let headers = Headers::parse(image, &limits).map_err(SectionError::Pe)?;
    let table = SectionTable::parse(
        image,
        headers.section_table_offset(),
        headers.number_of_sections(),
        &limits,
    )
    .map_err(SectionError::Pe)?;
    let mut named = table
        .sections()
        .iter()
        .filter(|s| s.name_bytes() == SECTION_NAME);
    let found = named.next().ok_or(SectionError::Missing)?;
    if named.next().is_some() {
        return Err(SectionError::Duplicate);
    }
    if !found.reads_file_bytes() {
        return Ok(&[]);
    }
    let range = found.raw_range();
    bytes::slice(image, range.start, range.end - range.start).map_err(SectionError::Pe)
}

/// [`section`] then [`parse`].
///
/// # Errors
///
/// See [`ImageError`].
pub fn parse_image(image: &[u8]) -> Result<Vec<Entry<'_>>, ImageError> {
    let text = section(image).map_err(ImageError::Section)?;
    parse(text).map_err(ImageError::Text)
}

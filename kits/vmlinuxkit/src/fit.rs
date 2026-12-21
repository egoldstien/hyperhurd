//! Flattened Image Tree (FIT) reader: a FIT is a flattened devicetree whose root has `images` and
//! `configurations` nodes. The property and node names are those of U-Boot's `source_file_format`
//! document at tag v2024.01 (`docs/sources.md`, "Re-verification for the M7 slice"). Declared hashes are
//! checked by [`FitImage::check_hash`]: CRC-32 in this crate, SHA-1 and SHA-256 by the caller's
//! [`DigestProvider`].

use crate::Error;
use crate::crc32::crc32;
use crate::fdt::{Children, Fdt, Node};

fn str_prop<'a>(n: &Node<'a>, name: &str) -> Result<Option<&'a str>, Error> {
    match n.property(name)? {
        None => Ok(None),
        Some(p) => p.as_str().map(Some).ok_or(Error::Malformed),
    }
}

fn cells_prop(n: &Node<'_>, name: &str) -> Result<Option<u64>, Error> {
    match n.property(name)? {
        None => Ok(None),
        Some(p) => p.as_cells().map(Some).ok_or(Error::Malformed),
    }
}

fn unit_name<'a>(n: &Node<'a>) -> Result<&'a str, Error> {
    n.name_str().ok_or(Error::Malformed)
}

/// A digest the caller computes for [`FitImage::check_hash`]; this crate implements no cryptographic hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-1, 20 bytes (`algo` "sha1").
    Sha1,
    /// SHA-256, 32 bytes (`algo` "sha256").
    Sha256,
}

impl DigestAlgorithm {
    /// The digest size in bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// The caller's hash functions.
pub trait DigestProvider {
    /// Writes the digest of `data` into `out`, which is exactly [`DigestAlgorithm::size`] bytes long, and returns
    /// true. Returns false when this provider does not implement the algorithm; `out` is then ignored.
    fn digest(&mut self, algorithm: DigestAlgorithm, data: &[u8], out: &mut [u8]) -> bool;
}

/// A [`DigestProvider`] with no algorithm: only CRC-32 can be checked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoDigests;

impl DigestProvider for NoDigests {
    fn digest(&mut self, _: DigestAlgorithm, _: &[u8], _: &mut [u8]) -> bool {
        false
    }
}

/// The result of checking one `hash-*` node against the image bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashCheck {
    /// The declared value is the digest of the image bytes.
    Match,
    /// It is not, or it has the wrong length for the algorithm.
    Mismatch,
    /// The algorithm is not `crc32`, `sha1` or `sha256`, or the provider does not implement it.
    Unsupported,
}

/// A FIT: the tree plus its two mandatory top-level nodes.
#[derive(Debug, Clone, Copy)]
pub struct Fit<'a> {
    fdt: Fdt<'a>,
    images: Node<'a>,
    configurations: Node<'a>,
}

impl<'a> Fit<'a> {
    /// Reads the tree and finds `/images` and `/configurations`.
    ///
    /// # Errors
    ///
    /// Those of [`Fdt::parse`] and the tree walk; [`Error::Missing`] when either top-level node is
    /// absent (the blob is a plain devicetree).
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        let fdt = Fdt::parse(d)?;
        let root = fdt.root()?;
        let images = root.child("images")?.ok_or(Error::Missing)?;
        let configurations = root.child("configurations")?.ok_or(Error::Missing)?;
        Ok(Self {
            fdt,
            images,
            configurations,
        })
    }

    /// The underlying devicetree.
    #[must_use]
    pub const fn fdt(&self) -> &Fdt<'a> {
        &self.fdt
    }

    /// The image nodes, in file order.
    #[must_use]
    pub const fn images(&self) -> Images<'a> {
        Images {
            fit: *self,
            it: self.images.children(),
        }
    }

    /// The image node with this unit name.
    ///
    /// # Errors
    ///
    /// A tree error, or [`Error::Malformed`] when the node's properties are not of the types the format
    /// gives them.
    pub fn image(&self, name: &str) -> Result<Option<FitImage<'a>>, Error> {
        match self.images.child(name)? {
            Some(n) => FitImage::from_node(self.fdt, n).map(Some),
            None => Ok(None),
        }
    }

    /// The configuration nodes, in file order.
    #[must_use]
    pub const fn configurations(&self) -> Configurations<'a> {
        Configurations {
            it: self.configurations.children(),
        }
    }

    /// The unit name the `default` property of `/configurations` selects.
    ///
    /// # Errors
    ///
    /// A tree error, or [`Error::Malformed`] when `default` is not a string.
    pub fn default_name(&self) -> Result<Option<&'a str>, Error> {
        str_prop(&self.configurations, "default")
    }

    /// The configuration the `default` property selects. `None` when there is no `default` or no
    /// configuration of that name.
    ///
    /// # Errors
    ///
    /// A tree error.
    pub fn default_configuration(&self) -> Result<Option<Configuration<'a>>, Error> {
        let Some(name) = self.default_name()? else {
            return Ok(None);
        };
        for c in self.configurations() {
            let c = c?;
            if c.name == name {
                return Ok(Some(c));
            }
        }
        Ok(None)
    }

    /// The image the `kernel` property of a configuration names.
    ///
    /// # Errors
    ///
    /// A tree error.
    pub fn kernel_of(&self, conf: &Configuration<'a>) -> Result<Option<FitImage<'a>>, Error> {
        match conf.kernel {
            Some(name) => self.image(name),
            None => Ok(None),
        }
    }

    /// The kernel image of the default configuration.
    ///
    /// # Errors
    ///
    /// A tree error.
    pub fn default_kernel(&self) -> Result<Option<FitImage<'a>>, Error> {
        match self.default_configuration()? {
            Some(c) => self.kernel_of(&c),
            None => Ok(None),
        }
    }
}

/// One configuration node: which images boot together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Configuration<'a> {
    /// The unit name.
    pub name: &'a str,
    /// The `description` property.
    pub description: Option<&'a str>,
    /// The `kernel` property: the unit name of the kernel image.
    pub kernel: Option<&'a str>,
    /// The `firmware` property: the unit name of a firmware image (control passes to it when both are given).
    pub firmware: Option<&'a str>,
    /// The first string of the `fdt` property: the unit name of the devicetree image.
    pub fdt: Option<&'a str>,
}

impl<'a> Configuration<'a> {
    fn from_node(n: &Node<'a>) -> Result<Self, Error> {
        let fdt = match n.property("fdt")? {
            None => None,
            Some(p) => p.strings().and_then(|mut s| s.next()),
        };
        Ok(Self {
            name: unit_name(n)?,
            description: str_prop(n, "description")?,
            kernel: str_prop(n, "kernel")?,
            firmware: str_prop(n, "firmware")?,
            fdt,
        })
    }
}

/// Iterator over `/configurations`.
#[derive(Debug, Clone)]
pub struct Configurations<'a> {
    it: Children<'a>,
}

impl<'a> Iterator for Configurations<'a> {
    type Item = Result<Configuration<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let n = match self.it.next()? {
            Ok(n) => n,
            Err(e) => return Some(Err(e)),
        };
        Some(Configuration::from_node(&n))
    }
}

/// Where an image's bytes are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImageData<'a> {
    /// The `data` property, inside the FIT.
    Inline(&'a [u8]),
    /// `data-offset` and `data-size`: after the devicetree, from the next 4-byte boundary.
    External {
        /// Offset of the data in the image store.
        offset: u64,
        /// Size of the data.
        size: u64,
    },
    /// `data-position` and `data-size`: at a fixed offset from the start of the FIT.
    Position {
        /// The offset from the start of the FIT.
        offset: u64,
        /// Size of the data.
        size: u64,
    },
    /// None of the three is present.
    Absent,
}

/// One image node.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct FitImage<'a> {
    /// The unit name.
    pub name: &'a str,
    /// The `description` property.
    pub description: Option<&'a str>,
    /// The `type` property (`kernel`, `kernel_noload`, `flat_dt`, `ramdisk`, ...).
    pub image_type: Option<&'a str>,
    /// The `os` property.
    pub os: Option<&'a str>,
    /// The `arch` property.
    pub arch: Option<&'a str>,
    /// The `compression` property.
    pub compression: Option<&'a str>,
    /// The `load` address; four or eight bytes in the file, widened.
    pub load: Option<u64>,
    /// The `entry` address; four or eight bytes in the file, widened.
    pub entry: Option<u64>,
    /// Where the bytes are.
    pub data: ImageData<'a>,
    node: Node<'a>,
    fdt: Fdt<'a>,
}

impl<'a> FitImage<'a> {
    fn from_node(fdt: Fdt<'a>, n: Node<'a>) -> Result<Self, Error> {
        let size = cells_prop(&n, "data-size")?;
        // The order of U-Boot's `fit_image_get_data` (`boot/image-fit.c`, v2025.10): `data-position`, then
        // `data-offset`, then the `data` property.
        let data = if let Some(offset) = cells_prop(&n, "data-position")? {
            ImageData::Position {
                offset,
                size: size.ok_or(Error::Malformed)?,
            }
        } else if let Some(offset) = cells_prop(&n, "data-offset")? {
            ImageData::External {
                offset,
                size: size.ok_or(Error::Malformed)?,
            }
        } else if let Some(p) = n.property("data")? {
            ImageData::Inline(p.value)
        } else {
            ImageData::Absent
        };
        Ok(Self {
            name: unit_name(&n)?,
            description: str_prop(&n, "description")?,
            image_type: str_prop(&n, "type")?,
            os: str_prop(&n, "os")?,
            arch: str_prop(&n, "arch")?,
            compression: str_prop(&n, "compression")?,
            load: cells_prop(&n, "load")?,
            entry: cells_prop(&n, "entry")?,
            data,
            node: n,
            fdt,
        })
    }

    /// Whether `type` is `kernel` or `kernel_noload`.
    #[must_use]
    pub fn is_kernel(&self) -> bool {
        matches!(self.image_type, Some("kernel" | "kernel_noload"))
    }

    /// The image bytes: the range a `data-position` or a `data-offset` names, or the `data` property.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when an external range leaves the input, [`Error::Missing`] when there is no data.
    pub fn data(&self) -> Result<&'a [u8], Error> {
        match self.data {
            ImageData::Inline(d) => Ok(d),
            ImageData::External { offset, size } => {
                let total =
                    usize::try_from(self.fdt.header().totalsize).map_err(|_| Error::OutOfRange)?;
                let store = total.checked_add(3).ok_or(Error::OutOfRange)? & !3;
                let start = usize::try_from(offset)
                    .ok()
                    .and_then(|o| store.checked_add(o))
                    .ok_or(Error::OutOfRange)?;
                self.range(start, size)
            }
            ImageData::Position { offset, size } => {
                let start = usize::try_from(offset).map_err(|_| Error::OutOfRange)?;
                self.range(start, size)
            }
            ImageData::Absent => Err(Error::Missing),
        }
    }

    /// `size` bytes of the input from `start`.
    fn range(&self, start: usize, size: u64) -> Result<&'a [u8], Error> {
        let len = usize::try_from(size).map_err(|_| Error::OutOfRange)?;
        crate::bytes::slice(self.fdt.blob(), start, len).map_err(|_| Error::OutOfRange)
    }

    /// Checks one of this image's [`Self::hashes`] over [`Self::data`] (the stored, possibly compressed, bytes).
    /// A `crc32` value is four bytes, big-endian, as U-Boot stores it; `sha1` and `sha256` are computed by
    /// `digests`. Other algorithms are [`HashCheck::Unsupported`] and the data is not read.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when the node has no `algo` or no `value`, and those of [`Self::data`].
    pub fn check_hash(
        &self,
        hash: &Hash<'a>,
        digests: &mut dyn DigestProvider,
    ) -> Result<HashCheck, Error> {
        let algo = hash.algo.ok_or(Error::Missing)?;
        let algorithm = match algo {
            "crc32" => None,
            "sha1" => Some(DigestAlgorithm::Sha1),
            "sha256" => Some(DigestAlgorithm::Sha256),
            _ => return Ok(HashCheck::Unsupported),
        };
        let value = hash.value.ok_or(Error::Missing)?;
        let data = self.data()?;
        let matches = match algorithm {
            None => value == crc32(data).to_be_bytes(),
            Some(a) => {
                let mut buffer = [0u8; 32];
                let out = &mut buffer[..a.size()];
                if !digests.digest(a, data, out) {
                    return Ok(HashCheck::Unsupported);
                }
                value == &*out
            }
        };
        Ok(if matches {
            HashCheck::Match
        } else {
            HashCheck::Mismatch
        })
    }

    /// The `hash-*` sub-nodes: the checksums the image declares.
    #[must_use]
    pub const fn hashes(&self) -> Hashes<'a> {
        Hashes {
            it: self.node.children(),
        }
    }
}

/// Iterator over `/images`.
#[derive(Debug, Clone)]
pub struct Images<'a> {
    fit: Fit<'a>,
    it: Children<'a>,
}

impl<'a> Iterator for Images<'a> {
    type Item = Result<FitImage<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let n = match self.it.next()? {
            Ok(n) => n,
            Err(e) => return Some(Err(e)),
        };
        Some(FitImage::from_node(self.fit.fdt, n))
    }
}

/// A hash node declared on an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Hash<'a> {
    /// The unit name (`hash-1`).
    pub name: &'a str,
    /// The `algo` property (`crc32`, `sha1`, `sha256`, ...).
    pub algo: Option<&'a str>,
    /// The `value` property: the digest bytes.
    pub value: Option<&'a [u8]>,
}

/// Iterator over the hash nodes of an image.
#[derive(Debug, Clone)]
pub struct Hashes<'a> {
    it: Children<'a>,
}

impl<'a> Iterator for Hashes<'a> {
    type Item = Result<Hash<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let n = match self.it.next()? {
                Ok(n) => n,
                Err(e) => return Some(Err(e)),
            };
            if !n.name().starts_with(b"hash") {
                continue;
            }
            return Some(hash_of(&n));
        }
    }
}

fn hash_of<'a>(n: &Node<'a>) -> Result<Hash<'a>, Error> {
    Ok(Hash {
        name: unit_name(n)?,
        algo: str_prop(n, "algo")?,
        value: n.property("value")?.map(|p| p.value),
    })
}

//! Flattened devicetree (DTB) reader: the header, the memory reservation block and a walk over the
//! structure block, with no allocation. The layout is the Devicetree Specification v0.4, chapter 5
//! (`docs/sources.md`, "Re-verification for the M7 slice").

use crate::Error;
use crate::bytes::{Endian, slice, u32_e, u64_e};

const MAGIC: u32 = 0xd00d_feed;
const HEADER_LEN: usize = 40;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// Deepest node nesting the walkers follow. Real trees are under ten deep; the cap bounds a hostile one.
pub const MAX_DEPTH: usize = 64;

/// Longest property name (without its NUL) the walkers read. Every property looks its name up in the strings block,
/// so without a bound one long name shared by many properties makes a walk quadratic.
pub const MAX_PROPERTY_NAME: usize = 255;

fn us(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

fn align4(v: usize) -> Result<usize, Error> {
    v.checked_add(3).map(|x| x & !3).ok_or(Error::OutOfRange)
}

fn be32(d: &[u8], off: usize) -> Result<u32, Error> {
    u32_e(d, off, Endian::Big)
}

/// The ten big-endian words of the header, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FdtHeader {
    /// Total size of the blob, including free space between and after the blocks.
    pub totalsize: u32,
    /// Offset of the structure block.
    pub off_dt_struct: u32,
    /// Offset of the strings block.
    pub off_dt_strings: u32,
    /// Offset of the memory reservation block.
    pub off_mem_rsvmap: u32,
    /// Version of the format; 17 for the layout this crate reads.
    pub version: u32,
    /// Lowest version this one is backwards compatible with; 16 for version 17.
    pub last_comp_version: u32,
    /// Physical id of the boot CPU.
    pub boot_cpuid_phys: u32,
    /// Length of the strings block.
    pub size_dt_strings: u32,
    /// Length of the structure block.
    pub size_dt_struct: u32,
}

impl FdtHeader {
    /// The magic at offset 0, big-endian.
    pub const MAGIC: u32 = MAGIC;

    /// Reads the 40-byte header and checks the magic and the version rules, but not the block bounds
    /// (that is [`Fdt::parse`]).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] under 40 bytes, [`Error::BadMagic`], [`Error::Unsupported`] when the version
    /// is below 17 (the header is shorter, which this crate does not read) or `last_comp_version` is
    /// above 17 (a reader of version 17 accepts only trees compatible with it).
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        slice(d, 0, HEADER_LEN)?;
        if be32(d, 0)? != MAGIC {
            return Err(Error::BadMagic);
        }
        let h = Self {
            totalsize: be32(d, 4)?,
            off_dt_struct: be32(d, 8)?,
            off_dt_strings: be32(d, 12)?,
            off_mem_rsvmap: be32(d, 16)?,
            version: be32(d, 20)?,
            last_comp_version: be32(d, 24)?,
            boot_cpuid_phys: be32(d, 28)?,
            size_dt_strings: be32(d, 32)?,
            size_dt_struct: be32(d, 36)?,
        };
        if h.version < 17 || h.last_comp_version > 17 {
            return Err(Error::Unsupported);
        }
        Ok(h)
    }
}

/// One entry of the memory reservation block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    /// Physical address.
    pub address: u64,
    /// Size in bytes.
    pub size: u64,
}

/// A property: a name from the strings block and a byte value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Property<'a> {
    /// The property name (no NUL).
    pub name: &'a [u8],
    /// The value, without the alignment padding.
    pub value: &'a [u8],
}

impl<'a> Property<'a> {
    /// The value as a 32-bit big-endian cell, when it is exactly four bytes.
    #[must_use]
    pub fn as_u32(&self) -> Option<u32> {
        be32(self.value, 0).ok().filter(|_| self.value.len() == 4)
    }

    /// The value as one or two cells (four or eight bytes), widened.
    #[must_use]
    pub fn as_cells(&self) -> Option<u64> {
        match self.value.len() {
            4 => self.as_u32().map(u64::from),
            8 => u64_e(self.value, 0, Endian::Big).ok(),
            _ => None,
        }
    }

    /// The value as one string: UTF-8, ending in a single NUL.
    #[must_use]
    pub fn as_str(&self) -> Option<&'a str> {
        let (last, body) = self.value.split_last()?;
        if *last != 0 || body.contains(&0) {
            return None;
        }
        core::str::from_utf8(body).ok()
    }

    /// The value as a list of strings (`"a\0b\0"`), when it is non-empty, UTF-8 and ends in a NUL.
    #[must_use]
    pub fn strings(&self) -> Option<core::str::Split<'a, char>> {
        let (last, body) = self.value.split_last()?;
        if *last != 0 {
            return None;
        }
        core::str::from_utf8(body).ok().map(|s| s.split('\0'))
    }
}

enum Raw<'a> {
    Begin(&'a [u8]),
    EndNode,
    Prop(Property<'a>),
    End,
}

/// A validated flattened devicetree: the blocks are bounds-checked, nothing is copied.
#[derive(Debug, Clone, Copy)]
pub struct Fdt<'a> {
    header: FdtHeader,
    blob: &'a [u8],
    data: &'a [u8],
    structure: &'a [u8],
    strings: &'a [u8],
    rsvmap: usize,
}

impl<'a> Fdt<'a> {
    /// Checks the header and that the three blocks lie inside `totalsize` and the input.
    ///
    /// # Errors
    ///
    /// Those of [`FdtHeader::parse`]; [`Error::Truncated`] when the input is shorter than `totalsize`;
    /// [`Error::Malformed`] when a block starts inside the header, the reservation block is not
    /// 8-byte aligned or the structure block not 4-byte aligned; [`Error::OutOfRange`] when a block
    /// leaves `totalsize`.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        let header = FdtHeader::parse(d)?;
        let total = us(header.totalsize);
        if total < HEADER_LEN {
            return Err(Error::OutOfRange);
        }
        let data = d.get(..total).ok_or(Error::Truncated)?;
        let (st, sts) = (us(header.off_dt_struct), us(header.off_dt_strings));
        let rsv = us(header.off_mem_rsvmap);
        if st < HEADER_LEN || sts < HEADER_LEN || rsv < HEADER_LEN {
            return Err(Error::Malformed);
        }
        if rsv % 8 != 0 || st % 4 != 0 {
            return Err(Error::Malformed);
        }
        if rsv > total {
            return Err(Error::OutOfRange);
        }
        let structure =
            slice(data, st, us(header.size_dt_struct)).map_err(|_| Error::OutOfRange)?;
        let strings =
            slice(data, sts, us(header.size_dt_strings)).map_err(|_| Error::OutOfRange)?;
        Ok(Self {
            header,
            blob: d,
            data,
            structure,
            strings,
            rsvmap: rsv,
        })
    }

    /// The header as stored.
    #[must_use]
    pub const fn header(&self) -> &FdtHeader {
        &self.header
    }

    /// The whole input the tree was parsed from (a FIT with external data has more after `totalsize`).
    #[must_use]
    pub const fn blob(&self) -> &'a [u8] {
        self.blob
    }

    /// The memory reservation entries, up to the all-zero terminator.
    #[must_use]
    pub const fn reservations(&self) -> Reservations<'a> {
        Reservations {
            data: self.data,
            off: self.rsvmap,
            done: false,
        }
    }

    fn raw(&self, mut off: usize) -> Result<(Raw<'a>, usize), Error> {
        loop {
            let t = be32(self.structure, off)?;
            off += 4;
            match t {
                FDT_NOP => {}
                FDT_BEGIN_NODE => {
                    let rest = self.structure.get(off..).ok_or(Error::Truncated)?;
                    let n = rest.iter().position(|&b| b == 0).ok_or(Error::Truncated)?;
                    let next = align4(off + n + 1)?;
                    if next > self.structure.len() {
                        return Err(Error::Truncated);
                    }
                    return Ok((Raw::Begin(&rest[..n]), next));
                }
                FDT_END_NODE => return Ok((Raw::EndNode, off)),
                FDT_PROP => {
                    let len = us(be32(self.structure, off)?);
                    let nameoff = us(be32(self.structure, off + 4)?);
                    let vstart = off + 8;
                    let value = slice(self.structure, vstart, len)?;
                    let next = align4(vstart + len)?;
                    if next > self.structure.len() {
                        return Err(Error::Truncated);
                    }
                    let tail = self.strings.get(nameoff..).ok_or(Error::OutOfRange)?;
                    let window = tail.get(..tail.len().min(MAX_PROPERTY_NAME + 1));
                    let window = window.ok_or(Error::OutOfRange)?;
                    let n = match window.iter().position(|&b| b == 0) {
                        Some(n) => n,
                        None if window.len() > MAX_PROPERTY_NAME => return Err(Error::Limit),
                        None => return Err(Error::OutOfRange),
                    };
                    return Ok((
                        Raw::Prop(Property {
                            name: &tail[..n],
                            value,
                        }),
                        next,
                    ));
                }
                FDT_END => return Ok((Raw::End, off)),
                _ => return Err(Error::Malformed),
            }
        }
    }

    /// The root node: the structure block must open with a `FDT_BEGIN_NODE`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when it does not, or the token stream is damaged.
    pub fn root(&self) -> Result<Node<'a>, Error> {
        match self.raw(0)? {
            (Raw::Begin(name), body) => Ok(Node {
                fdt: *self,
                name,
                body,
            }),
            _ => Err(Error::Malformed),
        }
    }

    /// Walks every token of the structure block in order.
    #[must_use]
    pub const fn walk(&self) -> Walk<'a> {
        Walk {
            fdt: *self,
            off: 0,
            depth: 0,
            root_seen: false,
            done: false,
        }
    }
}

/// Iterator over the memory reservation block.
#[derive(Debug, Clone)]
pub struct Reservations<'a> {
    data: &'a [u8],
    off: usize,
    done: bool,
}

impl Iterator for Reservations<'_> {
    type Item = Result<Reservation, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let r = u64_e(self.data, self.off, Endian::Big)
            .and_then(|a| u64_e(self.data, self.off + 8, Endian::Big).map(|s| (a, s)));
        match r {
            Err(_) => {
                self.done = true;
                Some(Err(Error::Truncated))
            }
            Ok((0, 0)) => {
                self.done = true;
                None
            }
            Ok((address, size)) => {
                self.off += 16;
                Some(Ok(Reservation { address, size }))
            }
        }
    }
}

/// One token of the structure block, with nesting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event<'a> {
    /// A node opens; `depth` counts the enclosing nodes (the root is 0).
    BeginNode {
        /// Nesting depth of the node.
        depth: usize,
        /// The unit name (with unit address), no NUL.
        name: &'a [u8],
    },
    /// A property of the node at `depth`.
    Property {
        /// Nesting depth of the owning node.
        depth: usize,
        /// The property.
        prop: Property<'a>,
    },
    /// The node at `depth` closes.
    EndNode {
        /// Nesting depth of the node.
        depth: usize,
    },
}

/// Iterator over the structure block; `FDT_NOP` is skipped and `FDT_END` ends the iteration.
#[derive(Debug, Clone)]
pub struct Walk<'a> {
    fdt: Fdt<'a>,
    off: usize,
    depth: usize,
    root_seen: bool,
    done: bool,
}

impl<'a> Iterator for Walk<'a> {
    type Item = Result<Event<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let r = self.step();
        if !matches!(r, Ok(Some(_))) {
            self.done = true;
        }
        r.transpose()
    }
}

impl<'a> Walk<'a> {
    fn step(&mut self) -> Result<Option<Event<'a>>, Error> {
        let (tok, next) = self.fdt.raw(self.off)?;
        self.off = next;
        match tok {
            Raw::Begin(name) => {
                if self.depth == 0 && self.root_seen {
                    return Err(Error::Malformed);
                }
                if self.depth >= MAX_DEPTH {
                    return Err(Error::Limit);
                }
                self.root_seen = true;
                let depth = self.depth;
                self.depth += 1;
                Ok(Some(Event::BeginNode { depth, name }))
            }
            Raw::Prop(prop) => {
                if self.depth == 0 {
                    return Err(Error::Malformed);
                }
                Ok(Some(Event::Property {
                    depth: self.depth - 1,
                    prop,
                }))
            }
            Raw::EndNode => {
                if self.depth == 0 {
                    return Err(Error::Malformed);
                }
                self.depth -= 1;
                Ok(Some(Event::EndNode { depth: self.depth }))
            }
            Raw::End => {
                if self.depth != 0 || !self.root_seen {
                    return Err(Error::Malformed);
                }
                Ok(None)
            }
        }
    }
}

/// A node of a tree: its name and where its body starts.
#[derive(Debug, Clone, Copy)]
pub struct Node<'a> {
    fdt: Fdt<'a>,
    name: &'a [u8],
    body: usize,
}

impl<'a> Node<'a> {
    /// The unit name, no NUL; empty for the root.
    #[must_use]
    pub const fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The unit name as UTF-8, when it is.
    #[must_use]
    pub fn name_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.name).ok()
    }

    /// The tree the node belongs to.
    #[must_use]
    pub const fn fdt(&self) -> &Fdt<'a> {
        &self.fdt
    }

    /// The node's properties, which the format puts before any child.
    #[must_use]
    pub const fn properties(&self) -> Properties<'a> {
        Properties {
            fdt: self.fdt,
            off: self.body,
            done: false,
        }
    }

    /// The node's direct children, in order.
    #[must_use]
    pub const fn children(&self) -> Children<'a> {
        Children {
            fdt: self.fdt,
            off: self.body,
            done: false,
        }
    }

    /// The first property with this name.
    ///
    /// # Errors
    ///
    /// The first error met while reading properties.
    pub fn property(&self, name: &str) -> Result<Option<Property<'a>>, Error> {
        for p in self.properties() {
            let p = p?;
            if p.name == name.as_bytes() {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }

    /// The first child with exactly this unit name.
    ///
    /// # Errors
    ///
    /// The first error met while reading children.
    pub fn child(&self, name: &str) -> Result<Option<Node<'a>>, Error> {
        for c in self.children() {
            let c = c?;
            if c.name == name.as_bytes() {
                return Ok(Some(c));
            }
        }
        Ok(None)
    }
}

/// Iterator over a node's properties.
#[derive(Debug, Clone)]
pub struct Properties<'a> {
    fdt: Fdt<'a>,
    off: usize,
    done: bool,
}

impl<'a> Iterator for Properties<'a> {
    type Item = Result<Property<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.fdt.raw(self.off) {
            Ok((Raw::Prop(p), next)) => {
                self.off = next;
                Some(Ok(p))
            }
            Ok((Raw::Begin(_) | Raw::EndNode, _)) => {
                self.done = true;
                None
            }
            Ok((Raw::End, _)) => {
                self.done = true;
                Some(Err(Error::Malformed))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// Iterator over a node's direct children.
#[derive(Debug, Clone)]
pub struct Children<'a> {
    fdt: Fdt<'a>,
    off: usize,
    done: bool,
}

impl<'a> Children<'a> {
    /// Offset just after the matching `FDT_END_NODE` of a node whose body starts at `body`.
    fn end_of(&self, body: usize) -> Result<usize, Error> {
        let mut off = body;
        let mut depth = 1usize;
        loop {
            let (tok, next) = self.fdt.raw(off)?;
            off = next;
            match tok {
                Raw::Begin(_) => {
                    depth += 1;
                    if depth > MAX_DEPTH {
                        return Err(Error::Limit);
                    }
                }
                Raw::EndNode => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(off);
                    }
                }
                Raw::Prop(_) => {}
                Raw::End => return Err(Error::Malformed),
            }
        }
    }

    fn step(&mut self) -> Result<Option<Node<'a>>, Error> {
        loop {
            let (tok, next) = self.fdt.raw(self.off)?;
            match tok {
                Raw::Prop(_) => self.off = next,
                Raw::Begin(name) => {
                    self.off = self.end_of(next)?;
                    return Ok(Some(Node {
                        fdt: self.fdt,
                        name,
                        body: next,
                    }));
                }
                Raw::EndNode => return Ok(None),
                Raw::End => return Err(Error::Malformed),
            }
        }
    }
}

impl<'a> Iterator for Children<'a> {
    type Item = Result<Node<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let r = self.step();
        if !matches!(r, Ok(Some(_))) {
            self.done = true;
        }
        r.transpose()
    }
}

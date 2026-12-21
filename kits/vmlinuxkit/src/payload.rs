/// The bytes of the uncompressed size that the kernel build appends to a stream other than gzip.
pub(crate) const SIZE_TRAILER: usize = 4;

/// A compression format a kernel payload or wrapper can be in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Compression {
    /// gzip.
    Gzip,
    /// bzip2.
    Bzip2,
    /// LZMA.
    Lzma,
    /// XZ.
    Xz,
    /// LZO.
    Lzo,
    /// LZ4 (the legacy frame the kernel uses).
    Lz4,
    /// Zstandard.
    Zstd,
}

/// What the first bytes of a payload say it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PayloadFormat {
    /// A compressed stream.
    Compressed(Compression),
    /// An uncompressed ELF image (`7F 45 4C 46`), which the x86 boot protocol says is what a payload becomes.
    Elf,
    /// None of the known signatures.
    Unknown,
}

/// The compressed payload of an x86 `bzImage`, located but not decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payload {
    /// File offset of the first payload byte.
    pub offset: usize,
    /// Length of the stream in bytes: from the header, less the appended size (see [`Payload::size_trailer`]).
    pub length: usize,
    /// Format named by the leading bytes.
    pub format: PayloadFormat,
}

/// Names the format of a payload from its first two bytes, the way the kernel's own decompressor
/// selection does (`lib/decompress.c`): gzip `1F 8B` or `1F 9E`, bzip2 `42 5A`, LZMA `5D 00`, XZ
/// `FD 37`, LZO `89 4C`, LZ4 `02 21`, Zstandard `28 B5`; plus the ELF magic.
#[must_use]
pub fn sniff_payload(d: &[u8]) -> PayloadFormat {
    use Compression::{Bzip2, Gzip, Lz4, Lzma, Lzo, Xz, Zstd};
    if d.starts_with(b"\x7fELF") {
        return PayloadFormat::Elf;
    }
    let found = match d {
        [0x1f, 0x8b | 0x9e, ..] => Gzip,
        [0x42, 0x5a, ..] => Bzip2,
        [0x5d, 0x00, ..] => Lzma,
        [0xfd, 0x37, ..] => Xz,
        [0x89, 0x4c, ..] => Lzo,
        [0x02, 0x21, ..] => Lz4,
        [0x28, 0xb5, ..] => Zstd,
        _ => return PayloadFormat::Unknown,
    };
    PayloadFormat::Compressed(found)
}

/// Names the compression of a whole file that begins with a stream (`Image.gz`, a bare `vmlinuz`
/// payload) using the longer signatures `scripts/extract-vmlinux` searches for, which are far less
/// likely to match by accident than two bytes: gzip `1F 8B 08`, XZ `FD 37 7A 58 5A 00`, bzip2 `BZh`,
/// LZMA `5D 00 00 00`, LZO `89 4C 5A`, LZ4 `02 21 4C 18`, Zstandard `28 B5 2F FD`.
#[must_use]
pub fn sniff_wrapper(d: &[u8]) -> Option<Compression> {
    use Compression::{Bzip2, Gzip, Lz4, Lzma, Lzo, Xz, Zstd};
    const TABLE: [(&[u8], Compression); 7] = [
        (&[0x1f, 0x8b, 0x08], Gzip),
        (&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], Xz),
        (b"BZh", Bzip2),
        (&[0x5d, 0x00, 0x00, 0x00], Lzma),
        (&[0x89, 0x4c, 0x5a], Lzo),
        (&[0x02, 0x21, 0x4c, 0x18], Lz4),
        (&[0x28, 0xb5, 0x2f, 0xfd], Zstd),
    ];
    TABLE
        .iter()
        .find(|(sig, _)| d.starts_with(sig))
        .map(|&(_, c)| c)
}

//! The `payload.*` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]` stubs and are never deleted.

mod common;

use common::{Bz, arm64, elf, put};
use vmlinuxkit::{
    ArmZImage, Candidate, Compression, Crc32, DecompressError, Decompressor, Error, GzipHeader,
    GzipMember, GzipTrailer, ImageClass, Kind, Lz4FrameHeader, Lz4LegacyBlock, Lz4LegacyBlocks,
    LzmaHeader, MAX_CANDIDATES, Output, Payload, PayloadError, PayloadFormat, PayloadScan,
    X86Setup, XzCheck, XzStream, XzStreamFooter, XzStreamHeader, ZstdFrameHeader,
    arm_inflated_size, crc32, decompress_into, identify, sniff_payload, validate_payload,
};

/// The simplest decompressor there is: it ignores the codec and treats everything after the two
/// signature bytes as already inflated. It records what it was handed.
#[derive(Default)]
struct Stored {
    calls: usize,
    format: Option<Compression>,
    input: Vec<u8>,
}

impl Decompressor for Stored {
    fn decompress(
        &mut self,
        format: Compression,
        input: &[u8],
        out: &mut Output<'_>,
    ) -> Result<(), DecompressError> {
        self.calls += 1;
        self.format = Some(format);
        self.input = input.to_vec();
        out.write(input.get(2..).ok_or(DecompressError::Corrupt)?)
    }
}

struct Refuses;
impl Decompressor for Refuses {
    fn decompress(
        &mut self,
        _: Compression,
        _: &[u8],
        _: &mut Output<'_>,
    ) -> Result<(), DecompressError> {
        Err(DecompressError::Unsupported)
    }
}

/// A payload of `1f 8b` followed by `body`, inside an x86 image, and where the image put it.
fn gz_stored_image(body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x1f, 0x8b];
    p.extend_from_slice(body);
    Bz {
        payload: &p,
        ..Bz::default()
    }
    .build()
}

fn payload_of(img: &[u8]) -> Payload {
    X86Setup::parse(img).unwrap().payload(img).unwrap().unwrap()
}

#[test]
fn payload_locate() {
    // Protected-mode code starts at (15 + 1) * 512; the payload is payload_offset bytes after it.
    let img = Bz {
        payload_offset: 0x40,
        ..Bz::default()
    }
    .build();
    let setup = X86Setup::parse(&img).unwrap();
    let p = setup.payload(&img).unwrap().unwrap();
    assert_eq!(p.offset, 16 * 512 + 0x40);
    assert_eq!(p.length, 10);
    assert_eq!(p.format, PayloadFormat::Compressed(Compression::Gzip));
    assert_eq!(&img[p.offset..p.offset + 2], &[0x1f, 0x8b]);

    // setup_sects 0 means 4: the base moves to 5 * 512.
    let img = Bz {
        setup_sects: 0,
        payload_offset: 0x10,
        ..Bz::default()
    }
    .build();
    let p = X86Setup::parse(&img)
        .unwrap()
        .payload(&img)
        .unwrap()
        .unwrap();
    assert_eq!(p.offset, 5 * 512 + 0x10);

    // A zero payload_offset means "no payload recorded".
    let img = Bz {
        payload_offset: 0,
        ..Bz::default()
    }
    .build();
    assert_eq!(X86Setup::parse(&img).unwrap().payload(&img), Ok(None));

    // Before protocol 2.08 the fields do not exist.
    let img = Bz {
        protocol: 0x0207,
        ..Bz::default()
    }
    .build();
    assert_eq!(X86Setup::parse(&img).unwrap().payload(&img), Ok(None));

    // A length that runs past the file is an error, never a panic or an allocation.
    for len in [11u32, 0x7fff_ffff, u32::MAX] {
        let img = Bz {
            payload_length: Some(len),
            ..Bz::default()
        }
        .build();
        assert_eq!(
            X86Setup::parse(&img).unwrap().payload(&img),
            Err(Error::OutOfRange),
            "len {len}"
        );
    }
    // Exactly to the end of the file is fine.
    let img = Bz {
        payload_length: Some(10),
        ..Bz::default()
    }
    .build();
    assert!(
        X86Setup::parse(&img)
            .unwrap()
            .payload(&img)
            .unwrap()
            .is_some()
    );
}

#[test]
fn payload_sniff() {
    let cases: [(&[u8], PayloadFormat); 9] = [
        (
            &[0x1f, 0x8b, 0],
            PayloadFormat::Compressed(Compression::Gzip),
        ),
        (
            &[0x1f, 0x9e, 0],
            PayloadFormat::Compressed(Compression::Gzip),
        ),
        (
            &[0x42, 0x5a, b'h'],
            PayloadFormat::Compressed(Compression::Bzip2),
        ),
        (
            &[0x5d, 0x00, 0],
            PayloadFormat::Compressed(Compression::Lzma),
        ),
        (
            &[0xfd, 0x37, 0x7a],
            PayloadFormat::Compressed(Compression::Xz),
        ),
        (
            &[0x89, 0x4c, 0x5a],
            PayloadFormat::Compressed(Compression::Lzo),
        ),
        (
            &[0x02, 0x21, 0x4c],
            PayloadFormat::Compressed(Compression::Lz4),
        ),
        (
            &[0x28, 0xb5, 0x2f],
            PayloadFormat::Compressed(Compression::Zstd),
        ),
        (b"\x7fELF\x02", PayloadFormat::Elf),
    ];
    for (bytes, want) in cases {
        assert_eq!(sniff_payload(bytes), want, "{bytes:02x?}");
    }
    assert_eq!(sniff_payload(&[]), PayloadFormat::Unknown);
    assert_eq!(sniff_payload(&[0x1f]), PayloadFormat::Unknown);
    assert_eq!(sniff_payload(&[0x00, 0x00]), PayloadFormat::Unknown);
    assert_eq!(sniff_payload(&[0x1f, 0x8c]), PayloadFormat::Unknown);
}

/// The signatures of `scripts/extract-vmlinux` as `docs/facts-kallsyms.md` section 5 lists them,
/// typed here again so the emitter does not share the scanner's table.
const EMIT: [(&[u8], Compression); 7] = [
    (&[0x1f, 0x8b, 0x08], Compression::Gzip),
    (&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], Compression::Xz),
    (&[0x42, 0x5a, 0x68], Compression::Bzip2),
    (&[0x5d, 0x00, 0x00, 0x00], Compression::Lzma),
    (&[0x89, 0x4c, 0x5a], Compression::Lzo),
    (&[0x02, 0x21, 0x4c, 0x18], Compression::Lz4),
    (&[0x28, 0xb5, 0x2f, 0xfd], Compression::Zstd),
];

/// 0x55 filler with every signature planted at a known offset; returns the image and the expected
/// (offset, format, signature length) list.
fn scan_image() -> (Vec<u8>, Vec<(usize, Compression, usize)>) {
    let mut img = vec![0x55u8; 4096];
    let mut want = Vec::new();
    for (i, (sig, c)) in EMIT.iter().enumerate() {
        let off = 100 + i * 513;
        put(&mut img, off, sig);
        want.push((off, *c, sig.len()));
    }
    (img, want)
}

fn scan_all(d: &[u8]) -> Vec<Candidate> {
    PayloadScan::new(d).collect()
}

#[test]
fn payload_sniff_scan() {
    // Leg 1, synthetic emitter: every format found at exactly its planted offset, in order, nothing else.
    let (mut img, want) = scan_image();
    let got: Vec<_> = scan_all(&img)
        .iter()
        .map(|c| (c.offset, c.format, c.signature_len))
        .collect();
    assert_eq!(got, want);

    // Evidence: a gzip header that parses and a zstd frame header that parses say so; a reserved gzip
    // flag bit (RFC 1952 section 2.3.1.2) or the reserved zstd descriptor bit says no. Formats with no
    // header reader say nothing.
    let by =
        |img: &[u8], c: Compression| scan_all(img).into_iter().find(|x| x.format == c).unwrap();
    assert_eq!(by(&img, Compression::Gzip).header_ok, Some(false)); // planted without the rest of a header
    assert_eq!(by(&img, Compression::Xz).header_ok, Some(false));
    assert_eq!(by(&img, Compression::Bzip2).header_ok, None);
    let gz = want[0].0;
    put(&mut img, gz, &[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3]);
    assert_eq!(by(&img, Compression::Gzip).header_ok, Some(true));
    img[gz + 3] = 0x20;
    assert_eq!(by(&img, Compression::Gzip).header_ok, Some(false));
    let zs = want[6].0;
    put(&mut img, zs, &[0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00]);
    assert_eq!(by(&img, Compression::Zstd).header_ok, Some(true));
    img[zs + 4] = 0x08;
    assert_eq!(by(&img, Compression::Zstd).header_ok, Some(false));

    // Decoys: a signature missing its last byte, and the two-byte forms `sniff_payload` accepts at a
    // known offset, are not candidates when scanning.
    let mut d = vec![0x55u8; 256];
    put(&mut d, 10, &[0x1f, 0x8b, 0x09]);
    put(&mut d, 30, &[0x28, 0xb5, 0x2f, 0xfe]);
    put(&mut d, 50, &[0x1f, 0x9e, 0x08]);
    put(&mut d, 70, &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x01]);
    put(&mut d, 90, &[0x5d, 0x00, 0x00, 0x01]);
    assert_eq!(scan_all(&d), []);

    // Leg 3, negative controls. Nothing to find in empty, zero and 0xff images.
    assert_eq!(scan_all(&[]), []);
    assert_eq!(scan_all(&vec![0u8; 65536]), []);
    assert_eq!(scan_all(&vec![0xffu8; 65536]), []);
    // A signature cut by the end of the image, and one with a corrupted byte, are not hits.
    for (sig, _) in EMIT {
        let mut t = vec![0x55u8; 64];
        put(&mut t, 64 - (sig.len() - 1), &sig[..sig.len() - 1]);
        assert!(scan_all(&t).is_empty(), "truncated {sig:02x?}");
        // A signature that ends exactly at the end of the image is still found.
        let mut t = vec![0x55u8; 64];
        put(&mut t, 64 - sig.len(), sig);
        assert_eq!(scan_all(&t).len(), 1, "at the end {sig:02x?}");
        let mut t = vec![0x55u8; 64];
        put(&mut t, 20, sig);
        assert_eq!(scan_all(&t).len(), 1);
        t[20 + sig.len() - 1] ^= 0x80;
        assert!(scan_all(&t).is_empty(), "corrupted {sig:02x?}");
    }
    // Pseudo-random bytes: whatever is reported really starts with a signature of its format, and
    // nothing the independent search finds is missed.
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let noise: Vec<u8> = (0..(1 << 20))
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[3]
        })
        .collect();
    let found = scan_all(&noise);
    for c in &found {
        let sig = EMIT.iter().find(|(_, f)| *f == c.format).unwrap().0;
        assert!(noise[c.offset..].starts_with(sig));
        assert_eq!(c.signature_len, sig.len());
    }
    let brute = (0..noise.len())
        .filter(|&i| EMIT.iter().any(|(s, _)| noise[i..].starts_with(s)))
        .count();
    assert_eq!(found.len(), brute);
    assert!(!PayloadScan::new(&noise).capped());

    // The cap: a hostile image full of signatures yields at most the cap, and says it stopped.
    let many = EMIT[0].0.repeat(20);
    let mut s = PayloadScan::with_cap(&many, 3);
    assert_eq!(s.by_ref().count(), 3);
    assert!(s.capped());
    let mut s = PayloadScan::with_cap(&many, 20);
    assert_eq!(s.by_ref().count(), 20);
    assert!(!s.capped());
    let mut s = PayloadScan::with_cap(&many, 0);
    assert_eq!(s.by_ref().count(), 0);
    assert!(s.capped());
    let huge = EMIT[0].0.repeat(MAX_CANDIDATES + 5);
    let mut s = PayloadScan::with_cap(&huge, usize::MAX);
    assert_eq!(s.by_ref().count(), MAX_CANDIDATES);
    assert!(s.capped());

    // The scan finds the payload `payload.locate` names in a built image.
    let img = Bz {
        payload: &[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0xaa, 0xbb],
        ..Bz::default()
    }
    .build();
    let p = payload_of(&img);
    assert!(
        scan_all(&img)
            .iter()
            .any(|c| c.offset == p.offset && c.format == Compression::Gzip)
    );
}

#[test]
#[ignore = "payload.sniff-scan real leg: set VMLINUXKIT_REAL_BZIMAGE to a bzImage with a header-located payload"]
fn payload_sniff_scan_real() {
    let path = std::env::var("VMLINUXKIT_REAL_BZIMAGE").expect("VMLINUXKIT_REAL_BZIMAGE");
    let data = std::fs::read(path).unwrap();
    let report = vmlinuxkit::identify(&data);
    let p = report.payload.expect("payload located by the header");
    let PayloadFormat::Compressed(fmt) = p.format else {
        panic!("payload is not a compressed stream");
    };
    let mut scan = PayloadScan::new(&data);
    let all: Vec<Candidate> = scan.by_ref().collect();
    let hit = all
        .iter()
        .find(|c| c.offset == p.offset)
        .expect("the header's payload offset is a candidate");
    assert_eq!(hit.format, fmt);
    assert_ne!(hit.header_ok, Some(false));
    // With the inflated kernel (made outside the crate): the stream at the candidate is the one that holds it.
    if let Ok(path) = std::env::var("VMLINUXKIT_REAL_VMLINUX") {
        let vmlinux = std::fs::read(path).unwrap();
        assert_eq!(
            validate_payload(&vmlinux).unwrap().class,
            ImageClass::ElfVmlinux
        );
        if fmt == Compression::Gzip {
            let member = GzipMember::parse(&data[hit.offset..p.offset + p.length]).unwrap();
            assert!(member.trailer.verify(&vmlinux));
        } else {
            // Every other format has the inflated size appended by the build: the supplied vmlinux has that size.
            // That is the image's claim agreeing with the caller's decompressor, not a checksum.
            let want = p.size_trailer(&data).expect("size the build appended");
            assert_eq!(usize::try_from(want).unwrap(), vmlinux.len());
            if fmt == Compression::Zstd {
                let h = ZstdFrameHeader::parse(&data[hit.offset..]).unwrap();
                eprintln!("zstd frame header: {h:?}");
                if let Some(n) = h.content_size {
                    assert_eq!(usize::try_from(n).unwrap(), vmlinux.len());
                }
            }
        }
    }
    // Not an assertion: how many other places match, which is the false-positive evidence.
    eprintln!(
        "{} candidates, {} with a failed header, capped {}",
        all.len(),
        all.iter().filter(|c| c.header_ok == Some(false)).count(),
        scan.capped()
    );
    for c in all.iter().take(20) {
        eprintln!("  {c:?}");
    }
}

/// An `.lzma` stream whose Properties are not `0x5d` is found by shape: the header below is the first 13 bytes of
/// python `lzma.compress(..., FORMAT_ALONE, filters=[LZMA1 lc 1 lp 2 pb 2 dict_size 0x800000])`, the properties an
/// `OpenWrt` MIPS kernel uses (props 0x6d = (2 * 5 + 2) * 9 + 1, dictionary 8 MiB, unknown size).
#[test]
fn payload_sniff_scan_lzma_shape() {
    let hdr = [
        0x6d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    let at = |h: &[u8], tail: usize| {
        let mut img = vec![0x55u8; 64];
        img.extend_from_slice(h);
        img.extend(std::iter::repeat_n(0u8, tail));
        scan_all(&img)
    };
    let got = at(&hdr, 8);
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].offset, got[0].format, got[0].header_ok),
        (64, Compression::Lzma, Some(true))
    );
    // 2^n + 2^(n-1) is also a shape the format names (12 MiB).
    let mut h = hdr;
    h[1..5].copy_from_slice(&0x00c0_0000u32.to_le_bytes());
    assert_eq!(at(&h, 8).len(), 1);
    // Each condition on its own: Properties above 224, a dictionary below 2^16, one that is not 2^n or 2^n + 2^(n-1),
    // zero, and a header cut short.
    let mut h = hdr;
    h[0] = 225;
    assert_eq!(at(&h, 8), []);
    for dict in [0x8000u32, 0x0090_0000, 0, 0x0080_0001, u32::MAX] {
        let mut h = hdr;
        h[1..5].copy_from_slice(&dict.to_le_bytes());
        assert!(at(&h, 8).is_empty(), "{dict:#x}");
    }
    assert_eq!(at(&hdr[..12], 0), []);
    assert_eq!(at(&hdr, 0).len(), 1);
}

/// The scan on a kernel that is not an x86 bzImage with a header-located payload (an ARM `zImage`, a stub whose header
/// is not trusted): the caller names the stream. `VMLINUXKIT_REAL_SCAN_IMAGE` is the image, `_OFFSET` the offset of the
/// stream that an external decoder (`xz`, python `lzma`, `bz2`, `lzop`) inflated, `_FORMAT` one of `gzip xz lzma bzip2 lzo
/// lz4 zstd`, `_LEN` the length it produced, and optionally `_END`, the offset where that decoder stopped consuming input.
/// The scan must report that offset with that format; with `_END` the xz stream between the two offsets must parse and
/// the four bytes at `_END` (the size the build appends, the last word of the stream for an ARM `zImage`) must equal
/// `_LEN`; an lzma header that states a size must state `_LEN`.
#[test]
#[ignore = "payload.sniff-scan real leg: set VMLINUXKIT_REAL_SCAN_IMAGE, _OFFSET, _FORMAT, _LEN (and _END)"]
fn payload_sniff_scan_real_stream() {
    let var = |n: &str| std::env::var(format!("VMLINUXKIT_REAL_SCAN_{n}")).expect(n);
    let data = std::fs::read(var("IMAGE")).unwrap();
    let offset: usize = var("OFFSET").parse().unwrap();
    let end: Option<usize> = std::env::var("VMLINUXKIT_REAL_SCAN_END")
        .ok()
        .map(|s| s.parse().unwrap());
    let len: u64 = var("LEN").parse().unwrap();
    let fmt = match var("FORMAT").as_str() {
        "gzip" => Compression::Gzip,
        "xz" => Compression::Xz,
        "lzma" => Compression::Lzma,
        "bzip2" => Compression::Bzip2,
        "lzo" => Compression::Lzo,
        "lz4" => Compression::Lz4,
        "zstd" => Compression::Zstd,
        other => panic!("format {other}"),
    };
    let mut scan = PayloadScan::new(&data);
    let all: Vec<Candidate> = scan.by_ref().collect();
    let hit = all
        .iter()
        .find(|c| c.offset == offset)
        .expect("the stream's offset is a candidate");
    assert_eq!(hit.format, fmt);
    assert_ne!(hit.header_ok, Some(false));
    if let Some(end) = end {
        if fmt == Compression::Xz {
            let s = XzStream::parse(&data[offset..end]).expect("whole xz stream");
            assert_eq!(s.header.check, s.footer.check);
        }
        assert_eq!(
            arm_inflated_size(&data[offset..end + 4]),
            Ok(u32::try_from(len).unwrap())
        );
    }
    if fmt == Compression::Lzma {
        // The `.lzma` header carries the inflated size when it is known.
        let h = LzmaHeader::parse(&data[offset..]).unwrap();
        eprintln!("lzma header: {h:?}");
        if let Some(n) = h.uncompressed_size {
            assert_eq!(n, len);
        }
    }
    eprintln!(
        "{} candidates, capped {}, {} with a failed header",
        all.len(),
        scan.capped(),
        all.iter().filter(|c| c.header_ok == Some(false)).count()
    );
    for c in all.iter().take(20) {
        eprintln!("  {c:?}");
    }
}

/// A gzip member with every optional part, emitted independently with Python's `zlib` (header typed
/// from RFC 1952 section 2.3, DEFLATE body and trailer from `zlib`): FLG 0x1e (FHCRC, FEXTRA, FNAME,
/// FCOMMENT), MTIME 0x12345678, XFL 2, OS 3, one empty "Ab" subfield, the name "k.bin", the comment
/// "hi", CRC-16 0xd521.
fn gzip_member() -> Vec<u8> {
    let mut m = vec![0x1f, 0x8b, 8, 0x1e, 0x78, 0x56, 0x34, 0x12, 2, 3];
    m.extend_from_slice(&[4, 0, b'A', b'b', 0, 0]);
    m.extend_from_slice(b"k.bin\0hi\0");
    m.extend_from_slice(&[0x21, 0xd5]);
    m.extend_from_slice(&[
        0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x4e, 0x2d, 0xca, 0x4b, 0xcd, 0x01, 0x00,
    ]);
    m.extend_from_slice(&0x2fe2_c02eu32.to_le_bytes());
    m.extend_from_slice(&12u32.to_le_bytes());
    m
}

#[test]
fn payload_gzip_header() {
    let m = gzip_member();
    let g = GzipMember::parse(&m).unwrap();
    let h = g.header;
    assert_eq!(h.flags, 0x1e);
    assert!(!h.is_text());
    assert_eq!(h.mtime, 0x1234_5678);
    assert_eq!((h.xfl, h.os), (2, 3));
    assert_eq!(h.extra, Some(&[b'A', b'b', 0, 0][..]));
    assert_eq!(h.name, Some(&b"k.bin"[..]));
    assert_eq!(h.comment, Some(&b"hi"[..]));
    assert_eq!(h.header_crc16, Some(0xd521));
    assert_eq!(h.header_crc_ok, Some(true));
    assert_eq!(h.data_offset, 10 + 6 + 6 + 3 + 2);
    assert_eq!(g.trailer.crc32, 0x2fe2_c02e);
    assert_eq!(g.trailer.isize, 12);
    assert_eq!(g.deflate_data(&m).unwrap().len(), 14);
    assert!(g.trailer.verify(b"hello kernel"));
    assert!(!g.trailer.verify(b"hello kernel!"));
    assert!(!g.trailer.verify(b"hello kernex"));

    // A corrupted header byte is caught by the header CRC-16, not by the parser.
    let mut bad = m.clone();
    bad[8] ^= 1;
    assert_eq!(
        GzipMember::parse(&bad).unwrap().header.header_crc_ok,
        Some(false)
    );

    // A plain header: no optional parts.
    let mut plain = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    plain.extend_from_slice(&[0x03, 0x00]);
    plain.extend_from_slice(&[0; 8]);
    let g = GzipMember::parse(&plain).unwrap();
    assert_eq!(g.header.data_offset, 10);
    assert_eq!(g.header.extra, None);
    assert_eq!(g.header.name, None);
    assert_eq!(g.header.header_crc_ok, None);
    plain[3] = 1;
    assert!(GzipHeader::parse(&plain).unwrap().is_text());
}

#[test]
fn payload_gzip_header_hostile() {
    let m = gzip_member();
    // Every prefix either parses to something self-consistent or errors; none panics.
    for n in 0..m.len() {
        if let Ok(g) = GzipMember::parse(&m[..n]) {
            assert!(g.header.data_offset <= n - 8);
        }
    }
    assert_eq!(GzipHeader::parse(&m[..9]), Err(Error::Truncated));
    // Bad ID, bad method, reserved flag bits.
    for (i, v) in [(0, 0x1e), (1, 0x8c), (2, 7), (3, 0x20), (3, 0x80)] {
        let mut b = m.clone();
        b[i] = v;
        assert_eq!(GzipHeader::parse(&b), Err(Error::BadMagic), "byte {i}");
    }
    // XLEN longer than the slice, and unterminated name and comment strings.
    let mut b = vec![0x1f, 0x8b, 8, 4, 0, 0, 0, 0, 0, 3, 0xff, 0xff, 1, 2];
    assert_eq!(GzipHeader::parse(&b), Err(Error::Truncated));
    b = vec![0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3, b'a', b'b'];
    assert_eq!(GzipHeader::parse(&b), Err(Error::Truncated));
    b[3] = 16;
    assert_eq!(GzipHeader::parse(&b), Err(Error::Truncated));
    // A header with no room left for the 8-byte trailer.
    let mut b = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    b.extend_from_slice(&[0; 7]);
    assert_eq!(GzipMember::parse(&b), Err(Error::Truncated));
    assert_eq!(GzipTrailer::parse_end(&[0; 7]), Err(Error::Truncated));
    // deflate_data refuses a slice that is not the one parsed.
    let g = GzipMember::parse(&m).unwrap();
    assert_eq!(g.deflate_data(&m[..20]), Err(Error::OutOfRange));
}

#[test]
fn payload_crc32() {
    // Vectors computed with Python's zlib.crc32, which is the algorithm of RFC 1952 section 8;
    // "123456789" is the standard check value of CRC-32/ISO-HDLC.
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"a"), 0xe8b7_be43);
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(
        crc32(b"The quick brown fox jumps over the lazy dog"),
        0x414f_a339
    );
    assert_eq!(crc32(&[0u8; 32]), 0x190a_55ad);
    // Incremental use agrees with the one-shot form at every split point.
    let msg = b"The quick brown fox jumps over the lazy dog";
    for cut in 0..=msg.len() {
        let mut c = Crc32::new();
        c.update(&msg[..cut]);
        assert_eq!(c.finish(), crc32(&msg[..cut]));
        c.update(&msg[cut..]);
        assert_eq!(c.finish(), 0x414f_a339, "split at {cut}");
    }
    assert_eq!(Crc32::default(), Crc32::new());
}

/// A zImage prefix typed from `head.S` (v6.12): the magic at 0x24, `start` and `end` at 0x28 and 0x2C.
fn zimage_with(start: u32, end: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x40];
    put(&mut b, 0x24, &0x016f_2818u32.to_le_bytes());
    put(&mut b, 0x28, &start.to_le_bytes());
    put(&mut b, 0x2c, &end.to_le_bytes());
    put(&mut b, 0x30, &0x0403_0201u32.to_le_bytes());
    put(&mut b, 0x34, &0x4545_4545u32.to_le_bytes());
    b
}

/// A devicetree header and padding: magic, `totalsize`, and `total` bytes in all (big-endian words).
fn dtb_stub(total: usize, claimed: u32) -> Vec<u8> {
    let mut b = vec![0u8; total];
    put(&mut b, 0, &0xd00d_feedu32.to_be_bytes());
    put(&mut b, 4, &claimed.to_be_bytes());
    b
}

#[test]
fn payload_arm_tail() {
    // head.S reads the last four bytes of the stream a byte at a time, least significant first.
    assert_eq!(
        arm_inflated_size(&[9, 9, 9, 0x78, 0x56, 0x34, 0x12]),
        Ok(0x1234_5678)
    );
    assert_eq!(arm_inflated_size(&[1, 0, 0, 0]), Ok(1));
    assert_eq!(arm_inflated_size(&[0xff; 4]), Ok(u32::MAX));
    assert_eq!(arm_inflated_size(&[0, 0, 0]), Err(Error::Truncated));
    assert_eq!(arm_inflated_size(&[]), Err(Error::Truncated));

    // An appended devicetree starts where the zImage ends: `end - start` bytes in.
    let hdr = zimage_with(0, 0x100);
    let z = ArmZImage::parse(&hdr).unwrap();
    let mut img = hdr.clone();
    img.resize(0x100, 0xaa);
    img.extend_from_slice(&dtb_stub(0x60, 0x60));
    let d = z.appended_dtb(&img).unwrap().unwrap();
    assert_eq!((d.offset, d.length), (0x100, 0x60));
    // Bytes after the tree do not change what the header says.
    img.extend_from_slice(&[0; 10]);
    assert_eq!(z.appended_dtb(&img).unwrap().unwrap().length, 0x60);

    // A load address other than 0 is subtracted.
    let hdr = zimage_with(0x8000, 0x8000 + 0x80);
    let z = ArmZImage::parse(&hdr).unwrap();
    let mut img = hdr.clone();
    img.resize(0x80, 0);
    img.extend_from_slice(&dtb_stub(0x48, 0x48));
    assert_eq!(z.appended_dtb(&img).unwrap().unwrap().offset, 0x80);

    // No tree: the file ends at the image, other bytes follow, or the header's size is unusable.
    let z = ArmZImage::parse(&zimage_with(0, 0x100)).unwrap();
    assert_eq!(z.appended_dtb(&vec![0u8; 0x100]), Ok(None));
    assert_eq!(z.appended_dtb(&vec![0u8; 0x200]), Ok(None));
    assert_eq!(z.appended_dtb(&[]), Ok(None));
    let z = ArmZImage::parse(&zimage_with(0x9000, 0x8000)).unwrap();
    assert_eq!(z.appended_dtb(&vec![0u8; 0x200]), Ok(None));
    let z = ArmZImage::parse(&zimage_with(0, u32::MAX)).unwrap();
    assert_eq!(z.appended_dtb(&vec![0u8; 0x200]), Ok(None));
    // Only the magic is not enough to read a size from.
    let z = ArmZImage::parse(&zimage_with(0, 0x100)).unwrap();
    let mut img = vec![0u8; 0x100];
    img.extend_from_slice(&0xd00d_feedu32.to_be_bytes());
    assert_eq!(z.appended_dtb(&img), Err(Error::Truncated));
    // A claimed size past the file, and one smaller than the 40-byte header, are errors, not ranges.
    for claimed in [0x61u32, u32::MAX, 0, 39] {
        let mut img = vec![0u8; 0x100];
        img.extend_from_slice(&dtb_stub(0x60, claimed));
        assert_eq!(z.appended_dtb(&img), Err(Error::OutOfRange), "{claimed}");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn payload_decompress_seam() {
    let body = [0x7fu8, b'E', b'L', b'F', 2, 1, 1, 0];
    let img = gz_stored_image(&body);
    let p = payload_of(&img);
    let mut buf = vec![0xaau8; 64];

    // The decompressor gets exactly the payload range and the format the leading bytes name.
    let mut dec = Stored::default();
    let out = p.decompress(&img, &mut dec, &mut buf, 64).unwrap();
    assert_eq!(out, &body);
    assert_eq!(dec.calls, 1);
    assert_eq!(dec.format, Some(Compression::Gzip));
    assert_eq!(dec.input, &img[p.offset..p.offset + p.length]);
    assert_eq!(dec.input.len(), body.len() + 2);
    assert_eq!(p.bytes(&img).unwrap(), &dec.input[..]);

    // The cap is the crate's: the output never grows past it, and the bytes beyond it stay untouched.
    for cap in [0usize, 1, 7] {
        let mut buf = vec![0xaau8; 64];
        let r = p.decompress(&img, &mut Stored::default(), &mut buf, cap);
        assert_eq!(r, Err(DecompressError::Limit), "cap {cap}");
        assert!(buf.iter().all(|&b| b == 0xaa), "cap {cap} wrote");
    }
    // Exactly the cap is fine; a buffer smaller than the cap limits the same way.
    let mut buf = vec![0u8; 64];
    assert_eq!(
        p.decompress(&img, &mut Stored::default(), &mut buf, body.len())
            .unwrap()
            .len(),
        body.len()
    );
    let mut small = [0u8; 4];
    assert_eq!(
        p.decompress(&img, &mut Stored::default(), &mut small, usize::MAX),
        Err(DecompressError::Limit)
    );

    // Not a stream: an ELF payload needs no decompressor, and the decompressor never runs for it.
    let elf_payload = Payload {
        format: PayloadFormat::Elf,
        ..p
    };
    let mut dec = Stored::default();
    assert_eq!(
        elf_payload.decompress(&img, &mut dec, &mut buf, 64),
        Err(DecompressError::Unsupported)
    );
    assert_eq!(dec.calls, 0);
    // A range outside the image is an input error, not a panic, and the decompressor never runs.
    for (offset, length) in [
        (img.len(), 1),
        (0, img.len() + 1),
        (usize::MAX, 2),
        (1, usize::MAX),
    ] {
        let bad = Payload {
            offset,
            length,
            ..p
        };
        assert_eq!(bad.bytes(&img), Err(Error::OutOfRange));
        let mut dec = Stored::default();
        assert_eq!(
            bad.decompress(&img, &mut dec, &mut buf, 64),
            Err(DecompressError::Input(Error::OutOfRange))
        );
        assert_eq!(dec.calls, 0);
    }
    // The decompressor's own verdicts come through unchanged.
    assert_eq!(
        p.decompress(&img, &mut Refuses, &mut buf, 64),
        Err(DecompressError::Unsupported)
    );

    // Zstandard: a content size the header states above the cap is refused before the decompressor
    // runs; a stream that is not a frame is an input error; an unstated size is left to `Output`.
    let mut dec = Stored::default();
    let framed = |fcs: &[u8], desc: u8| {
        let mut v = vec![0x28, 0xb5, 0x2f, 0xfd, desc];
        v.extend_from_slice(fcs);
        v.extend_from_slice(&[1, 2, 3, 4]);
        v
    };
    // Single segment, one-byte content size 200.
    let s = framed(&[200], 0x20);
    assert_eq!(
        decompress_into(&mut dec, Compression::Zstd, &s, &mut buf, 199),
        Err(DecompressError::Limit)
    );
    assert_eq!(dec.calls, 0);
    let mut big = vec![0u8; 300];
    assert!(decompress_into(&mut dec, Compression::Zstd, &s, &mut big, 200).is_ok());
    assert_eq!(dec.calls, 1);
    // Eight-byte content size beyond the address space of any cap.
    let mut s = vec![0x28, 0xb5, 0x2f, 0xfd, 0xe0];
    s.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        decompress_into(&mut dec, Compression::Zstd, &s, &mut buf, usize::MAX - 1),
        Err(DecompressError::Limit)
    );
    assert_eq!(
        decompress_into(&mut dec, Compression::Zstd, &[1, 2, 3, 4, 5], &mut buf, 64),
        Err(DecompressError::Input(Error::BadMagic))
    );
    // No size stated (flag 0, not single segment, window byte 0): the decompressor runs, `Output` caps.
    let s = framed(&[0], 0x00);
    let mut dec = Stored::default();
    assert_eq!(
        decompress_into(&mut dec, Compression::Zstd, &s, &mut buf, 3),
        Err(DecompressError::Limit)
    );
    assert_eq!(dec.calls, 1);

    // Output itself.
    let mut b = [0u8; 8];
    let mut o = Output::new(&mut b, 5);
    assert_eq!((o.capacity(), o.len(), o.is_empty()), (5, 0, true));
    o.write(&[1, 2, 3]).unwrap();
    assert_eq!(o.write(&[4, 5, 6]), Err(DecompressError::Limit));
    assert_eq!(o.written(), &[1, 2, 3]);
    o.spare_mut()[0] = 9;
    o.advance(1).unwrap();
    assert_eq!(o.advance(2), Err(DecompressError::Limit));
    assert_eq!(o.advance(usize::MAX), Err(DecompressError::Limit));
    assert_eq!(o.written(), &[1, 2, 3, 9]);
    assert!(Output::new(&mut [], usize::MAX).write(&[]).is_ok());
}

/// A RISC-V header, offsets from `boot-image-header.rst`: `code0`, `code1`, magic `RISCV\0\0\0`
/// at 0x30 and `RSC\x05` at 0x38.
fn riscv_image() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    put(&mut b, 0, &0xa1b2_c3d4u32.to_le_bytes());
    put(&mut b, 4, &0x0506_0708u32.to_le_bytes());
    put(&mut b, 0x10, &0x40_0000u64.to_le_bytes());
    put(&mut b, 0x20, &2u32.to_le_bytes());
    put(&mut b, 0x30, b"RISCV\0\0\0");
    put(&mut b, 0x38, b"RSC\x05");
    b
}

#[test]
fn payload_validate() {
    let kernel_elf = elf(2, 1, 2, 62, 0x1000);
    let v = validate_payload(&kernel_elf).unwrap();
    assert_eq!(v.class, ImageClass::ElfVmlinux);
    assert_eq!(v.report.kind, Kind::Elf);
    assert_eq!(v.report.elf.unwrap().entry, 0x1000);
    let flat64 = arm64(0x8_0000, 0x20_0000, 0, 0);
    let v = validate_payload(&flat64).unwrap();
    assert_eq!(v.class, ImageClass::FlatArm64);
    assert!(v.report.arm64.is_some());
    let flat_rv = riscv_image();
    let v = validate_payload(&flat_rv).unwrap();
    assert_eq!(v.class, ImageClass::FlatRiscV);
    assert!(v.report.riscv.is_some());

    // What it is not, and what it was taken for.
    let seen = |d: &[u8]| validate_payload(d).unwrap_err();
    assert_eq!(seen(&[]).seen, Kind::Unknown);
    assert_eq!(seen(&[0x55; 100]).seen, Kind::Unknown);
    assert_eq!(seen(&[0x55; 100]).issue, None);
    // A payload that is itself a wrapper: the caller should decompress once more.
    let e = seen(&[0x1f, 0x8b, 0x08, 0, 0]);
    assert_eq!(e.seen, Kind::Compressed(Compression::Gzip));
    // A whole bzImage and a devicetree are kernels' neighbours, not a kernel payload.
    let bz = Bz::default().build();
    assert_eq!(seen(&bz).seen, Kind::X86Boot);
    let mut fdt = vec![0u8; 64];
    put(&mut fdt, 0, &0xd00d_feedu32.to_be_bytes());
    assert_eq!(seen(&fdt).seen, Kind::Fdt);
    // A signature with a damaged header names the signature and the damage.
    let e = seen(b"\x7fELF\x02");
    assert_eq!((e.seen, e.issue), (Kind::Elf, Some(Error::Truncated)));
    let e = seen(&arm64(0, 1, 0, 0)[..63]);
    assert_eq!(e.seen, Kind::Unknown);
    let msg = format!("{}", seen(&[0x1f, 0x8b, 0x08]));
    assert!(msg.contains("Compressed(Gzip)"), "{msg}");

    // End to end through the seam with the stored decompressor: image, payload, bytes, class.
    let kernel = elf(2, 1, 2, 62, 0x1000);
    let img = gz_stored_image(&kernel);
    let p = payload_of(&img);
    let mut buf = vec![0u8; 256];
    let v = p
        .decompress_validated(&img, &mut Stored::default(), &mut buf, 256)
        .unwrap();
    assert_eq!(v.class, ImageClass::ElfVmlinux);
    // The same payload holding noise is a validation error, not an image.
    let img = gz_stored_image(&[0x55; 40]);
    let p = payload_of(&img);
    let r = p.decompress_validated(&img, &mut Stored::default(), &mut buf, 256);
    assert!(matches!(r, Err(PayloadError::Validate(e)) if e.seen == Kind::Unknown));
    // A seam failure is reported as such.
    let r = p.decompress_validated(&img, &mut Stored::default(), &mut buf, 10);
    assert_eq!(r, Err(PayloadError::Decompress(DecompressError::Limit)));
}

/// Frame headers whose expected fields come from `zstandard.get_frame_parameters` (python-zstandard
/// 0.25, which wraps libzstd), run over the same bytes (headers only, so no block follows).
/// Each row: header bytes after the magic, then the window, dictionary id, content size, checksum flag.
type ZRow = (&'static [u8], u64, Option<u32>, Option<u64>, bool);

#[test]
fn payload_frame_zstd() {
    let rows: [ZRow; 10] = [
        // `ZstdCompressor(level=3).compress(b"hello kernel " * 20)`: single segment, 2-byte size 260.
        (&[0x60, 0x04, 0x00], 260, None, Some(260), false),
        // The same with `write_checksum=True`.
        (&[0x64, 0x04, 0x00], 260, None, Some(260), true),
        // `write_content_size=False`: window byte 0 is exponent 0, mantissa 0, 1 KiB.
        (&[0x00, 0x00], 1024, None, None, false),
        // `b"abc" * 100000` at level 3: single segment, 4-byte size.
        (
            &[0xa0, 0xe0, 0x93, 0x04, 0x00],
            300_000,
            None,
            Some(300_000),
            false,
        ),
        // Level 19 with a checksum and no size: window byte 0x48 is exponent 9, 512 KiB.
        (&[0x04, 0x48], 524_288, None, None, true),
        // A trained dictionary, id 180168553, with a 2-byte content size.
        (
            &[0x63, 0x69, 0x27, 0xbd, 0x0a, 0x04, 0x00],
            260,
            Some(180_168_553),
            Some(260),
            false,
        ),
        // Typed from the tables: mantissa 3 on exponent 1 is 2048 + 256 * 3.
        (&[0x00, 0x0b], 2816, None, None, false),
        // 8-byte size, window byte 0x50 (exponent 10, 1 MiB).
        (
            &[0xc0, 0x50, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
            1 << 20,
            None,
            Some(0x1122_3344_5566_7788),
            false,
        ),
        // Single segment, flag 0 gives a 1-byte size; 1-byte dictionary id 7.
        (&[0x21, 0x07, 0xfe], 254, Some(7), Some(254), false),
        // 2-byte dictionary id 0x1234, window byte 0x10 (exponent 2, 4 KiB), no size.
        (&[0x02, 0x10, 0x34, 0x12], 4096, Some(0x1234), None, false),
    ];
    for (hdr, window, did, size, chk) in rows {
        let mut f = vec![0x28, 0xb5, 0x2f, 0xfd];
        f.extend_from_slice(hdr);
        f.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        let h = ZstdFrameHeader::parse(&f).unwrap();
        assert_eq!(h.window_size, window, "{hdr:02x?}");
        assert_eq!(h.dictionary_id, did, "{hdr:02x?}");
        assert_eq!(h.content_size, size, "{hdr:02x?}");
        assert_eq!(h.content_checksum, chk, "{hdr:02x?}");
        // The header ends before the bytes that followed it.
        assert_eq!(h.header_len, hdr.len(), "{hdr:02x?}");
        assert_eq!(h.single_segment, hdr[0] & 0x20 != 0);
        assert_eq!(h.window_descriptor.is_none(), h.single_segment);
        // Every cut inside the header is Truncated, never a panic.
        for n in 0..4 + hdr.len() {
            assert_eq!(
                ZstdFrameHeader::parse(&f[..n]).map(|_| ()),
                Err(Error::Truncated)
            );
        }
    }
    // Two-byte sizes carry an offset of 256 (RFC 8878 table 7): 0 is 256 and 0xffff is 65791.
    let f = [0x28, 0xb5, 0x2f, 0xfd, 0x40, 0x00, 0x00, 0x00];
    assert_eq!(ZstdFrameHeader::parse(&f).unwrap().content_size, Some(256));
    let f = [0x28, 0xb5, 0x2f, 0xfd, 0x40, 0x00, 0xff, 0xff];
    assert_eq!(
        ZstdFrameHeader::parse(&f).unwrap().content_size,
        Some(65791)
    );
    // The largest window the RFC allows is (1 << 41) + 7 * (1 << 38), from exponent 31 and mantissa 7.
    let f = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0xff];
    assert_eq!(
        ZstdFrameHeader::parse(&f).unwrap().window_size,
        (1u64 << 41) + 7 * (1u64 << 38)
    );
    // A single-segment frame's window is its content size, up to 2^64 - 1.
    let mut f = vec![0x28, 0xb5, 0x2f, 0xfd, 0xe0];
    f.extend_from_slice(&u64::MAX.to_le_bytes());
    let h = ZstdFrameHeader::parse(&f).unwrap();
    assert_eq!((h.window_size, h.content_size), (u64::MAX, Some(u64::MAX)));

    // Refusals: wrong magic (including a skippable frame's), the reserved bit, and the unused bit,
    // which a decoder must not interpret (RFC 8878 section 3.1.1.1.1.3).
    assert_eq!(
        ZstdFrameHeader::parse(&[0x28, 0xb5, 0x2f, 0xfe, 0, 0]),
        Err(Error::BadMagic)
    );
    assert_eq!(
        ZstdFrameHeader::parse(&[0x50, 0x2a, 0x4d, 0x18, 0, 0]),
        Err(Error::BadMagic)
    );
    assert_eq!(
        ZstdFrameHeader::parse(&[0x28, 0xb5, 0x2f, 0xfd, 0x08, 0]),
        Err(Error::Malformed)
    );
    assert!(ZstdFrameHeader::parse(&[0x28, 0xb5, 0x2f, 0xfd, 0x10, 0]).is_ok());
    assert_eq!(ZstdFrameHeader::MAGIC, [0x28, 0xb5, 0x2f, 0xfd]);
    assert_eq!(vmlinuxkit::ZSTD_MAGIC, 0xfd2f_b528);
    // The magic `sniff_wrapper` names for Zstandard is this one.
    assert_eq!(
        vmlinuxkit::sniff_wrapper(&ZstdFrameHeader::MAGIC),
        Some(Compression::Zstd)
    );
}

/// A whole stream from Python's `lzma` module (liblzma), an independent implementation:
/// `lzma.compress(b"hello kernel " * 20, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)`.
const XZ: [u8; 80] = [
    0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x02, 0x00, 0x21, 0x01,
    0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0x01, 0x03, 0x00, 0x13, 0x5d, 0x00, 0x34,
    0x19, 0x49, 0xee, 0x8d, 0xe9, 0x14, 0x41, 0x3b, 0xdc, 0x24, 0xe4, 0xa2, 0xf0, 0x64, 0xc8, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x8d, 0x76, 0xac, 0x1f, 0x00, 0x01, 0x2b, 0x84, 0x02, 0x00, 0x00, 0x00,
    0xf1, 0xff, 0x51, 0x40, 0x3e, 0x30, 0x0d, 0x8b, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
];

/// The same module's stream of no bytes: a header, an 8-byte Index and a footer.
const XZ_EMPTY: [u8; 32] = [
    0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x00, 0x00, 0x00, 0x00,
    0x1c, 0xdf, 0x44, 0x21, 0x90, 0x42, 0x99, 0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
];

/// Header and footer of the first stream compressed with the other checks liblzma offers.
type XzRow = (XzCheck, usize, [u8; 12], [u8; 12]);

#[test]
#[allow(clippy::too_many_lines)]
fn payload_frame_xz() {
    let rows: [XzRow; 3] = [
        (
            XzCheck::None,
            0,
            [
                0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x00, 0xff, 0x12, 0xd9, 0x41,
            ],
            [
                0xa8, 0x00, 0x0a, 0xfc, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x59, 0x5a,
            ],
        ),
        (
            XzCheck::Crc64,
            8,
            [
                0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46,
            ],
            [
                0xb1, 0xc4, 0x67, 0xfb, 0x02, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5a,
            ],
        ),
        (
            XzCheck::Sha256,
            32,
            [
                0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x0a, 0xe1, 0xfb, 0x0c, 0xa1,
            ],
            [
                0xb6, 0xe9, 0xdf, 0x1c, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x59, 0x5a,
            ],
        ),
    ];
    for (check, size, header, footer) in rows {
        assert_eq!(XzStreamHeader::parse(&header), Ok(XzStreamHeader { check }));
        let f = XzStreamFooter::parse_end(&footer).unwrap();
        assert_eq!((f.check, f.index_size), (check, 12));
        assert_eq!(check.size(), size);
    }

    let s = XzStream::parse(&XZ).unwrap();
    assert_eq!(s.header.check, XzCheck::Crc32);
    assert_eq!(s.footer.check, XzCheck::Crc32);
    assert_eq!((s.header.check.id(), s.header.check.size()), (1, 4));
    assert_eq!((s.footer.index_size, s.index_offset), (12, 80 - 12 - 12));
    let e = XzStream::parse(&XZ_EMPTY).unwrap();
    assert_eq!((e.footer.index_size, e.index_offset), (8, 12));
    assert_eq!(XzStreamHeader::MAGIC, XZ[..6]);
    assert_eq!(
        vmlinuxkit::sniff_wrapper(&XzStreamHeader::MAGIC),
        Some(Compression::Xz)
    );

    // Each damaged field, and what it is called.
    let with = |at: usize, v: u8| {
        let mut b = XZ;
        b[at] = v;
        XzStream::parse(&b)
    };
    for (at, &byte) in XZ.iter().enumerate().take(6) {
        assert_eq!(with(at, byte ^ 1), Err(Error::BadMagic), "header {at}");
    }
    assert_eq!(with(78, b'y'), Err(Error::BadMagic));
    assert_eq!(with(79, b'z'), Err(Error::BadMagic));
    // A flag or CRC byte changed alone breaks the CRC.
    for at in (6..12).chain(68..78) {
        assert_eq!(with(at, XZ[at] ^ 0x10), Err(Error::Malformed), "byte {at}");
    }
    // The Index Indicator is 0.
    assert_eq!(with(56, 1), Err(Error::Malformed));

    // Reserved flags under a correct CRC are a newer format, not damage (section 2.1.1.3).
    for flags in [[1u8, 1], [0, 0x11], [0, 0x80]] {
        let mut h = XZ_EMPTY;
        h[6..8].copy_from_slice(&flags);
        h[8..12].copy_from_slice(&crc32(&flags).to_le_bytes());
        assert_eq!(XzStreamHeader::parse(&h), Err(Error::Unsupported));
        h[28..30].copy_from_slice(&flags);
        let c = crc32(&h[24..30]).to_le_bytes();
        h[20..24].copy_from_slice(&c);
        assert_eq!(XzStreamFooter::parse_end(&h), Err(Error::Unsupported));
    }
    // A reserved Check ID is allowed and has a size.
    for (id, size) in [
        (2, 4),
        (3, 4),
        (5, 8),
        (9, 16),
        (0x0c, 32),
        (0x0d, 64),
        (0x0f, 64),
    ] {
        let mut h = [0u8; 12];
        h[..6].copy_from_slice(&XzStreamHeader::MAGIC);
        h[7] = id;
        h[8..].copy_from_slice(&crc32(&[0, id]).to_le_bytes());
        let c = XzStreamHeader::parse(&h).unwrap().check;
        assert_eq!((c, c.id(), c.size()), (XzCheck::Reserved(id), id, size));
    }

    // The footer's flags must repeat the header's, even when both are sound.
    let mut b = XZ;
    b[68..].copy_from_slice(&rows[1].3);
    assert_eq!(XzStream::parse(&b), Err(Error::Malformed));

    // A Backward Size that does not fit, with a correct CRC: one step too far is already refused.
    for stored in [(80 - 24) / 4, 0x0100_0000, u32::MAX] {
        let mut b = XZ;
        b[72..76].copy_from_slice(&stored.to_le_bytes());
        let c = crc32(&b[72..78]).to_le_bytes();
        b[68..72].copy_from_slice(&c);
        assert_eq!(XzStream::parse(&b), Err(Error::OutOfRange), "{stored}");
        assert_eq!(
            XzStreamFooter::parse_end(&b).unwrap().index_size,
            (u64::from(stored) + 1) * 4
        );
    }

    // Stream Padding is the caller's to remove, and a length that is not a multiple of 4 is wrong.
    let mut b = XZ.to_vec();
    b.extend_from_slice(&[0; 4]);
    assert_eq!(XzStream::parse(&b), Err(Error::BadMagic));
    b.truncate(81);
    assert_eq!(XzStream::parse(&b), Err(Error::Malformed));

    // Every prefix is refused and none panics.
    for n in 0..XZ.len() {
        assert!(XzStream::parse(&XZ[..n]).is_err(), "prefix {n}");
    }
    for n in 0..12 {
        assert_eq!(XzStreamHeader::parse(&XZ[..n]), Err(Error::Truncated));
        assert_eq!(XzStreamFooter::parse_end(&XZ[..n]), Err(Error::Truncated));
    }
}

#[test]
fn payload_frame_lzma() {
    // The first 13 bytes of `lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[..])` (liblzma)
    // for the filter settings named: (properties, dictionary size), (lc, lp, pb).
    let rows: [(u8, u32, (u8, u8, u8)); 4] = [
        (0x5d, 1 << 23, (3, 0, 2)),
        (0x12, 1 << 16, (0, 2, 0)),
        (0xb8, 3 << 19, (4, 0, 4)),
        (0x37, 4096, (1, 1, 1)),
    ];
    for (prop, dict, (lc, lp, pb)) in rows {
        let mut h = vec![prop];
        h.extend_from_slice(&dict.to_le_bytes());
        h.extend_from_slice(&[0xff; 8]);
        assert_eq!(
            LzmaHeader::parse(&h).map(|p| (
                p.lc,
                p.lp,
                p.pb,
                p.dictionary_size,
                p.uncompressed_size
            )),
            Ok((lc, lp, pb, dict, None))
        );
        for n in 0..LzmaHeader::LEN {
            assert_eq!(LzmaHeader::parse(&h[..n]), Err(Error::Truncated));
        }
    }
    // A stated size is little-endian; only all ones means unknown.
    let h = [0x5d, 0, 0, 0x80, 0, 8, 7, 6, 5, 4, 3, 2, 1];
    let p = LzmaHeader::parse(&h).unwrap();
    assert_eq!(p.dictionary_size, 0x0080_0000);
    assert_eq!(p.uncompressed_size, Some(0x0102_0304_0506_0708));
    let h = [
        0x5d, 0, 0, 0x80, 0, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(
        LzmaHeader::parse(&h).unwrap().uncompressed_size,
        Some(u64::MAX - 1)
    );
    // Every Properties byte: up to 224 it decodes back through the formula, above it is refused.
    for prop in 0..=u8::MAX {
        let mut h = [0u8; 13];
        h[0] = prop;
        let r = LzmaHeader::parse(&h);
        if prop > 224 {
            assert_eq!(r, Err(Error::Malformed), "{prop}");
        } else {
            let p = r.unwrap();
            assert!(p.lc <= 8 && p.lp <= 4 && p.pb <= 4, "{prop}");
            assert_eq!(
                (u32::from(p.pb) * 5 + u32::from(p.lp)) * 9 + u32::from(p.lc),
                u32::from(prop)
            );
        }
    }
}

/// FLG, BD, content size, header checksum, then the fields the row expects.
type Lz4Row = (&'static [u8], bool, bool, bool, Option<u64>, u32, u8);

#[test]
#[allow(clippy::too_many_lines)]
fn payload_frame_lz4() {
    // Headers written by liblz4 1.9.4 (python-lz4 4.4.5 `lz4.frame.compress`), an independent
    // implementation: bytes after the magic, independent, block checksum, content checksum, size,
    // block maximum, header checksum byte.
    let rows: [Lz4Row; 7] = [
        (
            &[0x68, 0x40, 0x04, 0x01, 0, 0, 0, 0, 0, 0, 0xf7],
            true,
            false,
            false,
            Some(260),
            1 << 16,
            0xf7,
        ),
        (&[0x64, 0x40, 0xa7], true, false, true, None, 1 << 16, 0xa7),
        (
            &[0x78, 0x40, 0x04, 0x01, 0, 0, 0, 0, 0, 0, 0x79],
            true,
            true,
            false,
            Some(260),
            1 << 16,
            0x79,
        ),
        (
            &[0x7c, 0x40, 0x04, 0x01, 0, 0, 0, 0, 0, 0, 0x8e],
            true,
            true,
            true,
            Some(260),
            1 << 16,
            0x8e,
        ),
        (
            &[0x40, 0x50, 0x77],
            false,
            false,
            false,
            None,
            1 << 18,
            0x77,
        ),
        (
            &[0x78, 0x60, 0x80, 0x58, 0x4f, 0, 0, 0, 0, 0, 0x40],
            true,
            true,
            false,
            Some(5_200_000),
            1 << 20,
            0x40,
        ),
        (
            &[0x4c, 0x70, 0x80, 0x58, 0x4f, 0, 0, 0, 0, 0, 0x2f],
            false,
            false,
            true,
            Some(5_200_000),
            1 << 22,
            0x2f,
        ),
    ];
    for (desc, independent, block_sum, content_sum, size, max, hc) in rows {
        let mut f = Lz4FrameHeader::MAGIC.to_vec();
        f.extend_from_slice(desc);
        f.extend_from_slice(&[0; 4]);
        let h = Lz4FrameHeader::parse(&f).unwrap();
        assert_eq!(
            (h.block_independent, h.block_checksum, h.content_checksum),
            (independent, block_sum, content_sum),
            "{desc:02x?}"
        );
        assert_eq!(
            (h.content_size, h.dictionary_id, h.block_max_size),
            (size, None, max),
            "{desc:02x?}"
        );
        assert_eq!((h.header_checksum, h.data_offset), (hc, 4 + desc.len()));
        for n in 0..4 + desc.len() {
            assert_eq!(Lz4FrameHeader::parse(&f[..n]), Err(Error::Truncated));
        }
    }
    assert_eq!(Lz4FrameHeader::MAGIC, [0x04, 0x22, 0x4d, 0x18]);

    // A dictionary id follows the content size (typed from section 1.5; liblz4's Python binding
    // cannot write one).
    let mut f = vec![0x04, 0x22, 0x4d, 0x18, 0x69, 0x40];
    f.extend_from_slice(&u64::MAX.to_le_bytes());
    f.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    f.push(0xaa);
    let h = Lz4FrameHeader::parse(&f).unwrap();
    assert_eq!(h.content_size, Some(u64::MAX));
    assert_eq!(h.dictionary_id, Some(0x1234_5678));
    assert_eq!((h.header_checksum, h.data_offset), (0xaa, 19));
    let f = [0x04, 0x22, 0x4d, 0x18, 0x41, 0x40, 1, 2, 3, 4, 0xbb];
    let h = Lz4FrameHeader::parse(&f).unwrap();
    assert_eq!((h.content_size, h.dictionary_id), (None, Some(0x0403_0201)));
    assert_eq!(h.data_offset, 11);

    let head = |flg: u8, bd: u8| Lz4FrameHeader::parse(&[0x04, 0x22, 0x4d, 0x18, flg, bd, 0]);
    for flg in [0x00u8, 0x80, 0xc0] {
        assert_eq!(head(flg, 0x40), Err(Error::Unsupported), "{flg:#x}");
    }
    assert_eq!(head(0x42, 0x40), Err(Error::Malformed));
    for bd in [0x00u8, 0x30, 0xc0, 0x41, 0x48] {
        assert_eq!(head(0x40, bd), Err(Error::Malformed), "{bd:#x}");
    }
    // Neither the legacy magic nor a skippable frame's is this frame.
    for magic in [[0x02, 0x21, 0x4c, 0x18], [0x50, 0x2a, 0x4d, 0x18]] {
        let mut f = magic.to_vec();
        f.extend_from_slice(&[0x40, 0x40, 0]);
        assert_eq!(Lz4FrameHeader::parse(&f), Err(Error::BadMagic));
    }
}

/// A legacy frame typed from section 1.8 around two blocks that liblz4 1.9.4 compressed
/// (`lz4.block.compress(.., store_size=False)` of `b"abc" * 10` and `b"A" * 100`).
fn lz4_legacy() -> Vec<u8> {
    let a = [
        0x3f, 0x61, 0x62, 0x63, 0x03, 0x00, 0x03, 0x50, 0x62, 0x63, 0x61, 0x62, 0x63,
    ];
    let b = [
        0x1f, 0x41, 0x01, 0x00, 0x4b, 0x50, 0x41, 0x41, 0x41, 0x41, 0x41,
    ];
    let mut f = vec![0x02, 0x21, 0x4c, 0x18, 13, 0, 0, 0];
    f.extend_from_slice(&a);
    f.extend_from_slice(&[11, 0, 0, 0]);
    f.extend_from_slice(&b);
    f
}

fn lz4_walk(d: &[u8]) -> (Vec<Result<Lz4LegacyBlock, Error>>, Option<usize>) {
    let mut it = Lz4LegacyBlocks::parse(d).unwrap();
    // Every block costs at least 5 bytes, so the walk is bounded by the input.
    let all: Vec<_> = it.by_ref().take(d.len() + 1).collect();
    assert!(all.len() <= d.len() / 4);
    assert_eq!(it.next(), None);
    (all, it.next_frame())
}

#[test]
fn payload_frame_lz4_legacy() {
    let f = lz4_legacy();
    let two = [
        Ok(Lz4LegacyBlock {
            offset: 8,
            length: 13,
        }),
        Ok(Lz4LegacyBlock {
            offset: 25,
            length: 11,
        }),
    ];
    assert_eq!(lz4_walk(&f), (two.to_vec(), None));
    assert_eq!(Lz4LegacyBlocks::MAGIC, [0x02, 0x21, 0x4c, 0x18]);
    assert_eq!(
        vmlinuxkit::sniff_wrapper(&Lz4LegacyBlocks::MAGIC),
        Some(Compression::Lz4)
    );
    // A frame with no block is complete.
    assert_eq!(lz4_walk(&f[..4]), (vec![], None));

    // A following frame's magic ends this one: legacy, current, and both ends of the skippable range.
    for magic in [0x184C_2102u32, 0x184D_2204, 0x184D_2A50, 0x184D_2A5F] {
        let mut g = f.clone();
        g.extend_from_slice(&magic.to_le_bytes());
        g.extend_from_slice(&[0; 3]);
        assert_eq!(lz4_walk(&g), (two.to_vec(), Some(f.len())), "{magic:#x}");
    }
    // The words next to them are sizes, and these do not fit: one error, then nothing.
    for word in [0x184D_2A4Fu32, 0x184D_2A60, 0x184D_2203, u32::MAX, 1] {
        let mut g = f.clone();
        g.extend_from_slice(&word.to_le_bytes());
        let mut want = two.to_vec();
        want.push(Err(Error::Truncated));
        assert_eq!(lz4_walk(&g), (want, None), "{word:#x}");
    }
    // A block that fills the input to the last byte is fine; a zero size is not.
    let mut g = f.clone();
    g.extend_from_slice(&[1, 0, 0, 0, 0]);
    assert_eq!(lz4_walk(&g).0.len(), 3);
    assert!(lz4_walk(&g).0.iter().all(Result::is_ok));
    let mut g = f.clone();
    g.extend_from_slice(&[0, 0, 0, 0, 0]);
    assert_eq!(lz4_walk(&g).0[2..], [Err(Error::Malformed)]);

    // Every cut: whole blocks come through, a cut inside one is Truncated, none panics.
    for n in 4..f.len() {
        let (got, next) = lz4_walk(&f[..n]);
        let whole = usize::from(n >= 21);
        assert_eq!(got[..whole], two[..whole]);
        if n == 4 || n == 21 {
            assert_eq!(got.len(), whole, "cut {n}");
        } else {
            assert_eq!(got[whole..], [Err(Error::Truncated)], "cut {n}");
        }
        assert_eq!(next, None);
    }
    for n in 0..4 {
        assert_eq!(
            Lz4LegacyBlocks::parse(&f[..n]).map(|_| ()),
            Err(Error::Truncated)
        );
    }
    assert_eq!(
        Lz4LegacyBlocks::parse(&Lz4FrameHeader::MAGIC).map(|_| ()),
        Err(Error::BadMagic)
    );
}

#[test]
#[ignore = "payload.frame.others: bzip2 and lzo not built (M3); blocked on a source (docs/sources.md)"]
fn payload_frame_others() {}

/// For every format but gzip the kernel build appends the uncompressed size as four little-endian bytes
/// (`*_with_size` in `scripts/Makefile.lib`), and `payload_length` counts them. They are not part of the stream.
#[test]
fn payload_size_trailer() {
    let with_size = |stream: &[u8]| {
        let mut p = stream.to_vec();
        p.extend_from_slice(&0x0012_3456u32.to_le_bytes());
        p
    };
    for stream in [XZ.to_vec(), lz4_legacy()] {
        let payload = with_size(&stream);
        let img = Bz {
            payload: &payload,
            ..Bz::default()
        }
        .build();
        let p = payload_of(&img);
        assert_eq!(p.length, stream.len());
        assert_eq!(p.bytes(&img).unwrap(), &stream[..]);
        assert_eq!(p.size_trailer(&img), Some(0x0012_3456));
        assert_eq!(identify(&img).payload, Some(p));
        // The decompressor is handed the stream alone.
        let mut dec = Stored::default();
        p.decompress(&img, &mut dec, &mut vec![0u8; 0x1000], 0x1000)
            .unwrap();
        assert_eq!(dec.input, stream);
    }
    let img = Bz {
        payload: &with_size(&XZ),
        ..Bz::default()
    }
    .build();
    assert!(XzStream::parse(payload_of(&img).bytes(&img).unwrap()).is_ok());
    let img = Bz {
        payload: &with_size(&lz4_legacy()),
        ..Bz::default()
    }
    .build();
    let blocks = Lz4LegacyBlocks::parse(payload_of(&img).bytes(&img).unwrap()).unwrap();
    assert_eq!(blocks.map(Result::unwrap).count(), 2);
    // The other formats the build appends to.
    for magic in [
        &b"BZh9"[..],
        &[0x5d, 0, 0, 0],
        &[0x89, 0x4c, 0x5a, 0],
        &[0x28, 0xb5, 0x2f, 0xfd],
    ] {
        let payload = with_size(magic);
        let img = Bz {
            payload: &payload,
            ..Bz::default()
        }
        .build();
        let p = payload_of(&img);
        assert_eq!(p.length, magic.len(), "{magic:?}");
        assert_eq!(p.size_trailer(&img), Some(0x0012_3456), "{magic:?}");
    }
    // A gzip stream ends in its own size, and an ELF payload has none: nothing is cut off.
    for payload in [gzip_member(), with_size(b"\x7fELF\x02\x01\x01\x00")] {
        let img = Bz {
            payload: &payload,
            ..Bz::default()
        }
        .build();
        let p = payload_of(&img);
        assert_eq!(p.length, payload.len());
        assert_eq!(p.size_trailer(&img), None);
    }
}

/// The gzip header check of the scan looks only so far for the end of a file name: without the bound an image full
/// of signatures with `FNAME` set costs the image size times the number of candidates.
#[test]
fn payload_sniff_scan_bounded_header() {
    let name = |len: usize| {
        let mut img = vec![0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 3];
        img.resize(10 + len, b'a');
        img.push(0);
        img.extend_from_slice(&[0; 16]);
        img
    };
    assert_eq!(scan_all(&name(100))[0].header_ok, Some(true));
    // Longer than the window: not decided, rather than read to the end.
    assert_eq!(scan_all(&name(1 << 20))[0].header_ok, None);
    // Cut short by the end of the image itself is still a no.
    let short = &name(100)[..50];
    assert_eq!(scan_all(short)[0].header_ok, Some(false));
}

/// The formats whose headers the crate reads say whether the header parses.
#[test]
fn payload_sniff_scan_header_evidence() {
    let first = |d: &[u8]| scan_all(d)[0].header_ok;
    assert_eq!(first(&XZ), Some(true));
    let mut bad = XZ;
    bad[8] ^= 1; // the CRC-32 of the stream flags
    assert_eq!(first(&bad), Some(false));
    assert_eq!(first(&lz4_legacy()), Some(true));
    // A block size of zero.
    assert_eq!(first(&[0x02, 0x21, 0x4c, 0x18, 0, 0, 0, 0]), Some(false));
    // `.lzma` has no magic: the check is only that the 13 bytes are there.
    let mut lzma = vec![0x5d, 0, 0, 0, 1]; // 16 MiB dictionary
    lzma.extend_from_slice(&[0xff; 8]);
    assert_eq!(first(&lzma), Some(true));
    assert_eq!(first(&lzma[..12]), Some(false));
}

#[test]
fn payload_decompress_lzma_size_cap() {
    let stream = |size: u64| {
        let mut s = vec![0x5d, 0, 0, 0x80, 0];
        s.extend_from_slice(&size.to_le_bytes());
        s.extend_from_slice(&[0; 4]);
        s
    };
    let mut buf = [0u8; 64];
    let mut dec = Stored::default();
    let r = decompress_into(&mut dec, Compression::Lzma, &stream(65), &mut buf, 64);
    assert_eq!(r, Err(DecompressError::Limit));
    assert_eq!(dec.calls, 0);
    // At the cap, and unknown, the decompressor runs.
    for size in [64, u64::MAX] {
        let mut dec = Stored::default();
        decompress_into(&mut dec, Compression::Lzma, &stream(size), &mut buf, 64).unwrap();
        assert_eq!(dec.calls, 1, "{size}");
    }
    let mut dec = Stored::default();
    let r = decompress_into(&mut dec, Compression::Lzma, &[0x5d, 0, 0], &mut buf, 64);
    assert_eq!(r, Err(DecompressError::Input(Error::Truncated)));
    assert_eq!(dec.calls, 0);
}

//! Tests for the Authenticode image digest rows of `ROADMAP.md` (`digest.*`). Images are hand-built from
//! `docs/sources.md` (P9, P13, P15, P21, A6 to A8); none is from a real file. The "digest" is the byte
//! stream handed to the update function: equality of streams is stricter than equality of any hash.

use pekit::digest::{RangeKind, Trailing};
use pekit::{Error, Image, Limits};

const E_LFANEW: usize = 0x40;
const OPT: usize = E_LFANEW + 24; // 0x58
const OPT_SIZE: usize = 112 + 16 * 8; // PE32+ fixed part plus sixteen directories
const CHECKSUM: usize = OPT + 64; // 0x98
const CERT_ENTRY: usize = OPT + 144; // 0xE8
const SECTION_TABLE: usize = OPT + OPT_SIZE; // 0x148
const HEADERS: usize = 0x200;

/// A PE32+ image: 0x200 bytes of headers, the sections at their file offsets, `trailing`, then an
/// optional certificate table at the end (8-aligned) that the directory points to.
/// `sections` are (pointer, size field, data) in section-table order.
fn build(sections: &[(u32, u32, &[u8])], trailing: &[u8], cert: Option<&[u8]>) -> Vec<u8> {
    let mut v = vec![0xA5u8; HEADERS];
    v[0..2].copy_from_slice(b"MZ");
    v[0x3c..0x40].copy_from_slice(&u32::try_from(E_LFANEW).unwrap().to_le_bytes());
    v[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
    let coff = E_LFANEW + 4;
    v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    v[coff + 2..coff + 4].copy_from_slice(&u16::try_from(sections.len()).unwrap().to_le_bytes());
    v[coff + 16..coff + 18].copy_from_slice(&u16::try_from(OPT_SIZE).unwrap().to_le_bytes());
    v[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    v[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    v[OPT + 56..OPT + 60].copy_from_slice(&0x10000u32.to_le_bytes()); // SizeOfImage
    v[OPT + 60..OPT + 64].copy_from_slice(&u32::try_from(HEADERS).unwrap().to_le_bytes());
    v[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
    v[OPT + 112..OPT + 112 + 128].fill(0); // directories empty
    v[SECTION_TABLE..SECTION_TABLE + 40 * sections.len()].fill(0);
    for (i, (ptr, size, data)) in sections.iter().enumerate() {
        let h = SECTION_TABLE + 40 * i;
        v[h..h + 5].copy_from_slice(b".sec0");
        v[h + 5] = b'0' + u8::try_from(i).unwrap();
        v[h + 16..h + 20].copy_from_slice(&size.to_le_bytes());
        v[h + 20..h + 24].copy_from_slice(&ptr.to_le_bytes());
        if *size != 0 {
            let end = *ptr as usize + data.len();
            if v.len() < end {
                v.resize(end, 0);
            }
            v[*ptr as usize..end].copy_from_slice(data);
        }
    }
    v.extend_from_slice(trailing);
    if let Some(table) = cert {
        while v.len() % 8 != 0 {
            v.push(0);
        }
        let at = u32::try_from(v.len()).unwrap();
        v[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&at.to_le_bytes());
        v[CERT_ENTRY + 4..CERT_ENTRY + 8]
            .copy_from_slice(&u32::try_from(table.len()).unwrap().to_le_bytes());
        v.extend_from_slice(table);
    }
    v
}

/// One `WIN_CERTIFICATE` of 16 bytes (header 8 + 8 blob), type 2, revision 0x200 (P19 to P21).
fn cert16() -> Vec<u8> {
    let mut t = 16u32.to_le_bytes().to_vec();
    t.extend_from_slice(&0x0200u16.to_le_bytes());
    t.extend_from_slice(&2u16.to_le_bytes());
    t.extend_from_slice(b"SIGNATUR");
    t
}

fn digest(buf: &[u8], trailing: Trailing) -> Vec<u8> {
    let img = Image::parse(buf, &Limits::default()).unwrap();
    let mut out = Vec::new();
    img.digest_update(trailing, |b| out.extend_from_slice(b))
        .unwrap();
    out
}

fn sec(n: u8, len: usize) -> Vec<u8> {
    vec![n; len]
}

#[test]
fn ranges_for_a_minimal_image_by_hand() {
    let s0 = sec(1, 0x20);
    let buf = build(&[(0x200, 0x20, &s0)], &[], None);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let got: Vec<(u64, u64, RangeKind)> = img
        .hash_ranges(Trailing::Hash)
        .unwrap()
        .into_iter()
        .map(|r| (r.range.start, r.range.end, r.kind))
        .collect();
    assert_eq!(
        got,
        vec![
            (0, 0x98, RangeKind::HeaderBeforeChecksum),
            (0x9c, 0xe8, RangeKind::HeaderAfterChecksum),
            (0xf0, 0x200, RangeKind::HeaderAfterCertificateEntry),
            (0x200, 0x220, RangeKind::Section(0)),
        ]
    );
}

#[test]
fn checksum_change_keeps_the_digest() {
    let s0 = sec(1, 0x20);
    let a = build(&[(0x200, 0x20, &s0)], &[], None);
    let mut b = a.clone();
    b[CHECKSUM..CHECKSUM + 4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    assert_ne!(a, b);
    assert_eq!(digest(&a, Trailing::Hash), digest(&b, Trailing::Hash));
}

#[test]
fn certificate_entry_and_table_change_keeps_the_digest() {
    let s0 = sec(1, 0x20);
    let unsigned = build(&[(0x200, 0x20, &s0)], &[], None);
    let signed = build(&[(0x200, 0x20, &s0)], &[], Some(&cert16()));
    assert_ne!(unsigned, signed);
    assert_eq!(
        digest(&unsigned, Trailing::Hash),
        digest(&signed, Trailing::Hash)
    );
    // A different certificate body changes nothing either.
    let mut other = cert16();
    other[8..].copy_from_slice(b"OTHERSIG");
    let resigned = build(&[(0x200, 0x20, &s0)], &[], Some(&other));
    assert_eq!(
        digest(&signed, Trailing::Hash),
        digest(&resigned, Trailing::Hash)
    );
}

#[test]
fn any_other_header_byte_changes_the_digest() {
    let s0 = sec(1, 0x20);
    let base = build(&[(0x200, 0x20, &s0)], &[], None);
    // The TimeDateStamp, a header byte before the checksum.
    let mut flipped_ts = base.clone();
    flipped_ts[E_LFANEW + 8] ^= 1;
    assert_ne!(
        digest(&base, Trailing::Hash),
        digest(&flipped_ts, Trailing::Hash)
    );
    // A byte between the checksum and the certificate entry (the subsystem field).
    let mut flipped_sub = base.clone();
    flipped_sub[OPT + 68] ^= 1;
    assert_ne!(
        digest(&base, Trailing::Hash),
        digest(&flipped_sub, Trailing::Hash)
    );
    // A byte after the certificate entry (the section table).
    let mut flipped_sec = base.clone();
    flipped_sec[SECTION_TABLE] ^= 1;
    assert_ne!(
        digest(&base, Trailing::Hash),
        digest(&flipped_sec, Trailing::Hash)
    );
    // The byte just before the certificate entry and the byte just after it are hashed.
    for at in [CERT_ENTRY - 1, CERT_ENTRY + 8] {
        let mut flipped_edge = base.clone();
        flipped_edge[at] ^= 1;
        assert_ne!(
            digest(&base, Trailing::Hash),
            digest(&flipped_edge, Trailing::Hash),
            "{at:#x}"
        );
    }
    // A section byte.
    let mut flipped_data = base.clone();
    flipped_data[0x200] ^= 1;
    assert_ne!(
        digest(&base, Trailing::Hash),
        digest(&flipped_data, Trailing::Hash)
    );
}

#[test]
fn sections_are_hashed_in_file_offset_order() {
    let (s0, s1) = (sec(1, 0x200), sec(2, 0x200));
    // Table order puts the section at 0x400 first; file order is the section at 0x200 first.
    let buf = build(&[(0x400, 0x200, &s1), (0x200, 0x200, &s0)], &[], None);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let kinds: Vec<RangeKind> = img
        .hash_ranges(Trailing::Hash)
        .unwrap()
        .into_iter()
        .map(|r| r.kind)
        .filter(|k| matches!(k, RangeKind::Section(_)))
        .collect();
    assert_eq!(kinds, vec![RangeKind::Section(1), RangeKind::Section(0)]);
    let d = digest(&buf, Trailing::Hash);
    let tail = &d[d.len() - 0x400..];
    assert!(tail[..0x200].iter().all(|b| *b == 1));
    assert!(tail[0x200..].iter().all(|b| *b == 2));
}

#[test]
fn a_zero_raw_size_section_is_skipped() {
    let s0 = sec(1, 0x20);
    let plain = build(&[(0x200, 0x20, &s0)], &[], None);
    // A second section with SizeOfRawData zero and a wild pointer: skipped, no error.
    let mut with = build(&[(0x200, 0x20, &s0), (0xFFFF_0000, 0, &[])], &[], None);
    with[SECTION_TABLE + 40 + 20..SECTION_TABLE + 40 + 24]
        .copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
    let img = Image::parse(&with, &Limits::default()).unwrap();
    assert!(
        img.hash_ranges(Trailing::Hash)
            .unwrap()
            .iter()
            .all(|r| r.kind != RangeKind::Section(1))
    );
    // Only the section count in the COFF header differs from the plain image: that byte is hashed,
    // so compare the section bytes themselves.
    let (dp, dw) = (
        digest(&plain, Trailing::Hash),
        digest(&with, Trailing::Hash),
    );
    assert_eq!(dp.len(), dw.len());
    assert_eq!(&dp[dp.len() - 0x20..], &dw[dw.len() - 0x20..]);
}

#[test]
fn overlapping_raw_ranges_hash_each_byte_once() {
    use pekit::header::Violation;
    // Two sections whose raw ranges overlap, the second wholly new past 0x400.
    let (s0, s1) = (sec(1, 0x200), sec(2, 0x200));
    let buf = build(&[(0x200, 0x200, &s0), (0x300, 0x200, &s1)], &[], None);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(
        img.headers()
            .violations()
            .contains(&Violation::SectionsOverlap)
    );
    assert_eq!(digest(&buf, Trailing::Hash).len(), buf.len() - 4 - 8);
    // A section that starts inside the headers.
    let long = sec(3, 0x40);
    let buf = build(&[(0x1F0, 0x40, &long)], &[], None);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(
        img.headers()
            .violations()
            .contains(&Violation::SectionOverlapsHeaders)
    );
    assert_eq!(digest(&buf, Trailing::Hash).len(), buf.len() - 4 - 8);
    // A section wholly inside another adds nothing, and both policies agree on where the last one ends.
    let inner = sec(4, 0x20);
    let buf = build(&[(0x200, 0x200, &s0), (0x300, 0x20, &inner)], &[], None);
    assert_eq!(digest(&buf, Trailing::Hash).len(), buf.len() - 4 - 8);
    assert_eq!(digest(&buf, Trailing::Skip).len(), buf.len() - 4 - 8);
}

#[test]
fn trailing_data_follows_the_recorded_policy() {
    // Default is Hash: the 2008 document's step 14 (A8). C1 is unverified.
    assert_eq!(Trailing::default(), Trailing::Hash);
    let s0 = sec(1, 0x20);
    let extra = b"OVERLAY-BYTES-16";
    let base = build(&[(0x200, 0x20, &s0)], &[], None);
    let with = build(&[(0x200, 0x20, &s0)], extra, Some(&cert16()));
    let mut expected = digest(&base, Trailing::Hash);
    // The trailing bytes follow the section; the certificate table is not in them.
    expected.extend_from_slice(extra);
    assert_eq!(digest(&with, Trailing::Hash), expected);
    // Skip leaves them out, as the PE page's Appendix A does (P23).
    assert_eq!(digest(&with, Trailing::Skip), digest(&base, Trailing::Skip));
    assert_ne!(digest(&with, Trailing::Skip), expected);
}

#[test]
fn update_receives_the_ranges_in_order_in_bounded_chunks() {
    let s0 = sec(7, 0x200);
    let buf = build(&[(0x200, 0x200, &s0)], b"tail", Some(&cert16()));
    let limits = Limits {
        digest_chunk: 7,
        ..Limits::default()
    };
    let img = Image::parse(&buf, &limits).unwrap();
    let mut sizes = Vec::new();
    let mut joined = Vec::new();
    img.digest_update(Trailing::Hash, |b| {
        sizes.push(b.len());
        joined.extend_from_slice(b);
    })
    .unwrap();
    assert!(sizes.iter().all(|n| (1..=7).contains(n)));
    assert!(sizes.len() > 10);
    assert_eq!(joined, digest(&buf, Trailing::Hash));
}

#[test]
fn total_length_equals_the_range_sum() {
    let s0 = sec(7, 0x200);
    let buf = build(&[(0x200, 0x200, &s0)], b"tail", Some(&cert16()));
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let sum: u64 = img
        .hash_ranges(Trailing::Hash)
        .unwrap()
        .iter()
        .map(|r| r.range.end - r.range.start)
        .sum();
    let mut seen = 0u64;
    let total = img
        .digest_update(Trailing::Hash, |b| seen += b.len() as u64)
        .unwrap();
    assert_eq!(total, sum);
    assert_eq!(seen, sum);
    // The file minus the checksum (4), the directory entry (8) and the table (16).
    assert_eq!(sum, buf.len() as u64 - 4 - 8 - 16);
}

#[test]
fn unsigned_image_digest_is_over_all_non_excluded_bytes() {
    let s0 = sec(1, 0x20);
    let buf = build(&[(0x200, 0x20, &s0)], b"tail", None);
    let d = digest(&buf, Trailing::Hash);
    assert_eq!(d.len(), buf.len() - 4 - 8);
    let mut expected = buf[..CHECKSUM].to_vec();
    expected.extend_from_slice(&buf[CHECKSUM + 4..CERT_ENTRY]);
    expected.extend_from_slice(&buf[CERT_ENTRY + 8..]);
    assert_eq!(d, expected);
}

/// SHA-1 and SHA-256, written here for the gated real-file test only: the crate holds no hash
/// algorithm. They are checked against `hashlib` in a one-off differential run (see
/// `docs/sources.md`, "Real signed binaries"), and every real match below is itself strong evidence.
#[allow(
    clippy::unreadable_literal,
    clippy::many_single_char_names,
    clippy::needless_range_loop
)]
mod hashes {
    pub fn sha256(data: &[u8]) -> Vec<u8> {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        for block in padded(data, true).chunks(64) {
            let mut w = [0u32; 64];
            for i in 0..16 {
                w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let mut v = h;
            for i in 0..64 {
                let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
                let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
                let t1 = v[7]
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
                let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
                let t2 = s0.wrapping_add(maj);
                v = [
                    t1.wrapping_add(t2),
                    v[0],
                    v[1],
                    v[2],
                    v[3].wrapping_add(t1),
                    v[4],
                    v[5],
                    v[6],
                ];
            }
            for i in 0..8 {
                h[i] = h[i].wrapping_add(v[i]);
            }
        }
        h.iter().flat_map(|x| x.to_be_bytes()).collect()
    }

    pub fn sha1(data: &[u8]) -> Vec<u8> {
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        for block in padded(data, true).chunks(64) {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | (!b & d), 0x5A827999),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                    _ => (b ^ c ^ d, 0xCA62C1D6),
                };
                let t = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(*wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = t;
            }
            for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
                *x = x.wrapping_add(y);
            }
        }
        h.iter().flat_map(|x| x.to_be_bytes()).collect()
    }

    fn padded(data: &[u8], big_endian_length: bool) -> Vec<u8> {
        let mut m = data.to_vec();
        m.push(0x80);
        while m.len() % 64 != 56 {
            m.push(0);
        }
        let bits = (data.len() as u64) * 8;
        m.extend_from_slice(&if big_endian_length {
            bits.to_be_bytes()
        } else {
            bits.to_le_bytes()
        });
        m
    }
}

/// A minimal BER reader for the test: (tag, content, total length), indefinite lengths included.
fn tlv(buf: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *buf.first()?;
    let l0 = *buf.get(1)?;
    if l0 == 0x80 {
        // Indefinite: children up to a 00 00 end marker.
        let mut at = 2;
        while buf.get(at..at + 2)? != [0, 0] {
            at += tlv(&buf[at..])?.2;
        }
        return Some((tag, &buf[2..at], at + 2));
    }
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        let mut len = 0usize;
        for b in buf.get(2..2 + n)? {
            len = len.checked_mul(256)? + usize::from(*b);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, buf.get(hdr..end)?, end))
}

fn children(content: &[u8]) -> Vec<(u8, &[u8])> {
    let mut v = Vec::new();
    let mut at = 0;
    while at < content.len() {
        let Some((t, c, n)) = tlv(&content[at..]) else {
            break;
        };
        v.push((t, c));
        at += n;
    }
    v
}

/// (digest algorithm OID bytes, digest) from an Authenticode `SignedData` blob: the
/// `SpcIndirectDataContent` digest (A3, A5). Test-only; the crate never does this.
fn signed_digest(blob: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, ci, _) = tlv(blob)?; // ContentInfo
    let sd_wrapper = children(ci).get(1)?.1; // [0] EXPLICIT
    let (_, sd, _) = tlv(sd_wrapper)?; // SignedData
    let content_info = children(sd).get(2)?.1; // encapContentInfo
    let content_wrapper = children(content_info).get(1)?.1; // [0] EXPLICIT
    let (_, spc, _) = tlv(content_wrapper)?; // SpcIndirectDataContent
    let digest_info = children(spc).get(1)?.1;
    let kids = children(digest_info);
    let alg = children(kids.first()?.1);
    Some((alg.first()?.1.to_vec(), kids.get(1)?.1.to_vec()))
}

#[test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)] // one survey loop with its own counters
fn real_signed_binaries_match_their_signed_digest() {
    // Gated: set PEKIT_REAL_DIR to a directory of PE files (for example C:\Windows\System32). Files
    // are read-only and never copied. Skipped when unset, so CI does not run it.
    let Some(dir) = std::env::var_os("PEKIT_REAL_DIR") else {
        eprintln!("PEKIT_REAL_DIR not set: skipped");
        return;
    };
    const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
    const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let (mut checked, mut unsigned, mut other_alg, mut refused, mut no_pkcs7) = (0, 0, 0, 0, 0);
    let mut not_pe = 0;
    let (mut both, mut hash_only, mut skip_only, mut neither) = (0, 0, 0, 0);
    let mut bad = Vec::new();
    let mut names_neither = Vec::new();
    let mut names_hash_only = Vec::new();
    let mut seen_names = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() || meta.len() > 64 << 20 {
            continue;
        }
        let Ok(buf) = std::fs::read(&path) else {
            continue;
        };
        if buf.get(..2) != Some(b"MZ") {
            continue;
        }
        let img = match Image::parse(&buf, &Limits::default()) {
            Ok(i) => i,
            Err(Error::Invalid("PE signature missing at the DOS pointer")) => {
                // Old 16-bit NE and similar files: not PE, correctly refused.
                not_pe += 1;
                continue;
            }
            Err(e) => {
                refused += 1;
                bad.push(format!("{}: refused: {e}", path.display()));
                continue;
            }
        };
        let Some(table) = img.certificates() else {
            unsigned += 1;
            continue;
        };
        let Some(blob) = table
            .entries()
            .iter()
            .find(|e| e.is_pkcs_signed_data())
            .map(pekit::cert::CertificateEntry::blob)
        else {
            no_pkcs7 += 1;
            continue;
        };
        let Some((alg, signed)) = signed_digest(blob) else {
            bad.push(format!(
                "{}: could not read the signed digest",
                path.display()
            ));
            continue;
        };
        let hash: fn(&[u8]) -> Vec<u8> = if alg == SHA256 {
            hashes::sha256
        } else if alg == SHA1 {
            hashes::sha1
        } else {
            other_alg += 1;
            continue;
        };
        checked += 1;
        seen_names.push(path.file_name().unwrap().to_string_lossy().to_lowercase());
        let mut agree = [false; 2];
        for (i, policy) in [Trailing::Hash, Trailing::Skip].into_iter().enumerate() {
            let mut all = Vec::new();
            img.digest_update(policy, |b| all.extend_from_slice(b))
                .unwrap();
            agree[i] = hash(&all) == signed;
        }
        match agree {
            [true, true] => both += 1,
            [true, false] => {
                hash_only += 1;
                names_hash_only.push(path.display().to_string());
            }
            [false, true] => skip_only += 1,
            [false, false] => {
                neither += 1;
                names_neither.push(path.display().to_string());
            }
        }
    }
    eprintln!(
        "checked {checked}: both policies {both}, only Hash {hash_only}, only Skip {skip_only}, neither {neither}; \
         unsigned (no table) {unsigned}, no PKCS#7 entry {no_pkcs7}, other digest algorithm {other_alg}, refused {refused}, not PE {not_pe}"
    );
    for n in names_hash_only.iter().take(10) {
        eprintln!("  only Hash (trailing data is hashed): {n}");
    }
    if let Some(want) = std::env::var_os("PEKIT_REAL_EXPECT") {
        let want = want.to_string_lossy().to_lowercase();
        assert!(
            seen_names.contains(&want),
            "{want} was not among the checked signed files"
        );
        eprintln!("  confirmed checked: {want}");
    }
    for n in names_neither.iter().take(10) {
        eprintln!("  neither: {n}");
    }
    for b in bad.iter().take(10) {
        eprintln!("  {b}");
    }
    assert!(checked > 0, "no signed file was checked");
    assert_eq!(
        neither, 0,
        "a signed digest that no policy reproduces is a bug"
    );
    assert_eq!(refused, 0, "a real file was refused");
}

#[test]
fn a_certificate_table_inside_a_section_or_the_headers_is_reported_and_dropped() {
    use pekit::header::Violation;
    // A well-formed table that sits inside a section's raw data: the walk succeeds, the placement rule
    // (cert.placement) drops it and reports it. The digest then excludes nothing for it.
    let mut data = sec(1, 8);
    data.extend_from_slice(&cert16());
    data.extend_from_slice(&sec(1, 8));
    let mut buf = build(&[(0x200, 0x20, &data)], &[], Some(&cert16()));
    buf[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&0x208u32.to_le_bytes());
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(img.certificates().is_none());
    assert!(
        img.headers()
            .violations()
            .contains(&Violation::CertificateTableOverlapsImage)
    );
    // Only the CheckSum field and the 8-byte directory entry are left out; the real table at the end is hashed.
    assert_eq!(digest(&buf, Trailing::Hash).len(), buf.len() - 4 - 8);
    // The same table moved into the headers.
    let mut buf = build(&[(0x200, 0x20, &data)], &[], Some(&cert16()));
    buf[0x1F0..0x200].copy_from_slice(&cert16());
    buf[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&0x1F0u32.to_le_bytes());
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(img.certificates().is_none());
    assert!(
        img.headers()
            .violations()
            .contains(&Violation::CertificateTableOverlapsImage)
    );
    assert_eq!(digest(&buf, Trailing::Hash).len(), buf.len() - 4 - 8);
    // Control: the table at the end of the file parses, with no violation.
    let buf = build(&[(0x200, 0x20, &data)], &[], Some(&cert16()));
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(img.certificates().is_some());
    assert!(
        !img.headers()
            .violations()
            .contains(&Violation::CertificateTableOverlapsImage)
    );
}

#[test]
fn a_stale_certificate_entry_outside_the_file_is_reported_and_dropped() {
    use pekit::header::Violation;
    let s0 = sec(1, 0x20);
    let mut buf = build(&[(0x200, 0x20, &s0)], &[], None);
    let len = u32::try_from(buf.len()).unwrap();
    // Starts inside the file, ends past it; and starts past the end; and a wrapping-sum offset.
    for (at, size) in [
        (len - 8, 0x20u32),
        (len + 0x1000, 0x20),
        (0xFFFF_FFF0, 0x20),
    ] {
        buf[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&at.to_le_bytes());
        buf[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&size.to_le_bytes());
        let img = Image::parse(&buf, &Limits::default()).unwrap();
        assert!(img.certificates().is_none(), "{at:#x}");
        assert!(
            img.headers()
                .violations()
                .contains(&Violation::CertificateTableOutOfRange)
        );
        // Nothing is excluded for the bogus range: the whole file but CheckSum and the entry.
        assert_eq!(digest(&buf, Trailing::Hash).len(), buf.len() - 4 - 8);
        assert!(
            img.hash_ranges(Trailing::Hash)
                .unwrap()
                .iter()
                .all(|r| r.range.end <= buf.len() as u64)
        );
    }
    // A size over the cap is still refused, not downgraded to a violation.
    buf[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        Image::parse(&buf, &Limits::default()),
        Err(Error::Limit(_))
    ));
}

#[test]
fn a_certificate_table_before_trailing_data_is_excluded_from_the_digest() {
    // C4 is unverified: a table that is not last is accepted, and only its own bytes leave the digest.
    let s0 = sec(1, 0x20);
    let mut buf = build(&[(0x200, 0x20, &s0)], &[], Some(&cert16()));
    buf.extend_from_slice(b"AFTER-THE-TABLE!");
    let d = digest(&buf, Trailing::Hash);
    let expected_tail = b"AFTER-THE-TABLE!";
    assert!(d.ends_with(expected_tail));
    // The 16 table bytes are gone: file minus checksum (4), entry (8) and table (16).
    assert_eq!(d.len(), buf.len() - 4 - 8 - 16);
}

#[test]
fn bytes_between_the_headers_and_a_section_and_between_sections_are_hashed() {
    // Measured on signed Windows files (msvbvm60.dll has 0xC00 bytes between SizeOfHeaders and its
    // first section): every file byte except the checksum, the directory entry and the table is hashed.
    let (s0, s1) = (sec(1, 0x20), sec(2, 0x20));
    let buf = build(&[(0x300, 0x20, &s0), (0x400, 0x20, &s1)], &[], None);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let kinds: Vec<RangeKind> = img
        .hash_ranges(Trailing::Hash)
        .unwrap()
        .into_iter()
        .map(|r| r.kind)
        .collect();
    assert!(kinds.contains(&RangeKind::Gap));
    assert_eq!(kinds.iter().filter(|k| **k == RangeKind::Gap).count(), 2);
    let d = digest(&buf, Trailing::Hash);
    let mut expected = buf[..CHECKSUM].to_vec();
    expected.extend_from_slice(&buf[CHECKSUM + 4..CERT_ENTRY]);
    expected.extend_from_slice(&buf[CERT_ENTRY + 8..]);
    assert_eq!(d, expected);
}

#[test]
fn a_certificate_table_in_a_gap_is_excluded_from_the_digest() {
    // The table sits between the headers and the only section: its bytes must not enter the digest.
    let s0 = sec(1, 0x20);
    let mut buf = build(&[(0x400, 0x20, &s0)], &[], None);
    buf[0x200..0x210].copy_from_slice(&cert16());
    buf[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&0x200u32.to_le_bytes());
    buf[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&16u32.to_le_bytes());
    let before = digest(&buf, Trailing::Hash);
    assert_eq!(before.len(), buf.len() - 4 - 8 - 16);
    buf[0x208..0x210].copy_from_slice(b"CHANGED!");
    assert_eq!(digest(&buf, Trailing::Hash), before);
}

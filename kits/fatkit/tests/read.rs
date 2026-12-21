//! Tests of the `fat.read.*` rows of ROADMAP.md, which names them; layouts and rules are `docs/sources.md` S-facts.
#![allow(clippy::cast_possible_truncation)]

mod common;
use common::K;
use common::img::{Img, lfn_entries};
use fatkit::dir::Entry;
use fatkit::volume::Volume;

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// A FAT16 volume (1 sector per cluster, 512-byte clusters) with `FILE.BIN` of `size` bytes stored in
/// the given, deliberately non-contiguous clusters.
fn file_volume(size: u32, clusters: &[u32]) -> (Volume<common::Sparse>, Vec<u8>) {
    let mut img = Img::new(K::F16, 5000, 1);
    let data = pattern(size as usize);
    img.chain(clusters);
    for (i, c) in clusters.iter().enumerate() {
        let lo = i * 512;
        if lo < data.len() {
            img.put_cluster(*c, &data[lo..data.len().min(lo + 512)]);
        }
    }
    let e = img.short(b"FILE    BIN", 0x20, clusters[0], size);
    img.put_root(&[e]);
    (Volume::open(img.src).unwrap(), data)
}

fn file(vol: &Volume<common::Sparse>) -> Entry {
    vol.resolve("file.bin").unwrap().unwrap()
}

#[test]
fn file_read_whole_file() {
    let (vol, data) = file_volume(1300, &[9, 5, 12]);
    let e = file(&vol);
    let mut buf = vec![0u8; 4000];
    let n = vol.read_file(&e, 0, &mut buf).unwrap();
    assert_eq!(n, 1300); // the size, not the buffer, ends the read (S20)
    assert_eq!(&buf[..n], &data[..]);
    let r = vol.file_report(&e).unwrap();
    assert_eq!((r.chain_clusters, r.chain_bytes), (3, 1536));
    assert!(!r.size_exceeds_chain && !r.chain_longer_than_size);
}

#[test]
fn file_read_range_across_clusters() {
    let (vol, data) = file_volume(1300, &[9, 5, 12]);
    let e = file(&vol);
    for (off, len) in [
        (0, 1),
        (511, 2),
        (512, 512),
        (500, 600),
        (1023, 1),
        (1024, 276),
        (1299, 5),
        (700, 0),
    ] {
        let mut buf = vec![0xEEu8; len];
        let n = vol.read_file(&e, off as u64, &mut buf).unwrap();
        let want = data.len().saturating_sub(off).min(len);
        assert_eq!(n, want, "{off}+{len}");
        assert_eq!(&buf[..n], &data[off..off + n], "{off}+{len}");
        assert!(
            buf[n..].iter().all(|&b| b == 0xEE),
            "bytes past n are untouched"
        );
    }
    // at or past the end of the file: zero bytes, not an error
    let mut buf = [0u8; 8];
    assert_eq!(vol.read_file(&e, 1300, &mut buf).unwrap(), 0);
    assert_eq!(vol.read_file(&e, u64::MAX, &mut buf).unwrap(), 0);
}

#[test]
fn file_size_past_chain_reported() {
    // the size field says 3000 bytes, the chain holds two 512-byte clusters
    let mut img = Img::new(K::F16, 5000, 1);
    img.chain(&[4, 6]);
    img.put_cluster(4, &[1u8; 512]);
    img.put_cluster(6, &[2u8; 512]);
    let e = img.short(b"FILE    BIN", 0x20, 4, 3000);
    img.put_root(&[e]);
    let vol = Volume::open(img.src).unwrap();
    let e = file(&vol);
    let r = vol.file_report(&e).unwrap();
    assert!(r.size_exceeds_chain);
    assert_eq!((r.size, r.chain_bytes), (3000, 1024));
    let mut buf = vec![0u8; 4096];
    let n = vol.read_file(&e, 0, &mut buf).unwrap();
    assert_eq!(n, 1024); // clamped to the chain (policy D-F4)
    assert!(buf[..512].iter().all(|&b| b == 1) && buf[512..1024].iter().all(|&b| b == 2));
    // a chain longer than the size needs is reported the other way
    let (vol, _) = file_volume(100, &[4, 5, 6]);
    let r = vol.file_report(&file(&vol)).unwrap();
    assert!(r.chain_longer_than_size && !r.size_exceeds_chain);
}

#[test]
fn file_zero_size_with_cluster() {
    let (vol, _) = file_volume(0, &[7]);
    let e = file(&vol);
    let mut buf = [0u8; 16];
    assert_eq!(vol.read_file(&e, 0, &mut buf).unwrap(), 0);
    let r = vol.file_report(&e).unwrap();
    assert!(
        r.chain_longer_than_size,
        "a zero-length file owns no cluster (S14)"
    );
    // a non-zero size with first cluster 0 has no data: zero bytes, reported
    let mut img = Img::new(K::F16, 5000, 1);
    let e = img.short(b"FILE    BIN", 0x20, 0, 10);
    img.put_root(&[e]);
    let vol = Volume::open(img.src).unwrap();
    let e = file(&vol);
    assert_eq!(vol.read_file(&e, 0, &mut buf).unwrap(), 0);
    let r = vol.file_report(&e).unwrap();
    assert!(r.size_exceeds_chain && r.chain_clusters == 0);
    // a directory is not a file
    let mut img = Img::new(K::F16, 5000, 1);
    let d = img.short(b"DIR        ", 0x10, 3, 0);
    img.put_root(&[d]);
    let vol = Volume::open(img.src).unwrap();
    let e = vol.resolve("dir").unwrap().unwrap();
    assert!(vol.read_file(&e, 0, &mut buf).is_err());
}

#[test]
fn file_extents_tile_the_range() {
    let (vol, data) = file_volume(1300, &[9, 5, 12]);
    let e = file(&vol);
    // reading the file in pieces of any size, back to back, reproduces it exactly
    for piece in [1usize, 7, 100, 511, 512, 513, 1299, 1300, 2000] {
        let mut got = Vec::new();
        let mut off = 0u64;
        loop {
            let mut buf = vec![0u8; piece];
            let n = vol.read_file(&e, off, &mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        assert_eq!(got, data, "piece size {piece}");
    }
}

#[test]
fn volume_open_list_stat_read() {
    // FAT32, a long name, a subdirectory, a file two clusters long; then the same on FAT12
    for (k, count) in [(K::F32, 65525u32), (K::F12, 100)] {
        let mut img = Img::new(k, count, 1);
        let data = pattern(700);
        let short = b"REPORT~1TXT";
        let mut root = lfn_entries("Quarterly Report.txt", short);
        root.push(img.short(short, 0x20, 5, 700));
        root.push(img.short(b"DOCS       ", 0x10, 4, 0));
        img.put_root(&root);
        img.chain(&[4]);
        img.chain(&[5, 6]);
        img.put_cluster(5, &data[..512]);
        img.put_cluster(6, &data[512..]);
        let inner = img.short(b"INNER   TXT", 0x20, 7, 3);
        img.put_dir(4, &[inner]);
        img.chain(&[7]);
        img.put_cluster(7, b"abc");
        let vol = Volume::open(img.src).unwrap();
        let names: Vec<String> = vol
            .read_dir(vol.root())
            .unwrap()
            .map(|e| e.unwrap().name())
            .collect();
        assert_eq!(names, ["Quarterly Report.txt", "DOCS"]);
        let e = vol.resolve("quarterly report.TXT").unwrap().unwrap();
        assert_eq!(e.size(), 700);
        let m = e.modified().unwrap().unwrap(); // 2025-01-01 12:00:00 as the builder wrote it
        assert_eq!((m.date.year, m.date.month, m.date.day), (2025, 1, 1));
        let mut buf = vec![0u8; 700];
        assert_eq!(vol.read_file(&e, 0, &mut buf).unwrap(), 700);
        assert_eq!(buf, data);
        let inner = vol.resolve("docs/inner.txt").unwrap().unwrap();
        let mut b = [0u8; 8];
        assert_eq!(vol.read_file(&inner, 0, &mut b).unwrap(), 3);
        assert_eq!(&b[..3], b"abc");
    }
}

#[test]
fn file_reader_over_a_looping_chain_stops_after_a_few_clusters_of_output() {
    // A file that claims 2 MiB sits on a 3-cluster loop 9 -> 5 -> 12 -> 5 (tail 1, cycle 2) of a
    // 5000-cluster volume. The pigeonhole bound alone would let the reader repeat these three clusters about
    // 5000 times; Brent stops it after at most 2 * max(1, 2) + 2 = 6 clusters of output.
    let mut img = Img::new(K::F16, 5000, 1);
    img.set_fat(9, 5);
    img.set_fat(5, 12);
    img.set_fat(12, 5);
    let e = img.short(b"LOOP    BIN", 0x20, 9, 2 << 20);
    img.put_root(&[e]);
    let vol = Volume::open(img.src).unwrap();
    let e = vol.resolve("loop.bin").unwrap().unwrap();
    let mut reader = vol.file_reader(&e).unwrap();
    let mut buf = vec![0u8; 512];
    let mut clusters = 0;
    let err = loop {
        match reader.read(&mut buf) {
            Ok(0) => panic!("a looping chain must not end cleanly"),
            Ok(n) => {
                assert_eq!(n, 512);
                clusters += 1;
            }
            Err(e) => break e,
        }
    };
    assert_eq!(err, fatkit::Error::Corrupt("cycle"));
    assert!(clusters <= 6, "{clusters} clusters of output");
    assert_eq!(
        vol.file_report(&e).unwrap_err(),
        fatkit::Error::Corrupt("cycle")
    );
}

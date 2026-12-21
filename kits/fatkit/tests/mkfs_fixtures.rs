//! Checks fatkit against volumes made by software that is not fatkit: `mkfs.vfat` and `mtools` from
//! dosfstools, run in a throwaway container by `tools/make_fixtures.ps1`. `FATKIT_FIXTURE_DIR` names the
//! directory holding `fat12.img`, `fat16.img`, `fat32.img` and their manifests; the test is skipped when it is
//! unset. The volumes hold only synthetic content (`tools/populate.py`: byte i = (i*7 + seed + i/251) mod 256),
//! so they are generated, never committed, and they are opened read-only.

#![allow(clippy::cast_possible_truncation)]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::filesrc::FileSource;
use fatkit::volume::Volume;
use fatkit::{Geometry, Kind};

fn pattern(size: usize, seed: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 7 + seed + i / 251) as u8).collect()
}

struct Expect {
    is_dir: bool,
    size: usize,
    seed: usize,
    mtime: String,
}

fn manifest(path: &Path) -> BTreeMap<String, Expect> {
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            match f[0] {
                "D" => (
                    f[1].to_lowercase(),
                    Expect {
                        is_dir: true,
                        size: 0,
                        seed: 0,
                        mtime: f[2].to_string(),
                    },
                ),
                "F" => (
                    f[1].to_lowercase(),
                    Expect {
                        is_dir: false,
                        size: f[2].parse().unwrap(),
                        seed: f[3].parse().unwrap(),
                        mtime: f[4].to_string(),
                    },
                ),
                _ => panic!("manifest line {l}"),
            }
        })
        .collect()
}

fn check(
    dir: &Path,
    name: &str,
    kind: Kind,
    clusters: u32,
    serial: u32,
    label: &[u8; 11],
    spc: u32,
) {
    let want = manifest(&dir.join(format!("{name}.manifest")));
    let vol = Volume::open(FileSource::open(&dir.join(format!("{name}.img")))).unwrap();
    let g: Geometry = *vol.geometry();
    // numbers fsck.fat printed for these images (the independent tool's count of data clusters)
    assert_eq!(
        (g.kind, g.cluster_count, g.sectors_per_cluster),
        (kind, clusters, spc),
        "{name}"
    );
    assert_eq!(vol.info().volume_id, Some(serial), "{name}");
    assert_eq!(&vol.info().volume_label, label, "{name}");

    // walk: exactly the manifest's objects, with the right kind, size and time
    let mut got: BTreeMap<String, (bool, u32, String)> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut long_names = 0;
    vol.walk(&mut |w| {
        stack.truncate(w.depth);
        stack.push(w.entry.name());
        long_names += usize::from(w.entry.long.is_some());
        let m = w.entry.modified().unwrap().unwrap();
        let t = format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            m.date.year, m.date.month, m.date.day, m.time.hour, m.time.minute, m.time.second
        );
        got.insert(
            stack.join("/").to_lowercase(),
            (w.entry.is_directory(), w.entry.size(), t),
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(
        got.len(),
        want.len(),
        "{name}: {:?}",
        got.keys().collect::<Vec<_>>()
    );
    for (path, e) in &want {
        let (is_dir, size, mtime) = got
            .get(path)
            .unwrap_or_else(|| panic!("{name}: {path} missing"));
        assert_eq!(*is_dir, e.is_dir, "{name}: {path}");
        assert_eq!(*size as usize, e.size, "{name}: {path}");
        if e.is_dir {
            // `mmd` stamps a directory with the time it ran, which the manifest cannot know
            assert!(mtime.as_str() >= "2025", "{name}: {path} {mtime}");
        } else {
            assert_eq!(mtime, &e.mtime, "{name}: {path} modified time");
        }
        // and through resolve, with the manifest's own spelling and a different case
        let entry = vol
            .resolve(path)
            .unwrap()
            .unwrap_or_else(|| panic!("{name}: resolve {path}"));
        assert!(
            vol.resolve(&path.to_uppercase()).unwrap().is_some(),
            "{name}: {path} upper case"
        );
        if !e.is_dir {
            let mut buf = vec![0u8; e.size + 5];
            let n = vol.read_file(&entry, 0, &mut buf).unwrap();
            assert_eq!(n, e.size, "{name}: {path}");
            assert_eq!(
                &buf[..n],
                &pattern(e.size, e.seed)[..],
                "{name}: {path} content"
            );
            let r = vol.file_report(&entry).unwrap();
            assert!(
                !r.size_exceeds_chain && !r.chain_longer_than_size,
                "{name}: {path} {r:?}"
            );
        }
    }
    assert!(long_names >= 150, "{name}: {long_names} long names");
    eprintln!(
        "{name}: {} objects, {long_names} with long names, ok",
        got.len()
    );
}

#[test]
fn volumes_made_by_mkfs_vfat_read_back_exactly() {
    let Some(dir) = std::env::var_os("FATKIT_FIXTURE_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    check(
        &dir,
        "fat12",
        Kind::Fat12,
        2829,
        0xDEAD_BE12,
        b"FIX12      ",
        1,
    );
    check(
        &dir,
        "fat16",
        Kind::Fat16,
        32623,
        0xDEAD_BE16,
        b"FIX16      ",
        2,
    );
    check(
        &dir,
        "fat32",
        Kind::Fat32,
        80628,
        0xDEAD_BE32,
        b"FIX32      ",
        1,
    );
}

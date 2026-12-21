//! Checks run against a real FAT volume (an EFI system partition). Shared by `tests/real_volume.rs`
//! (a raw volume file named by `FATKIT_REAL_VOLUME`) and by a scratch harness outside the repository
//! that reads the volume out of a VHDX. Nothing from the volume is stored: the checks print counts
//! and facts, never file contents.
#![allow(dead_code)]

use fatkit::dir::Entry;
use fatkit::volume::Volume;
use fatkit::{ByteSource, Kind};

/// What the real volume showed.
#[derive(Debug, Default)]
pub struct Findings {
    pub kind: Option<Kind>,
    pub cluster_count: u32,
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub fs_type_string: String,
    pub root_entries: usize,
    pub root_long_names: usize,
    pub boot_entries: Vec<String>,
    pub boot_long_names: usize,
    pub tree_entries: u64,
    pub tree_dirs: u64,
    pub tree_files: u64,
    pub size_vs_chain_mismatches: u64,
    pub chain_longer_than_size: u64,
    pub fsinfo_free_hint: Option<u32>,
    pub counted_free_clusters: Option<u32>,
    pub bcd_has_regf_signature: Option<bool>,
    pub bcd_size: Option<u32>,
    pub max_depth: usize,
    pub timestamp_errors: u64,
    pub entries_with_modified_time: u64,
}

pub fn run<S: ByteSource>(src: S) -> Findings {
    let vol = Volume::open(src).unwrap_or_else(|e| panic!("open: {e:?}"));
    let g = *vol.geometry();
    let info = *vol.info();
    let mut f = Findings {
        kind: Some(g.kind),
        cluster_count: g.cluster_count,
        bytes_per_sector: g.bytes_per_sector,
        sectors_per_cluster: g.sectors_per_cluster,
        fs_type_string: String::from_utf8_lossy(&info.fs_type).into_owned(),
        ..Findings::default()
    };

    // The root, as a flat list.
    for item in vol.read_dir(vol.root()).unwrap() {
        let e: Entry = item.unwrap_or_else(|e| panic!("root entry: {e:?}"));
        f.root_entries += 1;
        f.root_long_names += usize::from(e.long.is_some());
    }

    // EFI\Microsoft\Boot, entries with long names.
    if let Some(boot) = vol.resolve("EFI/Microsoft/Boot").unwrap() {
        assert!(boot.is_directory());
        for item in vol.read_dir(boot.dir_ref().unwrap()).unwrap() {
            let e = item.unwrap_or_else(|e| panic!("boot entry: {e:?}"));
            f.boot_long_names += usize::from(e.long.is_some());
            f.boot_entries.push(e.name());
        }
    }

    // The boot configuration data store is a registry hive: it starts with the four bytes "regf".
    if let Some(bcd) = vol.resolve("EFI/Microsoft/Boot/BCD").unwrap() {
        let r = vol.file_report(&bcd).unwrap();
        let mut head = [0u8; 4];
        let n = vol.read_file(&bcd, 0, &mut head).unwrap();
        f.bcd_size = Some(bcd.size());
        f.bcd_has_regf_signature = Some(n == 4 && &head == b"regf");
        assert!(
            !r.size_exceeds_chain,
            "BCD size field must fit in its chain"
        );
    }

    // The whole tree: no error anywhere, every file's size agrees with its chain.
    vol.walk(&mut |w| {
        f.tree_entries += 1;
        f.max_depth = f.max_depth.max(w.depth);
        match w.entry.modified() {
            Ok(Some(_)) => f.entries_with_modified_time += 1,
            Ok(None) => {}
            Err(_) => f.timestamp_errors += 1,
        }
        if w.entry.is_directory() {
            f.tree_dirs += 1;
        } else {
            f.tree_files += 1;
            let r = vol.file_report(w.entry)?;
            f.size_vs_chain_mismatches += u64::from(r.size_exceeds_chain);
            f.chain_longer_than_size += u64::from(r.chain_longer_than_size);
        }
        Ok(())
    })
    .unwrap_or_else(|e| panic!("walk: {e:?}"));

    // The FSInfo free-cluster hint against a count of free FAT entries (FAT32 only).
    if g.kind == Kind::Fat32 {
        f.fsinfo_free_hint = vol.fsinfo().unwrap().and_then(|i| i.free_count);
        let mut free = 0u32;
        for n in 2..=g.cluster_count + 1 {
            if fatkit::fat::entry(vol.source(), &g, n).unwrap() == 0 {
                free += 1;
            }
        }
        f.counted_free_clusters = Some(free);
    }
    f
}

/// What an EFI system partition written by Windows must show if the reader is right: the checks that
/// distinguish a correct read from a plausible-looking wrong one (long names assembled with their
/// checksums, a registry hive found by its first cluster, every file's chain agreeing with its size).
pub fn assert_esp(f: &Findings) {
    assert_eq!(f.kind, Some(Kind::Fat32), "{f:?}");
    assert!(f.root_entries >= 1, "{f:?}");
    assert!(
        !f.boot_entries.is_empty(),
        "EFI/Microsoft/Boot must list entries: {f:?}"
    );
    assert!(f.boot_long_names > 0, "long names must assemble: {f:?}");
    assert!(
        f.boot_entries
            .iter()
            .any(|n| n.contains('-') && n.chars().any(|c| c.is_ascii_uppercase())),
        "a long name such as en-US must be decoded: {f:?}"
    );
    assert_eq!(f.bcd_has_regf_signature, Some(true), "{f:?}");
    assert_eq!(f.size_vs_chain_mismatches, 0, "{f:?}");
    assert_eq!(f.timestamp_errors, 0, "{f:?}");
    assert!(f.tree_files > 0 && f.tree_dirs > 0, "{f:?}");
}

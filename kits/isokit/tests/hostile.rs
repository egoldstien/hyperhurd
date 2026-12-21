//! The `hostile.*` rows of `ROADMAP.md`: damaged input is an error, never a panic or a huge allocation.
#![allow(clippy::cast_possible_truncation)]

mod common;

use common::{SECTOR, ce, nm, susp_volume, volume};
use isokit::{Iso, NameSpace, PathTableOccurrence};

/// Open, walk the tree and read every file; ignore every result, but never panic.
fn exercise(bytes: &[u8]) {
    let Ok(iso) = Iso::open(bytes) else { return };
    exercise_joliet(&iso);
    let _ = iso.boot_records();
    let _ = iso.system_area();
    for which in [
        PathTableOccurrence::L,
        PathTableOccurrence::LOptional,
        PathTableOccurrence::M,
        PathTableOccurrence::MOptional,
    ] {
        let _ = iso.path_table(which);
    }
    let _ = iso.check_path_tables();
    let mut stack = vec![iso.root().clone()];
    let mut seen = 0;
    while let Some(dir) = stack.pop() {
        seen += 1;
        if seen > 64 {
            return; // a damaged volume can point a directory at itself
        }
        let Ok(list) = iso.read_dir(&dir) else {
            continue;
        };
        for r in list {
            if let Ok(Some(susp)) = iso.susp() {
                let _ = iso.alternate_name(susp, &r);
                let _ = iso.system_use_entries(susp, &r);
                let _ = iso.attributes(susp, &r);
                let _ = iso.symlink(susp, &r);
                let _ = iso.rock_ridge_dir(susp, &r);
            }
            if r.is_self() || r.is_parent() {
                continue;
            }
            if r.is_directory() {
                stack.push(r);
            } else {
                let _ = iso.read_file(&r, 1 << 20);
                let mut b = [0u8; 16];
                let _ = iso.read_file_at(&r, 3, &mut b);
            }
        }
    }
    let _ = iso.lookup("BOOT/VMLINUZ");
    let _ = iso.lookup("README.TXT");
}

/// Walk the Joliet tree the same way: descriptors, listings, lookups in every order, reads.
fn exercise_joliet(iso: &Iso<&[u8]>) {
    let _ = iso.supplementary_volumes();
    let Ok(Some(joliet)) = iso.joliet() else {
        let _ = iso.lookup_in("README.TXT", &[NameSpace::Joliet, NameSpace::Iso]);
        return;
    };
    let mut stack = vec![joliet.root().clone()];
    let mut seen = 0;
    while let Some(dir) = stack.pop() {
        seen += 1;
        if seen > 64 {
            return;
        }
        let Ok(list) = iso.joliet_dir(&dir) else {
            continue;
        };
        for e in list {
            let _ = iso.joliet_lookup(&joliet, &e.name);
            if e.record.is_directory() {
                stack.push(e.record);
            } else {
                let _ = iso.read_file(&e.record, 1 << 20);
            }
        }
    }
    for p in ["Big", "Dir.ext/x", "dup", "README.TXT", "", "/"] {
        let _ = iso.joliet_lookup(&joliet, p);
        let _ = iso.lookup_in(
            p,
            &[NameSpace::RockRidge, NameSpace::Joliet, NameSpace::Iso],
        );
    }
}

#[test]
fn hostile_every_truncation_is_handled() {
    let img = volume();
    for n in (0..img.len()).step_by(7) {
        exercise(&img[..n]);
    }
}

#[test]
fn hostile_every_byte_of_the_metadata_sectors_can_be_damaged() {
    let img = volume();
    for sector in [16, 17, 18, 19] {
        for i in 0..SECTOR {
            for x in [0x00u8, 0xFF, 0x55, 0x01] {
                let mut d = img.clone();
                d[sector * SECTOR + i] = x;
                exercise(&d);
            }
        }
    }
}

#[test]
fn hostile_noise_and_zeros_are_not_volumes() {
    exercise(&vec![0u8; 40 * SECTOR]);
    let mut x = 0x1234_5678u32;
    let noise: Vec<u8> = (0..40 * SECTOR)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect();
    exercise(&noise);
}

#[test]
fn hostile_a_directory_that_lists_itself_terminates() {
    // BOOT's record in the root points back at the root extent: the walk is bounded by the caller's own
    // stack here and by the sizes in the reader; neither loops inside the crate.
    let mut img = volume();
    let a = 18 * SECTOR;
    let boot_rec_at = a + 34 + 34; // third record of the root: BOOT
    img[boot_rec_at + 2..boot_rec_at + 10].copy_from_slice(&common::b32(18));
    exercise(&img);
}

#[test]
fn hostile_every_byte_of_a_multi_extent_file_can_be_damaged() {
    let (img, _) = common::multi_volume([&[], &[], &[]]);
    for at in 18 * SECTOR..18 * SECTOR + 260 {
        for x in [0x00u8, 0x02, 0x80, 0x84, 0xFF] {
            let mut d = img.clone();
            d[at] = x;
            exercise(&d);
        }
    }
}

#[test]
fn hostile_every_byte_of_the_system_use_fields_can_be_damaged() {
    let tail = nm(0, b"tail");
    let su = [nm(1, b"head-"), ce(23, 0, tail.len() as u32)].concat();
    let img = susp_volume(0, &[(b"A.;1", su)], &tail);
    for at in (18 * SECTOR..18 * SECTOR + 200).chain(23 * SECTOR..23 * SECTOR + 16) {
        for x in [0x00u8, 0x01, 0x04, 0x1C, 0x55, 0xFF] {
            let mut d = img.clone();
            d[at] = x;
            exercise(&d);
        }
    }
}

#[test]
fn hostile_every_truncation_of_a_joliet_volume_is_handled() {
    let img = common::joliet::joliet_volume(&common::joliet::LEVEL_3, true);
    for n in (0..img.len()).step_by(7) {
        exercise(&img[..n]);
    }
}

#[test]
fn hostile_every_byte_of_the_joliet_sectors_can_be_damaged() {
    let img = common::joliet::joliet_volume(&common::joliet::LEVEL_3, true);
    // The supplementary descriptor, the primary root, the Joliet root and its subdirectory.
    for sector in [17, 19, 20, 21] {
        for i in 0..SECTOR {
            for x in [0x00u8, 0xFF, 0x55, 0x01] {
                let mut d = img.clone();
                d[sector * SECTOR + i] = x;
                exercise(&d);
            }
        }
    }
}

#[test]
fn hostile_a_joliet_directory_that_lists_itself_terminates() {
    // `Dir.ext` (record 8 of the Joliet root, after `.`, `..` and six files) points back at the root extent.
    let mut img = common::joliet::joliet_volume(&common::joliet::LEVEL_3, false);
    let mut at = 20 * SECTOR;
    for _ in 0..8 {
        at += usize::from(img[at]);
    }
    img[at + 2..at + 10].copy_from_slice(&common::b32(20));
    exercise(&img);
}

#[test]
fn hostile_every_byte_of_the_path_tables_can_be_damaged() {
    let v = common::tree_volume(&common::TREE, &[0, 1, 2, 3, 4], true);
    // The descriptor, the five directories and the four tables.
    for sector in (16..17).chain(18..23).chain(23..27) {
        for i in 0..SECTOR {
            for x in [0x00u8, 0xFF, 0x55, 0x01] {
                let mut d = v.img.clone();
                d[sector * SECTOR + i] = x;
                exercise(&d);
            }
        }
    }
    for n in (0..v.img.len()).step_by(97) {
        exercise(&v.img[..n]);
    }
}

#[test]
fn hostile_every_byte_of_a_boot_record_can_be_damaged() {
    let mut img = volume();
    let mut boot = vec![0x41u8; SECTOR];
    boot[0] = 0;
    boot[1..6].copy_from_slice(b"CD001");
    img.splice(17 * SECTOR..17 * SECTOR, boot);
    for i in 0..SECTOR {
        for x in [0x00u8, 0xFF, 0x55, 0x01] {
            let mut d = img.clone();
            d[17 * SECTOR + i] = x;
            exercise(&d);
        }
    }
}

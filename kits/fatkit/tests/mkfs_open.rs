//! `fat.open.strict` and `fat.open.backup` against volumes made by `mkfs.vfat` (see `mkfs_fixtures.rs` for how
//! `FATKIT_FIXTURE_DIR` is made); skipped when it is unset. `mkfs.vfat` writes the FAT32 backup boot sector at
//! sector 6, which is the real check of the place the text names.

mod common;

use std::path::PathBuf;

use common::filesrc::FileSource;
use fatkit::bpb::BootSource;
use fatkit::volume::Volume;
use fatkit::{ByteSource, Error, Kind, OpenOptions};

/// The volume with its first sector (sector 0, 512 bytes) overwritten by `fill`.
struct Damaged<S> {
    inner: S,
    fill: u8,
}

impl<S: ByteSource> ByteSource for Damaged<S> {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.inner.read_at(offset, buf)?;
        for (i, b) in buf.iter_mut().enumerate() {
            if offset + (i as u64) < 512 {
                *b = self.fill;
            }
        }
        Ok(())
    }
}

fn count<S: ByteSource>(v: &Volume<S>) -> usize {
    let mut n = 0usize;
    v.walk(&mut |_| {
        n += 1;
        Ok(())
    })
    .unwrap();
    n
}

fn image(dir: &std::path::Path, name: &str) -> FileSource {
    FileSource::open(&dir.join(format!("{name}.img")))
}

#[test]
fn mkfs_volumes_open_strict_and_fat32_recovers_from_its_backup() {
    let Some(dir) = std::env::var_os("FATKIT_FIXTURE_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let strict = OpenOptions::new().strict(true);
    let both = OpenOptions::new().strict(true).recover_from_backup(true);
    for (name, kind) in [
        ("fat12", Kind::Fat12),
        ("fat16", Kind::Fat16),
        ("fat32", Kind::Fat32),
    ] {
        // a volume made by an independent tool satisfies every strict rule
        let v = Volume::open_with(image(&dir, name), &strict).unwrap();
        assert_eq!(v.geometry().kind, kind, "{name}");
        assert_eq!(v.boot_source(), BootSource::Primary, "{name}");
        let want = *Volume::open(image(&dir, name)).unwrap().info();
        assert_eq!(*v.info(), want, "{name}");

        // sector 0 destroyed
        let bad = |fill| Damaged {
            inner: image(&dir, name),
            fill,
        };
        for fill in [0u8, 0xFF, 0x55] {
            assert!(Volume::open(bad(fill)).is_err(), "{name} {fill:#x}");
            let got = Volume::open_with(bad(fill), &both);
            if kind == Kind::Fat32 {
                let v = got.unwrap();
                assert_eq!(v.boot_source(), BootSource::Backup { sector: 6 });
                assert_eq!(*v.info(), want, "{name} {fill:#x}");
                // the recovered volume reads: the root lists the same entries as the intact one
                let intact = Volume::open(image(&dir, name)).unwrap();
                let recovered = count(&v);
                assert!(recovered > 100, "{name}: {recovered} objects");
                assert_eq!(recovered, count(&intact), "{name}");
            } else {
                // FAT12 and FAT16 have no backup boot sector (the text: a single point of failure)
                assert!(got.is_err(), "{name} {fill:#x}");
            }
        }
    }
}

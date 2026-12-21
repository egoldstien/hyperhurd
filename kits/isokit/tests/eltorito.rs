//! The `eltorito.*` rows of `ROADMAP.md`: this crate finds the boot record and hands over bytes; reading
//! the boot catalog is `bootkit`'s.

mod common;

use common::{SECTOR, pattern, volume};
use isokit::{ByteSource, DescriptorKind, Error, Iso};

/// [`volume`] with a boot record (ECMA-119 9.2) at sector 17, ahead of the terminator, and the rest
/// moved up one sector.
fn with_boot_record() -> Vec<u8> {
    let mut img = volume();
    let mut boot = vec![0u8; SECTOR];
    boot[1..6].copy_from_slice(b"CD001");
    boot[6] = 1;
    boot[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
    img.splice(17 * SECTOR..17 * SECTOR, boot);
    img
}

#[test]
fn eltorito_catalog() {
    let img = with_boot_record();
    let iso = Iso::open(&img[..]).unwrap();
    let boot = iso
        .descriptors()
        .iter()
        .find(|d| d.kind == DescriptorKind::Boot)
        .unwrap();
    assert_eq!(boot.sector, 17);
    // The whole descriptor, for the catalog parser.
    let mut sector = vec![0u8; SECTOR];
    iso.read_sector_at(boot.sector, 0, &mut sector).unwrap();
    assert_eq!(sector, img[17 * SECTOR..18 * SECTOR]);
}

#[test]
fn eltorito_efi() {
    // A boot image is a sector number and a length; it need not be any file of the directory tree.
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let mut boot_image = vec![0u8; 5000];
    iso.read_sector_at(21, 0, &mut boot_image).unwrap();
    assert_eq!(boot_image, pattern(5000));
    let mut part = [0u8; 4];
    iso.read_sector_at(21, 2048, &mut part).unwrap();
    assert_eq!(part, pattern(5000)[2048..2052]);
}

#[test]
fn eltorito_reads_outside_the_image_are_refused() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let mut buf = [7u8; 2];
    assert_eq!(iso.read_sector_at(23, 2046, &mut buf), Ok(()));
    for (sector, offset) in [(23, 2047), (24, 0), (u32::MAX, 0), (1, u64::MAX)] {
        let mut buf = [7u8; 2];
        assert_eq!(
            iso.read_sector_at(sector, offset, &mut buf),
            Err(Error::Truncated),
            "{sector} {offset}"
        );
        assert_eq!(buf, [7u8; 2]);
    }
}

/// A source that says it is shorter than the bytes it would hand out.
struct Lax<'a>(&'a [u8]);

impl ByteSource for Lax<'_> {
    fn len(&self) -> u64 {
        24 * SECTOR as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        ByteSource::read_at(self.0, offset, buf)
    }
}

#[test]
fn eltorito_the_reader_checks_the_length_itself() {
    let mut img = volume();
    img.resize(25 * SECTOR, 0);
    let iso = Iso::open(Lax(&img)).unwrap();
    let mut buf = [0u8; 2];
    assert_eq!(iso.read_sector_at(24, 0, &mut buf), Err(Error::Truncated));
}

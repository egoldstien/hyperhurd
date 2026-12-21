//! Tests of `fat.open.strict` and `fat.open.backup` (ROADMAP.md): the opt-in `OpenOptions`. The rules are
//! `docs/sources.md` S2, S3, S15 and S35; the sector builder is `tests/common`, and the offsets of the media byte
//! and of `FAT[0]` are typed out here from the text, not taken from the code.

mod common;

use common::{Fields, K, Sparse};
use fatkit::bpb::{self, BootSource};
use fatkit::volume::Volume;
use fatkit::{ByteSource, Error, Kind, OpenOptions};

const STRICT: OpenOptions = OpenOptions::new().strict(true);
const RECOVER: OpenOptions = OpenOptions::new().recover_from_backup(true);

/// `f`'s volume with `FAT[0]` carrying the media byte in its low byte (S15), so a strict open can pass.
fn source(f: &Fields) -> Sparse {
    let mut s = f.source();
    s.patch(
        u64::from(f.rsvd) * u64::from(f.bps),
        &[f.media, 0xFF, 0xFF, 0x0F],
    );
    s
}

#[allow(clippy::trivially_copy_pass_by_ref)] // mirrors Volume::open_with(src, &options)
fn open<'a>(s: &'a Sparse, o: &OpenOptions) -> Result<Volume<&'a Sparse>, Error> {
    Volume::open_with(s, o)
}

fn f16() -> Fields {
    Fields::with_clusters(K::F16, 5000, 4)
}

// ---------------------------------------------------------------- the default is what 0.1.0 did

#[test]
fn default_options_change_nothing() {
    assert_eq!(OpenOptions::default(), OpenOptions::new());
    assert!(!OpenOptions::new().is_strict() && !OpenOptions::new().is_recover_from_backup());
    // everything strict refuses below is opened by default, by `open` and by `open_with`
    let mut big = f16();
    big.spc = 128; // 64 KiB per cluster
    let mut jump = f16().source();
    jump.patch(0, &[0x00, 0x00, 0x00]);
    let mut mism = f16();
    mism.media = 0xF0; // FAT[0] is all zeros in the unpatched source
    for s in [big.source(), jump, mism.source()] {
        let a = Volume::open(&s).unwrap();
        let b = open(&s, &OpenOptions::new()).unwrap();
        assert_eq!(a.geometry(), b.geometry());
        assert_eq!(a.info(), b.info());
        assert_eq!(b.boot_source(), BootSource::Primary);
        assert!(bpb::parse(&s).is_ok());
    }
}

// ---------------------------------------------------------------- strict: bytes per cluster (S3)

#[test]
fn strict_refuses_a_cluster_above_32_kib_and_accepts_exactly_32_kib() {
    let msg = Error::Invalid("bytes per cluster above 32 KiB");
    for (bps, spc, ok) in [
        (512u16, 64u8, true),
        (512, 128, false),
        (4096, 8, true),
        (4096, 16, false),
        (1024, 32, true),
        (1024, 64, false),
        (2048, 16, true),
        (2048, 32, false),
    ] {
        let mut f = f16();
        f.bps = bps;
        f.spc = spc;
        let s = source(&f);
        let got = open(&s, &STRICT);
        if ok {
            assert!(got.is_ok(), "{bps} x {spc}: {:?}", got.err());
        } else {
            assert_eq!(got.err(), Some(msg), "{bps} x {spc}");
        }
        assert!(
            open(&s, &OpenOptions::new()).is_ok(),
            "{bps} x {spc} lenient"
        );
    }
}

// ---------------------------------------------------------------- strict: BS_jmpBoot (S2)

#[test]
fn strict_accepts_only_the_two_jump_forms() {
    let msg = Error::Invalid("boot jump instruction");
    let allowed: [[u8; 3]; 5] = [
        [0xEB, 0x3C, 0x90],
        [0xEB, 0x00, 0x90],
        [0xE9, 0x00, 0x00],
        [0xE9, 0xFE, 0x12],
        [0xE9, 0x12, 0x90],
    ];
    let refused: [[u8; 3]; 7] = [
        [0x00, 0x00, 0x00],
        [0xEB, 0x3C, 0x00],
        [0xEB, 0x3C, 0x91],
        [0xEB, 0x3C, 0xE9],
        [0x90, 0x3C, 0x90],
        [0xE8, 0x3C, 0x90],
        [0xEA, 0x00, 0x00],
    ];
    for j in allowed {
        let mut s = source(&f16());
        s.patch(0, &j);
        assert!(open(&s, &STRICT).is_ok(), "{j:02X?}");
    }
    for j in refused {
        let mut s = source(&f16());
        s.patch(0, &j);
        assert_eq!(open(&s, &STRICT).err(), Some(msg), "{j:02X?}");
        assert!(open(&s, &OpenOptions::new()).is_ok(), "{j:02X?} lenient");
    }
}

// ---------------------------------------------------------------- strict: media byte and FAT[0] (S3, S15)

#[test]
fn strict_refuses_a_media_byte_that_differs_from_the_low_byte_of_fat0() {
    let msg = Error::Invalid("media byte differs from FAT[0]");
    for (k, count) in [(K::F12, 2000), (K::F16, 5000), (K::F32, 70000)] {
        let f = Fields::with_clusters(k, count, 1);
        assert!(open(&source(&f), &STRICT).is_ok(), "{k:?} matching");
        // the media byte says 0xF0, FAT[0] says 0xF8
        let mut g = f.clone();
        g.media = 0xF0;
        let mut s = g.source();
        s.patch(u64::from(g.rsvd) * 512, &[0xF8, 0xFF, 0xFF, 0x0F]);
        assert_eq!(open(&s, &STRICT).err(), Some(msg), "{k:?}");
        assert!(open(&s, &OpenOptions::new()).is_ok(), "{k:?} lenient");
        // an unwritten FAT[0] (all zeros) differs too
        assert_eq!(open(&f.source(), &STRICT).err(), Some(msg), "{k:?} zeros");
        // only the low byte is the rule: the other bits are not compared
        let mut s = f.source();
        s.patch(u64::from(f.rsvd) * 512, &[0xF8, 0x00, 0x00, 0x00]);
        assert!(open(&s, &STRICT).is_ok(), "{k:?} high bits");
    }
}

#[test]
fn strict_reads_fat0_from_the_active_fat() {
    // mirroring off, FAT 1 active (S7): the FAT that is current is the one checked
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.ext_flags = 0x0081;
    let fat_bytes = u64::from(f.fatsz32) * 512;
    let mut s = f.source();
    s.patch(32 * 512, &[0xF8, 0xFF, 0xFF, 0x0F]); // FAT 0 is right, FAT 1 is zeros
    assert_eq!(
        open(&s, &STRICT).err(),
        Some(Error::Invalid("media byte differs from FAT[0]"))
    );
    s.patch(32 * 512 + fat_bytes, &[0xF8, 0xFF, 0xFF, 0x0F]);
    assert!(open(&s, &STRICT).is_ok());
}

// ---------------------------------------------------------------- strict: what the text does not require

#[test]
fn strict_does_not_refuse_what_the_text_only_recommends_or_reserves() {
    // each of these is "should", "recommended" or "reserved" in the text; none is refused
    let mut cases: Vec<(&str, Sparse)> = Vec::new();
    for n in [1u8, 3] {
        let mut f = f16();
        f.nfats = n; // "should always contain 2"; any value of 1 or more is valid
        cases.push(("NumFATs", source(&f)));
    }
    let mut f = f16();
    f.rsvd = 4; // FAT12/16 "should" be 1
    cases.push(("RsvdSecCnt", source(&f)));
    let mut f = f16();
    f.root_ent = 511; // times 32 "should" be a multiple of the sector size
    cases.push(("RootEntCnt", source(&f)));
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.bkboot = 5; // "no value other than 6 is recommended"
    cases.push(("BkBootSec", source(&f)));
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.ext_flags = 0x7F00; // reserved bits
    cases.push(("ExtFlags", source(&f)));
    let f = Fields::with_clusters(K::F32, 70000, 1);
    let mut s = source(&f);
    s.patch(52, &[0xAA; 12]); // BPB_Reserved: "should" be 0 on format; reserved fields are not errors
    cases.push(("BPB_Reserved", s));
    let mut s = source(&f16());
    s.patch(37, &[0x01]); // BS_Reserved1
    s.patch(3, b"ODDNAME!"); // BS_OEMName is only a name
    cases.push(("BS_Reserved1, OEM name", s));
    for (what, s) in cases {
        let lenient = open(&s, &OpenOptions::new());
        assert!(lenient.is_ok(), "{what} lenient: {:?}", lenient.err());
        let strict = open(&s, &STRICT);
        assert!(strict.is_ok(), "{what} strict: {:?}", strict.err());
    }
}

#[test]
fn strict_keeps_the_lenient_refusals() {
    let mut f = f16();
    f.sig = [0, 0];
    assert!(matches!(open(&source(&f), &STRICT), Err(Error::Invalid(_))));
    let f = Fields::with_clusters(K::F32, 70000, 1);
    let mut g = f.clone();
    g.fsver = 1;
    assert_eq!(
        open(&source(&g), &STRICT).err(),
        Some(Error::Unsupported("FAT32 version"))
    );
    assert_eq!(
        open(&source(&f), &STRICT).unwrap().geometry().kind,
        Kind::Fat32
    );
}

// ---------------------------------------------------------------- backup boot sector (S35)

fn f32() -> Fields {
    Fields::with_clusters(K::F32, 70000, 1)
}

/// FAT32 volume with a good sector 0 and a copy of it at sector 6 (S7, S35), `FAT[0]` set.
fn with_backup(f: &Fields) -> Sparse {
    let mut s = source(f);
    s.patch(6 * u64::from(f.bps), &f.sector());
    s
}

/// `s` with sector 0 overwritten by `sector` (a 512-byte sector).
fn damage(mut s: Sparse, sector: &[u8]) -> Sparse {
    s.patch(0, sector);
    s
}

#[test]
fn backup_is_used_when_sector_0_has_a_bad_signature() {
    let f = f32();
    let intact = with_backup(&f);
    let good = Volume::open_with(&intact, &RECOVER).unwrap();
    assert_eq!(good.boot_source(), BootSource::Primary);
    let s = damage(with_backup(&f), &[0u8; 512]);
    assert!(Volume::open(&s).is_err());
    assert!(open(&s, &OpenOptions::new()).is_err());
    assert!(open(&s, &STRICT).is_err());
    let v = open(&s, &RECOVER).unwrap();
    assert_eq!(v.boot_source(), BootSource::Backup { sector: 6 });
    assert_eq!(v.geometry(), good.geometry());
    assert_eq!(v.info(), good.info());
    assert_eq!(v.geometry().kind, Kind::Fat32);
    // and with both options
    let v = open(
        &s,
        &OpenOptions::new().strict(true).recover_from_backup(true),
    )
    .unwrap();
    assert_eq!(v.boot_source(), BootSource::Backup { sector: 6 });
}

#[test]
fn backup_is_used_when_sector_0_has_invalid_fields() {
    let f = f32();
    for (what, mutate) in [
        (
            "bytes per sector",
            (|g: &mut Fields| g.bps = 0) as fn(&mut Fields),
        ),
        ("sectors per cluster", |g| g.spc = 3),
        ("media", |g| g.media = 0x12),
        ("root cluster", |g| g.root_clus = 0),
        ("FAT count", |g| g.nfats = 0),
    ] {
        let mut g = f.clone();
        mutate(&mut g);
        let s = damage(with_backup(&f), &g.sector());
        assert!(
            matches!(open(&s, &OpenOptions::new()), Err(Error::Invalid(_))),
            "{what}"
        );
        let v = open(&s, &RECOVER).unwrap();
        assert_eq!(v.boot_source(), BootSource::Backup { sector: 6 }, "{what}");
        assert_eq!(v.info().volume_id, Some(0xDEAD_BEEF), "{what}");
    }
}

#[test]
fn backup_is_used_when_sector_0_cannot_be_read() {
    struct Bad(Sparse);
    impl ByteSource for Bad {
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
            if offset < 512 {
                return Err(Error::Source);
            }
            self.0.read_at(offset, buf)
        }
    }
    let s = Bad(with_backup(&f32()));
    assert_eq!(
        Volume::open_with(&s, &OpenOptions::new()).err(),
        Some(Error::Source)
    );
    let v = Volume::open_with(&s, &RECOVER).unwrap();
    assert_eq!(v.boot_source(), BootSource::Backup { sector: 6 });
}

#[test]
fn primary_wins_when_it_is_valid() {
    // a valid sector 0 is never replaced, even by a backup that is different and valid
    let f = f32();
    let mut other = f.clone();
    other.root_clus = 3;
    let mut s = with_backup(&f);
    s.patch(6 * 512, &other.sector());
    let v = open(&s, &RECOVER).unwrap();
    assert_eq!(v.boot_source(), BootSource::Primary);
    assert_eq!(v.geometry().root_cluster, 2);
    // and a garbage backup is not even looked at
    let mut s = with_backup(&f);
    s.patch(6 * 512, &[0u8; 512]);
    assert_eq!(
        open(&s, &RECOVER).unwrap().boot_source(),
        BootSource::Primary
    );
}

#[test]
fn only_invalid_or_unreadable_sector_0_leads_to_the_backup() {
    // an unknown FAT32 version is a refusal to mount, not damage; the backup does not override it
    let f = f32();
    let mut g = f.clone();
    g.fsver = 0x0100;
    let s = damage(with_backup(&f), &g.sector());
    assert_eq!(
        open(&s, &RECOVER).err(),
        Some(Error::Unsupported("FAT32 version"))
    );
    // a source shorter than one sector has no backup either
    let tiny = Sparse::new(100, vec![0; 100]);
    assert_eq!(open(&tiny, &RECOVER).err(), Some(Error::Truncated));
}

#[test]
fn without_the_option_the_backup_is_ignored() {
    let s = damage(with_backup(&f32()), &[0u8; 512]);
    assert_eq!(
        open(&s, &OpenOptions::new()).err(),
        Some(Error::Invalid("boot sector signature"))
    );
}

#[test]
fn a_bad_backup_returns_the_error_of_sector_0() {
    let f = f32();
    let mut bad0 = f.clone();
    bad0.bps = 0;
    let want = Some(Error::Invalid("bytes per sector"));
    // backup zeros
    let s = damage(source(&f), &bad0.sector());
    assert_eq!(open(&s, &RECOVER).err(), want);
    // backup with a bad signature, with an invalid field, truncated geometry
    for (what, g) in [
        ("signature", {
            let mut g = f.clone();
            g.sig = [0, 0];
            g
        }),
        ("root cluster", {
            let mut g = f.clone();
            g.root_clus = 0;
            g
        }),
        ("fat size", {
            let mut g = f.clone();
            g.fatsz32 = 1;
            g
        }),
    ] {
        let mut s = damage(source(&f), &bad0.sector());
        s.patch(6 * 512, &g.sector());
        assert_eq!(open(&s, &RECOVER).err(), want, "{what}");
    }
}

#[test]
fn a_backup_must_be_fat32_with_sector_6_in_its_reserved_area() {
    // a FAT16 boot sector found at sector 6 is not a backup (only FAT32 has one)
    let f = f16();
    let mut s = Sparse::new(f.total_sectors() * 512, vec![0; 512]);
    s.patch(6 * 512, &f.sector());
    assert_eq!(
        open(&s, &RECOVER).err(),
        Some(Error::Invalid("boot sector signature"))
    );
    // ... also when its reserved area does reach sector 6, so that only the kind can refuse it
    let mut f = f16();
    f.rsvd = 8;
    f.tot16 -= 7; // the same 5000 clusters
    assert!(open(&f.source(), &OpenOptions::new()).is_ok());
    let mut s = Sparse::new(f.total_sectors() * 512, vec![0; 512]);
    s.patch(6 * 512, &f.sector());
    assert_eq!(
        open(&s, &RECOVER).err(),
        Some(Error::Invalid("boot sector signature"))
    );
    // a FAT32 whose reserved area ends at or before sector 6 cannot hold a copy at sector 6
    for rsvd in [6u16, 3] {
        let mut g = f32();
        g.rsvd = rsvd;
        g.tot32 -= 32 - u32::from(rsvd); // the same 70000 clusters
        g.bkboot = 1;
        g.fsinfo = 1;
        let mut s = Sparse::new(g.total_sectors() * 512, vec![0; 512]);
        s.patch(6 * 512, &g.sector());
        assert!(open(&s, &RECOVER).is_err(), "rsvd {rsvd}");
        // with the same fields as a primary the volume is fine: it is the position that is refused
        assert!(
            open(&g.source(), &OpenOptions::new()).is_ok(),
            "rsvd {rsvd}"
        );
    }
    let mut g = f32();
    g.rsvd = 7;
    g.tot32 -= 25;
    let mut s = Sparse::new(g.total_sectors() * 512, vec![0; 512]);
    s.patch(6 * 512, &g.sector());
    assert_eq!(
        open(&s, &RECOVER).unwrap().boot_source(),
        BootSource::Backup { sector: 6 }
    );
}

#[test]
fn backup_is_found_at_sector_6_of_the_volumes_own_sector_size() {
    let mut f = f32();
    f.bps = 4096;
    let mut s = Sparse::new(f.total_sectors() * 4096, vec![0; 512]);
    let mut sector = f.sector();
    sector.resize(4096, 0);
    s.patch(6 * 4096, &sector);
    let v = open(&s, &RECOVER).unwrap();
    assert_eq!(v.boot_source(), BootSource::Backup { sector: 6 });
    assert_eq!(v.geometry().bytes_per_sector, 4096);
    // a 4096-byte volume's sector at 6 * 512 is not it: the sector size must agree with the place it was found
    let mut s = Sparse::new(f.total_sectors() * 4096, vec![0; 512]);
    s.patch(6 * 512, &f.sector());
    assert!(open(&s, &RECOVER).is_err());
    // nor is a 512-byte volume's sector at 6 * 4096
    let g = f32();
    let mut s = Sparse::new(g.total_sectors() * 512, vec![0; 512]);
    s.patch(6 * 4096, &g.sector());
    assert!(open(&s, &RECOVER).is_err());
}

#[test]
fn the_backup_gets_the_same_validation_as_sector_0() {
    // strict applies to the backup: a bad jump, a big cluster, a media/FAT[0] mismatch
    let f = f32();
    let bad0 = [0u8; 512];
    let both = OpenOptions::new().strict(true).recover_from_backup(true);
    let mut jump = f.sector();
    jump[0] = 0x00;
    let mut s = damage(source(&f), &bad0);
    s.patch(6 * 512, &jump);
    assert!(open(&s, &RECOVER).is_ok()); // lenient takes it
    assert_eq!(
        open(&s, &both).err(),
        Some(Error::Invalid("boot sector signature"))
    );
    let mut big = f.clone();
    big.spc = 128;
    let mut s = damage(source(&f), &bad0);
    s.patch(6 * 512, &big.sector());
    assert!(open(&s, &RECOVER).is_err()); // the sizes do not describe a volume of this length
    let mut mism = f.clone();
    mism.media = 0xF0;
    let mut s = damage(source(&f), &bad0); // FAT[0] says 0xF8
    s.patch(6 * 512, &mism.sector());
    assert!(open(&s, &RECOVER).is_ok());
    assert!(open(&s, &both).is_err());
    // total sectors beyond the source: refused for a backup as for sector 0 (D-F3)
    let mut long = f.clone();
    long.tot32 += 1;
    let mut s = damage(source(&f), &bad0);
    s.patch(6 * 512, &long.sector());
    assert_eq!(
        open(&s, &RECOVER).err(),
        Some(Error::Invalid("boot sector signature"))
    );
    // a valid backup of a strict-refused sector 0: strict falls through to a backup that passes
    let mut j0 = f.sector();
    j0[0] = 0x00;
    let s = damage(with_backup(&f), &j0);
    assert!(open(&s, &STRICT).is_err());
    let v = open(&s, &both).unwrap();
    assert_eq!(v.boot_source(), BootSource::Backup { sector: 6 });
}

#[test]
fn reads_are_bounded_on_a_source_too_short_for_any_backup() {
    for len in [512u64, 600, 3000, 3584, 3600] {
        let s = Sparse::new(len, vec![0; 512]);
        assert_eq!(
            open(&s, &RECOVER).err(),
            Some(Error::Invalid("boot sector signature")),
            "{len}"
        );
    }
}

#[test]
fn a_volume_opened_from_its_backup_reads_like_the_primary() {
    let f = f32();
    let s = with_backup(&f);
    let primary = open(&s, &OpenOptions::new()).unwrap();
    let s2 = damage(with_backup(&f), &[0xFF; 512]);
    let v = open(&s2, &RECOVER).unwrap();
    assert_eq!(v.boot_source(), BootSource::Backup { sector: 6 });
    assert_eq!(v.root(), primary.root());
    assert_eq!(
        v.fat_media_matches().unwrap(),
        primary.fat_media_matches().unwrap()
    );
    assert_eq!(v.info().backup_boot_sector, Some(6));
}

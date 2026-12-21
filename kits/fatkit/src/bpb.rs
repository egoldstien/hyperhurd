//! The boot sector: BPB decoding, the FAT12/16/32 decision and the geometry checks
//! (`fat.bpb.common`, `fat.bpb.fat32`, `fat.kind`, `fat.bpb.validate`).
//!
//! Layout and rules are `docs/sources.md` S2 to S11, S16 and S8; the text is `fatgen103` "Boot
//! Sector and BPB" and "FAT Type Determination". The type string in the boot sector is read for
//! display and never decides anything (S5, S11). Policy choices the text leaves open are marked
//! `policy` below and listed in `ROADMAP.md` (D-F3, D-F5).

use crate::le::{u8_at, u16_at, u32_at};
use crate::{ByteSource, Error, Geometry, Kind, OpenOptions, fat};

/// Where the boot sector that was used came from (`fat.open.backup`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BootSource {
    /// Sector 0, as for every volume opened without the backup option.
    Primary,
    /// The backup boot sector at this sector number (the text says systems look at sector 6).
    Backup {
        /// Zero-based sector number of the volume where the backup was read.
        sector: u32,
    },
}

/// The sector the text says systems are "hard wired" to check when sector 0 is unreadable (S35).
const BACKUP_SECTOR: u32 = 6;
/// The sector sizes the text allows (S3), tried in turn because sector 0 cannot say which applies.
const SECTOR_SIZES: [u32; 4] = [512, 1024, 2048, 4096];
/// The largest cluster the text does not call unusable: 32 KiB (S3).
const MAX_CLUSTER_BYTES: u32 = 32 * 1024;

/// Everything the boot sector says that is not part of [`Geometry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// The decoded, validated geometry.
    pub geometry: Geometry,
    /// FAT32 only: the zero-based active FAT when mirroring is disabled (S7), else `None`.
    pub active_fat: Option<u32>,
    /// The `BPB_Media` byte.
    pub media: u8,
    /// The volume serial number, when the extended boot signature is 0x29 (S5, S6).
    pub volume_id: Option<u32>,
    /// The 11-byte volume label field of the boot sector (display only); all spaces when the extended boot
    /// signature is not 0x29, since the field is then not there (S5, S6).
    pub volume_label: [u8; 11],
    /// The 8-byte file-system type string (display only: it decides nothing, S5, S11); all spaces when the
    /// extended boot signature is not 0x29.
    pub fs_type: [u8; 8],
    /// FAT32 only: sector of the backup boot record, `None` when the field is 0 (S7).
    pub backup_boot_sector: Option<u32>,
}

/// Decode and validate the boot sector of the volume held by `src`.
///
/// # Errors
///
/// [`Error::Truncated`] when the source is shorter than one 512-byte sector; [`Error::Invalid`]
/// for a field the layout does not permit, an inconsistent geometry or a total-sector count
/// larger than the source (S9; `policy` D-F3: refuse); [`Error::Unsupported`] for a non-zero
/// FAT32 version (S7).
pub fn parse<S: ByteSource + ?Sized>(src: &S) -> Result<Parsed, Error> {
    parse_at(src, 0, None, false)
}

/// Like [`parse`], with the opt-in behaviour of [`OpenOptions`] (`fat.open.strict`,
/// `fat.open.backup`), and the answer to where the boot sector came from.
///
/// With neither option set this is [`parse`] and the source is [`BootSource::Primary`]. With
/// `recover_from_backup`, only a sector 0 that fails with [`Error::Invalid`] or [`Error::Source`]
/// leads to the backup: the sector at number 6 (S35), tried at each of the four sector sizes, and
/// accepted only if it is a FAT32 boot sector that passes the same validation (strict when asked),
/// whose own sector size is the one it was found by, and whose reserved area contains sector 6.
/// When no candidate qualifies, the error of sector 0 is returned.
///
/// # Errors
///
/// As [`parse`]; in strict mode also [`Error::Invalid`] for a cluster above 32 KiB (S3), a
/// `BS_jmpBoot` that is neither allowed form (S2) and a `BPB_Media` that differs from the low byte
/// of `FAT[0]` (S3, S15).
pub fn parse_with<S: ByteSource + ?Sized>(
    src: &S,
    options: &OpenOptions,
) -> Result<(Parsed, BootSource), Error> {
    let strict = options.is_strict();
    let err = match parse_at(src, 0, None, strict) {
        Ok(parsed) => return Ok((parsed, BootSource::Primary)),
        Err(e) => e,
    };
    if !options.is_recover_from_backup() || !matches!(err, Error::Invalid(_) | Error::Source) {
        return Err(err);
    }
    for bps in SECTOR_SIZES {
        // One 512-byte read per candidate; a source too short for it fails the read and is skipped.
        let at = u64::from(BACKUP_SECTOR) * u64::from(bps);
        if let Ok(parsed) = parse_at(src, at, Some(bps), strict) {
            return Ok((
                parsed,
                BootSource::Backup {
                    sector: BACKUP_SECTOR,
                },
            ));
        }
    }
    Err(err)
}

/// Decode the boot sector at byte `at`. `backup` is `Some(bps)` for a backup candidate, which must be a
/// FAT32 boot sector with sector size `bps` and sector 6 inside its reserved area.
fn parse_at<S: ByteSource + ?Sized>(
    src: &S,
    at: u64,
    backup: Option<u32>,
    strict: bool,
) -> Result<Parsed, Error> {
    let mut sec = [0u8; 512];
    src.read_at(at, &mut sec)?;
    // S8: bytes 510 and 511 hold 0x55 0xAA whatever the sector size is.
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return Err(Error::Invalid("boot sector signature"));
    }
    // strict, S2: the jump instruction has two allowed forms.
    if strict && !(sec[0] == 0xEB && sec[2] == 0x90 || sec[0] == 0xE9) {
        return Err(Error::Invalid("boot jump instruction"));
    }
    let bps = u32::from(u16_at(&sec, 11)?);
    if !matches!(bps, 512 | 1024 | 2048 | 4096) || backup.is_some_and(|b| b != bps) {
        return Err(Error::Invalid("bytes per sector"));
    }
    let spc = u32::from(u8_at(&sec, 13)?);
    if !(1..=128).contains(&spc) || !spc.is_power_of_two() {
        return Err(Error::Invalid("sectors per cluster"));
    }
    // strict, S3: more than 32 KiB per cluster "should never be used" and "do not work properly".
    if strict && bps * spc > MAX_CLUSTER_BYTES {
        return Err(Error::Invalid("bytes per cluster above 32 KiB"));
    }
    let rsvd = u32::from(u16_at(&sec, 14)?);
    if rsvd == 0 {
        return Err(Error::Invalid("reserved sector count"));
    }
    if backup.is_some() && rsvd <= BACKUP_SECTOR {
        return Err(Error::Invalid("backup boot sector outside reserved area"));
    }
    let num_fats = u32::from(u8_at(&sec, 16)?);
    if num_fats == 0 {
        return Err(Error::Invalid("FAT count"));
    }
    let root_ent = u32::from(u16_at(&sec, 17)?);
    let tot16 = u32::from(u16_at(&sec, 19)?);
    let media = u8_at(&sec, 21)?;
    if !(media == 0xF0 || media >= 0xF8) {
        return Err(Error::Invalid("media byte"));
    }
    let fatsz16 = u32::from(u16_at(&sec, 22)?);
    let tot32 = u32_at(&sec, 32)?;
    // S10, S11: FATSz and TotSec come from the 16-bit field when it is non-zero.
    let fat_sz = if fatsz16 != 0 {
        fatsz16
    } else {
        u32_at(&sec, 36)?
    };
    if fat_sz == 0 {
        return Err(Error::Invalid("FAT size"));
    }
    let tot_sec = if tot16 != 0 { tot16 } else { tot32 };
    if tot_sec == 0 {
        return Err(Error::Invalid("total sectors"));
    }

    // S10: all arithmetic in u64; nothing here can overflow, but every subtraction is checked.
    let root_dir_sectors = (u64::from(root_ent) * 32 + u64::from(bps) - 1) / u64::from(bps);
    let meta = u64::from(rsvd) + u64::from(num_fats) * u64::from(fat_sz) + root_dir_sectors;
    let data_sec = u64::from(tot_sec)
        .checked_sub(meta)
        .ok_or(Error::Invalid("regions exceed total sectors"))?;
    let count64 = data_sec / u64::from(spc);
    // S11: the type is decided by the count of clusters and nothing else.
    let kind = if count64 < 4085 {
        Kind::Fat12
    } else if count64 < 65525 {
        Kind::Fat16
    } else {
        Kind::Fat32
    };
    // S14 (note): no FAT32 volume may make 0x0FFFFFF7 an allocatable cluster number; the
    // largest data cluster is count + 1, so count must stay below 0x0FFFFFF6.
    if count64 >= 0x0FFF_FFF6 {
        return Err(Error::Invalid("cluster count"));
    }
    let cluster_count = u32::try_from(count64).map_err(|_| Error::Invalid("cluster count"))?;

    // policy D-F3: a volume larger than its source is refused (S9 calls it malformed).
    let total_bytes = u64::from(tot_sec) * u64::from(bps);
    if total_bytes > src.len() {
        return Err(Error::Invalid("total sectors exceed the source"));
    }

    let c = Common {
        num_fats,
        rsvd,
        root_ent,
        fatsz16,
        tot16,
        tot32,
        cluster_count,
    };
    let tail = match kind {
        Kind::Fat12 | Kind::Fat16 => tail_fat1216(&sec, &c)?,
        Kind::Fat32 => tail_fat32(&sec, &c)?,
    };

    if backup.is_some() && kind != Kind::Fat32 {
        return Err(Error::Invalid("backup boot sector of a non-FAT32 volume"));
    }

    let geometry = build_geometry(kind, &c, &tail, (bps, spc, fat_sz), root_dir_sectors)?;
    // strict, S3: the media byte must also be the low byte of FAT[0].
    if strict && fat::entry(src, &geometry, 0)? & 0xFF != u32::from(media) {
        return Err(Error::Invalid("media byte differs from FAT[0]"));
    }
    Ok(Parsed {
        geometry,
        active_fat: tail.active_fat,
        media,
        volume_id: tail.volume_id,
        volume_label: tail.volume_label,
        fs_type: tail.fs_type,
        backup_boot_sector: tail.backup_boot_sector,
    })
}

/// Common fields the kind-specific tails check against.
struct Common {
    num_fats: u32,
    rsvd: u32,
    root_ent: u32,
    fatsz16: u32,
    tot16: u32,
    tot32: u32,
    cluster_count: u32,
}

/// The fields that differ between FAT12/16 and FAT32 from offset 36 (S5, S6).
struct Tail {
    root_cluster: u32,
    fsinfo_sector: u32,
    active_fat: Option<u32>,
    backup_boot_sector: Option<u32>,
    volume_id: Option<u32>,
    volume_label: [u8; 11],
    fs_type: [u8; 8],
}

fn tail_fat1216(sec: &[u8], c: &Common) -> Result<Tail, Error> {
    // S4: a FAT12/16 volume has a root directory and uses the 16-bit FAT size.
    if c.root_ent == 0 {
        return Err(Error::Invalid("root entry count"));
    }
    if c.fatsz16 == 0 {
        return Err(Error::Invalid(
            "FAT size field does not match the volume kind",
        ));
    }
    let ext = extended_fields(sec, 38)?;
    Ok(Tail {
        root_cluster: 0,
        fsinfo_sector: 0,
        active_fat: None,
        backup_boot_sector: None,
        volume_id: ext.volume_id,
        volume_label: ext.volume_label,
        fs_type: ext.fs_type,
    })
}

fn tail_fat32(sec: &[u8], c: &Common) -> Result<Tail, Error> {
    // S4: FAT32 has no fixed root and no 16-bit size fields.
    if c.root_ent != 0 || c.fatsz16 != 0 || c.tot16 != 0 || c.tot32 == 0 {
        return Err(Error::Invalid("FAT32 size fields"));
    }
    // S7: a driver must not mount a version it does not know; only 0:0 is defined.
    if u16_at(sec, 42)? != 0 {
        return Err(Error::Unsupported("FAT32 version"));
    }
    let ext_flags = u16_at(sec, 40)?;
    let mut active_fat = None;
    if ext_flags & 0x0080 != 0 {
        let active = u32::from(ext_flags & 0x000F);
        if active >= c.num_fats {
            return Err(Error::Invalid("active FAT number"));
        }
        active_fat = Some(active);
    }
    let root_cluster = u32_at(sec, 44)?;
    if root_cluster < 2 || root_cluster > c.cluster_count + 1 {
        return Err(Error::Invalid("root cluster"));
    }
    // S7: the FSInfo sector lies in the reserved area. policy: 0 and 0xFFFF mean none.
    let fsinfo = u32::from(u16_at(sec, 48)?);
    let mut fsinfo_sector = 0;
    if fsinfo != 0 && fsinfo != 0xFFFF {
        if fsinfo >= c.rsvd {
            return Err(Error::Invalid("FSInfo sector"));
        }
        fsinfo_sector = fsinfo;
    }
    let backup = u32::from(u16_at(sec, 50)?);
    let mut backup_boot_sector = None;
    if backup != 0 && backup != 0xFFFF {
        if backup >= c.rsvd {
            return Err(Error::Invalid("backup boot sector"));
        }
        backup_boot_sector = Some(backup);
    }
    let ext = extended_fields(sec, 66)?;
    Ok(Tail {
        root_cluster,
        fsinfo_sector,
        active_fat,
        backup_boot_sector,
        volume_id: ext.volume_id,
        volume_label: ext.volume_label,
        fs_type: ext.fs_type,
    })
}

/// The volume id, label and type string that follow the extended boot signature at `signature_at` (S5, S6).
struct Extended {
    volume_id: Option<u32>,
    volume_label: [u8; 11],
    fs_type: [u8; 8],
}

fn extended_fields(sec: &[u8], signature_at: usize) -> Result<Extended, Error> {
    if u8_at(sec, signature_at)? != 0x29 {
        return Ok(Extended {
            volume_id: None,
            volume_label: [b' '; 11],
            fs_type: [b' '; 8],
        });
    }
    Ok(Extended {
        volume_id: Some(u32_at(sec, signature_at + 1)?),
        volume_label: take::<11>(sec, signature_at + 5)?,
        fs_type: take::<8>(sec, signature_at + 16)?,
    })
}

fn take<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], Error> {
    let end = off.checked_add(N).ok_or(Error::Truncated)?;
    let mut out = [0u8; N];
    out.copy_from_slice(buf.get(off..end).ok_or(Error::Truncated)?);
    Ok(out)
}

/// Check the FAT length (S16) and place the regions (S10).
fn build_geometry(
    kind: Kind,
    c: &Common,
    tail: &Tail,
    (bps, spc, fat_sz): (u32, u32, u32),
    root_dir_sectors: u64,
) -> Result<Geometry, Error> {
    // S16: the FAT must hold entries 0 to count + 1 (it may be longer, never shorter).
    let entries = u64::from(c.cluster_count) + 2;
    let needed = match kind {
        Kind::Fat12 => (entries * 3).div_ceil(2),
        Kind::Fat16 => entries * 2,
        Kind::Fat32 => entries * 4,
    };
    let fat_bytes = u64::from(fat_sz) * u64::from(bps);
    if fat_bytes < needed {
        return Err(Error::Invalid("FAT too small for the cluster count"));
    }
    let first_fat = u64::from(c.rsvd) * u64::from(bps);
    // S7: with mirroring off only the active FAT is current. It is checked to be below the FAT count.
    let fat_offset = first_fat + u64::from(tail.active_fat.unwrap_or(0)) * fat_bytes;
    let root_dir_offset = first_fat + u64::from(c.num_fats) * fat_bytes;
    let data_offset = root_dir_offset + root_dir_sectors * u64::from(bps);
    Ok(Geometry {
        kind,
        bytes_per_sector: bps,
        sectors_per_cluster: spc,
        fat_offset,
        fat_bytes,
        num_fats: c.num_fats,
        root_dir_offset,
        root_dir_bytes: u64::from(c.root_ent) * 32,
        data_offset,
        cluster_count: c.cluster_count,
        root_cluster: tail.root_cluster,
        fsinfo_sector: tail.fsinfo_sector,
    })
}

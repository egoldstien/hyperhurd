//! The 512-byte VHD footer (the "conectix" footer) of a fixed VHD, and its CHS geometry.
//!
//! Pure and free of I/O: nothing here reads the clock or generates a GUID, so the caller injects the
//! timestamp and the unique id. Only `core` is used, so the module is `no_std` compatible.
//!
//! A fixed VHD is the raw image followed by this footer. Every field layout below is confirmed only by
//! the Hurd fixture (`tests/fixtures/hurd-4000mib-footer.bin`) and by Hyper-V accepting it; see
//! `docs/sources.md` for what is and is not verified. The legacy VHD specification was not available.

use core::fmt;

/// Size of the footer in bytes.
pub const FOOTER_SIZE: usize = 512;
/// Size of one sector in bytes; image sizes must be a multiple of it.
pub const SECTOR_SIZE: u64 = 512;
/// The footer cookie, `conectix`.
pub const COOKIE: [u8; 8] = *b"conectix";
/// Disk type of a fixed VHD.
pub const DISK_TYPE_FIXED: u32 = 2;
/// Disk type of a dynamic VHD (named for [`Footer::parse`] callers; this module only builds fixed).
pub const DISK_TYPE_DYNAMIC: u32 = 3;
/// Disk type of a differencing VHD.
pub const DISK_TYPE_DIFFERENCING: u32 = 4;
/// Data offset of a fixed VHD: no dynamic header follows.
pub const NO_DATA_OFFSET: u64 = u64::MAX;
/// The only feature value written: bit 1, which the format marks reserved and always set.
pub const FEATURES_RESERVED: u32 = 2;
/// File format version 1.0.
pub const FORMAT_VERSION: u32 = 0x0001_0000;
/// Creator application written by [`Footer::fixed`].
pub const CREATOR_APP: [u8; 4] = *b"hurd";
/// Creator version written by [`Footer::fixed`].
pub const CREATOR_VERSION: u32 = 0x0001_0000;
/// Creator host OS written by [`Footer::fixed`]: `Wi2k`.
pub const CREATOR_HOST_OS: [u8; 4] = *b"Wi2k";

// Total sector counts that steer the geometry algorithm.
const MAX_CHS_SECTORS: u64 = 65535 * 16 * 255;
const LARGE_CHS_SECTORS: u64 = 65535 * 16 * 63;

/// Errors from building or parsing a footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VhdError {
    /// The input is not exactly 512 bytes; carries the length seen.
    BadLength(usize),
    /// The first eight bytes are not `conectix`.
    BadCookie,
    /// The stored checksum does not match the computed one.
    BadChecksum {
        /// Value stored in the footer.
        stored: u32,
        /// Value computed over the footer with the checksum field zeroed.
        computed: u32,
    },
    /// A size is zero or not a multiple of 512; carries the offending size.
    BadSize(u64),
}

impl fmt::Display for VhdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength(n) => write!(f, "VHD footer must be {FOOTER_SIZE} bytes, got {n}"),
            Self::BadCookie => f.write_str("VHD footer cookie is not \"conectix\""),
            Self::BadChecksum { stored, computed } => {
                write!(
                    f,
                    "VHD footer checksum mismatch: stored {stored:#010x}, computed {computed:#010x}"
                )
            }
            Self::BadSize(n) => write!(f, "VHD size {n} is zero or not a multiple of 512"),
        }
    }
}

impl core::error::Error for VhdError {}

/// Cylinder/head/sector geometry stored in the footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    /// Cylinders.
    pub cylinders: u16,
    /// Heads per cylinder.
    pub heads: u8,
    /// Sectors per track.
    pub sectors_per_track: u8,
}

impl Geometry {
    /// Compute the geometry for a disk of `total_sectors` 512-byte sectors.
    ///
    /// This is the algorithm of `make-vhd.ps1` (the spec's CHS pseudo-code as the script's author
    /// transcribed it). It is confirmed against Hyper-V only for the 4000 MiB case; other branches,
    /// including the clamp above 65535*16*255 sectors, are unverified.
    #[must_use]
    pub fn for_sectors(total_sectors: u64) -> Self {
        let total = total_sectors.min(MAX_CHS_SECTORS);
        let (spt, heads, cth);
        if total >= LARGE_CHS_SECTORS {
            spt = 255;
            heads = 16;
            cth = total / spt;
        } else {
            let mut s = 17;
            let mut c = total / s;
            let mut h = c.div_ceil(1024).max(4);
            if c >= h * 1024 || h > 16 {
                s = 31;
                h = 16;
                c = total / s;
            }
            if c >= h * 1024 {
                s = 63;
                h = 16;
                c = total / s;
            }
            spt = s;
            heads = h;
            cth = c;
        }
        let cylinders = cth / heads;
        Self {
            cylinders: u16::try_from(cylinders).unwrap_or(u16::MAX),
            // `heads` is at most 16 and `spt` at most 255 by construction.
            heads: u8::try_from(heads).unwrap_or(u8::MAX),
            sectors_per_track: u8::try_from(spt).unwrap_or(u8::MAX),
        }
    }
}

/// A decoded VHD footer. All integers are big-endian on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footer {
    /// Feature flags (offset 8).
    pub features: u32,
    /// File format version (offset 12).
    pub format_version: u32,
    /// Offset of the next structure; all ones for a fixed disk (offset 16).
    pub data_offset: u64,
    /// Seconds since the VHD epoch, believed to be 2000-01-01 UTC (offset 24).
    pub timestamp: u32,
    /// Creator application tag (offset 28).
    pub creator_app: [u8; 4],
    /// Creator application version (offset 32).
    pub creator_version: u32,
    /// Creator host OS tag (offset 36).
    pub creator_host_os: [u8; 4],
    /// Size of the disk when created, in bytes (offset 40).
    pub original_size: u64,
    /// Current size of the disk, in bytes (offset 48).
    pub current_size: u64,
    /// CHS geometry (offset 56).
    pub geometry: Geometry,
    /// Disk type, see the `DISK_TYPE_*` constants (offset 60).
    pub disk_type: u32,
    /// Opaque 16-byte unique id as stored (offset 68). Byte order is the caller's business.
    pub unique_id: [u8; 16],
    /// Saved-state flag (offset 84).
    pub saved_state: u8,
}

impl Footer {
    /// Build the footer of a fixed VHD for an image of `size_bytes`.
    ///
    /// `timestamp` is seconds since the VHD epoch and `unique_id` is the 16 id bytes, both supplied by
    /// the caller. Writes the same constants as `make-vhd.ps1`.
    ///
    /// # Errors
    ///
    /// [`VhdError::BadSize`] if `size_bytes` is zero or not a multiple of 512.
    pub fn fixed(size_bytes: u64, timestamp: u32, unique_id: [u8; 16]) -> Result<Self, VhdError> {
        check_size(size_bytes)?;
        Ok(Self {
            features: FEATURES_RESERVED,
            format_version: FORMAT_VERSION,
            data_offset: NO_DATA_OFFSET,
            timestamp,
            creator_app: CREATOR_APP,
            creator_version: CREATOR_VERSION,
            creator_host_os: CREATOR_HOST_OS,
            original_size: size_bytes,
            current_size: size_bytes,
            geometry: Geometry::for_sectors(size_bytes / SECTOR_SIZE),
            disk_type: DISK_TYPE_FIXED,
            unique_id,
            saved_state: 0,
        })
    }

    /// Encode to the 512 on-disk bytes, computing the checksum.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FOOTER_SIZE] {
        let mut b = [0u8; FOOTER_SIZE];
        b[0..8].copy_from_slice(&COOKIE);
        b[8..12].copy_from_slice(&self.features.to_be_bytes());
        b[12..16].copy_from_slice(&self.format_version.to_be_bytes());
        b[16..24].copy_from_slice(&self.data_offset.to_be_bytes());
        b[24..28].copy_from_slice(&self.timestamp.to_be_bytes());
        b[28..32].copy_from_slice(&self.creator_app);
        b[32..36].copy_from_slice(&self.creator_version.to_be_bytes());
        b[36..40].copy_from_slice(&self.creator_host_os);
        b[40..48].copy_from_slice(&self.original_size.to_be_bytes());
        b[48..56].copy_from_slice(&self.current_size.to_be_bytes());
        b[56..58].copy_from_slice(&self.geometry.cylinders.to_be_bytes());
        b[58] = self.geometry.heads;
        b[59] = self.geometry.sectors_per_track;
        b[60..64].copy_from_slice(&self.disk_type.to_be_bytes());
        // 64..68 is the checksum, computed with the field zero.
        b[68..84].copy_from_slice(&self.unique_id);
        b[84] = self.saved_state;
        let sum = checksum(&b);
        b[64..68].copy_from_slice(&sum.to_be_bytes());
        b
    }

    /// Decode a footer, verifying length, cookie, checksum and that sizes are sector multiples.
    ///
    /// # Errors
    ///
    /// [`VhdError::BadLength`], [`VhdError::BadCookie`], [`VhdError::BadChecksum`] or
    /// [`VhdError::BadSize`] (either size zero or not a multiple of 512).
    pub fn parse(bytes: &[u8]) -> Result<Self, VhdError> {
        let b: &[u8; FOOTER_SIZE] = bytes
            .try_into()
            .map_err(|_| VhdError::BadLength(bytes.len()))?;
        if b[0..8] != COOKIE {
            return Err(VhdError::BadCookie);
        }
        let stored = be32(b, 64);
        let computed = checksum(b);
        if stored != computed {
            return Err(VhdError::BadChecksum { stored, computed });
        }
        let original_size = be64(b, 40);
        let current_size = be64(b, 48);
        check_size(original_size)?;
        check_size(current_size)?;
        Ok(Self {
            features: be32(b, 8),
            format_version: be32(b, 12),
            data_offset: be64(b, 16),
            timestamp: be32(b, 24),
            creator_app: arr4(b, 28),
            creator_version: be32(b, 32),
            creator_host_os: arr4(b, 36),
            original_size,
            current_size,
            geometry: Geometry {
                cylinders: u16::from_be_bytes([b[56], b[57]]),
                heads: b[58],
                sectors_per_track: b[59],
            },
            disk_type: be32(b, 60),
            unique_id: {
                let mut id = [0u8; 16];
                id.copy_from_slice(&b[68..84]);
                id
            },
            saved_state: b[84],
        })
    }
}

fn check_size(size: u64) -> Result<(), VhdError> {
    if size == 0 || size % SECTOR_SIZE != 0 {
        Err(VhdError::BadSize(size))
    } else {
        Ok(())
    }
}

/// One's complement of the byte sum with the checksum field (64..68) treated as zero.
fn checksum(b: &[u8; FOOTER_SIZE]) -> u32 {
    let sum = b
        .iter()
        .enumerate()
        .filter(|(i, _)| !(64..68).contains(i))
        .fold(0u32, |acc, (_, &x)| acc.wrapping_add(u32::from(x)));
    !sum
}

fn be32(b: &[u8; FOOTER_SIZE], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn be64(b: &[u8; FOOTER_SIZE], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_be_bytes(a)
}

fn arr4(b: &[u8; FOOTER_SIZE], at: usize) -> [u8; 4] {
    [b[at], b[at + 1], b[at + 2], b[at + 3]]
}

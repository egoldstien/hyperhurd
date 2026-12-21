//! The file header (draft-ietf-opsawg-pcap-09, section 4).

use super::{
    Error, FILE_HEADER_LEN, MAGIC_MICROS, MAGIC_NANOS, Options, VERSION_MAJOR, VERSION_MINOR,
    WriteError,
};
use crate::LinkType;

// In the link type field bit 0 is the most significant (draft-ietf-opsawg-pcap-09, section 4, figure 2).
/// The FCS length is bits 0 to 3.
const FCS_LEN_SHIFT: u32 = 28;
/// The R bit, bit 4.
const R_BIT: u32 = 1 << 27;
/// The P bit, bit 5.
const P_BIT: u32 = 1 << 26;
/// Reserved3, bits 6 to 15.
const RESERVED3_MASK: u32 = 0x03FF_0000;
/// The link type, bits 16 to 31.
const LINK_TYPE_MASK: u32 = 0x0000_FFFF;

/// The byte order of every multi-octet field of a file (draft-ietf-opsawg-pcap-09, section 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ByteOrder {
    /// Least significant octet first.
    Little,
    /// Most significant octet first.
    Big,
}

impl ByteOrder {
    pub(super) fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    pub(super) fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    pub(super) fn put_u16(self, value: u16) -> [u8; 2] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    pub(super) fn put_u32(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }
}

/// The unit of the sub-second timestamp field, chosen by the magic number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Resolution {
    /// Microseconds.
    Micros,
    /// Nanoseconds.
    Nanos,
}

impl Resolution {
    /// The number of units in one second.
    #[must_use]
    pub const fn units_per_second(self) -> u32 {
        match self {
            Self::Micros => 1_000_000,
            Self::Nanos => 1_000_000_000,
        }
    }

    /// Nanoseconds in one unit.
    pub(super) const fn nanos_per_unit(self) -> u32 {
        match self {
            Self::Micros => 1_000,
            Self::Nanos => 1,
        }
    }
}

/// What is wrong with a file header that was nevertheless read. All `false` in a header read strictly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeaderAnomalies {
    /// The minor version is not 4.
    pub minor_version: bool,
    /// The snapshot length is zero. Records are then not checked against it.
    pub zero_snaplen: bool,
    /// The R bit or the Reserved3 bits of the link type field are set.
    pub reserved_link_bits: bool,
}

/// The 24-octet file header. Every field is kept as read, so [`Header::encode`] gives the same octets back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Byte order of the file.
    pub byte_order: ByteOrder,
    /// Unit of the sub-second timestamp fields.
    pub resolution: Resolution,
    /// Major version.
    pub version_major: u16,
    /// Minor version.
    pub version_minor: u16,
    /// First reserved field. Readers ignore it; some older writers stored a time zone offset here.
    pub reserved1: u32,
    /// Second reserved field. Readers ignore it; some older writers stored a timestamp accuracy here.
    pub reserved2: u32,
    /// The most octets captured from any packet.
    pub snaplen: u32,
    /// The whole "`LinkType` and additional information" field.
    pub link_info: u32,
}

impl Header {
    /// A version 2.4 header with zero reserved fields and no FCS information.
    ///
    /// # Errors
    ///
    /// [`WriteError::LinkTypeTooLarge`] when the link type does not fit 16 bits.
    pub fn new(
        byte_order: ByteOrder,
        resolution: Resolution,
        snaplen: u32,
        link_type: LinkType,
    ) -> Result<Self, WriteError> {
        if link_type.0 > LINK_TYPE_MASK {
            return Err(WriteError::LinkTypeTooLarge {
                link_type: link_type.0,
            });
        }
        Ok(Self {
            byte_order,
            resolution,
            version_major: VERSION_MAJOR,
            version_minor: VERSION_MINOR,
            reserved1: 0,
            reserved2: 0,
            snaplen,
            link_info: link_type.0,
        })
    }

    /// The link-layer type of every packet in the file. Unknown numbers are kept.
    #[must_use]
    pub const fn link_type(&self) -> LinkType {
        LinkType(self.link_info & LINK_TYPE_MASK)
    }

    /// The length of the frame check sequence at the end of each packet, in 16-bit words, or `None` when the
    /// P bit is clear and the field therefore says nothing.
    #[must_use]
    pub fn fcs_len_words(&self) -> Option<u8> {
        if self.link_info & P_BIT == 0 {
            None
        } else {
            u8::try_from(self.link_info >> FCS_LEN_SHIFT).ok()
        }
    }

    /// This header stating a frame check sequence length of `words` 16-bit words: the P bit is set and the FCS len
    /// field holds `words` (draft-ietf-opsawg-pcap-09, section 4). `None` when `words` is above 15, which the
    /// four-bit field cannot hold.
    #[must_use]
    pub fn with_fcs_len_words(mut self, words: u8) -> Option<Self> {
        if words > 15 {
            return None;
        }
        self.link_info = (self.link_info & !(0xF << FCS_LEN_SHIFT))
            | P_BIT
            | (u32::from(words) << FCS_LEN_SHIFT);
        Some(self)
    }

    /// The violations present in these values.
    #[must_use]
    pub const fn anomalies(&self) -> HeaderAnomalies {
        HeaderAnomalies {
            minor_version: self.version_minor != VERSION_MINOR,
            zero_snaplen: self.snaplen == 0,
            reserved_link_bits: self.link_info & (R_BIT | RESERVED3_MASK) != 0,
        }
    }

    /// Reads the file header from the start of `input`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] when four octets are present and are not a magic number, [`Error::Truncated`] when
    /// there are fewer than 24 octets, [`Error::UnsupportedVersion`] for a major version other than 2 (and,
    /// strictly, a minor version other than 4), and in strict mode [`Error::ZeroSnapLen`] and
    /// [`Error::ReservedLinkBits`].
    pub fn parse(input: &[u8], options: Options) -> Result<Self, Error> {
        let truncated = Error::Truncated {
            offset: 0,
            needed: FILE_HEADER_LEN,
            available: input.len().min(FILE_HEADER_LEN),
        };
        let Some(&magic) = input.first_chunk::<4>() else {
            return Err(truncated);
        };
        let (byte_order, resolution) = [ByteOrder::Little, ByteOrder::Big]
            .into_iter()
            .find_map(|order| match order.u32(magic) {
                MAGIC_MICROS => Some((order, Resolution::Micros)),
                MAGIC_NANOS => Some((order, Resolution::Nanos)),
                _ => None,
            })
            .ok_or(Error::BadMagic { found: magic })?;
        let Some(bytes) = input.first_chunk::<FILE_HEADER_LEN>() else {
            return Err(truncated);
        };
        let u16_at = |at: usize| byte_order.u16([bytes[at], bytes[at + 1]]);
        let u32_at =
            |at: usize| byte_order.u32([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        let header = Self {
            byte_order,
            resolution,
            version_major: u16_at(4),
            version_minor: u16_at(6),
            reserved1: u32_at(8),
            reserved2: u32_at(12),
            snaplen: u32_at(16),
            link_info: u32_at(20),
        };
        let anomalies = header.anomalies();
        if header.version_major != VERSION_MAJOR || (options.strict && anomalies.minor_version) {
            return Err(Error::UnsupportedVersion {
                major: header.version_major,
                minor: header.version_minor,
            });
        }
        if options.strict && anomalies.zero_snaplen {
            return Err(Error::ZeroSnapLen);
        }
        if options.strict && anomalies.reserved_link_bits {
            return Err(Error::ReservedLinkBits {
                field: header.link_info,
            });
        }
        Ok(header)
    }

    /// The 24 octets of this header.
    #[must_use]
    pub fn encode(&self) -> [u8; FILE_HEADER_LEN] {
        let order = self.byte_order;
        let magic = match self.resolution {
            Resolution::Micros => MAGIC_MICROS,
            Resolution::Nanos => MAGIC_NANOS,
        };
        let mut out = [0; FILE_HEADER_LEN];
        out[0..4].copy_from_slice(&order.put_u32(magic));
        out[4..6].copy_from_slice(&order.put_u16(self.version_major));
        out[6..8].copy_from_slice(&order.put_u16(self.version_minor));
        out[8..12].copy_from_slice(&order.put_u32(self.reserved1));
        out[12..16].copy_from_slice(&order.put_u32(self.reserved2));
        out[16..20].copy_from_slice(&order.put_u32(self.snaplen));
        out[20..24].copy_from_slice(&order.put_u32(self.link_info));
        out
    }
}

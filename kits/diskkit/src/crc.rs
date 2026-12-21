//! CRC-32 as GPT uses it: reflected, polynomial 0x04C11DB7 (0xEDB88320 reflected), initial value and final XOR
//! 0xFFFFFFFF, the common zlib/IEEE 802.3 variant.
//!
//! UEFI 2.10 names no polynomial (`docs/sources.md`, "Second pass"). The variant is settled by observation: it
//! reproduces both header CRCs and the entry-array CRC of a Windows-written GPT (`docs/sources.md`, "Real-image
//! check"), and by the cross-check against a bit-by-bit reference in `tests/gpt.rs`.

const TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// An incremental CRC-32, so a header can be summed with its own checksum field read as zero and no copy.
#[derive(Clone, Copy, Debug)]
pub struct Crc32(u32);

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// A fresh checksum.
    #[must_use]
    pub const fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    /// Feeds bytes.
    #[must_use]
    pub fn update(mut self, data: &[u8]) -> Self {
        for &b in data {
            self.0 = TABLE[usize::from(self.0.to_le_bytes()[0] ^ b)] ^ (self.0 >> 8);
        }
        self
    }

    /// The checksum of everything fed so far.
    #[must_use]
    pub const fn finish(self) -> u32 {
        self.0 ^ 0xFFFF_FFFF
    }
}

/// CRC-32 of `data` in one call.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    Crc32::new().update(data).finish()
}

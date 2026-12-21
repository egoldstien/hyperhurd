//! CRC-32 as gzip and the legacy U-Boot image header use it.
//!
//! RFC 1952 section 8 gives the algorithm: a table of the remainders of all 8-bit messages for the
//! reflected polynomial 0xedb88320, a running value that starts as the one's complement of the
//! previous result, and a final one's complement. The table here is computed at compile time from
//! the same recurrence.

const POLY: u32 = 0xedb8_8320;

const TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { POLY ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[n] = c;
        n += 1;
    }
    t
};

/// An incremental CRC-32 computation.
///
/// ```
/// use vmlinuxkit::Crc32;
/// let mut c = Crc32::new();
/// c.update(b"1234");
/// c.update(b"56789");
/// assert_eq!(c.finish(), 0xcbf4_3926);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32 {
    /// The running value in the form RFC 1952's `update_crc` returns it (already complemented).
    value: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// Starts a computation over no bytes (the CRC of the empty input is 0).
    #[must_use]
    pub const fn new() -> Self {
        Self { value: 0 }
    }

    /// Feeds more bytes.
    pub fn update(&mut self, data: &[u8]) {
        let mut c = self.value ^ 0xffff_ffff;
        for &b in data {
            #[allow(clippy::cast_possible_truncation)]
            let idx = usize::from((c as u8) ^ b);
            c = TABLE[idx] ^ (c >> 8);
        }
        self.value = c ^ 0xffff_ffff;
    }

    /// Returns the CRC of everything fed so far; more bytes may still be fed afterwards.
    #[must_use]
    pub const fn finish(&self) -> u32 {
        self.value
    }
}

/// Returns the CRC-32 of `data` in one call.
///
/// ```
/// assert_eq!(vmlinuxkit::crc32(b"123456789"), 0xcbf4_3926);
/// ```
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(data);
    c.finish()
}

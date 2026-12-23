//! MSZIP framing over [`crate::inflate`] (MS-MCI section 2).
//!
//! An MSZIP block is the signature `CK` followed by RFC 1951 blocks, the last one marked final. Decoding
//! trees die with each RFC 1951 block; the 32 KB history lives on across the blocks of one folder.

use crate::Error;
use crate::inflate::inflate;

/// Most uncompressed bytes one MSZIP block may hold.
pub const MAX_BLOCK_OUT: usize = 32 * 1024;
/// Most compressed bytes one MSZIP block may hold: 32 KB plus 12 (two stored RFC 1951 blocks).
pub const MAX_BLOCK_IN: usize = 32 * 1024 + 12;

/// MSZIP decoder state for one folder: the history window.
#[derive(Debug, Default, Clone)]
pub struct MszipDecoder {
    history: Vec<u8>,
}

impl MszipDecoder {
    /// A decoder with an empty history, for the first block of a folder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget the history: call at a folder boundary.
    pub fn reset(&mut self) {
        self.history.clear();
    }

    /// Decode one MSZIP block (`payload` is one CFDATA payload) and append its output to `out`.
    ///
    /// At most `max_out` bytes, and never more than 32 KB, are produced. On error `out` and the history
    /// are left as they were.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a missing `CK` signature or a bad deflate stream,
    /// [`Error::LimitExceeded`] for a payload over 32 KB + 12 or output over the cap.
    pub fn decode_block(
        &mut self,
        payload: &[u8],
        max_out: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if payload.len() > MAX_BLOCK_IN {
            return Err(Error::LimitExceeded(
                "MSZIP compressed block over 32 KB + 12",
            ));
        }
        let body = payload
            .strip_prefix(b"CK")
            .ok_or(Error::Malformed("MSZIP signature missing"))?;
        let hist_len = self.history.len();
        let mut work = Vec::with_capacity(hist_len + MAX_BLOCK_OUT.min(max_out));
        work.extend_from_slice(&self.history);
        inflate(body, &mut work, max_out.min(MAX_BLOCK_OUT))?;
        let keep = work.len().saturating_sub(MAX_BLOCK_OUT);
        out.extend_from_slice(&work[hist_len..]);
        self.history.clear();
        self.history.extend_from_slice(&work[keep..]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_never_exceeds_32_kb() {
        // Final stored block of 1000 bytes, fed 100 times: the window must stay at 32 KB.
        let mut body = vec![0x01, 0xE8, 0x03, 0x17, 0xFC];
        body.extend(vec![5u8; 1000]);
        let payload = [b"CK".as_slice(), &body].concat();
        let mut d = MszipDecoder::new();
        let mut out = Vec::new();
        for _ in 0..100 {
            d.decode_block(&payload, 1 << 20, &mut out).unwrap();
            assert!(d.history.len() <= MAX_BLOCK_OUT);
        }
        assert_eq!(d.history.len(), MAX_BLOCK_OUT);
        d.reset();
        assert_eq!(d.history.len(), 0);
    }
}

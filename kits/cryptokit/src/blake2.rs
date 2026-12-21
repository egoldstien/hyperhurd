//! BLAKE2b and BLAKE2s (RFC 7693), unkeyed and keyed, with any output length the RFC allows (BLAKE2b 1 to 64 octets,
//! BLAKE2s 1 to 32) and any key of up to 64 or 32 octets.
//!
//! Read from RFC 7693: the parameters (section 2.1), the parameter block `0x0101kknn` (2.5), the initialization vector
//! (2.6, the SHA-512 and SHA-256 ones; the values are those of `sha2`, which the examples of appendices A and B
//! confirm), `SIGMA` (2.7), `G` (3.1), `F` (3.2) and the padding and key block (3.3). The checks are the two
//! worked examples (appendices A and B) and the self-test of appendix E, which hashes the keyed and unkeyed digests of
//! four output lengths and six message lengths of each algorithm into one value and so covers every output length,
//! every key length that the test uses and the block boundaries. The salt, personalization and tree-hashing fields of
//! the BLAKE2 paper are **not** defined by the RFC and are not provided (the RFC says the same, section 2.5).
//!
//! [`Blake2b`] and [`Blake2s`] implement [`Hash`] for the output length they are instantiated with, so HMAC, HKDF and
//! PBKDF2 over them work, and they are keyed directly with [`Blake2b::new_keyed`] (the MAC mode of the RFC). **The
//! block length reported to HMAC is the BLAKE2 block, 128 or 64 octets.** A policy names each size
//! ([`crate::policy::HashId`]), so BLAKE2s-256 is not mistaken for SHA-256.
//!
//! The compression function has no branch or table index on the data (the message words are picked by the public
//! `SIGMA`). A state, its key block and the working vector are overwritten when dropped, and by
//! [`Hash::finalize_reset`], which leaves an **unkeyed** state: a keyed hasher is keyed again with `new_keyed`. In the
//! FIPS mode BLAKE2 is refused: it is not an approved hash.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::{Digest, Hash};
use crate::policy::{HashId, HashIdentity};

/// `SIGMA[0..9]` (RFC 7693 section 2.7); round `i` uses `SIGMA[i mod 10]`.
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const IV_B: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const IV_S: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

macro_rules! blake2 {
    (
        $(#[$doc:meta])* $name:ident, $word:ty, $wbytes:expr, $bb:expr, $max_nn:expr, $rounds:expr,
        $iv:ident, $rot:expr, $compress:ident, $oneshot:ident, $zeroize:path
    ) => {
        /// `F` (RFC 7693 section 3.2): compress block `m` into `h` with offset `t` and the last-block flag.
        #[allow(
            clippy::many_single_char_names,
            clippy::cast_possible_truncation,
            reason = "RFC 7693 names the vectors h, m, v and the offset t; the offset is split into its low and high words"
        )]
        fn $compress(h: &mut [$word; 8], block: &[u8; $bb], t: u128, last: bool) {
            let mut m = [0 as $word; 16];
            for (w, c) in m.iter_mut().zip(block.chunks_exact($wbytes)) {
                let mut b = [0u8; $wbytes];
                b.copy_from_slice(c);
                *w = <$word>::from_le_bytes(b);
            }
            let mut v = [0 as $word; 16];
            v[..8].copy_from_slice(h);
            v[8..].copy_from_slice(&$iv);
            v[12] ^= t as $word;
            v[13] ^= (t >> (8 * $wbytes)) as $word;
            if last {
                v[14] = !v[14];
            }
            let [r1, r2, r3, r4]: [u32; 4] = $rot;
            for round in 0..$rounds {
                let s = &SIGMA[round % 10];
                macro_rules! g {
                    ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
                        v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
                        v[$d] = (v[$d] ^ v[$a]).rotate_right(r1);
                        v[$c] = v[$c].wrapping_add(v[$d]);
                        v[$b] = (v[$b] ^ v[$c]).rotate_right(r2);
                        v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
                        v[$d] = (v[$d] ^ v[$a]).rotate_right(r3);
                        v[$c] = v[$c].wrapping_add(v[$d]);
                        v[$b] = (v[$b] ^ v[$c]).rotate_right(r4);
                    };
                }
                g!(0, 4, 8, 12, m[s[0]], m[s[1]]);
                g!(1, 5, 9, 13, m[s[2]], m[s[3]]);
                g!(2, 6, 10, 14, m[s[4]], m[s[5]]);
                g!(3, 7, 11, 15, m[s[6]], m[s[7]]);
                g!(0, 5, 10, 15, m[s[8]], m[s[9]]);
                g!(1, 6, 11, 12, m[s[10]], m[s[11]]);
                g!(2, 7, 8, 13, m[s[12]], m[s[13]]);
                g!(3, 4, 9, 14, m[s[14]], m[s[15]]);
            }
            for i in 0..8 {
                h[i] ^= v[i] ^ v[i + 8];
            }
            $zeroize(&mut m);
            $zeroize(&mut v);
        }

        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name<const NN: usize> {
            h: [$word; 8],
            buf: [u8; $bb],
            used: usize,
            /// Octets compressed so far, key block included.
            t: u128,
        }

        impl<const NN: usize> $name<NN> {
            const VALID: () = assert!(NN >= 1 && NN <= $max_nn, "BLAKE2 output length out of range");

            /// The initial state for an output of `NN` octets and a key of `kk` octets (the parameter block).
            #[allow(
                clippy::cast_possible_truncation,
                reason = "both are at most 64, checked by `VALID` and `new_keyed`"
            )]
            fn init(kk: usize) -> [$word; 8] {
                let () = Self::VALID;
                let mut h = $iv;
                h[0] ^= 0x0101_0000 ^ ((kk as $word) << 8) ^ (NN as $word);
                h
            }

            /// A keyed state, the MAC mode of RFC 7693: the key is zero-padded to a block and is the first one hashed.
            /// An empty key is the unkeyed hash.
            ///
            /// # Errors
            ///
            /// [`Error::Invalid`] for a key longer than the algorithm's limit (64 octets for BLAKE2b, 32 for BLAKE2s).
            pub fn new_keyed(key: &[u8]) -> Result<Self, Error> {
                if key.len() > $max_nn {
                    return Err(Error::Invalid("BLAKE2 key longer than the output limit"));
                }
                let mut s = Self::new();
                s.h = Self::init(key.len());
                if !key.is_empty() {
                    s.buf[..key.len()].copy_from_slice(key);
                    s.used = $bb;
                }
                Ok(s)
            }

            fn finish(&mut self) -> Digest {
                #[cfg(feature = "fips-mode")]
                crate::fips::forbid("FIPS mode: BLAKE2 is not an approved hash");
                self.t += self.used as u128;
                self.buf[self.used..].fill(0);
                // borrowed in place: a copy of the block would carry the key of a keyed state onto the stack
                $compress(&mut self.h, &self.buf, self.t, true);
                let mut out = [0u8; $max_nn];
                for (o, w) in out.chunks_exact_mut($wbytes).zip(self.h) {
                    o.copy_from_slice(&w.to_le_bytes());
                }
                let d = Digest::from_bytes(&out[..NN]);
                ct::zeroize(&mut out);
                self.reset();
                d
            }

            /// Wipe and put the unkeyed initial state back.
            fn reset(&mut self) {
                $zeroize(&mut self.h);
                ct::zeroize(&mut self.buf);
                self.h = Self::init(0);
                self.used = 0;
                self.t = 0;
            }
        }

        impl<const NN: usize> Hash for $name<NN> {
            const BLOCK_LEN: usize = $bb;
            const OUTPUT_LEN: usize = NN;
            const IDENTITY: HashIdentity = match Self::policy_id() {
                Some(id) => HashIdentity::Is(id),
                None => HashIdentity::Unlisted,
            };

            fn new() -> Self {
                Self {
                    h: Self::init(0),
                    buf: [0; $bb],
                    used: 0,
                    t: 0,
                }
            }

            fn update(&mut self, mut data: &[u8]) {
                while !data.is_empty() {
                    if self.used == $bb {
                        // more input follows, so this block is not the last one
                        self.t += $bb as u128;
                        $compress(&mut self.h, &self.buf, self.t, false);
                        self.used = 0;
                    }
                    let take = ($bb - self.used).min(data.len());
                    self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
                    self.used += take;
                    data = &data[take..];
                }
            }

            fn finalize(mut self) -> Digest {
                self.finish()
            }

            fn finalize_reset(&mut self) -> Digest {
                self.finish()
            }
        }

        impl<const NN: usize> Drop for $name<NN> {
            fn drop(&mut self) {
                $zeroize(&mut self.h);
                ct::zeroize(&mut self.buf);
            }
        }

        impl<const NN: usize> core::fmt::Debug for $name<NN> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }

        /// The digest of `data` with an output of `NN` octets and no key.
        #[must_use]
        pub fn $oneshot<const NN: usize>(data: &[u8]) -> Digest {
            let mut h = $name::<NN>::new();
            h.update(data);
            h.finalize()
        }
    };
}

blake2!(
    /// BLAKE2b with an output of `NN` octets (1 to 64): 64-bit words, 12 rounds, 128-octet blocks.
    Blake2b,
    u64,
    8,
    128,
    64,
    12,
    IV_B,
    [32, 24, 16, 63],
    compress_b,
    blake2b,
    ct::zeroize_u64
);
blake2!(
    /// BLAKE2s with an output of `NN` octets (1 to 32): 32-bit words, 10 rounds, 64-octet blocks.
    Blake2s,
    u32,
    4,
    64,
    32,
    10,
    IV_S,
    [16, 12, 8, 7],
    compress_s,
    blake2s,
    ct::zeroize_u32
);

impl Blake2b<64> {
    /// A BLAKE2b state whose parameter block says an output of `nn` octets (1 to 64) chosen at run time; the digest it
    /// finishes with has 64 octets, of which the first `nn` are the BLAKE2b-`8nn` value. Argon2's variable-length H'
    /// (RFC 9106 section 3.3) needs lengths that are not known when the code is compiled.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "nn is at most 64, checked by the caller and by the assert"
    )]
    pub(crate) fn new_with_runtime_output_len(nn: usize) -> Self {
        assert!((1..=64).contains(&nn), "BLAKE2b output length out of range");
        let mut s = Self::new();
        s.h = IV_B;
        s.h[0] ^= 0x0101_0000 ^ (nn as u64);
        s
    }
}

impl<const NN: usize> Blake2b<NN> {
    const fn policy_id() -> Option<HashId> {
        match NN {
            20 => Some(HashId::Blake2b160),
            32 => Some(HashId::Blake2b256),
            48 => Some(HashId::Blake2b384),
            64 => Some(HashId::Blake2b512),
            _ => None,
        }
    }
}

impl<const NN: usize> Blake2s<NN> {
    const fn policy_id() -> Option<HashId> {
        match NN {
            16 => Some(HashId::Blake2s128),
            20 => Some(HashId::Blake2s160),
            28 => Some(HashId::Blake2s224),
            32 => Some(HashId::Blake2s256),
            _ => None,
        }
    }
}

/// BLAKE2b-512, the `id-blake2b512` of RFC 7693 section 4.
pub type Blake2b512 = Blake2b<64>;
/// BLAKE2b-384.
pub type Blake2b384 = Blake2b<48>;
/// BLAKE2b-256.
pub type Blake2b256 = Blake2b<32>;
/// BLAKE2b-160.
pub type Blake2b160 = Blake2b<20>;
/// BLAKE2s-256.
pub type Blake2s256 = Blake2s<32>;
/// BLAKE2s-224.
pub type Blake2s224 = Blake2s<28>;
/// BLAKE2s-160.
pub type Blake2s160 = Blake2s<20>;
/// BLAKE2s-128.
pub type Blake2s128 = Blake2s<16>;

#[cfg(test)]
mod tests {
    use super::*;

    /// `finalize_reset` gives what `finalize` gives at lengths around the block boundary, and leaves the unkeyed fresh
    /// state: nothing in the buffer, the counter at 0.
    #[test]
    fn finalize_reset_wipes_the_hasher_in_place() {
        for len in [0usize, 1, 63, 64, 65, 127, 128, 129, 200, 256, 257] {
            let data: alloc::vec::Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0x9d).collect();
            let mut h = Blake2b::<64>::new_keyed(b"a key").unwrap();
            h.update(&data);
            let want = h.clone().finalize();
            assert_eq!(h.finalize_reset(), want, "{len}");
            assert!(
                h.buf == [0; 128] && h.used == 0 && h.t == 0 && h.h == Blake2b::<64>::init(0),
                "{len}: state"
            );
            assert_eq!(h.finalize_reset(), blake2b::<64>(b""), "{len}: reuse");
            let mut s = Blake2s::<32>::new_keyed(b"k").unwrap();
            s.update(&data);
            let want = s.clone().finalize();
            assert_eq!(s.finalize_reset(), want, "s {len}");
            assert!(
                s.buf == [0; 64] && s.used == 0 && s.t == 0 && s.h == Blake2s::<32>::init(0),
                "s {len}: state"
            );
        }
    }

    /// The parameter block of RFC 7693 section 2.5 is `0x0101kknn`.
    #[test]
    fn the_parameter_block_xors_into_the_first_word() {
        assert_eq!(Blake2b::<64>::init(0)[0], IV_B[0] ^ 0x0101_0040);
        assert_eq!(Blake2b::<32>::init(5)[0], IV_B[0] ^ 0x0101_0520);
        assert_eq!(Blake2s::<32>::init(0)[0], IV_S[0] ^ 0x0101_0020);
        assert_eq!(Blake2s::<16>::init(32)[0], IV_S[0] ^ 0x0101_2010);
    }
}

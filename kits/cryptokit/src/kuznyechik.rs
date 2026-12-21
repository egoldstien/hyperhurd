//! Kuznyechik, the 128-bit block cipher of GOST R 34.12-2015 with a 256-bit key (RFC 7801).
//!
//! It is the block cipher of the Russian GOST suites of TLS 1.3, IPsec and CMS. The type implements [`BlockCipher`], so
//! CBC, CTR, CMAC, CCM and GCM of this crate run over it, and MGM (`crate::mgm`) is its AEAD in those protocols. The key
//! is 32 octets; there is no other size. A deployment's refusal is `Alg::Kuznyechik` of [`crate::policy`].
//!
//! # Constant time
//!
//! The substitution Pi is a 256-entry table indexed by (data XOR round key) octets: every lookup scans the whole table and
//! selects by mask (`crate::sbox`), for Pi and for its inverse. The linear transformation L of RFC 7801 section 4.3 is
//! linear over GF(2), so it is applied as a 128x128 bit matrix: for each bit of the input, the matching column is XORed
//! in under a mask. The matrices are computed from the definition (`l` of section 4.2 and the field of section 3.2) by
//! `const fn` at compile time. Nothing is indexed by a secret. See `docs/notes/constant-time.md`.
//!
//! # FIPS mode
//!
//! Kuznyechik is not an approved algorithm: in the `fips-mode` feature the key is refused.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "the specifications' own names (L, R, K, S, x0..x15, a_1, a_0) and 8-, 16-, 32- and 64-bit word splits of the algorithms"
)]

use crate::{blockcipher::BlockCipher, ct, error::Error, sbox};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 16;

/// The key length in octets.
pub const KEY_LEN: usize = 32;

/// Pi' of RFC 7801 section 4.1.
const PI: [u8; 256] = [
    0xfc, 0xee, 0xdd, 0x11, 0xcf, 0x6e, 0x31, 0x16, 0xfb, 0xc4, 0xfa, 0xda, 0x23, 0xc5, 0x04, 0x4d,
    0xe9, 0x77, 0xf0, 0xdb, 0x93, 0x2e, 0x99, 0xba, 0x17, 0x36, 0xf1, 0xbb, 0x14, 0xcd, 0x5f, 0xc1,
    0xf9, 0x18, 0x65, 0x5a, 0xe2, 0x5c, 0xef, 0x21, 0x81, 0x1c, 0x3c, 0x42, 0x8b, 0x01, 0x8e, 0x4f,
    0x05, 0x84, 0x02, 0xae, 0xe3, 0x6a, 0x8f, 0xa0, 0x06, 0x0b, 0xed, 0x98, 0x7f, 0xd4, 0xd3, 0x1f,
    0xeb, 0x34, 0x2c, 0x51, 0xea, 0xc8, 0x48, 0xab, 0xf2, 0x2a, 0x68, 0xa2, 0xfd, 0x3a, 0xce, 0xcc,
    0xb5, 0x70, 0x0e, 0x56, 0x08, 0x0c, 0x76, 0x12, 0xbf, 0x72, 0x13, 0x47, 0x9c, 0xb7, 0x5d, 0x87,
    0x15, 0xa1, 0x96, 0x29, 0x10, 0x7b, 0x9a, 0xc7, 0xf3, 0x91, 0x78, 0x6f, 0x9d, 0x9e, 0xb2, 0xb1,
    0x32, 0x75, 0x19, 0x3d, 0xff, 0x35, 0x8a, 0x7e, 0x6d, 0x54, 0xc6, 0x80, 0xc3, 0xbd, 0x0d, 0x57,
    0xdf, 0xf5, 0x24, 0xa9, 0x3e, 0xa8, 0x43, 0xc9, 0xd7, 0x79, 0xd6, 0xf6, 0x7c, 0x22, 0xb9, 0x03,
    0xe0, 0x0f, 0xec, 0xde, 0x7a, 0x94, 0xb0, 0xbc, 0xdc, 0xe8, 0x28, 0x50, 0x4e, 0x33, 0x0a, 0x4a,
    0xa7, 0x97, 0x60, 0x73, 0x1e, 0x00, 0x62, 0x44, 0x1a, 0xb8, 0x38, 0x82, 0x64, 0x9f, 0x26, 0x41,
    0xad, 0x45, 0x46, 0x92, 0x27, 0x5e, 0x55, 0x2f, 0x8c, 0xa3, 0xa5, 0x7d, 0x69, 0xd5, 0x95, 0x3b,
    0x07, 0x58, 0xb3, 0x40, 0x86, 0xac, 0x1d, 0xf7, 0x30, 0x37, 0x6b, 0xe4, 0x88, 0xd9, 0xe7, 0x89,
    0xe1, 0x1b, 0x83, 0x49, 0x4c, 0x3f, 0xf8, 0xfe, 0x8d, 0x53, 0xaa, 0x90, 0xca, 0xd8, 0x85, 0x61,
    0x20, 0x71, 0x67, 0xa4, 0x2d, 0x2b, 0x09, 0x5b, 0xcb, 0x9b, 0x25, 0xd0, 0xbe, 0xe5, 0x6c, 0x52,
    0x59, 0xa6, 0x74, 0xd2, 0xe6, 0xf4, 0xb4, 0xc0, 0xd1, 0x66, 0xaf, 0xc2, 0x39, 0x4b, 0x63, 0xb6,
];

/// Pi^(-1)' of RFC 7801 section 4.1.
const PI_INV: [u8; 256] = [
    0xa5, 0x2d, 0x32, 0x8f, 0x0e, 0x30, 0x38, 0xc0, 0x54, 0xe6, 0x9e, 0x39, 0x55, 0x7e, 0x52, 0x91,
    0x64, 0x03, 0x57, 0x5a, 0x1c, 0x60, 0x07, 0x18, 0x21, 0x72, 0xa8, 0xd1, 0x29, 0xc6, 0xa4, 0x3f,
    0xe0, 0x27, 0x8d, 0x0c, 0x82, 0xea, 0xae, 0xb4, 0x9a, 0x63, 0x49, 0xe5, 0x42, 0xe4, 0x15, 0xb7,
    0xc8, 0x06, 0x70, 0x9d, 0x41, 0x75, 0x19, 0xc9, 0xaa, 0xfc, 0x4d, 0xbf, 0x2a, 0x73, 0x84, 0xd5,
    0xc3, 0xaf, 0x2b, 0x86, 0xa7, 0xb1, 0xb2, 0x5b, 0x46, 0xd3, 0x9f, 0xfd, 0xd4, 0x0f, 0x9c, 0x2f,
    0x9b, 0x43, 0xef, 0xd9, 0x79, 0xb6, 0x53, 0x7f, 0xc1, 0xf0, 0x23, 0xe7, 0x25, 0x5e, 0xb5, 0x1e,
    0xa2, 0xdf, 0xa6, 0xfe, 0xac, 0x22, 0xf9, 0xe2, 0x4a, 0xbc, 0x35, 0xca, 0xee, 0x78, 0x05, 0x6b,
    0x51, 0xe1, 0x59, 0xa3, 0xf2, 0x71, 0x56, 0x11, 0x6a, 0x89, 0x94, 0x65, 0x8c, 0xbb, 0x77, 0x3c,
    0x7b, 0x28, 0xab, 0xd2, 0x31, 0xde, 0xc4, 0x5f, 0xcc, 0xcf, 0x76, 0x2c, 0xb8, 0xd8, 0x2e, 0x36,
    0xdb, 0x69, 0xb3, 0x14, 0x95, 0xbe, 0x62, 0xa1, 0x3b, 0x16, 0x66, 0xe9, 0x5c, 0x6c, 0x6d, 0xad,
    0x37, 0x61, 0x4b, 0xb9, 0xe3, 0xba, 0xf1, 0xa0, 0x85, 0x83, 0xda, 0x47, 0xc5, 0xb0, 0x33, 0xfa,
    0x96, 0x6f, 0x6e, 0xc2, 0xf6, 0x50, 0xff, 0x5d, 0xa9, 0x8e, 0x17, 0x1b, 0x97, 0x7d, 0xec, 0x58,
    0xf7, 0x1f, 0xfb, 0x7c, 0x09, 0x0d, 0x7a, 0x67, 0x45, 0x87, 0xdc, 0xe8, 0x4f, 0x1d, 0x4e, 0x04,
    0xeb, 0xf8, 0xf3, 0x3e, 0x3d, 0xbd, 0x8a, 0x88, 0xdd, 0xcd, 0x0b, 0x13, 0x98, 0x02, 0x93, 0x80,
    0x90, 0xd0, 0x24, 0x34, 0xcb, 0xed, 0xf4, 0xce, 0x99, 0x10, 0x44, 0x40, 0x92, 0x3a, 0x01, 0x26,
    0x12, 0x1a, 0x48, 0x68, 0xf5, 0x81, 0x8b, 0xc7, 0xd6, 0x20, 0x0a, 0x08, 0x00, 0x4c, 0xd7, 0x74,
];

/// The coefficients of `l` (RFC 7801 section 4.2, with the correction of the verified erratum 6928: the second
/// coefficient, 32, multiplies `a_14`), for `a_15` first, which is the first octet of a block.
const LCOEF: [u8; 16] = [
    148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1,
];

/// Multiplication in `Q = GF(2)[x]/(x^8 + x^7 + x^6 + x + 1)` (RFC 7801 section 3.2), by shift and conditional XOR. Used
/// at compile time and, with a public multiplier, nowhere else.
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 == 1 {
            p ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            // x^8 = x^7 + x^6 + x + 1
            a ^= 0xC3;
        }
        b >>= 1;
        i += 1;
    }
    p
}

/// R of RFC 7801 section 4.3: `l(a_15..a_0) || a_15..a_1`, on octets with `a_15` first.
const fn r_step(a: [u8; 16]) -> [u8; 16] {
    let mut l = 0u8;
    let mut j = 0;
    while j < 16 {
        l ^= gmul(LCOEF[j], a[j]);
        j += 1;
    }
    let mut out = [0u8; 16];
    out[0] = l;
    let mut i = 1;
    while i < 16 {
        out[i] = a[i - 1];
        i += 1;
    }
    out
}

/// R^-1: `a_14..a_0 || l(a_14, ..., a_0, a_15)`.
const fn r_inv_step(a: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 15 {
        out[i] = a[i + 1];
        i += 1;
    }
    let mut l = 0u8;
    let mut j = 0;
    while j < 16 {
        l ^= gmul(LCOEF[j], a[(j + 1) % 16]);
        j += 1;
    }
    out[15] = l;
    out
}

/// The matrix of `L` (`inverse` false) or `L^-1`: column `8 * p + b` is the image of the block whose octet `p` is `1 << b`.
/// `L` is linear over the octets (every `l` is a combination with constants of `Q`), so the image of `c * e_p` is `c`
/// times the image of `e_p`; only 16 images are computed by iterating R or R^-1 sixteen times.
const fn matrix(inverse: bool) -> [u128; 128] {
    let mut m = [0u128; 128];
    let mut p = 0;
    while p < 16 {
        let mut e = [0u8; 16];
        e[p] = 1;
        let mut n = 0;
        while n < 16 {
            e = if inverse { r_inv_step(e) } else { r_step(e) };
            n += 1;
        }
        let mut b = 0;
        while b < 8 {
            let mut col = [0u8; 16];
            let mut k = 0;
            while k < 16 {
                col[k] = gmul(1 << b, e[k]);
                k += 1;
            }
            m[8 * p + b] = u128::from_be_bytes(col);
            b += 1;
        }
        p += 1;
    }
    m
}

static L_MATRIX: [u128; 128] = matrix(false);
static L_INV_MATRIX: [u128; 128] = matrix(true);

/// `m * x` over GF(2): the columns of the set bits of `x`, selected by mask.
fn apply(m: &[u128; 128], x: u128) -> u128 {
    let mut acc = 0u128;
    for (p, chunk) in m.chunks_exact(8).enumerate() {
        let byte = (x >> (8 * (15 - p))) as u8;
        for (b, col) in chunk.iter().enumerate() {
            acc ^= col & 0u128.wrapping_sub(u128::from((byte >> b) & 1));
        }
    }
    acc
}

/// The round constants `C_1..C_32 = L(Vec_128(i))` (RFC 7801 section 4.4).
const fn constants() -> [u128; 32] {
    let mut c = [0u128; 32];
    let mut i = 0;
    while i < 32 {
        let mut x = ((i + 1) as u128).to_be_bytes();
        let mut n = 0;
        while n < 16 {
            x = r_step(x);
            n += 1;
        }
        c[i] = u128::from_be_bytes(x);
        i += 1;
    }
    c
}

static C: [u128; 32] = constants();

/// S: Pi on every octet.
fn s(x: u128) -> u128 {
    let mut b = x.to_be_bytes();
    for v in &mut b {
        *v = sbox::lookup8(&PI, *v);
    }
    u128::from_be_bytes(b)
}

/// S^-1.
fn s_inv(x: u128) -> u128 {
    let mut b = x.to_be_bytes();
    for v in &mut b {
        *v = sbox::lookup8(&PI_INV, *v);
    }
    u128::from_be_bytes(b)
}

/// Kuznyechik with a key set.
pub struct Kuznyechik {
    /// `K_1..K_10`, each as two `u64` (high, low), boxed and wiped on drop.
    keys: ct::Secret<Box<[[u64; 2]; 10]>>,
}

impl core::fmt::Debug for Kuznyechik {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Kuznyechik{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str =
    "FIPS mode: Kuznyechik is not an approved algorithm (SP 800-131A Rev. 2)";

impl Kuznyechik {
    /// Sets the key from 32 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 32 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::Invalid("Kuznyechik key length"))?;
        let be = |b: &[u8]| {
            let mut x = [0u8; 16];
            x.copy_from_slice(b);
            u128::from_be_bytes(x)
        };
        let (mut a1, mut a0) = (be(&key[..16]), be(&key[16..]));
        let mut keys = ct::Secret::new(Box::new([[0u64; 2]; 10]));
        let put = |slot: &mut [u64; 2], v: u128| {
            *slot = [(v >> 64) as u64, v as u64];
        };
        put(&mut keys[0], a1);
        put(&mut keys[1], a0);
        for i in 0..4 {
            for r in 0..8 {
                // F[k](a1, a0) = (LSX[k](a1) ^ a0, a1)
                let t = apply(&L_MATRIX, s(a1 ^ C[8 * i + r])) ^ a0;
                a0 = a1;
                a1 = t;
            }
            put(&mut keys[2 * i + 2], a1);
            put(&mut keys[2 * i + 3], a0);
        }
        a1 = 0;
        a0 = 0;
        core::hint::black_box((&a1, &a0));
        Ok(Self { keys })
    }

    fn k(&self, i: usize) -> u128 {
        (u128::from(self.keys[i][0]) << 64) | u128::from(self.keys[i][1])
    }

    fn encrypt(&self, block: &mut [u8; 16]) {
        let mut x = u128::from_be_bytes(*block);
        for i in 0..9 {
            x = apply(&L_MATRIX, s(x ^ self.k(i)));
        }
        x ^= self.k(9);
        *block = x.to_be_bytes();
        x = 0;
        core::hint::black_box(&x);
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        let mut x = u128::from_be_bytes(*block) ^ self.k(9);
        for i in (0..9).rev() {
            x = s_inv(apply(&L_INV_MATRIX, x)) ^ self.k(i);
        }
        *block = x.to_be_bytes();
        x = 0;
        core::hint::black_box(&x);
    }

    /// `K_i` (1 to 10) for the tests that compare the key schedule with the RFC's table.
    #[cfg(test)]
    pub(crate) fn round_key(&self, i: usize) -> u128 {
        self.k(i - 1)
    }
}

impl Kuznyechik {
    /// [`Kuznyechik::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Kuznyechik`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Kuznyechik::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Kuznyechik)?;
        Self::new(key)
    }
}

impl BlockCipher for Kuznyechik {
    const BLOCK_LEN: usize = BLOCK_LEN;
    type Block = [u8; 16];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.encrypt(b);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.decrypt(b);
        }
    }

    fn mode_gate(&self, decrypt: bool) -> Result<(), Error> {
        let _ = decrypt;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x(s: &str) -> u128 {
        u128::from_str_radix(s, 16).unwrap()
    }

    /// RFC 7801 section 5.1, 5.2 and 5.3: S, R and L examples.
    #[test]
    fn s_r_and_l_examples() {
        assert_eq!(
            s(x("ffeeddccbbaa99881122334455667700")),
            x("b66cd8887d38e8d77765aeea0c9a7efc")
        );
        for (a, b) in [
            (
                "b66cd8887d38e8d77765aeea0c9a7efc",
                "559d8dd7bd06cbfe7e7b262523280d39",
            ),
            (
                "559d8dd7bd06cbfe7e7b262523280d39",
                "0c3322fed531e4630d80ef5c5a81c50b",
            ),
            (
                "0c3322fed531e4630d80ef5c5a81c50b",
                "23ae65633f842d29c5df529c13f5acda",
            ),
        ] {
            assert_eq!(s(x(a)), x(b));
            assert_eq!(s_inv(x(b)), x(a));
        }
        let r = |v: &str| u128::from_be_bytes(r_step(x(v).to_be_bytes()));
        assert_eq!(
            r("00000000000000000000000000000100"),
            x("94000000000000000000000000000001")
        );
        assert_eq!(
            r("94000000000000000000000000000001"),
            x("a5940000000000000000000000000000")
        );
        assert_eq!(
            r("a5940000000000000000000000000000"),
            x("64a59400000000000000000000000000")
        );
        assert_eq!(
            r("64a59400000000000000000000000000"),
            x("0d64a594000000000000000000000000")
        );
        let l = |v: &str| apply(&L_MATRIX, x(v));
        assert_eq!(
            l("64a59400000000000000000000000000"),
            x("d456584dd0e3e84cc3166e4b7fa2890d")
        );
        assert_eq!(
            l("d456584dd0e3e84cc3166e4b7fa2890d"),
            x("79d26221b87b584cd42fbc4ffea5de9a")
        );
        assert_eq!(
            l("79d26221b87b584cd42fbc4ffea5de9a"),
            x("0e93691a0cfc60408b7b68f66b513c13")
        );
        assert_eq!(
            l("0e93691a0cfc60408b7b68f66b513c13"),
            x("e6a8094fee0aa204fd97bcb0b44b8580")
        );
    }

    /// The matrix of L inverts the matrix of L^-1 and equals sixteen applications of R.
    #[test]
    fn l_matrices_invert_each_other() {
        for v in [1u128, 0xdead_beef_0123_4567_89ab_cdef_f00d_cafe, u128::MAX] {
            assert_eq!(apply(&L_INV_MATRIX, apply(&L_MATRIX, v)), v);
            let mut b = v.to_be_bytes();
            for _ in 0..16 {
                b = r_step(b);
            }
            assert_eq!(apply(&L_MATRIX, v), u128::from_be_bytes(b));
        }
    }

    /// RFC 7801 section 5.4: the round constants and the round keys.
    #[test]
    fn key_schedule_of_section_5_4() {
        assert_eq!(C[0], x("6ea276726c487ab85d27bd10dd849401"));
        assert_eq!(C[1], x("dc87ece4d890f4b3ba4eb92079cbeb02"));
        assert_eq!(C[7], x("f6593616e6055689adfba18027aa2a08"));
        let key: [u8; 32] = [
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];
        let k = Kuznyechik::new(&key).unwrap();
        let want = [
            "8899aabbccddeeff0011223344556677",
            "fedcba98765432100123456789abcdef",
            "db31485315694343228d6aef8cc78c44",
            "3d4553d8e9cfec6815ebadc40a9ffd04",
            "57646468c44a5e28d3e59246f429f1ac",
            "bd079435165c6432b532e82834da581b",
            "51e640757e8745de705727265a0098b1",
            "5a7925017b9fdd3ed72a91a22286f984",
            "bb44e25378c73123a5f32f73cdb6e517",
            "72e9dd7416bcf45b755dbaa88e4a4043",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(k.round_key(i + 1), x(w), "K_{}", i + 1);
        }
    }
}

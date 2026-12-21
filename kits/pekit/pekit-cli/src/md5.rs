//! A small MD5 (RFC 1321), only because some older Authenticode signatures name it (docs/sources.md A4, backward
//! compatibility). It is used to compare a digest with the one in a signature blob, never to vouch for anything: MD5 is
//! broken for collision resistance. Original code written from the RFC's step 4 tables.

/// T[1..=64], the integer part of 2^32 times abs(sin(i)), i in radians (RFC 1321 section 3.4).
const T: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// The shift amounts of the 64 operations (RFC 1321 section 3.4, rounds 1 to 4).
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// Incremental MD5.
pub struct Md5 {
    h: [u32; 4],
    buf: [u8; 64],
    fill: usize,
    total: u64,
}

impl Md5 {
    /// A fresh state.
    pub fn new() -> Self {
        Self {
            h: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buf: [0; 64],
            fill: 0,
            total: 0,
        }
    }

    fn block(&mut self, b: &[u8; 64]) {
        let mut x = [0u32; 16];
        for (w, c) in x.iter_mut().zip(b.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let [mut a, mut bb, mut c, mut d] = self.h;
        for i in 0..64 {
            let (f, k) = match i / 16 {
                0 => ((bb & c) | (!bb & d), i),
                1 => ((bb & d) | (c & !d), (5 * i + 1) % 16),
                2 => (bb ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (bb | !d), (7 * i) % 16),
            };
            let t = a.wrapping_add(f).wrapping_add(x[k]).wrapping_add(T[i]);
            a = d;
            d = c;
            c = bb;
            bb = bb.wrapping_add(t.rotate_left(S[i]));
        }
        for (h, v) in self.h.iter_mut().zip([a, bb, c, d]) {
            *h = h.wrapping_add(v);
        }
    }

    /// Feed bytes.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        while !data.is_empty() {
            let n = (64 - self.fill).min(data.len());
            self.buf[self.fill..self.fill + n].copy_from_slice(&data[..n]);
            self.fill += n;
            data = &data[n..];
            if self.fill == 64 {
                let b = self.buf;
                self.block(&b);
                self.fill = 0;
            }
        }
    }

    /// The 16-byte digest.
    pub fn finish(mut self) -> Vec<u8> {
        let bits = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.fill != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_le_bytes());
        self.h.iter().flat_map(|x| x.to_le_bytes()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::Md5;

    fn md5(data: &[u8]) -> String {
        let mut m = Md5::new();
        m.update(data);
        m.finish().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The test suite of RFC 1321 appendix A.5, read from the RFC through the primarysource corpus.
    #[test]
    fn rfc_1321_test_suite() {
        for (m, want) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(md5(m.as_bytes()), want, "{m:?}");
        }
    }

    /// Padding boundaries and a long input, expected values from Python hashlib (run once, 2026-12-19).
    #[test]
    fn matches_hashlib_around_the_padding_boundaries() {
        for (n, want) in [
            (55, "52c0e574e1198de5fe3f8f11440dcb1b"),
            (56, "46c9907fc908ee68b1e7b8e71286a518"),
            (63, "a62f6d59e837867693f042f5b8f5a236"),
            (64, "7160b8fb5e9e4023d549c3971fbaeead"),
            (65, "70bd662e7aefbda85a0f7244167b7897"),
            (1000, "10046f077f2082ac19676b8079f1cb1a"),
        ] {
            let data: Vec<u8> = (0..n)
                .map(|i: u32| u8::try_from((i * 7 + 3) % 256).unwrap())
                .collect();
            assert_eq!(md5(&data), want, "{n} bytes");
        }
        let mut m = Md5::new();
        for _ in 0..1000 {
            m.update(&[b'a'; 1000]);
        }
        let got: String = m.finish().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, "7707d6ae4e027c70eea2a935c2296f21");
    }
}

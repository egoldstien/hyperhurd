//! Test written against the one mutant of the hash and `ChaCha20`-`Poly1305` modules that the existing tests miss
//! and a test can kill (`cargo mutants`): `+=` to `-=` in the last carry of `Poly1305::finalize` (`h1 += c`).
//!
//! The arithmetic modulo `2^130 - 5` here is written from RFC 8439 section 2.5 and shares no code with the crate.

#![cfg(feature = "chacha")]

use cryptokit::chacha::poly1305;

/// Deterministic xorshift generator for inputs; not a random source.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next().to_le_bytes()[3])
    }
}

// ---------------------------------------------------------------- reference Poly1305 (RFC 8439 2.5)

/// A number below `2^131` as `hi * 2^128 + lo`; the derived order is the numeric one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct N {
    hi: u8,
    lo: u128,
}

/// `2^130 - 5`.
const P: N = N {
    hi: 3,
    lo: u128::MAX - 4,
};
const ZERO: N = N { hi: 0, lo: 0 };

fn sub(a: N, b: N) -> N {
    let (lo, borrow) = a.lo.overflowing_sub(b.lo);
    N {
        hi: a.hi - b.hi - u8::from(borrow),
        lo,
    }
}

fn add_mod(a: N, b: N) -> N {
    let (lo, carry) = a.lo.overflowing_add(b.lo);
    let s = N {
        hi: a.hi + b.hi + u8::from(carry),
        lo,
    };
    if s >= P { sub(s, P) } else { s }
}

fn bit(a: N, i: u32) -> bool {
    if i < 128 {
        (a.lo >> i) & 1 == 1
    } else {
        (a.hi >> (i - 128)) & 1 == 1
    }
}

fn mul_mod(a: N, b: N) -> N {
    (0..130).rev().fold(ZERO, |acc, i| {
        let acc = add_mod(acc, acc);
        if bit(b, i) { add_mod(acc, a) } else { acc }
    })
}

/// `a^(P - 2)`, the inverse of a non-zero `a`.
fn inverse(a: N) -> N {
    let e = sub(P, N { hi: 0, lo: 2 });
    (0..130).rev().fold(N { hi: 0, lo: 1 }, |acc, i| {
        let acc = mul_mod(acc, acc);
        if bit(e, i) { mul_mod(acc, a) } else { acc }
    })
}

fn clamped_r(key: &[u8; 32]) -> N {
    let lo = u128::from_le_bytes(key[..16].try_into().unwrap());
    N {
        hi: 0,
        lo: lo & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff,
    }
}

fn s_of(key: &[u8; 32]) -> u128 {
    u128::from_le_bytes(key[16..].try_into().unwrap())
}

fn block_number(c: &[u8]) -> N {
    let mut b = [0u8; 17];
    b[..c.len()].copy_from_slice(c);
    b[c.len()] = 1;
    N {
        hi: b[16],
        lo: u128::from_le_bytes(b[..16].try_into().unwrap()),
    }
}

/// Messages solved so that the accumulator ends at a chosen value just above zero, that is, just above the prime
/// before the final reduction, where random messages do not arrive. The tag is then that value plus `s`. Values just
/// above a multiple of `2^26` make the last carry of `finalize` go from the first limb into the second: kills
/// `replace += with -= in Poly1305::finalize`.
#[test]
fn poly1305_accumulator_just_above_the_prime() {
    let mut g = Gen(0x0123_4567_89ab_cdef);
    for round in 0..40 {
        let mut key: [u8; 32] = g.bytes();
        if round % 2 == 0 {
            key[..16].fill(0xff);
            key[0] = g.next().to_le_bytes()[0];
        }
        let r = clamped_r(&key);
        let inv = inverse(r);
        let first: [u8; 16] = g.bytes();
        let after_first = mul_mod(block_number(&first), r);
        let mut done = 0;
        let mut tries: u64 = 0;
        while done < 40 {
            let x = u128::from(match tries % 4 {
                0 => tries / 4 % 48,
                1 => g.next() % (1 << 16),
                // Just above a multiple of `2^26`: the last carry of `finalize` goes from the first limb
                // to the second.
                2 => ((1 + g.next() % 8) << 26) + g.next() % 5,
                _ => g.next() % (1 << 29),
            });
            tries += 1;
            let want = x.wrapping_add(s_of(&key)).to_le_bytes();
            let target = mul_mod(N { hi: 0, lo: x }, inv);
            // One block: (m * r) = x.
            if target.hi == 1 {
                let msg = target.lo.to_le_bytes();
                assert_eq!(poly1305(&key, &msg), want, "one block, x = {x}");
                done += 1;
            }
            // Two blocks: ((first * r) + m) * r = x.
            let second = add_mod(target, sub(P, after_first));
            if second.hi == 1 {
                let mut msg = first.to_vec();
                msg.extend_from_slice(&second.lo.to_le_bytes());
                assert_eq!(poly1305(&key, &msg), want, "two blocks, x = {x}");
                done += 1;
            }
        }
    }
}

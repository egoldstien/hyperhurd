//! The shared harness of the `tests/fuzz_*.rs` targets: a deterministic generator, the mutators and the guards.
//!
//! No dependency and no `unsafe`. Every sweep starts from a fixed seed, so a failure replays; the case counts are tuned
//! so that each target runs in under about 20 s in the test profile. `CRYPTOKIT_FUZZ_ITERS=<k>` multiplies every
//! count by `k` (a long soak: `CRYPTOKIT_FUZZ_ITERS=200 cargo test --release --all-features --test fuzz_aead`), and
//! `CRYPTOKIT_FUZZ_SEED=<n>` xors a different seed into every generator.
//!
//! What a guard can and cannot see: a panic is caught and named; a call that runs longer than the limit fails the test
//! (a hostile cost parameter that "only" takes hours is a hang). An allocation of an attacker-chosen size cannot be
//! counted here because a counting allocator needs `unsafe`; the sweeps feed huge declared lengths and the target
//! aborts or crawls if the API allocates them, and `docs/notes/fuzz-round10.md` records the source audit of the
//! `with_capacity` and `vec![_; n]` sites that take a length from input.
#![allow(
    dead_code,
    unused_imports,
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::useless_vec,
    clippy::while_let_loop,
    clippy::manual_flatten,
    clippy::redundant_slicing,
    clippy::overly_complex_bool_expr,
    clippy::nonminimal_bool,
    unknown_lints
)]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

/// xorshift64* (Vigna): small, fast, fixed sequence per seed. Not for keys.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        let salt = std::env::var("CRYPTOKIT_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let mut r = Self((seed ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1);
        // the first outputs of a small seed are poor
        for _ in 0..8 {
            r.u64();
        }
        r
    }

    pub fn u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform enough in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        (self.u64() % n as u64) as usize
    }

    /// In `lo..=hi`.
    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    pub fn byte(&mut self) -> u8 {
        (self.u64() >> 32) as u8
    }

    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }

    /// Random bytes of a length picked by [`pick_len`].
    pub fn blob(&mut self, block: usize, max: usize) -> Vec<u8> {
        let n = pick_len(self, block, max);
        self.bytes(n)
    }

    /// Random bytes of a length below `n`.
    pub fn vec_below(&mut self, n: usize) -> Vec<u8> {
        let l = self.below(n);
        self.bytes(l)
    }

    /// Random bytes of a length in `lo..=hi`.
    pub fn vec_range(&mut self, lo: usize, hi: usize) -> Vec<u8> {
        let l = self.range(lo, hi);
        self.bytes(l)
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.fill(&mut a);
        a
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    /// Bytes that favour the values parsers trip on: runs of 0x00 and 0xff, small numbers, DER tags.
    pub fn nasty_bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = self.bytes(n);
        match self.below(6) {
            0 => v.iter_mut().for_each(|b| *b = 0),
            1 => v.iter_mut().for_each(|b| *b = 0xff),
            2 => v.iter_mut().for_each(|b| *b &= 0x03),
            3 => {
                for b in v.iter_mut() {
                    if self.chance(3) {
                        *b = *self.pick(&[0x00, 0x01, 0x02, 0x30, 0x80, 0x81, 0x82, 0x84, 0xff]);
                    }
                }
            }
            _ => {}
        }
        v
    }
}

/// The multiplier of `CRYPTOKIT_FUZZ_ITERS` (1 when unset or unparsable).
pub fn scale() -> usize {
    std::env::var("CRYPTOKIT_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&k| k >= 1)
        .unwrap_or(1)
}

/// `base` cases, times the soak multiplier.
pub fn iters(base: usize) -> usize {
    base.saturating_mul(scale())
}

/// One mutation of `v` that is certainly different from `v`: a bit flip, a byte replaced, a truncation, an extension,
/// a deleted or an inserted byte.
pub fn mutate(rng: &mut Rng, v: &[u8]) -> Vec<u8> {
    for _ in 0..64 {
        let mut m = v.to_vec();
        match rng.below(7) {
            0 if !m.is_empty() => {
                let i = rng.below(m.len());
                m[i] ^= 1 << rng.below(8);
            }
            1 if !m.is_empty() => {
                let i = rng.below(m.len());
                m[i] = rng.byte();
            }
            2 if !m.is_empty() => {
                let n = rng.below(m.len());
                m.truncate(n);
            }
            3 => {
                let extra = rng.range(1, 17);
                m.extend(rng.bytes(extra));
            }
            4 if !m.is_empty() => {
                let i = rng.below(m.len());
                m.remove(i);
            }
            5 => {
                let i = rng.below(m.len() + 1);
                m.insert(i, rng.byte());
            }
            6 if !m.is_empty() => {
                let i = rng.below(m.len());
                m[i] = 0;
            }
            _ => continue,
        }
        if m != v {
            return m;
        }
    }
    let mut m = v.to_vec();
    m.push(0);
    m
}

/// A mutation that keeps the length: one bit flipped (empty input has none).
pub fn flip_bit(rng: &mut Rng, v: &[u8]) -> Option<Vec<u8>> {
    if v.is_empty() {
        return None;
    }
    let mut m = v.to_vec();
    let i = rng.below(m.len());
    m[i] ^= 1 << rng.below(8);
    Some(m)
}

/// Lengths at the edges of a `block`-byte block and of the powers of two, up to `max`.
pub fn boundary_lens(block: usize, max: usize) -> Vec<usize> {
    let mut v = vec![0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65];
    for k in 1..=4 {
        v.extend([k * block - 1, k * block, k * block + 1]);
    }
    let mut p = 128;
    while p <= max {
        v.extend([p - 1, p, p + 1]);
        p *= 2;
    }
    v.retain(|&l| l <= max);
    v.sort_unstable();
    v.dedup();
    v
}

/// A length for a message: half the time a boundary, else uniform up to `max`.
pub fn pick_len(rng: &mut Rng, block: usize, max: usize) -> usize {
    if rng.chance(2) {
        *rng.pick(&boundary_lens(block, max))
    } else {
        rng.below(max + 1)
    }
}

/// The longest any single call in a sweep may take. Hostile cost parameters that "only" run for minutes are a hang.
pub const CALL_LIMIT: Duration = Duration::from_secs(20);

/// Runs `f`, turns a panic into a failure that names `label`, and fails a call that exceeded [`CALL_LIMIT`].
pub fn guard<R>(label: &str, f: impl FnOnce() -> R) -> R {
    guard_within(label, CALL_LIMIT, f)
}

pub fn guard_within<R>(label: &str, limit: Duration, f: impl FnOnce() -> R) -> R {
    let t = Instant::now();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => {
            let e = t.elapsed();
            assert!(e < limit, "{label}: took {e:?}, limit {limit:?}");
            r
        }
        Err(_) => panic!("{label}: panicked (see the message above)"),
    }
}

/// Hex of the first `n` bytes, for a failure message that replays the case.
pub fn hex(v: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(v.len() * 2);
    for b in v.iter().take(96) {
        write!(s, "{b:02x}").unwrap();
    }
    if v.len() > 96 {
        s.push_str("...");
    }
    s
}

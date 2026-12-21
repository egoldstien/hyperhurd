//! A std-only benchmark harness: throughput of every hash, XOF, MAC, AEAD, cipher mode and KDF, and operations per second
//! of every public-key operation. Nothing here is a test: the targets are `#[ignore]` and print a table.
//!
//! ```text
//! cargo test --release --all-features --test bench_all -- --ignored --nocapture
//! ```
//!
//! * `bench_symmetric` - MB/s at 16 B, 1 KiB and 64 KiB (best of three batches, one cell takes `BENCH_SECS`, default 0.15 s).
//! * `bench_public_key` - operations per second and milliseconds per operation.
//! * `bench_scaling` - the time of one operation at n, 2n, 4n and 8n: a ratio near 2 per doubling is linear, near 4 is
//!   quadratic.
//!
//! `BENCH_FILTER=aes,sha` runs only the rows whose name contains one of those (case-insensitive) substrings; `BENCH_SECS`
//! changes the length of a cell, `BENCH_SAMPLES=n` the number of timed calls of the operations that are timed one by one
//! (key generation, the slow KDFs). A row that prints `-` could not run at that size (a KDF with a limit on its output). Every
//! row is also printed as a `TSV` line for `docs/notes/performance.md` to be rebuilt from.
//!
//! The random source below is a SplitMix64 stream: it is **not** a source of randomness, it makes the keys the same on
//! every run so that two runs measure the same work. The numbers are of this crate built with `unsafe` forbidden, no
//! assembly and no SIMD, with a constant-time bitsliced AES and DES by design; they say what a build costs, not what a
//! primitive can be made to cost.
#![allow(
    unused_imports,
    unused_macros,
    unused_variables,
    unused_mut,
    dead_code,
    clippy::pedantic,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::cast_precision_loss,
    clippy::needless_pass_by_value,
    clippy::unwrap_used,
    reason = "a benchmark: each section is built from the features that are on"
)]

use std::hint::black_box;
use std::time::{Duration, Instant};

const SIZES: [usize; 3] = [16, 1024, 65536];

/// SplitMix64: a repeatable byte stream, not a random source.
struct Det(u64);

impl Det {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill_bytes(&mut v);
        v
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for c in out.chunks_mut(8) {
            let w = self.next().to_le_bytes();
            c.copy_from_slice(&w[..c.len()]);
        }
    }
}

#[cfg(any(
    feature = "rsa",
    feature = "mlkem",
    feature = "hybrid",
    feature = "composite",
    feature = "ffdh",
    feature = "bignum"
))]
impl cryptokit::random::Random for Det {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), cryptokit::random::RandomError> {
        self.fill_bytes(out);
        Ok(())
    }
}

struct Bench {
    filters: Vec<String>,
    secs: f64,
    out: Vec<String>,
}

fn fmt_rate(mbps: f64) -> String {
    if mbps >= 100.0 {
        format!("{mbps:.0}")
    } else if mbps >= 10.0 {
        format!("{mbps:.1}")
    } else {
        format!("{mbps:.2}")
    }
}

fn fmt_ops(per_sec: f64) -> String {
    if per_sec >= 1000.0 {
        format!("{per_sec:.0}")
    } else if per_sec >= 10.0 {
        format!("{per_sec:.1}")
    } else {
        format!("{per_sec:.3}")
    }
}

fn fmt_time(secs: f64) -> String {
    if secs < 1e-3 {
        format!("{:.1} us", secs * 1e6)
    } else if secs < 1.0 {
        format!("{:.2} ms", secs * 1e3)
    } else {
        format!("{secs:.2} s")
    }
}

impl Bench {
    fn new() -> Self {
        let filters = std::env::var("BENCH_FILTER")
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(str::to_lowercase)
                    .collect()
            })
            .unwrap_or_default();
        let secs = std::env::var("BENCH_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.15);
        Self {
            filters,
            secs,
            out: vec![],
        }
    }

    fn want(&self, name: &str) -> bool {
        self.filters.is_empty() || {
            let n = name.to_lowercase();
            self.filters.iter().any(|f| n.contains(f.as_str()))
        }
    }

    /// Seconds per call of `f`, the best of three batches of about `secs / 3` each, at least one call per batch. A call
    /// that alone takes longer than a batch is timed once.
    fn per_call(&self, f: &mut dyn FnMut() -> bool) -> Option<f64> {
        let t0 = Instant::now();
        if !f() {
            return None;
        }
        let first = t0.elapsed().as_secs_f64();
        let batch = self.secs / 3.0;
        if first >= batch {
            return Some(first);
        }
        let mut n = ((batch / first.max(1e-9)) as u64).clamp(1, 1 << 26);
        let mut best = first;
        for _ in 0..3 {
            let t = Instant::now();
            for _ in 0..n {
                black_box(f());
            }
            let d = t.elapsed().as_secs_f64() / n as f64;
            if d < best {
                best = d;
            }
            // re-aim the next batch at the measured speed
            n = ((batch / d.max(1e-9)) as u64).clamp(1, 1 << 26);
        }
        Some(best)
    }

    /// Throughput of `f` over a buffer of 16 B, 1 KiB and 64 KiB; `f` returns false when it cannot run at that size.
    fn tp_try(&mut self, name: &str, mut f: impl FnMut(&mut [u8]) -> bool) {
        if !self.want(name) {
            return;
        }
        let mut cells = vec![];
        for &n in &SIZES {
            let mut buf: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let r = self.per_call(&mut || f(&mut buf));
            cells.push(r.map(|s| n as f64 / s / 1e6));
        }
        let cell = |c: &Option<f64>| c.map_or("-".to_string(), fmt_rate);
        let line = format!(
            "{name:<34} {:>10} {:>10} {:>10}",
            cell(&cells[0]),
            cell(&cells[1]),
            cell(&cells[2])
        );
        println!("{line}");
        self.out.push(format!(
            "TSV\ttp\t{name}\t{}\t{}\t{}",
            cell(&cells[0]),
            cell(&cells[1]),
            cell(&cells[2])
        ));
    }

    fn tp(&mut self, name: &str, mut f: impl FnMut(&mut [u8])) {
        self.tp_try(name, |b| {
            f(b);
            true
        });
    }

    /// Operations per second of `f` (false: it could not run).
    fn ops_try(&mut self, name: &str, mut f: impl FnMut() -> bool) {
        if !self.want(name) {
            return;
        }
        match self.per_call(&mut f) {
            Some(s) => {
                println!(
                    "{name:<44} {:>12} ops/s {:>12}",
                    fmt_ops(1.0 / s),
                    fmt_time(s)
                );
                self.out
                    .push(format!("TSV\tops\t{name}\t{}\t{:.9}", fmt_ops(1.0 / s), s));
            }
            None => println!("{name:<44} (failed)"),
        }
    }

    fn ops(&mut self, name: &str, mut f: impl FnMut()) {
        self.ops_try(name, || {
            f();
            true
        });
    }

    /// Operations whose single call is slow or varies (key generation): `samples` timed calls, each given its index.
    /// Prints the median and the range.
    fn once(&mut self, name: &str, samples: usize, mut f: impl FnMut(usize)) {
        if !self.want(name) {
            return;
        }
        let samples = std::env::var("BENCH_SAMPLES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(samples);
        let mut t: Vec<f64> = (0..samples)
            .map(|i| {
                let s = Instant::now();
                f(i);
                s.elapsed().as_secs_f64()
            })
            .collect();
        t.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let med = t[t.len() / 2];
        println!(
            "{name:<44} {:>12} ops/s {:>12}   (n={samples}, min {}, max {})",
            fmt_ops(1.0 / med),
            fmt_time(med),
            fmt_time(t[0]),
            fmt_time(*t.last().unwrap())
        );
        self.out.push(format!(
            "TSV\tops\t{name}\t{}\t{:.9}\tn={samples}",
            fmt_ops(1.0 / med),
            med
        ));
    }

    /// The time of `f(n)` at `base`, `2 base`, `4 base` and `8 base`, with the ratio of each to the one before and the
    /// exponent `log2(t(8 base) / t(base)) / 3`: about 1 is linear, about 2 quadratic, about 3 cubic. With `samples` above
    /// zero each size is timed that many times (a randomized operation such as key generation) and the median is used.
    fn scale(&mut self, name: &str, base: usize, samples: usize, mut f: impl FnMut(usize) -> bool) {
        if !self.want(name) {
            return;
        }
        let mut t = [0f64; 4];
        for (i, slot) in t.iter_mut().enumerate() {
            let n = base << i;
            if samples == 0 {
                match self.per_call(&mut || f(n)) {
                    Some(s) => *slot = s,
                    None => {
                        println!("{name:<40} (failed at {n})");
                        return;
                    }
                }
            } else {
                let mut v: Vec<f64> = (0..samples)
                    .map(|k| {
                        let s = Instant::now();
                        let _ = k;
                        f(n);
                        s.elapsed().as_secs_f64()
                    })
                    .collect();
                v.sort_by(|a, b| a.partial_cmp(b).unwrap());
                *slot = v[v.len() / 2];
            }
        }
        let expo = (t[3] / t[0]).log2() / 3.0;
        println!(
            "{name:<40} n={base:<7} {:>10} {:>10} {:>10} {:>10}   x{:.2} x{:.2} x{:.2}   exp {:.2}",
            fmt_time(t[0]),
            fmt_time(t[1]),
            fmt_time(t[2]),
            fmt_time(t[3]),
            t[1] / t[0],
            t[2] / t[1],
            t[3] / t[2],
            expo
        );
        self.out.push(format!(
            "TSV\tscale\t{name}\t{base}\t{:.9}\t{:.9}\t{:.9}\t{:.9}\t{expo:.2}",
            t[0], t[1], t[2], t[3]
        ));
    }

    fn head(&self, title: &str) {
        println!("\n== {title}");
    }

    fn finish(&self) {
        println!();
        for l in &self.out {
            println!("{l}");
        }
    }
}

// ------------------------------------------------------------------------------------------------ helpers

#[allow(dead_code)]
fn hash_row<H: cryptokit::hash::Hash>(b: &mut Bench, name: &str) {
    b.tp(name, |buf| {
        black_box(H::digest(buf));
    });
}

#[cfg(feature = "hmac")]
fn hmac_row<H: cryptokit::hash::Hash>(b: &mut Bench, name: &str) {
    let key = [0x0bu8; 32];
    b.tp(name, |buf| {
        black_box(cryptokit::hmac::Hmac::<H>::mac(&key, buf));
    });
}

fn aead_rows<A: cryptokit::aead::Aead>(b: &mut Bench, name: &str, a: &A) {
    use cryptokit::aead::Aead;
    let nonce = vec![0x42u8; a.nonce_len()];
    let tl = a.tag_len();
    if b.want(&format!("{name} seal")) {
        let mut tag = vec![0u8; tl];
        b.tp_try(&format!("{name} seal"), |buf| {
            a.seal_detached(&nonce, b"", buf, &mut tag).is_ok()
        });
    }
    if b.want(&format!("{name} open")) {
        // `open` decrypts in place, so each call starts from a copy of the ciphertext; the copy is in the time
        let mut cache: Vec<(usize, Vec<u8>, Vec<u8>)> = vec![];
        b.tp_try(&format!("{name} open"), |buf| {
            let n = buf.len();
            if !cache.iter().any(|c| c.0 == n) {
                let mut ct: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
                let mut tag = vec![0u8; tl];
                if a.seal_detached(&nonce, b"", &mut ct, &mut tag).is_err() {
                    return false;
                }
                cache.push((n, ct, tag));
            }
            let (_, ct, tag) = cache.iter().find(|c| c.0 == n).unwrap();
            buf.copy_from_slice(ct);
            a.open_detached(&nonce, b"", buf, tag).is_ok()
        });
    }
}

/// ECB, CBC and CTR over any block cipher; `full` adds the other modes of SP 800-38A and CTS.
#[cfg(any(
    feature = "aes",
    feature = "des",
    feature = "camellia",
    feature = "aria",
    feature = "seed",
    feature = "rc2",
    feature = "cast128",
    feature = "rc5",
    feature = "kuznyechik",
    feature = "magma"
))]
fn mode_rows<C: cryptokit::blockcipher::BlockCipher>(b: &mut Bench, name: &str, c: &C, full: bool)
where
    C::Block: Default + Copy,
{
    use cryptokit::blockcipher::BlockCipher;
    let iv = C::Block::default();
    #[cfg(feature = "ecb")]
    if full {
        b.tp(&format!("{name}-ECB enc"), |buf| {
            cryptokit::ecb::encrypt_in_place(c, buf).unwrap();
        });
        b.tp(&format!("{name}-ECB dec"), |buf| {
            cryptokit::ecb::decrypt_in_place(c, buf).unwrap();
        });
    }
    b.tp(&format!("{name}-CBC enc"), |buf| {
        cryptokit::cbc::encrypt_in_place(c, &iv, buf).unwrap();
    });
    b.tp(&format!("{name}-CBC dec"), |buf| {
        cryptokit::cbc::decrypt_in_place(c, &iv, buf).unwrap();
    });
    #[cfg(feature = "ctr")]
    b.tp(&format!("{name}-CTR"), |buf| {
        cryptokit::ctr::apply_in_place(c, &iv, 32, buf).unwrap();
    });
    if full {
        #[cfg(feature = "cfb")]
        b.tp(&format!("{name}-CFB128 enc"), |buf| {
            cryptokit::cfb::encrypt_in_place(c, &iv, buf, cryptokit::cfb::Segment::Block).unwrap();
        });
        #[cfg(feature = "cfb")]
        b.tp(&format!("{name}-CFB128 dec"), |buf| {
            cryptokit::cfb::decrypt_in_place(c, &iv, buf, cryptokit::cfb::Segment::Block).unwrap();
        });
        #[cfg(feature = "ofb")]
        b.tp(&format!("{name}-OFB"), |buf| {
            cryptokit::ofb::apply_in_place(c, &iv, buf).unwrap();
        });
        #[cfg(feature = "cts")]
        b.tp(&format!("{name}-CBC-CS3 enc"), |buf| {
            cryptokit::cts::encrypt_in_place(c, &iv, cryptokit::cts::Variant::Cs3, buf).unwrap();
        });
    }
}

// ------------------------------------------------------------------------------------------------ symmetric

#[test]
#[ignore = "benchmark: cargo test --release --all-features --test bench_all -- --ignored --nocapture"]
#[cfg_attr(miri, ignore = "benchmark")]
fn bench_symmetric() {
    let mut b = Bench::new();
    println!(
        "{:<34} {:>10} {:>10} {:>10}   (MB/s)",
        "primitive", "16 B", "1 KiB", "64 KiB"
    );

    b.head("hashes");
    #[cfg(feature = "md2")]
    hash_row::<cryptokit::md2::Md2>(&mut b, "MD2");
    #[cfg(feature = "md4")]
    hash_row::<cryptokit::md4::Md4>(&mut b, "MD4");
    #[cfg(feature = "md5")]
    hash_row::<cryptokit::md5::Md5>(&mut b, "MD5");
    #[cfg(feature = "sha1")]
    hash_row::<cryptokit::sha1::Sha1>(&mut b, "SHA-1");
    #[cfg(feature = "sha2")]
    {
        use cryptokit::sha2::*;
        hash_row::<Sha224>(&mut b, "SHA-224");
        hash_row::<Sha256>(&mut b, "SHA-256");
        hash_row::<Sha384>(&mut b, "SHA-384");
        hash_row::<Sha512>(&mut b, "SHA-512");
        hash_row::<Sha512_224>(&mut b, "SHA-512/224");
        hash_row::<Sha512_256>(&mut b, "SHA-512/256");
        b.tp("SHA-512/t (t=200)", |buf| {
            black_box(sha512_t(200, buf).unwrap());
        });
    }
    #[cfg(feature = "sha3")]
    {
        use cryptokit::sha3::*;
        hash_row::<Sha3_224>(&mut b, "SHA3-224");
        hash_row::<Sha3_256>(&mut b, "SHA3-256");
        hash_row::<Sha3_384>(&mut b, "SHA3-384");
        hash_row::<Sha3_512>(&mut b, "SHA3-512");
        b.tp("SHAKE128 (32 B out)", |buf| {
            let mut o = [0u8; 32];
            shake128(buf, &mut o);
            black_box(o);
        });
        b.tp("SHAKE256 (32 B out)", |buf| {
            let mut o = [0u8; 32];
            shake256(buf, &mut o);
            black_box(o);
        });
        // squeezing: the buffer is the output
        b.tp("SHAKE128 squeeze (out = size)", |buf| {
            shake128(b"seed", buf);
        });
        b.tp("SHAKE256 squeeze (out = size)", |buf| {
            shake256(b"seed", buf);
        });
    }
    #[cfg(feature = "cshake")]
    {
        use cryptokit::cshake::*;
        b.tp("cSHAKE128", |buf| {
            let mut o = [0u8; 32];
            cshake128(buf, b"N", b"S", &mut o);
            black_box(o);
        });
        b.tp("cSHAKE256", |buf| {
            let mut o = [0u8; 32];
            cshake256(buf, b"N", b"S", &mut o);
            black_box(o);
        });
        b.tp("TupleHash128 (1 element)", |buf| {
            let mut o = [0u8; 32];
            tuple_hash128(&[buf], b"S", &mut o);
            black_box(o);
        });
    }
    #[cfg(feature = "blake2")]
    {
        use cryptokit::blake2::*;
        hash_row::<Blake2b512>(&mut b, "BLAKE2b-512");
        hash_row::<Blake2b256>(&mut b, "BLAKE2b-256");
        hash_row::<Blake2s256>(&mut b, "BLAKE2s-256");
        hash_row::<Blake2s128>(&mut b, "BLAKE2s-128");
    }
    #[cfg(feature = "blake3")]
    {
        b.tp("BLAKE3", |buf| {
            black_box(cryptokit::blake3::Blake3::hash(buf));
        });
        b.tp("BLAKE3 keyed", |buf| {
            black_box(cryptokit::blake3::Blake3::keyed_hash(&[7u8; 32], buf));
        });
        b.tp("BLAKE3 XOF (out = size)", |buf| {
            let mut h = cryptokit::blake3::Blake3::new();
            h.update(b"seed");
            h.finalize_xof().fill(buf);
        });
    }
    #[cfg(feature = "streebog")]
    {
        hash_row::<cryptokit::streebog::Streebog256>(&mut b, "Streebog-256");
        hash_row::<cryptokit::streebog::Streebog512>(&mut b, "Streebog-512");
    }
    #[cfg(feature = "gost341194")]
    {
        hash_row::<cryptokit::gost341194::Gost341194CryptoPro>(
            &mut b,
            "GOST R 34.11-94 (CryptoPro)",
        );
    }
    #[cfg(feature = "ascon")]
    {
        b.tp("Ascon-Hash256", |buf| {
            black_box(cryptokit::ascon::AsconHash256::digest(buf));
        });
        b.tp("Ascon-XOF128 (32 B out)", |buf| {
            let mut o = [0u8; 32];
            cryptokit::ascon::AsconXof128::xof(buf, &mut o);
            black_box(o);
        });
        b.tp("Ascon-CXOF128 (32 B out)", |buf| {
            let mut o = [0u8; 32];
            cryptokit::ascon::AsconCxof128::xof(buf, b"S", &mut o).unwrap();
            black_box(o);
        });
    }
    #[cfg(feature = "crc32")]
    b.tp("CRC-32", |buf| {
        black_box(cryptokit::crc32::crc32(buf));
    });

    b.head("MACs");
    #[cfg(feature = "hmac")]
    {
        #[cfg(feature = "md5")]
        hmac_row::<cryptokit::md5::Md5>(&mut b, "HMAC-MD5");
        #[cfg(feature = "sha1")]
        hmac_row::<cryptokit::sha1::Sha1>(&mut b, "HMAC-SHA-1");
        #[cfg(feature = "sha2")]
        {
            hmac_row::<cryptokit::sha2::Sha256>(&mut b, "HMAC-SHA-256");
            hmac_row::<cryptokit::sha2::Sha384>(&mut b, "HMAC-SHA-384");
            hmac_row::<cryptokit::sha2::Sha512>(&mut b, "HMAC-SHA-512");
        }
        #[cfg(feature = "sha3")]
        hmac_row::<cryptokit::sha3::Sha3_256>(&mut b, "HMAC-SHA3-256");
        #[cfg(feature = "blake2")]
        hmac_row::<cryptokit::blake2::Blake2b512>(&mut b, "HMAC-BLAKE2b-512");
        #[cfg(feature = "streebog")]
        hmac_row::<cryptokit::streebog::Streebog256>(&mut b, "HMAC-Streebog-256");
    }
    #[cfg(feature = "cshake")]
    {
        b.tp("KMAC128", |buf| {
            let mut o = [0u8; 32];
            cryptokit::cshake::kmac128(&[1u8; 32], buf, b"", &mut o);
            black_box(o);
        });
        b.tp("KMAC256", |buf| {
            let mut o = [0u8; 64];
            cryptokit::cshake::kmac256(&[1u8; 32], buf, b"", &mut o);
            black_box(o);
        });
    }
    #[cfg(feature = "aes")]
    {
        let a128 = cryptokit::aes::Aes::new(&[1u8; 16]).unwrap();
        let a256 = cryptokit::aes::Aes::new(&[1u8; 32]).unwrap();
        #[cfg(feature = "cmac")]
        {
            let c =
                cryptokit::cmac::Cmac::new(cryptokit::aes::Aes::new(&[1u8; 16]).unwrap()).unwrap();
            b.tp("AES-128-CMAC", |buf| {
                black_box(c.mac(buf));
            });
            let c =
                cryptokit::cmac::Cmac::new(cryptokit::aes::Aes::new(&[1u8; 32]).unwrap()).unwrap();
            b.tp("AES-256-CMAC", |buf| {
                black_box(c.mac(buf));
            });
        }
        #[cfg(feature = "xcbc")]
        {
            let x = cryptokit::xcbc::Xcbc::new(&[1u8; 16]).unwrap();
            b.tp("AES-XCBC-MAC", |buf| {
                black_box(x.mac(buf));
            });
        }
        #[cfg(feature = "umac")]
        {
            let u = cryptokit::umac::Umac::new(&[1u8; 16], 8).unwrap();
            b.tp("UMAC-64", |buf| {
                black_box(u.tag(&[0u8; 8], buf).unwrap());
            });
            let u = cryptokit::umac::Umac::new(&[1u8; 16], 16).unwrap();
            b.tp("UMAC-128", |buf| {
                black_box(u.tag(&[0u8; 8], buf).unwrap());
            });
        }
        #[cfg(feature = "gcm")]
        {
            let g = cryptokit::gcm::Gmac::new(&[1u8; 16]).unwrap();
            b.tp("AES-128-GMAC", |buf| {
                let mut t = [0u8; 16];
                g.compute(&[0u8; 12], buf, &mut t).unwrap();
                black_box(t);
            });
        }
    }
    #[cfg(feature = "chacha")]
    b.tp("Poly1305", |buf| {
        black_box(cryptokit::chacha::poly1305(&[7u8; 32], buf));
    });

    b.head("block ciphers and modes");
    #[cfg(feature = "aes")]
    {
        for (bits, klen) in [(128, 16), (192, 24), (256, 32)] {
            let c = cryptokit::aes::Aes::new(&vec![0x2bu8; klen]).unwrap();
            mode_rows(&mut b, &format!("AES-{bits}"), &c, true);
        }
        #[cfg(feature = "kw")]
        {
            let c = cryptokit::aes::Aes::new(&[3u8; 16]).unwrap();
            b.tp_try("AES-128 key wrap (n x 8 B key)", |buf| {
                let n = buf.len() & !7;
                if n < 16 {
                    return false;
                }
                black_box(cryptokit::keywrap::wrap(&c, &buf[..n]).is_ok())
            });
        }
    }
    #[cfg(feature = "des")]
    {
        let c = cryptokit::des::Des::new(&[0x13u8; 8]).unwrap();
        mode_rows(&mut b, "DES", &c, false);
        let c = cryptokit::des::TripleDes::new(&[0x13u8; 24]).unwrap();
        mode_rows(&mut b, "3DES", &c, false);
    }
    #[cfg(feature = "camellia")]
    {
        mode_rows(
            &mut b,
            "Camellia-128",
            &cryptokit::camellia::Camellia::new(&[5u8; 16]).unwrap(),
            false,
        );
        mode_rows(
            &mut b,
            "Camellia-256",
            &cryptokit::camellia::Camellia::new(&[5u8; 32]).unwrap(),
            false,
        );
    }
    #[cfg(feature = "aria")]
    {
        mode_rows(
            &mut b,
            "ARIA-128",
            &cryptokit::aria::Aria::new(&[5u8; 16]).unwrap(),
            false,
        );
        mode_rows(
            &mut b,
            "ARIA-256",
            &cryptokit::aria::Aria::new(&[5u8; 32]).unwrap(),
            false,
        );
    }
    #[cfg(feature = "seed")]
    mode_rows(
        &mut b,
        "SEED",
        &cryptokit::seed::Seed::new(&[5u8; 16]).unwrap(),
        false,
    );
    #[cfg(feature = "kuznyechik")]
    mode_rows(
        &mut b,
        "Kuznyechik",
        &cryptokit::kuznyechik::Kuznyechik::new(&[5u8; 32]).unwrap(),
        false,
    );
    #[cfg(feature = "magma")]
    mode_rows(
        &mut b,
        "Magma",
        &cryptokit::magma::Magma::new(&[5u8; 32]).unwrap(),
        false,
    );
    #[cfg(feature = "rc2")]
    mode_rows(
        &mut b,
        "RC2-128",
        &cryptokit::rc2::Rc2::new(&[5u8; 16], 128).unwrap(),
        false,
    );
    #[cfg(feature = "cast128")]
    mode_rows(
        &mut b,
        "CAST-128",
        &cryptokit::cast128::Cast128::new(&[5u8; 16]).unwrap(),
        false,
    );
    #[cfg(feature = "rc5")]
    mode_rows(
        &mut b,
        "RC5-32/12/16",
        &cryptokit::rc5::Rc5::new(&[5u8; 16], 12).unwrap(),
        false,
    );
    #[cfg(feature = "gost28147")]
    {
        use cryptokit::gost28147::*;
        let c = Gost28147::new(&[9u8; 32], ParamSet::CryptoProA).unwrap();
        b.tp("GOST 28147-89 CNT (meshing)", |buf| {
            Cnt::new(
                Gost28147::new(&[9u8; 32], ParamSet::CryptoProA).unwrap(),
                &[1u8; 8],
                true,
            )
            .apply(buf);
        });
        b.tp("GOST 28147-89 CFB enc", |buf| {
            cfb_encrypt_in_place(&c, &[1u8; 8], buf).unwrap();
        });
        b.tp("GOST 28147-89 IMIT", |buf| {
            black_box(imit(&c, &[1u8; 8], buf).unwrap());
        });
    }
    #[cfg(feature = "chacha")]
    b.tp("ChaCha20 (xor)", |buf| {
        cryptokit::chacha::chacha20_xor(&[1u8; 32], 1, &[2u8; 12], buf).unwrap();
    });

    b.head("AEADs");
    #[cfg(feature = "gcm")]
    {
        use cryptokit::gcm::*;
        aead_rows(&mut b, "AES-128-GCM", &Aes128Gcm::new(&[1u8; 16]).unwrap());
        aead_rows(&mut b, "AES-192-GCM", &Aes192Gcm::new(&[1u8; 24]).unwrap());
        aead_rows(&mut b, "AES-256-GCM", &Aes256Gcm::new(&[1u8; 32]).unwrap());
    }
    #[cfg(feature = "chacha")]
    aead_rows(
        &mut b,
        "ChaCha20-Poly1305",
        &cryptokit::chacha::ChaCha20Poly1305::new(&[1u8; 32]).unwrap(),
    );
    #[cfg(feature = "ccm")]
    {
        aead_rows(
            &mut b,
            "AES-128-CCM",
            &cryptokit::ccm::AesCcm::new(&[1u8; 16]).unwrap(),
        );
        aead_rows(
            &mut b,
            "AES-128-CCM-8",
            &cryptokit::ccm::AesCcm8::new(&[1u8; 16]).unwrap(),
        );
        aead_rows(
            &mut b,
            "AES-256-CCM",
            &cryptokit::ccm::AesCcm::new(&[1u8; 32]).unwrap(),
        );
    }
    #[cfg(feature = "ocb")]
    aead_rows(
        &mut b,
        "AES-128-OCB3",
        &cryptokit::ocb::AesOcb::new(&[1u8; 16], 16).unwrap(),
    );
    #[cfg(feature = "siv")]
    {
        aead_rows(
            &mut b,
            "AES-SIV-256",
            &cryptokit::siv::AesSivAead::new(&[1u8; 32]).unwrap(),
        );
        aead_rows(
            &mut b,
            "AES-SIV-512",
            &cryptokit::siv::AesSivAead::new(&[1u8; 64]).unwrap(),
        );
    }
    #[cfg(feature = "gcm-siv")]
    {
        aead_rows(
            &mut b,
            "AES-128-GCM-SIV",
            &cryptokit::gcmsiv::AesGcmSiv::new(&[1u8; 16]).unwrap(),
        );
        aead_rows(
            &mut b,
            "AES-256-GCM-SIV",
            &cryptokit::gcmsiv::AesGcmSiv::new(&[1u8; 32]).unwrap(),
        );
    }
    #[cfg(feature = "xaes")]
    aead_rows(
        &mut b,
        "XAES-256-GCM",
        &cryptokit::xaes::Xaes256Gcm::new(&[1u8; 32]).unwrap(),
    );
    #[cfg(feature = "ascon")]
    aead_rows(
        &mut b,
        "Ascon-AEAD128",
        &cryptokit::ascon::AsconAead128::new(&[1u8; 16], 16).unwrap(),
    );
    #[cfg(feature = "mgm")]
    {
        #[cfg(feature = "kuznyechik")]
        {
            let m = cryptokit::mgm::Mgm::new(
                cryptokit::kuznyechik::Kuznyechik::new(&[5u8; 32]).unwrap(),
            )
            .unwrap();
            let nonce = [0x42u8; 16];
            b.tp_try("MGM-Kuznyechik seal", |buf| {
                let mut tag = [0u8; 16];
                m.seal_detached(&nonce, b"", buf, &mut tag).is_ok()
            });
        }
        #[cfg(feature = "magma")]
        {
            let m = cryptokit::mgm::Mgm::new(cryptokit::magma::Magma::new(&[5u8; 32]).unwrap())
                .unwrap();
            let nonce = [0x42u8; 8];
            b.tp_try("MGM-Magma seal", |buf| {
                let mut tag = [0u8; 8];
                m.seal_detached(&nonce, b"", buf, &mut tag).is_ok()
            });
        }
    }

    b.head("KDFs (the buffer is the output)");
    #[cfg(all(feature = "hkdf", feature = "sha2"))]
    {
        b.tp_try("HKDF-SHA-256 expand", |buf| {
            cryptokit::hkdf::expand::<cryptokit::sha2::Sha256>(&[1u8; 32], b"info", buf).is_ok()
        });
        b.tp_try("HKDF-SHA-512 expand", |buf| {
            cryptokit::hkdf::expand::<cryptokit::sha2::Sha512>(&[1u8; 64], b"info", buf).is_ok()
        });
    }
    #[cfg(all(feature = "tlsprf", feature = "sha2"))]
    {
        b.tp_try("TLS 1.2 PRF SHA-256", |buf| {
            cryptokit::tlsprf::prf_tls12::<cryptokit::sha2::Sha256>(
                &[1u8; 48],
                b"key expansion",
                &[&[2u8; 32], &[3u8; 32]],
                buf,
            )
            .is_ok()
        });
        b.tp_try("TLS 1.2 PRF SHA-384", |buf| {
            cryptokit::tlsprf::prf_tls12::<cryptokit::sha2::Sha384>(
                &[1u8; 48],
                b"key expansion",
                &[&[2u8; 32], &[3u8; 32]],
                buf,
            )
            .is_ok()
        });
    }
    #[cfg(all(feature = "tlsprf", feature = "md5", feature = "sha1"))]
    b.tp_try("TLS 1.0 PRF MD5+SHA-1", |buf| {
        cryptokit::tlsprf::prf_tls10::<cryptokit::md5::Md5, cryptokit::sha1::Sha1>(
            &[1u8; 48],
            b"key expansion",
            &[&[2u8; 32], &[3u8; 32]],
            buf,
        )
        .is_ok()
    });
    #[cfg(all(feature = "sshkdf", feature = "sha2"))]
    b.tp_try("SSH KDF SHA-256", |buf| {
        cryptokit::sshkdf::derive::<cryptokit::sha2::Sha256>(
            &[1u8; 32], &[2u8; 32], b'A', &[3u8; 32], buf,
        )
        .is_ok()
    });
    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    {
        b.tp_try("Concat KDF SHA-256", |buf| {
            cryptokit::sp80056c::concat_kdf::<cryptokit::sha2::Sha256>(&[1u8; 32], b"info", buf)
                .is_ok()
        });
        b.tp_try("SP 800-56C one-step HMAC-SHA-256", |buf| {
            cryptokit::sp80056c::one_step_hmac::<cryptokit::sha2::Sha256>(
                &[1u8; 32], b"info", &[2u8; 32], buf,
            )
            .is_ok()
        });
    }
    #[cfg(feature = "ikeprf")]
    #[cfg(feature = "sha2")]
    b.tp_try("IKEv2 prf+ HMAC-SHA-256", |buf| {
        let prf = cryptokit::prf::HmacPrf::<cryptokit::sha2::Sha256>::new(&[1u8; 32]);
        cryptokit::ikeprf::prf_plus(&prf, b"seed", buf).is_ok()
    });

    b.finish();
}

// ------------------------------------------------------------------------------------------------ public key

#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
struct Hs256;

#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
impl cryptokit::ecdsa::Hmac for Hs256 {
    fn output_len(&self) -> usize {
        32
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut m = cryptokit::hmac::Hmac::<cryptokit::sha2::Sha256>::new(key);
        for p in parts {
            m.update(p);
        }
        m.finalize().as_bytes().to_vec()
    }
}

/// keygen (public key from a secret scalar), ECDSA sign (deterministic), verify, ECDH on one curve module.
#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
macro_rules! ec_rows {
    ($b:expr, $label:expr, $cm:ident) => {{
        use cryptokit::ecdsa::$cm as ed;
        use cryptokit::$cm::{SecretKey, ecdh};
        let mut rng = Det(0x1234);
        let mut scalar = |rng: &mut Det| {
            let mut v = rng.bytes(cryptokit::$cm::SCALAR_LEN);
            v[0] = 0;
            v
        };
        let sk = SecretKey::from_bytes(&scalar(&mut rng)).unwrap();
        let pk = sk.public_key();
        let peer = SecretKey::from_bytes(&scalar(&mut rng))
            .unwrap()
            .public_key();
        let digest = [0x5au8; 32];
        let sig = ed::sign_deterministic(&sk, &digest, &Hs256).unwrap();
        ed::verify(&pk, &digest, &sig).unwrap();
        let label = $label;
        $b.ops(&format!("{label} keygen"), || {
            black_box(sk.public_key());
        });
        $b.ops(&format!("{label} ECDSA sign"), || {
            black_box(ed::sign_deterministic(&sk, &digest, &Hs256).unwrap());
        });
        $b.ops(&format!("{label} ECDSA sign (public key in hand)"), || {
            black_box(ed::sign_deterministic_with_public(&sk, &pk, &digest, &Hs256).unwrap());
        });
        $b.ops(&format!("{label} ECDSA verify"), || {
            ed::verify(&pk, &digest, &sig).unwrap();
        });
        $b.ops(&format!("{label} ECDH"), || {
            black_box(ecdh(&sk, &peer).unwrap());
        });
    }};
}

#[cfg(feature = "mlkem")]
fn mlkem_rows(b: &mut Bench) {
    use cryptokit::mlkem::*;
    for (set, name) in [
        (ParameterSet::MlKem512, "ML-KEM-512"),
        (ParameterSet::MlKem768, "ML-KEM-768"),
        (ParameterSet::MlKem1024, "ML-KEM-1024"),
    ] {
        let mut rng = Det(7);
        let (ek, dk) = generate(set, &mut rng).unwrap();
        let (ct, _) = encapsulate(&ek, &mut rng).unwrap();
        b.ops(&format!("{name} keygen"), || {
            black_box(generate(set, &mut rng).unwrap());
        });
        b.ops(&format!("{name} encaps"), || {
            black_box(encapsulate(&ek, &mut rng).unwrap());
        });
        b.ops(&format!("{name} decaps"), || {
            black_box(decapsulate(&dk, &ct).unwrap());
        });
    }
}

#[cfg(feature = "mldsa")]
fn mldsa_rows(b: &mut Bench) {
    use cryptokit::mldsa::*;
    for (set, name) in [
        (ParameterSet::MlDsa44, "ML-DSA-44"),
        (ParameterSet::MlDsa65, "ML-DSA-65"),
        (ParameterSet::MlDsa87, "ML-DSA-87"),
    ] {
        let mut det = Det(9);
        let mut rng = |out: &mut [u8]| -> cryptokit::error::Result<()> {
            det.fill_bytes(out);
            Ok(())
        };
        let key = MlDsaKey::generate(set, &mut rng).unwrap();
        let msg = [0xa5u8; 64];
        let sig = key.sign(&msg, b"", &mut rng).unwrap();
        key.public_key().verify(&msg, b"", &sig).unwrap();
        b.ops(&format!("{name} keygen"), || {
            black_box(MlDsaKey::generate(set, &mut rng).unwrap());
        });
        b.ops(&format!("{name} sign (hedged, 64 B)"), || {
            black_box(key.sign(&msg, b"", &mut rng).unwrap());
        });
        b.ops(&format!("{name} verify"), || {
            key.public_key().verify(&msg, b"", &sig).unwrap();
        });
    }
}

#[cfg(feature = "slhdsa")]
fn slhdsa_rows(b: &mut Bench) {
    use cryptokit::slhdsa::*;
    for set in ParameterSet::ALL {
        let name = set.name().to_string();
        if !b.want(&name) {
            continue;
        }
        let mut det = Det(11);
        let mut rng = |out: &mut [u8]| -> cryptokit::error::Result<()> {
            det.fill_bytes(out);
            Ok(())
        };
        let key = SlhDsaKey::generate(set, &mut rng).unwrap();
        let msg = [0xa5u8; 64];
        let mut sig = vec![];
        b.ops(&format!("{name} keygen"), || {
            black_box(SlhDsaKey::generate(set, &mut rng).unwrap());
        });
        b.ops(&format!("{name} sign (deterministic)"), || {
            sig = key.sign_deterministic(&msg, b"").unwrap();
        });
        b.ops(&format!("{name} verify"), || {
            key.public_key().verify(&msg, b"", &sig).unwrap();
        });
    }
}

#[test]
#[ignore = "benchmark: cargo test --release --all-features --test bench_all -- --ignored --nocapture"]
#[cfg_attr(miri, ignore = "benchmark")]
fn bench_public_key() {
    let mut b = Bench::new();
    println!("{:<44} {:>12}     {:>12}", "operation", "ops/s", "time/op");

    b.head("elliptic curves (keygen = public key from a scalar; sign = RFC 6979 + the sign-verify check when on)");
    #[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
    {
        #[cfg(feature = "ecc-p192")]
        ec_rows!(b, "P-192", p192);
        ec_rows!(b, "P-224", p224);
        ec_rows!(b, "P-256", p256);
        ec_rows!(b, "P-384", p384);
        ec_rows!(b, "P-521", p521);
        #[cfg(feature = "secp256k1")]
        ec_rows!(b, "secp256k1", secp256k1);
        #[cfg(feature = "brainpool")]
        {
            ec_rows!(b, "brainpoolP224r1", bp224r1);
            ec_rows!(b, "brainpoolP256r1", bp256r1);
            ec_rows!(b, "brainpoolP320r1", bp320r1);
            ec_rows!(b, "brainpoolP384r1", bp384r1);
            ec_rows!(b, "brainpoolP512r1", bp512r1);
        }
        #[cfg(feature = "ecc-binary")]
        {
            ec_rows!(b, "K-233", sectk233);
            ec_rows!(b, "K-283", sectk283);
            ec_rows!(b, "K-409", sectk409);
            ec_rows!(b, "K-571", sectk571);
            ec_rows!(b, "B-233", sectb233);
            ec_rows!(b, "B-283", sectb283);
            ec_rows!(b, "B-409", sectb409);
            ec_rows!(b, "B-571", sectb571);
            macro_rules! cofactor_row {
                ($label:expr, $cm:ident) => {{
                    use cryptokit::$cm::{SecretKey, ecdh_cofactor};
                    let mut rng = Det(0x1234);
                    let mut scalar = |rng: &mut Det| {
                        let mut v = rng.bytes(cryptokit::$cm::SCALAR_LEN);
                        v[0] = 0;
                        v
                    };
                    let sk = SecretKey::from_bytes(&scalar(&mut rng)).unwrap();
                    let peer = SecretKey::from_bytes(&scalar(&mut rng))
                        .unwrap()
                        .public_key();
                    b.ops(&format!("{} ECDH (cofactor)", $label), || {
                        black_box(ecdh_cofactor(&sk, &peer).unwrap());
                    });
                }};
            }
            cofactor_row!("K-233", sectk233);
            cofactor_row!("K-283", sectk283);
            cofactor_row!("K-409", sectk409);
            cofactor_row!("K-571", sectk571);
            cofactor_row!("B-233", sectb233);
            cofactor_row!("B-283", sectb283);
            cofactor_row!("B-409", sectb409);
            cofactor_row!("B-571", sectb571);
        }
    }

    b.head("Edwards and Montgomery curves");
    #[cfg(feature = "x25519")]
    {
        use cryptokit::x25519::*;
        let sk = SecretKey::from_random_octets([7u8; 32]);
        let peer = SecretKey::from_random_octets([9u8; 32]).public_key();
        b.ops("X25519 keygen", || {
            black_box(sk.public_key());
        });
        b.ops("X25519 DH", || {
            black_box(diffie_hellman(&sk, &peer).unwrap());
        });
    }
    #[cfg(feature = "x448")]
    {
        use cryptokit::x448::*;
        let sk = SecretKey::from_random_octets([7u8; 56]);
        let peer = SecretKey::from_random_octets([9u8; 56]).public_key();
        b.ops("X448 keygen", || {
            black_box(sk.public_key());
        });
        b.ops("X448 DH", || {
            black_box(diffie_hellman(&sk, &peer).unwrap());
        });
    }
    #[cfg(feature = "ed25519")]
    {
        use cryptokit::ed25519::*;
        let sk = SecretKey::from_seed([3u8; 32]);
        let pk = sk.public_key();
        let msg = [0xa5u8; 64];
        let sig = sk.sign(&msg);
        verify(&pk, &msg, &sig).unwrap();
        b.ops("Ed25519 keygen", || {
            black_box(SecretKey::from_seed([3u8; 32]).public_key());
        });
        b.ops("Ed25519 sign (64 B)", || {
            black_box(sk.sign(&msg));
        });
        b.ops("Ed25519 verify", || {
            verify(&pk, &msg, &sig).unwrap();
        });
    }
    #[cfg(feature = "ed448")]
    {
        use cryptokit::ed448::*;
        let sk = SecretKey::from_seed([3u8; 57]);
        let pk = sk.public_key();
        let msg = [0xa5u8; 64];
        let sig = sk.sign(&msg);
        verify(&pk, &msg, &sig).unwrap();
        b.ops("Ed448 keygen", || {
            black_box(SecretKey::from_seed([3u8; 57]).public_key());
        });
        b.ops("Ed448 sign (64 B)", || {
            black_box(sk.sign(&msg));
        });
        b.ops("Ed448 verify", || {
            verify(&pk, &msg, &sig).unwrap();
        });
    }

    b.head("GOST R 34.10");
    #[cfg(all(feature = "gost3410", feature = "streebog"))]
    {
        use cryptokit::gost3410::*;
        for (set, name, len) in [
            (ParamSet::Gc256A, "GOST 34.10-2012 256 (TC26 A)", 32),
            (ParamSet::Gc512A, "GOST 34.10-2012 512 (TC26 A)", 64),
        ] {
            let mut rng = Det(21);
            let mut oct = rng.bytes(len);
            oct[0] = 0;
            let sk = SecretKey::from_random_octets(set, &oct).unwrap();
            let pk = sk.public_key();
            let mut o2 = rng.bytes(len);
            o2[0] = 0;
            let peer = SecretKey::from_random_octets(set, &o2)
                .unwrap()
                .public_key();
            let digest = rng.bytes(len);
            let mut k = rng.bytes(len);
            k[0] = 0;
            let sig = sk.sign_with_nonce(&digest, &k).unwrap();
            assert!(pk.verify(&digest, &sig).unwrap());
            b.ops(&format!("{name} keygen"), || {
                black_box(sk.public_key());
            });
            b.ops(&format!("{name} sign"), || {
                black_box(sk.sign_with_nonce(&digest, &k).unwrap());
            });
            b.ops(&format!("{name} verify"), || {
                black_box(pk.verify(&digest, &sig).unwrap());
            });
            b.ops(&format!("{name} VKO"), || {
                black_box(sk.agree_x_le(&peer).unwrap());
            });
        }
    }

    b.head("RSA (e = 65537; sign = PKCS#1 v1.5 SHA-256 over the CRT path with the fault check; verify = public)");
    #[cfg(feature = "rsa")]
    {
        use cryptokit::rsa::*;
        for bits in [1024usize, 2048, 3072, 4096] {
            let name = format!("RSA-{bits}");
            if !b.want(&name) {
                continue;
            }
            let samples = match bits {
                1024 => 9,
                2048 => 5,
                3072 => 3,
                _ => 3,
            };
            let mut keep: Option<RsaPrivateKey> = None;
            b.once(&format!("{name} keygen"), samples, |i| {
                let mut rng = Det(1000 + i as u64);
                keep = Some(RsaPrivateKey::generate(bits, &[1, 0, 1], &mut rng).unwrap());
            });
            let key = keep.unwrap();
            let digest = [0x5au8; 32];
            let sig = key.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
            b.ops(&format!("{name} sign (private, CRT)"), || {
                black_box(key.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap());
            });
            let pubk = key.public_key();
            b.ops(&format!("{name} verify (public)"), || {
                pubk.verify_pkcs1_v15(HashAlg::Sha256, &digest, &sig)
                    .unwrap();
            });
        }
    }

    b.head("finite-field Diffie-Hellman and DSA");
    #[cfg(feature = "ffdh")]
    {
        use cryptokit::dh;
        for ng in cryptokit::modp::NamedGroup::ALL {
            let name = format!(
                "DH {:?} ({} bit, q {:?})",
                ng,
                ng.prime_bits(),
                ng.group().subgroup_bits()
            );
            if !b.want(&name) {
                continue;
            }
            let g = ng.group();
            let mut rng = Det(31);
            let mut mk = |rng: &mut Det| loop {
                let o = rng.bytes(g.exponent_len());
                if let Ok(k) = dh::SecretKey::from_random_octets(&g, &o) {
                    break k;
                }
            };
            let a = mk(&mut rng);
            let bk = mk(&mut rng);
            let bpub = bk.public_key();
            let o = rng.bytes(g.exponent_len());
            b.ops(&format!("{name} keygen"), || {
                black_box(a.public_key());
            });
            b.ops(&format!("{name} agree"), || {
                black_box(dh::agree(&a, &bpub).unwrap());
            });
            let pub_bytes = bpub.trimmed().to_vec();
            b.ops(
                &format!("{name} peer check (PublicKey::from_bytes)"),
                || {
                    black_box(dh::PublicKey::from_bytes(&g, &pub_bytes).unwrap());
                },
            );
            b.ops(&format!("{name} Group::validate (g^q)"), || {
                g.validate().unwrap();
            });
        }
        for fg in cryptokit::ffdhe::Group::ALL {
            let name = format!("FFDHE {:?}", fg);
            if !b.want(&name) {
                continue;
            }
            let mut rng = Det(33);
            let mut mk = |rng: &mut Det| loop {
                let o = rng.bytes(fg.exponent_len());
                if let Ok(k) = cryptokit::ffdhe::SecretKey::from_random_octets(fg, &o) {
                    break k;
                }
            };
            let a = mk(&mut rng);
            let bpub = mk(&mut rng).public_key();
            b.ops(&format!("{name} keygen"), || {
                black_box(a.public_key());
            });
            b.ops(&format!("{name} agree"), || {
                black_box(cryptokit::ffdhe::agree(&a, &bpub).unwrap());
            });
        }
        // Miller-Rabin of the group's primes: `validate_strong(rounds)` on a published group
        for ng in [
            cryptokit::modp::NamedGroup::Oakley1024,
            cryptokit::modp::NamedGroup::Modp2048,
            cryptokit::modp::NamedGroup::Modp3072,
            cryptokit::modp::NamedGroup::Modp4096,
            cryptokit::modp::NamedGroup::Modp8192,
        ] {
            let name = format!("DH {:?} validate_strong(4 rounds)", ng);
            if !b.want(&name) {
                continue;
            }
            let g = ng.group();
            b.once(&name, 1, |_| {
                g.validate_strong(4).unwrap();
            });
        }
    }
    #[cfg(all(feature = "dsa", feature = "hmac", feature = "sha2"))]
    {
        use cryptokit::dsa;
        use cryptokit::modp::NamedGroup;
        for (ng, name) in [
            (NamedGroup::Rfc5114_1024_160, "DSA 1024/160"),
            (NamedGroup::Rfc5114_2048_224, "DSA 2048/224"),
            (NamedGroup::Rfc5114_2048_256, "DSA 2048/256"),
        ] {
            if !b.want(name) {
                continue;
            }
            let (p, q, g) = (ng.prime_be(), ng.subgroup_order_be(), ng.generator_be());
            b.ops(&format!("{name} Parameters::new (g^q check)"), || {
                black_box(dsa::Parameters::new(&p, &q, &g).unwrap());
            });
            let params = dsa::Parameters::new(&p, &q, &g).unwrap();
            let mut rng = Det(41);
            let key = loop {
                let o = rng.bytes(q.len());
                if let Ok(k) = dsa::SecretKey::from_random_octets(&params, &o) {
                    break k;
                }
            };
            let pk = key.public_key();
            let digest = [0x5au8; 32];
            let h = dsa::HmacOf::<cryptokit::sha2::Sha256>::default();
            let sig = dsa::sign_deterministic(&key, &digest, &h).unwrap();
            dsa::verify(&pk, &digest, &sig.to_bytes()).unwrap();
            b.ops(&format!("{name} keygen"), || {
                black_box(key.public_key());
            });
            b.ops(&format!("{name} sign"), || {
                black_box(dsa::sign_deterministic(&key, &digest, &h).unwrap());
            });
            let raw = sig.to_bytes();
            b.ops(&format!("{name} verify"), || {
                dsa::verify(&pk, &digest, &raw).unwrap();
            });
            b.once(&format!("{name} validate_strong(4 rounds)"), 1, |_| {
                params.validate_strong(4).unwrap();
            });
        }
    }

    b.head("post-quantum");
    #[cfg(feature = "mlkem")]
    mlkem_rows(&mut b);
    #[cfg(feature = "mldsa")]
    mldsa_rows(&mut b);
    #[cfg(feature = "slhdsa")]
    slhdsa_rows(&mut b);

    b.head("hybrids and composites");
    #[cfg(feature = "hybrid")]
    {
        use cryptokit::hybrid::*;
        for g in TlsGroup::ALL {
            let name = format!("TLS {g:?}");
            let mut rng = Det(51);
            let (client, share) = TlsClientKey::generate(g, &mut rng).unwrap();
            let (reply, _) = tls_encapsulate(g, &share, &mut rng).unwrap();
            b.ops(&format!("{name} client generate"), || {
                black_box(TlsClientKey::generate(g, &mut rng).unwrap());
            });
            b.ops(&format!("{name} server encapsulate"), || {
                black_box(tls_encapsulate(g, &share, &mut rng).unwrap());
            });
            b.ops(&format!("{name} client decapsulate"), || {
                black_box(client.decapsulate(&reply).unwrap());
            });
        }
        for m in SshMethod::ALL {
            let name = format!("SSH {m:?}");
            let mut rng = Det(53);
            let (client, init) = SshClientKey::generate(m, &mut rng).unwrap();
            let (reply, _) = ssh_server_reply(m, &init, &mut rng).unwrap();
            b.ops(&format!("{name} client generate"), || {
                black_box(SshClientKey::generate(m, &mut rng).unwrap());
            });
            b.ops(&format!("{name} server reply"), || {
                black_box(ssh_server_reply(m, &init, &mut rng).unwrap());
            });
            b.ops(&format!("{name} client finish"), || {
                black_box(client.finish(&reply).unwrap());
            });
        }
        for s in [OpenPgpKem::MlKem768X25519, OpenPgpKem::MlKem1024X448] {
            let name = format!("OpenPGP {s:?}");
            let mut rng = Det(55);
            let sk = OpenPgpKemSecretKey::generate(s, &mut rng).unwrap();
            let (ct, _) = sk.public_key().encapsulate(&mut rng).unwrap();
            b.ops(&format!("{name} generate"), || {
                black_box(OpenPgpKemSecretKey::generate(s, &mut rng).unwrap());
            });
            b.ops(&format!("{name} encapsulate"), || {
                black_box(sk.public_key().encapsulate(&mut rng).unwrap());
            });
            b.ops(&format!("{name} decapsulate"), || {
                black_box(sk.decapsulate(&ct).unwrap());
            });
        }
    }
    #[cfg(feature = "composite")]
    {
        use cryptokit::composite::*;
        for s in [OpenPgpSig::MlDsa65Ed25519, OpenPgpSig::MlDsa87Ed448] {
            let name = format!("OpenPGP composite {s:?}");
            let mut rng = Det(57);
            let sk = OpenPgpSigningKey::generate(s, &mut rng).unwrap();
            let digest = [0x5au8; 32];
            let sig = sk.sign(&digest, &mut rng).unwrap();
            sk.public_key().verify(&digest, &sig).unwrap();
            b.ops(&format!("{name} generate"), || {
                black_box(OpenPgpSigningKey::generate(s, &mut rng).unwrap());
            });
            b.ops(&format!("{name} sign"), || {
                black_box(sk.sign(&digest, &mut rng).unwrap());
            });
            b.ops(&format!("{name} verify"), || {
                sk.public_key().verify(&digest, &sig).unwrap();
            });
        }
    }

    b.head("stateful hash-based signatures");
    #[cfg(feature = "lms")]
    {
        use cryptokit::lms::*;
        struct Counter(u64);
        impl StateStore for Counter {
            fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
                let first = self.0;
                self.0 += count;
                Ok(first)
            }
        }
        // typecodes of RFC 8554 tables 1 and 2: LMS_SHA256_M32_H5 and H10, LMOTS_SHA256_N32_W8 and W4
        for (lms_type, lmots_type, name) in [(5u32, 4u32, "LMS H5 W8"), (6, 3, "LMS H10 W4")] {
            assert!(lms_params(lms_type).is_some() && lmots_params(lmots_type).is_some());
            if !b.want(name) {
                continue;
            }
            let levels = [LevelParams {
                lms_type,
                lmots_type,
            }];
            let master = [7u8; 32];
            let mut keep = None;
            b.once(&format!("{name} keygen"), 1, |_| {
                keep = Some(HssPrivateKey::generate(&levels, &master, Counter(0), 1).unwrap());
            });
            let mut key = keep.unwrap();
            let public = key.public_key().to_bytes();
            let msg = [0xa5u8; 64];
            let mut rng = Det(61);
            let mut sig = vec![];
            // one-time keys: a key of height 5 has 32 of them, so sign a few times only
            b.once(&format!("{name} sign"), 16, |_| {
                sig = key.sign(&msg, &mut rng).unwrap();
            });
            b.ops(&format!("{name} verify"), || {
                verify(&public, &msg, &sig).unwrap();
            });
        }
    }
    #[cfg(feature = "xmss")]
    {
        use cryptokit::lms::{StateStore, StoreError};
        use cryptokit::xmss::*;
        struct Counter(u64);
        impl StateStore for Counter {
            fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
                let first = self.0;
                self.0 += count;
                Ok(first)
            }
        }
        // XMSS-SHA2_10_256 is 0x0000_0001 in RFC 8391 section 5.3
        if let Some(p) = xmss_params(1) {
            if b.want("XMSS") {
                let mut keep = None;
                b.once(&format!("{} keygen", p.name), 1, |_| {
                    keep = Some(
                        PrivateKey::generate(
                            false,
                            1,
                            &[1u8; 32],
                            &[2u8; 32],
                            &[3u8; 32],
                            Counter(0),
                            1,
                        )
                        .unwrap(),
                    );
                });
                let mut key = keep.unwrap();
                let public = key.public_key();
                let msg = [0xa5u8; 64];
                let mut sig = vec![];
                b.once(&format!("{} sign", p.name), 16, |_| {
                    sig = key.sign(&msg).unwrap();
                });
                b.ops(&format!("{} verify", p.name), || {
                    verify(&public, &msg, &sig).unwrap();
                });
            }
        }
    }

    b.head("password hashing (documented parameters)");
    #[cfg(feature = "pbkdf2")]
    {
        let mut out = [0u8; 32];
        #[cfg(feature = "sha1")]
        b.ops("PBKDF2-HMAC-SHA-1 1000 iterations", || {
            cryptokit::pbkdf2::pbkdf2::<cryptokit::sha1::Sha1>(
                b"password",
                b"saltsalt",
                1000,
                &mut out,
            )
            .unwrap();
        });
        #[cfg(feature = "sha2")]
        {
            b.ops("PBKDF2-HMAC-SHA-256 1000 iterations", || {
                cryptokit::pbkdf2::pbkdf2::<cryptokit::sha2::Sha256>(
                    b"password",
                    b"saltsalt",
                    1000,
                    &mut out,
                )
                .unwrap();
            });
            b.ops("PBKDF2-HMAC-SHA-256 600000 iterations", || {
                cryptokit::pbkdf2::pbkdf2::<cryptokit::sha2::Sha256>(
                    b"password",
                    b"saltsalt",
                    600_000,
                    &mut out,
                )
                .unwrap();
            });
            b.ops("PBKDF2-HMAC-SHA-512 1000 iterations", || {
                cryptokit::pbkdf2::pbkdf2::<cryptokit::sha2::Sha512>(
                    b"password",
                    b"saltsalt",
                    1000,
                    &mut out,
                )
                .unwrap();
            });
        }
    }
    #[cfg(feature = "scrypt")]
    {
        use cryptokit::scrypt::*;
        let mut out = [0u8; 32];
        // N = 2^14, r = 8, p = 1: the interactive-login parameters of the scrypt paper and RFC 7914 section 2's discussion
        for (n, r, p) in [
            (1u64 << 10, 8u32, 1u32),
            (1 << 14, 8, 1),
            (1 << 15, 8, 1),
            (1 << 17, 8, 1),
        ] {
            let params = Params::new(n, r, p).unwrap();
            b.once(
                &format!(
                    "scrypt N=2^{} r={r} p={p} ({} MiB)",
                    n.trailing_zeros(),
                    params.memory_bytes().unwrap() >> 20
                ),
                3,
                |_| {
                    scrypt(b"password", b"saltsalt", &params, &mut out).unwrap();
                },
            );
        }
    }
    #[cfg(feature = "argon2")]
    {
        use cryptokit::argon2::*;
        let mut out = [0u8; 32];
        let inputs = Inputs {
            password: b"password",
            salt: b"saltsaltsalt",
            secret: b"",
            associated_data: b"",
        };
        for (m, t, p) in [
            (19 * 1024u32, 2u32, 1u32),
            (64 * 1024, 3, 4),
            (64 * 1024, 1, 1),
        ] {
            {
                let (v, vn) = (Variant::Argon2id, "id");
                let params = Params::new(m, t, p).unwrap();
                b.once(
                    &format!("Argon2{vn} m={} MiB t={t} p={p}", m / 1024),
                    3,
                    |_| {
                        argon2(v, &inputs, &params, &mut out).unwrap();
                    },
                );
            }
        }
        let params = Params::new(19 * 1024, 2, 1).unwrap();
        b.once("Argon2i m=19 MiB t=2 p=1", 3, |_| {
            argon2(Variant::Argon2i, &inputs, &params, &mut out).unwrap();
        });
        b.once("Argon2d m=19 MiB t=2 p=1", 3, |_| {
            argon2(Variant::Argon2d, &inputs, &params, &mut out).unwrap();
        });
    }

    b.finish();
}

// ------------------------------------------------------------------------------------------------ scaling

#[cfg(feature = "bignum")]
fn big(rng: &mut Det, bits: usize, odd: bool) -> cryptokit::bignum::Uint {
    let mut v = rng.bytes(bits / 8);
    v[0] |= 0x80;
    if odd {
        let l = v.len() - 1;
        v[l] |= 1;
    }
    cryptokit::bignum::Uint::from_be_bytes(&v).unwrap()
}

#[test]
#[ignore = "benchmark: cargo test --release --all-features --test bench_all -- --ignored --nocapture"]
#[cfg_attr(miri, ignore = "benchmark")]
fn bench_scaling() {
    let mut b = Bench::new();
    println!(
        "time of one call at n, 2n, 4n, 8n; exp = log2(t8n / tn) / 3 (1 linear, 2 quadratic, 3 cubic)"
    );

    b.head("linear in the input (n in octets)");
    let mut big_buf: Vec<u8> = (0..(1usize << 20)).map(|i| (i * 7 + 3) as u8).collect();
    #[cfg(feature = "sha2")]
    {
        use cryptokit::hash::Hash;
        b.scale("SHA-256", 1 << 16, 0, |n| {
            black_box(cryptokit::sha2::Sha256::digest(&big_buf[..n]));
            true
        });
        b.scale("SHA-512", 1 << 16, 0, |n| {
            black_box(cryptokit::sha2::Sha512::digest(&big_buf[..n]));
            true
        });
    }
    #[cfg(feature = "sha3")]
    b.scale("SHA3-256", 1 << 16, 0, |n| {
        black_box(cryptokit::sha3::sha3_256(&big_buf[..n]));
        true
    });
    #[cfg(feature = "sha3")]
    b.scale("SHAKE256 squeeze", 1 << 16, 0, |n| {
        cryptokit::sha3::shake256(b"x", &mut big_buf[..n]);
        true
    });
    #[cfg(feature = "blake2")]
    b.scale("BLAKE2b-512", 1 << 16, 0, |n| {
        use cryptokit::hash::Hash;
        black_box(cryptokit::blake2::Blake2b512::digest(&big_buf[..n]));
        true
    });
    #[cfg(feature = "blake3")]
    b.scale("BLAKE3", 1 << 16, 0, |n| {
        black_box(cryptokit::blake3::Blake3::hash(&big_buf[..n]));
        true
    });
    #[cfg(feature = "hmac")]
    #[cfg(feature = "sha2")]
    {
        b.scale("HMAC-SHA-256 message", 1 << 16, 0, |n| {
            black_box(cryptokit::hmac::Hmac::<cryptokit::sha2::Sha256>::mac(
                &[1u8; 32],
                &big_buf[..n],
            ));
            true
        });
        b.scale("HMAC-SHA-256 key", 1 << 16, 0, |n| {
            black_box(cryptokit::hmac::Hmac::<cryptokit::sha2::Sha256>::mac(
                &big_buf[..n],
                b"msg",
            ));
            true
        });
    }
    #[cfg(feature = "gcm")]
    {
        use cryptokit::aead::Aead;
        let g = cryptokit::gcm::Aes128Gcm::new(&[1u8; 16]).unwrap();
        b.scale("AES-128-GCM seal", 1 << 16, 0, |n| {
            let mut tag = [0u8; 16];
            g.seal_detached(&[0u8; 12], b"", &mut big_buf[..n], &mut tag)
                .unwrap();
            true
        });
        b.scale("AES-128-GCM seal, aad only", 1 << 16, 0, |n| {
            let mut tag = [0u8; 16];
            g.seal_detached(&[0u8; 12], &[7u8; 1 << 20][..n], &mut [], &mut tag)
                .unwrap();
            true
        });
    }
    #[cfg(feature = "chacha")]
    {
        use cryptokit::aead::Aead;
        let g = cryptokit::chacha::ChaCha20Poly1305::new(&[1u8; 32]).unwrap();
        b.scale("ChaCha20-Poly1305 seal", 1 << 16, 0, |n| {
            let mut tag = [0u8; 16];
            g.seal_detached(&[0u8; 12], b"", &mut big_buf[..n], &mut tag)
                .unwrap();
            true
        });
    }
    #[cfg(feature = "ccm")]
    {
        use cryptokit::aead::Aead;
        let g = cryptokit::ccm::AesCcm::new(&[1u8; 16]).unwrap();
        b.scale("AES-CCM seal", 1 << 16, 0, |n| {
            let mut tag = [0u8; 16];
            g.seal_detached(&[0u8; 12], b"", &mut big_buf[..n], &mut tag)
                .unwrap();
            true
        });
    }
    #[cfg(feature = "ocb")]
    {
        use cryptokit::aead::Aead;
        let g = cryptokit::ocb::AesOcb::new(&[1u8; 16], 16).unwrap();
        b.scale("AES-OCB3 seal", 1 << 16, 0, |n| {
            let mut tag = [0u8; 16];
            g.seal_detached(&[0u8; 12], b"", &mut big_buf[..n], &mut tag)
                .unwrap();
            true
        });
    }
    #[cfg(feature = "siv")]
    {
        use cryptokit::aead::Aead;
        let g = cryptokit::siv::AesSivAead::new(&[1u8; 32]).unwrap();
        b.scale("AES-SIV seal", 1 << 16, 0, |n| {
            let mut tag = [0u8; 16];
            g.seal_detached(&[0u8; 16], b"", &mut big_buf[..n], &mut tag)
                .unwrap();
            true
        });
    }
    #[cfg(feature = "gcm-siv")]
    {
        use cryptokit::aead::Aead;
        let g = cryptokit::gcmsiv::AesGcmSiv::new(&[1u8; 16]).unwrap();
        b.scale("AES-GCM-SIV seal", 1 << 16, 0, |n| {
            let mut tag = [0u8; 16];
            g.seal_detached(&[0u8; 12], b"", &mut big_buf[..n], &mut tag)
                .unwrap();
            true
        });
    }
    #[cfg(feature = "aes")]
    {
        let a = cryptokit::aes::Aes::new(&[1u8; 16]).unwrap();
        b.scale("AES-CBC enc", 1 << 16, 0, |n| {
            cryptokit::cbc::encrypt_in_place(&a, &[0u8; 16], &mut big_buf[..n]).unwrap();
            true
        });
        b.scale("AES-CBC dec", 1 << 16, 0, |n| {
            cryptokit::cbc::decrypt_in_place(&a, &[0u8; 16], &mut big_buf[..n]).unwrap();
            true
        });
        #[cfg(feature = "ctr")]
        b.scale("AES-CTR", 1 << 16, 0, |n| {
            cryptokit::ctr::apply_in_place(&a, &[0u8; 16], 32, &mut big_buf[..n]).unwrap();
            true
        });
        #[cfg(feature = "kw")]
        b.scale("AES key wrap", 1 << 13, 0, |n| {
            cryptokit::keywrap::wrap(&a, &big_buf[..n]).is_ok()
        });
        #[cfg(feature = "cmac")]
        {
            let c =
                cryptokit::cmac::Cmac::new(cryptokit::aes::Aes::new(&[1u8; 16]).unwrap()).unwrap();
            b.scale("AES-CMAC", 1 << 16, 0, |n| {
                black_box(c.mac(&big_buf[..n]));
                true
            });
        }
        #[cfg(feature = "umac")]
        {
            let u = cryptokit::umac::Umac::new(&[1u8; 16], 8).unwrap();
            b.scale("UMAC-64", 1 << 16, 0, |n| {
                black_box(u.tag(&[0u8; 8], &big_buf[..n]).unwrap());
                true
            });
        }
    }
    #[cfg(feature = "chacha")]
    b.scale("Poly1305", 1 << 16, 0, |n| {
        black_box(cryptokit::chacha::poly1305(&[7u8; 32], &big_buf[..n]));
        true
    });
    #[cfg(feature = "crc32")]
    b.scale("CRC-32", 1 << 16, 0, |n| {
        black_box(cryptokit::crc32::crc32(&big_buf[..n]));
        true
    });
    #[cfg(feature = "ed25519")]
    {
        let sk = cryptokit::ed25519::SecretKey::from_seed([3u8; 32]);
        let pk = sk.public_key();
        let sig = sk.sign(&big_buf[..1 << 16]);
        b.scale("Ed25519 sign message", 1 << 14, 0, |n| {
            black_box(sk.sign(&big_buf[..n]));
            true
        });
        b.scale("Ed25519 verify message", 1 << 14, 0, |n| {
            let s = sk.sign(&big_buf[..n]);
            cryptokit::ed25519::verify(&pk, &big_buf[..n], &s).is_ok()
        });
    }
    #[cfg(feature = "mldsa")]
    {
        use cryptokit::mldsa::*;
        let mut det = Det(5);
        let mut rng = |out: &mut [u8]| -> cryptokit::error::Result<()> {
            det.fill_bytes(out);
            Ok(())
        };
        let key = MlDsaKey::generate(ParameterSet::MlDsa65, &mut rng).unwrap();
        b.scale("ML-DSA-65 verify message", 1 << 14, 0, |n| {
            let s = key.sign_deterministic(&big_buf[..n], b"").unwrap();
            key.public_key().verify(&big_buf[..n], b"", &s).is_ok()
        });
    }

    b.head("key derivation: output length or cost parameter");
    #[cfg(feature = "sshkdf")]
    #[cfg(feature = "sha2")]
    b.scale("SSH KDF SHA-256 (out octets)", 1 << 10, 0, |n| {
        cryptokit::sshkdf::derive::<cryptokit::sha2::Sha256>(
            &[1u8; 32],
            &[2u8; 32],
            b'A',
            &[3u8; 32],
            &mut big_buf[..n],
        )
        .is_ok()
    });
    #[cfg(feature = "tlsprf")]
    #[cfg(feature = "sha2")]
    b.scale("TLS 1.2 PRF (out octets)", 1 << 10, 0, |n| {
        cryptokit::tlsprf::prf_tls12::<cryptokit::sha2::Sha256>(
            &[1u8; 48],
            b"l",
            &[&[2u8; 32]],
            &mut big_buf[..n],
        )
        .is_ok()
    });
    #[cfg(feature = "pbkdf2")]
    #[cfg(feature = "sha2")]
    {
        b.scale("PBKDF2-SHA-256 (out octets)", 32, 0, |n| {
            cryptokit::pbkdf2::pbkdf2::<cryptokit::sha2::Sha256>(
                b"pw",
                b"saltsalt",
                100,
                &mut big_buf[..n],
            )
            .is_ok()
        });
        b.scale("PBKDF2-SHA-256 (iterations)", 1000, 0, |n| {
            cryptokit::pbkdf2::pbkdf2::<cryptokit::sha2::Sha256>(
                b"pw",
                b"saltsalt",
                n as u64,
                &mut big_buf[..32],
            )
            .is_ok()
        });
        b.scale("PBKDF2-SHA-256 (password octets)", 1 << 10, 0, |n| {
            cryptokit::pbkdf2::pbkdf2::<cryptokit::sha2::Sha256>(
                &big_buf[..n],
                b"saltsalt",
                10,
                &mut [0u8; 32],
            )
            .is_ok()
        });
        b.scale("PBKDF2-SHA-256 (salt octets)", 1 << 10, 0, |n| {
            cryptokit::pbkdf2::pbkdf2::<cryptokit::sha2::Sha256>(
                b"pw",
                &big_buf[..n],
                10,
                &mut [0u8; 32],
            )
            .is_ok()
        });
    }
    #[cfg(feature = "hkdf")]
    #[cfg(feature = "sha2")]
    b.scale("HKDF-SHA-256 expand (out octets)", 128, 0, |n| {
        cryptokit::hkdf::expand::<cryptokit::sha2::Sha256>(&[1u8; 32], b"info", &mut big_buf[..n])
            .is_ok()
    });
    #[cfg(feature = "sp80056c")]
    #[cfg(feature = "sha2")]
    b.scale("Concat KDF (out octets)", 1 << 10, 0, |n| {
        cryptokit::sp80056c::concat_kdf::<cryptokit::sha2::Sha256>(
            &[1u8; 32],
            b"i",
            &mut big_buf[..n],
        )
        .is_ok()
    });
    #[cfg(feature = "pkcs12")]
    #[cfg(feature = "sha2")]
    b.scale("PKCS#12 KDF SHA-256 (out octets)", 1 << 8, 0, |n| {
        cryptokit::pkcs12::derive::<cryptokit::sha2::Sha256>(
            1,
            b"\0p\0w\0\0",
            &[1u8; 8],
            100,
            &mut big_buf[..n],
        )
        .is_ok()
    });
    #[cfg(feature = "scrypt")]
    b.scale("scrypt (N)", 1 << 12, 0, |n| {
        let p = cryptokit::scrypt::Params::new(n as u64, 8, 1).unwrap();
        cryptokit::scrypt::scrypt(b"pw", b"saltsalt", &p, &mut [0u8; 32]).is_ok()
    });
    #[cfg(feature = "scrypt")]
    b.scale("scrypt (p)", 1, 0, |n| {
        let p = cryptokit::scrypt::Params::new(1 << 10, 8, n as u32).unwrap();
        cryptokit::scrypt::scrypt(b"pw", b"saltsalt", &p, &mut [0u8; 32]).is_ok()
    });
    #[cfg(feature = "argon2")]
    {
        use cryptokit::argon2::*;
        let inputs = Inputs {
            password: b"pw",
            salt: b"saltsaltsalt",
            secret: b"",
            associated_data: b"",
        };
        b.scale("Argon2id (m KiB)", 1 << 12, 0, |n| {
            let p = Params::new(n as u32, 2, 1).unwrap();
            argon2(Variant::Argon2id, &inputs, &p, &mut [0u8; 32]).is_ok()
        });
        b.scale("Argon2id (t)", 1, 0, |n| {
            let p = Params::new(1 << 12, n as u32, 1).unwrap();
            argon2(Variant::Argon2id, &inputs, &p, &mut [0u8; 32]).is_ok()
        });
        b.scale("Argon2id (p lanes, m fixed 32 MiB)", 1, 0, |n| {
            let p = Params::new(1 << 15, 1, n as u32).unwrap();
            argon2(Variant::Argon2id, &inputs, &p, &mut [0u8; 32]).is_ok()
        });
    }

    b.head("big integers (n in bits)");
    #[cfg(feature = "bignum")]
    {
        use cryptokit::bignum::Uint;
        let mut rng = Det(77);
        let pool: Vec<Uint> = (0..8)
            .map(|i| big(&mut rng, 8192 * 2, i % 2 == 1))
            .collect();
        // operands of exactly n bits: the first n/8 octets of a pool value
        let mut mk = |rng: &mut Det, bits: usize, odd: bool| big(rng, bits, odd);
        b.scale("Uint::mul (n x n)", 1024, 0, |n| {
            let x = mk(&mut Det(1), n, true);
            let y = mk(&mut Det(2), n, true);
            // building the operands is linear and dwarfed by the quadratic product at these sizes
            black_box(x.mul(&y).unwrap());
            true
        });
        let (xa, ya): (Vec<Uint>, Vec<Uint>) = (0..4)
            .map(|i| {
                (
                    mk(&mut Det(10 + i), 1024 << i, true),
                    mk(&mut Det(20 + i), 1024 << i, true),
                )
            })
            .unzip();
        b.scale("Uint::mul (operands built before)", 1024, 0, |n| {
            let i = (n / 1024).trailing_zeros() as usize;
            black_box(xa[i].mul(&ya[i]).unwrap());
            true
        });
        let wide: Vec<Uint> = (0..4).map(|i| xa[i].mul(&ya[i]).unwrap()).collect();
        b.scale("Uint::rem (2n by n bits)", 1024, 0, |n| {
            let i = (n / 1024).trailing_zeros() as usize;
            black_box(wide[i].rem(&xa[i]).unwrap());
            true
        });
        b.scale("Uint::divrem (2n by n bits)", 1024, 0, |n| {
            let i = (n / 1024).trailing_zeros() as usize;
            black_box(wide[i].divrem(&xa[i]).unwrap());
            true
        });
        b.scale("Uint::mod_inverse", 1024, 0, |n| {
            let i = (n / 1024).trailing_zeros() as usize;
            black_box(ya[i].rem(&xa[i]).unwrap().mod_inverse(&xa[i]).is_ok());
            true
        });
        let ex: Vec<Uint> = (0..4)
            .map(|i| mk(&mut Det(30 + i), 1024 << i, false))
            .collect();
        b.scale("Uint::mod_exp (full-width exponent)", 1024, 0, |n| {
            let i = (n / 1024).trailing_zeros() as usize;
            black_box(ya[i].rem(&xa[i]).unwrap().mod_exp(&ex[i], &xa[i]).unwrap());
            true
        });
        b.scale("Uint::mod_exp_secret (full-width exponent)", 1024, 0, |n| {
            let i = (n / 1024).trailing_zeros() as usize;
            let e = ex[i].rem(&xa[i]).unwrap();
            black_box(
                ya[i]
                    .rem(&xa[i])
                    .unwrap()
                    .mod_exp_secret(&e, &xa[i])
                    .unwrap(),
            );
            true
        });
        b.scale("Uint::mod_exp (e = 65537)", 1024, 0, |n| {
            let i = (n / 1024).trailing_zeros() as usize;
            black_box(
                ya[i]
                    .rem(&xa[i])
                    .unwrap()
                    .mod_exp(&Uint::from_u64(65537), &xa[i])
                    .unwrap(),
            );
            true
        });
        // primes: the MODP primes of RFC 2409 / 3526 are 1024, 2048, 4096 and 8192 bits
        #[cfg(feature = "ffdh")]
        {
            use cryptokit::modp::NamedGroup::*;
            let primes: Vec<Uint> = [Oakley1024, Modp2048, Modp4096, Modp8192]
                .iter()
                .map(|g| Uint::from_be_bytes(&g.prime_be()).unwrap())
                .collect();
            b.scale("is_probable_prime(4 rounds), prime", 1024, 0, |n| {
                let i = (n / 1024).trailing_zeros() as usize;
                let _ = i;
                let idx = match n {
                    1024 => 0,
                    2048 => 1,
                    4096 => 2,
                    _ => 3,
                };
                black_box(primes[idx].is_probable_prime(4))
            });
        }
        #[cfg(feature = "rsa")]
        {
            b.scale("RSA keygen (bits; median of 7)", 512, 7, |n| {
                let mut rng = Det(500 + n as u64);
                black_box(
                    cryptokit::rsa::RsaPrivateKey::generate(n, &[1, 0, 1], &mut rng).unwrap(),
                );
                true
            });
            let keys: Vec<cryptokit::rsa::RsaPrivateKey> = [512usize, 1024, 2048, 4096]
                .iter()
                .map(|&n| {
                    cryptokit::rsa::RsaPrivateKey::generate(n.max(1024), &[1, 0, 1], &mut Det(9))
                        .unwrap()
                })
                .collect();
            b.scale(
                "RSA private op (bits 1024..8192 n/a: 1024 to 4096 x2)",
                1024,
                0,
                |n| {
                    let idx = match n {
                        1024 => 1,
                        2048 => 2,
                        _ => 3,
                    };
                    black_box(
                        keys[idx]
                            .sign_pkcs1_v15(cryptokit::rsa::HashAlg::Sha256, &[0x5au8; 32])
                            .unwrap(),
                    );
                    true
                },
            );
        }
    }

    b.finish();
}

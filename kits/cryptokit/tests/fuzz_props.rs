//! Round 10 property tests: streaming against one-shot at random split points (every hash, HMAC, CMAC, XCBC, Poly1305,
//! XOFs, CRC-32), round trips of every block cipher and mode at random lengths, and big-integer arithmetic against a
//! reference. Deterministic; see `tests/common/fuzz.rs`.
//!
//! Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`).
#![cfg(feature = "full")]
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

#[path = "common/fuzz.rs"]
mod fuzz;

use cryptokit::aes::Aes;
use cryptokit::aria::Aria;
use cryptokit::bignum::Uint;
use cryptokit::blake2::{Blake2b, Blake2s};
use cryptokit::blockcipher::BlockCipher;
use cryptokit::camellia::Camellia;
use cryptokit::cast128::Cast128;
use cryptokit::cfb::{self, Segment};
use cryptokit::cmac::Cmac;
use cryptokit::ctr::Ctr;
use cryptokit::des::{Des, TripleDes};
use cryptokit::gost341194::Gost341194;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::kuznyechik::Kuznyechik;
use cryptokit::magma::Magma;
use cryptokit::md2::Md2;
use cryptokit::md4::Md4;
use cryptokit::md5::Md5;
use cryptokit::rc2::Rc2;
use cryptokit::rc5::Rc5;
use cryptokit::seed::Seed;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use cryptokit::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
use cryptokit::streebog::Streebog;
use cryptokit::xcbc::Xcbc;
use cryptokit::{cbc, crc32, ecb, ofb};
use fuzz::{Rng, guard, iters};

/// Cuts `data` at random points (some of them block edges, some empty), feeds the pieces.
fn pieces<'a>(rng: &mut Rng, data: &'a [u8], block: usize) -> Vec<&'a [u8]> {
    let mut cuts = vec![0usize, data.len()];
    for _ in 0..rng.below(8) {
        let c = if rng.chance(3) && !data.is_empty() {
            (rng.below(data.len() / block.max(1) + 1) * block).min(data.len())
        } else {
            rng.below(data.len() + 1)
        };
        cuts.push(c);
    }
    cuts.sort_unstable();
    cuts.windows(2).map(|w| &data[w[0]..w[1]]).collect()
}

fn hash_props<H: Hash>(name: &str, rng: &mut Rng, cases: usize) {
    for _ in 0..cases {
        let len = fuzz::pick_len(rng, H::BLOCK_LEN, 600);
        let data = rng.bytes(len);
        let want = H::digest(&data);
        assert_eq!(want.as_bytes().len(), H::OUTPUT_LEN, "{name}");
        let mut h = H::new();
        for p in pieces(rng, &data, H::BLOCK_LEN) {
            h.update(p);
        }
        let mid = h.clone();
        assert_eq!(
            h.finalize().as_bytes(),
            want.as_bytes(),
            "{name}: streaming at {len}"
        );
        // a clone taken mid-stream carries on independently
        let mut c = mid;
        c.update(b"more");
        let _ = c.finalize();
        // finalize_reset leaves a fresh state
        let mut h = H::new();
        h.update(&data);
        assert_eq!(h.finalize_reset().as_bytes(), want.as_bytes());
        assert_eq!(
            h.finalize_reset().as_bytes(),
            H::digest(&[]).as_bytes(),
            "{name}: reset state is the empty state"
        );
        // byte at a time
        if len <= 200 {
            let mut h = H::new();
            for b in &data {
                h.update(std::slice::from_ref(b));
            }
            assert_eq!(
                h.finalize().as_bytes(),
                want.as_bytes(),
                "{name}: bytewise at {len}"
            );
        }
        // HMAC streaming against one-shot
        let key = rng.vec_below(H::BLOCK_LEN * 2 + 5);
        let tag = Hmac::<H>::mac(&key, &data);
        let mut m = Hmac::<H>::new(&key);
        for p in pieces(rng, &data, H::BLOCK_LEN) {
            m.update(p);
        }
        assert_eq!(
            m.finalize().as_bytes(),
            tag.as_bytes(),
            "{name}: hmac streaming"
        );
        let mut m = Hmac::<H>::new(&key);
        m.update(&data);
        assert!(m.verify(tag.as_bytes()));
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn every_hash_streams_like_it_digests() {
    let mut rng = Rng::new(0x4A5);
    let n = iters(40);
    hash_props::<Sha1>("sha1", &mut rng, n);
    hash_props::<Md5>("md5", &mut rng, n);
    hash_props::<Md4>("md4", &mut rng, n);
    hash_props::<Md2>("md2", &mut rng, n);
    hash_props::<Sha224>("sha224", &mut rng, n);
    hash_props::<Sha256>("sha256", &mut rng, n);
    hash_props::<Sha384>("sha384", &mut rng, n);
    hash_props::<Sha512>("sha512", &mut rng, n);
    hash_props::<Sha512_224>("sha512/224", &mut rng, n);
    hash_props::<Sha512_256>("sha512/256", &mut rng, n);
    hash_props::<Blake2b<64>>("blake2b-512", &mut rng, n);
    hash_props::<Blake2b<32>>("blake2b-256", &mut rng, n);
    hash_props::<Blake2b<1>>("blake2b-8", &mut rng, n);
    hash_props::<Blake2s<32>>("blake2s-256", &mut rng, n);
    hash_props::<Blake2s<16>>("blake2s-128", &mut rng, n);
    hash_props::<Streebog<32>>("streebog256", &mut rng, n);
    hash_props::<Streebog<64>>("streebog512", &mut rng, n);
    hash_props::<Gost341194<true>>("gost94-cp", &mut rng, n);
    hash_props::<Gost341194<false>>("gost94-test", &mut rng, n);
}

#[test]
#[cfg_attr(miri, ignore)]
fn sha3_and_shake_stream_like_they_digest() {
    let mut rng = Rng::new(0x5A3);
    macro_rules! sha3 {
        ($t:ident) => {
            for _ in 0..iters(40) {
                let len = fuzz::pick_len(&mut rng, $t::RATE, 700);
                let data = rng.bytes(len);
                let mut a = $t::new();
                a.update(&data);
                let want = a.finalize();
                let mut b = $t::new();
                for p in pieces(&mut rng, &data, $t::RATE) {
                    b.update(p);
                }
                assert_eq!(b.finalize(), want, "{} at {len}", stringify!($t));
            }
        };
    }
    sha3!(Sha3_224);
    sha3!(Sha3_256);
    sha3!(Sha3_384);
    sha3!(Sha3_512);
    macro_rules! shake {
        ($t:ident) => {
            for _ in 0..iters(40) {
                let len = fuzz::pick_len(&mut rng, $t::RATE, 700);
                let data = rng.bytes(len);
                let outlen = fuzz::pick_len(&mut rng, $t::RATE, 700);
                let mut one = vec![0u8; outlen];
                let mut a = $t::new();
                a.absorb(&data);
                a.finalize_into(&mut one);
                // absorbed in pieces, squeezed in pieces
                let mut b = $t::new();
                for p in pieces(&mut rng, &data, $t::RATE) {
                    b.absorb(p);
                }
                let mut xof = b.finalize_xof();
                let mut many = vec![0u8; outlen];
                let mut at = 0;
                while at < outlen {
                    let n = rng.range(0, 200).min(outlen - at);
                    xof.squeeze(&mut many[at..at + n]);
                    at += n;
                }
                assert_eq!(
                    many,
                    one,
                    "{} squeeze split at {len}/{outlen}",
                    stringify!($t)
                );
            }
        };
    }
    shake!(Shake128);
    shake!(Shake256);
}

#[test]
#[cfg_attr(miri, ignore)]
fn macs_and_crc_stream_like_they_compute() {
    let mut rng = Rng::new(0xC4C);
    let cmac = Cmac::new(Aes::new(&rng.bytes(16)).unwrap()).unwrap();
    let cmac_k = Cmac::new(Kuznyechik::new(&rng.bytes(32)).unwrap()).unwrap();
    let cmac_m = Cmac::new(Magma::new(&rng.bytes(32)).unwrap()).unwrap();
    let xcbc = Xcbc::new(&rng.bytes(16)).unwrap();
    for _ in 0..iters(150) {
        let data = rng.blob(16, 400);
        let parts = pieces(&mut rng, &data, 16);
        let mut s = cmac.stream();
        parts.iter().for_each(|p| s.update(p));
        assert_eq!(s.finalize(), cmac.mac(&data));
        assert_eq!(cmac.mac_parts(&parts), cmac.mac(&data));
        assert!(cmac.verify_parts(&parts, &cmac.mac(&data)).is_ok());
        let mut s = cmac_k.stream();
        parts.iter().for_each(|p| s.update(p));
        assert_eq!(s.finalize(), cmac_k.mac(&data));
        let parts8 = pieces(&mut rng, &data, 8);
        let mut s = cmac_m.stream();
        parts8.iter().for_each(|p| s.update(p));
        assert_eq!(s.finalize(), cmac_m.mac(&data));
        let mut s = xcbc.stream();
        parts.iter().for_each(|p| s.update(p));
        assert_eq!(s.finalize(), xcbc.mac(&data));
        assert_eq!(xcbc.mac_parts(&parts), xcbc.mac(&data));
        assert_eq!(&xcbc.mac(&data)[..12], &xcbc.mac96(&data)[..]);
        // Poly1305
        let key: [u8; 32] = rng.array();
        let mut p = cryptokit::chacha::Poly1305::new(&key);
        for piece in &parts {
            p.update(piece);
        }
        assert_eq!(p.finalize(), cryptokit::chacha::poly1305(&key, &data));
        // CRC-32
        let mut crc = 0;
        for piece in &parts {
            crc = crc32::update(crc, piece);
        }
        assert_eq!(crc, crc32::crc32(&data));
    }
}

fn block_props<C: BlockCipher>(name: &str, c: &C, rng: &mut Rng)
where
    C::Block: PartialEq + std::fmt::Debug,
{
    let bl = C::BLOCK_LEN;
    for _ in 0..iters(40) {
        // single blocks, and a batch against the same blocks one by one
        let n = rng.range(0, 9);
        let mut blocks: Vec<C::Block> = (0..n)
            .map(|_| {
                let mut b = C::Block::default();
                rng.fill(b.as_mut());
                b
            })
            .collect();
        let orig = blocks.clone();
        c.encrypt_blocks(&mut blocks);
        let mut singles = orig.clone();
        for b in &mut singles {
            c.encrypt_block(b);
        }
        assert_eq!(blocks, singles, "{name}: batch against single");
        c.decrypt_blocks(&mut blocks);
        assert_eq!(blocks, orig, "{name}: decrypt after encrypt");
        // modes
        let mut iv = C::Block::default();
        rng.fill(iv.as_mut());
        let blocks_len = rng.range(0, 40) * bl;
        let pt = rng.bytes(blocks_len);
        let mut b = pt.clone();
        ecb::encrypt_in_place(c, &mut b).unwrap();
        ecb::decrypt_in_place(c, &mut b).unwrap();
        assert_eq!(b, pt, "{name}: ecb");
        let mut b = pt.clone();
        cbc::encrypt_in_place(c, &iv, &mut b).unwrap();
        if !pt.is_empty() {
            assert_ne!(b, pt, "{name}: cbc leaves the plaintext");
        }
        cbc::decrypt_in_place(c, &iv, &mut b).unwrap();
        assert_eq!(b, pt, "{name}: cbc");
        let any = rng.blob(bl, 300);
        for seg in [Segment::Block, Segment::Octet] {
            let mut b = any.clone();
            cfb::encrypt_in_place(c, &iv, &mut b, seg).unwrap();
            cfb::decrypt_in_place(c, &iv, &mut b, seg).unwrap();
            assert_eq!(b, any, "{name}: cfb {seg:?}");
        }
        let mut b = any.clone();
        let nbits = rng.below(any.len() * 8 + 1);
        cfb::encrypt_bits_in_place(c, &iv, &mut b, nbits).unwrap();
        cfb::decrypt_bits_in_place(c, &iv, &mut b, nbits).unwrap();
        assert_eq!(&b[..nbits / 8], &any[..nbits / 8], "{name}: cfb1");
        assert!(cfb::encrypt_bits_in_place(c, &iv, &mut b, any.len() * 8 + 1).is_err());
        let mut b = any.clone();
        ofb::apply_in_place(c, &iv, &mut b).unwrap();
        ofb::apply_in_place(c, &iv, &mut b).unwrap();
        assert_eq!(b, any, "{name}: ofb");
        // CTR in pieces against one shot
        let bits = (8 * bl) as u32;
        let mut one = any.clone();
        Ctr::new(c, &iv, bits).unwrap().apply(&mut one).unwrap();
        let mut two = any.clone();
        let mut ctr = Ctr::new(c, &iv, bits).unwrap();
        let mut at = 0;
        while at < two.len() {
            let n = rng.range(0, 40).min(two.len() - at);
            ctr.apply(&mut two[at..at + n]).unwrap();
            at += n;
        }
        assert_eq!(one, two, "{name}: ctr split");
        let mut back = one.clone();
        Ctr::new(c, &iv, bits).unwrap().apply(&mut back).unwrap();
        assert_eq!(back, any, "{name}: ctr");
        // widths: 0 and over-wide are errors
        assert!(Ctr::new(c, &iv, 0).is_err());
        assert!(Ctr::new(c, &iv, bits + 1).is_err());
        // a narrow counter refuses to wrap: 8 bits is 256 blocks
        let mut small = Ctr::new(c, &iv, 8).unwrap();
        let mut big = vec![0u8; 257 * bl];
        assert!(
            small.apply(&mut big).is_err() || bl == 0,
            "{name}: an 8-bit counter wrapped"
        );
        // lengths that are not a multiple of the block are errors for ecb and cbc
        if bl > 1 {
            let mut odd = rng.bytes(bl + 1);
            assert!(ecb::encrypt_in_place(c, &mut odd).is_err());
            assert!(cbc::encrypt_in_place(c, &iv, &mut odd).is_err());
            assert!(cbc::decrypt_in_place(c, &iv, &mut odd).is_err());
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn every_block_cipher_and_mode_round_trips() {
    let mut rng = Rng::new(0xB10C);
    for l in [16usize, 24, 32] {
        block_props(
            &format!("aes{l}"),
            &Aes::new(&rng.bytes(l)).unwrap(),
            &mut rng,
        );
        block_props(
            &format!("camellia{l}"),
            &Camellia::new(&rng.bytes(l)).unwrap(),
            &mut rng,
        );
        block_props(
            &format!("aria{l}"),
            &Aria::new(&rng.bytes(l)).unwrap(),
            &mut rng,
        );
    }
    block_props("des", &Des::new(&rng.bytes(8)).unwrap(), &mut rng);
    for l in [16usize, 24] {
        block_props(
            &format!("3des{l}"),
            &TripleDes::new(&rng.bytes(l)).unwrap(),
            &mut rng,
        );
    }
    block_props("seed", &Seed::new(&rng.bytes(16)).unwrap(), &mut rng);
    for l in [5usize, 8, 12, 16] {
        block_props(
            &format!("cast{l}"),
            &Cast128::new(&rng.bytes(l)).unwrap(),
            &mut rng,
        );
    }
    for (l, bits) in [
        (1usize, 8usize),
        (8, 64),
        (16, 128),
        (16, 1024),
        (128, 1024),
    ] {
        block_props(
            &format!("rc2-{l}-{bits}"),
            &Rc2::new(&rng.bytes(l), bits).unwrap(),
            &mut rng,
        );
    }
    for (l, r) in [(1usize, 12usize), (16, 12), (16, 20), (255, 0), (5, 255)] {
        block_props(
            &format!("rc5-{l}-{r}"),
            &Rc5::new(&rng.bytes(l), r).unwrap(),
            &mut rng,
        );
    }
    block_props(
        "kuznyechik",
        &Kuznyechik::new(&rng.bytes(32)).unwrap(),
        &mut rng,
    );
    block_props("magma", &Magma::new(&rng.bytes(32)).unwrap(), &mut rng);
}

#[test]
#[cfg_attr(miri, ignore)]
fn cipher_constructors_take_exactly_their_key_lengths() {
    let mut rng = Rng::new(0xC0DE);
    for l in 0..=300usize {
        let k = rng.bytes(l);
        assert_eq!(Aes::new(&k).is_ok(), matches!(l, 16 | 24 | 32), "aes {l}");
        assert_eq!(
            Camellia::new(&k).is_ok(),
            matches!(l, 16 | 24 | 32),
            "camellia {l}"
        );
        assert_eq!(Aria::new(&k).is_ok(), matches!(l, 16 | 24 | 32), "aria {l}");
        assert_eq!(Des::new(&k).is_ok(), l == 8, "des {l}");
        let _ = guard("3des", || TripleDes::new(&k));
        assert_eq!(Seed::new(&k).is_ok(), l == 16, "seed {l}");
        let _ = guard("cast", || Cast128::new(&k));
        assert_eq!(Kuznyechik::new(&k).is_ok(), l == 32, "kuznyechik {l}");
        assert_eq!(Magma::new(&k).is_ok(), l == 32, "magma {l}");
        for bits in [0usize, 1, 8, 64, 1023, 1024, 1025, usize::MAX] {
            let _ = guard("rc2", || Rc2::new(&k, bits));
        }
        for rounds in [0usize, 1, 12, 255, 256, 1000, usize::MAX] {
            let _ = guard("rc5", || Rc5::new(&k, rounds));
        }
    }
}

// ---- big integers against a reference ----------------------------------------------------------------------------

/// Schoolbook reference on little-endian `u32` limbs: independent of the crate's 64-bit-limb code.
mod reference {
    pub fn from_be(b: &[u8]) -> Vec<u32> {
        let mut v: Vec<u32> = b
            .rchunks(4)
            .map(|c| c.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x)))
            .collect();
        trim(&mut v);
        v
    }
    pub fn to_be(v: &[u32]) -> Vec<u8> {
        let mut out: Vec<u8> = v.iter().rev().flat_map(|w| w.to_be_bytes()).collect();
        let skip = out.iter().take_while(|&&b| b == 0).count();
        out.drain(..skip);
        out
    }
    pub fn trim(v: &mut Vec<u32>) {
        while v.last() == Some(&0) {
            v.pop();
        }
    }
    pub fn cmp(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.iter().rev().cmp(b.iter().rev()))
    }
    pub fn add(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::new();
        let mut carry = 0u64;
        for i in 0..a.len().max(b.len()) {
            let s = u64::from(*a.get(i).unwrap_or(&0)) + u64::from(*b.get(i).unwrap_or(&0)) + carry;
            out.push(s as u32);
            carry = s >> 32;
        }
        out.push(carry as u32);
        trim(&mut out);
        out
    }
    pub fn sub(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::new();
        let mut borrow = 0i64;
        for i in 0..a.len() {
            let mut d = i64::from(a[i]) - i64::from(*b.get(i).unwrap_or(&0)) - borrow;
            borrow = i64::from(d < 0);
            if d < 0 {
                d += 1 << 32;
            }
            out.push(d as u32);
        }
        trim(&mut out);
        out
    }
    pub fn mul(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = vec![0u32; a.len() + b.len() + 1];
        for (i, &x) in a.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &y) in b.iter().enumerate() {
                let t = u64::from(out[i + j]) + u64::from(x) * u64::from(y) + carry;
                out[i + j] = t as u32;
                carry = t >> 32;
            }
            let mut k = i + b.len();
            while carry > 0 {
                let t = u64::from(out[k]) + carry;
                out[k] = t as u32;
                carry = t >> 32;
                k += 1;
            }
        }
        trim(&mut out);
        out
    }
    /// Bit-at-a-time long division: slow and obviously right.
    pub fn divrem(a: &[u32], d: &[u32]) -> (Vec<u32>, Vec<u32>) {
        let mut q = vec![0u32; a.len()];
        let mut r: Vec<u32> = Vec::new();
        for bit in (0..a.len() * 32).rev() {
            // r = r * 2 + bit
            let mut carry = (a[bit / 32] >> (bit % 32)) & 1;
            for w in r.iter_mut() {
                let c = *w >> 31;
                *w = (*w << 1) | carry;
                carry = c;
            }
            if carry != 0 {
                r.push(carry);
            }
            trim(&mut r);
            if cmp(&r, d) != std::cmp::Ordering::Less {
                r = sub(&r, d);
                q[bit / 32] |= 1 << (bit % 32);
            }
        }
        trim(&mut q);
        (q, r)
    }
}

fn rand_uint(rng: &mut Rng, max_bytes: usize) -> (Uint, Vec<u8>) {
    let len = *rng.pick(&[
        0usize, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 65, 127, 128, 129,
    ]);
    let len = len.min(max_bytes);
    let mut b = rng.nasty_bytes(len);
    if rng.chance(8) && !b.is_empty() {
        b[0] = 0; // a leading zero is legal
    }
    (Uint::from_be_bytes(&b).unwrap(), b)
}

#[test]
#[cfg_attr(miri, ignore)]
fn bignum_matches_a_schoolbook_reference() {
    use reference as r;
    let mut rng = Rng::new(0xB16);
    for _ in 0..iters(2000) {
        let (a, ab) = rand_uint(&mut rng, 129);
        let (b, bb) = rand_uint(&mut rng, 129);
        let (ra, rb) = (r::from_be(&ab), r::from_be(&bb));
        assert_eq!(a.to_be_bytes(), r::to_be(&ra), "round trip of the encoding");
        assert_eq!(a.cmp(&b), r::cmp(&ra, &rb), "ordering");
        assert_eq!(
            a.add(&b).unwrap().to_be_bytes(),
            r::to_be(&r::add(&ra, &rb)),
            "add"
        );
        if a >= b {
            assert_eq!(
                a.sub(&b).unwrap().to_be_bytes(),
                r::to_be(&r::sub(&ra, &rb)),
                "sub"
            );
        } else {
            assert!(a.sub(&b).is_err());
        }
        assert_eq!(
            a.mul(&b).unwrap().to_be_bytes(),
            r::to_be(&r::mul(&ra, &rb)),
            "mul"
        );
        if b.is_zero() {
            assert!(a.divrem(&b).is_err());
            assert!(a.rem(&b).is_err());
        } else {
            let (q, rem) = a.divrem(&b).unwrap();
            let (rq, rr) = r::divrem(&ra, &rb);
            assert_eq!(q.to_be_bytes(), r::to_be(&rq), "div");
            assert_eq!(rem.to_be_bytes(), r::to_be(&rr), "rem");
            assert_eq!(a.rem(&b).unwrap(), rem);
        }
        // shifts
        let n = rng.below(300);
        let shifted = a.shl(n).unwrap();
        assert_eq!(shifted.shr(n), a, "shl then shr");
        let two_n = {
            let mut p = vec![0u32; n / 32 + 1];
            p[n / 32] = 1 << (n % 32);
            p
        };
        assert_eq!(
            shifted.to_be_bytes(),
            r::to_be(&r::mul(&ra, &two_n)),
            "shl is multiplication by 2^n"
        );
        assert_eq!(
            a.shr(n).to_be_bytes(),
            r::to_be(&r::divrem(&ra, &two_n).0),
            "shr is division by 2^n"
        );
        // bits and bit()
        let bits = a.bits();
        if bits > 0 {
            assert!(a.bit(bits - 1));
        }
        assert!(!a.bit(bits));
        assert!(!a.bit(usize::MAX));
        // padded encodings
        let min = a.to_be_bytes();
        for pad in [0usize, 1, 7] {
            let p = a.to_be_bytes_padded(min.len() + pad).unwrap();
            assert_eq!(p.len(), min.len() + pad);
            assert_eq!(Uint::from_be_bytes(&p).unwrap(), a);
        }
        if !min.is_empty() {
            assert!(a.to_be_bytes_padded(min.len() - 1).is_err());
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn modular_arithmetic_obeys_its_identities() {
    use reference as r;
    let mut rng = Rng::new(0x30D);
    for _ in 0..iters(300) {
        let (a, ab) = rand_uint(&mut rng, 65);
        let (b, bb) = rand_uint(&mut rng, 65);
        let (mut m, mut mb) = rand_uint(&mut rng, 65);
        if m.bits() < 2 {
            mb = vec![0x80 | rng.byte(), rng.byte() | 1];
            m = Uint::from_be_bytes(&mb).unwrap();
        }
        let (ra, rb, rm) = (r::from_be(&ab), r::from_be(&bb), r::from_be(&mb));
        // mod_mul
        let want = r::divrem(&r::mul(&ra, &rb), &rm).1;
        assert_eq!(
            a.mod_mul(&b, &m).unwrap().to_be_bytes(),
            r::to_be(&want),
            "mod_mul"
        );
        // mod_exp against square-and-multiply on the reference, for exponents up to 64 bits
        let e = rng.u64() >> rng.below(64);
        let mut acc = r::divrem(&[1], &rm).1;
        let base = r::divrem(&ra, &rm).1;
        for bit in (0..64).rev() {
            acc = r::divrem(&r::mul(&acc, &acc), &rm).1;
            if (e >> bit) & 1 == 1 {
                acc = r::divrem(&r::mul(&acc, &base), &rm).1;
            }
        }
        let eu = Uint::from_u64(e);
        if m.is_odd() {
            assert_eq!(
                a.mod_exp(&eu, &m).unwrap().to_be_bytes(),
                r::to_be(&acc),
                "mod_exp odd modulus"
            );
            let reduced = a.rem(&m).unwrap();
            if eu.bits() <= m.bits() {
                assert_eq!(
                    reduced.mod_exp_secret(&eu, &m).unwrap().to_be_bytes(),
                    r::to_be(&acc),
                    "mod_exp_secret"
                );
            } else {
                assert!(
                    reduced.mod_exp_secret(&eu, &m).is_err(),
                    "an exponent longer than the modulus is refused"
                );
            }
        } else {
            let _ = guard("modexp-even", || a.mod_exp(&eu, &m));
        }
        // inverse: when it exists the product is one
        if let Ok(inv) = a.mod_inverse(&m) {
            assert!(a.mod_mul(&inv, &m).unwrap().is_one(), "inverse");
            assert!(inv < m);
        }
    }
    // primality against trial division below 2^20
    for n in 0u64..4000 {
        let want = n >= 2 && (2..).take_while(|d| d * d <= n).all(|d| n % d != 0);
        assert_eq!(
            Uint::from_u64(n).is_probable_prime(8),
            want,
            "primality of {n}"
        );
    }
    for _ in 0..iters(200) {
        let n = rng.u64() >> 44;
        let want = n >= 2 && (2..).take_while(|d| d * d <= n).all(|d| n % d != 0);
        assert_eq!(
            Uint::from_u64(n).is_probable_prime(10),
            want,
            "primality of {n}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn oversized_integers_are_errors_not_allocations() {
    let huge = vec![0xffu8; 4096];
    assert!(Uint::from_be_bytes(&huge).is_err());
    assert!(Uint::from_be_bytes(&vec![0u8; 1 << 22]).unwrap().is_zero());
    let mut lead = vec![0u8; 1 << 22];
    lead.push(1);
    assert_eq!(Uint::from_be_bytes(&lead).unwrap(), Uint::one());
    let max = Uint::from_be_bytes(&vec![0xffu8; 2048]).unwrap();
    assert!(max.mul(&max).is_err() || max.mul(&max).unwrap().bits() <= 32768);
    for n in [1usize << 20, 1 << 40, usize::MAX / 2, usize::MAX] {
        assert!(guard("shl", || Uint::one().shl(n)).is_err());
        assert!(guard("shr", || Uint::one().shr(n)).is_zero());
    }
    assert!(Uint::one().shl(16000).is_ok());
    let _ = guard("shl", || max.shl(usize::MAX));
}

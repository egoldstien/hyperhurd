//! Cross-implementation differential tests of the symmetric ciphers and modes, hashes, MACs and KDFs against OpenSSL
//! 3.5.6, used only as a test-data oracle (`tests/data/ossl_sym_oracle.py` wrote the `tests/data/ossl_sym_*.tsv` tables;
//! these tests read the tables and need neither the script nor OpenSSL). The tables are **oracle data, not published
//! vectors**; `docs/notes/crosscheck-sym.md` has the table of what was swept and the result.
//!
//! Inputs are not stored in the tables: a row carries a length and a 32-bit seed, and [`pat`] expands them (the same
//! xorshift32 as the script).

#![allow(
    clippy::pedantic,
    dead_code,
    unused_imports,
    unused_variables,
    unused_mut,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::items_after_statements,
    clippy::similar_names,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    reason = "long table-driven tests; feature-gated sections leave helpers unused"
)]
use std::collections::BTreeMap;

fn h(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The shared input expansion (`pat` in the script): xorshift32 from `seed`, one octet per step, the top octet of the state.
fn pat(seed: u32, n: usize) -> Vec<u8> {
    let mut x = if seed == 0 { 1 } else { seed };
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .collect()
}

/// Chunk sizes for the streaming checks: a repeating pattern that crosses every block boundary of 8, 16, 64, 128 octets.
fn chunks(len: usize, salt: usize) -> Vec<usize> {
    const SIZES: [usize; 13] = [1, 3, 7, 8, 9, 15, 16, 17, 31, 63, 64, 65, 129];
    let mut out = Vec::new();
    let mut left = len;
    let mut i = salt;
    while left > 0 {
        let c = SIZES[i % SIZES.len()].min(left);
        out.push(c);
        left -= c;
        i += 1;
    }
    out
}

fn rows_of(text: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('|').collect())
}

/// Counts the rows checked per label, for the summary the notes file records (`cargo test -- --nocapture`).
#[derive(Default)]
struct Counts(BTreeMap<String, usize>);

impl Counts {
    fn add(&mut self, label: impl Into<String>) {
        *self.0.entry(label.into()).or_insert(0) += 1;
    }
    fn report(&self, what: &str) {
        let total: usize = self.0.values().sum();
        println!("{what}: {total} rows");
        for (k, v) in &self.0 {
            println!("  {k}: {v}");
        }
    }
}

// ------------------------------------------------------------------------------------------------------------------
// ciphers and modes
// ------------------------------------------------------------------------------------------------------------------
#[cfg(all(
    feature = "aes",
    feature = "ecb",
    feature = "cfb",
    feature = "ofb",
    feature = "cmac",
    feature = "ctr",
    feature = "ccm",
    feature = "kw",
    feature = "cts",
    feature = "gcm",
    feature = "ocb"
))]
mod ciphers {
    use super::*;
    use cryptokit::blockcipher::BlockCipher;
    use cryptokit::cfb::Segment;

    struct Row {
        cipher: &'static str,
        mode: &'static str,
        key: Vec<u8>,
        iv: Vec<u8>,
        param: &'static str,
        aadlen: usize,
        taglen: usize,
        len: usize,
        seed: u32,
        out: Vec<u8>,
        tag: Vec<u8>,
    }

    impl Row {
        fn input(&self) -> Vec<u8> {
            pat(self.seed, self.len)
        }
        fn aad(&self) -> Vec<u8> {
            pat(self.seed + 500_000, self.aadlen)
        }
    }

    fn rows() -> Vec<Row> {
        rows_of(include_str!("data/ossl_sym_cipher.tsv"))
            .map(|f| {
                assert_eq!(f.len(), 11, "{f:?}");
                Row {
                    cipher: f[0],
                    mode: f[1],
                    key: h(f[2]),
                    iv: h(f[3]),
                    param: f[4],
                    aadlen: f[5].parse().unwrap(),
                    taglen: f[6].parse().unwrap(),
                    len: f[7].parse().unwrap(),
                    seed: f[8].parse().unwrap(),
                    out: h(f[9]),
                    tag: h(f[10]),
                }
            })
            .collect()
    }

    fn blk<C: BlockCipher>(v: &[u8]) -> C::Block {
        let mut b = C::Block::default();
        b.as_mut().copy_from_slice(v);
        b
    }

    /// A bit-exact comparison of the first `nbits` bits (MSB first) of two buffers.
    fn same_bits(a: &[u8], b: &[u8], nbits: usize) -> bool {
        let full = nbits / 8;
        if a[..full] != b[..full] {
            return false;
        }
        let rem = nbits % 8;
        rem == 0 || (a[full] ^ b[full]) >> (8 - rem) == 0
    }

    /// The modes that are generic over the block length (8 or 16 octets).
    fn generic<C: BlockCipher>(c: &C, r: &Row, n: &mut Counts, label: &str) -> bool {
        let input = r.input();
        let mut buf = input.clone();
        match r.mode {
            "ecb" => {
                cryptokit::ecb::encrypt_in_place(c, &mut buf).unwrap();
                assert_eq!(buf, r.out, "{label} ecb len {}", r.len);
                cryptokit::ecb::decrypt_in_place(c, &mut buf).unwrap();
                assert_eq!(buf, input);
            }
            "cbc" => {
                let iv = blk::<C>(&r.iv);
                cryptokit::cbc::encrypt_in_place(c, &iv, &mut buf).unwrap();
                assert_eq!(buf, r.out, "{label} cbc len {}", r.len);
                cryptokit::cbc::decrypt_in_place(c, &iv, &mut buf).unwrap();
                assert_eq!(buf, input);
            }
            "cfb" | "cfb8" | "cfb1" => {
                let seg = match r.mode {
                    "cfb" => Segment::Block,
                    "cfb8" => Segment::Octet,
                    _ => Segment::Bit,
                };
                let iv = blk::<C>(&r.iv);
                cryptokit::cfb::encrypt_in_place(c, &iv, &mut buf, seg).unwrap();
                assert_eq!(buf, r.out, "{label} {} len {}", r.mode, r.len);
                cryptokit::cfb::decrypt_in_place(c, &iv, &mut buf, seg).unwrap();
                assert_eq!(buf, input);
            }
            "cfb1bits" => {
                let nbits: usize = r.param.parse().unwrap();
                let iv = blk::<C>(&r.iv);
                cryptokit::cfb::encrypt_bits_in_place(c, &iv, &mut buf, nbits).unwrap();
                assert!(same_bits(&buf, &r.out, nbits), "{label} cfb1 bits {nbits}");
                cryptokit::cfb::decrypt_bits_in_place(c, &iv, &mut buf, nbits).unwrap();
                assert!(same_bits(&buf, &input, nbits));
            }
            "ofb" => {
                let iv = blk::<C>(&r.iv);
                cryptokit::ofb::apply_in_place(c, &iv, &mut buf).unwrap();
                assert_eq!(buf, r.out, "{label} ofb len {}", r.len);
                cryptokit::ofb::apply_in_place(c, &iv, &mut buf).unwrap();
                assert_eq!(buf, input);
            }
            "cmac" => {
                let m = cryptokit::cmac::Cmac::new(c).unwrap();
                let tag = m.mac(&input);
                assert_eq!(tag.as_ref(), &r.out[..], "{label} cmac len {}", r.len);
                m.verify(&input, &r.out).unwrap();
                // streaming at awkward boundaries
                let mut s = m.stream();
                let mut off = 0;
                for c in chunks(input.len(), r.len) {
                    s.update(&input[off..off + c]);
                    off += c;
                }
                assert_eq!(
                    s.finalize().as_ref(),
                    &r.out[..],
                    "{label} cmac stream len {}",
                    r.len
                );
                // a flipped tag bit is refused
                let mut bad = r.out.clone();
                bad[0] ^= 1;
                assert!(m.verify(&input, &bad).is_err());
            }
            "cts" => {
                use cryptokit::cts::{Variant, decrypt_in_place, encrypt_in_place};
                let v = match r.param {
                    "CS1" => Variant::Cs1,
                    "CS2" => Variant::Cs2,
                    _ => Variant::Cs3,
                };
                let iv = blk::<C>(&r.iv);
                encrypt_in_place(c, &iv, v, &mut buf).unwrap();
                assert_eq!(buf, r.out, "{label} cts {} len {}", r.param, r.len);
                decrypt_in_place(c, &iv, v, &mut buf).unwrap();
                assert_eq!(buf, input);
            }
            _ => return false,
        }
        n.add(format!(
            "{label} {}{}",
            r.mode,
            if r.param.is_empty() || r.mode == "cfb1bits" {
                String::new()
            } else {
                format!(" [{}]", r.param)
            }
        ));
        true
    }

    /// CTR, GCM, CCM, OCB over a 128-bit-block cipher.
    fn wide<C: BlockCipher<Block = [u8; 16]>>(c: &C, r: &Row, n: &mut Counts, label: &str) -> bool {
        let input = r.input();
        let aad = r.aad();
        let mut buf = input.clone();
        match r.mode {
            "ctr" => {
                let iv: [u8; 16] = r.iv[..].try_into().unwrap();
                // the whole 128-bit counter, big-endian, as OpenSSL increments it. A wrap of the whole counter is not
                // allowed here (TooLong) so it is made in two halves where needed: see below.
                let blocks = r.len.div_ceil(16) as u128;
                let start = u128::from_be_bytes(iv);
                let wraps = blocks > 0 && start.checked_add(blocks - 1).is_none();
                if wraps {
                    // the counter wraps to zero inside the message: the first part up to the wrap, the second from zero
                    let first = ((u128::MAX - start) + 1) as usize * 16;
                    let first = first.min(buf.len());
                    let (a, b) = buf.split_at_mut(first);
                    cryptokit::ctr::apply_in_place(c, &iv, 128, a).unwrap();
                    cryptokit::ctr::apply_in_place(c, &[0; 16], 128, b).unwrap();
                    assert_eq!(buf, r.out, "{label} ctr wrap len {}", r.len);
                    n.add(format!("{label} ctr (counter wraps)"));
                    return true;
                }
                cryptokit::ctr::apply_in_place(c, &iv, 128, &mut buf).unwrap();
                assert_eq!(buf, r.out, "{label} ctr len {}", r.len);
                cryptokit::ctr::apply_in_place(c, &iv, 128, &mut buf).unwrap();
                assert_eq!(buf, input);
                // streaming
                let mut s = cryptokit::ctr::Ctr::new(c, &iv, 128).unwrap();
                let mut off = 0;
                let mut b2 = input.clone();
                for k in chunks(b2.len(), r.len + 1) {
                    s.apply(&mut b2[off..off + k]).unwrap();
                    off += k;
                }
                assert_eq!(b2, r.out, "{label} ctr stream len {}", r.len);
            }
            "gcm" => {
                let g = cryptokit::gcm::GcmWith::new(c).unwrap();
                let mut tag = vec![0u8; r.taglen];
                g.seal_detached(&r.iv, &aad, &mut buf, &mut tag).unwrap();
                assert_eq!(buf, r.out, "{label} gcm ct len {} iv {}", r.len, r.iv.len());
                assert_eq!(
                    tag,
                    r.tag,
                    "{label} gcm tag len {} iv {}",
                    r.len,
                    r.iv.len()
                );
                g.open_detached(&r.iv, &aad, &mut buf, &tag).unwrap();
                assert_eq!(buf, input);
                let mut bad = tag.clone();
                bad[r.taglen - 1] ^= 0x80;
                let mut ct = r.out.clone();
                assert!(g.open_detached(&r.iv, &aad, &mut ct, &bad).is_err());
                assert_eq!(ct, r.out, "failed open leaves the ciphertext");
            }
            "ccm" => {
                let g = cryptokit::ccm::Ccm::new(c);
                let mut tag = vec![0u8; r.taglen];
                g.seal_detached(&r.iv, &aad, &mut buf, &mut tag).unwrap();
                assert_eq!(
                    buf,
                    r.out,
                    "{label} ccm ct len {} nonce {}",
                    r.len,
                    r.iv.len()
                );
                assert_eq!(
                    tag,
                    r.tag,
                    "{label} ccm tag len {} nonce {} tag {}",
                    r.len,
                    r.iv.len(),
                    r.taglen
                );
                g.open_detached(&r.iv, &aad, &mut buf, &tag).unwrap();
                assert_eq!(buf, input);
                let mut bad = tag.clone();
                bad[0] ^= 1;
                let mut ct = r.out.clone();
                assert!(g.open_detached(&r.iv, &aad, &mut ct, &bad).is_err());
            }
            "ocb" => {
                let g = cryptokit::ocb::Ocb::new(c, r.taglen).unwrap();
                let mut tag = vec![0u8; r.taglen];
                g.seal_detached(&r.iv, &aad, &mut buf, &mut tag).unwrap();
                assert_eq!(
                    buf,
                    r.out,
                    "{label} ocb ct len {} nonce {}",
                    r.len,
                    r.iv.len()
                );
                assert_eq!(
                    tag,
                    r.tag,
                    "{label} ocb tag len {} nonce {} taglen {}",
                    r.len,
                    r.iv.len(),
                    r.taglen
                );
                g.open_detached(&r.iv, &aad, &mut buf, &tag).unwrap();
                assert_eq!(buf, input);
                let mut bad = tag.clone();
                bad[0] ^= 1;
                let mut ct = r.out.clone();
                assert!(g.open_detached(&r.iv, &aad, &mut ct, &bad).is_err());
            }
            _ => return false,
        }
        n.add(format!("{label} {}", r.mode));
        true
    }

    /// AES only: key wrap, key wrap with padding, SIV.
    fn aes_only(r: &Row, n: &mut Counts) -> bool {
        use cryptokit::aes::Aes;
        let c = Aes::new(&r.key).unwrap();
        let input = r.input();
        match r.mode {
            "wrap" => {
                let w = if r.iv.is_empty() {
                    cryptokit::keywrap::wrap(&c, &input).unwrap()
                } else {
                    let iv: [u8; 8] = r.iv[..].try_into().unwrap();
                    cryptokit::keywrap::wrap_with_iv(&c, &iv, &input).unwrap()
                };
                assert_eq!(w, r.out, "aes wrap len {}", r.len);
                let u = if r.iv.is_empty() {
                    cryptokit::keywrap::unwrap(&c, &w).unwrap()
                } else {
                    let iv: [u8; 8] = r.iv[..].try_into().unwrap();
                    cryptokit::keywrap::unwrap_with_iv(&c, &iv, &w).unwrap()
                };
                assert_eq!(u, input);
                let mut bad = w.clone();
                bad[3] ^= 1;
                assert!(cryptokit::keywrap::unwrap(&c, &bad).is_err() || !r.iv.is_empty());
            }
            "wrappad" => {
                let w = cryptokit::keywrap::wrap_with_padding(&c, &input).unwrap();
                assert_eq!(w, r.out, "aes wrap-pad len {}", r.len);
                assert_eq!(
                    cryptokit::keywrap::unwrap_with_padding(&c, &w).unwrap(),
                    input
                );
            }
            _ => return false,
        }
        n.add(format!("aes {}", r.mode));
        true
    }

    #[cfg(feature = "siv")]
    fn siv(r: &Row, n: &mut Counts) {
        let s = cryptokit::siv::Siv::new(&r.key).unwrap();
        let input = r.input();
        let lens: Vec<usize> = if r.param.is_empty() {
            vec![]
        } else {
            r.param.split(',').map(|x| x.parse().unwrap()).collect()
        };
        let ads: Vec<Vec<u8>> = lens
            .iter()
            .enumerate()
            .map(|(j, &l)| pat(r.seed + 7000 + j as u32, l))
            .collect();
        let refs: Vec<&[u8]> = ads.iter().map(Vec::as_slice).collect();
        let mut buf = input.clone();
        let v = s.encrypt_detached(&refs, &mut buf).unwrap();
        assert_eq!(buf, r.out, "siv body len {} ads {}", r.len, lens.len());
        assert_eq!(
            v.to_vec(),
            r.tag,
            "siv tag len {} ads {}",
            r.len,
            lens.len()
        );
        s.decrypt_detached(&refs, &mut buf, &v).unwrap();
        assert_eq!(buf, input);
        let sealed = s.seal(&refs, &input).unwrap();
        assert_eq!(&sealed[..16], &r.tag[..]);
        assert_eq!(s.open(&refs, &sealed).unwrap(), input);
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(s.open(&refs, &bad).is_err());
        n.add("aes siv");
    }

    #[test]
    fn symmetric_ciphers_and_modes_match_openssl() {
        let mut n = Counts::default();
        let mut unhandled = Vec::new();
        for r in rows() {
            let ok = match r.cipher {
                "aes" => match r.mode {
                    "wrap" | "wrappad" => aes_only(&r, &mut n),
                    #[cfg(feature = "siv")]
                    "siv" => {
                        siv(&r, &mut n);
                        true
                    }
                    _ => {
                        let c = cryptokit::aes::Aes::new(&r.key).unwrap();
                        generic(&c, &r, &mut n, "aes") || wide(&c, &r, &mut n, "aes")
                    }
                },
                #[cfg(feature = "camellia")]
                "camellia" => {
                    let c = cryptokit::camellia::Camellia::new(&r.key).unwrap();
                    generic(&c, &r, &mut n, "camellia") || wide(&c, &r, &mut n, "camellia")
                }
                #[cfg(feature = "aria")]
                "aria" => {
                    let c = cryptokit::aria::Aria::new(&r.key).unwrap();
                    generic(&c, &r, &mut n, "aria") || wide(&c, &r, &mut n, "aria")
                }
                #[cfg(feature = "seed")]
                "seed" => {
                    let c = cryptokit::seed::Seed::new(&r.key).unwrap();
                    generic(&c, &r, &mut n, "seed") || wide(&c, &r, &mut n, "seed")
                }
                #[cfg(feature = "chacha")]
                "chacha" => {
                    use cryptokit::aead::Aead;
                    let input = r.input();
                    let key: [u8; 32] = r.key[..].try_into().unwrap();
                    let mut buf = input.clone();
                    if r.mode == "stream" {
                        let counter = u32::from_le_bytes(r.iv[..4].try_into().unwrap());
                        let nonce: [u8; 12] = r.iv[4..].try_into().unwrap();
                        cryptokit::chacha::chacha20_xor(&key, counter, &nonce, &mut buf).unwrap();
                        assert_eq!(buf, r.out, "chacha20 counter {counter} len {}", r.len);
                    } else {
                        let c = cryptokit::chacha::ChaCha20Poly1305::new(&key).unwrap();
                        let mut tag = [0u8; 16];
                        c.seal_detached(&r.iv, &r.aad(), &mut buf, &mut tag)
                            .unwrap();
                        assert_eq!(buf, r.out, "chacha20-poly1305 ct len {}", r.len);
                        assert_eq!(
                            tag.to_vec(),
                            r.tag,
                            "chacha20-poly1305 tag len {} aad {}",
                            r.len,
                            r.aadlen
                        );
                        c.open_detached(&r.iv, &r.aad(), &mut buf, &tag).unwrap();
                        assert_eq!(buf, input);
                    }
                    n.add(format!("chacha {}", r.mode));
                    true
                }
                #[cfg(feature = "des")]
                "des" => {
                    let c = cryptokit::des::Des::new(&r.key).unwrap();
                    generic(&c, &r, &mut n, "des")
                }
                #[cfg(feature = "des")]
                "des3" | "des2" => {
                    let c = cryptokit::des::TripleDes::new(&r.key).unwrap();
                    generic(&c, &r, &mut n, r.cipher)
                }
                #[cfg(feature = "rc2")]
                "rc2" => {
                    let bits: usize = r.param.strip_prefix("bits=").unwrap().parse().unwrap();
                    let c = cryptokit::rc2::Rc2::new(&r.key, bits).unwrap();
                    generic(&c, &r, &mut n, "rc2")
                }
                #[cfg(feature = "rc5")]
                "rc5" => {
                    let rounds: usize = r.param.strip_prefix("rounds=").unwrap().parse().unwrap();
                    let c = cryptokit::rc5::Rc5::new(&r.key, rounds).unwrap();
                    generic(&c, &r, &mut n, "rc5")
                }
                #[cfg(feature = "cast128")]
                "cast5" => {
                    let c = cryptokit::cast128::Cast128::new(&r.key).unwrap();
                    generic(&c, &r, &mut n, "cast5")
                }
                _ => continue,
            };
            if !ok {
                unhandled.push(format!("{} {}", r.cipher, r.mode));
            }
        }
        n.report("ciphers");
        assert!(unhandled.is_empty(), "unhandled rows: {unhandled:?}");
    }
}

// ------------------------------------------------------------------------------------------------------------------
// hashes, XOFs, BLAKE2
// ------------------------------------------------------------------------------------------------------------------

/// Runs `$body` once with `$T` the hash type of the table name `$name`; evaluates to `false` for a name whose feature is
/// off (`true` otherwise) so a build with fewer features skips those rows.
#[allow(unused_macros)]
macro_rules! with_hash {
    ($name:expr, $T:ident => $body:block) => {
        match $name {
            #[cfg(feature = "md4")]
            "md4" => {
                type $T = cryptokit::md4::Md4;
                $body
                true
            }
            #[cfg(feature = "md5")]
            "md5" => {
                type $T = cryptokit::md5::Md5;
                $body
                true
            }
            #[cfg(feature = "sha1")]
            "sha1" => {
                type $T = cryptokit::sha1::Sha1;
                $body
                true
            }
            #[cfg(feature = "sha2")]
            "sha224" => {
                type $T = cryptokit::sha2::Sha224;
                $body
                true
            }
            #[cfg(feature = "sha2")]
            "sha256" => {
                type $T = cryptokit::sha2::Sha256;
                $body
                true
            }
            #[cfg(feature = "sha2")]
            "sha384" => {
                type $T = cryptokit::sha2::Sha384;
                $body
                true
            }
            #[cfg(feature = "sha2")]
            "sha512" => {
                type $T = cryptokit::sha2::Sha512;
                $body
                true
            }
            #[cfg(feature = "sha2")]
            "sha512-224" => {
                type $T = cryptokit::sha2::Sha512_224;
                $body
                true
            }
            #[cfg(feature = "sha2")]
            "sha512-256" => {
                type $T = cryptokit::sha2::Sha512_256;
                $body
                true
            }
            #[cfg(feature = "sha3")]
            "sha3-224" => {
                type $T = cryptokit::sha3::Sha3_224;
                $body
                true
            }
            #[cfg(feature = "sha3")]
            "sha3-256" => {
                type $T = cryptokit::sha3::Sha3_256;
                $body
                true
            }
            #[cfg(feature = "sha3")]
            "sha3-384" => {
                type $T = cryptokit::sha3::Sha3_384;
                $body
                true
            }
            #[cfg(feature = "sha3")]
            "sha3-512" => {
                type $T = cryptokit::sha3::Sha3_512;
                $body
                true
            }
            _ => false,
        }
    };
}

#[cfg(any(
    feature = "sha2",
    feature = "sha3",
    feature = "md5",
    feature = "md4",
    feature = "sha1"
))]
mod hashes {
    use super::*;
    use cryptokit::hash::Hash;

    #[test]
    fn digests_match_openssl_one_shot_and_streamed() {
        let mut n = Counts::default();
        for f in rows_of(include_str!("data/ossl_sym_hash.tsv")) {
            match f[0] {
                "hash" => {
                    let (name, len, seed) = (
                        f[1],
                        f[2].parse::<usize>().unwrap(),
                        f[3].parse::<u32>().unwrap(),
                    );
                    let want = h(f[5]);
                    let data = pat(seed, len);
                    let done = if f[4].is_empty() {
                        with_hash!(name, T => {
                            assert_eq!(<T as Hash>::digest(&data).as_bytes(), &want[..], "{name} len {len}");
                            // streamed in awkward pieces, and a reused state after finalize_reset
                            let mut s = <T as Hash>::new();
                            let mut off = 0;
                            for c in chunks(len, len) {
                                <T as Hash>::update(&mut s, &data[off..off + c]);
                                off += c;
                            }
                            let mut again = s.clone();
                            assert_eq!(<T as Hash>::finalize(s).as_bytes(), &want[..], "{name} stream len {len}");
                            assert_eq!(<T as Hash>::finalize_reset(&mut again).as_bytes(), &want[..]);
                            assert_eq!(<T as Hash>::finalize(again).as_bytes(), <T as Hash>::digest(b"").as_bytes(), "reset state is the empty hash");
                        })
                    } else {
                        xof(name, &data, f[4].parse().unwrap(), &want, len)
                    };
                    if done {
                        n.add(name);
                    }
                }
                #[cfg(feature = "blake2")]
                k @ ("blake2b" | "blake2s") => {
                    blake2(k, &f, &mut n);
                }
                _ => {}
            }
        }
        n.report("hashes");
    }

    #[cfg(feature = "sha3")]
    fn xof(name: &str, data: &[u8], outlen: usize, want: &[u8], len: usize) -> bool {
        use cryptokit::sha3::{Shake128, Shake256};
        macro_rules! go {
            ($S:ty) => {{
                let mut s = <$S>::new();
                let mut off = 0;
                for c in chunks(len, outlen) {
                    s.absorb(&data[off..off + c]);
                    off += c;
                }
                let mut x = s.finalize_xof();
                // squeezed in pieces: the stream must be the same however it is cut
                let mut got = vec![0u8; outlen];
                let mut pos = 0;
                for c in chunks(outlen, len) {
                    x.squeeze(&mut got[pos..pos + c]);
                    pos += c;
                }
                assert_eq!(got, want, "{name} len {len} out {outlen}");
                let mut one = vec![0u8; outlen];
                let mut s2 = <$S>::new();
                s2.absorb(data);
                s2.finalize_into(&mut one);
                assert_eq!(one, want, "{name} one-shot");
            }};
        }
        match name {
            "shake128" => go!(Shake128),
            "shake256" => go!(Shake256),
            _ => return false,
        }
        true
    }
    #[cfg(not(feature = "sha3"))]
    fn xof(_: &str, _: &[u8], _: usize, _: &[u8], _: usize) -> bool {
        false
    }

    #[cfg(feature = "blake2")]
    fn blake2(kind: &str, f: &[&str], n: &mut Counts) {
        use cryptokit::blake2::{Blake2b, Blake2s};
        let (kl, ol, len, seed): (usize, usize, usize, u32) = (
            f[1].parse().unwrap(),
            f[2].parse().unwrap(),
            f[3].parse().unwrap(),
            f[4].parse().unwrap(),
        );
        let want = h(f[5]);
        let data = pat(seed, len);
        let key = pat(seed + 3, kl);
        macro_rules! go {
            ($T:ident, $nn:literal) => {{
                let mut s = $T::<$nn>::new_keyed(&key).unwrap();
                let mut off = 0;
                for c in chunks(len, ol) {
                    s.update(&data[off..off + c]);
                    off += c;
                }
                assert_eq!(
                    s.finalize().as_bytes(),
                    &want[..],
                    "{kind} key {kl} out {ol} len {len}"
                );
            }};
        }
        match (kind, ol) {
            ("blake2b", 1) => go!(Blake2b, 1),
            ("blake2b", 16) => go!(Blake2b, 16),
            ("blake2b", 20) => go!(Blake2b, 20),
            ("blake2b", 32) => go!(Blake2b, 32),
            ("blake2b", 33) => go!(Blake2b, 33),
            ("blake2b", 48) => go!(Blake2b, 48),
            ("blake2b", 64) => go!(Blake2b, 64),
            ("blake2s", 1) => go!(Blake2s, 1),
            ("blake2s", 16) => go!(Blake2s, 16),
            ("blake2s", 20) => go!(Blake2s, 20),
            ("blake2s", 28) => go!(Blake2s, 28),
            ("blake2s", 32) => go!(Blake2s, 32),
            _ => panic!("untested BLAKE2 size {kind} {ol}"),
        }
        n.add(format!("{kind} (keyed or not, outlen 1..)"));
    }
}

// ------------------------------------------------------------------------------------------------------------------
// MACs: HMAC over every hash, KMAC, Poly1305, GMAC; CRC-32
// ------------------------------------------------------------------------------------------------------------------
#[cfg(feature = "hmac")]
mod macs {
    use super::*;
    use cryptokit::hash::Hash;
    use cryptokit::hmac::Hmac;

    #[test]
    fn macs_match_openssl() {
        let mut n = Counts::default();
        for f in rows_of(include_str!("data/ossl_sym_mac.tsv")) {
            let (kl, ml, seed): (usize, usize, u32) = (
                f[2].parse().unwrap(),
                f[3].parse().unwrap(),
                f[4].parse().unwrap(),
            );
            let want = h(f[6]);
            let msg = pat(seed, ml);
            match f[0] {
                "hmac" => {
                    let key = pat(seed + 1, kl);
                    let name = f[1];
                    let done = with_hash!(name, T => {
                        assert_eq!(Hmac::<T>::mac(&key, &msg).as_bytes(), &want[..], "hmac-{name} key {kl} msg {ml}");
                        let mut m = Hmac::<T>::new(&key);
                        let mut off = 0;
                        for c in chunks(ml, kl) {
                            m.update(&msg[off..off + c]);
                            off += c;
                        }
                        assert!(m.clone().verify(&want));
                        assert!(m.clone().verify_truncated(&want[..want.len().min(4)]));
                        assert_eq!(m.finalize().as_bytes(), &want[..]);
                    });
                    if done {
                        n.add(format!("hmac-{name}"));
                    }
                }
                #[cfg(feature = "cshake")]
                "kmac" => {
                    let (cl, ol, xof): (usize, usize, u8) = {
                        let p: Vec<&str> = f[5].split(',').collect();
                        (
                            p[0].parse().unwrap(),
                            p[1].parse().unwrap(),
                            p[2].parse().unwrap(),
                        )
                    };
                    let key = pat(seed + 1, kl);
                    let cust = pat(seed + 2, cl);
                    let mut got = vec![0u8; ol];
                    macro_rules! go {
                        ($K:ty, $oneshot:path) => {{
                            let mut k = <$K>::new(&key, &cust);
                            let mut off = 0;
                            for c in chunks(ml, ol) {
                                k.update(&msg[off..off + c]);
                                off += c;
                            }
                            if xof == 1 {
                                k.finalize_xof_into(&mut got);
                            } else {
                                k.finalize_into(&mut got);
                                let mut one = vec![0u8; ol];
                                $oneshot(&key, &msg, &cust, &mut one);
                                assert_eq!(one, want, "kmac one-shot");
                            }
                        }};
                    }
                    if f[1] == "128" {
                        go!(cryptokit::cshake::Kmac128, cryptokit::cshake::kmac128);
                    } else {
                        go!(cryptokit::cshake::Kmac256, cryptokit::cshake::kmac256);
                    }
                    assert_eq!(
                        got, want,
                        "kmac{} key {kl} cust {cl} out {ol} xof {xof} msg {ml}",
                        f[1]
                    );
                    n.add(format!(
                        "kmac{} {}",
                        f[1],
                        if xof == 1 { "xof" } else { "fixed length" }
                    ));
                }
                #[cfg(feature = "chacha")]
                "poly1305" => {
                    let key: [u8; 32] = pat(seed + 1, 32).try_into().unwrap();
                    assert_eq!(
                        cryptokit::chacha::poly1305(&key, &msg).to_vec(),
                        want,
                        "poly1305 len {ml}"
                    );
                    let mut p = cryptokit::chacha::Poly1305::new(&key);
                    let mut off = 0;
                    for c in chunks(ml, 3) {
                        p.update(&msg[off..off + c]);
                        off += c;
                    }
                    assert_eq!(p.finalize().to_vec(), want, "poly1305 stream len {ml}");
                    n.add("poly1305");
                }
                #[cfg(feature = "gcm")]
                "gmac" => {
                    let ivl: usize = f[5].parse().unwrap();
                    let key = pat(seed + 1, kl);
                    let iv = pat(seed + 2, ivl);
                    let g = cryptokit::gcm::Gmac::new(&key).unwrap();
                    for &tl in &cryptokit::gcm::TAG_LENS {
                        let mut t = vec![0u8; tl];
                        g.compute(&iv, &msg, &mut t).unwrap();
                        assert_eq!(t, want[..tl], "gmac key {kl} iv {ivl} aad {ml} tag {tl}");
                        g.verify(&iv, &msg, &t).unwrap();
                    }
                    n.add("gmac (all tag lengths)");
                }
                _ => {}
            }
        }
        n.report("macs");
    }
}

#[cfg(feature = "crc32")]
#[test]
fn crc32_matches_zlib_and_streams() {
    let mut count = 0;
    for f in rows_of(include_str!("data/ossl_sym_crc.tsv")) {
        let (len, seed): (usize, u32) = (f[1].parse().unwrap(), f[2].parse().unwrap());
        let want = u32::from_str_radix(f[3], 16).unwrap();
        let data = pat(seed, len);
        assert_eq!(cryptokit::crc32::crc32(&data), want, "crc32 len {len}");
        let mut c = 0;
        let mut off = 0;
        for k in chunks(len, len) {
            c = cryptokit::crc32::update(c, &data[off..off + k]);
            off += k;
        }
        assert_eq!(c, want, "crc32 stream len {len}");
        count += 1;
    }
    println!("crc32: {count} rows");
    assert!(count > 50);
}

// ------------------------------------------------------------------------------------------------------------------
// key derivation functions
// ------------------------------------------------------------------------------------------------------------------
#[cfg(all(feature = "hmac", feature = "sp80056c"))]
mod kdfs {
    use super::*;
    use cryptokit::hash::Hash;

    /// Splits `"a:b"` or `"a,b,c"` into numbers.
    fn nums(s: &str) -> Vec<usize> {
        s.split([':', ',']).map(|x| x.parse().unwrap()).collect()
    }

    #[test]
    fn kdfs_match_openssl() {
        let mut n = Counts::default();
        for f in rows_of(include_str!("data/ossl_sym_kdf.tsv")) {
            let kind = f[0];
            let variant = f[1];
            let (a, b, c): (usize, usize, usize) = (
                f[2].parse().unwrap(),
                f[3].parse().unwrap(),
                f[4].parse().unwrap(),
            );
            let q: u32 = f[6].parse().unwrap();
            let want = h(f[7]);
            match kind {
                #[cfg(feature = "pbkdf2")]
                "pbkdf2" => {
                    let ol: usize = f[5].parse().unwrap();
                    let (pw, salt) = (pat(q, a), pat(q + 1, b));
                    let done = with_hash!(variant, T => {
                        let mut out = vec![0u8; ol];
                        cryptokit::pbkdf2::pbkdf2::<T>(&pw, &salt, c as u64, &mut out).unwrap();
                        assert_eq!(out, want, "pbkdf2-{variant} pw {a} salt {b} iter {c} out {ol}");
                    });
                    if done {
                        n.add(format!("pbkdf2-{variant}"));
                    }
                }
                #[cfg(feature = "hkdf")]
                "hkdf" => {
                    let (mode, ol) = f[5].split_once(':').unwrap();
                    let ol: usize = ol.parse().unwrap();
                    let (key, salt, info) = (pat(q, a), pat(q + 1, b), pat(q + 2, c));
                    let done = with_hash!(variant, T => {
                        let mut out = vec![0u8; ol];
                        match mode {
                            "EXTRACT_AND_EXPAND" => {
                                let prk = cryptokit::hkdf::extract::<T>(&salt, &key);
                                cryptokit::hkdf::expand::<T>(prk.as_bytes(), &info, &mut out).unwrap();
                            }
                            "EXTRACT_ONLY" => {
                                out.copy_from_slice(cryptokit::hkdf::extract::<T>(&salt, &key).as_bytes());
                            }
                            _ => {
                                // RFC 5869 2.3 lists a PRK of at least HashLen octets; the primitive takes any length (the
                                // floor is `Policy::hkdf_prk_at_least_hash_len`) and agrees with OpenSSL's EXPAND_ONLY
                                // for the short ones too.
                                cryptokit::hkdf::expand::<T>(&key, &info, &mut out).unwrap();
                                if key.len() < <T as Hash>::OUTPUT_LEN {
                                    let mut rfc = cryptokit::policy::Policy::PERMISSIVE;
                                    rfc.hkdf_prk_at_least_hash_len = true;
                                    assert!(
                                        cryptokit::hkdf::expand_under_policy::<T>(&key, &info, &mut out, &rfc).is_err()
                                    );
                                    n.add("hkdf EXPAND_ONLY (PRK shorter than HashLen, agrees; the RFC floor is the policy's)");
                                }
                            }
                        }
                        assert_eq!(out, want, "hkdf-{variant} {mode} key {a} salt {b} info {c} out {ol}");
                    });
                    if done {
                        n.add(format!("hkdf {mode}"));
                    }
                }
                #[cfg(feature = "tlsprf")]
                "tlsprf" => {
                    let ol: usize = f[5].parse().unwrap();
                    let (secret, label, seed) = (pat(q, a), pat(q + 1, b), pat(q + 2, c));
                    let mut out = vec![0u8; ol];
                    if variant == "md5-sha1" {
                        #[cfg(all(feature = "md5", feature = "sha1"))]
                        {
                            cryptokit::tlsprf::prf_tls10::<
                                cryptokit::md5::Md5,
                                cryptokit::sha1::Sha1,
                            >(&secret, &label, &[&seed], &mut out)
                            .unwrap();
                        }
                        #[cfg(not(all(feature = "md5", feature = "sha1")))]
                        continue;
                    } else {
                        let done = with_hash!(variant, T => {
                            cryptokit::tlsprf::prf_tls12::<T>(&secret, &label, &[&seed], &mut out).unwrap();
                        });
                        if !done {
                            continue;
                        }
                    }
                    assert_eq!(
                        out, want,
                        "tls-prf {variant} secret {a} label {b} seed {c} out {ol}"
                    );
                    n.add(format!("tls-prf {variant}"));
                }
                #[cfg(feature = "sp80056c")]
                "sshash" | "sshmac" => {
                    let ol: usize = f[5].parse().unwrap();
                    let (z, info, salt) = (pat(q, a), pat(q + 1, c), pat(q + 2, b));
                    let done = with_hash!(variant, T => {
                        let mut out = vec![0u8; ol];
                        if kind == "sshash" {
                            cryptokit::sp80056c::one_step_hash::<T>(&z, &info, &mut out).unwrap();
                        } else {
                            cryptokit::sp80056c::one_step_hmac::<T>(&z, &salt, &info, &mut out).unwrap();
                        }
                        assert_eq!(out, want, "{kind}-{variant} z {a} salt {b} info {c} out {ol}");
                    });
                    if done {
                        n.add(format!(
                            "sp800-56c one-step {}",
                            if kind == "sshash" { "hash" } else { "hmac" }
                        ));
                    }
                }
                #[cfg(all(feature = "sp80056c", feature = "cshake"))]
                "sskmac" => {
                    use cryptokit::sp80056c::{KmacVariant, one_step_kmac};
                    // OpenSSL makes one KMAC call of the whole output length (block_len = out.len())
                    let ol: usize = f[5].parse().unwrap();
                    let (z, salt, info) = (pat(q, a), pat(q + 1, b), pat(q + 2, c));
                    let mut out = vec![0u8; ol];
                    let v = if variant == "128" {
                        KmacVariant::Kmac128
                    } else {
                        KmacVariant::Kmac256
                    };
                    one_step_kmac(v, &z, &salt, &info, ol, &mut out).unwrap();
                    assert_eq!(
                        out, want,
                        "kmac{variant} one-step z {a} salt {b} info {c} out {ol}"
                    );
                    n.add(format!("sp800-56c one-step kmac{variant}"));
                }
                #[cfg(feature = "kbkdf")]
                "kbkdf" => {
                    use cryptokit::kbkdf::{Layout, counter_mode, feedback_mode};
                    let p = nums(f[5]);
                    let (ol, r, use_l, use_sep, ivl) = (p[0], p[1], p[2] == 1, p[3] == 1, p[4]);
                    let (key, label, ctx, iv) =
                        (pat(q, a), pat(q + 1, b), pat(q + 2, c), pat(q + 3, ivl));
                    let layout = Layout {
                        counter_len: r / 8,
                        length_len: if use_l { 4 } else { 0 },
                        separator: use_sep,
                    };
                    let (alg, mode) = variant.split_once('/').unwrap();
                    let mut out = vec![0u8; ol];
                    macro_rules! go {
                        ($prf:expr) => {{
                            let prf = $prf;
                            if mode == "counter" {
                                counter_mode(&prf, &layout, &label, &ctx, &mut out).unwrap();
                            } else {
                                feedback_mode(&prf, &layout, &iv, &label, &ctx, &mut out).unwrap();
                            }
                        }};
                    }
                    if let Some(bits) = alg.strip_prefix("cmac-aes") {
                        let _ = bits;
                        go!(cryptokit::sp80056c::AesCmacPrf::new(&key).unwrap());
                    } else {
                        let done = with_hash!(alg, T => {
                            go!(cryptokit::prf::HmacPrf::<T>::new(&key));
                        });
                        if !done {
                            continue;
                        }
                    }
                    assert_eq!(out, want, "kbkdf {variant} key {a} label {b} ctx {c} {p:?}");
                    n.add(format!(
                        "kbkdf {}{mode}",
                        if alg.starts_with("cmac") {
                            "cmac "
                        } else {
                            "hmac "
                        }
                    ));
                }
                #[cfg(feature = "sshkdf")]
                "sshkdf" => {
                    let (letter, ol) = f[5].split_once(':').unwrap();
                    let ol: usize = ol.parse().unwrap();
                    let (k, hh, sid) = (pat(q, a), pat(q + 1, b), pat(q + 2, c));
                    let done = with_hash!(variant, T => {
                        let mut out = vec![0u8; ol];
                        cryptokit::sshkdf::derive::<T>(&k, &hh, letter.as_bytes()[0], &sid, &mut out).unwrap();
                        assert_eq!(out, want, "sshkdf-{variant} {letter} k {a} out {ol}");
                    });
                    if done {
                        n.add("sshkdf (letters A to F)");
                    }
                }
                #[cfg(feature = "kerberos")]
                "krb5dr" => {
                    use cryptokit::kerberos::{Key, dr};
                    let ol: usize = f[5].parse().unwrap();
                    let (key, constant) = (pat(q, a), pat(q + 1, b));
                    let mut out = vec![0u8; ol];
                    match variant {
                        "aes128" | "aes256" => {
                            let aes = cryptokit::aes::Aes::new(&key).unwrap();
                            dr(&aes, &constant, &mut out).unwrap();
                            if ol == key.len() {
                                let dk = cryptokit::kerberos::aes_dk(&Key::new(&key), &constant)
                                    .unwrap();
                                assert_eq!(dk.as_bytes(), &want[..], "aes_dk");
                            }
                        }
                        #[cfg(feature = "camellia")]
                        "camellia128" | "camellia256" => {
                            let c = cryptokit::camellia::Camellia::new(&key).unwrap();
                            dr(&c, &constant, &mut out).unwrap();
                        }
                        #[cfg(feature = "des")]
                        "des3" => {
                            let c = cryptokit::des::TripleDes::new(&key).unwrap();
                            dr(&c, &constant, &mut out).unwrap();
                            let dk =
                                cryptokit::kerberos::des3_dk(&Key::new(&key), &constant).unwrap();
                            let seed: [u8; 21] = want[..].try_into().unwrap();
                            assert_eq!(
                                dk.as_bytes(),
                                cryptokit::kerberos::des3_random_to_key(&seed).as_bytes(),
                                "des3_dk"
                            );
                        }
                        _ => continue,
                    }
                    assert_eq!(out, want, "krb5 dr {variant} constant {b} out {ol}");
                    n.add(format!("kerberos DR {variant}"));
                }
                #[cfg(all(feature = "kerberos-camellia", feature = "camellia"))]
                "krb6803" => {
                    let bits: u32 = f[5].parse().unwrap();
                    let (key, constant) = (pat(q, a), pat(q + 1, b));
                    let k = cryptokit::kerberos_camellia::kdf_feedback_cmac(
                        &cryptokit::kerberos::Key::new(&key),
                        &constant,
                        bits,
                    )
                    .unwrap();
                    assert_eq!(
                        k.as_bytes(),
                        &want[..],
                        "RFC 6803 KDF-FEEDBACK-CMAC key {a} constant {b} bits {bits}"
                    );
                    n.add("RFC 6803 KDF-FEEDBACK-CMAC (= SP 800-108 feedback CMAC)");
                }
                #[cfg(feature = "scrypt")]
                "scrypt" => {
                    let p = nums(f[5]);
                    let params =
                        cryptokit::scrypt::Params::new(c as u64, p[0] as u32, p[1] as u32).unwrap();
                    let mut out = vec![0u8; p[2]];
                    cryptokit::scrypt::scrypt(&pat(q, a), &pat(q + 1, b), &params, &mut out)
                        .unwrap();
                    assert_eq!(out, want, "scrypt n {c} {p:?}");
                    n.add("scrypt");
                }
                #[cfg(feature = "argon2")]
                "argon2" => {
                    use cryptokit::argon2::{Inputs, Params, Variant, argon2};
                    let p = nums(f[5]);
                    let (adl, t, m, lanes, ol) = (p[0], p[1], p[2], p[3], p[4]);
                    let (pw, salt, secret, ad) =
                        (pat(q, a), pat(q + 1, b), pat(q + 2, c), pat(q + 3, adl));
                    let mut inputs = Inputs::new(&pw, &salt);
                    inputs.secret = &secret;
                    inputs.associated_data = &ad;
                    let v = match variant {
                        "d" => Variant::Argon2d,
                        "i" => Variant::Argon2i,
                        _ => Variant::Argon2id,
                    };
                    let mut out = vec![0u8; ol];
                    argon2(
                        v,
                        &inputs,
                        &Params::new(m as u32, t as u32, lanes as u32).unwrap(),
                        &mut out,
                    )
                    .unwrap();
                    assert_eq!(out, want, "argon2{variant} {f:?}");
                    n.add(format!("argon2{variant}"));
                }
                #[cfg(feature = "pkcs12")]
                "pkcs12" => {
                    let (pid, ol) = f[5].split_once(':').unwrap();
                    let (pid, ol): (u8, usize) = (pid.parse().unwrap(), ol.parse().unwrap());
                    let (pw, salt) = (pat(q, a), pat(q + 1, b));
                    let done = with_hash!(variant, T => {
                        let mut out = vec![0u8; ol];
                        cryptokit::pkcs12::derive::<T>(pid, &pw, &salt, c as u64, &mut out).unwrap();
                        assert_eq!(out, want, "pkcs12-{variant} id {pid} pw {a} salt {b} iter {c} out {ol}");
                    });
                    if done {
                        n.add(format!("pkcs12 kdf id {pid}"));
                    }
                }
                _ => {}
            }
        }
        n.report("kdfs");
    }
}

// ------------------------------------------------------------------------------------------------------------------
// NTLM building blocks: the NT hash (MD4), NTOWFv2 (HMAC-MD5), the LM hash and DES(K, D), DESL
// ------------------------------------------------------------------------------------------------------------------
#[cfg(feature = "ntlm")]
#[test]
fn ntlm_pieces_match_openssl() {
    use cryptokit::ntlm;
    let mut n = Counts::default();
    for f in rows_of(include_str!("data/ossl_sym_ntlm.tsv")) {
        let want = h(f[4]);
        let text = |x: &str| String::from_utf8(h(x)).unwrap();
        match f[0] {
            "nt" => {
                assert_eq!(
                    ntlm::ntowf_v1(&text(f[1])).as_bytes(),
                    &want[..],
                    "nt {:?}",
                    text(f[1])
                );
            }
            "ntv2" => {
                let k = ntlm::ntowf_v2(&text(f[1]), &text(f[2]), &text(f[3]));
                assert_eq!(
                    k.as_bytes(),
                    &want[..],
                    "ntowf_v2 {:?} {:?} {:?}",
                    text(f[1]),
                    text(f[2]),
                    text(f[3])
                );
            }
            "lm" => {
                assert_eq!(
                    ntlm::lmowf_v1(&h(f[1])).unwrap().as_bytes(),
                    &want[..],
                    "lm {:?}",
                    text(f[1])
                );
            }
            "des7" => {
                let d: [u8; 8] = h(f[2])[..].try_into().unwrap();
                assert_eq!(ntlm::des_7(&h(f[1]), &d).unwrap().to_vec(), want);
            }
            "desl" => {
                let k: [u8; 16] = h(f[1])[..].try_into().unwrap();
                let d: [u8; 8] = h(f[2])[..].try_into().unwrap();
                assert_eq!(ntlm::desl(&k, &d).unwrap().to_vec(), want);
            }
            _ => continue,
        }
        n.add(f[0]);
    }
    n.report("ntlm");
}
